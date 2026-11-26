# Root module da pipeline de CTI. Conta AWS PRÓPRIA — nada aqui é compartilhado com o ASM.
#
# Diferenças deliberadas em relação à infra do ASM:
#   - UMA região. O fan-out multi-região do ASM existe para distribuir rate-limit do ALVO
#     por IP de origem. Em CTI o limite é por CHAVE de API — espalhar IP não ajuda e ainda
#     multiplica o custo de deploy.
#   - Sem NAT Gateway (US$ 32/mês). Coletores rodam FORA da VPC; só o ingester entra nela,
#     e ele alcança o S3 por Gateway Endpoint (grátis).
#   - Sem Fargate. A carga é HTTP leve; Lambda e o runner do Actions bastam.

data "aws_caller_identity" "atual" {}
data "aws_vpc" "default" { default = true }
data "aws_subnets" "default" {
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.default.id]
  }
}

# ---------------------------------------------------------------------------
# OIDC — o GitHub Actions assume role sem chave de longa duração no repo
# ---------------------------------------------------------------------------
resource "aws_iam_openid_connect_provider" "github" {
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"]
}

data "aws_iam_policy_document" "assume_github" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_repo}:*"]
    }
  }
}

resource "aws_iam_role" "ci" {
  name               = "cti-pipeline-ci"
  assume_role_policy = data.aws_iam_policy_document.assume_github.json
}

resource "aws_iam_role_policy" "ci" {
  role = aws_iam_role.ci.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:PutObject", "s3:GetObject", "s3:ListBucket", "s3:DeleteObject"]
        Resource = [aws_s3_bucket.buffer.arn, "${aws_s3_bucket.buffer.arn}/*"]
      },
      {
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = aws_lambda_function.ingester.arn
      }
    ]
  })
}

# ---------------------------------------------------------------------------
# S3 — buffer por run_id. Não é data lake: o dado consolidado vive no RDS.
# ---------------------------------------------------------------------------
resource "aws_s3_bucket" "buffer" {
  bucket        = "cti-pipeline-buffer-${data.aws_caller_identity.atual.account_id}"
  force_destroy = false
}

resource "aws_s3_bucket_public_access_block" "buffer" {
  bucket                  = aws_s3_bucket.buffer.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "buffer" {
  bucket = aws_s3_bucket.buffer.id
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "AES256" }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "buffer" {
  bucket = aws_s3_bucket.buffer.id
  rule {
    id     = "expira-buffer"
    status = "Enabled"
    filter { prefix = "runs/" }
    expiration { days = var.retention_days }
  }
}

# ---------------------------------------------------------------------------
# RDS Postgres — o único recurso realmente "sempre vivo"
# ---------------------------------------------------------------------------
resource "random_password" "db" {
  length  = 32
  special = false # caractere especial em senha de RDS vira dor de escape em DSN/URL
}

resource "aws_security_group" "db" {
  name        = "cti-pipeline-db"
  description = "Postgres da pipeline de CTI"
  vpc_id      = data.aws_vpc.default.id

  dynamic "ingress" {
    for_each = length(var.db_allowed_cidrs) > 0 ? [1] : []
    content {
      from_port   = 5432
      to_port     = 5432
      protocol    = "tcp"
      cidr_blocks = var.db_allowed_cidrs
      description = "consumidores de IP fixo"
    }
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "lambda" {
  name        = "cti-pipeline-lambda"
  description = "Ingester in-VPC"
  vpc_id      = data.aws_vpc.default.id
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group_rule" "db_from_lambda" {
  type                     = "ingress"
  from_port                = 5432
  to_port                  = 5432
  protocol                 = "tcp"
  security_group_id        = aws_security_group.db.id
  source_security_group_id = aws_security_group.lambda.id
  description              = "ingester"
}

resource "aws_db_instance" "cti" {
  identifier     = "cti-pipeline"
  engine         = "postgres"
  engine_version = "16"
  instance_class = var.db_instance_class

  allocated_storage     = var.db_allocated_storage
  max_allocated_storage = 0 # sem autoscaling: storage que cresce sozinho estoura o free tier em silêncio
  storage_type          = "gp3"
  storage_encrypted     = true

  db_name  = "cti_db"
  username = "cti"
  password = random_password.db.result

  vpc_security_group_ids = [aws_security_group.db.id]
  publicly_accessible    = var.db_publicly_accessible

  backup_retention_period   = 7
  skip_final_snapshot       = false
  final_snapshot_identifier = "cti-pipeline-final"
  deletion_protection       = true

  performance_insights_enabled = false # cobrado à parte; não faz falta neste volume
  auto_minor_version_upgrade   = true
  apply_immediately            = false
}

# Gateway Endpoint pro S3: o ingester lê o buffer sem NAT (que custaria US$ 32/mês).
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = data.aws_vpc.default.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
}

# ---------------------------------------------------------------------------
# Ingester Lambda (in-VPC)
# ---------------------------------------------------------------------------
resource "aws_iam_role" "ingester" {
  name = "cti-pipeline-ingester"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "ingester_vpc" {
  role       = aws_iam_role.ingester.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
}

resource "aws_iam_role_policy" "ingester_s3" {
  role = aws_iam_role.ingester.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:ListBucket"]
      Resource = [aws_s3_bucket.buffer.arn, "${aws_s3_bucket.buffer.arn}/*"]
    }]
  })
}

resource "aws_lambda_function" "ingester" {
  function_name = "cti-pipeline-ingester"
  role          = aws_iam_role.ingester.arn
  handler       = "lambda_entry.handler"
  runtime       = "python3.12"
  timeout       = 600
  memory_size   = 512

  filename         = "${path.root}/../build/ingester_lambda.zip"
  source_code_hash = fileexists("${path.root}/../build/ingester_lambda.zip") ? filebase64sha256("${path.root}/../build/ingester_lambda.zip") : null

  vpc_config {
    subnet_ids         = data.aws_subnets.default.ids
    security_group_ids = [aws_security_group.lambda.id]
  }

  environment {
    variables = {
      DB_HOST     = aws_db_instance.cti.address
      DB_NAME     = aws_db_instance.cti.db_name
      DB_USER     = aws_db_instance.cti.username
      DB_PASSWORD = random_password.db.result
      S3_BUCKET   = aws_s3_bucket.buffer.id
    }
  }
}

# ---------------------------------------------------------------------------
# Orçamento — o guarda-corpo do "custo ~zero"
# ---------------------------------------------------------------------------
resource "aws_budgets_budget" "mensal" {
  name         = "cti-pipeline-mensal"
  budget_type  = "COST"
  limit_amount = tostring(var.budget_limit_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.budget_alert_email]
  }
}

output "db_endpoint" { value = aws_db_instance.cti.endpoint }
output "db_password" {
  value     = random_password.db.result
  sensitive = true
}
output "s3_bucket" { value = aws_s3_bucket.buffer.id }
output "ci_role_arn" {
  value       = aws_iam_role.ci.arn
  description = "Secret AWS_DEPLOY_ROLE_ARN no repo."
}
