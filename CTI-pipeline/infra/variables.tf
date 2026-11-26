variable "region" {
  type        = string
  default     = "us-east-1"
  description = "Região única. CTI não precisa de espalhamento geográfico (ao contrário do ASM): o limite das APIs é por chave, não por IP de origem."
}

variable "github_repo" {
  type        = string
  description = "owner/repo que assume a role via OIDC (ex.: bVtron/CTI-pipeline)."
}

# ATENÇÃO AO CUSTO (verificado em 2026-09-19): contas criadas DEPOIS de 15/07/2025 NÃO
# têm mais o free tier de 12 meses. Recebem US$ 100 em créditos (+ até US$ 100 por ativar
# serviços), e o plano gratuito expira em 6 meses OU quando os créditos acabam.
# Esta conta (139438595393) é nova, então cai na regra nova:
#   db.t4g.micro + 20 GB gp3  ~= US$ 14/mês  -> coberto por crédito por ~6 meses, depois pago.
# Fonte: https://aws.amazon.com/blogs/aws/aws-free-tier-update-new-customers-can-get-started-and-explore-aws-with-up-to-200-in-credits/
variable "db_instance_class" {
  type    = string
  default = "db.t4g.micro"
}

variable "db_allocated_storage" {
  type    = number
  default = 20 # teto do que era o free tier; mantido como limite de custo consciente
}

variable "db_publicly_accessible" {
  type        = bool
  default     = false
  description = "true só quando o Grafana do homelab precisar alcançar o banco direto (o SG continua travado por IP)."
}

variable "db_allowed_cidrs" {
  type        = list(string)
  default     = []
  description = "CIDRs com acesso 5432. Consumidor de IP dinâmico (homelab) usa o sg-sync, não isto."
}

variable "budget_limit_usd" {
  type    = number
  default = 10
}

variable "budget_alert_email" {
  type = string
}

variable "retention_days" {
  type        = number
  default     = 90
  description = "Dias que o buffer bruto fica no S3. O dado que importa já está no RDS; o S3 é buffer, não arquivo morto."
}
