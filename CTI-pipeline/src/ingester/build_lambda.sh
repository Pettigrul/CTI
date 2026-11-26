#!/usr/bin/env bash
# Empacota o ingester para a Lambda -> build/ingester_lambda.zip
#
# O Terraform referencia esse zip em `filename`. Sem ele, o apply cria o RDS e QUEBRA na
# Lambda, deixando a stack pela metade — o pior modo de falha. Por isso: rode isto ANTES
# de qualquer apply (o deploy.yml faz automático).
#
# Só pg8000 é vendorizado: é PURO PYTHON, então não precisa de camada compilada nem de
# build em container Amazon Linux. boto3 já vem no runtime da Lambda.
set -euo pipefail

RAIZ="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SAIDA="$RAIZ/build"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "[build] empacotando em $TMP"
cp "$RAIZ/src/ingester/lambda_entry.py" \
   "$RAIZ/src/ingester/ingester.py" \
   "$RAIZ/src/ingester/db.py" \
   "$RAIZ/src/ingester/schema.sql" "$TMP/"

# O ingester importa o manifest para mapear fonte->missão. Import opcional (envelopado em
# try/except lá), mas vai junto para a Lambda não perder essa informação.
mkdir -p "$TMP/orchestrator"
cp "$RAIZ/src/orchestrator/manifest.py" "$TMP/orchestrator/"
cp "$RAIZ/config/feeds.yaml" "$RAIZ/config/profile.yaml" "$TMP/" 2>/dev/null || true

echo "[build] vendorizando pg8000 (puro Python)"
python3 -m pip install --quiet --target "$TMP" pg8000 2>&1 | grep -v "^WARNING" || true

# Lixo de empacotamento: só aumenta o zip e o tempo de cold start.
find "$TMP" -name "__pycache__" -type d -prune -exec rm -rf {} + 2>/dev/null || true
find "$TMP" -name "*.pyc" -delete 2>/dev/null || true

# NÃO apagar os *.dist-info. Parece lixo, mas o `scramp` (dependência do pg8000) chama
# importlib.metadata.version("scramp") NO IMPORT — sem o metadata, o import do pg8000
# estoura com PackageNotFoundError e o ingester morre DENTRO da Lambda, depois de o RDS
# já existir. Custou o teste abaixo para descobrir; o zip só cresce alguns KB.

mkdir -p "$SAIDA"
rm -f "$SAIDA/ingester_lambda.zip"
( cd "$TMP" && zip -qr "$SAIDA/ingester_lambda.zip" . )

TAM=$(du -h "$SAIDA/ingester_lambda.zip" | cut -f1)
echo "[build] pronto: $SAIDA/ingester_lambda.zip ($TAM)"

# A Lambda aceita 50 MB zipado no upload direto. Passar disso exige subir via S3.
BYTES=$(stat -c%s "$SAIDA/ingester_lambda.zip")
if [ "$BYTES" -gt 50000000 ]; then
  echo "[build] AVISO: zip acima de 50 MB — o upload direto da Lambda vai falhar." >&2
fi
