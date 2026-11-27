#!/usr/bin/env bash
# Ponto de entrada de qualquer agente neste harness: carrega .env e os aliases dos MCPs.
#   scripts/with-env.sh claude | codex | pi | agy   [args...]
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f .env ] || { echo "falta .env (cp .env.example .env)" >&2; exit 1; }
set -a; . ./.env; set +a
. scripts/env-aliases.sh
exec "$@"
