#!/usr/bin/env bash
# Carrega .env e executa o agente: scripts/with-env.sh claude   |   scripts/with-env.sh codex
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f .env ] || { echo "falta .env (cp .env.example .env)" >&2; exit 1; }
set -a; . ./.env; set +a
exec "$@"
