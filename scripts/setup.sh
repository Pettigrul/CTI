#!/usr/bin/env bash
# Prepara os MCP servers que não são distribuídos via npx/uvx (precisam de clone + build local).
# Uso: bash scripts/setup.sh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENDOR_DIR="$ROOT_DIR/vendor"
mkdir -p "$VENDOR_DIR"

echo "== Shodan MCP server =="
if [ ! -d "$VENDOR_DIR/shodan-mcp-server" ]; then
  git clone https://github.com/Cyreslab-AI/shodan-mcp-server.git "$VENDOR_DIR/shodan-mcp-server"
fi
(
  cd "$VENDOR_DIR/shodan-mcp-server"
  npm install
  npm run build
)
echo "-> build em $VENDOR_DIR/shodan-mcp-server/build/index.js"

echo "== Google Threat Intelligence (gti_mcp) via uv =="
if command -v uv >/dev/null 2>&1; then
  uv tool install gti-mcp || true
else
  echo "aviso: 'uv' não encontrado. Instale com: curl -LsSf https://astral.sh/uv/install.sh | sh"
fi

echo "== dnstwist MCP (requer Docker) =="
if command -v docker >/dev/null 2>&1; then
  npm install -g mcp-dnstwist || echo "aviso: rode 'npm install -g mcp-dnstwist' manualmente se falhar por permissão"
else
  echo "aviso: Docker não encontrado — necessário para o mcp-dnstwist rodar o dnstwist. Instale o Docker antes de usar essa skill."
fi

echo
echo "Setup concluído. Próximos passos:"
echo "1. cp .env.example .env  e preencha as chaves"
echo "2. set -a; source .env; set +a"
echo "3. Abra o Claude Code nesta pasta — ele lerá .mcp.json automaticamente"
