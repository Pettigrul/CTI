# Gerado por scripts/sync-agents.py a partir de .mcp.json. Não edite.
# Nomes que alguns MCPs esperam, derivados das chaves do .env, e valores padrão.
# O pi não expande ${VAR:-padrão} e o agy não expande nenhum ${VAR}; por isso o shell exporta tudo antes.
export ETHERSCAN_KEY="${ETHERSCAN_KEY:-${ETHERSCAN_API_KEY:-}}"
export HIBP_KEY="${HIBP_KEY:-${HIBP_API_KEY:-}}"
export HUNTER_KEY="${HUNTER_KEY:-${HUNTER_API_KEY:-}}"
export SECURITYTRAILS_KEY="${SECURITYTRAILS_KEY:-${SECURITYTRAILS_API_KEY:-}}"
export SHODAN_KEY="${SHODAN_KEY:-${SHODAN_API_KEY:-}}"
export TOR_SOCKS_HOST="${TOR_SOCKS_HOST:-127.0.0.1}"
export TOR_SOCKS_PORT="${TOR_SOCKS_PORT:-9050}"
export VT_APIKEY="${VT_APIKEY:-${VIRUSTOTAL_API_KEY:-}}"
export VT_API_KEY="${VT_API_KEY:-${VIRUSTOTAL_API_KEY:-}}"
