#!/usr/bin/env bash
# Verificação do harness. Rode no início da sessão e antes de declarar qualquer mudança pronta.
#   bash scripts/doctor.sh          tudo
#   bash scripts/doctor.sh --quick  sem a suíte de testes
#   bash scripts/doctor.sh --smoke <runtime> [--plano]
#        teste de fumaça das capacidades de runtime (ADR 0022). Abre o runtime em headless com a conta de LLM
#        do operador e servidores MCP falsos (scripts/smoke/stub_mcp.py); --plano só mostra os comandos.
# Sai com 1 se algum FAIL. WARN não bloqueia.
set -uo pipefail
cd "$(dirname "$0")/.."
if [ "${1:-}" = "--smoke" ]; then
  [ -n "${2:-}" ] || { echo "uso: doctor.sh --smoke <claude|codex|pi|agy> [--plano]"; exit 2; }
  echo "== Smoke de runtime: $2 (usa a sessão de LLM do runtime; servidores MCP trocados por stub)"
  PYTHONPATH=scripts exec python3 -m cti.smoke "$2" ${3:+"$3"}
fi
fails=0
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; }
warn() { printf '  \033[33mWARN\033[0m %s\n' "$*"; }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fails=$((fails+1)); }

echo "== Ferramentas"
for t in git python3 node npx uv uvx; do command -v "$t" >/dev/null && ok "$t" || fail "$t ausente"; done
command -v docker >/dev/null && ok "docker" || warn "docker ausente (dnstwist e MISP local não sobem)"

echo "== Segredos"
tracked=$(git ls-files | grep -E '(^|/)\.env(\.[^/]*)?$|settings\.local\.json$|^\.codex/config\.toml$|(^|/)\.secrets/' | grep -vE '\.env\.example$|template\.env$' || true)
[ -z "$tracked" ] && ok "nenhum arquivo de segredo rastreado" || fail "rastreados: $tracked"
[ -f .env ] && ok ".env presente" || warn ".env ausente (cp .env.example .env)"
leaks=$(python3 - <<'PY'
import re, subprocess, pathlib
env = pathlib.Path(".env")
vals = []
if env.exists():
    for line in env.read_text().splitlines():
        k, _, v = line.partition("=")
        if re.search(r"KEY|TOKEN|SECRET|PASS", k) and len(v.strip()) >= 16:
            vals.append((k, v.strip()))
files = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], capture_output=True, text=True).stdout.split("\n")
hits = set()
for f in filter(None, files):
    p = pathlib.Path(f)
    if p.is_file() and p.stat().st_size < 5_000_000:
        t = p.read_text(errors="ignore")
        for k, v in vals:
            if v in t:
                hits.add(f"{f}:{k}")
print(" ".join(sorted(hits)))
PY
)
[ -z "$leaks" ] && ok "nenhuma chave do .env em arquivo versionável" || fail "chave do .env em: $leaks"

echo "== Estrutura"
[ "$(readlink .claude/skills)" = "../.agents/skills" ] && ok ".claude/skills -> .agents/skills" || fail ".claude/skills deve ser symlink para ../.agents/skills"
for d in .agents/skills/*/; do
  n=$(basename "$d")
  grep -q "^name: $n$" "$d/SKILL.md" 2>/dev/null && ok "skill $n" || fail "skill $n: SKILL.md ausente ou name divergente"
done
stale=$(git grep -nE 'research/dork-cases|\.Codex/skills|\(\.\./\.\./IPsIoCs' -- ':!cases' ':!docs/research' ':!docs/ROADMAP.md' ':!scripts/doctor.sh' || true)
[ -z "$stale" ] && ok "sem caminhos antigos" || fail "caminhos antigos: $stale"

echo "== MCP"
python3 - <<'PY' || fails=$((fails+1))
import json, os, sys
cfg = json.load(open(".mcp.json"))["mcpServers"]
bad = 0
for name, s in cfg.items():
    for a in s.get("args", []):
        if a.startswith("./") and not os.path.exists(a):
            print(f"  \033[31mFAIL\033[0m {name}: {a} não existe (rode scripts/setup.sh)"); bad = 1
try:
    local = json.load(open(".claude/settings.local.json"))
    both = set(local.get("enabledMcpjsonServers", [])) & set(local.get("disabledMcpjsonServers", []))
    if both:
        print(f"  \033[33mWARN\033[0m settings.local.json: habilitado e desabilitado ao mesmo tempo: {', '.join(sorted(both))}")
except FileNotFoundError:
    pass
print(f"  \033[32mPASS\033[0m .mcp.json: {len(cfg)} servidores, caminhos locais conferidos") if not bad else None
sys.exit(bad)
PY

echo "== Casos"
python3 scripts/cases.py check | sed 's/^/  /'; [ "${PIPESTATUS[0]}" -eq 0 ] || fails=$((fails+1))

if [ "${1:-}" != "--quick" ]; then
  echo "== Testes"
  if python3 .agents/skills/google-dorking/scripts/test_dorkctl.py >/tmp/.cti-test.$$ 2>&1; then
    ok "test_dorkctl ($(grep -oE 'Ran [0-9]+ tests' /tmp/.cti-test.$$))"
  else
    fail "test_dorkctl"; tail -20 /tmp/.cti-test.$$
  fi
  rm -f /tmp/.cti-test.$$
  if command -v pi >/dev/null; then
    if out=$(node scripts/test_pi_extension.mjs 2>&1); then
      ok "extensão do pi ($(grep -c '^ok' <<<"$out") cenários)"
    else
      fail "extensão do pi"; grep -v '^ok' <<<"$out" | head -10
    fi
  fi
fi

echo "== Agentes (Claude Code, Codex, pi, agy)"
if out=$(python3 scripts/sync-agents.py --check 2>&1); then ok "configs geradas em dia com .mcp.json e scripts/policy.json"; else fail "$out"; fi
for f in AGENTS.md .agents/skills .pi/extensions/cti-guardrails.ts .agents/plugins/cti/plugin.json .agents/plugins/cti/hooks.json; do
  [ -e "$f" ] && ok "$f" || fail "$f ausente"
done
guard=$(echo '{"tool_name":"mcp__cti-extra__urlscan_submit","tool_input":{"visibility":"public"}}' | python3 scripts/guard.py --format claude 2>/dev/null)
echo "$guard" | grep -q '"permissionDecision": "ask"' && ok "guard.py pede confirmação para urlscan público" || fail "guard.py não pediu confirmação para urlscan público"
guard=$(echo 'entrada inválida' | python3 scripts/guard.py --format claude 2>/dev/null)
echo "$guard" | grep -q '"permissionDecision": "ask"' && ok "guard.py pede confirmação quando falha" || fail "guard.py não pediu confirmação com entrada inválida"
if [ "${1:-}" = "--quick" ]; then
  if out=$(python3 -m pytest -q tests/test_guard.py tests/test_ledger.py 2>&1); then ok "testes rápidos (guard, ledger): $(echo "$out" | tail -1)"; else fail "testes rápidos: $(echo "$out" | tail -3)"; fi
else
  if out=$(python3 -m pytest -q tests 2>&1); then ok "testes do harness: $(echo "$out" | tail -1)"; else fail "testes do harness: $(echo "$out" | tail -3)"; fi
  if [ -x scripts/motor/.venv/bin/python ]; then
    if out=$(scripts/motor/.venv/bin/python -m pytest -q tests/test_motor_*.py tests/test_tecnicas_*.py 2>&1); then ok "motor com DuckDB (paridade): $(echo "$out" | tail -1)"; else fail "motor com DuckDB: $(echo "$out" | tail -3)"; fi
  fi
fi

echo "== Harness de TH (motor, conhecimento, skills, disponibilidade)"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' && ok "Python $(python3 -c 'import platform; print(platform.python_version())') (mínimo 3.11)" || fail "Python abaixo de 3.11"
if [ -x scripts/motor/.venv/bin/python ] && scripts/motor/.venv/bin/python -c 'import duckdb' 2>/dev/null; then
  ok "DuckDB $(scripts/motor/.venv/bin/python -c 'import duckdb; print(duckdb.__version__)') no venv do motor"
else
  warn "DuckDB ausente: motor em fallback(dependencia: duckdb); rode (cd scripts/motor && uv sync)"
fi
for t in scripts/motorctl scripts/kbctl scripts/detctl scripts/fonte; do
  "$t" -h >/dev/null 2>&1 && ok "$t" || fail "$t -h falhou"
done
if out=$(scripts/kbctl kb diff 2>&1); then ok "catálogo de conhecimento reconstrói igual (kb diff)"; else fail "kb diff: $(echo "$out" | tail -3)"; fi
if [ -f scripts/skills_check.py ]; then
  sk_modo=""; [ "${1:-}" = "--quick" ] && sk_modo="--rapido"
  if out=$(python3 scripts/skills_check.py $sk_modo 2>&1); then ok "skills: $(echo "$out" | tail -1)"; else fail "skills: $(echo "$out" | tail -5)"; fi
fi
if out=$(python3 - <<'PY' 2>&1
import sys
sys.path.insert(0, "scripts")
from cti import disponibilidade as D
for r in D.RUNTIMES:
    D.medir(r)
print(f"{len(D.RUNTIMES)} runtimes medidos em .cti/disponibilidade/")
PY
); then ok "disponibilidade: $out"; else warn "disponibilidade: $(echo "$out" | tail -2)"; fi
if command -v agy >/dev/null; then
  agy plugin validate .agents/plugins/cti 2>&1 | grep -q 'Validation passed' && ok "agy plugin validate" || fail "agy plugin validate .agents/plugins/cti"
fi
for a in claude codex pi agy; do command -v "$a" >/dev/null || warn "$a não instalado"; done

echo
[ "$fails" -eq 0 ] && echo "doctor: OK" || { echo "doctor: $fails falha(s)"; exit 1; }
