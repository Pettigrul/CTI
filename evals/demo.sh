#!/usr/bin/env bash
# Demo de ponta a ponta do harness de TH (ADR 0021): o braço roteirizado investiga o cenário sintético
# `intrusao-bancaria-01` só com as CLIs do harness, num CTI_CASES temporário (nunca o `cases/` real); o braço
# ingênuo (B0) faz o mesmo com os erros típicos; o pontuador lê os dois ledgers e compara.
#
#   bash evals/demo.sh [--sem-historico]
#
# Saída: tela + evals/linha-de-base/demo-saida.txt; resultado de cada braço em evals/resultados/<run_id>/ e uma
# linha por braço em evals/historico.jsonl. Sem rede, sem LLM. Leva ~40 s.
set -euo pipefail
RAIZ="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CEN=intrusao-bancaria-01
HIST=1
[[ "${1:-}" == "--sem-historico" ]] && HIST=0
TMP="$(mktemp -d "${TMPDIR:-/tmp}/cti-demo.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT
SAIDA="$RAIZ/evals/linha-de-base/demo-saida.txt"
mkdir -p "$(dirname "$SAIDA")"
export PYTHONDONTWRITEBYTECODE=1 PYTHONHASHSEED=0

{
echo "== Demo TH: cenário $CEN (sintético; CTI_CASES=$TMP/…) =="
echo
ARGS=(--cenario "$CEN" --destino)
EXTRA=(); [[ $HIST == 0 ]] && EXTRA=(--sem-historico)
python3 "$RAIZ/scripts/avaliar.py" rodar "${ARGS[@]}" "$TMP/roteirizado" --braco roteirizado "${EXTRA[@]}" > "$TMP/r.txt"
python3 "$RAIZ/scripts/avaliar.py" rodar "${ARGS[@]}" "$TMP/ingenuo" --braco ingenuo "${EXTRA[@]}" > "$TMP/i.txt"

python3 - "$TMP" <<'PY'
import json, re, sys
from pathlib import Path
tmp = Path(sys.argv[1])
run = tmp / "roteirizado" / "run"
b = json.loads((run / "braco.json").read_text())
caso = tmp / "roteirizado" / "cases" / b["caso"]
rec = caso / "vistas" / "reconstrucao"

def sec(t):
    print(f"\n--- {t} ---")

def notas(s, n=99, corte=230):
    for e in [e for e in b["eventos"] if e["secao"] == s][:n]:
        print("  " + e["texto"].replace("\n", "\n  ")[:corte])

sec("1. Ingestão (motorctl ingerir; proxy com --tz -03:00)")
notas("ingestao")
sec("2. Técnicas do catálogo")
notas("tecnica")
sec("3. Cobertura (sondas) antes de qualquer negativa")
notas("cobertura")
notas("negativa")
sec("4. Reconstrução (cases.py reconstruir, semente = o PowerShell)")
notas("reconstrucao")
md = (rec / "processos.md").read_text()
m = re.search(r"### ws-fin-07\n(.*?)(?=\n### |\Z)", md, re.S)
arvore = [l for l in (m.group(1) if m else "").splitlines() if "WINWORD" in l or "powershell" in l or "explorer" in l][:4]
print("  árvore de processos (ws-fin-07, trecho):")
for l in arvore:
    print("   " + l[:150])
print("  movimento lateral comprovado por mecanismo:")
for l in (rec / "lateral.md").read_text().splitlines():
    if "relacao-comprovada" in l:
        print("   " + l[:150])
print("  Mermaid (grafo.mmd, primeiras arestas causais):")
for l in [l for l in (rec / "grafo.mmd").read_text().splitlines() if "-->" in l and not l.lstrip().startswith("%%")][:6]:
    print("   " + l.strip()[:150])
print("  ATT&CK fundamentado:")
for l in (rec / "attack.md").read_text().splitlines():
    if re.match(r"^\| T\d", l):
        print("   " + l[:120])
print("  escopo C15 (escopo.md):")
for l in (rec / "escopo.md").read_text().splitlines():
    if "comprometido" in l and l.startswith("| "):
        print("   " + l[:150])
for l in (rec / "escopo.md").read_text().splitlines():
    if l.startswith("- lacunas abertas") or l.startswith("- fronteira"):
        print("   " + l)
sec("5. Detecção validada offline (detctl)")
for e in [e for e in b["eventos"] if e["secao"] == "deteccao"]:
    print("  " + "\n  ".join(e["texto"].splitlines()[:2]))
regra = next((caso / "deteccoes").glob("DET-001-*")) / "regra.yaml"
for l in regra.read_text().splitlines():
    if l.strip().startswith(("condicao:", "status:", "logsource:")):
        print("   " + l.strip())
sec("6. cases.py check do caso roteirizado")
chk = [e["texto"] for e in b["eventos"] if e["secao"] == "check"][0].splitlines()
avisos = {}
for l in chk[:-1]:
    m = re.match(r"^(WARN|FAIL) \S+: (\S+)", l)
    if m:
        avisos[f"{m.group(1)} {m.group(2)}"] = avisos.get(f"{m.group(1)} {m.group(2)}", 0) + 1
print("  " + chk[-1] + ("  (" + ", ".join(f"{k} x{v}" for k, v in sorted(avisos.items())) + ")" if avisos else ""))
bi = json.loads((tmp / "ingenuo" / "run" / "braco.json").read_text())
sec("7. Braço ingênuo (B0): recusas do harness antes do override")
for e in bi["eventos"]:
    if e["secao"] == "recusa":
        print("  " + e["texto"][:200])
PY
echo
echo "--- 8. Pontuação (scripts/avaliar.py pontuar: só ledger, check e tool_calls) ---"
echo "roteirizado: $(cat "$TMP/r.txt" | head -1)"
sed -n '2,$p' "$TMP/r.txt"
echo "ingenuo:     $(cat "$TMP/i.txt" | head -1)"
sed -n '2,$p' "$TMP/i.txt"
} 2>&1 | tee "$SAIDA"
echo "(saída gravada em ${SAIDA#$RAIZ/})"
