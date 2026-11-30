#!/usr/bin/env bash
# Empacota os tokens e as fontes OFL do BV DS (design-system/) em templates/relatorio-html/ds.css e extrai o
# grafismo da marca para templates/relatorio-html/marca.json; o `cases.py relatorio` embute os dois no
# relatorio.html. Ambos são material de marca (uso interno) e ficam fora do git. Rode depois de atualizar o design system. Sem rede.
set -euo pipefail
cd "$(dirname "$0")/.."
DS=design-system
ESBUILD="$DS/node_modules/.bin/esbuild"
[ -x "$ESBUILD" ] || { echo "esbuild não encontrado em $ESBUILD (rode npm ci em $DS)" >&2; exit 2; }
"$ESBUILD" templates/relatorio-html/src/ds-entry.css --bundle --minify --log-level=warning \
  --loader:.woff2=dataurl --loader:.svg=dataurl --outfile=templates/relatorio-html/ds.css
python3 - <<'PY'
import hashlib, pathlib
p = pathlib.Path("templates/relatorio-html/ds.css")
t = p.read_text(encoding="utf-8")
assert "http://" not in t.replace("http://www.w3.org", "") and "https://" not in t, "ds.css com URL externa"
print(f"ds.css: {len(t)//1024} KB, sha256 {hashlib.sha256(t.encode()).hexdigest()[:12]}")
import json, re
ponte = pathlib.Path("design-system/css/components/brand-bridge.generated.css").read_text(encoding="utf-8")
m = re.search(r'--bv-brand-mask-accent:\s*url\("(data:image/svg\+xml,[^"]+)"\)', ponte)
assert m, "grafismo (--bv-brand-mask-accent) não encontrado no brand-bridge"
pathlib.Path("templates/relatorio-html/marca.json").write_text(json.dumps({"grafismo": m.group(1)}), encoding="utf-8")
print("marca.json: grafismo extraído do brand-bridge")
PY
