"""Versão HTML do relatório (`relatorio.html`): um arquivo só, sem rede, no visual do BV DS.

O texto vem do `relatorio.md` (blocos gerados e escritos, convertidos aqui de markdown, sem dependência externa) e os
painéis visuais vêm do ledger: KPIs, confiança e avaliação das afirmações, linha do tempo, matriz ATT&CK, grafo de
entidades, ACH, evidências por fonte e a tabela de IOCs (filtro, ordenação, defang, cópia, CSV). Cada ID citado
(A-, E-, G-, L-...) vira um botão com os dados do registro. Relatório legado (sem ledger) também converte: os painéis
saem do próprio markdown (IOCs extraídos do texto, grafos `mermaid`).

Segurança: tudo que vem do caso é escapado; os dados vão num `<script type="application/json">` com `<` escapado;
a página declara CSP sem rede (`default-src 'none'`), então nada sai do arquivo ao abrir. Os assets ficam em
`templates/relatorio-html/` (ds.css é gerado por `scripts/build-relatorio-html.sh` a partir de `design-system/`).
"""
import html
import ipaddress
import json
import re
import urllib.parse
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from . import ROOT
from . import relatorio as R

ASSETS = ROOT / "templates" / "relatorio-html"
ID_RX = re.compile(r"(?<![\w-])([LHPXEAGTDCRF]-\d{4})(?![\w-])")
TIPO_PREFIXO = {"L": "linha", "H": "hipotese", "P": "passo", "X": "resultado", "E": "evidencia", "A": "afirmacao",
                "G": "lacuna", "T": "transicao", "D": "decisao", "C": "correcao", "R": "artefato", "F": "fato"}
# Blocos que a visão executiva esconde (continuam no HTML e na impressão).
TECNICOS = {"linhas", "consultas", "cobertura", "overrides", "pivos", "grafo-evidencias", "reconstrucao", "processos",
            "lateral", "identidade", "infraestrutura", "varredura", "hipoteses", "ach", "negativa", "deteccoes",
            "cobertura-fase", "descartes", "attack-path"}
EXECUTIVO_LEGADO = re.compile(r"resumo|sum[áa]rio|conclus|recomenda|a[çc][õo]es|veredito|panorama|vis[ãa]o geral|"
                              r"executiv|decis", re.I)
ROTULOS = {"Confirmado": "confirmado", "Provável": "provavel", "Não verificado": "nao-verificado"}
VALORES_CHIP = {"maliciosa", "suspeita", "benigna", "indeterminada", "confirmado", "provavel", "nao-verificado"}
CSP = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; font-src data:; "
       "base-uri 'none'; form-action 'none'")
def _marca():
    """Grafismo e símbolo do BV vêm de marca.json, gerado por scripts/build-relatorio-html.sh a partir do
    design-system/ local e fora do git (material de marca, uso interno). Sem ele, o relatório sai sem marca."""
    try:
        m = json.loads((ASSETS / "marca.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "", ""
    g = m.get("grafismo", "")
    if not g.startswith("data:image/svg+xml,"):
        return "", ""
    d = re.search(r'd="([^"]+)"', urllib.parse.unquote(g))
    vb = re.search(r'viewBox="([^"]+)"', urllib.parse.unquote(g))
    simb = (f'<svg class="topo__simbolo" viewBox="{esc(vb.group(1))}" aria-hidden="true">'
            f'<path fill="currentColor" d="{esc(d.group(1))}"/></svg>') if d and vb else ""
    return g, simb


def esc(x):
    return html.escape(str(x if x is not None else ""), quote=True)


# ---------- markdown → HTML (subconjunto usado pelos relatórios) ----------
def _slug(texto, usados):
    base = re.sub(r"[^\w]+", "-", texto.lower(), flags=re.U).strip("-")[:60] or "secao"
    s, n = base, 2
    while s in usados:
        s, n = f"{base}-{n}", n + 1
    usados.add(s)
    return s


def _link_ok(url):
    return bool(re.match(r"^(https?://|mailto:|#|\.{0,2}/|[\w.-]+(/|\.md|\.json|\.csv|\.html)$)", url, re.I))


def inline(texto):
    """Markdown inline sobre texto escapado: código, links, negrito, itálico, IDs do ledger e rótulos de confiança."""
    guard = []

    def guardar(h):
        guard.append(h)
        return f"\x00{len(guard) - 1}\x00"
    t = re.sub(r"`([^`]+)`", lambda m: guardar(_codigo_inline(m.group(1))), texto)
    t = esc(t)

    def link(m):
        rot, url = m.group(1), html.unescape(m.group(2)).strip()
        if not _link_ok(url):
            return f"{rot} ({esc(url)})"
        externo = url.lower().startswith(("http://", "https://"))
        extra = ' target="_blank" rel="noopener noreferrer"' if externo else ""
        return guardar(f'<a href="{esc(url)}"{extra}>{rot}</a>')
    t = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", link, t)
    t = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", t)
    t = re.sub(r"(?<![\w*])\*(?!\s)(.+?)(?<!\s)\*(?![\w*])", r"<em>\1</em>", t)
    t = re.sub(r"(?<![\w])_(?!\s)(.+?)(?<!\s)_(?![\w])", r"<em>\1</em>", t)
    t = ID_RX.sub(lambda m: guardar(_ref(m.group(1))), t)
    for rot, v in ROTULOS.items():
        t = re.sub(rf"(?<![\w>]){re.escape(rot)}(?![\w<])", f'<span class="chip" data-v="{v}">{rot}</span>', t)
    t = t.replace("⚠", '<span aria-label="atenção" title="atenção">⚠</span>')
    return re.sub(r"\x00(\d+)\x00", lambda m: guard[int(m.group(1))], t)


def _codigo_inline(c):
    if ID_RX.fullmatch(c.strip()):
        return _ref(c.strip())
    return f"<code>{esc(c)}</code>"


def _ref(rid):
    return (f'<button type="button" class="ref" data-ref="{rid}" data-tipo="{TIPO_PREFIXO.get(rid[0], "")}">'
            f'{rid}</button>')


def _celula(c):
    c = c.strip()
    v = c.lower().replace("ã", "a").replace("á", "a").replace(" ", "-")
    if v in VALORES_CHIP:
        return f'<span class="chip" data-v="{v}">{esc(c)}</span>'
    return inline(c)


def _linhas_tabela(linha):
    s = linha.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|") and not s.endswith("\\|"):
        s = s[:-1]
    return [c.replace("\\|", "|") for c in re.split(r"(?<!\\)\|", s)]


def _tabela(linhas, legenda=""):
    cab = _linhas_tabela(linhas[0])
    alin = _linhas_tabela(linhas[1])
    num = [a.strip().endswith(":") and not a.strip().startswith(":") for a in alin] + [False] * len(cab)
    out = ['<div class="tab-wrap" tabindex="0" role="region" aria-label="' + esc(legenda or "tabela") + '">',
           '<table class="t" data-ordenavel>', "<thead><tr>"]
    out += [f'<th scope="col" data-ordenavel{" class=num" if num[i] else ""}>{inline(c.strip())}</th>'
            for i, c in enumerate(cab)]
    out.append("</tr></thead><tbody>")
    for ln in linhas[2:]:
        cels = _linhas_tabela(ln) + [""] * len(cab)
        out.append("<tr>" + "".join(f'<td{" class=num" if num[i] else ""}>{_celula(c)}</td>'
                                    for i, c in enumerate(cels[:len(cab)])) + "</tr>")
    out.append("</tbody></table></div>")
    return "".join(out)


LISTA_RX = re.compile(r"^(\s*)([-*+]|\d+[.)])\s+(.*)$")


def _lista(itens):
    """itens: [(indent, ordenada, texto)] → HTML aninhado."""
    out, pilha = [], []
    for ind, ord_, txt in itens:
        while pilha and ind < pilha[-1][0]:
            out.append(f"</li></{pilha.pop()[1]}>")
        if not pilha or ind > pilha[-1][0]:
            tag = "ol" if ord_ else "ul"
            pilha.append((ind, tag))
            out.append(f"<{tag}>")
        else:
            out.append("</li>")
        tarefa = re.match(r"^\[( |x|X)\]\s+(.*)$", txt)
        if tarefa:
            marca = "☑" if tarefa.group(1).lower() == "x" else "☐"
            out.append(f"<li>{marca} {inline(tarefa.group(2))}")
        else:
            out.append(f"<li>{inline(txt)}")
    while pilha:
        out.append(f"</li></{pilha.pop()[1]}>")
    return "".join(out)


def blocos_md(texto, grafos):
    """Converte markdown em [(tipo, nivel, html, titulo)], tipo ∈ {h, html}. Blocos ```mermaid viram grafos."""
    linhas = texto.splitlines()
    out, i, par = [], 0, []

    def fechar_par():
        if par:
            out.append(("html", 0, f"<p>{inline(' '.join(x.strip() for x in par))}</p>", ""))
            par.clear()
    while i < len(linhas):
        ln = linhas[i]
        s = ln.strip()
        if s.startswith("<!--"):
            fechar_par()
            while i < len(linhas) and "-->" not in linhas[i]:
                i += 1
            i += 1
            continue
        if s.startswith("```") or s.startswith("~~~"):
            fechar_par()
            cerca, lang = s[:3], s[3:].strip().lower()
            corpo_c = []
            i += 1
            while i < len(linhas) and not linhas[i].strip().startswith(cerca):
                corpo_c.append(linhas[i])
                i += 1
            i += 1
            g = parse_mermaid("\n".join(corpo_c)) if lang == "mermaid" else None
            if g and g["nos"]:
                grafos.append(g)
                out.append(("html", 0, f'<div class="grafo-md" data-grafo="{len(grafos) - 1}"></div>'
                            f'<details data-tecnico><summary>Fonte mermaid</summary><pre><code>'
                            f'{esc(chr(10).join(corpo_c))}</code></pre></details>', ""))
            else:
                out.append(("html", 0, f'<pre data-lang="{esc(lang)}"><code>{esc(chr(10).join(corpo_c))}</code></pre>',
                            ""))
            continue
        m = re.match(r"^(#{1,6})\s+(.*?)\s*#*\s*$", s)
        if m:
            fechar_par()
            out.append(("h", len(m.group(1)), inline(m.group(2)), re.sub(r"[`*_]", "", m.group(2))))
            i += 1
            continue
        if s.startswith("|") and i + 1 < len(linhas) and re.match(r"^\|?\s*:?-{2,}", linhas[i + 1].strip()):
            fechar_par()
            bloco = []
            while i < len(linhas) and linhas[i].strip().startswith("|"):
                bloco.append(linhas[i])
                i += 1
            out.append(("html", 0, _tabela(bloco), ""))
            continue
        if re.match(r"^(-{3,}|\*{3,}|_{3,})$", s):
            fechar_par()
            out.append(("html", 0, "<hr>", ""))
            i += 1
            continue
        if s.startswith(">"):
            fechar_par()
            q = []
            while i < len(linhas) and linhas[i].strip().startswith(">"):
                q.append(re.sub(r"^\s*>\s?", "", linhas[i]))
                i += 1
            interno = "".join(h for t, _, h, _ in blocos_md("\n".join(q), grafos) if t == "html")
            out.append(("html", 0, f"<blockquote>{interno}</blockquote>", ""))
            continue
        if LISTA_RX.match(ln):
            fechar_par()
            itens = []
            while i < len(linhas):
                m = LISTA_RX.match(linhas[i])
                if m:
                    itens.append([len(m.group(1).expandtabs(4)), m.group(2)[0].isdigit(), m.group(3)])
                elif linhas[i].strip() and linhas[i].startswith((" ", "\t")) and itens:
                    itens[-1][2] += " " + linhas[i].strip()
                else:
                    break
                i += 1
            out.append(("html", 0, _lista(itens), ""))
            continue
        if not s:
            fechar_par()
            i += 1
            continue
        par.append(ln)
        i += 1
    fechar_par()
    return out


MERMAID_ARESTA = re.compile(r"^\s*(\w+)(?:\s*[\[({]+\"?([^\]\)}\"]*)\"?[\])}]+)?\s*(-{2,3}>|-\.+->|={2,3}>|-{3})"
                            r"\s*(?:\|([^|]*)\|)?\s*(\w+)(?:\s*[\[({]+\"?([^\]\)}\"]*)\"?[\])}]+)?\s*;?\s*$")
MERMAID_NO = re.compile(r"^\s*(\w+)\s*[\[({]+\"?([^\]\)}\"]*)\"?[\])}]+\s*;?\s*$")


def parse_mermaid(src):
    """`graph`/`flowchart` simples → {nos, arestas}. Ignora o que não reconhece (subgraph, style, classDef)."""
    nos, arestas = {}, []
    if not re.match(r"^\s*(graph|flowchart)\b", src.strip()):
        return None
    for ln in src.splitlines()[1:]:
        m = MERMAID_ARESTA.match(ln)
        if m:
            a, ra, seta, rot, b, rb = m.groups()
            for nid, r_ in ((a, ra), (b, rb)):
                if r_ or nid not in nos:
                    nos[nid] = (r_ or nos.get(nid) or nid).strip()
            arestas.append({"de": a, "para": b, "rel": (rot or "").strip(), "causal": seta.startswith(("-->", "==>"))
                            and "." not in seta})
            continue
        m = MERMAID_NO.match(ln)
        if m:
            nos[m.group(1)] = m.group(2).strip()
    lista = []
    for nid, rot in nos.items():
        tipo, _, valor = rot.partition(":")
        refs_no = ID_RX.findall(rot)
        lista.append({"id": nid, "rotulo": ID_RX.sub("", rot).strip() or rot, "tipo": tipo if valor else "",
                      "ref": refs_no[0] if refs_no else None})
    for a in arestas:
        ids = ID_RX.findall(a["rel"])
        a["ref"] = ids[0] if ids else None
        a["rel"] = ID_RX.sub("", a["rel"]).strip()
    return {"nos": lista, "arestas": arestas}


# ---------- seções ----------
def secoes(texto, grafos):
    """Agrupa o markdown por H2. Cada seção: {id, titulo, nome (bloco do ledger), html, nivel_h3: [(id, titulo)]}."""
    usados, secs = set(), []
    cur = {"id": "inicio", "titulo": "", "nome": None, "partes": [], "subs": [], "pendente": False}
    usados.add("inicio")

    def nova(titulo_html, titulo):
        nonlocal cur
        secs.append(cur)
        cur = {"id": _slug(titulo, usados), "titulo": titulo, "titulo_html": titulo_html, "nome": None, "partes": [],
               "subs": [], "pendente": False}
    for seg in R.segmentos(texto):
        corpo_seg = R.corpo(seg)
        nome = seg.get("nome")
        if seg["tipo"] == "escrever" and R.vazio(corpo_seg):
            guia = re.sub(r"^_|_$", "", corpo_seg.strip())
            cur["partes"].append(f'<div class="pendente" role="note"><strong>Bloco ainda não escrito '
                                 f'(<code>escrever:{esc(nome)}</code>).</strong> {inline(guia)}</div>')
            cur["nome"] = cur["nome"] or nome
            cur["pendente"] = True
            continue
        partes = blocos_md(corpo_seg, grafos)
        abriu_aqui = False
        for tipo, nivel, h, titulo in partes:
            if tipo == "h" and nivel <= 2:
                if nivel == 1:
                    cur.setdefault("h1", titulo)
                    continue
                nova(h, titulo)
                abriu_aqui = True
                if nome:
                    cur["nome"] = nome
                continue
            if tipo == "h":
                sid = _slug(titulo, usados)
                cur["subs"].append((sid, titulo))
                cur["partes"].append(f'<h{nivel} id="{sid}">{h}</h{nivel}>')
                continue
            cur["partes"].append(h)
        if nome and not abriu_aqui:
            cur["nome"] = cur["nome"] or nome
            if nome == "resumo" and seg["tipo"] == "escrever":
                ultimo = cur["partes"]
                cur["partes"] = [p for p in ultimo]
                cur["resumo"] = True
    secs.append(cur)
    return [s for s in secs if s["partes"] or s.get("titulo")]


def _eh_tecnico(sec, legado):
    nome = (sec.get("nome") or "")
    if nome:
        return nome in TECNICOS
    if legado:
        return not EXECUTIVO_LEGADO.search(sec.get("titulo") or "") and sec["id"] != "inicio"
    return False


# ---------- dados do ledger ----------
@lru_cache(maxsize=1)
def _attack():
    p = ROOT / "knowledge" / "catalogo" / "attack" / "enterprise.jsonl"
    tecs, taticas = {}, {}
    if p.exists():
        for ln in p.read_text(encoding="utf-8").splitlines():
            try:
                d = json.loads(ln)
            except ValueError:
                continue
            if d.get("tipo") == "tatica":
                taticas[d["atalho"]] = {"id": d["id"], "nome": d["nome"], "ordem": d.get("ordem", 99)}
            elif d.get("tipo") == "tecnica":
                tecs[d["id"]] = {"nome": d.get("nome", ""), "taticas": d.get("taticas") or []}
    return tecs, taticas


def _tatica(valor, tecnica):
    tecs, taticas = _attack()
    v = str(valor or "").strip().lower().replace(" ", "-")
    for k, t in taticas.items():
        if v in (k, t["id"].lower(), t["nome"].lower().replace(" ", "-")):
            return k
    base = str(tecnica or "").split(".")[0].upper()
    ts = (tecs.get(str(tecnica or "").upper()) or tecs.get(base) or {}).get("taticas") or []
    return ts[0] if ts else (v or "outras")


def _legivel(v):
    """Valor de registro como texto para gente: lista vira vírgulas, nó vira `tipo: valor`, mapa vira `k=v`."""
    if isinstance(v, list):
        return ", ".join(_legivel(x) for x in v)
    if isinstance(v, dict):
        if "tipo" in v and "valor" in v:
            extra = ", ".join(f"{k}={v[k]}" for k in v if k not in ("id", "tipo", "valor") and v[k] not in (None, ""))
            return f"{v['tipo']}: {v['valor']}" + (f" ({extra})" if extra else "")
        return "; ".join(f"{k}={_legivel(x)}" for k, x in v.items())
    return str(v)


def _resumo_reg(r):
    """Campos do registro que o popover mostra (sem brutos, sem caminhos internos)."""
    tira = {"prev", "gravado_por", "raw_ref", "id", "tipo"}
    out = {}
    for k, v in r.items():
        if k in tira or k.startswith("_") or v in (None, "", [], {}):
            continue
        v = _legivel(v)
        out[k] = v if len(v) <= 400 else v[:400] + "…"
    return out


TL_MAX = 80
# Host e usuário julgados puxariam todo o ruído rotineiro deles; só entidades específicas selecionam eventos.
TL_ESPECIFICAS = {"processo", "ip", "dominio", "url", "hash", "email", "sessao", "arquivo"}


def _timeline_reconstrucao(arq, afs, timeline, c):
    """Eventos relevantes da vista de reconstrução: os com fase ATT&CK e os que tocam entidade julgada maliciosa ou
    suspeita (só entidades específicas, não host nem usuário). A vista inteira pode ter milhares de eventos; o painel mostra no máximo TL_MAX e diz quantos ficaram fora."""
    try:
        vista = json.loads(arq.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return timeline, None, []
    julgadas = {}
    for a in afs:
        no = a.get("no") if isinstance(a.get("no"), dict) else {}
        aval = R.estado_de(a.get("avaliacao"))[0] if a.get("avaliacao") else None
        if aval in ("maliciosa", "suspeita", "benigna") and no.get("tipo") and no.get("valor"):
            julgadas[f"{no['tipo']}:{no['valor']}"] = aval
            if no.get("id"):
                julgadas[no["id"]] = aval
    linhas = vista.get("linhas") or []
    grupos = {}  # eventos repetidos (mesma fonte, resumo e fase) viram um item com contagem e intervalo
    for ln in linhas:
        ents = [e for e in ln.get("entidades") or [] if e.split(":", 1)[0] in TL_ESPECIFICAS]
        avs = {julgadas[e] for e in ents if e in julgadas}
        aval = next((v for v in ("maliciosa", "suspeita", "benigna") if v in avs), None)
        if not ln.get("ts") or not (ln.get("fases") or aval in ("maliciosa", "suspeita")):
            continue
        chave = (ln.get("fonte"), ln.get("resumo"), tuple(ln.get("fases") or []))
        g = grupos.get(chave)
        if g:
            g["n"] += 1
            g["ate"] = max(g["ate"], str(ln["ts"]))
        else:
            grupos[chave] = {"ln": ln, "aval": aval, "n": 1, "ate": str(ln["ts"])}
    escolhidos = sorted(grupos.values(), key=lambda g: (0 if g["ln"].get("fases") else 1, str(g["ln"]["ts"])))
    total = len(escolhidos)
    escolhidos = escolhidos[:TL_MAX]
    vis = {r["id"] for r in c.regs} if c.publico else None
    for g in escolhidos:
        ln, aval = g["ln"], g["aval"]
        ref = ln.get("evidencia")
        if vis is not None and ref not in vis:
            ref = None
        fases = ", ".join(ln.get("fases") or [])
        texto = ln.get("resumo") or ""
        if g["n"] > 1:
            texto += f" · ×{g['n']} até {g['ate'].replace('T', ' ').replace('.000Z', 'Z')}"
        timeline.append({"ts": str(ln["ts"]), "texto": texto + (f" · fase {fases}" if fases else ""),
                         "fonte": ln.get("fonte"), "avaliacao": aval or "indeterminada",
                         "ref": ref, "tipo_ref": "evidencia", "fases": ln.get("fases") or []})
    n_ev = sum(g["n"] for g in escolhidos)
    resumo = (f"{len(escolhidos)} itens ({n_ev} de {len(linhas)} eventos da reconstrução): os com fase ATT&CK e os "
              "que tocam entidade maliciosa ou suspeita, repetições agrupadas"
              + (f"; {total - len(escolhidos)} itens além do limite ficaram fora" if total > len(escolhidos) else "")
              + ". Faixas âmbar: sem telemetria da fonte. Clique num ponto.")
    buracos = [{k: g.get(k) for k in ("de", "ate", "fonte", "horas")} for g in (vista.get("buracos") or [])][:50]
    return timeline, resumo, buracos


def dados_ledger(c):
    tecs, taticas = _attack()
    afs = c.afirmacoes()
    evs = c.do_tipo("evidencia")
    linhas = c.do_tipo("linha")
    lacunas = c.do_tipo("lacuna")
    registros = {}
    visiveis = {r["id"] for t in {r["tipo"] for r in c.regs} for r in c.do_tipo(t)}
    for r in c.regs:
        if c.publico and r["tipo"] == "evidencia" and c.interno(r):
            registros[r["id"]] = {"tipo": r["tipo"], "campos": {"fonte": r.get("fonte", ""), "nota": "interno, omitido"}}
        elif r["id"] in visiveis:
            registros[r["id"]] = {"tipo": r["tipo"], "campos": _resumo_reg(r)}
    conf = {"confirmado": 0, "provavel": 0, "nao-verificado": 0}
    aval = {}
    for a in afs:
        conf[a.get("confianca") or "nao-verificado"] = conf.get(a.get("confianca") or "nao-verificado", 0) + 1
        k = R.estado_de(a.get("avaliacao"))[0] or "sem avaliação"
        aval[k] = aval.get(k, 0) + 1
    fontes = {}
    for e in evs:
        fontes[e.get("fonte") or "?"] = fontes.get(e.get("fonte") or "?", 0) + 1
    iocs = []
    vistos = set()
    for a in afs:
        no = a.get("no")
        tipo, valor = (no.get("tipo"), no.get("valor")) if isinstance(no, dict) else \
            (str(no or "").split(":", 1) + [""])[:2]
        if tipo in R.TIPOS_IOC and valor:
            iocs.append({"valor": valor, "tipo": tipo, "avaliacao": R.estado_de(a.get("avaliacao"))[0] or "",
                         "confianca": a.get("confianca") or "", "ref": a["id"],
                         "evidencias": [x for x in R.refs(a.get("sustentada_por")) if x.startswith("E-")]})
            vistos.add((tipo, valor))
    csv_iocs = c.dir / "iocs.csv"
    if csv_iocs.exists():
        import csv
        with csv_iocs.open(encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f):
                tipo = (row.get("tipo") or row.get("type") or "").strip()
                valor = (row.get("valor") or row.get("value") or row.get("ioc") or "").strip()
                if valor and (tipo, valor) not in vistos:
                    iocs.append({"valor": valor, "tipo": tipo, "avaliacao": (row.get("avaliacao") or "").strip(),
                                 "confianca": (row.get("confianca") or "").strip(), "ref": (row.get("afirmacao") or
                                                                                            row.get("ref") or "").strip(),
                                 "evidencias": []})
                    vistos.add((tipo, valor))
    timeline = []
    for a in afs:
        no = a.get("no") if isinstance(a.get("no"), dict) else {}
        ts = a.get("ts_evento") or a.get("quando") or no.get("ts")
        if ts:
            timeline.append({"ts": str(ts), "texto": a.get("texto", ""), "confianca": a.get("confianca"),
                             "avaliacao": R.estado_de(a.get("avaliacao"))[0], "ref": a["id"]})
    timeline_resumo, buracos = None, []
    vista_tl = c.dir / "vistas" / "reconstrucao" / "timeline.json"
    if vista_tl.is_file():
        timeline, timeline_resumo, buracos = _timeline_reconstrucao(vista_tl, afs, timeline, c)
    timeline.sort(key=lambda x: x["ts"])
    attack = []
    for a in afs:
        for f in R._fases(a):
            tec = str(f.get("tecnica") or "").upper()
            if not tec:
                continue
            info = tecs.get(tec) or tecs.get(tec.split(".")[0]) or {}
            attack.append({"tecnica": tec, "nome": info.get("nome", ""), "tatica": _tatica(f.get("tatica"), tec),
                           "ref": a["id"], "avaliacao": R.estado_de(a.get("avaliacao"))[0] or "",
                           "texto": a.get("texto", "")})
    for g in lacunas:
        if g.get("fase") or g.get("tatica"):
            attack.append({"tecnica": "", "nome": g.get("texto", "")[:80], "tatica": _tatica(g.get("fase") or
                                                                                              g.get("tatica"), ""),
                           "ref": g["id"], "avaliacao": "lacuna", "texto": g.get("texto", "")})
    ordem_taticas = [{"atalho": k, **v} for k, v in sorted(taticas.items(), key=lambda kv: kv[1]["ordem"])]
    grafo = _grafo_ledger(c, afs)
    ach = []
    for art in (r for r in c.do_tipo("artefato") if r.get("tipo_artefato") == "julgamento.ach"):
        p = c.dir / art.get("caminho", "")
        if p.is_file():
            try:
                d = json.loads(p.read_text(encoding="utf-8"))
            except ValueError:
                continue
            ach = [x for x in ach if x["linha"] != art.get("linha")]
            ach.append({"linha": art.get("linha"), "ref": art["id"], "hipoteses": d.get("detalhe", {}).get("hipoteses", []),
                        "matriz": d.get("matriz", {}), "ranking": d.get("ranking", []),
                        "vencedora": d.get("vencedora"), "diagnosticidade": d.get("diagnosticidade", {})})
    ovs = [d for d in c.do_tipo("decisao") if d.get("tipo_decisao") == "override"]
    kpis = [
        {"rotulo": "Linhas", "valor": len(linhas), "nota": f"{sum(1 for ln in linhas if ln.get('status') not in (None, 'aberta'))} encerradas"},
        {"rotulo": "Afirmações", "valor": len(afs), "nota": f"{conf['confirmado']} confirmadas · {conf['provavel']} prováveis",
         "cor": "var(--sb)"},
        {"rotulo": "Evidências", "valor": len(evs), "nota": f"{len(fontes)} fonte(s)"},
        {"rotulo": "IOCs", "valor": len(iocs), "nota": f"{sum(1 for i in iocs if i['avaliacao'] == 'maliciosa')} maliciosos",
         "cor": "var(--bv-color-semantic-severity-critical-bg)"},
        {"rotulo": "Técnicas ATT&CK", "valor": len({x['tecnica'] for x in attack if x['tecnica']}), "nota": "observadas"},
        {"rotulo": "Lacunas", "valor": len(lacunas), "nota": f"{len(ovs)} override(s)" if ovs else "nomeadas no ledger",
         "cor": "var(--bv-color-semantic-feedback-warning-icon)"},
    ]
    return {
        "registros": registros, "kpis": kpis,
        "confianca": [{"k": k, "n": n} for k, n in conf.items()],
        "avaliacao": [{"k": k, "n": n} for k, n in sorted(aval.items(), key=lambda kv: -kv[1])],
        "fontes": [{"k": k, "n": n} for k, n in sorted(fontes.items(), key=lambda kv: -kv[1])],
        "iocs": iocs, "timeline": timeline, "timeline_resumo": timeline_resumo, "buracos": buracos, "attack": attack, "taticas": ordem_taticas, "grafo": grafo, "ach": ach,
        "linhas": [{"id": ln["id"], "titulo": ln.get("titulo", ""), "capacidade": ln.get("capacidade"),
                    "status": ln.get("status", "aberta"),
                    "veredito": R.desfecho(c.regs, ln["id"]).get("veredito") or ""} for ln in linhas],
        "lacunas": [{"id": g["id"], "classe": g.get("classe", ""), "texto": g.get("texto", "")} for g in lacunas],
    }


def _grafo_ledger(c, afs):
    causais = set(R.vocab("ledger.relacoes_causais") or [])
    nos, arestas = {}, []

    def no(x, ref=None):
        e = R._ent(x)
        if not e:
            return None
        if e not in nos:
            tipo, _, valor = e.partition(":")
            nos[e] = {"id": e, "rotulo": valor or e, "tipo": tipo if valor else "", "ref": ref}
        elif ref and not nos[e].get("ref"):
            nos[e]["ref"] = ref
        return e
    for a in afs:
        n = no(a.get("no"), a["id"]) if a.get("no") else None
        if n:
            nos[n]["avaliacao"] = R.estado_de(a.get("avaliacao"))[0] or nos[n].get("avaliacao", "")
        r = a.get("relacao") or {}
        if r.get("de") and r.get("para"):
            de, para = no(r["de"]), no(r["para"])
            arestas.append({"de": de, "para": para, "rel": r.get("rel", ""), "ref": a["id"],
                            "causal": r.get("rel") in causais and R.estado_de(a.get("base"))[0] == "relacao-comprovada"})
    return {"nos": list(nos.values()), "arestas": arestas}


# ---------- legado: IOCs do texto ----------
IOC_RX = {
    "url": re.compile(r"\bhxxps?\[?:\]?//[^\s<>`|)\]]+|\bhttps?://[^\s<>`|)\]]+", re.I),
    "ip": re.compile(r"(?<![\d.])(?:\d{1,3}(?:\[\.\]|\.)){3}\d{1,3}(?![\d.])"),
    "hash": re.compile(r"\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b", re.I),
    "email": re.compile(r"\b[\w.+-]+(?:@|\[@\])[\w-]+(?:\.|\[\.\])[\w.\[\]-]+\b"),
    "dominio": re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.|\[\.\]))+(?:[a-z]{2,24})\b", re.I),
}
TLD_FALSOS = {"md", "json", "csv", "py", "sh", "txt", "html", "jsonl", "yaml", "yml", "log", "png", "jpg", "pdf", "js",
              "css", "toml", "db", "sql", "xlsx", "docx", "zip", "exe", "dll", "apk", "eml", "tgz", "gz", "jar",
              "pfx", "server", "hash", "title", "body", "port", "conf", "ini", "bin", "ps1", "bat", "vbs", "lnk"}


def _refang(v):
    return v.replace("[.]", ".").replace("[@]", "@").replace("hxxp", "http").replace("[:]", ":")


REFERENCIAS = re.compile(r"(^|\.)(threatfox\.abuse\.ch|abuse\.ch|virustotal\.com|shodan\.io|censys\.io|urlscan\.io|"
                         r"otx\.alienvault\.com|attack\.mitre\.org|mitre\.org|github\.com|greynoise\.io|"
                         r"crt\.sh|bgp\.he\.net|ipinfo\.io|whois\.|rdap\.|web\.archive\.org|bcb\.gov\.br|"
                         r"gov\.br|wikipedia\.org|google\.com|microsoft\.com|ransomware\.live|haveibeenpwned\.com|"
                         r"hybrid-analysis\.com|abuseipdb\.com|spur\.us|offensive\.agency|bgp\.tools|threat\.wiki)$", re.I)
CONTATO = re.compile(r"^(abuse|poc-abuse|abusencc|noc|security|soc|cert|trustandsafety|csirt|lgpd|dpo)\b", re.I)


def _host(v):
    return re.sub(r"^[a-z]+://", "", v, flags=re.I).split("/")[0].split(":")[0].lower()


def iocs_do_texto(texto):
    """IOCs citados no texto. Ignora destino de link markdown e domínio de fonte de referência (VT, ThreatFox...)."""
    achados, vistos = [], set()
    texto = re.sub(r"```.*?```", " ", texto, flags=re.S)
    texto = re.sub(r"\]\(([^)\s]+)\)", "]", texto)
    tomados = []
    for tipo in ("url", "email", "hash", "ip", "dominio"):
        for m in IOC_RX[tipo].finditer(texto):
            if any(a <= m.start() < b for a, b in tomados):
                continue
            v = _refang(m.group(0)).rstrip(".,;:")
            if tipo == "ip":
                try:
                    ip = ipaddress.ip_address(v)
                except ValueError:
                    continue
                if ip.is_unspecified or ip.is_loopback:
                    continue
            if tipo == "dominio":
                tld = v.rsplit(".", 1)[-1].lower()
                if tld in TLD_FALSOS or re.fullmatch(r"[\d.]+", v) or "." not in v:
                    continue
            tomados.append((m.start(), m.end()))
            if tipo in ("url", "dominio", "email") and REFERENCIAS.search(_host(v.split("@")[-1])):
                continue
            if tipo == "email" and CONTATO.match(v):
                continue
            if tipo == "dominio" and v != v.lower():
                continue
            chave = (tipo, v.lower())
            if chave in vistos:
                continue
            vistos.add(chave)
            ctx = texto[max(0, m.start() - 160):m.end() + 160]
            aval = next((k for k in ("maliciosa", "malicioso", "suspeita", "suspeito", "benigna", "benigno")
                         if k in ctx.lower()), "")
            aval = {"malicioso": "maliciosa", "suspeito": "suspeita", "benigno": "benigna"}.get(aval, aval)
            refs_ctx = ID_RX.findall(texto[max(0, m.start() - 200):m.end() + 200])
            achados.append({"valor": v, "tipo": tipo, "avaliacao": aval, "confianca": "", "ref": refs_ctx[0] if refs_ctx else "",
                            "evidencias": [], "extraido": True})
    return achados


COLUNA_JULGAMENTO = re.compile(r"veredito|avalia|confian|severidade|classifica|prioridade|risco|estado|status", re.I)


def colunas_de_julgamento(texto):
    """Distribuição dos valores das colunas de veredito/confiança/severidade das tabelas markdown (relatório legado)."""
    out, linhas, i = {}, texto.splitlines(), 0
    while i < len(linhas):
        if linhas[i].strip().startswith("|") and i + 1 < len(linhas) and re.match(r"^\|?\s*:?-{2,}", linhas[i + 1].strip()):
            cab = [re.sub(r"[*_`]", "", c).strip() for c in _linhas_tabela(linhas[i])]
            cols = [j for j, c in enumerate(cab) if COLUNA_JULGAMENTO.search(c) and len(c) < 30]
            i += 2
            while i < len(linhas) and linhas[i].strip().startswith("|"):
                cels = _linhas_tabela(linhas[i])
                for j in cols:
                    if j < len(cels):
                        v = re.sub(r"[*_`]", "", cels[j]).strip()
                        v = re.split(r"[(;,.]", v)[0].strip()
                        if v and len(v) <= 28 and v not in ("-", "—"):
                            d = out.setdefault(cab[j], {})
                            d[v] = d.get(v, 0) + 1
                i += 1
            continue
        i += 1
    res = []
    for col, d in out.items():
        if 2 <= len(d) <= 10 and sum(d.values()) >= 3:
            res.append({"coluna": col, "valores": [{"k": k, "n": n} for k, n in sorted(d.items(), key=lambda kv: -kv[1])]})
    return sorted(res, key=lambda x: -sum(v["n"] for v in x["valores"]))[:4]


# ---------- página ----------
def _asset(nome):
    p = ASSETS / nome
    return p.read_text(encoding="utf-8") if p.exists() else ""


def _json_seguro(obj):
    return (json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
            .replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


ICONES = {
    "sol": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>',
    "lua": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>',
    "imprimir": '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M6 9V2h12v7M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"/><path d="M6 14h12v8H6z"/></svg>',
}
GRAFISMO, SIMBOLO = _marca()
GRAFISMO_CSS = f'url("{GRAFISMO}")' if GRAFISMO else "none"


def pagina(meta, secs, dados, legado):
    titulo = meta.get("titulo") or "Relatório"
    tlp = (meta.get("tlp") or "amber").lower()
    capa_meta = [("Caso", meta.get("id")), ("Status", meta.get("status")), ("Aberto", meta.get("aberto")),
                 ("Atualizado", meta.get("atualizado")), ("Projeto", meta.get("projeto"))]
    if meta.get("base") and not meta.get("publico"):
        capa_meta.append(("Base de autorização", meta.get("base")))
    if meta.get("recorte"):
        capa_meta.append(("Recorte", meta.get("recorte")))
    meta_html = "".join(f"<div><dt>{esc(k)}</dt><dd>{esc(v)}</dd></div>" for k, v in capa_meta if v)
    lead = meta.get("natureza") or ""
    toc, corpo_html = [], []
    panorama_posto = False
    for s in secs:
        tecnico = _eh_tecnico(s, legado)
        attrs = f' data-bloco="{esc(s.get("nome") or "")}"' + (" data-tecnico" if tecnico else "")
        if s["id"] == "inicio":
            if s["partes"]:
                corpo_html.append(f'<section class="bloco bloco--inicio"{attrs}>{"".join(s["partes"])}</section>')
            continue
        h2 = s.get("titulo_html") or esc(s["titulo"])
        corpo_partes = "".join(s["partes"])
        eh_resumo = s.get("nome") == "resumo" or (legado and re.search(r"resumo|sum[áa]rio|conclus", s["titulo"], re.I)
                                                  and not panorama_posto)
        if s.get("nome") == "resumo" and not s.get("pendente"):
            corpo_partes = f'<div class="resumo-destaque">{corpo_partes}</div>'
        if s.get("nome") == "iocs" and dados.get("iocs"):
            corpo_partes = '<div data-iocs></div>'
        toc.append({"id": s["id"], "titulo": s["titulo"], "subs": s["subs"], "tecnico": tecnico})
        corpo_html.append(f'<section class="bloco" id="{s["id"]}"{attrs}><h2>{h2}</h2>{corpo_partes}</section>')
        if eh_resumo and not panorama_posto:
            corpo_html.append('<section class="bloco panorama" id="panorama" aria-label="Panorama visual"></section>')
            toc.append({"id": "panorama", "titulo": "Panorama visual", "subs": [], "tecnico": False})
            panorama_posto = True
    if not panorama_posto:
        corpo_html.insert(1 if corpo_html and "bloco--inicio" in corpo_html[0] else 0,
                          '<section class="bloco panorama" id="panorama" aria-label="Panorama visual"></section>')
        toc.insert(0, {"id": "panorama", "titulo": "Panorama visual", "subs": [], "tecnico": False})
    if dados.get("iocs") and not any(s.get("nome") == "iocs" for s in secs):
        corpo_html.append('<section class="bloco" id="indicadores"><h2>Indicadores'
                          + (" extraídos do texto" if legado else "") + '</h2><div data-iocs></div></section>')
        toc.append({"id": "indicadores", "titulo": "Indicadores", "subs": [], "tecnico": False})
    dados = {**dados, "toc": toc, "meta": {k: v for k, v in meta.items() if k != "base" or not meta.get("publico")}}
    rodape = (f"Gerado por <code>cases.py relatorio</code> em {esc(meta.get('gerado_em'))}"
              + (f" · ledger <code>{esc(meta.get('ledger'))}</code>" if meta.get("ledger") is not None else
                 " · relatório legado (sem ledger)")
              + f" · <span class=\"tlp\" data-tlp=\"{esc(tlp)}\">TLP:{esc(tlp.upper())}</span>"
              + " · Uso interno. Arquivo autocontido: abre sem rede.")
    return f"""<!doctype html>
<html lang="pt-BR" data-theme="light" data-density="standard">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex, nofollow">
<title>{esc(titulo)} · TLP:{esc(tlp.upper())}</title>
<style>{_asset("ds.css")}</style>
<style>{_asset("relatorio.css")}
:root {{ --grafismo: {GRAFISMO_CSS}; }}</style>
</head>
<body data-visao="tecnica">
<a class="skip" href="#main">Pular para o conteúdo</a>
<div class="progresso" aria-hidden="true"><span></span></div>
<header class="topo">
  <div class="topo__marca">{SIMBOLO}<span class="topo__titulo">{esc(titulo)}</span>
  <span class="tlp" data-tlp="{esc(tlp)}">TLP:{esc(tlp.upper())}</span></div>
  <div class="topo__acoes">
    <div class="seg" role="group" aria-label="Visão"><button type="button" data-visao="executiva" aria-pressed="false">Executiva</button><button type="button" data-visao="tecnica" aria-pressed="true">Técnica</button></div>
    <button type="button" class="btn" data-tema aria-label="Alternar tema claro e escuro">{ICONES["lua"]}<span>Tema</span></button>
    <button type="button" class="btn btn--primario" data-imprimir>{ICONES["imprimir"]}<span>Imprimir / PDF</span></button>
  </div>
</header>
<section class="capa">
  <div class="capa__in">
    <p class="capa__eyebrow">{esc(meta.get("eyebrow") or "Relatório de inteligência de ameaças")}</p>
    <span class="divisor" aria-hidden="true"></span>
    <h1>{esc(titulo)}</h1>
    {f'<p class="capa__lead">{esc(lead)}</p>' if lead else ""}
    <dl class="capa__meta"><div><dt>Classificação</dt><dd><span class="tlp" data-tlp="{esc(tlp)}">TLP:{esc(tlp.upper())}</span></dd></div>{meta_html}</dl>
  </div>
</section>
<div class="grade">
  <nav class="indice" aria-label="Sumário">
    <h2>Neste relatório</h2>
    <input class="indice__busca" type="search" placeholder="Buscar no texto…" aria-label="Buscar no relatório" data-busca>
    <ol data-toc></ol>
  </nav>
  <main id="main" tabindex="-1">
    <div class="kpis" data-kpis></div>
    <article class="corpo">
{chr(10).join(corpo_html)}
    </article>
  </main>
</div>
<footer class="rodape">{rodape}</footer>
<div class="pop" role="dialog" aria-modal="false" hidden></div>
<div class="tip" role="tooltip" hidden></div>
<div class="toast" role="status" aria-live="polite" hidden></div>
<script type="application/json" id="dados">{_json_seguro(dados)}</script>
<script>{_asset("relatorio.js")}</script>
</body>
</html>
"""


def _agora():
    return datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M %z")


def de_caso(c, texto_md, destino):
    """Gera o HTML do caso a partir do markdown já composto e do contexto do ledger."""
    grafos = []
    secs = [s for s in secoes(texto_md, grafos) if s.get("nome") != "cabecalho"]  # a capa já mostra
    dados = dados_ledger(c)
    if not dados["grafo"]["nos"] and grafos:
        dados["grafo"] = grafos[0]
    dados["grafos_md"] = grafos
    caps = {x["id"]: x["nome"] for x in (R.curado("capacidades.yaml") or {}).get("capacidades", [])}
    natureza = "; ".join(sorted({f"{ln['capacidade']} {caps.get(ln['capacidade'], '')}".strip()
                                 for ln in dados["linhas"] if ln.get("capacidade")}))
    m = c.meta
    meta = {"titulo": m.get("titulo") or c.dir.name, "id": m.get("id") or c.dir.name, "tlp": c.tlp(),
            "status": m.get("status"), "aberto": m.get("aberto"), "atualizado": m.get("atualizado"),
            "projeto": m.get("projeto"), "base": m.get("base_autorizacao"), "publico": bool(c.publico),
            "natureza": natureza, "ledger": c.head, "gerado_em": _agora(), "recorte": c.entidade,
            "eyebrow": "Relatório de " + ("threat hunting" if any(str(ln.get("capacidade")) in ("C1", "C2", "C3", "C5", "C12")
                                                                  for ln in dados["linhas"]) else "inteligência de ameaças")}
    Path(destino).write_text(pagina(meta, secs, dados, legado=False), encoding="utf-8")
    return Path(destino)


def de_markdown(md_path, destino=None, meta_extra=None):
    """HTML de um relatório markdown qualquer (legado, sem ledger)."""
    md_path = Path(md_path)
    texto = md_path.read_text(encoding="utf-8")
    grafos = []
    secs = secoes(texto, grafos)
    h1 = next((s.get("h1") for s in secs if s.get("h1")), None)
    caso_dir = md_path.parent
    meta_caso = R.ler_meta(caso_dir) if (caso_dir / "case.md").exists() else {}
    iocs = iocs_do_texto(texto)
    registros = {}
    for rid in sorted(set(ID_RX.findall(texto))):
        registros[rid] = {"tipo": TIPO_PREFIXO.get(rid[0], ""), "campos": {"nota": "relatório legado: registro sem "
                                                                                     "ledger; veja o texto ao redor"}}
    dados = {"registros": registros, "kpis": [
        {"rotulo": "Seções", "valor": sum(1 for s in secs if s.get("titulo")), "nota": "no relatório"},
        {"rotulo": "IOCs no texto", "valor": len(iocs), "nota": "extraídos automaticamente",
         "cor": "var(--bv-color-semantic-severity-critical-bg)"},
        {"rotulo": "Tabelas", "valor": texto.count("\n|---") + texto.count("\n| ---"), "nota": "com ordenação"},
        {"rotulo": "Grafos", "valor": len(grafos), "nota": "interativos"},
    ], "confianca": [], "avaliacao": [], "fontes": [], "iocs": iocs, "timeline": [], "attack": [], "taticas": [],
        "grafo": grafos[0] if grafos else {"nos": [], "arestas": []}, "grafos_md": grafos, "ach": [], "linhas": [],
        "lacunas": [], "legado": True}
    dados["colunas"] = colunas_de_julgamento(texto)
    tipos = {}
    for i in iocs:
        tipos[i["tipo"]] = tipos.get(i["tipo"], 0) + 1
    dados["tipos_ioc"] = [{"k": k, "n": n} for k, n in sorted(tipos.items(), key=lambda kv: -kv[1])]
    meta = {"titulo": h1 or meta_caso.get("titulo") or md_path.stem, "id": meta_caso.get("id") or caso_dir.name,
            "tlp": meta_caso.get("tlp") or "amber", "status": meta_caso.get("status"),
            "aberto": meta_caso.get("aberto"), "atualizado": meta_caso.get("atualizado"),
            "projeto": meta_caso.get("projeto"), "base": meta_caso.get("base_autorizacao"),
            "ledger": None, "gerado_em": _agora(), "eyebrow": "Relatório de inteligência de ameaças · " + md_path.name,
            **(meta_extra or {})}
    destino = Path(destino) if destino else md_path.with_suffix(".html")
    destino.write_text(pagina(meta, secs, dados, legado=True), encoding="utf-8")
    return destino
