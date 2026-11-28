"""`kb build` / `kb diff` / `kb fetch` (ADR 0009; spec §10; NF-04).

- `build` é offline e determinístico: mesma origem → mesmos bytes → mesmo sha256 no `manifest.json`.
  Lê só fontes locais (`origem_local` de `fontes.yaml`, em `vendor/` ou `knowledge/cache/`, ou `--origem`).
- `diff` compara o que está em disco com o manifesto e, se houver origem, com um rebuild em diretório temporário.
- `fetch` é a única etapa com rede: sem `--sim` só imprime o que baixaria.

Um arquivo por fonte (GPL e ELv2 nunca juntos); todo registro leva `fonte, url, versao, licenca`.
"""
import hashlib
import json
import re
import shutil
import tempfile
from collections import Counter
from pathlib import Path

from .. import ROOT
from . import catalogo_dir, fontes, manifest

DESC_MAX = 400
ANALITICA_MAX = 280


def _sha(caminho):
    h = hashlib.sha256()
    with open(caminho, "rb") as f:
        for bloco in iter(lambda: f.read(1 << 20), b""):
            h.update(bloco)
    return h.hexdigest()


def _dump(reg):
    return json.dumps(reg, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def curto(texto, limite=DESC_MAX):
    """Primeiro parágrafo, sem citações nem markup, cortado em palavra."""
    if not texto:
        return ""
    t = re.sub(r"\(Citation:[^)]*\)", "", texto)
    t = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", t)
    t = re.sub(r"</?code>", "`", t)
    t = re.sub(r"<[^>]+>", "", t)
    t = t.strip().split("\n\n")[0]
    t = re.sub(r"\s+", " ", t).strip()
    if len(t) > limite:
        t = t[:limite].rsplit(" ", 1)[0].rstrip(",;:") + "…"
    return t


# ---------- compiladores ----------
def _ext(o):
    for r in o.get("external_references", []):
        if r.get("source_name") in ("mitre-attack", "mitre-mobile-attack") and r.get("external_id"):
            return r["external_id"], r.get("url")
    return None, None


def compilar_attack(origem, fonte):
    """STIX 2.x do ATT&CK (mitre/cti) → técnicas, táticas, grupos, software e campanhas."""
    bundle = json.loads(Path(origem).read_text(encoding="utf-8"))
    objs = bundle["objects"]
    por_id = {o["id"]: o for o in objs}
    descartes = Counter()
    rel = [o for o in objs if o.get("type") == "relationship"]

    def rels(tipo):
        return [r for r in rel if r.get("relationship_type") == tipo and not r.get("revoked")]

    revog, sub_de, usa, detecta = {}, {}, {}, {}
    for r in rels("revoked-by"):
        s, t = _ext(por_id.get(r["source_ref"], {}))[0], _ext(por_id.get(r["target_ref"], {}))[0]
        if s and t:
            revog.setdefault(s, set()).add(t)
    for r in rels("subtechnique-of"):
        s, t = _ext(por_id.get(r["source_ref"], {}))[0], _ext(por_id.get(r["target_ref"], {}))[0]
        if s and t:
            sub_de[s] = t
    for r in rels("uses"):
        alvo = por_id.get(r["target_ref"], {})
        if alvo.get("type") == "attack-pattern" and not alvo.get("revoked"):
            s, t = _ext(por_id.get(r["source_ref"], {}))[0], _ext(alvo)[0]
            if s and t:
                usa.setdefault(s, set()).add(t)
    for r in rels("detects"):
        det, alvo = por_id.get(r["source_ref"], {}), por_id.get(r["target_ref"], {})
        t = _ext(alvo)[0]
        if t and det.get("type") == "x-mitre-detection-strategy":
            detecta.setdefault(t, []).append(det)

    def componente(dc_ref):
        dc = por_id.get(dc_ref, {})
        i = _ext(dc)[0]
        return {"id": i, "nome": dc.get("name")} if i else None

    ordem_taticas = []
    for o in objs:
        if o.get("type") == "x-mitre-matrix":
            ordem_taticas += o.get("tactic_refs", [])

    out = []
    for o in objs:
        tipo = o.get("type")
        i, url = _ext(o)
        if tipo in ("relationship", "marking-definition", "identity", "x-mitre-matrix", "x-mitre-collection",
                    "x-mitre-analytic", "x-mitre-detection-strategy", "x-mitre-data-component", "x-mitre-data-source"):
            continue  # incorporados às técnicas (detecção, fontes de dados) ou estruturais
        if not i:
            descartes["sem-id-attack"] += 1
            continue
        base = {"id": i, "nome": o.get("name"), "url": url, "modificado": o.get("modified", "")[:10]}
        if tipo == "x-mitre-tactic":
            out.append({**base, "tipo": "tatica", "atalho": o.get("x_mitre_shortname"),
                        "descricao": curto(o.get("description")),
                        "ordem": ordem_taticas.index(o["id"]) + 1 if o["id"] in ordem_taticas else None})
        elif tipo == "attack-pattern":
            det = []
            fontes_dados = {}
            for d in sorted(detecta.get(i, []), key=lambda x: _ext(x)[0] or ""):
                analiticas = []
                for a_ref in d.get("x_mitre_analytic_refs", []):
                    a = por_id.get(a_ref)
                    if not a:
                        descartes["analitica-ausente"] += 1
                        continue
                    logs = sorted({f"{ls.get('name')}: {ls.get('channel')}" for ls in a.get(
                        "x_mitre_log_source_references", [])})
                    for ls in a.get("x_mitre_log_source_references", []):
                        c = componente(ls.get("x_mitre_data_component_ref"))
                        if c:
                            fontes_dados[c["id"]] = c
                    analiticas.append({"id": _ext(a)[0], "plataformas": sorted(a.get("x_mitre_platforms", [])),
                                       "descricao": curto(a.get("description"), ANALITICA_MAX), "logs": logs[:8]})
                det.append({"id": _ext(d)[0], "nome": d.get("name"),
                            "analiticas": sorted(analiticas, key=lambda x: x["id"] or "")})
            legado = o.get("x_mitre_detection")
            for ds in o.get("x_mitre_data_sources", []) or []:
                fontes_dados[ds] = {"id": None, "nome": ds}
            out.append({**base, "tipo": "tecnica",
                        "taticas": sorted({k["phase_name"] for k in o.get("kill_chain_phases", [])
                                           if k.get("kill_chain_name", "").startswith("mitre")}),
                        "plataformas": sorted(o.get("x_mitre_platforms", [])),
                        "descricao": curto(o.get("description")),
                        "subtecnica_de": sub_de.get(i),
                        "revogada": bool(o.get("revoked")),
                        "revogada_por": sorted(revog.get(i, [])),
                        "ambigua": len(revog.get(i, [])) > 1,
                        "obsoleta": bool(o.get("x_mitre_deprecated")),
                        "deteccao": det,
                        "deteccao_texto": curto(legado) if legado else None,
                        "fontes_dados": sorted(fontes_dados.values(), key=lambda c: (c["id"] or "", c["nome"]))})
        elif tipo in ("intrusion-set", "malware", "tool", "campaign"):
            nomes = {"intrusion-set": "grupo", "malware": "software", "tool": "software", "campaign": "campanha"}
            refs = sorted({(r.get("source_name"), r.get("url")) for r in o.get("external_references", [])
                           if r.get("url") and r.get("source_name") not in ("mitre-attack", "mitre-mobile-attack")})
            out.append({**base, "tipo": nomes[tipo], "subtipo": tipo,
                        "aliases": sorted(set(o.get("aliases") or o.get("x_mitre_aliases") or []) - {o.get("name")}),
                        "descricao": curto(o.get("description")),
                        "plataformas": sorted(o.get("x_mitre_platforms", []) or []),
                        "revogada": bool(o.get("revoked")), "obsoleta": bool(o.get("x_mitre_deprecated")),
                        "usa": sorted(usa.get(i, [])),
                        "referencias": [{"nome": n, "url": u} for n, u in refs[:20]],
                        "primeiro_visto": (o.get("first_seen") or "")[:10] or None,
                        "ultimo_visto": (o.get("last_seen") or "")[:10] or None})
        else:
            descartes[f"nao-compilado:{tipo}"] += 1
    modificado = max((o.get("modified", "") for o in objs), default="")[:10]
    aviso = next((o["definition"]["statement"] for o in objs if o.get("type") == "marking-definition"
                  and (o.get("definition") or {}).get("statement")), None)
    return out, descartes, {"modificado_max": modificado, "aviso_licenca": aviso}


def compilar_markdown(origem, fonte):
    """Índice de documentos Markdown de uma base de método (título e seções; sem copiar o corpo)."""
    raiz = Path(origem)
    out, descartes = [], Counter()
    for p in sorted(raiz.rglob("*.md")):
        rel = p.relative_to(raiz).with_suffix("").as_posix()
        texto = p.read_text(encoding="utf-8", errors="replace")
        titulo = next((ln[2:].strip() for ln in texto.splitlines() if ln.startswith("# ")), None)
        if not titulo:
            descartes["sem-titulo"] += 1
            continue
        secoes = [ln[3:].strip() for ln in texto.splitlines() if ln.startswith("## ")][:25]
        out.append({"id": rel, "tipo": "documento", "titulo": titulo, "categoria": rel.split("/")[0] if "/" in rel
                    else None, "secoes": secoes, "caminho": (p.relative_to(ROOT).as_posix() if p.is_relative_to(ROOT)
                                                              else rel + ".md"),
                    "sha256": hashlib.sha256(texto.encode()).hexdigest(), "linhas": texto.count("\n") + 1})
    versao = None
    pkg = raiz.parent / "package.json"
    if pkg.exists():
        versao = json.loads(pkg.read_text(encoding="utf-8")).get("version")
    return out, descartes, {"versao_origem": versao}


def compilar_lolbas(origem, fonte):
    """`lolbas.json` da API do LOLBAS (lista de binários). Formato conferido só contra fixture."""
    dados = json.loads(Path(origem).read_text(encoding="utf-8"))
    out, descartes = [], Counter()
    for b in dados if isinstance(dados, list) else []:
        nome = b.get("Name")
        if not nome:
            descartes["sem-nome"] += 1
            continue
        cmds = [{"categoria": c.get("Category"), "uso": curto(c.get("Usecase") or c.get("Description"), 200),
                 "attack": c.get("MitreID"), "privilegio": c.get("Privileges"), "comando": (c.get("Command") or "")[:300]}
                for c in b.get("Commands", []) or []]
        out.append({"id": nome.lower(), "tipo": "binario", "nome": nome, "descricao": curto(b.get("Description"), 200),
                    "caminhos": sorted({p.get("Path") for p in b.get("Full_Path", []) or [] if p.get("Path")}),
                    "funcoes": sorted({c["categoria"] for c in cmds if c["categoria"]}),
                    "attack": sorted({c["attack"] for c in cmds if c["attack"]}), "comandos": cmds,
                    "autor": b.get("Author")})
    return out, descartes, {}


def compilar_gtfobins(origem, fonte):
    """`api.json` do GTFOBins ({executables: {nome: {functions: {...}}}}). Formato conferido só contra fixture."""
    dados = json.loads(Path(origem).read_text(encoding="utf-8"))
    exe = dados.get("executables", dados) if isinstance(dados, dict) else {}
    out = []
    for nome in sorted(exe):
        funcs = (exe[nome] or {}).get("functions", {}) or {}
        out.append({"id": nome.lower(), "tipo": "binario", "nome": nome, "funcoes": sorted(funcs),
                    "comandos": [{"categoria": f, "comando": (x.get("code") or "")[:300]}
                                 for f in sorted(funcs) for x in (funcs[f] or [])[:3] if isinstance(x, dict)]})
    return out, Counter(), {}


COMPILADORES = {"attack-stix": compilar_attack, "markdown": compilar_markdown, "lolbas-json": compilar_lolbas,
                "gtfobins-json": compilar_gtfobins}


# ---------- build ----------
def origem_de(fonte, origens=None):
    """Caminho local da origem: --origem, senão o primeiro `origem_local` existente."""
    if origens and fonte["id"] in origens:
        return Path(origens[fonte["id"]]).expanduser()
    for c in fonte.get("origem_local", []) or []:
        p = (ROOT / c) if not Path(c).is_absolute() else Path(c)
        if p.exists():
            return p
    return None


def _licencas(destino, compilados):
    lic = destino / "LICENSES"
    lic.mkdir(parents=True, exist_ok=True)
    notice = ["Conhecimento compilado de terceiros (knowledge/catalogo/). Gerado por `kbctl kb build`.",
              "Cada fonte fica num arquivo próprio; licenças GPL e ELv2 nunca dividem arquivo.", ""]
    for fid, (f, extra, origem) in sorted(compilados.items()):
        spdx = f["licenca"]
        alvo = lic / (f"{spdx}-{fid}.txt" if f.get("arquivo_licenca") else f"{spdx}.txt")
        texto = None
        if f.get("arquivo_licenca") and origem is not None:
            p = (origem if origem.is_dir() else origem.parent) / f["arquivo_licenca"]
            if not p.exists():
                p = ROOT / f["arquivo_licenca"]
            if p.exists():
                texto = p.read_text(encoding="utf-8")
        if texto is None:
            texto = "\n".join(x for x in [f.get("nome"), extra.get("aviso_licenca"),
                                          f"Termos: {f.get('termos') or f.get('url')}", ""] if x is not None)
        if not alvo.exists() or alvo.read_text(encoding="utf-8") != texto:
            alvo.write_text(texto, encoding="utf-8")
        notice += [f"- {f.get('nome')} ({fid}): {spdx}; {f.get('url')}",
                   f"  {extra.get('aviso_licenca') or ''}".rstrip()]
    (destino / "NOTICE").write_text("\n".join(x for x in notice if x != "  ") + "\n", encoding="utf-8")


def build(origens=None, destino=None, so=None, log=print):
    """Compila as fontes com origem local. Devolve o manifesto. Fonte sem origem mantém o compilado anterior."""
    destino = Path(destino or catalogo_dir())
    antigo = manifest() if destino == catalogo_dir() else {"fontes": {}}
    novo = {"formato": 1, "fontes": dict(antigo.get("fontes", {}))}
    compilados = {}
    for fid, f in sorted(fontes().items()):
        if so and fid not in so:
            continue
        origem = origem_de(f, origens)
        if origem is None:
            log(f"{fid}: sem origem local; mantido como está ({'compilado' if fid in novo['fontes'] else 'ausente'})")
            continue
        regs, descartes, extra = COMPILADORES[f["compilador"]](origem, f)
        versao = f.get("versao")
        if versao in (None, "auto"):
            versao = extra.get("versao_origem") or extra.get("modificado_max") or "desconhecida"
        sha_origem = _sha(origem) if origem.is_file() else hashlib.sha256(
            "".join(r.get("sha256", "") for r in regs).encode()).hexdigest()
        if f.get("sha256_origem") and f["sha256_origem"] != sha_origem:
            log(f"{fid}: AVISO origem difere do pin de fontes.yaml ({sha_origem[:12]} ≠ {f['sha256_origem'][:12]}); "
                "atualize o pin por commit se for intencional")
        comuns = {"fonte": fid, "versao": versao, "licenca": f["licenca"]}
        linhas = []
        for r in sorted(regs, key=lambda r: (r.get("tipo", ""), str(r["id"]))):
            reg = {**r, **comuns}
            reg.setdefault("url", f.get("url"))
            if f.get("drl") and not reg.get("autor"):
                descartes["drl-sem-autor"] += 1
                continue
            linhas.append(_dump(reg))
        alvo = destino / f["arquivo"]
        alvo.parent.mkdir(parents=True, exist_ok=True)
        alvo.write_text("\n".join(linhas) + ("\n" if linhas else ""), encoding="utf-8")
        novo["fontes"][fid] = {"arquivo": f["arquivo"], "sha256": _sha(alvo), "registros": len(linhas),
                               "por_tipo": dict(sorted(Counter(json.loads(x)["tipo"] for x in linhas).items())),
                               "descartes": dict(sorted(descartes.items())), "versao": versao, "licenca": f["licenca"],
                               "origem_sha256": sha_origem, "data_origem": extra.get("modificado_max"),
                               "classe": f.get("classe")}
        compilados[fid] = (f, extra, origem)
        log(f"{fid}: {len(linhas)} registros → {f['arquivo']} (sha256 {novo['fontes'][fid]['sha256'][:12]})")
    if compilados:
        _licencas(destino, compilados)
    novo["fontes"] = dict(sorted(novo["fontes"].items()))
    (destino / "manifest.json").write_text(json.dumps(novo, sort_keys=True, ensure_ascii=False, indent=1) + "\n",
                                           encoding="utf-8")
    return novo


def verificar():
    """Arquivos em disco × manifesto. Devolve lista de (fonte, estado, detalhe)."""
    out = []
    for fid, m in sorted(manifest().get("fontes", {}).items()):
        p = catalogo_dir() / m["arquivo"]
        if not p.exists():
            out.append((fid, "ausente", m["arquivo"]))
        elif _sha(p) != m["sha256"]:
            out.append((fid, "divergente", f"{_sha(p)[:12]} ≠ manifesto {m['sha256'][:12]}"))
        else:
            out.append((fid, "ok", f"{m['registros']} registros"))
    for fid in sorted(set(fontes()) - set(manifest().get("fontes", {}))):
        out.append((fid, "nao-compilada", "sem origem local; `kbctl kb fetch` mostra o que baixar"))
    return out


def diff(origens=None, log=print):
    """Rebuild em diretório temporário e comparação com o compilado atual, por fonte e por ID."""
    resultado = verificar()
    for fid, estado, det in resultado:
        log(f"{fid}: {estado} ({det})")
    with tempfile.TemporaryDirectory() as tmp:
        novo = build(origens, destino=tmp, log=lambda *_: None)
        for fid, m in sorted(novo["fontes"].items()):
            atual = manifest().get("fontes", {}).get(fid)
            if not (Path(tmp) / m["arquivo"]).exists():
                continue
            if atual and atual["sha256"] == m["sha256"]:
                log(f"{fid}: rebuild idêntico (sha256 {m['sha256'][:12]})")
                continue
            ids_novo = {json.loads(x)["id"]: x for x in (Path(tmp) / m["arquivo"]).read_text(encoding="utf-8").splitlines()}
            p = catalogo_dir() / m["arquivo"]
            ids_velho = {json.loads(x)["id"]: x for x in p.read_text(encoding="utf-8").splitlines()} if p.exists() else {}
            mud = sum(1 for k in ids_novo.keys() & ids_velho.keys() if ids_novo[k] != ids_velho[k])
            log(f"{fid}: mudaria: +{len(ids_novo.keys() - ids_velho.keys())} −{len(ids_velho.keys() - ids_novo.keys())} "
                f"~{mud} registros (versão {atual and atual.get('versao')} → {m['versao']})")
    return resultado


def fetch(sim=False, so=None, log=print):
    """Única etapa com rede. Sem `sim`, só imprime o plano (NF-03)."""
    plano = []
    for fid, f in sorted(fontes().items()):
        if so and fid not in so:
            continue
        if not f.get("fetch"):
            plano.append((fid, None, None))
            continue
        nome = f["fetch"].rstrip("/").rsplit("/", 1)[-1]
        plano.append((fid, f["fetch"], f"knowledge/cache/{fid}/{nome}"))
    for fid, url, alvo in plano:
        log(f"{fid}: {'sem download (fonte local em vendor/)' if not url else f'baixaria {url} → {alvo}'}")
    if not sim:
        log("nada baixado: `kbctl kb fetch --sim` baixa de fato (rede); depois `kbctl kb build` e `kbctl kb diff`")
        return plano
    import urllib.request  # só aqui: a única importação de rede do kbctl

    for fid, url, alvo in plano:
        if not url:
            continue
        destino = ROOT / alvo
        destino.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(url, timeout=60) as r, open(destino.with_suffix(".part"), "wb") as out:
            shutil.copyfileobj(r, out)
        destino.with_suffix(".part").replace(destino)
        log(f"{fid}: baixado {alvo} (sha256 {_sha(destino)[:12]}); confira o pin em fontes.yaml")
    return plano
