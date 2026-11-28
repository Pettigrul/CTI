"""Consultas do `kbctl` (só leitura, sem rede). Cada função devolve (linhas, codigo_saida).

Saída curta; cada registro leva `kb:<fonte>:<id>@<versao>`. Código 0 achou, 1 não achou ou inválido.
"""
import difflib
import json
import re
import unicodedata

from . import (ameacas, capacidades, cartoes, chaves, curado, curado_dir, fontes, fontes_da_classe,
               glossario_path, lista_de, manifest, ref, registros, skills, tecnicas_analiticas)


def _r(reg):
    return ref(reg.get("fonte"), reg.get("id"), reg.get("versao"))


def _indice_attack():
    idx = {}
    for fid in fontes_da_classe("attack"):
        for r in registros(fid):
            idx.setdefault(r["id"].upper(), r)
    return idx


def _sem_attack():
    return ["catálogo ATT&CK não compilado: `kbctl kb fetch` (plano) → `kbctl kb build`; lacuna de conhecimento"], 1


def tecnica(tid, completo=False):
    idx = _indice_attack()
    if not idx:
        return _sem_attack()
    r = idx.get(tid.upper())
    if not r or r.get("tipo") != "tecnica":
        perto = difflib.get_close_matches(tid.upper(), [k for k, v in idx.items() if v.get("tipo") == "tecnica"], 3)
        return [f"{tid}: técnica inexistente no catálogo ATT&CK" + (f" (perto: {', '.join(perto)})" if perto else "")], 1
    out = []
    if r.get("revogada"):
        canon = r.get("revogada_por") or []
        out.append(f"{r['id']} REVOGADA → canônica: {', '.join(canon) or '(sem sucessora)'}"
                   + (" (divisão: ambígua, escolha a que cabe no contexto)" if r.get("ambigua") else "")
                   + f"  [{_r(r)}]")
        if len(canon) == 1 and canon[0] in idx:
            r = idx[canon[0]]
        else:
            return out, 0
    if r.get("obsoleta"):
        out.append(f"{r['id']} OBSOLETA (deprecated): não use em detecção nova")
    out.append(f"{r['id']} {r['nome']}  [{_r(r)}]")
    out.append(f"  tática: {', '.join(r.get('taticas') or []) or '-'}; plataformas: {', '.join(r.get('plataformas') or []) or '-'}"
               + (f"; subtécnica de {r['subtecnica_de']}" if r.get("subtecnica_de") else ""))
    out.append(f"  {r.get('descricao') or ''}")
    det = r.get("deteccao") or []
    if det:
        out.append(f"  detecção ({len(det)} estratégia(s)):")
        for d in det[: (None if completo else 3)]:
            out.append(f"    {d['id']} {d['nome']}")
            for a in d.get("analiticas", [])[: (None if completo else 2)]:
                out.append(f"      {a['id']} [{', '.join(a['plataformas'])}] {a['descricao']}")
                if completo:
                    out += [f"        log: {x}" for x in a.get("logs", [])]
        if not completo and (len(det) > 3 or any(len(d.get("analiticas", [])) > 2 for d in det)):
            out.append("    … (--completo para todas as estratégias, analíticas e logs)")
    elif r.get("deteccao_texto"):
        out.append(f"  detecção: {r['deteccao_texto']}")
    else:
        out.append("  detecção: (o catálogo não traz estratégia de detecção para esta técnica)")
    fd = r.get("fontes_dados") or []
    out.append("  fontes de dados: " + ("; ".join(f"{c['id'] or '-'} {c['nome']}" for c in fd) if fd else "-"))
    subs = sorted(k for k, v in idx.items() if v.get("subtecnica_de") == r["id"] and not v.get("revogada"))
    if subs:
        out.append(f"  subtécnicas: {', '.join(subs)}")
    return out, 0


def fase(nome):
    idx = _indice_attack()
    if not idx:
        return _sem_attack()
    n = nome.lower().replace(" ", "-")
    taticas = [r for r in idx.values() if r.get("tipo") == "tatica"
               and n in (r["id"].lower(), (r.get("atalho") or "").lower(), r["nome"].lower().replace(" ", "-"))]
    if not taticas:
        todas = sorted({(r.get("ordem") or 99, r["id"], r.get("atalho")) for r in idx.values() if r.get("tipo") == "tatica"
                        and r.get("fonte") == "attack-enterprise"})
        return [f"{nome}: tática inexistente. Táticas: " + ", ".join(f"{a} ({i})" for _, i, a in todas)], 1
    out = []
    for t in sorted(taticas, key=lambda x: x["fonte"]):
        tecs = sorted((r for r in idx.values() if r.get("tipo") == "tecnica" and t["atalho"] in (r.get("taticas") or [])
                       and r.get("fonte") == t["fonte"] and not r.get("revogada") and not r.get("obsoleta")
                       and not r.get("subtecnica_de")), key=lambda r: r["id"])
        out.append(f"{t['id']} {t['nome']} ({t['atalho']}), {len(tecs)} técnicas  [{_r(t)}]")
        out.append(f"  {t.get('descricao') or ''}")
        out += [f"  {r['id']} {r['nome']}" for r in tecs]
    return out, 0


def regras(rid=None):
    dado = curado("regras.yaml") or {}
    regs = lista_de(dado, "regras")
    if not regs:
        return ["knowledge/curado/regras.yaml ausente"], 1
    if rid:
        regs = [r for r in regs if r["id"].lower() == rid.lower() or r.get("nivel", "") == rid.upper()]
        if not regs:
            return [f"{rid}: regra inexistente"], 1
    out = []
    for r in regs:
        out.append(f"{r['id']} [{r.get('nivel') or 'N?'}] {r['texto']}  (onde: {r.get('aplica_em', '-')}; {r.get('fonte', '')})")
    if not rid:
        out.append("níveis: " + "; ".join(f"{k} {v}" for k, v in (dado.get("niveis") or {}).items()))
    return out, 0


def _tecnica_analitica(tid):
    for t in tecnicas_analiticas():
        if t.get("id") == tid or str(t.get("id", "")).split("@")[0] == tid.split("@")[0]:
            return t
    return None


def _receitas():
    """Receitas de domínio: dos cartões (`receitas:` no frontmatter) e de `curado/receitas*.yaml`, se houver."""
    out = {}
    for cid, (meta, _c, _p) in cartoes().items():
        for r in meta.get("receitas") or []:
            out[r["id"]] = {**r, "_cartao": cid}
    for p in sorted(curado_dir().glob("receitas*.yaml")):
        from . import yaml as _y
        for r in lista_de(_y(p), "receitas"):
            out.setdefault(r["id"], {**r, "_arquivo": p.name})
    return out


def exemplos(alvo):
    out = []
    t = _tecnica_analitica(alvo)
    if t:
        ex = t.get("exemplos") or t.get("exemplo") or []
        ex = ex if isinstance(ex, list) else [ex]
        out.append(f"{t['id']} {t.get('nome', '')}  [{ref('tecnicas', t['id'], t.get('versao'))}]")
        out += [f"  exemplo: {json.dumps(e, ensure_ascii=False) if not isinstance(e, str) else e}" for e in ex]
        if t.get("controle"):
            out.append(f"  controle: {json.dumps(t['controle'], ensure_ascii=False)}")
    rec = _receitas()
    usadas = [r for r in rec.values() if r["id"] == alvo or r.get("tecnica", "").split("@")[0] == alvo]
    for r in usadas:
        out.append(f"receita {r['id']}: {r.get('descricao', '')}  [{ref('cartoes', r.get('_cartao') or r.get('_arquivo'), None)}]")
        out.append(f"  técnica: {r.get('tecnica')}; parâmetros: {json.dumps(r.get('parametros', {}), ensure_ascii=False)}")
        if r.get("benignos"):
            out.append(f"  benignos: {'; '.join(r['benignos'])}")
    if not out:
        perto = difflib.get_close_matches(alvo, [str(t.get("id")) for t in tecnicas_analiticas()] + list(rec), 4)
        return [f"{alvo}: sem técnica analítica nem receita com exemplos" + (f" (perto: {', '.join(perto)})" if perto else "")], 1
    return out, 0


# ---------- campos ----------
def _mapas():
    out = {}
    d = curado_dir() / "mapas"
    from . import yaml as _y
    for p in sorted(d.glob("*.yaml")) if d.exists() else []:
        m = _y(p) or {}
        out[m.get("fonte") or p.stem] = (m, p)
    return out


def _caminhos(v):
    for c in v if isinstance(v, list) else [v]:
        if isinstance(c, dict):
            if c.get("caminho"):
                yield c["caminho"]
        elif isinstance(c, str):
            yield c


APELIDOS_FONTE = {"udm": "secops-udm", "secops": "secops-udm", "datadog": "datadog-logs"}


def campos_conhecidos(fonte):
    """{campo: origem} para uma fonte: catálogo compilado de campos, mapa de dados e vocabulário UDM."""
    fonte = APELIDOS_FONTE.get(fonte, fonte)
    out = {}
    for fid in fontes_da_classe("campos"):
        for r in registros(fid):
            if fid == fonte or r.get("plataforma") == fonte:
                out[r["id"]] = _r(r)
    mapas = _mapas()
    if fonte in mapas:
        m, p = mapas[fonte]
        for normal, nativos in (m.get("campos") or {}).items():
            out.setdefault(f"(normalizado) {normal}", f"mapa {p.name}")
            for c in _caminhos(nativos):
                out.setdefault(c, f"mapa {p.name} → {normal}")
                sem_indice = re.sub(r"\.\d+(?=\.|$)", "", c)  # campo repetido lido pelo índice 0
                if sem_indice != c:
                    out.setdefault(sem_indice, f"mapa {p.name} → {normal} (repetido)")
    for nome in (f"{fonte}-campos.yaml", f"campos-{fonte}.yaml"):
        for c in lista_de(curado(nome), "campos"):
            cid = c if isinstance(c, str) else c.get("id") or c.get("campo")
            if cid:
                out.setdefault(cid, nome)
    return out, list(mapas)


def campos(fonte, validar=None):
    conhecidos, mapas = campos_conhecidos(fonte)
    if not conhecidos:
        return [f"{fonte}: sem catálogo de campos nem mapa de dados (mapas: {', '.join(mapas) or 'nenhum'}); "
                "lacuna de conhecimento: não valide campo por palpite"], 1
    if validar:
        nomes = {k.replace("(normalizado) ", ""): v for k, v in conhecidos.items()}
        if validar in nomes:
            return [f"{validar}: existe em {fonte} ({nomes[validar]})"], 0
        perto = difflib.get_close_matches(validar, list(nomes), 5, 0.6)
        return [f"{validar}: inexistente em {fonte}" + (f"; parecidos: {', '.join(perto)}" if perto else "")], 1
    return [f"{fonte}: {len(conhecidos)} campos"] + [f"  {k}  ({v})" for k, v in sorted(conhecidos.items())], 0


# ---------- cartões, chaves, ameaças ----------
def cartao(nome, completo=False):
    cs = cartoes()
    alvo = cs.get(nome) or next((v for k, v in cs.items() if nome.lower() in k.lower()
                                 or nome.lower() in str(v[0].get("titulo", "")).lower()), None)
    if not alvo:
        return [f"{nome}: cartão inexistente. Cartões: {', '.join(sorted(cs)) or 'nenhum'}"], 1
    meta, corpo, p = alvo
    out = [f"{meta.get('id', p.stem)} {meta.get('titulo', '')}  [{ref('cartoes', meta.get('id', p.stem), meta.get('versao'))}]",
           f"  verificação: {meta.get('verificacao')}; ATT&CK: {', '.join(meta.get('attack') or [])}; "
           f"técnicas: {', '.join(meta.get('analiticas') or [])}; capacidades: {', '.join(meta.get('capacidades') or [])}"]
    if completo:
        out += corpo.strip().splitlines()
    else:
        secoes = [ln for ln in corpo.splitlines() if ln.startswith("## ")]
        pergunta = re.search(r"^## Pergunta de hunt\s*\n+(.+?)\n", corpo, re.M)
        if pergunta:
            out.append(f"  pergunta: {pergunta.group(1).strip()}")
        out.append("  seções: " + "; ".join(s[3:] for s in secoes) + f"  (corpo: {p.relative_to(curado_dir().parent.parent) if p.is_relative_to(curado_dir().parent.parent) else p}; --completo)")
    return out, 0


def chave(cid):
    cs = chaves()
    if not cs:
        return ["knowledge/curado/chaves.yaml ausente: lacuna de conhecimento (nenhuma aresta causal por chave)"], 1
    c = next((x for x in cs if str(x.get("id", "")).lower() == cid.lower()), None)
    if not c:
        perto = difflib.get_close_matches(cid, [str(x.get("id")) for x in cs], 4, 0.5)
        return [f"{cid}: chave inexistente" + (f" (perto: {', '.join(perto)})" if perto else "")], 1
    estado = c.get("estado")
    out = [f"{c['id']} [{estado}]  [{ref('chaves', c['id'], c.get('versao'))}]"]
    for k in ("prova", "sugere", "escopo", "validade", "sentinelas", "gerador"):
        if c.get(k) is not None:
            out.append(f"  {k}: {json.dumps(c[k], ensure_ascii=False) if not isinstance(c[k], str) else c[k]}")
    for plat, v in (c.get("caminhos") or {}).items():
        out.append(f"  caminho {plat}: {json.dumps(v, ensure_ascii=False) if not isinstance(v, str) else v}")
    if estado != "ativa":
        out.append("  R-G1: chave não `ativa` não sustenta relacao-comprovada (aresta causal recusada)")
    return out, 0 if estado == "ativa" else 1


def lol(binario):
    fids = fontes_da_classe("lol")
    achados = []
    compiladas = [f for f in fids if registros(f)]
    for fid in compiladas:
        for r in registros(fid):
            if r["id"] == binario.lower() or r["id"] == binario.lower().removesuffix(".exe") + ".exe":
                achados.append(r)
    if not compiladas:
        return [f"LOLBAS/GTFOBins não compilados ({', '.join(fids)}): `kbctl kb fetch` mostra o download; lacuna de conhecimento"], 1
    if not achados:
        return [f"{binario}: não consta em {', '.join(compiladas)} (ausência no catálogo não é benignidade)"], 1
    out = []
    for r in achados:
        out.append(f"{r['nome']} ({r['fonte']}): funções {', '.join(r.get('funcoes') or [])}; ATT&CK {', '.join(r.get('attack') or []) or '-'}  [{_r(r)}]")
        out += [f"  {c.get('categoria')}: {c.get('comando')}" for c in (r.get("comandos") or [])[:5]]
    return out, 0


def _sem_acento(s):
    return unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode().lower().strip()


def termo(t):
    p = glossario_path()
    if not p.exists():
        return ["GLOSSARY.md ausente"], 1
    texto = p.read_text(encoding="utf-8")
    entradas = re.findall(r"^\*\*(.+?)\*\*:\n(.+?)(?=^\*\*|^#|\Z)", texto, re.M | re.S)
    alvo = _sem_acento(t)
    exatos = [(n, d) for n, d in entradas if _sem_acento(n) == alvo]
    parciais = [(n, d) for n, d in entradas if alvo in _sem_acento(n) and (n, d) not in exatos]
    def _evitados(d):
        m = re.search(r"_Evite_:\s*(.+)", d)
        if not m:
            return []
        return [_sem_acento(re.sub(r"\(.*?\)", "", x).strip()) for x in m.group(1).split(",")]

    evita = [(n, d) for n, d in entradas if alvo in _evitados(d)]
    out = []
    for n, d in exatos + parciais[:3]:
        out.append(f"{n}: {' '.join(d.split())}")
    for n, _ in evita:
        if (n, _) not in exatos:
            out.append(f"'{t}' aparece em _Evite_ de **{n}**: use '{n}'")
    return (out, 0) if out else ([f"{t}: termo ausente do GLOSSARY.md"], 1)


def ameaca(nome):
    alvo = nome.lower()
    out = []
    for aid, a in ameacas().items():
        nomes = [aid, a.get("nome", "")] + list(a.get("aliases") or [])
        if any(alvo == str(n).lower() for n in nomes) or alvo in str(a.get("nome", "")).lower():
            out.append(f"{a.get('nome', aid)} ({a.get('tipo', '-')}) [{a.get('verificacao')}]  [{ref('ameacas', aid, a.get('versao'))}]")
            out.append(f"  {a.get('resumo', '')}".rstrip())
            out.append(f"  ATT&CK: {', '.join(a.get('attack_ids') or [])}")
            out += [f"  observável: {o}" for o in (a.get("observaveis") or [])[:6]]
            out.append(f"  cartões: {', '.join(a.get('cartoes') or [])}; fontes: {len(a.get('fontes') or [])}")
    idx = _indice_attack()
    for r in sorted(idx.values(), key=lambda r: r["id"]):
        if r.get("tipo") in ("grupo", "software", "campanha") and not r.get("revogada") and (
                alvo == r["nome"].lower() or alvo in [x.lower() for x in r.get("aliases") or []] or alvo == r["id"].lower()):
            out.append(f"{r['id']} {r['nome']} ({r['subtipo']}; aliases: {', '.join(r.get('aliases') or []) or '-'})  [{_r(r)}]")
            out.append(f"  {r.get('descricao', '')}")
            out.append(f"  usa ({len(r.get('usa') or [])}): {', '.join(r.get('usa') or [])}")
    return (out, 0) if out else ([f"{nome}: sem perfil curado nem entrada ATT&CK"], 1)


# ---------- capacidade, analítica, estado ----------
def capacidade(cid):
    c = next((x for x in capacidades() if x.get("id", "").lower() == cid.lower()), None)
    if not c:
        return [f"{cid}: capacidade inexistente (C1–C15)"], 1
    out = [f"{c['id']} {c['nome']} [{c.get('maturidade')}]  [{ref('capacidades', c['id'], None)}]",
           f"  pergunta: {c.get('pergunta')}", f"  desfecho: {c.get('desfecho')}",
           f"  suficiência: {c.get('suficiencia')}", f"  requer: {', '.join(c.get('requer') or []) or '-'}"]
    sk = []
    for nome, f in skills().items():
        for s in f.get("serve") or []:
            if isinstance(s, dict) and s.get("capacidade") == c["id"]:
                sk.append(f"{nome} ({s.get('maturidade', '?')})")
            elif s == c["id"]:
                sk.append(f"{nome} (?)")
    out.append(f"  skills: {', '.join(sk) or '(nenhuma skill.yaml declara serve a esta capacidade)'}")
    tecs = [t for t in tecnicas_analiticas() if c["id"] in (t.get("serve_a") or [])]
    out.append(f"  técnicas (serve_a): {', '.join(str(t['id']) for t in tecs) or '(tecnicas.yaml ausente ou sem serve_a)'}")
    cs = [k for k, (m, _c, _p) in cartoes().items() if c["id"] in (m.get("capacidades") or [])]
    if cs:
        out.append(f"  cartões: {', '.join(cs)}")
    return out, 0


def analitica(tid):
    t = _tecnica_analitica(tid)
    if not t:
        ids = [str(x.get("id")) for x in tecnicas_analiticas()]
        if not ids:
            return ["knowledge/curado/tecnicas.yaml ausente"], 1
        perto = difflib.get_close_matches(tid, ids, 4, 0.5)
        return [f"{tid}: técnica analítica inexistente" + (f" (perto: {', '.join(perto)})" if perto else "")], 1
    out = [f"{t['id']} {t.get('nome', '')} [{t.get('ciclo', '-')}]  [{ref('tecnicas', t['id'], t.get('versao'))}]"]
    for k in ("recebe", "devolve", "denominador", "aprendizado", "corte_minimo", "base_maxima", "executores",
              "depende_de", "serve_a", "parametros", "armadilhas", "onda"):
        if t.get(k) not in (None, [], {}):
            v = t[k]
            out.append(f"  {k}: {v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)}")
    return out, 0


def estado():
    from .build import verificar
    out = ["catálogo compilado (knowledge/catalogo/):"]
    m = manifest().get("fontes", {})
    for fid, est, det in verificar():
        e = m.get(fid, {})
        out.append(f"  {fid}: {est}; versão {e.get('versao', '-')}; {e.get('licenca') or fontes().get(fid, {}).get('licenca')}; "
                   f"{json.dumps(e.get('por_tipo', {}), ensure_ascii=False) if e else det}")
    out.append("curado (knowledge/curado/):")
    cd = curado_dir()
    for nome in ("capacidades.yaml", "tecnicas.yaml", "chaves.yaml", "regras.yaml", "cti-para-hunt.yaml", "papeis.yaml",
                 "vocabulario.yaml"):
        p = cd / nome
        out.append(f"  {nome}: {'presente' if p.exists() else 'ausente'}")
    for sub in ("cartoes", "ameacas", "mapas"):
        d = cd / sub
        n = len(list(d.glob("*.md" if sub == "cartoes" else "*.yaml"))) if d.exists() else 0
        out.append(f"  {sub}/: {n}")
    out.append(f"  skills com skill.yaml: {len(skills())}")
    return out, 0
