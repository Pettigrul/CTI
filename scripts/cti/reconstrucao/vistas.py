"""Vistas da reconstrução, todas geradas do grafo e dos eventos (ADR 0016): elemento sem referência não é desenhado
(NF-06), e cada linha, nó e célula cita E/A/G/H-id ou ev_ref."""
import re
import statistics
from collections import defaultdict
from itertools import pairwise

from .. import vocab
from .analises import TATICA, TATICAS, VERSAO_ATTACK
from .base import epoch, limpar, mecanica, sha8

# ---------------------------------------------------------------- referências

def refs_vistas(refs, evmap, n=3):
    """ev_refs -> E-ids quando o bruto está no ledger; o resto fica como ev_ref."""
    out = []
    for r in refs or []:
        e = evmap.get(r, r)
        if e not in out:
            out.append(e)
    return out[:n]


# ---------------------------------------------------------------- timeline

def _fidelidade(ts):
    m = re.search(r"\.(\d+)Z$", ts or "")
    return "milissegundo" if m and int(m.group(1)) else "segundo"


def resumo_evento(ev):
    c = ev.get("campos") or {}
    partes = [ev.get("classe"), ev.get("acao")]
    for k in ("processo.nome", "usuario", "usuario.alvo", "dst_ip", "dominio", "url", "arquivo.caminho",
              "registro.chave", "alerta.nome", "logon_tipo"):
        if c.get(k) not in (None, ""):
            partes.append(f"{k}={c[k]}")
    return limpar(" ".join(str(p) for p in partes if p))


def timeline(eventos, contexto=None, evmap=None, fases_por_ref=None):
    contexto, evmap, fases_por_ref = contexto or {}, evmap or {}, fases_por_ref or {}
    tol = contexto.get("relogios") or {}
    linhas = []
    for ev in eventos:
        ents = sorted(f"{e['tipo']}:{e['valor']}" for e in ev.get("entidades") or [])
        linhas.append({"ts": ev["ts"], "ev_ref": ev["ev_ref"], "evidencia": evmap.get(ev["ev_ref"]),
                       "fonte": ev.get("fonte"), "relogio": ev.get("fonte"),
                       "fuso": "assumido" if ev.get("ts_assumido") else "UTC", "fidelidade": _fidelidade(ev["ts"]),
                       "tolerancia_s": tol.get(ev.get("fonte"), "desconhecida"),
                       "resumo": resumo_evento(ev), "entidades": ents[:8],
                       "fases": sorted(fases_por_ref.get(ev["ev_ref"], []))})
    lim = vocab("cobertura.limiares") or {}
    horas, fator = float(lim.get("buraco_horas", 2)), float(lim.get("buraco_fator", 2))
    buracos = []
    por_fonte = defaultdict(list)
    for ev in eventos:
        por_fonte[ev.get("fonte")].append(ev)
    for f in sorted(por_fonte, key=str):
        evs = por_fonte[f]
        ts = [epoch(e["ts"]) for e in evs]
        gaps = [b - a for a, b in pairwise(ts)]
        if not gaps:
            continue
        med = statistics.median(gaps)
        for (a, b), g in zip(pairwise(evs), gaps, strict=True):
            if g > horas * 3600 and g > fator * med:
                buracos.append({"fonte": f, "de": a["ts"], "ate": b["ts"], "horas": round(g / 3600, 2),
                                "sustentada_por": [evmap.get(a["ev_ref"], a["ev_ref"]), evmap.get(b["ev_ref"], b["ev_ref"])]})
    assumidos = sorted({ev.get("fonte") for ev in eventos if ev.get("ts_assumido")}, key=str)
    relogios = [{"fonte": f, "tolerancia_s": tol.get(f, "desconhecida"),
                 "fuso": "assumido" if f in assumidos else "UTC"} for f in sorted(por_fonte, key=str)]
    return {"linhas": linhas, "buracos": buracos, "relogios": relogios,
            "notas": [("ordem entre fontes só vale acima da soma das tolerâncias (R-T3); 'desconhecida' = ordem "
                       "indeterminada")] + ([f"fuso assumido em: {', '.join(map(str, assumidos))}"] if assumidos else [])}


def timeline_entidade(tl, entidade):
    tipo, _, valor = entidade.partition(":")
    out = [x for x in tl["linhas"] if entidade in x["entidades"] or (tipo == "host" and f"host:{valor}" in x["entidades"])]
    return {"entidade": entidade, "linhas": out, "relogios": tl["relogios"]}


# ---------------------------------------------------------------- árvore de processos

def arvore_processos(g, evmap=None):
    evmap = evmap or {}
    filhos = defaultdict(list)
    tem_pai = set()
    for a in g.lista_arestas():
        if a["rel"] == "originou" and mecanica(a) and g.nos.get(a["de"], {}).get("tipo") == "processo" \
                and g.nos.get(a["para"], {}).get("tipo") == "processo":
            filhos[a["de"]].append((a["para"], a))
            tem_pai.add(a["para"])
    procs = sorted((n for n in g.nos.values() if n["tipo"] == "processo" and n.get("atributos", {}).get("origem")),
                   key=lambda n: (n.get("host") or "", n.get("ts") or "", n["id"]))

    def montar(nid, aresta=None, vistos=()):
        n = g.nos[nid]
        at = n.get("atributos") or {}
        return {"no": nid, "rotulo": n.get("rotulo"), "ts": n.get("ts"), "linha_comando": at.get("linha_comando"),
                "avaliacao": n.get("avaliacao", "indeterminada"),
                "evidencias": refs_vistas(n["sustentada_por"], evmap),
                "aresta": aresta["id"] if aresta else None,
                "filhos": [montar(c, a, vistos + (nid,)) for c, a in sorted(filhos.get(nid, []),
                                                                             key=lambda x: (g.nos[x[0]].get("ts") or "", x[0]))
                           if c not in vistos]}

    por_host = defaultdict(list)
    for n in procs:
        if n["id"] in tem_pai:
            continue
        raiz = montar(n["id"])
        at = n.get("atributos") or {}
        raiz["orfao"] = True
        raiz["pai_nao_observado"] = {"nome": at.get("pai_nome"), "guid": at.get("pai_guid")}
        por_host[n.get("host") or "?"].append(raiz)
    return {"hosts": {h: por_host[h] for h in sorted(por_host)},
            "nota": "órfão = início do processo pai não observado; o pai vem só como atributo do filho, não como nó"}


def texto_arvore(arv):
    out = []

    def rec(n, nivel):
        ev = ", ".join(n["evidencias"])
        marca = " [órfão: pai " + str((n.get("pai_nao_observado") or {}).get("nome")) + " não observado]" \
            if n.get("orfao") else ""
        out.append(f"{'  ' * nivel}- {n['rotulo']} ({n['ts']}; {n['avaliacao']}) [{ev}]{marca}")
        for f in n["filhos"]:
            rec(f, nivel + 1)

    for h, raizes in arv["hosts"].items():
        out.append(f"### {h}")
        for r in raizes:
            rec(r, 0)
        out.append("")
    return "\n".join(out)


# ---------------------------------------------------------------- lateral e identidade

def lateral(g, evmap=None):
    evmap = evmap or {}
    out = []
    for a in g.lista_arestas():
        de, para = g.nos.get(a["de"], {}), g.nos.get(a["para"], {})
        lat = (a["rel"] == "moveu-para" or a.get("rel_proposta") == "moveu-para") and de.get("tipo") == "host"
        sess = a["rel"] == "autenticou-em" and para.get("tipo") == "sessao" and de.get("host") and \
            para.get("host") and de.get("host") != para.get("host")
        if lat or sess:
            out.append({"aresta": a["id"], "de": de.get("host") or de.get("valor"), "para": para.get("host") or para.get("valor"),
                        "via": a["rel"], "base": a["base"], "mecanismo": a.get("mecanismo"), "chave": a.get("chave"),
                        "rel_proposta": a.get("rel_proposta"), "ts": a.get("ts"), "confianca": a.get("confianca"),
                        "evidencias": refs_vistas(a["sustentada_por"], evmap, 4)})
    # contagem por par de hosts: a mesma passagem aparece no nível host (moveu-para) e no da sessão (autenticou-em)
    comp = {(x["de"], x["para"]) for x in out if x["base"] == "relacao-comprovada"}
    return {"movimentos": out, "comprovados": len(comp),
            "pistas": len({(x["de"], x["para"]) for x in out if x["base"] != "relacao-comprovada"} - comp)}


def identidade(g, evmap=None):
    evmap = evmap or {}
    saida, entrada = g.adj()
    cadeias = []
    for a in g.lista_arestas():
        de, para = g.nos.get(a["de"], {}), g.nos.get(a["para"], {})
        if not (de.get("tipo") == "usuario" and para.get("tipo") == "sessao" and mecanica(a)):
            continue
        sess = para
        origem = [x for x in entrada.get(sess["id"], []) if x["id"] != a["id"] and mecanica(x)]
        derivadas = []
        for b in saida.get(sess["id"], []):
            if not mecanica(b):
                continue
            ev = g.nos.get(b["para"], {})
            for c in saida.get(b["para"], []):
                alvo = g.nos.get(c["para"], {})
                if alvo.get("tipo") == "usuario" and mecanica(c):
                    derivadas.append({"rel": c["rel"], "conta": alvo["valor"], "evento": ev.get("rotulo"),
                                      "evidencias": refs_vistas(c["sustentada_por"], evmap)})
        cadeias.append({"conta": de["valor"], "sessao": sess["id"], "host": sess.get("host"),
                        "logon_tipo": (sess.get("atributos") or {}).get("logon_tipo"),
                        "origem": [{"de": x["de"], "mecanismo": x.get("mecanismo"),
                                    "evidencias": refs_vistas(x["sustentada_por"], evmap)} for x in origem],
                        "derivadas": derivadas, "evidencias": refs_vistas(a["sustentada_por"], evmap)})
    return {"cadeias": cadeias}


# ---------------------------------------------------------------- ATT&CK

def matriz_attack(g, lacunas, hipoteses, contexto=None, evmap=None):
    contexto, evmap = contexto or {}, evmap or {}
    linhas = defaultdict(lambda: {"estados": set(), "nos": set(), "evidencias": set(), "justificativas": set(),
                                  "fontes": set()})
    for n in g.nos.values():
        for f in n.get("fases") or []:
            k = (f["tecnica"], f["tatica"])
            linhas[k]["estados"].add(f.get("estado") or "inferido")
            linhas[k]["nos"].add(n["id"])
            linhas[k]["evidencias"].update(refs_vistas(f.get("sustentada_por") or n["sustentada_por"], evmap, 5))
            linhas[k]["justificativas"].add(f.get("justificativa") or "")
            linhas[k]["fontes"].add(f.get("fonte") or "")
    ordem = ["observado", "inferido", "hipotese", "lacuna", "nao-observado"]
    out = []
    for (tec, tat), v in sorted(linhas.items(), key=lambda x: ([t[0] for t in TATICAS].index(x[0][1])
                                                               if x[0][1] in TATICA else 99, x[0][0])):
        est = min(v["estados"], key=ordem.index)
        out.append({"tecnica": tec, "tatica": tat, "tatica_nome": TATICA.get(tat, {}).get("nome"), "estado": est,
                    "nos": sorted(v["nos"]), "evidencias": sorted(v["evidencias"])[:8],
                    "justificativa": "; ".join(sorted(x for x in v["justificativas"] if x)),
                    "fontes": sorted(x for x in v["fontes"] if x), "versao_attack": VERSAO_ATTACK})
    for h in hipoteses:
        for f in h.get("fases") or []:
            out.append({"tecnica": f["tecnica"], "tatica": f["tatica"], "estado": "hipotese", "nos": [h["id"]],
                        "evidencias": refs_vistas(h["sustentada_por"], evmap), "justificativa": h["texto"],
                        "fontes": ["hipotese"], "versao_attack": VERSAO_ATTACK})
    return out


def fases(g, matriz, lacunas, hipoteses, contexto=None, evmap=None):
    """Uma linha por tática: estado sem preencher (observado/inferido com nós; hipótese; lacuna; não observado com
    cobertura verificada). Fase é rótulo: ramos, repetição e vetores múltiplos aparecem, sem ordem imposta."""
    contexto, evmap = contexto or {}, evmap or {}
    cob = contexto.get("cobertura_fase") or {}
    comps = _componentes(g)
    out = []
    for tid, _, nome, ukc in TATICAS:
        tecs = [m for m in matriz if m["tatica"] == tid and m["estado"] in ("observado", "inferido")]
        nos = sorted({n for m in tecs for n in m["nos"]})
        lacs = [lac for lac in lacunas if lac.get("tatica") == tid]
        hips = [h for h in hipoteses if h.get("tatica") == tid]
        if tecs:
            est = "observado" if any(m["estado"] == "observado" for m in tecs) else "inferido"
            refs = sorted({e for m in tecs for e in m["evidencias"]})
        elif tid in cob and str(cob[tid].get("cobertura", "")).startswith("verificada"):
            est, refs = "nao-observado", [x for x in (cob[tid].get("ref"),) if x]
        elif hips:
            est, refs = "hipotese", sorted({r for h in hips for r in refs_vistas(h["sustentada_por"], evmap)})
        elif lacs:
            est, refs = "lacuna", sorted({lac["id"] for lac in lacs})
        else:
            est, refs = "lacuna", []
        out.append({"tatica": tid, "nome": nome, "ukc": ukc, "estado": est, "tecnicas": sorted({m["tecnica"] for m in tecs}),
                    "nos": nos, "ramos": len({comps.get(n) for n in nos}) if nos else 0,
                    "repeticoes": len(nos), "lacunas": sorted(lac["id"] for lac in lacs),
                    "hipoteses": sorted(h["id"] for h in hips), "evidencias": refs[:8],
                    "motivo": None if (tecs or refs) else "sem evidência e sem cobertura verificada (ausência de "
                                                           "evidência, não ausência)"})
    return out


def _componentes(g):
    pai = {}

    def achar(x):
        pai.setdefault(x, x)
        while pai[x] != x:
            pai[x] = pai[pai[x]]
            x = pai[x]
        return x

    for a in g.lista_arestas():
        if mecanica(a):
            pai[achar(a["de"])] = achar(a["para"])
    return {n: achar(n) for n in g.nos}


def navigator(matriz, fases_tab, nome="Reconstrução"):
    estados = {e["estado"]: e for e in vocab("navigator.estados") or []}
    tecnicas = []
    for m in matriz:
        if not m["evidencias"]:
            continue  # sem referência não é desenhado (NF-06)
        est = estados.get(m["estado"], {})
        tecnicas.append({"techniqueID": m["tecnica"], "tactic": TATICA.get(m["tatica"], {}).get("curto"),
                         "color": est.get("cor"), "comment": f"{m['estado']}: {m['justificativa']}"[:500],
                         "enabled": True, "showSubtechniques": False,
                         "metadata": [{"name": "estado", "value": m["estado"]}] +
                                     [{"name": "evidencia", "value": e} for e in m["evidencias"]]})
    for f in fases_tab:
        if f["estado"] in ("lacuna", "nao-observado") and f["evidencias"]:
            est = estados.get(f["estado"], {})
            tecnicas.append({"techniqueID": f["tatica"], "tactic": TATICA[f["tatica"]]["curto"], "color": est.get("cor"),
                             "comment": f"tática {f['nome']}: {f['estado']}", "enabled": True,
                             "metadata": [{"name": "estado", "value": f["estado"]}] +
                                         [{"name": "evidencia", "value": e} for e in f["evidencias"]]})
    tecnicas.sort(key=lambda t: (t["techniqueID"], t["tactic"] or ""))
    return {"name": nome, "versions": {"attack": VERSAO_ATTACK.split(".")[0], "navigator": "5.1.0", "layer": "4.5"},
            "domain": "enterprise-attack",
            "description": "estado epistêmico da reconstrução (uma semântica por camada); célula sem referência não é "
                           "desenhada",
            "techniques": tecnicas, "sorting": 0, "hideDisabled": False,
            "legendItems": [{"label": e["legenda"], "color": e["cor"]} for e in vocab("navigator.estados") or []],
            "metadata": [{"name": "semantica", "value": "estado: observado, inferido, hipotese, nao-observado, lacuna"},
                         {"name": "versao_attack", "value": VERSAO_ATTACK}]}


# ---------------------------------------------------------------- Mermaid

_RX_MM = re.compile(r"[^\w .,:@/\\+=\-·]", re.UNICODE)


def _mm(texto, n=48):
    return _RX_MM.sub(" ", str(limpar(texto, n) or "")).strip()


def _mid(nid):
    return "n" + sha8(nid)


def teto_mermaid():
    t = vocab("relatorio.mermaid") or {}
    return int(t.get("nos", 40)), int(t.get("arestas", 60))


def mermaid(g, lacunas=(), hipoteses=(), prioridade_nos=(), evmap=None, teto=None, titulo=None):
    """Mermaid com estilo por base: causal sólida (só relacao-comprovada), correlação tracejada, hipótese
    pontilhada; lacuna é nó próprio. Acima do teto do vocabulário, recorte declarado."""
    evmap = evmap or {}
    t_nos, t_ar = teto or teto_mermaid()
    nos = {nid: n for nid, n in g.nos.items() if n.get("sustentada_por")}
    for x in list(lacunas) + list(hipoteses):
        if x.get("sustentada_por"):
            nos[x["id"]] = x
    sem_ref = len(g.nos) + len(lacunas) + len(hipoteses) - len(nos)
    prio = {n: i for i, n in enumerate(prioridade_nos or ())}

    def chave_no(nid):
        n = nos[nid]
        grupo = 0 if nid in prio else 1 if n.get("tipo") in ("lacuna", "hipotese") else 2
        return (grupo, prio.get(nid, 0), n.get("ts") or "", nid)

    escolhidos = sorted(nos, key=chave_no)[:t_nos]
    sel = set(escolhidos)
    arestas = [a for a in g.lista_arestas() if a["de"] in sel and a["para"] in sel and a.get("sustentada_por")]
    for h in hipoteses:
        if h["id"] in sel and h.get("raiz") in sel:
            arestas.append({"id": "hx:" + sha8(h["id"], h["raiz"]), "de": h["id"], "para": h["raiz"], "rel": "hipotese",
                            "base": "hipotese", "sustentada_por": h["sustentada_por"]})
    for lac in lacunas:
        if lac["id"] in sel and lac.get("no") in sel:
            arestas.append({"id": "lx:" + sha8(lac["id"]), "de": lac["id"], "para": lac["no"], "rel": "lacuna",
                            "base": "lacuna", "sustentada_por": lac["sustentada_por"]})
    arestas.sort(key=lambda a: (0 if mecanica(a) else 1, a.get("ts") or "", a["id"]))
    omit_ar = max(0, len(arestas) - t_ar)
    arestas = arestas[:t_ar]
    omit_nos = len(nos) - len(sel)
    linhas = ["flowchart LR",
              f"%% {titulo or 'reconstrução'}; teto relatorio.mermaid {t_nos} nós / {t_ar} arestas",
              f"%% recorte_exibicao: omitidos nos={omit_nos} arestas={omit_ar}; sem referência (não desenhados)={sem_ref}",
              ("%% legenda: --> causal (relacao-comprovada); tracejada = correlação; pontilhada = hipótese; "
               "cinza = lacuna")]
    for nid in escolhidos:
        n = nos[nid]
        refs = refs_vistas(n.get("sustentada_por"), evmap, 2)
        if n.get("tipo") == "lacuna":
            rot = [f"lacuna {n.get('classe')}", n.get("texto"), n.get("registro") or n["id"]]
        elif n.get("tipo") == "hipotese":
            rot = ["hipótese", n.get("texto"), n.get("registro") or n["id"].split(":", 1)[-1]]
        else:
            rot = [f"{n.get('tipo')} {n.get('rotulo') or n.get('valor')}", n.get("host") if n.get("tipo") != "host" else None]
        rot.append(" ".join(refs))
        cls = n.get("tipo") if n.get("tipo") in ("lacuna", "hipotese") else (n.get("avaliacao") or "indeterminada")
        linhas.append(f'  {_mid(nid)}["{"<br/>".join(_mm(r) for r in rot if r)}"]:::{cls}')
    estilos = []
    for i, a in enumerate(arestas):
        rot = _mm(a["rel"] + (f" · {a['mecanismo']}" if a.get("mecanismo") else f" · {a['base']}"), 40)
        if mecanica(a):
            linhas.append(f"  {_mid(a['de'])} -->|{rot}| {_mid(a['para'])}")
        elif a["base"] == "lacuna":
            linhas.append(f"  {_mid(a['de'])} -.- {_mid(a['para'])}")
            estilos.append(f"  linkStyle {i} stroke:#7f7f7f,stroke-dasharray:2 2")
        elif a["base"] == "hipotese":
            linhas.append(f"  {_mid(a['de'])} -.->|{rot}| {_mid(a['para'])}")
            estilos.append(f"  linkStyle {i} stroke-dasharray:1 4")
        else:
            linhas.append(f"  {_mid(a['de'])} -.->|{rot}| {_mid(a['para'])}")
            estilos.append(f"  linkStyle {i} stroke-dasharray:6 4")
    linhas += estilos
    linhas += ["  classDef maliciosa stroke:#d62728,stroke-width:3px",
               "  classDef suspeita stroke:#ff7f0e,stroke-width:2px",
               "  classDef benigna stroke:#2ca02c",
               "  classDef indeterminada stroke:#999999",
               "  classDef lacuna fill:#eeeeee,stroke:#7f7f7f,stroke-dasharray:3 3,color:#555555",
               "  classDef hipotese fill:#fff7cc,stroke:#c9a400,stroke-dasharray:1 3"]
    return {"texto": "\n".join(linhas) + "\n", "nos": len(escolhidos), "arestas": len(arestas),
            "recorte": {"omitidos_nos": omit_nos, "omitidos_arestas": omit_ar, "sem_referencia": sem_ref}}


# ---------------------------------------------------------------- Markdown

def _cel(v):
    if isinstance(v, (list, tuple)):
        v = ", ".join(map(str, v))
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def tabela(cab, linhas):
    out = ["| " + " | ".join(cab) + " |", "|" + "---|" * len(cab)]
    out += ["| " + " | ".join(_cel(c) for c in li) + " |" for li in linhas]
    return "\n".join(out)
