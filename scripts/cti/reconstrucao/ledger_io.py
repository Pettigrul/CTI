"""Ponte entre a reconstrução e o ledger (contratos.md §2 e §6.8).

- Nós de entidade, evento e ação e todas as arestas são `afirmacao` (`no` ou `relacao`); o nó de lacuna é o
  registro `lacuna` (G) e o de hipótese, o registro `hipotese` (H). `grafo.json` é vista materializada.
- `propor_afirmacoes` devolve corpos prontos para `cases.py add afirmacao`: aresta de mecanismo com base
  `relacao-comprovada` e `relacao{rel, de, para, mecanismo}`; correlação como `correlacao-entidade` ou
  `correlacao-temporal`, nunca causal sem chave. A afirmação é do agente ou do especialista: a ferramenta só propõe.
"""
from .. import forma_estado, janela
from ..ledger import Ledger
from .base import TIPOS_HOST, causais, mecanica, refs_ordenadas, sha8, teto
from .grafo import Grafo


def mapa_evidencias(registros, eventos=()):
    """ev_ref -> E-id, casando o sha8 do ev_ref (`<fonte>:<sha8>:<n>`) com o `raw_sha256` da evidência."""
    por_sha = {}
    for r in registros or []:
        if r.get("tipo") == "evidencia" and r.get("raw_sha256"):
            por_sha.setdefault(str(r["raw_sha256"])[:8], r["id"])
    out = {}
    for ev in eventos or []:
        partes = str(ev.get("ev_ref", "")).split(":")
        if len(partes) >= 3 and partes[-2] in por_sha:
            out[ev["ev_ref"]] = por_sha[partes[-2]]
    return out


def _no_de_id(nid, base="observado"):
    tipo, _, resto = str(nid).partition(":")
    host = None
    valor = resto
    if tipo in TIPOS_HOST and ":" in resto:
        host, _, valor = resto.partition(":")
    if tipo == "host":
        host = valor
    return {"id": nid, "tipo": tipo or "entidade", "valor": valor, "host": host, "rotulo": valor, "base": base}


AVALIACAO = ("indeterminada", "benigna", "suspeita", "maliciosa")


def mais_grave(a, b):
    return max((x for x in (a, b) if x in AVALIACAO), key=AVALIACAO.index, default=a or b)


def grafo_de_ledger(registros):
    """(Grafo, lacunas, hipoteses) a partir do estado vigente do ledger."""
    vig = Ledger(".").estado(list(registros or []))
    g = Grafo()
    lacunas, hipoteses = [], []
    for r in sorted(vig.values(), key=lambda x: x["id"]):
        if r["tipo"] == "afirmacao" and not r.get("revisa"):
            refs = refs_ordenadas([r["id"]] + list(r.get("sustentada_por") or []))
            base = forma_estado(r.get("base"))[0]
            if r.get("no"):
                no = r["no"]
                nd = _no_de_id(no) if isinstance(no, str) else {
                    **_no_de_id(no.get("id") or f"{no.get('tipo')}:{no.get('valor')}"), **no}
                nd.update(base=base, confianca=r.get("confianca"), avaliacao=r.get("avaliacao") or nd.get("avaliacao"),
                          estado=nd.get("estado") or ("hipotetico" if base == "hipotese" else "ocorreu"),
                          sustentada_por=refs, afirmacao=r["id"], ts=nd.get("ts"))
                atual = g.nos.get(nd["id"])
                g.add_no(nd)
                if atual is not None:  # a afirmação manda na avaliação e na base do nó
                    g.nos[nd["id"]].update({k: nd[k] for k in ("base", "confianca", "avaliacao") if nd.get(k)})
            rel = r.get("relacao") or {}
            if rel.get("de") and rel.get("para") and rel.get("rel"):
                for lado in ("de", "para"):
                    if rel[lado] not in g.nos:
                        g.add_no({**_no_de_id(rel[lado]), "sustentada_por": refs, "estado": "ocorreu"})
                for lado in ("de", "para"):  # avaliação proposta junto da aresta (nó sem afirmação própria)
                    av = (rel.get("avaliacao") or {}).get(lado)
                    if av and not g.nos[rel[lado]].get("afirmacao"):
                        g.nos[rel[lado]]["avaliacao"] = mais_grave(g.nos[rel[lado]].get("avaliacao"), av)
                a = {"id": rel.get("aresta") or "ar:" + sha8(rel["de"], rel["para"], rel["rel"], base, rel.get("chave")),
                     "de": rel["de"], "para": rel["para"], "rel": rel["rel"], "base": base,
                     "mecanismo": rel.get("mecanismo"), "chave": rel.get("chave"), "confianca": r.get("confianca"),
                     "estado": "ocorreu" if base in ("observado", "relacao-comprovada") else
                     "hipotetico" if base == "hipotese" else "indeterminado",
                     "sustentada_por": refs, "afirmacao": r["id"], "ts": rel.get("ts")}
                if rel.get("rel_proposta"):
                    a["rel_proposta"] = rel["rel_proposta"]
                if a["rel"] in causais() and not mecanica(a):  # só possível com override (N2): exposto, não causal
                    a.update(rel="relacionado", rel_proposta=rel["rel"], override=r.get("override") or "sem-override")
                g.add_aresta(a)
        elif r["tipo"] == "lacuna":
            lacunas.append({"id": r["id"], "tipo": "lacuna", "registro": r["id"], "classe": r["classe"],
                            "texto": r["texto"], "dados_que_fechariam": r["dados_que_fechariam"], "no": r.get("no"),
                            "motivo": r.get("motivo"), "tatica": r.get("tatica"), "host": r.get("subescopo"),
                            "a_partir_de": janela(r.get("janela"))[0], "sustentada_por": [r["id"]]})
        elif r["tipo"] == "hipotese":
            alvo = r.get("no") or (r.get("nos") or [None])[0]
            hipoteses.append({"id": r["id"], "tipo": "hipotese", "registro": r["id"], "texto": r["texto"],
                              "status": r.get("status", "aberta"), "papel": r.get("papel"), "raiz": alvo,
                              "tatica": r.get("tatica"), "base": "hipotese", "estado": "hipotetico",
                              "sustentada_por": [r["id"]]})
    return g, lacunas, hipoteses


def _rot(g, nid):
    n = g.nos.get(nid) or {}
    r = n.get("rotulo") or n.get("valor") or nid
    return f"{n.get('tipo', '')} {r}".strip() + (f" ({n['host']})" if n.get("host") and n.get("tipo") != "host" else "")


def propor_afirmacoes(g, evmap, linha=None, incluir_pistas=True, nos=None):
    """Corpos de `afirmacao` para as arestas da reconstrução. Devolve (propostas, pendentes{motivo: n}).

    `nos`: restringe às arestas com as duas pontas no subgrafo alcançado a partir da semente."""
    propostas, pendentes = [], {}
    nos = set(nos) if nos is not None else None
    for a in g.lista_arestas():
        if a.get("afirmacao") or a["base"] in ("hipotese", "lacuna"):
            continue
        if nos is not None and not (a["de"] in nos and a["para"] in nos):
            pendentes["fora-do-subgrafo-da-semente"] = pendentes.get("fora-do-subgrafo-da-semente", 0) + 1
            continue
        refs = sorted({evmap[r] for r in a.get("sustentada_por") or [] if r in evmap})
        if not refs:
            pendentes["sem-evidencia-no-ledger"] = pendentes.get("sem-evidencia-no-ledger", 0) + 1
            continue
        mec = mecanica(a)
        if not mec and not incluir_pistas:
            continue
        base = "relacao-comprovada" if mec else forma_estado(a["base"])[0]
        rel = a["rel"]
        if rel in causais() and not mec:  # defesa em profundidade: nunca causal sem chave
            rel = "relacionado"
        relacao = {"rel": rel, "de": a["de"], "para": a["para"], "aresta": a["id"]}
        if mec:
            relacao["mecanismo"] = a["mecanismo"]
        if a.get("chave"):
            relacao["chave"] = a["chave"]
        if a.get("rel_proposta"):
            relacao["rel_proposta"] = a["rel_proposta"]
        if a.get("ts"):
            relacao["ts"] = a["ts"]
        av = {lado: g.nos[a[lado]]["avaliacao"] for lado in ("de", "para")
              if (g.nos.get(a[lado]) or {}).get("avaliacao") in ("suspeita", "maliciosa")}
        if av:
            relacao["avaliacao"] = av
        if mec:
            texto = f"{_rot(g, a['de'])} {rel} {_rot(g, a['para'])} (mecanismo {a['mecanismo']})"
        else:
            texto = (f"Pista, sem causalidade: {_rot(g, a['de'])} {rel} {_rot(g, a['para'])} ({base}"
                     + (f"; chave candidata {a['chave']}" if a.get("chave") else "") + ")")
        corpo = {"texto": texto, "base": base, "confianca": teto(base), "sustentada_por": refs, "relacao": relacao}
        if linha:
            corpo["linha"] = linha
        propostas.append({"tipo": "afirmacao", "aresta": a["id"], "corpo": corpo})
    return propostas, pendentes


def propor_lacunas(lacunas, evmap, linha=None):
    out = []
    for lac in lacunas:
        if lac.get("registro"):
            continue
        corpo = {"classe": lac["classe"], "texto": lac["texto"], "dados_que_fechariam": lac["dados_que_fechariam"]}
        for k in ("no", "motivo", "tatica"):
            if lac.get(k):
                corpo[k] = lac[k]
        if lac.get("host"):
            corpo["subescopo"] = lac["host"]
        if lac.get("a_partir_de"):
            corpo["janela"] = {"de": lac["a_partir_de"]}
        ev = sorted({evmap.get(r, r) for r in lac.get("sustentada_por") or []})
        if ev:
            corpo["evidencias"] = ev
        if linha:
            corpo["linha"] = linha
        out.append({"tipo": "lacuna", "lacuna": lac["id"], "corpo": corpo})
    return out
