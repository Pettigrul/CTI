"""Grafo de intrusão em memória e travessias (técnicas `grafo.ego`, `grafo.rastreio-tras`, `grafo.rastreio-frente`
e `raridade.prioridade-aresta`).

R-T4: as travessias só propagam por aresta de mecanismo (`relacao-comprovada` com mecanismo). As pistas viram
`fronteira`: contadas, listadas e não seguidas. Orçamento (nós, saltos, janela), poda de hubs e `podados{motivo: n}`
ficam aqui, no código; o LLM vê só o subgrafo podado.
"""
from collections import defaultdict

from .base import LOGON_INTERATIVO, causais, epoch, mecanica, refs_ordenadas

SO_SOBREPOSICAO = {"observado-em"}  # alerta sobre nó: mecanismo de ligação, não proveniência


def propaga(a):
    """Aresta que o rastreio segue: mecanismo do catálogo e relação de proveniência (R-T4)."""
    return mecanica(a) and a.get("rel") not in SO_SOBREPOSICAO


class Grafo:
    def __init__(self, nos=(), arestas=()):
        self.nos, self.arestas = {}, {}
        for n in nos:
            self.add_no(n)
        for a in arestas:
            self.add_aresta(a)

    def add_no(self, no):
        atual = self.nos.get(no["id"])
        if atual is None:
            self.nos[no["id"]] = {**no, "sustentada_por": list(no.get("sustentada_por") or []),
                                  "fases": list(no.get("fases") or []), "atributos": dict(no.get("atributos") or {})}
            return self.nos[no["id"]]
        atual["sustentada_por"] = refs_ordenadas(set(atual["sustentada_por"]) | set(no.get("sustentada_por") or []))
        for k, v in no.items():
            if k in ("sustentada_por", "fases", "atributos"):
                continue
            if atual.get(k) in (None, "") and v not in (None, ""):
                atual[k] = v
        for k, v in (no.get("atributos") or {}).items():
            atual["atributos"].setdefault(k, v)
        for f in no.get("fases") or []:
            if f not in atual["fases"]:
                atual["fases"].append(f)
        if no.get("ts") and (not atual.get("ts") or no["ts"] < atual["ts"]):
            atual["ts"] = no["ts"]
        return atual

    def add_aresta(self, a):
        if a.get("rel") in causais() and not mecanica(a):
            raise ValueError(f"R-V5/R-G1: aresta causal {a['rel']} sem relacao-comprovada e mecanismo ({a['id']})")
        atual = self.arestas.get(a["id"])
        if atual is None:
            self.arestas[a["id"]] = {**a, "sustentada_por": list(a.get("sustentada_por") or [])}
        else:
            atual["sustentada_por"] = refs_ordenadas(set(atual["sustentada_por"]) | set(a.get("sustentada_por") or []))
        return self.arestas[a["id"]]

    def lista_arestas(self):
        return sorted(self.arestas.values(), key=lambda a: (a.get("ts") or "", a["de"], a["para"], a["rel"], a["id"]))

    def adj(self):
        saida, entrada = defaultdict(list), defaultdict(list)
        for a in self.lista_arestas():
            saida[a["de"]].append(a)
            entrada[a["para"]].append(a)
        return saida, entrada


def _fronteira(g, visitados, saida, entrada):
    """Pistas (arestas não mecânicas) que tocam o subgrafo: listadas e contadas, nunca seguidas (R-T4)."""
    out = []
    for nid in sorted(visitados):
        for a in saida.get(nid, []) + entrada.get(nid, []):
            if not mecanica(a):
                outro = a["para"] if a["de"] == nid else a["de"]
                out.append({"aresta": a["id"], "de": a["de"], "para": a["para"], "rel": a["rel"], "base": a["base"],
                            "no_fora": outro if outro not in visitados else None,
                            "sustentada_por": a["sustentada_por"][:5]})
    vistos, unicos = set(), []
    for f in out:
        if f["aresta"] not in vistos:
            vistos.add(f["aresta"])
            unicos.append(f)
    return unicos


def ego(g, semente, saltos=2, teto_nos=50, rels=None):
    saida, entrada = g.adj()
    dist = {semente: 0}
    fila, podados = [semente], defaultdict(int)
    usadas = set()
    while fila:
        n = fila.pop(0)
        for a in saida.get(n, []) + entrada.get(n, []):
            if not propaga(a):
                continue
            if rels and a["rel"] not in rels:
                podados["tipo-aresta"] += 1
                continue
            m = a["para"] if a["de"] == n else a["de"]
            if m in dist:
                usadas.add(a["id"])
                continue
            if dist[n] + 1 > saltos:
                podados["saltos"] += 1
                continue
            if len(dist) >= teto_nos:
                podados["teto-nos"] += 1
                continue
            dist[m] = dist[n] + 1
            usadas.add(a["id"])
            fila.append(m)
    nos = sorted(dist)
    arestas = [a for a in g.lista_arestas() if a["id"] in usadas and a["de"] in dist and a["para"] in dist]
    metricas = []
    for nid in nos:
        metricas.append({"no": nid, "distancia": dist[nid],
                         "grau_entrada": sum(1 for a in arestas if a["para"] == nid),
                         "grau_saida": sum(1 for a in arestas if a["de"] == nid)})
    return {"nos": nos, "arestas": arestas, "metricas": metricas, "fronteira": _fronteira(g, set(nos), saida, entrada),
            "podados": dict(sorted(podados.items()))}


def eh_entrada(no, tipos_entrada=None):
    """Nó em que o rastreio para trás para por entrada explicada (logon interativo, entrega de e-mail)."""
    tipos_entrada = tipos_entrada or {}
    if no is None:
        return False
    if no["tipo"] == "sessao":
        tipos = set(map(str, tipos_entrada.get("logon_tipo") or LOGON_INTERATIVO))
        return str((no.get("atributos") or {}).get("logon_tipo")) in tipos
    return no["tipo"] == "evento" and no.get("classe_evento") in (tipos_entrada.get("classes") or ["email"])


def rastreio_tras(g, semente, saltos=6, teto_nos=200, ts_de=None, tipos_entrada=None, tolerancia_s=1.0):
    """Para trás por mecanismo até entrada, lacuna nomeada ou orçamento. Cada folha tem `parada{motivo}`."""
    saida, entrada = g.adj()
    dist, fila = {semente: 0}, [semente]
    usadas, paradas, podados = set(), {}, defaultdict(int)
    t_de = epoch(ts_de) if ts_de else None
    while fila:
        n = fila.pop(0)
        no = g.nos.get(n)
        if eh_entrada(no, tipos_entrada):
            paradas[n] = "entrada"
            continue
        mec = [a for a in entrada.get(n, []) if propaga(a)]
        if not mec:
            paradas[n] = "conta" if (no or {}).get("tipo") == "usuario" else "lacuna"
            continue
        seguiu = False
        for a in mec:
            filho_ts = epoch((no or {}).get("ts")) if no and no.get("ts") else None
            if filho_ts is not None and a.get("ts_de") and epoch(a["ts_de"]) > filho_ts + tolerancia_s \
                    and (no or {}).get("tipo") == "processo":
                podados["tempo-inconsistente"] += 1
                continue
            if t_de is not None and a.get("ts_de") and epoch(a["ts_de"]) < t_de:
                podados["janela"] += 1
                paradas.setdefault(n, "janela")
                continue
            m = a["de"]
            usadas.add(a["id"])
            seguiu = True
            if m in dist:
                continue
            if dist[n] + 1 > saltos:
                podados["saltos"] += 1
                paradas.setdefault(n, "orcamento")
                continue
            if len(dist) >= teto_nos:
                podados["teto-nos"] += 1
                paradas.setdefault(n, "orcamento")
                continue
            dist[m] = dist[n] + 1
            fila.append(m)
        if not seguiu and n not in paradas:
            paradas[n] = "lacuna"
    nos = sorted(dist)
    arestas = [a for a in g.lista_arestas() if a["id"] in usadas and a["de"] in dist and a["para"] in dist]
    return {"nos": nos, "arestas": arestas, "distancias": dist,
            "paradas": [{"no": k, "motivo": v} for k, v in sorted(paradas.items())],
            "fronteira": _fronteira(g, set(nos), saida, entrada), "podados": dict(sorted(podados.items()))}


def rastreio_frente(g, semente, saltos=6, teto_nos=200, ts_ate=None, teto_hub=25, prioridade=None,
                    hubs_conhecidos=()):
    """Para frente por mecanismo, com orçamento, poda de hubs e prioridade (maior escore primeiro)."""
    saida, entrada = g.adj()
    prioridade = prioridade or {}
    dist, usadas, podados = {semente: 0}, set(), defaultdict(int)
    t_ate = epoch(ts_ate) if ts_ate else None
    fila = [(0, 0.0, semente)]
    hubs = set(hubs_conhecidos or ())
    while fila:
        fila.sort(key=lambda x: (x[0], -x[1], x[2]))
        d, _, n = fila.pop(0)
        if n in hubs and n != semente:
            podados["hub-conhecido"] += 1
            continue
        mec = [a for a in saida.get(n, []) if propaga(a)]
        if len(mec) > teto_hub:
            mec_ord = sorted(mec, key=lambda a: (-prioridade.get(a["id"], 0.0), a.get("ts") or "", a["id"]))
            podados["hub"] += len(mec) - teto_hub
            mec = mec_ord[:teto_hub]
        for a in sorted(mec, key=lambda a: (-prioridade.get(a["id"], 0.0), a.get("ts") or "", a["id"])):
            if t_ate is not None and a.get("ts") and epoch(a["ts"]) >= t_ate:
                podados["janela"] += 1
                continue
            m = a["para"]
            if m in dist:
                usadas.add(a["id"])
                continue
            if d + 1 > saltos:
                podados["saltos"] += 1
                continue
            if len(dist) >= teto_nos:
                podados["orcamento-nos"] += 1
                continue
            dist[m] = d + 1
            usadas.add(a["id"])
            fila.append((d + 1, prioridade.get(a["id"], 0.0), m))
    nos = sorted(dist)
    arestas = [a for a in g.lista_arestas() if a["id"] in usadas]
    return {"nos": nos, "arestas": arestas, "distancias": dist,
            "fronteira": _fronteira(g, set(nos), saida, entrada), "podados": dict(sorted(podados.items())),
            "orcamento": {"saltos": saltos, "teto_nos": teto_nos, "teto_hub": teto_hub, "ts_ate": ts_ate,
                          "nos_usados": len(nos)}}


def tipo_aresta(g, a):
    """Tipo de aresta para frequência: rel + rótulo dos extremos (p.ex. originou|winword.exe|powershell.exe)."""
    def rot(nid):
        n = g.nos.get(nid) or {}
        r = n.get("rotulo") if n.get("tipo") in ("processo", "app") else n.get("tipo")
        return str(r or nid.split(":", 1)[0]).lower()
    return f"{a['rel']}|{rot(a['de'])}|{rot(a['para'])}"


def prioridade_aresta(g, frequencia=None, denominador=None, iteracoes=3, amortecimento=0.5):
    """Simplificação do NoDoze (P-15.4): raridade por tipo de aresta e difusão com iterações fixas.

    raridade(a) = 1 - freq(tipo)/denominador; escore(a) = raridade(a) + amortecimento × média dos escores das
    arestas que chegam ao nó de origem (k iterações). Sem `frequencia` histórica, a frequência é a do próprio
    corpus e o resultado sai `insuficiente(sem-baseline)`: ordena, mas não sustenta "raro" (R-T1).
    """
    arestas = g.lista_arestas()
    tipos = {a["id"]: tipo_aresta(g, a) for a in arestas}
    insuficiente = None
    if frequencia is None or not denominador:
        insuficiente = "sem-baseline"
        frequencia = defaultdict(int)
        for t in tipos.values():
            frequencia[t] += 1
        denominador = max(1, len(arestas))
    rar = {aid: max(0.0, 1.0 - float(frequencia.get(t, 0)) / float(denominador)) for aid, t in tipos.items()}
    _, entrada = g.adj()
    escore = dict(rar)
    for _ in range(int(iteracoes)):
        novo = {}
        for a in arestas:
            ant = [escore[b["id"]] for b in entrada.get(a["de"], []) if b["id"] in escore]
            novo[a["id"]] = rar[a["id"]] + amortecimento * (sum(ant) / len(ant) if ant else 0.0)
        escore = novo
    itens = [{"chave": a["id"], "escore": round(escore[a["id"]], 6),
              "subescores": {"raridade": round(rar[a["id"]], 6), "tipo": tipos[a["id"]],
                             "frequencia": frequencia.get(tipos[a["id"]], 0)},
              "ev_refs": a["sustentada_por"][:3], "base": a["base"]} for a in arestas]
    itens.sort(key=lambda i: (-i["escore"], i["chave"]))
    return {"itens": itens, "escores": {i["chave"]: i["escore"] for i in itens}, "insuficiente": insuficiente,
            "denominador": denominador, "aprendizado": "baseline-historico" if not insuficiente else "proprio-corpus"}
