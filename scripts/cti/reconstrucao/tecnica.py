"""Auxiliar das técnicas `grafo.*` do motor. Semente, grafo de entrada e saída no contrato do runner."""
from cti.motor.tecnicas import _comum as C
from cti.reconstrucao import grafo_de_eventos, resolver_semente

CATALOGO = {
    "semente": {"tipo": "texto", "obrigatorio": True},
    "max_nos": {"tipo": "inteiro", "padrao": 200, "faixa": [1, 100000]},
}
# fora do catálogo: grafo já calculado ({nos, arestas}) e contexto do caso (telemetria, inventário)
EXTRAS = {
    "grafo": {"tipo": "mapa", "padrao": None},
    "contexto": {"tipo": "mapa", "padrao": None},
}


def preparar(eventos, p):
    g = grafo_de_eventos(eventos, p.get("grafo"), contexto=p.get("contexto"))
    return g, resolver_semente(g, p["semente"])


def sem_semente(p):
    return C.vazio_insuficiente("semente-nao-encontrada", notas=[f"semente {p['semente']!r} não está no grafo"])


def saida(g, out, distancias, extra=None, avisos=None):
    itens = []
    for nid in out["nos"]:
        n = g.nos[nid]
        itens.append({"chave": nid, "escore": -int(distancias.get(nid, 0)), "base": n.get("base", "observado"),
                      "ev_refs": list(n.get("sustentada_por") or [])[:3],
                      "subescores": {"distancia": distancias.get(nid, 0), "tipo": n["tipo"],
                                     "rotulo": n.get("rotulo"), "avaliacao": n.get("avaliacao", "indeterminada")}})
    itens = C.ordenar(itens)
    notas = [f"fronteira: {len(out['fronteira'])} pista(s) contadas e não seguidas (R-T4)"]
    r = C.saida(itens, len(itens), podados=out["podados"], notas=notas, avisos=avisos,
                detalhe={"fronteira": out["fronteira"], **(extra or {})})
    r["nos"] = [g.nos[n] for n in out["nos"]]
    r["arestas"] = out["arestas"]
    r["fronteira"] = out["fronteira"]
    return r
