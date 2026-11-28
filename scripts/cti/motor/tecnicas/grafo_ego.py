"""Ego-grafo com orçamento (C7, C10, C15). Propaga só por mecanismo; pistas ficam na `fronteira` (R-T4)."""
from cti.motor.tecnicas import _comum as C
from cti.reconstrucao import tecnica as G
from cti.reconstrucao.grafo import ego

ID = "grafo.ego"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)
PARAMETROS = {**G.CATALOGO, "tipos_aresta": {"tipo": "lista", "padrao": None},
              "max_saltos": {"tipo": "inteiro", "padrao": 3, "faixa": [1, 20]}}


def executar(eventos, params, ctx):
    p = C.validar(params, {**PARAMETROS, **G.EXTRAS})
    g, sementes = G.preparar(eventos, p)
    if not sementes:
        return G.sem_semente(p)
    out = ego(g, sementes[0], saltos=p["max_saltos"], teto_nos=p["max_nos"], rels=p["tipos_aresta"])
    dist = {m["no"]: m for m in out["metricas"]}
    return G.saida(g, out, {n: dist[n]["distancia"] for n in out["nos"]}, extra={"metricas": out["metricas"]})
