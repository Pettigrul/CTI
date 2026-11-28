"""Rastreamento para trás (C8, C15): da semente até entrada por mecanismo, lacuna nomeada ou orçamento.
Só propaga por mecanismo; cada folha sai com `parada{motivo}` (entrada | lacuna | conta | orcamento | janela)."""
from cti.motor.tecnicas import _comum as C
from cti.reconstrucao import tecnica as G
from cti.reconstrucao.grafo import rastreio_tras

ID = "grafo.rastreio-tras"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)
PARAMETROS = {**G.CATALOGO, "max_saltos": {"tipo": "inteiro", "padrao": 3, "faixa": [1, 20]},
              "janela_s": {"tipo": "numero", "padrao": 604800, "faixa": [60, 31536000]}}


def executar(eventos, params, ctx):
    p = C.validar(params, {**PARAMETROS, **G.EXTRAS})
    g, sementes = G.preparar(eventos, p)
    if not sementes:
        return G.sem_semente(p)
    t0 = C.epoch(g.nos[sementes[0]].get("ts")) if g.nos[sementes[0]].get("ts") else None
    out = rastreio_tras(g, sementes[0], saltos=p["max_saltos"], teto_nos=p["max_nos"],
                        ts_de=C.iso(t0 - p["janela_s"]) if t0 else None)
    return G.saida(g, out, out["distancias"], extra={"paradas": out["paradas"]})
