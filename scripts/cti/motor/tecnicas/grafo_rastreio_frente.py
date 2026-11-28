"""Rastreamento para frente (C7, C15) com orçamento (nós, saltos, janela), poda de hubs e prioridade por
raridade (`raridade.prioridade-aresta`). Só propaga por mecanismo; pistas viram `fronteira` contada (R-T4)."""
from cti.motor.tecnicas import _comum as C
from cti.reconstrucao import tecnica as G
from cti.reconstrucao.grafo import prioridade_aresta, rastreio_frente

ID = "grafo.rastreio-frente"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)
PARAMETROS = {**G.CATALOGO, "max_saltos": {"tipo": "inteiro", "padrao": 3, "faixa": [1, 20]},
              "janela_s": {"tipo": "numero", "padrao": 604800, "faixa": [60, 31536000]}}
# PARAMETROS espelha o tecnicas.yaml; EXTRAS são de integração (grafo/contexto já calculados), fora do catálogo
EXTRAS = {**G.EXTRAS, "teto_hub": {"tipo": "inteiro", "padrao": 25, "faixa": [1, 100000]},
          "hubs_conhecidos": {"tipo": "lista", "padrao": None},
          "prioridade": {"tipo": "mapa", "padrao": None}}


def executar(eventos, params, ctx):
    p = C.validar(params, {**PARAMETROS, **EXTRAS})
    g, sementes = G.preparar(eventos, p)
    if not sementes:
        return G.sem_semente(p)
    avisos = []
    prio = p["prioridade"]
    if prio is None:
        pr = prioridade_aresta(g)
        prio = pr["escores"]
        if pr["insuficiente"]:
            avisos.append("pre_requisito_ausente(raridade.prioridade-aresta)")
    t0 = C.epoch(g.nos[sementes[0]].get("ts")) if g.nos[sementes[0]].get("ts") else None
    out = rastreio_frente(g, sementes[0], saltos=p["max_saltos"], teto_nos=p["max_nos"],
                          ts_ate=C.iso(t0 + p["janela_s"]) if t0 else None, teto_hub=p["teto_hub"],
                          prioridade=prio, hubs_conhecidos=p["hubs_conhecidos"] or ())
    return G.saida(g, out, out["distancias"], extra={"orcamento": out["orcamento"]}, avisos=avisos)
