"""Grafo de detecções (C3, C8, C15; RapSheet/HSG simplificado): sobrepõe alertas ao grafo de mecanismo, ligando
por ProcessGuid@host (mecanismo) ou só por entidade (pista). As fases são rótulos, não sequência obrigatória."""
from cti.motor.tecnicas import _comum as C
from cti.reconstrucao import analises
from cti.reconstrucao.correlacao import correlacionar, ordenar_eventos
from cti.reconstrucao.grafo import Grafo

ID = "grafo.deteccoes"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)
PARAMETROS = {"janela_s": {"tipo": "numero", "padrao": 172800, "faixa": [60, 31536000]},
              "top_n": {"tipo": "inteiro", "padrao": 50, "faixa": [1, 1000]}}


def executar(eventos, params, ctx):
    p = C.validar(params, PARAMETROS)
    evs = ordenar_eventos(eventos)
    if evs:
        fim = C.epoch(evs[-1]["ts"])
        evs = [e for e in evs if C.epoch(e["ts"]) >= fim - p["janela_s"]]
    corr = correlacionar(evs)
    g = Grafo(corr["nos"], corr["arestas"])
    out = analises.deteccoes(g, evs)
    itens = [{**i, "escore": 2 if i["ligacao"] == "mecanismo" else 1 if i["ligacao"] == "entidade" else 0,
              "subescores": {"ligacao": i["ligacao"], "tecnica": i["tecnica"], "nos": i["nos"]}} for i in out["itens"]]
    itens = C.ordenar(itens)
    r = C.saida(itens[:p["top_n"]], len(itens), notas=[out["nota"]],
                detalhe={"contadores": out["contadores"], "total": len(itens)})
    r["arestas"] = [a for a in g.lista_arestas() if a["rel"] == "observado-em"]
    return r
