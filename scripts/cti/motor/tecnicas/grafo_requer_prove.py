"""Requer/provê (C8, C12, C15): requisito sem provedor anterior no mesmo host vira lacuna
`necessario-nao-observado` (R-G3), ou `nao-observavel` quando o host não tem fonte que o registraria. Nunca cria nó
concreto para a etapa ausente."""
from pathlib import Path

from cti import knowledge_dir, miniyaml
from cti.motor.tecnicas import _comum as C
from cti.reconstrucao import analises, grafo_de_eventos

ID = "grafo.requer-prove"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)
PARAMETROS = {
    "tabela": {"tipo": "texto", "padrao": "curado/requer-prove.yaml"},
}
# PARAMETROS espelha o tecnicas.yaml; EXTRAS são de integração (grafo/contexto já calculados), fora do catálogo
EXTRAS = {"contexto": {"tipo": "mapa", "padrao": None}, "grafo": {"tipo": "mapa", "padrao": None}}


def executar(eventos, params, ctx):
    p = C.validar(params, {**PARAMETROS, **EXTRAS})
    caminho = Path(knowledge_dir()) / p["tabela"]
    avisos, regras = [], None
    if caminho.exists():
        regras = (miniyaml.load(str(caminho)) or {}).get("regras")
    else:
        avisos.append("pre_requisito_ausente(curado/requer-prove.yaml)")
    g = grafo_de_eventos(eventos, p["grafo"], contexto=p["contexto"])
    out = analises.requer_prove(g, eventos, p["contexto"], regras)
    itens = [{**i, "escore": 0 if i.get("provido_por") else 1,
              "subescores": {"recurso": i["recurso"], "provido_por": i["provido_por"], "tatica": i["tatica"]}}
             for i in out["itens"]]
    itens = C.ordenar(itens)
    notas = ["tabela embutida em cti.reconstrucao.analises.REQUER_PROVE"] if regras is None else []
    r = C.saida(itens, len(itens), notas=notas, avisos=avisos, detalhe=out["contadores"])
    r["lacunas"] = out["lacunas"]
    return r
