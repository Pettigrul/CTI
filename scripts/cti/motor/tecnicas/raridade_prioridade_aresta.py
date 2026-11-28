"""Priorização por raridade de aresta (C7, C8, C15): frequência por tipo de aresta com difusão de iterações fixas,
simplificação do NoDoze (P-15.4). Sem frequência histórica (linha C2), sai `insuficiente(sem-baseline)` e só
ordena: não sustenta afirmação de raro (R-T1)."""
from cti.motor.tecnicas import _comum as C
from cti.reconstrucao import grafo_de_eventos
from cti.reconstrucao.grafo import prioridade_aresta

ID = "raridade.prioridade-aresta"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)
PARAMETROS = {
    "iteracoes": {"tipo": "inteiro", "padrao": 3, "faixa": [1, 10]},
    "amortecimento": {"tipo": "numero", "padrao": 0.5, "faixa": [0.0, 1.0]},
    "top_n": {"tipo": "inteiro", "padrao": 50, "faixa": [1, 1000]},
}
# PARAMETROS espelha o tecnicas.yaml; EXTRAS são de integração (grafo/contexto já calculados), fora do catálogo
EXTRAS = {"frequencia": {"tipo": "mapa", "padrao": None},
          "denominador": {"tipo": "inteiro", "padrao": None, "faixa": [1, 1000000000]},
          "grafo": {"tipo": "mapa", "padrao": None}}


def executar(eventos, params, ctx):
    p = C.validar(params, {**PARAMETROS, **EXTRAS})
    g = grafo_de_eventos(eventos, p["grafo"])
    out = prioridade_aresta(g, p["frequencia"], p["denominador"], p["iteracoes"], p["amortecimento"])
    ins = out["insuficiente"]
    if C.truncado(ctx):
        ins = "entrada-truncada"
    notas = ["sem baseline: ordem só para priorizar a expansão, não sustenta 'raro'"] if ins else []
    return C.saida(out["itens"][:p["top_n"]], len(out["itens"]), denominador=out["denominador"],
                   aprendizado=out["aprendizado"], notas=notas, insuficiente=ins,
                   avisos=["pre_requisito_ausente(estatistica.baseline-robusto)"] if out["insuficiente"] else [],
                   observacao="observado" if out["itens"] else "nao-observado")
