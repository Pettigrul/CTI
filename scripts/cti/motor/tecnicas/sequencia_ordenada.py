"""Sequência ordenada com janela (C1, C8, C13): passos (filtros comuns) → instâncias com Δt e a relação de cada
par de passos (R-T3): `relacao-comprovada(chave)` com chave do catálogo, `correlacao-entidade` com entidade
compartilhada, `precede` (`correlacao-temporal`) só acima da tolerância de relógio; abaixo, ordem `indeterminada`.
Núcleo em `cti.reconstrucao.correlacao.sequencia`.
"""
from cti.motor.tecnicas import _comum as C
from cti.reconstrucao.base import ORDEM_BASE, causais
from cti.reconstrucao.correlacao import sequencia

ID = "sequencia.ordenada"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)

PARAMETROS = {
    "passos": {"tipo": "lista", "obrigatorio": True},
    "chave": {"tipo": "campo", "obrigatorio": True},
    "janela_s": {"tipo": "numero", "padrao": 3600, "faixa": [1, 2592000]},
    "tolerancias": {"tipo": "mapa", "padrao": None},
    "teto_estado": {"tipo": "inteiro", "padrao": 100000, "faixa": [100, 10000000]},
    "top_n": {"tipo": "inteiro", "padrao": 50, "faixa": [1, 1000]},
}
# PARAMETROS espelha o tecnicas.yaml; EXTRAS são de integração (grafo/contexto já calculados), fora do catálogo
EXTRAS = {"mesma_fonte_s": {"tipo": "numero", "padrao": 0.0, "faixa": [0.0, 3600.0]}}


def executar(eventos, params, ctx):
    p = C.validar(params, {**PARAMETROS, **EXTRAS})
    if len(p["passos"]) < 2:
        raise C.ErroParametro("passos: pelo menos dois")
    for i, passo in enumerate(p["passos"]):
        if not isinstance(passo, dict) or not passo.get("filtro"):
            raise C.ErroParametro(f"passos[{i}]: falta `filtro` (sem ele o passo casaria com todos os eventos)")
    agrupar = None if p["chave"] in ("*", "", None) else p["chave"]
    if isinstance(agrupar, list):
        agrupar = agrupar[0]
    if isinstance(agrupar, str) and agrupar.startswith("ent:"):
        agrupar = agrupar[4:].split(":")[0]
    out = sequencia(eventos, p["passos"], p["janela_s"], p["tolerancias"], p["mesma_fonte_s"], agrupar,
                    teto_instancias=p["teto_estado"])
    itens, arestas = [], []
    for inst in out["instancias"]:
        bases = [x["base"] for x in inst["pares"]]
        fraca = min((b for b in bases), key=lambda b: ORDEM_BASE.index(b) if b else -1) if bases else None
        itens.append({"chave": "|".join(inst["eventos"]), "escore": C.r6(-inst["duracao_s"]), "base": fraca,
                      "ev_refs": inst["eventos"][:3],
                      "subescores": {"duracao_s": inst["duracao_s"], "pares": inst["pares"], "grupo": inst["grupo"]}})
        for x in inst["pares"]:
            if not x["base"]:
                continue
            if x["rel"] in causais() and x["base"] != "relacao-comprovada":
                raise AssertionError("R-T3: aresta causal sem chave")  # defesa em profundidade
            arestas.append({"de": f"evento:{x['de']}", "para": f"evento:{x['para']}", "rel": x["rel"],
                            "base": x["base"], "mecanismo": x.get("mecanismo"), "ordem": x["ordem"],
                            "dt_s": x["dt_s"], "sustentada_por": sorted({x["de"], x["para"]})})
    itens = C.ordenar(itens)
    notas = ["tolerância 'desconhecida' entre fontes = ordem indeterminada (R-T3)"]
    if not p["tolerancias"]:
        notas.append("sem tolerâncias declaradas (temporal.relogio): toda ordem entre fontes sai indeterminada")
    r = C.saida(itens[:p["top_n"]], len(itens), denominador={"por_passo": out["por_passo"]}, podados=out["podados"],
                notas=notas, avisos=[] if p["tolerancias"] else ["pre_requisito_ausente(temporal.relogio)"])
    r["arestas"] = arestas
    return r
