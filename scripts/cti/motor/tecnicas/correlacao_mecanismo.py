"""Junção por chave de mecanismo (C7, C8, C15): eventos × catálogo `knowledge/curado/chaves.yaml` → arestas.

Só chave `ativa` com base `relacao-comprovada` gera aresta causal (R-G1, R-V5); chave `candidata` gera pista
`correlacao-entidade` com `rel_proposta`. Sentinelas, sem-par e fora da validade são contados em `podados`.
Núcleo em `cti.reconstrucao.correlacao`.
"""
from cti.motor.tecnicas import _comum as C
from cti.reconstrucao import chaves as K
from cti.reconstrucao.base import mecanica
from cti.reconstrucao.correlacao import correlacionar

ID = "correlacao.mecanismo"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)

PARAMETROS = {
    "chaves": {"tipo": "lista", "padrao": None},
    "descartar_sentinelas": {"tipo": "booleano", "padrao": True},
    "top_n": {"tipo": "inteiro", "padrao": 50, "faixa": [1, 1000]},
}
# PARAMETROS espelha o tecnicas.yaml; EXTRAS são de integração (grafo/contexto já calculados), fora do catálogo
EXTRAS = {"estados": {"tipo": "lista", "padrao": ["ativa", "candidata"]}}


def executar(eventos, params, ctx):
    p = C.validar(params, {**PARAMETROS, **EXTRAS})
    catalogo = K.carregar()
    escolhidas = p["chaves"]
    if escolhidas and all(isinstance(c, dict) for c in escolhidas):
        chaves = escolhidas
    elif escolhidas:
        chaves = [c for c in catalogo if c["id"] in set(escolhidas)]
    else:
        chaves = catalogo
    erros = K.validar(chaves)
    if erros:
        raise C.ErroParametro("catálogo de chaves inválido: " + "; ".join(erros[:5]))
    notas = []
    if not p["descartar_sentinelas"]:
        notas.append("sentinela nunca casa (R-G1): descartar_sentinelas=false só é registrado, não aplicado")
    if C.truncado(ctx):
        notas.append("entrada truncada: sem-par e contagens são cota inferior (R-T2)")
    out = correlacionar(eventos, chaves, estados=tuple(p["estados"]))
    itens = [{"chave": a["id"], "escore": a["n_eventos"], "base": a["base"], "ev_refs": a["sustentada_por"][:3],
              "subescores": {"de": a["de"], "para": a["para"], "rel": a["rel"], "chave": a["chave"],
                             "mecanismo": a.get("mecanismo"), "dt_s": a["dt_s"]}} for a in out["arestas"]]
    itens = C.ordenar(itens)
    causais = sum(1 for a in out["arestas"] if mecanica(a))
    r = C.saida(itens[:p["top_n"]], len(itens), denominador={"eventos": len(eventos), "chaves": len(chaves)},
                podados=out["podados"], notas=notas,
                detalhe={"contadores": out["contadores"], "arestas_mecanismo": causais,
                         "pistas": len(out["arestas"]) - causais})
    r["arestas"], r["nos"] = out["arestas"], out["nos"]
    return r
