"""Alcance em grafo de acesso (C15): o que a conta comprometida alcança. Acesso observado nos eventos (logon e
app) e acesso potencial no export AD/IAM/BloodHound (`acesso`). O potencial nunca é comprometimento (P-37.2)."""
from cti.motor.tecnicas import _comum as C
from cti.reconstrucao.analises import alcance_acesso

ID = "grafo.alcance-acesso"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)
PARAMETROS = {
    "principal": {"tipo": "texto", "obrigatorio": True},
    "max_nos": {"tipo": "inteiro", "padrao": 200, "faixa": [1, 100000]},
    "max_saltos": {"tipo": "inteiro", "padrao": 3, "faixa": [1, 20]},
}
# PARAMETROS espelha o tecnicas.yaml; EXTRAS são de integração (grafo/contexto já calculados), fora do catálogo
EXTRAS = {"acesso": {"tipo": "mapa", "padrao": None}}


def executar(eventos, params, ctx):
    p = C.validar(params, {**PARAMETROS, **EXTRAS})
    conta = p["principal"].split(":", 1)[1] if p["principal"].startswith("usuario:") else p["principal"]
    out = alcance_acesso(eventos, [conta], {"acesso_potencial": p["acesso"]} if p["acesso"] is not None else {})
    itens = [{**i, "escore": 1 if i["tipo"] == "observado" else 0,
              "subescores": {"tipo": i["tipo"], "alvo": i["alvo"], "via": i.get("via")}} for i in out["itens"]]
    itens = C.ordenar(itens)
    podados = {"teto-nos": max(0, len(itens) - p["max_nos"])} if len(itens) > p["max_nos"] else {}
    avisos = [] if p["acesso"] is not None else ["pre_requisito_ausente(export-de-acesso)"]
    return C.saida(itens[:p["max_nos"]], len(itens), podados=podados, notas=out["notas"], avisos=avisos,
                   detalhe={"observados": sum(1 for i in itens if i["tipo"] == "observado"),
                            "potenciais": sum(1 for i in itens if i["tipo"] == "potencial")})
