"""Técnica `cobertura.sonda` (ADR 0010; spec §8) no contrato das técnicas do motor.

A lógica mora em `cti.sonda.sondar` (função pura, também usada pela CLI `fonte sonda`); aqui só se adapta a
entrada e a saída ao formato do runner (`itens`, `n_total`, `observacao`, `denominador`, `insuficiente`, ...).

params:
  escopo     {entidade, janela, requisito{filtro, campos, descricao, attack}, denominador?, filtro_fonte?}
  manifesto  entrada da fonte em `cases/<id>/fontes.yaml` (retenção, latência, população, campos, ...)
  controle   positivo | positivo-de-classe | relaxado | declarado (ou lista; positivo* com `filtro`)
  limiares   sobreposição de `cobertura.limiares` (registrada por `decisao` do caso)
  top_n      itens devolvidos (padrão 20)
ctx: `agora` (ISO) para reprodutibilidade; `truncado`/`execucao_entrada` (R-T2: entrada truncada não verifica).
"""
from cti import sonda as S

ID = "cobertura.sonda"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)
PARAMETROS = {
    "escopo": {"tipo": "mapa", "obrigatorio": True},
    "manifesto": {"tipo": "mapa", "padrao": None},
    "controle": {"tipo": "controle", "padrao": None},
    "limiares": {"tipo": "mapa", "padrao": None},
    "top_n": {"tipo": "inteiro", "padrao": 20, "faixa": [1, 1000]},
}


def executar(eventos, params, ctx):
    params = dict(params or {})
    params.pop("filtro", None)
    desconhecidos = sorted(set(params) - set(PARAMETROS))
    if desconhecidos:
        raise ValueError(f"parâmetro desconhecido: {', '.join(desconhecidos)}")
    if not params.get("escopo"):
        raise ValueError("parâmetro obrigatório ausente: escopo")
    ctx = ctx or {}
    truncado = bool(ctx.get("truncado")) or str(ctx.get("execucao_entrada") or "").startswith("parcial(truncado")
    r = S.sondar(list(eventos), params["escopo"], params.get("manifesto"), params.get("controle"),
                 params.get("limiares"), agora=ctx.get("agora"))
    insuf = None
    if truncado:
        insuf = "entrada-truncada"
        r["avisos"].append("R-T2: entrada truncada não sustenta ausência; cobertura rebaixada a nao-verificada")
        r["cobertura"] = "nao-verificada"
        r["subescopos"]["nao-verificada"] += r["subescopos"]["verificada"]["entidades"]
        r["subescopos"]["verificada"] = {"entidades": [], "janela": r["janela_efetiva"], "cobertura": None}
    elif r["cobertura"].startswith("insuficiente("):
        insuf = r["cobertura"][len("insuficiente("):-1]
    top = int(params.get("top_n") or 20)
    return {"itens": r["itens"][:top], "n_total": r["n_total"], "denominador": r["denominador"],
            "aprendizado": None, "corte": None,
            "podados": {"itens_alem_do_top": max(0, len(r["itens"]) - top)},
            "observacao": r["observacao"], "notas": [r["frase"]], "insuficiente": insuf,
            "avisos": sorted(set(r["avisos"])), "cobertura": r["cobertura"], "subescopos": r["subescopos"],
            "janela_efetiva": r["janela_efetiva"], "detalhe": r}
