"""Prevalência populacional: fração da população de entidades que tem o valor (C2, C3, C7).

`populacao` declarada (inventário, CMDB: número ou lista de entidades, com `populacao_fonte`) é o denominador.
Sem ela, o denominador é "entidades vistas" na entrada, declarado como tal: a prevalência fica superestimada
(P-15.6) e o resultado leva aviso. Valores com prevalência ≤ `limiar` são devolvidos como raros.
"""
from cti.motor.tecnicas import _comum as C

ID = "raridade.prevalencia"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)

PARAMETROS = {
    "valor": {"tipo": "campo", "obrigatorio": True},
    "entidade": {"tipo": "campo", "padrao": "host"},
    "populacao": {"tipo": "numero", "padrao": None, "faixa": [1, 100000000]},
    "populacao_lista": {"tipo": "lista", "padrao": None},
    "populacao_fonte": {"tipo": "texto", "padrao": None},
    "limiar": {"tipo": "numero", "padrao": 0.05, "faixa": [0.0, 1.0]},
    "min_populacao": {"tipo": "inteiro", "padrao": 10, "faixa": [2, 100000000]},
    "top_n": {"tipo": "inteiro", "padrao": 50, "faixa": [1, 1000]},
}


def executar(eventos, params, ctx):
    p = C.validar(params, PARAMETROS)
    if C.truncado(ctx):
        return C.vazio_insuficiente("entrada-truncada", notas=["R-T2: entrada truncada não sustenta prevalência"])
    por_valor, vistas, evs = {}, set(), {}
    for ev in eventos:
        ent, val = C.valor(ev, p["entidade"]), C.valor(ev, p["valor"])
        if ent is None:
            continue
        vistas.add(ent)
        if val is None:
            continue
        por_valor.setdefault(val, set()).add(ent)
        evs.setdefault(val, []).append(ev)
    avisos, notas = [], []
    lista = {str(x).lower() for x in (p["populacao_lista"] or [])}
    if lista:
        pop, tipo_pop = len(lista), "declarada"
        fora = sorted(vistas - lista)
        if fora:
            notas.append(f"{len(fora)} entidade(s) vistas fora da população declarada")
    elif p["populacao"]:
        pop, tipo_pop = int(p["populacao"]), "declarada"
    else:
        pop, tipo_pop = len(vistas), "vistas"
        avisos.append("pre_requisito_ausente(populacao)")
        notas.append("população = entidades vistas na janela: a prevalência fica superestimada")
    denominador = {"populacao": pop, "populacao_tipo": tipo_pop, "populacao_fonte": p["populacao_fonte"],
                   "entidades_vistas": len(vistas), "valores": len(por_valor), "eventos": len(eventos)}
    ts = C.extremos(eventos)
    aprendizado = {"janela": ts}
    if pop < p["min_populacao"]:
        return C.vazio_insuficiente("populacao-pequena", denominador=denominador, aprendizado=aprendizado,
                                    notas=notas + [f"população {pop} < mínimo {p['min_populacao']}"], avisos=avisos)
    itens = []
    for val, ents in por_valor.items():
        prev = len(ents) / pop
        if prev <= p["limiar"]:
            itens.append({"chave": val, "escore": C.r6(1 - prev), "base": "observado",
                          "subescores": {"prevalencia": C.r6(prev), "entidades_com_valor": len(ents),
                                         "populacao": pop},
                          "entidades": sorted(ents)[:20], "ev_refs": C.refs(evs[val])})
    itens = C.ordenar(itens)
    return C.saida(itens[:p["top_n"]], len(itens), denominador=denominador, aprendizado=aprendizado,
                   corte={"limiar": p["limiar"], "top_n": p["top_n"]}, notas=notas, avisos=avisos,
                   detalhe={"prevalencias": {v: C.r6(len(e) / pop) for v, e in sorted(por_valor.items())}
                            if len(por_valor) <= 1000 else None})
