"""Anomalia multivariada simples e explicável: z robusto combinado por entidade, só stdlib (C3).

Matriz entidade × features na janela (`contagem`, `soma:<campo>`, `distintos:<campo>`). Para cada feature, o z
robusto da entidade contra a população de entidades `(x − mediana) / (1,4826 · MAD)`; com MAD = 0 usa
`1,2533 · desvio médio absoluto` (declarado em `detalhe.escalas`), e com os dois nulos a feature sai do escore.
O escore é a raiz da média dos z² (só a parte na direção pedida), e as features de maior peso vão no item.
É lead: a base máxima é `inferencia`, nunca relação.
"""
import math

from cti.motor.tecnicas import _comum as C

ID = "estatistica.anomalia-multivariada"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)

PARAMETROS = {
    "entidade": {"tipo": "campo", "padrao": "host"},
    "features": {"tipo": "lista", "obrigatorio": True},
    "min_entidades": {"tipo": "inteiro", "padrao": 10, "faixa": [5, 1000000]},
    "limiar": {"tipo": "numero", "padrao": 3.0, "faixa": [1.0, 50.0]},
    "direcao": {"tipo": "enum", "padrao": "acima", "valores": ["acima", "ambas"]},
    "top_features": {"tipo": "inteiro", "padrao": 3, "faixa": [1, 20]},
    "top_n": {"tipo": "inteiro", "padrao": 50, "faixa": [1, 1000]},
}
ESCALA_MEANAD = 1.2533


def _feature(evs, f):
    tipo, campo = C.metrica_de(f)
    if tipo == "contagem":
        return float(len(evs))
    if tipo == "soma":
        return float(sum(x for x in (C.numero(e, campo) for e in evs) if x is not None))
    return float(len({v for v in (C.valor(e, campo) for e in evs) if v is not None}))


def executar(eventos, params, ctx):
    p = C.validar(params, PARAMETROS)
    for f in p["features"]:
        C.metrica_de(f)
    if C.truncado(ctx):
        return C.vazio_insuficiente("entrada-truncada", notas=["R-T2: entrada truncada não sustenta contagem"])
    por_ent = {}
    for ev in eventos:
        ent = C.valor(ev, p["entidade"])
        if ent is not None:
            por_ent.setdefault(ent, []).append(ev)
    entidades = sorted(por_ent)
    ts = C.extremos(eventos)
    aprendizado = {"tipo": "transversal", "janela": ts,
                   "nota": "população = entidades vistas na mesma janela"}
    denominador = {"entidades": len(entidades), "features": len(p["features"]), "eventos": len(eventos)}
    if len(entidades) < p["min_entidades"]:
        return C.vazio_insuficiente("populacao-pequena", denominador=denominador, aprendizado=aprendizado,
                                    notas=[f"{len(entidades)} entidades, mínimo {p['min_entidades']}"])
    matriz = {ent: [_feature(por_ent[ent], f) for f in p["features"]] for ent in entidades}
    centros, escalas, excluidas = [], [], []
    for j, f in enumerate(p["features"]):
        col = [matriz[e][j] for e in entidades]
        med = C.mediana(col)
        esc = C.mad(col, med) * C.ESCALA_MAD
        tipo_esc = "mad"
        if esc == 0:
            esc = C.media([abs(x - med) for x in col]) * ESCALA_MEANAD
            tipo_esc = "desvio-medio"
        if esc == 0:
            excluidas.append(f)
            tipo_esc = "nula"
        centros.append(med)
        escalas.append({"feature": f, "mediana": C.r6(med), "escala": C.r6(esc), "tipo": tipo_esc})
    ativas = [j for j, f in enumerate(p["features"]) if f not in excluidas]
    if not ativas:
        return C.vazio_insuficiente("mad-zero", denominador=denominador, aprendizado=aprendizado,
                                    detalhe={"escalas": escalas})
    itens = []
    for ent in entidades:
        zs = {}
        for j in ativas:
            z = (matriz[ent][j] - centros[j]) / escalas[j]["escala"]
            zs[p["features"][j]] = z
        parte = [max(z, 0.0) if p["direcao"] == "acima" else abs(z) for z in zs.values()]
        esc = math.sqrt(sum(x * x for x in parte) / len(parte))
        if esc < p["limiar"]:
            continue
        pesos = sorted(zs.items(), key=lambda kv: (-abs(kv[1]), kv[0]))[:p["top_features"]]
        itens.append({"chave": ent, "escore": C.r6(esc), "base": "inferencia",
                      "subescores": {f: C.r6(z) for f, z in sorted(zs.items())},
                      "features_peso": [{"feature": f, "z": C.r6(z)} for f, z in pesos],
                      "valores": {f: C.r6(matriz[ent][j]) for j, f in enumerate(p["features"])},
                      "ev_refs": C.refs(por_ent[ent])})
    itens = C.ordenar(itens)
    notas = ["escore transparente (z robusto combinado); continua lead até confirmação por passo"]
    if excluidas:
        notas.append(f"features sem dispersão, fora do escore: {', '.join(excluidas)}")
    return C.saida(itens[:p["top_n"]], len(itens), denominador=denominador, aprendizado=aprendizado,
                   corte={"limiar": p["limiar"], "direcao": p["direcao"], "top_n": p["top_n"]}, notas=notas,
                   detalhe={"escalas": escalas, "semente": (ctx or {}).get("semente")})
