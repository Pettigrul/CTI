"""Anomalia sazonal por hora do dia ou hora da semana, só stdlib (C2, C3).

Simplificação transparente do STL do catálogo: o componente sazonal é a mediana de cada slot (hora ou
dia-da-semana × hora, no fuso declarado) nos buckets cobertos do aprendizado; o resíduo é `x − mediana(slot)`, e
a cerca de Tukey `Q3 + k·IQR` dos resíduos do aprendizado define o desvio. Exige `ciclos_minimos` ciclos
completos (dias ou semanas) no aprendizado; IQR = 0 é `insuficiente(iqr-zero)`.
"""
from datetime import datetime, timezone

from cti.motor.tecnicas import _comum as C

ID = "estatistica.anomalia-sazonal"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)

PARAMETROS = {
    "entidade": {"tipo": "campo", "padrao": None},
    "metrica": {"tipo": "texto", "padrao": "contagem"},
    "periodo": {"tipo": "enum", "padrao": "hora", "valores": ["hora", "hora-semana"]},
    "fuso_h": {"tipo": "numero", "padrao": 0, "faixa": [-12, 14]},
    "aprendizado": {"tipo": "mapa", "padrao": None},
    "avaliacao": {"tipo": "mapa", "padrao": None},
    "avaliacao_s": {"tipo": "inteiro", "padrao": 86400, "faixa": [3600, 2592000]},
    "ciclos_minimos": {"tipo": "inteiro", "padrao": 2, "faixa": [2, 52]},
    "k_tukey": {"tipo": "numero", "padrao": 3.0, "faixa": [1.5, 20.0]},
    "direcao": {"tipo": "enum", "padrao": "acima", "valores": ["acima", "abaixo", "ambas"]},
    "zerar_buckets_vazios": {"tipo": "booleano", "padrao": False},
    "top_n": {"tipo": "inteiro", "padrao": 50, "faixa": [1, 1000]},
}
BUCKET = 3600


def _slot(b, periodo, fuso_h):
    d = datetime.fromtimestamp(b + fuso_h * 3600, timezone.utc)
    return d.hour if periodo == "hora" else d.weekday() * 24 + d.hour


def executar(eventos, params, ctx):
    p = C.validar(params, PARAMETROS)
    C.metrica_de(p["metrica"])
    if C.truncado(ctx):
        return C.vazio_insuficiente("entrada-truncada", notas=["R-T2: entrada truncada não sustenta baseline"])
    apr_de, apr_ate, av_de, av_ate, derivado = C.janelas(p, eventos, p["avaliacao_s"])
    if apr_de is None:
        return C.vazio_insuficiente("sem-eventos")
    ciclo_s = 86400 if p["periodo"] == "hora" else 7 * 86400
    ciclos = (apr_ate - apr_de) / ciclo_s
    valores, cobertos, evs = C.serie(eventos, p["entidade"], p["metrica"], BUCKET)
    todos = C.grade(apr_de, av_ate, BUCKET)
    usar = set(todos) if p["zerar_buckets_vazios"] else cobertos
    b_apr = [b for b in todos if apr_de <= b < apr_ate and b in usar]
    b_av = [b for b in todos if av_de <= b < av_ate and b in usar]
    aprendizado = {"de": C.iso(apr_de), "ate": C.iso(apr_ate), "ciclos": C.r6(ciclos), "periodo": p["periodo"],
                   "fuso_h": p["fuso_h"], "buckets": len(b_apr), "derivado": derivado}
    notas = ["sazonal = mediana por slot; aproxima o STL do executor L-F"]
    if p["fuso_h"] == 0:
        notas.append("fuso_h = 0: slots em UTC; declare o fuso do ativo se não for UTC")
    if ciclos < p["ciclos_minimos"]:
        return C.vazio_insuficiente("cold-start", aprendizado=aprendizado,
                                    notas=notas + [f"{ciclos:.2f} ciclos no aprendizado, mínimo {p['ciclos_minimos']}"])
    entidades = sorted({k[0] for k in valores})
    itens, insuf = [], []
    for ent in entidades:
        por_slot = {}
        for b in b_apr:
            por_slot.setdefault(_slot(b, p["periodo"], p["fuso_h"]), []).append(valores.get((ent, b), 0))
        sazonal = {s: C.mediana(xs) for s, xs in por_slot.items()}
        resid = [valores.get((ent, b), 0) - sazonal[_slot(b, p["periodo"], p["fuso_h"])] for b in b_apr]
        q1, q3 = C.quantil(resid, 0.25), C.quantil(resid, 0.75)
        iqr = q3 - q1
        if iqr == 0:
            insuf.append({"chave": ent, "motivo": "iqr-zero"})
            continue
        melhor = None
        for b in b_av:
            s = _slot(b, p["periodo"], p["fuso_h"])
            if s not in sazonal:
                continue
            x = valores.get((ent, b), 0)
            r = x - sazonal[s]
            acima, abaixo = (r - q3) / iqr, (q1 - r) / iqr
            esc = {"acima": acima, "abaixo": abaixo, "ambas": max(acima, abaixo)}[p["direcao"]]
            if esc >= p["k_tukey"] and (melhor is None or esc > melhor[0]):
                melhor = (esc, b, x, r, sazonal[s], s)
        if melhor:
            esc, b, x, r, saz, s = melhor
            itens.append({"chave": ent, "escore": C.r6(esc), "base": "observado",
                          "subescores": {"valor": C.r6(x), "sazonal": C.r6(saz), "residuo": C.r6(r),
                                         "q1": C.r6(q1), "q3": C.r6(q3), "iqr": C.r6(iqr), "slot": s,
                                         "bucket": C.iso(b)},
                          "ev_refs": C.refs(evs.get((ent, b), []))})
    itens = C.ordenar(itens)
    denominador = {"ciclos": C.r6(ciclos), "buckets_baseline": len(b_apr), "buckets_avaliacao": len(b_av),
                   "entidades": len(entidades), "entidades_insuficientes": len(insuf)}
    return C.saida(itens[:p["top_n"]], len(itens), denominador=denominador, aprendizado=aprendizado,
                   corte={"k_tukey": p["k_tukey"], "direcao": p["direcao"], "top_n": p["top_n"]}, notas=notas,
                   insuficiente="iqr-zero" if insuf and not itens else None,
                   detalhe={"insuficientes": insuf})
