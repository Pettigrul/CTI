"""Perfil de horário: histograma hora (ou hora × dia da semana) da entidade contra o próprio aprendizado (C1-C3).

Para cada entidade, a fração dos eventos do aprendizado em cada slot, no fuso declarado (`fuso_h`; o padrão é UTC
e isso é avisado). Evento da avaliação num slot com fração < `limiar_fracao` é atividade em horário incomum.
Entidade com aprendizado efetivo < `min_dias` ou < `min_eventos_aprendizado` eventos vai para `insuficientes`
(cold start), nunca para "normal".
"""
from datetime import datetime, timezone

from cti.motor.tecnicas import _comum as C

ID = "temporal.perfil-horario"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)

PARAMETROS = {
    "entidade": {"tipo": "campo", "padrao": "usuario"},
    "granularidade": {"tipo": "enum", "padrao": "hora", "valores": ["hora", "hora-semana"]},
    "fuso_h": {"tipo": "numero", "padrao": 0, "faixa": [-12, 14]},
    "aprendizado": {"tipo": "mapa", "padrao": None},
    "avaliacao": {"tipo": "mapa", "padrao": None},
    "avaliacao_s": {"tipo": "inteiro", "padrao": 86400, "faixa": [3600, 2592000]},
    "min_dias": {"tipo": "numero", "padrao": 14, "faixa": [1, 365]},
    "min_eventos_aprendizado": {"tipo": "inteiro", "padrao": 20, "faixa": [1, 1000000]},
    "limiar_fracao": {"tipo": "numero", "padrao": 0.02, "faixa": [0.0, 0.5]},
    "top_n": {"tipo": "inteiro", "padrao": 50, "faixa": [1, 1000]},
}


def _slot(t, gran, fuso_h):
    d = datetime.fromtimestamp(t + fuso_h * 3600, timezone.utc)
    return d.hour if gran == "hora" else d.weekday() * 24 + d.hour


def executar(eventos, params, ctx):
    p = C.validar(params, PARAMETROS)
    if C.truncado(ctx):
        return C.vazio_insuficiente("entrada-truncada", notas=["R-T2: entrada truncada não sustenta baseline"])
    apr_de, apr_ate, av_de, av_ate, derivado = C.janelas(p, eventos, p["avaliacao_s"])
    if apr_de is None:
        return C.vazio_insuficiente("sem-eventos")
    apr, aval = {}, {}
    for ev in eventos:
        t, ent = C.epoch(ev.get("ts")), C.valor(ev, p["entidade"])
        if t is None or ent is None:
            continue
        if apr_de <= t < apr_ate:
            apr.setdefault(ent, []).append(t)
        elif av_de <= t < av_ate:
            aval.setdefault(ent, []).append((t, ev))
    notas = []
    if p["fuso_h"] == 0:
        notas.append("fuso_h = 0: slots em UTC; declare o fuso do ativo (horário de verão não é tratado)")
    itens, insuf = [], []
    for ent in sorted(aval):
        ts_apr = apr.get(ent, [])
        dias = (apr_ate - min(ts_apr)) / 86400 if ts_apr else 0.0
        if dias < p["min_dias"] or len(ts_apr) < p["min_eventos_aprendizado"]:
            insuf.append({"chave": ent, "motivo": "cold-start", "dias_aprendizado": C.r6(dias),
                          "eventos_aprendizado": len(ts_apr)})
            continue
        hist = {}
        for t in ts_apr:
            s = _slot(t, p["granularidade"], p["fuso_h"])
            hist[s] = hist.get(s, 0) + 1
        fora = []
        for t, ev in aval[ent]:
            s = _slot(t, p["granularidade"], p["fuso_h"])
            frac = hist.get(s, 0) / len(ts_apr)
            if frac < p["limiar_fracao"]:
                fora.append((s, frac, ev))
        if not fora:
            continue
        slots = sorted({s for s, _, _ in fora})
        menor = min(f for _, f, _ in fora)
        itens.append({"chave": ent, "escore": C.r6(1 - menor), "base": "observado",
                      "subescores": {"slots_incomuns": slots, "fracao_minima": C.r6(menor),
                                     "eventos_fora": len(fora), "eventos_avaliacao": len(aval[ent]),
                                     "eventos_aprendizado": len(ts_apr), "dias_aprendizado": C.r6(dias)},
                      "ev_refs": C.refs([e for _, _, e in fora])})
    itens = C.ordenar(itens)
    aprendizado = {"de": C.iso(apr_de), "ate": C.iso(apr_ate), "derivado": derivado, "fuso_h": p["fuso_h"],
                   "granularidade": p["granularidade"], "min_dias": p["min_dias"]}
    denominador = {"entidades_avaliadas": len(aval) - len(insuf), "entidades_insuficientes": len(insuf),
                   "eventos": len(eventos), "slots": 24 if p["granularidade"] == "hora" else 168}
    return C.saida(itens[:p["top_n"]], len(itens), denominador=denominador, aprendizado=aprendizado,
                   corte={"limiar_fracao": p["limiar_fracao"], "top_n": p["top_n"]}, notas=notas,
                   insuficiente="cold-start" if insuf and not itens and len(insuf) == len(aval) else None,
                   detalhe={"insuficientes": insuf})
