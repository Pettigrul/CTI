"""Periodicidade (beaconing) por par origem → destino, reimplementada da descrição do método da RITA (C1, C3).

Nenhum código da RITA (GPL) foi copiado (P-15.5). Por par com pelo menos `min_conexoes` timestamps:
- dispersão dos intervalos: assimetria de Bowley `(Q1 + Q3 − 2·Q2)/(Q3 − Q1)` → `1 − |skew|`; MAD sobre a
  mediana → `1 − MAD/mediana`; coeficiente de variação → `1 − CV` (cada um limitado a [0, 1]);
- tamanho (se `tamanho` existe): as mesmas medidas de assimetria e MAD sobre os bytes;
- duração: fração da janela coberta entre a primeira e a última conexão (beacon persiste).
O escore é a média de dispersão, duração e tamanho (quando há). Sem poda prévia de hubs e destinos populares
(`excluir_destinos`, `prevalencia_max`), o resultado leva `pre_requisito_ausente(raridade.poda-hubs)`.
Beacon mais lento que `janela_s / min_conexoes` fica invisível: os pares abaixo do mínimo são contados.
"""
from cti.motor.tecnicas import _comum as C

ID = "temporal.periodicidade"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)

PARAMETROS = {
    "origem": {"tipo": "campo", "padrao": "src_ip"},
    "destino": {"tipo": "campo", "padrao": "dst_ip"},
    "tamanho": {"tipo": "campo", "padrao": "bytes_out"},
    "min_conexoes": {"tipo": "inteiro", "padrao": 4, "faixa": [4, 1000000]},
    "max_timestamps": {"tipo": "inteiro", "padrao": 86400, "faixa": [10, 1000000]},
    "limiar": {"tipo": "numero", "padrao": 0.8, "faixa": [0.0, 1.0]},
    "janela_s": {"tipo": "inteiro", "padrao": None, "faixa": [60, 31536000]},
    "excluir_destinos": {"tipo": "lista", "padrao": None},
    "prevalencia_max": {"tipo": "numero", "padrao": None, "faixa": [0.0, 1.0]},
    "top_n": {"tipo": "inteiro", "padrao": 50, "faixa": [1, 1000]},
}


def _clamp(x):
    return max(0.0, min(1.0, x))


def _bowley(xs):
    q1, q2, q3 = C.quantil(xs, 0.25), C.quantil(xs, 0.5), C.quantil(xs, 0.75)
    return 0.0 if q3 == q1 else (q1 + q3 - 2 * q2) / (q3 - q1)


def _madm(xs):
    m = C.mediana(xs)
    if m is None or m <= 0:
        return 0.0
    return _clamp(1 - C.mad(xs, m) / m)


def executar(eventos, params, ctx):
    p = C.validar(params, PARAMETROS)
    pares, origens_por_dst, todas_origens, ts_todos = {}, {}, set(), []
    for ev in eventos:
        t = C.epoch(ev.get("ts"))
        o, d = C.valor(ev, p["origem"]), C.valor(ev, p["destino"])
        if t is None or o is None or d is None:
            continue
        ts_todos.append(t)
        todas_origens.add(o)
        origens_por_dst.setdefault(d, set()).add(o)
        pares.setdefault((o, d), []).append((t, C.numero(ev, p["tamanho"]) if p["tamanho"] else None, ev))
    janela = p["janela_s"] or ((max(ts_todos) - min(ts_todos)) if len(ts_todos) > 1 else 0)
    excluir = {str(x).lower() for x in (p["excluir_destinos"] or [])}
    avisos, notas, podados = [], [], {}
    if not excluir and p["prevalencia_max"] is None:
        avisos.append("pre_requisito_ausente(raridade.poda-hubs)")
        notas.append("destinos populares e hubs não foram podados: beacon legítimo (atualização, telemetria) "
                     "pode aparecer")
    if C.truncado(ctx):
        notas.append("entrada truncada: intervalos podem ter buracos artificiais")
    itens, abaixo = [], 0
    for (o, d), obs in pares.items():
        prev = len(origens_por_dst[d]) / len(todas_origens)
        if d.lower() in excluir:
            podados["hub-excluido"] = podados.get("hub-excluido", 0) + 1
            continue
        if p["prevalencia_max"] is not None and prev > p["prevalencia_max"]:
            podados["prevalencia"] = podados.get("prevalencia", 0) + 1
            continue
        if len(obs) < p["min_conexoes"]:
            abaixo += 1
            continue
        obs.sort(key=lambda x: (x[0], x[2].get("ev_ref") or ""))
        if len(obs) > p["max_timestamps"]:
            podados["teto-timestamps"] = podados.get("teto-timestamps", 0) + 1
            obs = obs[:p["max_timestamps"]]
        ts = [x[0] for x in obs]
        dif = [b - a for a, b in zip(ts, ts[1:])]
        m = C.media(dif)
        cv = C.desvio(dif) / m if m and m > 0 else None
        s_skew = _clamp(1 - abs(_bowley(dif)))
        s_madm = _madm(dif)
        s_cv = _clamp(1 - cv) if cv is not None else 0.0
        s_disp = (s_skew + s_madm + s_cv) / 3
        s_dur = _clamp((ts[-1] - ts[0]) / janela) if janela > 0 else 0.0
        tam = [x[1] for x in obs if x[1] is not None]
        sub = {"dispersao": C.r6(s_disp), "skew": C.r6(s_skew), "madm": C.r6(s_madm), "cv": C.r6(cv),
               "duracao": C.r6(s_dur), "conexoes": len(ts), "intervalo_mediano_s": C.r6(C.mediana(dif)),
               "prevalencia_destino": C.r6(prev)}
        comps = [s_disp, s_dur]
        if len(tam) >= p["min_conexoes"]:
            s_tam = (_clamp(1 - abs(_bowley(tam))) + _madm(tam)) / 2 if max(tam) > 0 else 1.0
            sub["tamanho"] = C.r6(s_tam)
            comps.append(s_tam)
        esc = sum(comps) / len(comps)
        if esc >= p["limiar"]:
            itens.append({"chave": f"{o}->{d}", "escore": C.r6(esc), "base": "observado", "subescores": sub,
                          "ev_refs": C.refs([x[2] for x in obs])})
    itens = C.ordenar(itens)
    denominador = {"pares": len(pares), "pares_avaliados": len(pares) - abaixo - sum(
        v for k, v in podados.items() if k != "teto-timestamps"), "pares_abaixo_minimo": abaixo,
                   "origens": len(todas_origens), "destinos": len(origens_por_dst), "janela_s": C.r6(janela)}
    if abaixo:
        notas.append(f"{abaixo} par(es) com menos de {p['min_conexoes']} conexões: periodicidade não avaliável")
    return C.saida(itens[:p["top_n"]], len(itens), denominador=denominador,
                   aprendizado={"janela_s": C.r6(janela)},
                   corte={"limiar": p["limiar"], "min_conexoes": p["min_conexoes"], "top_n": p["top_n"]},
                   podados=podados, notas=notas, avisos=avisos)
