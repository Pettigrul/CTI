"""First seen e valor novo por entidade × valor, depois de um aprendizado declarado (C1, C2, C3).

Um par (entidade, valor) é novo quando aparece na avaliação e não aparece no aprendizado nem no baseline
persistente do caso (`baseline_vistos`). "Novo" vale só para o aprendizado efetivo, que é declarado no artefato:
aprendizado efetivo menor que `min_dias_aprendizado` é `insuficiente(cold-start)` (R-T1).
"""
from cti.motor.tecnicas import _comum as C

ID = "raridade.first-seen"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)

PARAMETROS = {
    "entidade": {"tipo": "campo", "padrao": "host"},
    "valor": {"tipo": "campo", "obrigatorio": True},
    "aprendizado": {"tipo": "mapa", "padrao": None},
    "avaliacao": {"tipo": "mapa", "padrao": None},
    "avaliacao_s": {"tipo": "inteiro", "padrao": 86400, "faixa": [60, 2592000]},
    "min_dias_aprendizado": {"tipo": "numero", "padrao": 3, "faixa": [0.04, 365]},
    "baseline_vistos": {"tipo": "lista", "padrao": None},
    "top_n": {"tipo": "inteiro", "padrao": 50, "faixa": [1, 1000]},
}


def executar(eventos, params, ctx):
    p = C.validar(params, PARAMETROS)
    if C.truncado(ctx):
        return C.vazio_insuficiente("entrada-truncada", notas=["R-T2: entrada truncada não sustenta first seen"])
    apr_de, apr_ate, av_de, av_ate, derivado = C.janelas(p, eventos, p["avaliacao_s"])
    if apr_de is None:
        return C.vazio_insuficiente("sem-eventos")
    ts_apr = [C.epoch(e["ts"]) for e in eventos if e.get("ts") and apr_de <= C.epoch(e["ts"]) < apr_ate]
    inicio_efetivo = max(apr_de, min(ts_apr)) if ts_apr else apr_ate
    dias_efetivos = max(0.0, (apr_ate - inicio_efetivo) / 86400)
    vistos_ext = {str(x) for x in (p["baseline_vistos"] or [])}
    aprendizado = {"de": C.iso(apr_de), "ate": C.iso(apr_ate), "dias_declarados": C.r6((apr_ate - apr_de) / 86400),
                   "dias_efetivos": C.r6(dias_efetivos), "derivado": derivado,
                   "baseline_persistente": len(vistos_ext), "cold_start": dias_efetivos < p["min_dias_aprendizado"]}
    if dias_efetivos < p["min_dias_aprendizado"] and not vistos_ext:
        return C.vazio_insuficiente("cold-start", aprendizado=aprendizado,
                                    notas=[f"aprendizado efetivo de {dias_efetivos:.2f} dias, mínimo "
                                           f"{p['min_dias_aprendizado']}: 'novo' não é afirmável"])
    aprendidos, novos, ent_por_valor, entidades = set(vistos_ext), {}, {}, set()
    for ev in eventos:
        t = C.epoch(ev.get("ts"))
        ent, val = C.valor(ev, p["entidade"]), C.valor(ev, p["valor"])
        if t is None or ent is None or val is None:
            continue
        entidades.add(ent)
        ent_por_valor.setdefault(val, set()).add(ent)
        chave = val if p["entidade"] is None else f"{ent}|{val}"
        if apr_de <= t < apr_ate:
            aprendidos.add(chave)
        elif av_de <= t < av_ate:
            novos.setdefault(chave, []).append(ev)
    itens = []
    for chave, evs in novos.items():
        if chave in aprendidos:
            continue
        val = chave.split("|", 1)[1] if p["entidade"] is not None else chave
        n_ent = len(ent_por_valor.get(val, ()))
        itens.append({"chave": chave, "escore": C.r6(1.0 / max(n_ent, 1)), "base": "observado",
                      "subescores": {"first_seen": min(evs, key=lambda e: C.epoch(e["ts"]))["ts"], "eventos": len(evs),
                                     "entidades_com_valor": n_ent},
                      "ev_refs": C.refs(evs)})
    itens = sorted(itens, key=lambda i: (-i["escore"], C.epoch(i["subescores"]["first_seen"]), i["chave"]))
    denominador = {"chaves_no_baseline": len(aprendidos), "chaves_na_avaliacao": len(novos),
                   "entidades": len(entidades), "valores": len(ent_por_valor), "eventos": len(eventos)}
    notas = []
    if aprendizado["cold_start"]:
        notas.append("aprendizado efetivo curto, compensado só pelo baseline persistente declarado")
    if derivado:
        notas.append("aprendizado derivado da entrada (não declarado)")
    return C.saida(itens[:p["top_n"]], len(itens), denominador=denominador, aprendizado=aprendizado,
                   corte={"top_n": p["top_n"]}, notas=notas)
