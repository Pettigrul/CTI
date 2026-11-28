"""Ausência depois de evento: instâncias de A sem o B esperado na janela, pela mesma chave (C1, C12, C13).

Só é negativa com cobertura da fonte de B verificada (R-V2, R-V3): por `cobertura_b` (resultado de
`cobertura.sonda`, `{estado: verificada, controle, ref}`) ou por controle positivo na própria entrada
(`controle_positivo_b`: filtro de um evento de B que tem de aparecer). Sem isso, cada A sem B sai
`sem-cobertura` (ausência de evidência), nunca `b-ausente`. A cuja janela passa do fim dos dados sai
`janela-incompleta`; janela sem nenhum evento da fonte de B sai `sem-cobertura(buraco-temporal)`.
"""
import bisect

from cti.evento import casa_filtro
from cti.motor.tecnicas import _comum as C

ID = "sequencia.ausencia"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)

PARAMETROS = {
    "a": {"tipo": "mapa", "obrigatorio": True},
    "b": {"tipo": "mapa", "obrigatorio": True},
    "chave": {"tipo": "campo", "obrigatorio": True},
    "chave_b": {"tipo": "campo", "padrao": None},
    "janela_s": {"tipo": "numero", "padrao": 3600, "faixa": [1, 2592000]},
    "tolerancia_s": {"tipo": "numero", "padrao": 0, "faixa": [0, 3600]},
    "fonte_b": {"tipo": "texto", "padrao": None},
    "cobertura_b": {"tipo": "mapa", "padrao": None},
    "controle_positivo_b": {"tipo": "mapa", "padrao": None},
    "fim_dados": {"tipo": "texto", "padrao": None},
    "top_n": {"tipo": "inteiro", "padrao": 100, "faixa": [1, 10000]},
}
ESCORE = {"b-ausente": 1.0}


def _tem_evento(ts_ordenados, de, ate):
    j = bisect.bisect_right(ts_ordenados, de)  # estritamente depois de A: A não cobre a si mesmo
    return j < len(ts_ordenados) and ts_ordenados[j] <= ate


def executar(eventos, params, ctx):
    p = C.validar(params, PARAMETROS)
    if C.truncado(ctx):
        return C.vazio_insuficiente("entrada-truncada", notas=["R-T2: entrada truncada não sustenta ausência"])
    chave_b = p["chave_b"] or p["chave"]
    fonte_b = p["fonte_b"] or (p["b"].get("fonte") if isinstance(p["b"].get("fonte"), str) else None)
    evs = sorted((e for e in eventos if e.get("ts")), key=lambda e: (C.epoch(e["ts"]), e.get("ev_ref") or ""))
    insts_a = [e for e in evs if casa_filtro(e, p["a"])]
    bs = {}
    for e in evs:
        if casa_filtro(e, p["b"]):
            k = C.valor(e, chave_b)
            if k is not None:
                bs.setdefault(k.lower(), []).append(C.epoch(e["ts"]))
    ts_fonte_b = sorted(C.epoch(e["ts"]) for e in evs if fonte_b and e.get("fonte") == fonte_b)
    fim = C.epoch(p["fim_dados"]) if p["fim_dados"] else (C.epoch(evs[-1]["ts"]) if evs else None)
    # cobertura da fonte de B
    cob = p["cobertura_b"] or {}
    avisos = []
    if str(cob.get("estado", "")).startswith("verificada"):
        cobertura = f"verificada({cob.get('controle', 'declarado')})"
    elif p["controle_positivo_b"] and any(casa_filtro(e, p["controle_positivo_b"]) for e in evs):
        cobertura = "verificada(positivo)"
    else:
        cobertura = "desconhecida"
        avisos.append("pre_requisito_ausente(cobertura.sonda)")
    itens, cont = [], {"com_b": 0, "b-ausente": 0, "sem-cobertura": 0, "sem-cobertura(buraco-temporal)": 0,
                       "janela-incompleta": 0, "sem-chave": 0}
    for a in insts_a:
        k = C.valor(a, p["chave"])
        if k is None:
            cont["sem-chave"] += 1
            continue
        ta = C.epoch(a["ts"])
        tb = bs.get(k.lower(), [])
        i = bisect.bisect_left(tb, ta - p["tolerancia_s"])
        if i < len(tb) and tb[i] <= ta + p["janela_s"]:
            cont["com_b"] += 1
            continue
        if fim is not None and ta + p["janela_s"] > fim:
            estado = "janela-incompleta"
        elif fonte_b and not _tem_evento(ts_fonte_b, ta, ta + p["janela_s"]):
            estado = "sem-cobertura(buraco-temporal)"
        elif cobertura.startswith("verificada"):
            estado = "b-ausente"
        else:
            estado = "sem-cobertura"
        cont[estado] += 1
        itens.append({"chave": f"{k}@{a['ts']}", "escore": ESCORE.get(estado), "estado": estado,
                      "base": "observado" if estado == "b-ausente" else None,
                      "subescores": {"chave": k, "ts_a": a["ts"], "janela_s": p["janela_s"]},
                      "ev_refs": C.refs([a])})
    itens = C.ordenar(itens)
    notas = []
    if cont["sem-cobertura"] or cont["sem-cobertura(buraco-temporal)"]:
        notas.append("A sem B com cobertura não verificada: ausência de evidência, não negativa (R-V2)")
    if not insts_a:
        notas.append("nenhuma instância de A na entrada")
    denominador = {"instancias_a": len(insts_a), "eventos_b": sum(len(v) for v in bs.values()),
                   "cobertura_b": cobertura, "fonte_b": fonte_b, **cont}
    insuficiente = "sem-cobertura" if (cont["sem-cobertura"] or cont["sem-cobertura(buraco-temporal)"]) \
        and not cont["b-ausente"] else None
    return C.saida(itens[:p["top_n"]], len(itens), denominador=denominador,
                   corte={"janela_s": p["janela_s"], "tolerancia_s": p["tolerancia_s"], "top_n": p["top_n"]},
                   notas=notas, avisos=avisos, insuficiente=insuficiente,
                   observacao="observado" if cont["b-ausente"] else "nao-observado",
                   detalhe={"cobertura_b": cobertura, "cobertura_ref": cob.get("ref")})
