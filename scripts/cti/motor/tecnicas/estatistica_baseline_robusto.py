"""Baseline e desvio robusto: mediana e MAD por entidade, com período de aprendizado declarado (C1, C2, C3).

Série regular por entidade (`op.serie` simplificada) → para cada bucket da avaliação, z robusto
`(x − mediana) / (1,4826 · MAD)` contra os buckets cobertos do aprendizado. MAD = 0 é `insuficiente(mad-zero)`,
nunca z = 0 nem infinito. Bucket sem nenhum evento na entrada é buraco (excluído), não zero, salvo
`zerar_buckets_vazios: true` quando a cobertura por bucket é conhecida.
"""
from cti.motor.tecnicas import _comum as C

ID = "estatistica.baseline-robusto"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)

PARAMETROS = {
    "entidade": {"tipo": "campo", "padrao": "host"},
    "metrica": {"tipo": "texto", "padrao": "contagem"},
    "bucket_s": {"tipo": "inteiro", "padrao": 3600, "faixa": [60, 86400]},
    "aprendizado": {"tipo": "mapa", "padrao": None},
    "avaliacao": {"tipo": "mapa", "padrao": None},
    "avaliacao_s": {"tipo": "inteiro", "padrao": 86400, "faixa": [60, 2592000]},
    "min_buckets": {"tipo": "inteiro", "padrao": 20, "faixa": [5, 100000]},
    "limiar_z": {"tipo": "numero", "padrao": 3.5, "faixa": [2.0, 50.0]},
    "direcao": {"tipo": "enum", "padrao": "acima", "valores": ["acima", "abaixo", "ambas"]},
    "zerar_buckets_vazios": {"tipo": "booleano", "padrao": False},
    "top_n": {"tipo": "inteiro", "padrao": 50, "faixa": [1, 1000]},
}


def executar(eventos, params, ctx):
    p = C.validar(params, PARAMETROS)
    C.metrica_de(p["metrica"])
    if C.truncado(ctx):
        return C.vazio_insuficiente("entrada-truncada", notas=["R-T2: entrada parcial(truncado) não sustenta baseline"])
    apr_de, apr_ate, av_de, av_ate, derivado = C.janelas(p, eventos, p["avaliacao_s"])
    if apr_de is None:
        return C.vazio_insuficiente("sem-eventos")
    valores, cobertos, evs = C.serie(eventos, p["entidade"], p["metrica"], p["bucket_s"])
    todos = C.grade(apr_de, av_ate, p["bucket_s"])
    usar = set(todos) if p["zerar_buckets_vazios"] else cobertos
    b_apr = [b for b in todos if apr_de <= b < apr_ate and b in usar]
    b_av = [b for b in todos if av_de <= b < av_ate and b in usar]
    sem_cob = sum(1 for b in todos if b not in usar)
    entidades = sorted({k[0] for k in valores})
    aprendizado = {"de": C.iso(apr_de), "ate": C.iso(apr_ate), "buckets": len(b_apr), "bucket_s": p["bucket_s"],
                   "escala_mad": C.ESCALA_MAD, "derivado": derivado,
                   "preenchimento": "zero" if p["zerar_buckets_vazios"] else "buraco-excluido"}
    notas = []
    if derivado:
        notas.append("aprendizado derivado da entrada (não declarado): avaliação = último avaliacao_s")
    if len(b_apr) < p["min_buckets"]:
        return C.vazio_insuficiente(
            "cold-start", aprendizado=aprendizado, notas=notas + [f"{len(b_apr)} buckets cobertos no aprendizado,"
                                                                  f" mínimo {p['min_buckets']}"],
            denominador={"buckets_baseline": len(b_apr), "entidades": len(entidades)})
    itens, insuf = [], []
    zerados = 0
    for ent in entidades:
        base = [valores.get((ent, b), 0) for b in b_apr]
        zerados += sum(1 for x in base if x == 0)
        med = C.mediana(base)
        madn = C.mad(base, med) * C.ESCALA_MAD
        if madn == 0:
            # Sem dispersão no aprendizado o z não existe: insuficiente(mad-zero), nunca 0 nem infinito.
            difere = [b for b in b_av if valores.get((ent, b), 0) != med]
            if difere:
                insuf.append({"chave": ent, "motivo": "mad-zero", "mediana": C.r6(med),
                              "valor": C.r6(valores.get((ent, difere[0]), 0)), "bucket": C.iso(difere[0])})
            continue
        melhor = None
        for b in b_av:
            x = valores.get((ent, b), 0)
            z = (x - med) / madn
            alvo = {"acima": z, "abaixo": -z, "ambas": abs(z)}[p["direcao"]]
            if alvo >= p["limiar_z"] and (melhor is None or alvo > melhor[0]):
                melhor = (alvo, b, x, z)
        if melhor is None:
            continue
        alvo, b, x, z = melhor
        itens.append({"chave": ent, "escore": C.r6(alvo), "base": "observado",
                      "subescores": {"z": C.r6(z), "valor": C.r6(x), "mediana": C.r6(med),
                                     "mad_escalado": C.r6(madn), "bucket": C.iso(b)},
                      "ev_refs": C.refs(evs.get((ent, b), []))})
    itens = C.ordenar(itens)
    n_total = len(itens)
    if insuf:
        notas.append(f"{len(insuf)} entidade(s) com MAD = 0 e valor diferente da mediana: insuficiente(mad-zero)")
    denominador = {"buckets_baseline": len(b_apr), "buckets_avaliacao": len(b_av), "buckets_zerados": zerados,
                   "buckets_sem_cobertura": sem_cob, "entidades": len(entidades), "eventos": len(eventos),
                   "entidades_insuficientes": len(insuf)}
    insuficiente = "mad-zero" if insuf and not itens else None
    return C.saida(itens[:p["top_n"]], n_total, denominador=denominador, aprendizado=aprendizado,
                   corte={"limiar_z": p["limiar_z"], "direcao": p["direcao"], "top_n": p["top_n"]},
                   notas=notas, insuficiente=insuficiente,
                   detalhe={"insuficientes": sorted(insuf, key=lambda i: i["chave"])})
