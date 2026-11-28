"""Mudança de regime em série de volume por CUSUM bilateral, só stdlib (C2, C3, C12).

Série regular por entidade (padrão: por `fonte`, o que detecta fonte silenciosa). A referência são os primeiros
`referencia_buckets` buckets: média robusta = mediana, escala = max(1,4826·MAD, √mediana, `sigma_min`) — o piso
de Poisson evita escala nula em série constante e é declarado. CUSUM com folga `k` e limiar `h` (em escalas),
fixados nos parâmetros antes de ver o dado (R-T7). A cada alarme a referência passa a ser o novo segmento. Os
itens são os pontos de mudança com direção e magnitude; queda para média zero sai com `silencio: true`.
Buckets vazios viram zero (`zerar_buckets_vazios`, padrão true): aqui o zero é o sinal, não a saúde.
"""
import math

from cti.motor.tecnicas import _comum as C

ID = "temporal.mudanca-regime"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)

PARAMETROS = {
    "entidade": {"tipo": "campo", "padrao": "fonte"},
    "metrica": {"tipo": "texto", "padrao": "contagem"},
    "bucket_s": {"tipo": "inteiro", "padrao": 3600, "faixa": [60, 86400]},
    "janela": {"tipo": "mapa", "padrao": None},
    "referencia_buckets": {"tipo": "inteiro", "padrao": 24, "faixa": [4, 100000]},
    "k": {"tipo": "numero", "padrao": 0.5, "faixa": [0.0, 5.0]},
    "h": {"tipo": "numero", "padrao": 5.0, "faixa": [1.0, 50.0]},
    "sigma_min": {"tipo": "numero", "padrao": 1.0, "faixa": [0.0, 1000000.0]},
    "zerar_buckets_vazios": {"tipo": "booleano", "padrao": True},
    "top_n": {"tipo": "inteiro", "padrao": 50, "faixa": [1, 1000]},
}


def _escala(xs, sigma_min):
    m = C.mediana(xs)
    return m, max(C.mad(xs, m) * C.ESCALA_MAD, math.sqrt(max(m, 0.0)), sigma_min)


def cusum(xs, ref_n, k, h, sigma_min):
    """Devolve [(inicio, alarme, direcao)] e a escala da referência."""
    mu, sig = _escala(xs[:ref_n], sigma_min)
    sig0 = sig
    sp = sn = 0.0
    zp = zn = 0  # último índice com soma zerada
    mudancas = []
    for t, x in enumerate(xs):
        z = (x - mu) / sig if sig > 0 else 0.0
        sp, sn = max(0.0, sp + z - k), max(0.0, sn - z - k)
        if sp == 0:
            zp = t + 1
        if sn == 0:
            zn = t + 1
        if sp > h or sn > h:
            inicio, direcao = (zp, "alta") if sp > h else (zn, "queda")
            mudancas.append((min(inicio, t), t, direcao))
            seg = xs[min(inicio, t):t + 1]
            mu, sig = _escala(seg, sigma_min)
            sp = sn = 0.0
            zp = zn = t + 1
    return mudancas, sig0


def executar(eventos, params, ctx):
    p = C.validar(params, PARAMETROS)
    C.metrica_de(p["metrica"])
    if C.truncado(ctx):
        return C.vazio_insuficiente("entrada-truncada", notas=["R-T2: entrada truncada não sustenta série"])
    ts = [C.epoch(e["ts"]) for e in eventos if e.get("ts")]
    if not ts:
        return C.vazio_insuficiente("sem-eventos")
    jan = p["janela"] or {}
    de = C.epoch(jan["de"]) if jan.get("de") else min(ts)
    ate = C.epoch(jan["ate"]) if jan.get("ate") else max(ts) + 1e-3
    valores, cobertos, evs = C.serie(eventos, p["entidade"], p["metrica"], p["bucket_s"])
    grade = C.grade(de, ate, p["bucket_s"])
    usar = grade if p["zerar_buckets_vazios"] else [b for b in grade if b in cobertos]
    denominador = {"buckets": len(usar), "buckets_sem_evento": sum(1 for b in grade if b not in cobertos),
                   "entidades": len({k[0] for k in valores})}
    aprendizado = {"referencia_buckets": p["referencia_buckets"], "bucket_s": p["bucket_s"],
                   "de": C.iso(de), "ate": C.iso(ate), "escala": "max(1.4826*MAD, sqrt(mediana), sigma_min)"}
    if len(usar) < p["referencia_buckets"] + 2:
        return C.vazio_insuficiente("cold-start", denominador=denominador, aprendizado=aprendizado,
                                    notas=[f"{len(usar)} buckets, referência pede {p['referencia_buckets']} + 2"])
    itens = []
    for ent in sorted({k[0] for k in valores}):
        xs = [valores.get((ent, b), 0) for b in usar]
        mudancas, sig0 = cusum(xs, p["referencia_buckets"], p["k"], p["h"], p["sigma_min"])
        cortes = [m[0] for m in mudancas] + [len(xs)]
        antes = xs[:cortes[0]] if cortes[0] > 0 else xs[:1]
        for i, (ini, alarme, direcao) in enumerate(mudancas):
            depois = xs[ini:cortes[i + 1]] or xs[ini:ini + 1]
            ma, md = C.media(antes), C.media(depois)
            refs = [e for b in usar[max(ini - 1, 0):ini + 2] for e in evs.get((ent, b), [])]
            itens.append({"chave": f"{ent}@{C.iso(usar[ini])}", "escore": C.r6(abs(md - ma) / sig0),
                          "base": "observado",
                          "subescores": {"entidade": ent, "direcao": direcao, "inicio": C.iso(usar[ini]),
                                         "alarme": C.iso(usar[alarme]), "media_antes": C.r6(ma),
                                         "media_depois": C.r6(md), "escala_referencia": C.r6(sig0),
                                         "silencio": direcao == "queda" and md == 0},
                          "ev_refs": C.refs(refs)})
            antes = depois
    itens = C.ordenar(itens)
    notas = []
    if any(i["subescores"]["silencio"] for i in itens):
        notas.append("queda para zero: fonte ou entidade silenciosa — verificar cobertura antes de ler ausência")
    return C.saida(itens[:p["top_n"]], len(itens), denominador=denominador, aprendizado=aprendizado,
                   corte={"k": p["k"], "h": p["h"], "top_n": p["top_n"]}, notas=notas)
