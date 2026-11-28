"""Junção tolerante por entidade compartilhada e tempo: pistas `correlacao-entidade`, nunca causais (C3, C5, C7).

Eventos de A e de B que compartilham o valor de `chave` (depois dos `aliases` com validade temporal, p.ex.
lease DHCP IP → host) com |Δt| ≤ `janela_s` formam um par. Cada par leva a base `correlacao-entidade` e a
relação temporal pela tolerância de relógio do par de fontes (`precede`/`sucede` só acima dela; senão
`indeterminada`, R-T3). `diferente_em` exige valores distintos de um campo entre A e B (p.ex. `geo.pais` em
impossible travel). Chave com mais de `max_pares_por_chave` pares é hub (NAT, proxy): os pares saem contados
em `podados.hub`. "Sem par" não é "não observado": o join pode ter falhado.
"""
import bisect

from cti.evento import casa_filtro
from cti.motor.tecnicas import _comum as C

ID = "correlacao.tolerante"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)

PARAMETROS = {
    "a": {"tipo": "mapa", "obrigatorio": True},
    "b": {"tipo": "mapa", "padrao": None},
    "chave": {"tipo": "campo", "obrigatorio": True},
    "chave_b": {"tipo": "campo", "padrao": None},
    "janela_s": {"tipo": "numero", "padrao": 300, "faixa": [0, 604800]},
    "tolerancias": {"tipo": "mapa", "padrao": None},
    "mesma_fonte_s": {"tipo": "numero", "padrao": 0.0, "faixa": [0.0, 3600.0]},
    "aliases": {"tipo": "lista", "padrao": None},
    "diferente_em": {"tipo": "campo", "padrao": None},
    "max_pares_por_chave": {"tipo": "inteiro", "padrao": 50, "faixa": [1, 1000000]},
    "top_n": {"tipo": "inteiro", "padrao": 100, "faixa": [1, 10000]},
}


def _canon(valor, t, aliases):
    for al in aliases:
        if str(al.get("de", "")).lower() == valor:
            de = C.epoch(al["valido_de"]) if al.get("valido_de") else float("-inf")
            ate = C.epoch(al["valido_ate"]) if al.get("valido_ate") else float("inf")
            if de <= t < ate:
                return str(al["para"]).lower(), True
    return valor, False


def _lado(eventos, filtro, chave, aliases):
    out, n_alias = [], 0
    for ev in eventos:
        if not casa_filtro(ev, filtro):
            continue
        v, t = C.valor(ev, chave), C.epoch(ev.get("ts"))
        if v is None or t is None:
            continue
        k, usou = _canon(v.lower(), t, aliases)
        n_alias += usou
        out.append((t, ev.get("ev_ref") or "", k, ev))
    out.sort(key=lambda x: (x[0], x[1]))
    return out, n_alias


def executar(eventos, params, ctx):
    p = C.validar(params, PARAMETROS)
    aliases = p["aliases"] or []
    auto = p["b"] is None
    lado_a, na = _lado(eventos, p["a"], p["chave"], aliases)
    lado_b, nb = (lado_a, 0) if auto else _lado(eventos, p["b"], p["chave_b"] or p["chave"], aliases)
    idx = {}
    for i, (t, ref, k, ev) in enumerate(lado_b):
        idx.setdefault(k, []).append(i)
    pares_por_chave = {}
    for ia, (ta, ra, k, ea) in enumerate(lado_a):
        cand = idx.get(k, [])
        tempos = [lado_b[j][0] for j in cand]
        lo = bisect.bisect_left(tempos, ta - p["janela_s"])
        hi = bisect.bisect_right(tempos, ta + p["janela_s"])
        for j in cand[lo:hi]:
            tb, rb, _, eb = lado_b[j]
            if rb == ra or (auto and j <= ia):
                continue
            if p["diferente_em"]:
                va, vb = C.valor(ea, p["diferente_em"]), C.valor(eb, p["diferente_em"])
                if va is None or vb is None or va.lower() == vb.lower():
                    continue
            pares_por_chave.setdefault(k, []).append((ea, eb, ta, tb))
    itens, podados, hubs = [], {}, []
    usados_a, usados_b = set(), set()
    for k in sorted(pares_por_chave):
        pares = pares_por_chave[k]
        if len(pares) > p["max_pares_por_chave"]:
            podados["hub"] = podados.get("hub", 0) + len(pares)
            hubs.append({"chave": k, "pares": len(pares)})
            continue
        for ea, eb, ta, tb in pares:
            usados_a.add(ea.get("ev_ref"))
            usados_b.add(eb.get("ev_ref"))
            rel, dt, tol = C.relacao_temporal(ta, ea.get("fonte"), tb, eb.get("fonte"), p["tolerancias"],
                                              p["mesma_fonte_s"])
            sub = {"entidade": k, "dt_s": C.r6(dt), "relacao_temporal": rel,
                   "tolerancia_s": tol if tol == C.DESCONHECIDA else C.r6(tol)}
            if p["diferente_em"]:
                sub["diferente"] = {p["diferente_em"]: [C.valor(ea, p["diferente_em"]),
                                                        C.valor(eb, p["diferente_em"])]}
            esc = 1 - abs(dt) / p["janela_s"] if p["janela_s"] else 1.0
            itens.append({"chave": f"{ea.get('ev_ref')}|{eb.get('ev_ref')}", "escore": C.r6(esc),
                          "base": "correlacao-entidade", "subescores": sub,
                          "ev_refs": [ea.get("ev_ref"), eb.get("ev_ref")]})
    itens = C.ordenar(itens)
    avisos = []
    fontes = {x[3].get("fonte") for x in lado_a} | {x[3].get("fonte") for x in lado_b}
    if len(fontes) > 1 and not p["tolerancias"]:
        avisos.append("pre_requisito_ausente(temporal.relogio)")
    chaves_a, chaves_b = {x[2] for x in lado_a}, {x[2] for x in lado_b}
    denominador = {"linhas_a": len(lado_a), "linhas_b": len(lado_b), "pares": len(itens),
                   "a_sem_par": len(lado_a) - len({x[3].get("ev_ref") for x in lado_a} & (usados_a | usados_b)),
                   "b_sem_par": len(lado_b) - len({x[3].get("ev_ref") for x in lado_b} & (usados_a | usados_b)),
                   "chaves_compartilhadas": len(chaves_a & chaves_b), "alias_aplicados": na + nb}
    notas = ["pares são correlação por entidade compartilhada, nunca relação causal (R-T3)"]
    if C.truncado(ctx):
        notas.append("entrada truncada: os pares valem, mas 'sem par' não é afirmável")
    return C.saida(itens[:p["top_n"]], len(itens), denominador=denominador,
                   corte={"janela_s": p["janela_s"], "max_pares_por_chave": p["max_pares_por_chave"],
                          "top_n": p["top_n"]}, podados=podados, notas=notas, avisos=avisos,
                   detalhe={"hubs": hubs})
