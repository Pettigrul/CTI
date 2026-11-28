"""Reconciliação de relógio: skew e tolerância por par de fontes a partir de eventos-âncora (C7, C8, C15).

Âncora é o mesmo fato real visto por duas fontes: o mesmo valor de `chave_ancora` (p.ex. `processo.guid`,
`sessao`, ou lista de campos) em fontes diferentes, ou pares explícitos em `ancoras` (`{a: ev_ref, b: ev_ref}`).
Por par de fontes (ordem alfabética, `a|b`), Δ = ts(b) − ts(a) da primeira ocorrência em cada fonte:
`skew_s` = mediana(Δ), `tolerancia_s` = max|Δ| + `margem_s` (sem corrigir o skew, que é como a timeline lê).
Par com menos de `min_ancoras` âncoras tem tolerância `desconhecida`, nunca zero (P-15.7).
`detalhe.tolerancias` é o mapa que `temporal.timeline`, `sequencia.ordenada` e `correlacao.tolerante` recebem.
"""
from cti.motor.tecnicas import _comum as C

ID = "temporal.relogio"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)

PARAMETROS = {
    "chave_ancora": {"tipo": "campo", "padrao": None},
    "ancoras": {"tipo": "lista", "padrao": None},
    "min_ancoras": {"tipo": "inteiro", "padrao": 3, "faixa": [1, 100000]},
    "margem_s": {"tipo": "numero", "padrao": 1.0, "faixa": [0.0, 3600.0]},
    "max_delta_s": {"tipo": "numero", "padrao": 3600.0, "faixa": [1.0, 604800.0]},
    "top_n": {"tipo": "inteiro", "padrao": 200, "faixa": [1, 10000]},
}

DESCONHECIDA = "desconhecida"


def par(fa, fb):
    return "|".join(sorted([fa, fb]))


def executar(eventos, params, ctx):
    p = C.validar(params, PARAMETROS)
    fontes = sorted({e.get("fonte") for e in eventos if e.get("fonte")})
    deltas, refs, descartadas = {}, {}, 0
    if p["chave_ancora"] is not None:
        primeira = {}  # (valor, fonte) -> (t, ev)
        for ev in sorted((e for e in eventos if e.get("ts")), key=lambda e: (C.epoch(e["ts"]), e.get("ev_ref") or "")):
            v, t = C.valor(ev, p["chave_ancora"]), C.epoch(ev.get("ts"))
            if v is None or t is None or not ev.get("fonte"):
                continue
            primeira.setdefault((v, ev["fonte"]), (t, ev))
        por_valor = {}
        for (v, f), te in primeira.items():
            por_valor.setdefault(v, {})[f] = te
        for v in sorted(por_valor):
            fs = sorted(por_valor[v])
            for i, fa in enumerate(fs):
                for fb in fs[i + 1:]:
                    (ta, ea), (tb, eb) = por_valor[v][fa], por_valor[v][fb]
                    if abs(tb - ta) > p["max_delta_s"]:
                        descartadas += 1
                        continue
                    deltas.setdefault(par(fa, fb), []).append(tb - ta)
                    refs.setdefault(par(fa, fb), []).extend([ea, eb])
    por_ref = {e.get("ev_ref"): e for e in eventos}
    for anc in p["ancoras"] or []:
        ea, eb = por_ref.get(anc.get("a")), por_ref.get(anc.get("b"))
        if not ea or not eb or ea.get("fonte") == eb.get("fonte"):
            descartadas += 1
            continue
        if ea["fonte"] > eb["fonte"]:
            ea, eb = eb, ea
        deltas.setdefault(par(ea["fonte"], eb["fonte"]), []).append(C.epoch(eb["ts"]) - C.epoch(ea["ts"]))
        refs.setdefault(par(ea["fonte"], eb["fonte"]), []).extend([ea, eb])
    avisos = [] if (p["chave_ancora"] or p["ancoras"]) else ["pre_requisito_ausente(ancoras)"]
    itens, tolerancias = [], {}
    for i, fa in enumerate(fontes):
        for fb in fontes[i + 1:]:
            k = par(fa, fb)
            ds = deltas.get(k, [])
            sub = {"ancoras": len(ds)}
            if ds:
                sub.update({"skew_s": C.r6(C.mediana(ds)), "delta_min_s": C.r6(min(ds)),
                            "delta_max_s": C.r6(max(ds))})
            if len(ds) >= p["min_ancoras"]:
                tol = C.r6(max(abs(d) for d in ds) + p["margem_s"])
                estado = "medida"
            else:
                tol, estado = DESCONHECIDA, ("insuficiente(poucas-ancoras)" if ds else "sem-ancora")
            sub["tolerancia_s"] = tol
            tolerancias[k] = tol
            itens.append({"chave": k, "escore": tol if isinstance(tol, float) else None, "estado": estado,
                          "base": "observado" if estado == "medida" else None, "subescores": sub,
                          "ev_refs": C.refs(refs.get(k, []))})
    itens.sort(key=lambda i: i["chave"])
    medidos = sum(1 for i in itens if i["estado"] == "medida")
    denominador = {"fontes": len(fontes), "pares_de_fontes": len(itens), "pares_medidos": medidos,
                   "ancoras": sum(len(v) for v in deltas.values()), "ancoras_descartadas": descartadas}
    notas = [f"{len(itens) - medidos} par(es) de fontes com tolerância desconhecida: ordem entre eles é "
             "indeterminada"] if len(itens) > medidos else []
    return C.saida(itens[:p["top_n"]], len(itens), denominador=denominador,
                   corte={"min_ancoras": p["min_ancoras"], "margem_s": p["margem_s"]}, notas=notas, avisos=avisos,
                   observacao="observado" if medidos else "nao-observado",
                   detalhe={"tolerancias": dict(sorted(tolerancias.items()))})
