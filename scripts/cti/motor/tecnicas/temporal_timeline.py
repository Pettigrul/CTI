"""Timeline multifonte por entidade, com lacunas e ordem indeterminada abaixo da tolerância (C8, C14).

Eventos ordenados por (ts, fonte, ev_ref). Entre eventos consecutivos a relação é `precede` (base
`correlacao-temporal`) só quando Δt excede a tolerância de relógio do par de fontes (`tolerancias`, saída de
`temporal.relogio`); abaixo dela, ou com tolerância `desconhecida` entre fontes diferentes, a ordem é
`indeterminada` (R-T3). Ordem nunca é causa. Intervalo sem eventos maior que `lacuna_s` é lacuna da entidade
(não é silêncio confirmado), e `detalhe.buracos_por_fonte` lista os buracos de cada fonte na entrada.
"""
from cti.motor.tecnicas import _comum as C

ID = "temporal.timeline"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)

PARAMETROS = {
    "entidade": {"tipo": "campo", "padrao": "host"},
    "tolerancias": {"tipo": "mapa", "padrao": None},
    "mesma_fonte_s": {"tipo": "numero", "padrao": 0.0, "faixa": [0.0, 3600.0]},
    "lacuna_s": {"tipo": "numero", "padrao": 3600.0, "faixa": [1.0, 2592000.0]},
    "max_eventos": {"tipo": "inteiro", "padrao": 500, "faixa": [10, 100000]},
    "top_n": {"tipo": "inteiro", "padrao": 50, "faixa": [1, 1000]},
}


def _ordem(ev):
    return (C.epoch(ev.get("ts")), ev.get("fonte") or "", ev.get("ev_ref") or "")


def executar(eventos, params, ctx):
    p = C.validar(params, PARAMETROS)
    evs = sorted((e for e in eventos if e.get("ts")), key=_ordem)
    fontes = sorted({e.get("fonte") or "?" for e in evs})
    avisos = []
    if len(fontes) > 1 and not p["tolerancias"]:
        avisos.append("pre_requisito_ausente(temporal.relogio)")
    por_ent = {}
    for ev in evs:
        ent = C.valor(ev, p["entidade"])
        if ent is not None:
            por_ent.setdefault(ent, []).append(ev)
    itens, podados = [], {}
    tot = {"precede": 0, "indeterminada": 0, "lacunas": 0}
    for ent, lista in por_ent.items():
        if len(lista) > p["max_eventos"]:
            podados["max_eventos"] = podados.get("max_eventos", 0) + len(lista) - p["max_eventos"]
            lista = lista[:p["max_eventos"]]
        linha = [{"ev_ref": e.get("ev_ref"), "ts": e["ts"], "fonte": e.get("fonte"), "classe": e.get("classe"),
                  "acao": e.get("acao"), "fidelidade": "fuso-assumido" if e.get("ts_assumido") else "declarada"}
                 for e in lista]
        relacoes, lacunas = [], []
        for a, b in zip(lista, lista[1:]):
            ta, tb = C.epoch(a["ts"]), C.epoch(b["ts"])
            rel, dt, tol = C.relacao_temporal(ta, a.get("fonte"), tb, b.get("fonte"), p["tolerancias"],
                                              p["mesma_fonte_s"])
            tot[rel if rel != "sucede" else "precede"] += 1
            relacoes.append({"de": a.get("ev_ref"), "para": b.get("ev_ref"), "relacao": rel,
                             "base": "correlacao-temporal" if rel == "precede" else None,
                             "dt_s": C.r6(dt), "tolerancia_s": tol if tol == C.DESCONHECIDA else C.r6(tol)})
            if dt > p["lacuna_s"]:
                lacunas.append({"de": a["ts"], "ate": b["ts"], "duracao_s": C.r6(dt),
                                "leitura": "sem eventos da entidade; não é silêncio confirmado"})
        tot["lacunas"] += len(lacunas)
        itens.append({"chave": ent, "escore": len(lista), "base": "observado",
                      "subescores": {"eventos": len(lista), "fontes": sorted({x["fonte"] or "?" for x in linha}),
                                     "inicio": lista[0]["ts"], "fim": lista[-1]["ts"], "lacunas": len(lacunas)},
                      "eventos": linha, "relacoes": relacoes, "lacunas": lacunas, "ev_refs": C.refs(lista)})
    itens = C.ordenar(itens)
    buracos = {}
    for f in fontes:
        ts = [C.epoch(e["ts"]) for e in evs if (e.get("fonte") or "?") == f]
        buracos[f] = [{"de": C.iso(a), "ate": C.iso(b), "duracao_s": C.r6(b - a)}
                      for a, b in zip(ts, ts[1:]) if b - a > p["lacuna_s"]]
    notas = ["ordem não é causa: nenhuma relação desta timeline é causal (R-T3)"]
    if C.truncado(ctx):
        notas.append("entrada truncada: lacunas podem ser efeito do corte")
    if any(e.get("ts_assumido") for e in evs):
        notas.append("há eventos com fuso assumido (fidelidade fuso-assumido)")
    denominador = {"eventos": len(evs), "fontes": len(fontes), "entidades": len(por_ent),
                   "relacoes_precede": tot["precede"], "relacoes_indeterminadas": tot["indeterminada"],
                   "lacunas": tot["lacunas"], "eventos_sem_entidade": len(evs) - sum(len(v) for v in por_ent.values())}
    return C.saida(itens[:p["top_n"]], len(itens), denominador=denominador,
                   corte={"lacuna_s": p["lacuna_s"], "max_eventos": p["max_eventos"], "top_n": p["top_n"]},
                   podados=podados, notas=notas, avisos=avisos,
                   detalhe={"buracos_por_fonte": buracos, "tolerancias_usadas": p["tolerancias"] or {}})
