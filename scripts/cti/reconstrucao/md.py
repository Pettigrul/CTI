"""Markdown das vistas da reconstrução. Toda linha tem coluna de evidência (ADR 0016); nada é escrito à mão."""
from .base import limpar
from .vistas import refs_vistas, tabela, texto_arvore

TETO_LINHAS = 2000


def _cab(res, titulo):
    return [f"# {titulo}", "", f"<!-- gerado: cases.py reconstruir | ledger={res.get('ledger_head')} -->", ""]


def _ev(refs, evmap=None):
    return ", ".join(refs or []) or "—"


def renderizar(res):
    evmap = res.get("_evmap") or {}
    out = {}
    tl = res["timeline"]
    linhas = tl["linhas"][:TETO_LINHAS]
    txt = _cab(res, "Timeline forense")
    txt += [tabela(["fonte", "tolerância (s)", "fuso"], [[r["fonte"], r["tolerancia_s"], r["fuso"]]
                                                       for r in tl["relogios"]]), ""]
    txt += [f"- {n}" for n in tl["notas"]] + [""]
    if tl["buracos"]:
        txt += ["## Lacunas temporais", "", tabela(["fonte", "de", "até", "horas", "Evidência"],
                                                   [[b["fonte"], b["de"], b["ate"], b["horas"],
                                                     _ev(b["sustentada_por"])] for b in tl["buracos"]]), ""]
    txt += ["## Eventos", "", tabela(["ts", "fonte", "fuso", "fidelidade", "resumo", "fases", "Evidência"],
                                     [[x["ts"], x["fonte"], x["fuso"], x["fidelidade"], x["resumo"], x["fases"],
                                       x["evidencia"] or x["ev_ref"]] for x in linhas])]
    if len(tl["linhas"]) > TETO_LINHAS:
        txt.append(f"\nrecorte_exibicao: {len(tl['linhas']) - TETO_LINHAS} linhas omitidas (ver timeline.json)")
    out["timeline.md"] = "\n".join(txt) + "\n"

    txt = _cab(res, "Árvore de processos") + [res["processos"]["nota"], "", texto_arvore(res["processos"])]
    out["processos.md"] = "\n".join(txt) + "\n"

    lat = res["lateral"]
    txt = _cab(res, "Movimentação lateral")
    txt += [f"Comprovados por mecanismo: {lat['comprovados']}; pistas: {lat['pistas']}.", "",
            tabela(["de", "para", "via", "base", "mecanismo/chave", "ts", "Evidência"],
                   [[m["de"], m["para"], m["via"] + (f" (proposta {m['rel_proposta']})" if m.get("rel_proposta") else ""),
                     m["base"], m.get("mecanismo") or m.get("chave"), m["ts"], _ev(m["evidencias"])]
                    for m in lat["movimentos"]])]
    out["lateral.md"] = "\n".join(txt) + "\n"

    txt = _cab(res, "Cadeia de comprometimento de identidade")
    txt.append(tabela(["conta", "sessão", "host", "logon", "origem", "contas derivadas", "Evidência"],
                      [[c["conta"], c["sessao"], c["host"], c["logon_tipo"],
                        "; ".join(f"{o['de']} [{o['mecanismo']}]" for o in c["origem"]),
                        "; ".join(f"{d['rel']} {d['conta']}" for d in c["derivadas"]), _ev(c["evidencias"])]
                       for c in res["identidade"]["cadeias"]]))
    out["identidade.md"] = "\n".join(txt) + "\n"

    txt = _cab(res, "Matriz ATT&CK fundamentada")
    txt.append(tabela(["técnica", "tática", "estado", "justificativa", "nós", "Evidência"],
                      [[m["tecnica"], m["tatica"], m["estado"], limpar(m["justificativa"], 160), len(m["nos"]),
                        _ev(m["evidencias"])] for m in res["attack"]]))
    txt += ["", "## Fases (rótulos, sem ordem imposta)", "",
            tabela(["tática", "nome", "UKC", "estado", "técnicas", "ramos", "repetições", "Evidência / motivo"],
                   [[f["tatica"], f["nome"], f["ukc"], f["estado"], f["tecnicas"], f["ramos"], f["repeticoes"],
                     _ev(f["evidencias"] or f["lacunas"]) if (f["evidencias"] or f["lacunas"]) else f["motivo"]]
                    for f in res["fases"]])]
    out["attack.md"] = "\n".join(txt) + "\n"

    esc = res["escopo"]
    txt = _cab(res, "Escopo de comprometimento (C15)")
    txt += [f"Escopo fechado: {'sim' if esc['escopo_fechado'] else 'não'}. Contagem: "
            + ", ".join(f"{k}={v}" for k, v in esc["contagem"].items()) + ".", "",
            tabela(["entidade", "estado", "base", "alcance", "telemetria", "cobertura", "Evidência"],
                   [[x["entidade"], x["estado"], x["base"], x["alcance"], x["telemetria"], x["cobertura"],
                     _ev(x["evidencias"])] for x in esc["matriz"]]), "", "## Pendências (R-G6)", ""]
    txt += [f"- {p}" for p in esc["pendencias"]] + ["", "## Atendidos", ""] + [f"- {p}" for p in esc["atendidos"]]
    if esc["fila_prospectiva"]:
        txt += ["", "## Fila prospectiva (blast radius potencial)", "",
                tabela(["alvo", "situação", "cobertura"], [[f["alvo"], f["situacao"], f["cobertura"]]
                                                          for f in esc["fila_prospectiva"]])]
    txt += ["", f"- {esc['regra_reabertura']}"]
    out["escopo.md"] = "\n".join(txt) + "\n"

    txt = _cab(res, "Hipóteses de vetor de entrada")
    txt.append(tabela(["hipótese", "status", "a favor", "contra", "lacunas", "mecanismo faltante"],
                      [[h.get("registro") or h["id"], h.get("status"), _ev(refs_vistas(h.get("a_favor"), evmap, 5)),
                        _ev(refs_vistas(h.get("contra"), evmap, 5)), "; ".join(h.get("lacunas") or []) or "—",
                        h.get("mecanismo_faltante") or "—"] for h in res["vetor"]]))
    txt += ["", "## Lacunas", "", tabela(["lacuna", "classe", "texto", "fecharia com", "Evidência"],
                                        [[x.get("registro") or x["id"], x["classe"], x["texto"], x["dados_que_fechariam"],
                                          _ev(x["evidencias"])] for x in res["grafo"]["lacunas"]])]
    out["vetor.md"] = "\n".join(txt) + "\n"
    return out
