"""ACH — Análise de Hipóteses Concorrentes (Heuer; C14; spec §9 "ACH"; R-T6).

Entrada (`eventos`): registros vigentes do ledger. A matriz é hipóteses da linha × afirmações que as avaliam
(`avalia_hipoteses`), com consistência CC/C/N/I/II. O código, e não o LLM, calcula:
- diagnosticidade de cada evidência: (máx − mín) da escala CC=2…II=−2, normalizada em [0, 1]; 0 = não diagnóstica;
- inconsistências por hipótese: I = 1, II = 2 (Heuer: ganha a que tem MENOS inconsistências, não mais apoio);
- ranking e vencedora (empate no topo = sem vencedora).
params: {linha: L-…} ou {hipoteses: [H-…]}.
"""
ID = "julgamento.ach"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)

ESCALA = {"CC": 2, "C": 1, "N": 0, "NA": 0, "I": -1, "II": -2}
PESO_INCONSISTENCIA = {"I": 1, "II": 2}


def _avaliacoes(a):
    v = a.get("avalia_hipoteses")
    if isinstance(v, dict):
        return {k: str(x).upper() for k, x in v.items()}
    out = {}
    for item in v or []:
        if isinstance(item, str):
            out[item] = "C"
        elif isinstance(item, dict) and (item.get("hipotese") or item.get("id")):
            out[item.get("hipotese") or item.get("id")] = str(item.get("consistencia") or item.get("valor") or "C").upper()
    return out


def executar(eventos, params, ctx):
    regs = list(eventos)
    linha = params.get("linha")
    alvo_h = set(params.get("hipoteses") or [])
    hips = [r for r in regs if r.get("tipo") == "hipotese" and ((linha and r.get("linha") == linha) or r["id"] in alvo_h)]
    hids = [h["id"] for h in hips]
    afs = [r for r in regs if r.get("tipo") == "afirmacao" and "revisa" not in r and set(_avaliacoes(r)) & set(hids)]
    matriz, diag, avisos = {}, {}, []
    for a in afs:
        av = _avaliacoes(a)
        linha_m = {h: av.get(h, "N") for h in hids}
        matriz[a["id"]] = linha_m
        notas = [ESCALA.get(v, 0) for v in linha_m.values()]
        diag[a["id"]] = round((max(notas) - min(notas)) / 4, 6) if notas else 0.0
    ranking = []
    for h in hips:
        inc = sum(PESO_INCONSISTENCIA.get(matriz[e][h["id"]], 0) for e in matriz)
        con = sum(1 for e in matriz if matriz[e][h["id"]] in ("C", "CC"))
        inc_diag = sum(PESO_INCONSISTENCIA.get(matriz[e][h["id"]], 0) for e in matriz if diag[e] > 0)
        ranking.append({"hipotese": h["id"], "papel": h.get("papel", "principal"), "inconsistencias": inc,
                        "inconsistencias_diagnosticas": inc_diag, "consistencias": con})
    ranking.sort(key=lambda x: (x["inconsistencias"], x["inconsistencias_diagnosticas"], -x["consistencias"],
                                x["hipotese"]))
    vencedora = None
    if len(ranking) >= 2 and ranking[0]["inconsistencias"] < ranking[1]["inconsistencias"]:
        vencedora = ranking[0]["hipotese"]
    elif len(ranking) == 1:
        avisos.append("uma hipótese só: ACH exige concorrentes")
    if len(hips) >= 2 and not any(h.get("papel") in ("alternativa-benigna", "nula") for h in hips):
        avisos.append("sem alternativa benigna ou nula na matriz")
    sem_ev = [h for h in hids if not any(matriz[e][h] != "N" for e in matriz)]
    if sem_ev:
        avisos.append(f"hipóteses sem evidência avaliada: {', '.join(sem_ev)}")
    if matriz and not any(diag.values()):
        avisos.append("nenhuma evidência diagnóstica: a matriz não discrimina as hipóteses")
    itens = [{"chave": e, "escore": diag[e], "subescores": matriz[e], "ev_refs": list(_refs(a)), "base": a.get("base")}
             for e, a in ((a["id"], a) for a in afs)]
    itens.sort(key=lambda i: (-i["escore"], i["chave"]))
    insuf = None if len(hips) >= 2 and matriz else "sem-matriz"
    return {"tecnica": f"{ID}@{VERSAO}", "itens": itens, "n_total": len(matriz), "denominador": len(hids),
            "aprendizado": None, "corte": None, "podados": {}, "observacao": "observado" if matriz else "nao-observado",
            "notas": ["Heuer: vence a hipótese com menos inconsistências; diagnosticidade calculada pelo código"],
            "insuficiente": insuf, "avisos": sorted(avisos),
            "detalhe": {"linha": linha, "hipoteses": hids, "matriz": matriz, "diagnosticidade": diag,
                        "ranking": ranking, "vencedora": vencedora},
            "ranking": ranking, "vencedora": vencedora, "matriz": matriz, "diagnosticidade": diag}


def _refs(a):
    v = a.get("sustentada_por")
    return [x for x in (v if isinstance(v, list) else [v]) if isinstance(x, str)]
