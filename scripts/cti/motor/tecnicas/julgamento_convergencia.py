"""Convergência de fontes independentes (C6, C14; G-6; R-V6).

Para cada afirmação-alvo, percorre `sustentada_por` (E → fonte; X → evidências; A → recursivo; URL → domínio;
`kb:` não conta como fonte) e conta fontes independentes. Duas evidências com o mesmo `origem`/`fonte_original`
contam como uma (repasse do mesmo dado por feeds diferentes não é independência).
params: {alvos: [A-…]} (padrão: todas as afirmações que não são revisão); {minimo: 2}.
"""
ID = "julgamento.convergencia"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)


def _lista(v):
    return [x for x in (v if isinstance(v, list) else [v]) if isinstance(x, str)]


def fontes(ref, por_id, vistos=None):
    """Conjunto de fontes independentes por trás de uma referência."""
    vistos = set() if vistos is None else vistos
    if ref in vistos:
        return set()
    vistos.add(ref)
    if ref.startswith("http"):
        return {"url:" + ref.split("/")[2].lower()}
    if ref.startswith("kb:"):
        return set()
    r = por_id.get(ref)
    if not r:
        return set()
    if r["tipo"] == "evidencia":
        return {str(r.get("origem") or r.get("fonte_original") or r.get("fonte"))}
    out = set()
    if r["tipo"] == "resultado":
        for e in r.get("evidencias") or []:
            out |= fontes(e, por_id, vistos)
    elif r["tipo"] == "afirmacao":
        for e in _lista(r.get("sustentada_por")):
            out |= fontes(e, por_id, vistos)
    return out


def executar(eventos, params, ctx):
    regs = list(eventos)
    por_id = {r["id"]: r for r in regs}
    minimo = int(params.get("minimo", 2))
    alvos = params.get("alvos") or [r["id"] for r in regs if r.get("tipo") == "afirmacao" and "revisa" not in r]
    itens = []
    for a in alvos:
        fs = set()
        for ref in _lista((por_id.get(a) or {}).get("sustentada_por")):
            fs |= fontes(ref, por_id)
        itens.append({"chave": a, "escore": len(fs), "subescores": {"fontes": sorted(fs)},
                      "ev_refs": _lista((por_id.get(a) or {}).get("sustentada_por")), "converge": len(fs) >= minimo})
    itens.sort(key=lambda i: (-i["escore"], i["chave"]))
    return {"tecnica": f"{ID}@{VERSAO}", "itens": itens, "n_total": len(itens), "denominador": minimo,
            "aprendizado": None, "corte": minimo, "podados": {}, "observacao": "observado" if itens else "nao-observado",
            "notas": ["kb: é referência, não fonte; mesma origem conta uma vez"], "insuficiente": None,
            "avisos": [], "detalhe": {"minimo": minimo}}
