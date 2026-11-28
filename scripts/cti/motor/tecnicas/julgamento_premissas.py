"""Checagem de premissas-chave (Key Assumptions Check; C14; spec §9: antes do julgamento ICD 203).

Premissa = afirmação que sustenta o alvo (pela cadeia `sustentada_por`) com base `inferencia`, `hipotese` ou
correlação, mais as `premissas[]` declaradas no alvo, na linha ou nas hipóteses. Cada uma é classificada:
- `sustentada`: tem observação por trás (E-id ou afirmação observada/relacao-comprovada);
- `fragil`: base `hipotese`/`correlacao-temporal`, ou sem referência;
- `declarada`: texto livre sem referência, a revisar pelo especialista.
params: {alvo: A-…} ou {linha: L-…}.
"""
ID = "julgamento.premissas"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)

FRAGEIS = {"hipotese", "correlacao-temporal"}
OBSERVADAS = {"observado", "relacao-comprovada"}


def _lista(v):
    return [x for x in (v if isinstance(v, list) else [v]) if isinstance(x, (str, dict))]


def _base(a):
    return str(a.get("base", "")).split("(")[0]


def _tem_observacao(a, por_id, vistos):
    for ref in _lista(a.get("sustentada_por")):
        if not isinstance(ref, str) or ref in vistos:
            continue
        vistos.add(ref)
        r = por_id.get(ref, {})
        if r.get("tipo") in ("evidencia", "resultado") or (r.get("tipo") == "afirmacao" and _base(r) in OBSERVADAS):
            return True
        if r.get("tipo") == "afirmacao" and _tem_observacao(r, por_id, vistos):
            return True
    return False


def executar(eventos, params, ctx):
    regs = list(eventos)
    por_id = {r["id"]: r for r in regs}
    if params.get("alvo"):
        raizes = [por_id[params["alvo"]]] if params["alvo"] in por_id else []
    else:
        raizes = [r for r in regs if r.get("tipo") == "afirmacao" and "revisa" not in r
                  and r.get("linha") == params.get("linha")]
    itens, vistos, fila = [], set(), list(raizes)
    while fila:
        a = fila.pop(0)
        for ref in _lista(a.get("sustentada_por")):
            r = por_id.get(ref) if isinstance(ref, str) else None
            if r and r.get("tipo") == "afirmacao" and ref not in vistos:
                vistos.add(ref)
                fila.append(r)
                if _base(r) not in OBSERVADAS:
                    est = "fragil" if _base(r) in FRAGEIS else ("sustentada" if _tem_observacao(r, por_id, set())
                                                               else "fragil")
                    itens.append({"chave": ref, "escore": 0 if est == "fragil" else 1, "subescores": {"base": _base(r)},
                                  "ev_refs": [x for x in _lista(r.get("sustentada_por")) if isinstance(x, str)],
                                  "estado": est, "texto": r.get("texto")})
    declarantes = list(raizes)
    linha = params.get("linha") or (raizes[0].get("linha") if raizes else None)
    declarantes += [r for r in regs if r.get("id") == linha or (r.get("tipo") == "hipotese" and r.get("linha") == linha)]
    for d in declarantes:
        for i, p in enumerate(d.get("premissas") or []):
            texto = p if isinstance(p, str) else p.get("texto", "")
            ref = None if isinstance(p, str) else p.get("ref")
            est = "declarada"
            if ref and ref in por_id:
                est = "sustentada" if por_id[ref].get("tipo") == "evidencia" or _base(por_id[ref]) in OBSERVADAS \
                    else "fragil"
            itens.append({"chave": f"{d['id']}#premissa-{i + 1}", "escore": 1 if est == "sustentada" else 0,
                          "subescores": {}, "ev_refs": [ref] if ref else [], "estado": est, "texto": texto})
    itens.sort(key=lambda i: (i["escore"], i["chave"]))
    frageis = [i["chave"] for i in itens if i["estado"] == "fragil"]
    return {"tecnica": f"{ID}@{VERSAO}", "itens": itens, "n_total": len(itens), "denominador": len(itens),
            "aprendizado": None, "corte": None, "podados": {}, "observacao": "observado" if itens else "nao-observado",
            "notas": ["premissa frágil não impede o julgamento: rebaixa a confiança analítica ou vira lacuna"],
            "insuficiente": None if raizes else "sem-alvo", "avisos": [f"premissa frágil: {c}" for c in frageis],
            "detalhe": {"frageis": frageis, "pronto_para_julgamento": not frageis}}
