"""Diferença entre recortes A × B (C3, C8, C15): que valores de faceta pesam mais num recorte que no outro.

Cada recorte é um filtro comum aplicado à entrada (`a`, `b`). Para cada faceta, a proporção de eventos de A com
o valor `v` é comparada à de B: `diferenca = p_a(v) − p_b(v)`. Sai o que passa de `min_diferenca` em valor
absoluto, ordenado pela diferença. Referência: `diffpatterns` do KQL, sem a busca de combinações.

Com menos de 10 eventos num recorte (`corte_minimo`), sai `insuficiente(recorte-pequeno)`. Recortes com
coberturas diferentes (outra fonte, outra janela) produzem diferença que é da coleta, não do comportamento: a
nota avisa quando as fontes dos dois recortes não coincidem.
"""
from cti.evento import casa_filtro, validar_filtro
from cti.motor.tecnicas import _comum as C

ID = "comparacao.diferenca-recortes"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)

PARAMETROS = {
    "a": {"tipo": "mapa", "obrigatorio": True},
    "b": {"tipo": "mapa", "obrigatorio": True},
    "facetas": {"tipo": "lista", "obrigatorio": True},
    "min_diferenca": {"tipo": "numero", "padrao": 0.05, "faixa": [0.0, 1.0]},
    "top_n": {"tipo": "inteiro", "padrao": 50, "faixa": [1, 1000]},
}
MIN_RECORTE = 10


def _proporcoes(evs, faceta):
    cont, refs = {}, {}
    for ev in evs:
        v = C.valor(ev, faceta)
        if v is None:
            continue
        cont[v] = cont.get(v, 0) + 1
        refs.setdefault(v, []).append(ev)
    n = len(evs)
    return {v: c / n for v, c in cont.items()}, cont, refs


def executar(eventos, params, ctx):
    p = C.validar(params, PARAMETROS)
    for nome in ("a", "b"):
        try:
            validar_filtro(p[nome])
        except ValueError as e:
            raise C.ErroParametro(f"{nome}: {e}") from None
    if not p["facetas"] or not all(isinstance(f, (str, list)) and f for f in p["facetas"]):
        raise C.ErroParametro("facetas: lista de campos não vazia")
    if C.truncado(ctx):
        return C.vazio_insuficiente("entrada-truncada", notas=["R-T2: entrada parcial(truncado) não sustenta proporção"])
    ra = [e for e in eventos if casa_filtro(e, p["a"])]
    rb = [e for e in eventos if casa_filtro(e, p["b"])]
    denominador = {"n_a": len(ra), "n_b": len(rb), "eventos": len(eventos)}
    if len(ra) < MIN_RECORTE or len(rb) < MIN_RECORTE:
        return C.vazio_insuficiente("recorte-pequeno", denominador=denominador,
                                    notas=[f"mínimo {MIN_RECORTE} eventos em cada recorte"])
    notas = []
    fa, fb = {e.get("fonte") for e in ra}, {e.get("fonte") for e in rb}
    if fa != fb:
        notas.append(f"fontes diferentes nos recortes (A: {sorted(map(str, fa))}, B: {sorted(map(str, fb))}): "
                     "a diferença pode ser da coleta, não do comportamento")
    itens = []
    for faceta in p["facetas"]:
        nome = "|".join(faceta) if isinstance(faceta, list) else faceta
        pa, ca, refs_a = _proporcoes(ra, faceta)
        pb, cb, refs_b = _proporcoes(rb, faceta)
        for v in set(pa) | set(pb):
            d = pa.get(v, 0.0) - pb.get(v, 0.0)
            if abs(d) < p["min_diferenca"] or d == 0:
                continue
            lado = refs_a.get(v) if d > 0 else refs_b.get(v)
            itens.append({"chave": f"{nome}={v}", "escore": C.r6(abs(d)), "base": "observado",
                          "faceta": nome, "valor": v, "mais_em": "a" if d > 0 else "b",
                          "subescores": {"p_a": C.r6(pa.get(v, 0.0)), "p_b": C.r6(pb.get(v, 0.0)),
                                         "n_a": ca.get(v, 0), "n_b": cb.get(v, 0), "diferenca": C.r6(d)},
                          "ev_refs": C.refs(lado or [], 5)})
    itens = C.ordenar(itens)
    n_total, corte, podados = len(itens), None, {}
    if n_total > p["top_n"]:
        podados["top_n"] = n_total - p["top_n"]
        corte = {"top_n": p["top_n"], "ordem": "diferenca"}
        itens = itens[:p["top_n"]]
    return C.saida(itens, n_total, denominador=denominador,
                   aprendizado={"tipo": "as duas janelas", "a": p["a"], "b": p["b"]},
                   corte=corte, podados=podados, notas=notas)
