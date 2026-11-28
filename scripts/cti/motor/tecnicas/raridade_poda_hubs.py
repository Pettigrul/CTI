"""Poda de hubs: nós conhecidos ou de grau alto saem da análise, sempre contados (C3, C7, C15).

O grau de um valor de `campo` (p.ex. `dst_ip`, `dominio`) é o número de contrapartes distintas (`contraparte`,
p.ex. `host`) que o tocam. Sai como hub: valor em `hubs_conhecidos` (conhecimento especializado), grau acima de
`grau_max`, ou fração da população de contrapartes acima de `fracao_max`. Os itens são os nós podados com o
motivo; `podados{motivo: n}` é obrigatório, e `detalhe.exclusao` alimenta a técnica seguinte (periodicidade,
rastreio para frente). Poda nunca é silenciosa.
"""
from cti.motor.tecnicas import _comum as C

ID = "raridade.poda-hubs"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)

PARAMETROS = {
    "campo": {"tipo": "campo", "obrigatorio": True},
    "contraparte": {"tipo": "campo", "padrao": "host"},
    "hubs_conhecidos": {"tipo": "lista", "padrao": None},
    "grau_max": {"tipo": "inteiro", "padrao": None, "faixa": [1, 100000000]},
    "fracao_max": {"tipo": "numero", "padrao": 0.5, "faixa": [0.0, 1.0]},
    "min_populacao": {"tipo": "inteiro", "padrao": 5, "faixa": [1, 100000000]},
    "top_n": {"tipo": "inteiro", "padrao": 200, "faixa": [1, 10000]},
}


def executar(eventos, params, ctx):
    p = C.validar(params, PARAMETROS)
    conhecidos = {str(h).lower() for h in (p["hubs_conhecidos"] or [])}
    vizinhos, contrapartes, linhas = {}, set(), {}
    for ev in eventos:
        val, cp = C.valor(ev, p["campo"]), C.valor(ev, p["contraparte"])
        if val is None:
            continue
        linhas[val] = linhas.get(val, 0) + 1
        if cp is not None:
            vizinhos.setdefault(val, set()).add(cp)
            contrapartes.add(cp)
    pop = len(contrapartes)
    notas, avisos = [], []
    if not conhecidos:
        avisos.append("pre_requisito_ausente(hubs_conhecidos)")
    usar_fracao = pop >= p["min_populacao"]
    if not usar_fracao:
        notas.append(f"população de contrapartes {pop} < {p['min_populacao']}: critério de fração não aplicado")
    if C.truncado(ctx):
        notas.append("entrada truncada: graus são cota inferior; a poda por grau pode ficar aquém")
    itens, podados = [], {}
    for val in sorted(linhas):
        grau = len(vizinhos.get(val, ()))
        frac = grau / pop if pop else 0.0
        motivo = None
        if val.lower() in conhecidos:
            motivo = "hub-conhecido"
        elif p["grau_max"] is not None and grau > p["grau_max"]:
            motivo = "grau"
        elif usar_fracao and frac > p["fracao_max"]:
            motivo = "fracao-populacao"
        if motivo:
            podados[motivo] = podados.get(motivo, 0) + 1
            itens.append({"chave": val, "escore": C.r6(frac), "base": "observado", "motivo": motivo,
                          "subescores": {"grau": grau, "fracao": C.r6(frac), "linhas": linhas[val]}, "ev_refs": []})
    itens = C.ordenar(itens)
    linhas_podadas = sum(linhas[i["chave"]] for i in itens)
    denominador = {"nos": len(linhas), "contrapartes": pop, "linhas": sum(linhas.values()),
                   "linhas_podadas": linhas_podadas, "nos_mantidos": len(linhas) - len(itens)}
    return C.saida(itens[:p["top_n"]], len(itens), denominador=denominador,
                   corte={"grau_max": p["grau_max"], "fracao_max": p["fracao_max"] if usar_fracao else None},
                   podados=podados, notas=notas, avisos=avisos,
                   detalhe={"exclusao": {"campo": p["campo"], "valores": [i["chave"] for i in itens]}})
