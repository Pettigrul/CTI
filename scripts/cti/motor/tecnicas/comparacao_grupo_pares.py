"""Grupo de pares (C2, C3): entidade que se afasta do próprio grupo (cargo, área, função do servidor).

A métrica (`contagem`, `soma:<campo>`, `distintos:<campo>`) é agregada por entidade em toda a entrada. Cada
grupo com pelo menos `min_grupo` membros dá mediana e MAD; o membro com z robusto `(x − mediana)/(1,4826·MAD)`
acima de `limiar_z` sai como desvio. MAD = 0 no grupo é `insuficiente(mad-zero)` para aquele grupo, nunca z = 0.

`grupo` diz de onde vem o grupo, e ele deve vir de fora do dado testado (armadilha do catálogo):
- `{"membros": {"<entidade>": "<grupo>", ...}, "origem": "RH"}`: inventário declarado. Membro sem evento entra
  com métrica 0, porque o inventário diz que ele existe;
- `{"campo": "<campo do evento>"}`: atributo do próprio evento (departamento, OU). Aceito com nota, porque só vê
  quem gerou evento.
"""
from cti.motor.tecnicas import _comum as C

ID = "comparacao.grupo-pares"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)

PARAMETROS = {
    "entidade": {"tipo": "campo", "padrao": "usuario"},
    "metrica": {"tipo": "texto", "padrao": "contagem"},
    "grupo": {"tipo": "mapa", "obrigatorio": True},
    "limiar_z": {"tipo": "numero", "padrao": 3.5, "faixa": [2.0, 50.0]},
    "min_grupo": {"tipo": "inteiro", "padrao": 5, "faixa": [3, 1000000]},
    "top_n": {"tipo": "inteiro", "padrao": 50, "faixa": [1, 1000]},
}


def _agregar(eventos, entidade, metrica):
    tipo, campo = C.metrica_de(metrica)
    acum, evs = {}, {}
    for ev in eventos:
        ent = C.valor(ev, entidade)
        if ent is None:
            continue
        if tipo == "contagem":
            acum[ent] = acum.get(ent, 0) + 1
        elif tipo == "soma":
            x = C.numero(ev, campo)
            if x is None:
                continue
            acum[ent] = acum.get(ent, 0) + x
        else:
            v = C.valor(ev, campo)
            if v is None:
                continue
            acum.setdefault(ent, set()).add(v)
        evs.setdefault(ent, []).append(ev)
    return {k: (len(v) if isinstance(v, set) else v) for k, v in acum.items()}, evs


def executar(eventos, params, ctx):
    p = C.validar(params, PARAMETROS)
    C.metrica_de(p["metrica"])
    g = p["grupo"]
    if bool(g.get("membros")) == bool(g.get("campo")):
        raise C.ErroParametro("grupo: informe `membros` (inventário) ou `campo` (atributo do evento), um só")
    if C.truncado(ctx):
        return C.vazio_insuficiente("entrada-truncada", notas=["R-T2: entrada parcial(truncado) não sustenta desvio"])
    valores, evs = _agregar(eventos, p["entidade"], p["metrica"])
    notas = []
    if g.get("membros"):
        if not isinstance(g["membros"], dict):
            raise C.ErroParametro("grupo.membros: mapa {entidade: grupo}")
        membros = {str(k): str(v) for k, v in g["membros"].items()}
        origem = g.get("origem") or "parametro"
        fora = sorted(set(valores) - set(membros))
    else:
        membros, origem = {}, f"campo do evento: {g['campo']}"
        for ent, lista in evs.items():
            vs = sorted({x for x in (C.valor(e, g["campo"]) for e in lista) if x is not None})
            if vs:
                membros[ent] = vs[0]
                if len(vs) > 1:
                    notas.append(f"{ent} aparece em {len(vs)} grupos ({', '.join(vs[:3])}); usado {vs[0]}")
        fora = sorted(set(valores) - set(membros))
        notas.append("grupo derivado do próprio dado: só vê quem gerou evento (armadilha do catálogo)")
    grupos = {}
    for ent, gr in membros.items():
        grupos.setdefault(gr, []).append(ent)
    itens, insuf, pequenos = [], [], []
    for gr in sorted(grupos):
        ents = sorted(grupos[gr])
        if len(ents) < p["min_grupo"]:
            pequenos.append({"grupo": gr, "membros": len(ents)})
            continue
        xs = [valores.get(e, 0) for e in ents]
        med = C.mediana(xs)
        madn = C.mad(xs, med) * C.ESCALA_MAD
        if madn == 0:
            difere = [e for e in ents if valores.get(e, 0) != med]
            insuf.append({"grupo": gr, "motivo": "mad-zero", "mediana": C.r6(med), "diferentes": difere[:10]})
            continue
        for e in ents:
            z = (valores.get(e, 0) - med) / madn
            if z >= p["limiar_z"]:
                itens.append({"chave": e, "escore": C.r6(z), "base": "observado", "grupo": gr,
                              "subescores": {"z": C.r6(z), "valor": C.r6(valores.get(e, 0)), "mediana": C.r6(med),
                                             "mad_escalado": C.r6(madn), "membros": len(ents)},
                              "ev_refs": C.refs(evs.get(e, []), 5)})
    itens = C.ordenar(itens)
    n_total, corte, podados = len(itens), None, {}
    if fora:
        podados["fora_do_grupo"] = len(fora)
    if pequenos:
        podados["grupos_pequenos"] = len(pequenos)
    if n_total > p["top_n"]:
        podados["top_n"] = n_total - p["top_n"]
        corte = {"top_n": p["top_n"], "ordem": "z"}
        itens = itens[:p["top_n"]]
    avaliados = len(grupos) - len(pequenos) - len(insuf)
    insuficiente = None if avaliados > 0 else ("grupo-pequeno" if pequenos and not insuf else "mad-zero"
                                                 if insuf else "sem-grupo")
    return C.saida(itens, n_total,
                   denominador={"grupos": len(grupos), "grupos_avaliados": avaliados, "membros": len(membros),
                                "origem": origem, "entidades_com_evento": len(valores)},
                   aprendizado={"tipo": "janela do baseline", "escala_mad": C.ESCALA_MAD},
                   corte=corte, podados=podados, notas=notas, insuficiente=insuficiente,
                   detalhe={"insuficientes": insuf, "grupos_pequenos": pequenos})
