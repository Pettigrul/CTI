"""Casamento de indicadores: matriz indicador × fonte com hit / sem-hit / sem-visibilidade / nao-executado (C5).

Cada indicador `{valor, tipo, id?, valido_de?, valido_ate?}` é procurado nas entidades do tipo e nos campos do
tipo (`campos_por_tipo`), só dentro da janela de validade. Por fonte:
- `nao-executado`: fonte esperada (`fontes`) sem nenhum evento na entrada, ou `sem-hit` com entrada truncada;
- `sem-visibilidade`: a fonte não tem nenhum evento com aquele tipo de entidade ou campo na janela;
- `hit`: casou dentro da validade (casamento fora dela é contado em `fora_da_validade`, não é hit);
- `sem-hit`: a fonte vê o tipo e não casou. "Sem hit" só vira negativa com a cobertura da fonte verificada
  (`cobertura_fontes: {fonte: estado}`, de `cobertura.sonda`; `cobertura` é chave do runner); a célula leva
  o estado de cobertura.
"""
from cti.evento import normalizar_valor
from cti.motor.tecnicas import _comum as C

ID = "correlacao.indicadores"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)

CAMPOS_POR_TIPO = {
    "ip": ["src_ip", "dst_ip"],
    "dominio": ["dominio"],
    "url": ["url"],
    "hash": ["processo.hash", "arquivo.hash"],
    "email": ["email.de"],
    "usuario": ["usuario", "usuario.alvo"],
    "host": ["host"],
    "arquivo": ["arquivo.caminho"],
}

PARAMETROS = {
    "indicadores": {"tipo": "lista", "obrigatorio": True},
    "fontes": {"tipo": "lista", "padrao": None},
    "campos_por_tipo": {"tipo": "mapa", "padrao": None},
    "subdominios": {"tipo": "booleano", "padrao": True},
    "cobertura_fontes": {"tipo": "mapa", "padrao": None},
    "top_n": {"tipo": "inteiro", "padrao": 500, "faixa": [1, 100000]},
}


def _norm(tipo, v):
    if v is None:
        return None
    n = normalizar_valor(tipo, v) if tipo in ("ip", "host", "dominio", "hash", "email", "usuario") else str(v)
    return n.lower() if isinstance(n, str) else n


def _valores_do_tipo(ev, tipo, campos):
    vals = {e["valor"].lower() for e in ev.get("entidades") or [] if e.get("tipo") == tipo and e.get("valor")}
    for c in campos:
        n = _norm(tipo, (ev.get("campos") or {}).get(c))
        if n:
            vals.add(n)
    return vals


def _casa(vals, alvo, tipo, subdominios):
    if alvo in vals:
        return True
    return tipo == "dominio" and subdominios and any(v.endswith("." + alvo) for v in vals)


def executar(eventos, params, ctx):
    p = C.validar(params, PARAMETROS)
    campos = {**CAMPOS_POR_TIPO, **(p["campos_por_tipo"] or {})}
    trunc = C.truncado(ctx)
    por_fonte = {}
    for ev in eventos:
        if ev.get("ts"):
            por_fonte.setdefault(ev.get("fonte") or "?", []).append(ev)
    fontes = sorted(set(p["fontes"] or []) | set(por_fonte))
    cob = p["cobertura_fontes"] or {}
    avisos = [] if cob else ["pre_requisito_ausente(cobertura.sonda)"]
    itens, matriz = [], {}
    totais = {"hit": 0, "sem-hit": 0, "sem-visibilidade": 0, "nao-executado": 0}
    for ind in p["indicadores"]:
        tipo = ind.get("tipo")
        alvo = _norm(tipo, ind.get("valor"))
        chave = f"{tipo}:{alvo}"
        de = C.epoch(ind["valido_de"]) if ind.get("valido_de") else float("-inf")
        ate = C.epoch(ind["valido_ate"]) if ind.get("valido_ate") else float("inf")
        celulas, hits_refs, n_hits = {}, [], 0
        for f in fontes:
            evs = por_fonte.get(f, [])
            cel = {"cobertura": cob.get(f, "desconhecida"), "n": 0, "fora_da_validade": 0}
            if not evs:
                cel.update(estado="nao-executado", motivo="fonte-sem-dados")
            else:
                visivel, hits = False, []
                for ev in evs:
                    vals = _valores_do_tipo(ev, tipo, campos.get(tipo, []))
                    if not vals:
                        continue
                    t = C.epoch(ev["ts"])
                    dentro = de <= t < ate
                    visivel = visivel or dentro
                    if alvo and _casa(vals, alvo, tipo, p["subdominios"]):
                        if dentro:
                            hits.append(ev)
                        else:
                            cel["fora_da_validade"] += 1
                if hits:
                    cel.update(estado="hit", n=len(hits), ev_refs=C.refs(hits))
                    hits_refs.extend(hits)
                    n_hits += len(hits)
                elif not visivel:
                    cel.update(estado="sem-visibilidade", motivo="tipo-ausente-na-janela")
                elif trunc:
                    cel.update(estado="nao-executado", motivo="parcial(truncado)")
                else:
                    cel.update(estado="sem-hit")
            totais[cel["estado"]] += 1
            celulas[f] = cel
        matriz[ind.get("id") or chave] = {f: c["estado"] for f, c in celulas.items()}
        itens.append({"chave": chave, "id": ind.get("id"), "escore": n_hits,
                      "estado": "hit" if n_hits else "sem-hit-em-todas" if all(
                          c["estado"] == "sem-hit" for c in celulas.values()) else "misto",
                      "base": "observado" if n_hits else None, "subescores": {"por_fonte": celulas},
                      "validade": [ind.get("valido_de"), ind.get("valido_ate")], "ev_refs": C.refs(hits_refs)})
    itens = C.ordenar(itens)
    notas = []
    if totais["sem-hit"] and not cob:
        notas.append("sem-hit sem cobertura verificada da fonte é ausência de evidência (R-V2)")
    if trunc:
        notas.append("entrada truncada: hits valem (cota inferior), sem-hit vira nao-executado")
    denominador = {"indicadores": len(p["indicadores"]), "fontes": len(fontes),
                   "celulas": len(p["indicadores"]) * len(fontes), **totais, "janela": C.extremos(eventos)}
    return C.saida(itens[:p["top_n"]], len(itens), denominador=denominador, corte={"top_n": p["top_n"]},
                   notas=notas, avisos=avisos, observacao="observado" if totais["hit"] else "nao-observado",
                   detalhe={"matriz": matriz})
