"""`estatistica.stacking`: agrupa por chave, conta e ordena pela cauda longa (C2, C3, C4, C12).

Agrupa os eventos por `chave` (um ou mais campos: nome normalizado em `campos`, atributo do topo ou entidade
`ent:<tipo>[:<papel>]`; composta vira `a|b`), conta eventos e, com `contar_distintos`, entidades distintas por
grupo. Ordem `raros` (padrão): menor contagem primeiro (distintos, depois eventos, depois chave).

Denominador declarado (R-T1): `denominador` (número, lista de inventário ou {n, tipo, origem}) é o inventário;
sem ele, o denominador é "entidades vistas" na entrada, rotulado `proxy` — não sustenta afirmação de raro.
A `prevalencia` (n_distintos / denominador) é a divisão crua, sem arredondamento, para a paridade com o SQL.

Executores: stdlib (referência) e DuckDB (`sql()`, com paridade de hash conferida pelo runner).
"""
from datetime import datetime, timezone

ID = "estatistica.stacking"
VERSAO = "1.0"
EXECUTORES = ("stdlib", "duckdb")

PARAMETROS = {
    "chave": {"tipo": "lista", "obrigatorio": True},
    "contar_distintos": {"tipo": "campo", "padrao": None},
    "bucket_s": {"tipo": "inteiro", "padrao": None, "faixa": [60, 2592000]},
    "minimo": {"tipo": "inteiro", "padrao": 1, "faixa": [1, 100000000]},
    "ordem": {"tipo": "enum", "padrao": "raros", "valores": ["raros", "frequentes"]},
    "top_n": {"tipo": "inteiro", "padrao": 50, "faixa": [1, 1000]},
    "minusculas": {"tipo": "booleano", "padrao": True},
    "denominador": {"tipo": "mapa", "padrao": None},
    "denominador_fonte": {"tipo": "texto", "padrao": None},
}
TOPO = ("fonte", "classe", "acao", "resultado", "ev_ref", "ts")
EV_REFS = 3
ENT_T = '[{"tipo":"VARCHAR","papel":"VARCHAR","valor":"VARCHAR"}]'


class ErroParametro(ValueError):
    pass


def _params(params):
    p = dict(params or {})
    p.pop("filtro", None)
    desconhecidos = sorted(set(p) - set(PARAMETROS))
    if desconhecidos:
        raise ErroParametro(f"parâmetro desconhecido: {', '.join(desconhecidos)}")
    out = {k: p.get(k, e.get("padrao")) for k, e in PARAMETROS.items()}
    if isinstance(out["chave"], str):
        out["chave"] = [out["chave"]]
    if not out["chave"] or not all(isinstance(c, str) and c for c in out["chave"]):
        raise ErroParametro("chave: lista de campos obrigatória")
    for k in ("bucket_s", "minimo", "top_n"):
        if out[k] is None:
            continue
        lo, hi = PARAMETROS[k]["faixa"]
        if isinstance(out[k], bool) or not isinstance(out[k], int) or not lo <= out[k] <= hi:
            raise ErroParametro(f"{k}={out[k]!r} fora da faixa [{lo}, {hi}]")
    if out["ordem"] not in PARAMETROS["ordem"]["valores"]:
        raise ErroParametro(f"ordem={out['ordem']!r} fora de raros|frequentes")
    if out["contar_distintos"] is not None and not isinstance(out["contar_distintos"], str):
        raise ErroParametro("contar_distintos: um campo")
    return out


def _txt(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def valor(ev, spec, minusculas=True):
    if spec in TOPO:
        v = ev.get(spec)
    elif spec.startswith("ent:"):
        tipo, _, papel = spec[4:].partition(":")
        v = None
        for e in ev.get("entidades") or []:
            if e.get("tipo") == tipo and (not papel or e.get("papel") == papel):
                v = e.get("valor")
                break
    else:
        v = (ev.get("campos") or {}).get(spec)
    if v in (None, ""):
        return None
    s = _txt(v)
    return s.lower() if minusculas else s


def _denominador(p, vistas):
    d = p["denominador"]
    if d is None:
        return {"tipo": "proxy", "rotulo": "entidades vistas na entrada (proxy, não é inventário)", "n": vistas,
                "proxy_vistas": vistas}
    if isinstance(d, bool):
        raise ErroParametro("denominador inválido")
    if isinstance(d, (int, float)):
        n = int(d)
    elif isinstance(d, list):
        n = len({str(x).lower() for x in d})
    elif isinstance(d, dict) and isinstance(d.get("n"), (int, float)):
        n = int(d["n"])
    else:
        raise ErroParametro("denominador: número, lista de inventário ou {n, origem}")
    if n <= 0:
        raise ErroParametro("denominador deve ser positivo")
    origem = p["denominador_fonte"] or (d.get("origem") if isinstance(d, dict) else None) or "parametro"
    return {"tipo": "inventario", "n": n, "origem": origem, "proxy_vistas": vistas}


def _epoch(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def _iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def executar(eventos, params, ctx):
    p = _params(params)
    mins, chave, dist, b = p["minusculas"], p["chave"], p["contar_distintos"], p["bucket_s"]
    grupos, sem_chave, sem_ts, vistas, linhas = {}, 0, 0, set(), 0
    for ev in eventos:
        if dist:
            vd = valor(ev, dist, mins)
            if vd is not None:
                vistas.add(vd)
        partes = [valor(ev, c, mins) for c in chave]
        if any(x is None for x in partes):
            sem_chave += 1
            continue
        bucket = None
        if b:
            if not ev.get("ts"):
                sem_ts += 1
                continue
            bucket = _iso(int(_epoch(ev["ts"]) // b) * b)
        linhas += 1
        g = grupos.setdefault(("|".join(partes), bucket), {"partes": partes, "n": 0, "d": set(), "refs": []})
        g["n"] += 1
        if dist and vd is not None:
            g["d"].add(vd)
        g["refs"].append((ev.get("ts") or "", ev["ev_ref"]))
    if dist:
        den = _denominador(p, len(vistas))
    else:
        den = _denominador(p, None) if p["denominador"] is not None else None
    itens, abaixo = [], 0
    for (k, bucket), g in grupos.items():
        if g["n"] < p["minimo"]:
            abaixo += 1
            continue
        it = {"chave": k, "n": g["n"], "ev_refs": [r for _, r in sorted(g["refs"])[:EV_REFS]]}
        if len(chave) > 1:
            it["partes"] = g["partes"]
        if b:
            it["bucket"] = bucket
        if dist:
            it["n_distintos"] = len(g["d"])
            it["prevalencia"] = len(g["d"]) / den["n"] if den["n"] else None
        itens.append(it)
    prim = "n_distintos" if dist else "n"
    if p["ordem"] == "raros":
        itens.sort(key=lambda i: (i[prim], i["n"], i["chave"], i.get("bucket") or ""))
    else:
        itens.sort(key=lambda i: (-i[prim], -i["n"], i["chave"], i.get("bucket") or ""))
    n_total = len(itens)
    podados = {}
    if sem_chave:
        podados["sem_chave"] = sem_chave
    if sem_ts:
        podados["sem_ts"] = sem_ts
    if abaixo:
        podados["abaixo_minimo"] = abaixo
    corte = None
    if n_total > p["top_n"]:
        podados["top_n"] = n_total - p["top_n"]
        corte = {"top_n": p["top_n"], "ordem": p["ordem"]}
        itens = itens[:p["top_n"]]
    denominador = {"linhas": linhas, "chaves": len(grupos), "entidades": len(vistas) if dist else None,
                   "eventos": len(eventos)}
    notas = []
    if den:
        denominador.update({k: v for k, v in den.items() if k != "proxy_vistas"})
        denominador["proxy_vistas"] = den.get("proxy_vistas")
        if den["tipo"] == "proxy":
            notas.append("denominador proxy (entidades vistas): não sustenta afirmação de raro (R-T1)")
    else:
        notas.append("sem contar_distintos nem denominador: contagem por linhas, sem prevalência (R-T1)")
    return {"itens": itens, "n_total": n_total, "denominador": denominador, "aprendizado": None, "corte": corte,
            "podados": dict(sorted(podados.items())), "observacao": "observado" if itens else "nao-observado",
            "notas": notas, "insuficiente": None if (den and den["tipo"] == "inventario") else "sem-denominador"}


# ------------------------------------------------------------------ DuckDB (paridade)


def _lit(v):
    return "'" + str(v).replace("'", "''") + "'"


def _expr(spec, minusculas):
    if spec in TOPO:
        e = f"nullif(CAST({spec} AS VARCHAR), '')"
    elif spec.startswith("ent:"):
        tipo, _, papel = spec[4:].partition(":")
        cond = f"e.tipo = {_lit(tipo)}" + (f" AND e.papel = {_lit(papel)}" if papel else "")
        e = f"nullif(list_filter(from_json(entidades, {_lit(ENT_T)}), lambda e: {cond})[1].valor, '')"
    else:
        if '"' in spec or "\\" in spec:
            raise ErroParametro(f"campo inválido: {spec!r}")
        e = f"nullif(json_extract_string(campos, {_lit('$.' + chr(34) + spec + chr(34))}), '')"
    return f"lower({e})" if minusculas else e


def sql(params):
    p = _params(params)
    mins, chave, dist, b = p["minusculas"], p["chave"], p["contar_distintos"], p["bucket_s"]
    partes = [_expr(c, mins) for c in chave]
    sel = [f"{x} AS k{i}" for i, x in enumerate(partes)]
    if dist:
        sel.append(f"{_expr(dist, mins)} AS d")
    if b:
        sel.append(f"strftime(make_timestamp(CAST(floor(epoch(CAST(replace(ts, 'Z', '') AS TIMESTAMP)) / {b}) "
                   f"AS BIGINT) * {b} * 1000000), '%Y-%m-%dT%H:%M:%SZ') AS bucket")
    sel += ["ev_ref", "coalesce(ts, '') AS ts_o"]
    nao_nulos = " AND ".join(f"k{i} IS NOT NULL" for i in range(len(partes)))
    if b:
        nao_nulos += " AND bucket IS NOT NULL"
    k = "k0" if len(partes) == 1 else f"concat_ws('|', {', '.join(f'k{i}' for i in range(len(partes)))})"
    den = None
    if p["denominador"] is not None:
        den = str(_denominador(p, None)["n"])
    elif dist:
        den = "(SELECT count(DISTINCT d) FROM base)"
    cols = [f"{k} AS chave", "count(*) AS n",
            f"list(ev_ref ORDER BY ts_o, ev_ref)[1:{EV_REFS}] AS ev_refs"]
    if len(partes) > 1:
        cols.append(f"[{', '.join(f'k{i}' for i in range(len(partes)))}] AS partes")
    if b:
        cols.append("bucket")
    if dist:
        cols.append("count(DISTINCT d) AS n_distintos")
        cols.append(f"CASE WHEN {den} > 0 THEN count(DISTINCT d) / {den} END AS prevalencia")
    grupo = ", ".join([f"k{i}" for i in range(len(partes))] + (["bucket"] if b else []))
    prim = "n_distintos" if dist else "n"
    if p["ordem"] == "raros":
        ordem = f"{prim}, n, chave" + (", bucket" if b else "")
    else:
        ordem = f"{prim} DESC, n DESC, chave" + (", bucket" if b else "")
    return (f"WITH base AS (SELECT {', '.join(sel)} FROM eventos), "
            f"g AS (SELECT {', '.join(cols)} FROM base WHERE {nao_nulos} GROUP BY {grupo} "
            f"HAVING count(*) >= {p['minimo']}) "
            f"SELECT * FROM g ORDER BY {ordem} LIMIT {p['top_n']}")
