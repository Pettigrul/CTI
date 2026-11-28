"""Consulta ao store do caso (ADR 0013 §9): forma comum (filtro DSL + agregação) e SQL nativo só leitura.

Forma comum: o filtro é o de `cti.evento.casa_filtro`; no executor DuckDB ele é compilado para SQL
(`filtro_sql`, com a mesma semântica). Agregações, sempre COUNT-FIRST (conta a entrada antes de devolver):
  contar                         {n}
  top       --por <campo>        valores por contagem decrescente, com até 3 ev_refs cada
  distintos --por <campo>        valores distintos em ordem crescente, com contagem
  serie     [--por] --bucket 1h  contagem por intervalo (e por valor, se `--por`)
  (nenhuma)                      linhas: contagem exata e as primeiras N; corte = `parcial(truncado)`
`--por`: `fonte|classe|acao|resultado|ts`, nome de campo normalizado (`processo.nome`), `campo:<nome>`, ou
entidade `ent:<tipo>[:<papel>]` (alias `entidade:`).

SQL nativo (`duckdb-sql`): uma única instrução SELECT (conferida por `extract_statements`); qualquer outra sai
`nao-executado(so-leitura)`. Conexão somente leitura, sem acesso externo, com timeout → `parcial(timeout)`.
"""
import re
import time
from datetime import datetime, timezone

from .. import evento
from . import canon, duckdb_modulo, tetos
from . import store as _store

TOPO = ("fonte", "classe", "acao", "resultado", "ts", "ev_ref", "tz_origem")
ENT_T = '[{"tipo":"VARCHAR","papel":"VARCHAR","valor":"VARCHAR"}]'
AGREGACOES = ("contar", "top", "distintos", "serie")


class ErroConsulta(ValueError):
    def __init__(self, msg, motivo="parametro-invalido"):
        super().__init__(msg)
        self.motivo = motivo


# ------------------------------------------------------------------ filtro -> SQL


def _lit(v):
    return "'" + str(v).replace("'", "''") + "'"


def _jcampo(nome):
    if '"' in nome or "\\" in nome:
        raise ErroConsulta(f"nome de campo inválido: {nome!r}")
    return f"json_extract_string(campos, {_lit('$.' + chr(34) + nome + chr(34))})"


def _txt_sql(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def filtro_sql(filtro):
    """Compila o filtro comum para uma expressão WHERE (literais escapados). Mesma semântica de casa_filtro."""
    if not filtro:
        return "true"
    from cti.evento import validar_filtro
    validar_filtro(filtro)
    conds = []
    for k in ("classe", "acao", "fonte", "resultado"):
        if k in filtro and filtro[k] is not None:
            alvo = filtro[k] if isinstance(filtro[k], list) else [filtro[k]]
            vals = [a for a in alvo if a is not None]
            c = f"{k} IN ({', '.join(_lit(a) for a in vals)})" if vals else "false"
            if None in alvo:
                c = f"({c} OR {k} IS NULL)"
            conds.append(f"coalesce({c}, false)")
    if filtro.get("ts_de"):
        conds.append(f"coalesce(ts, '') >= {_lit(filtro['ts_de'])}")
    if filtro.get("ts_ate"):
        conds.append(f"coalesce(ts, '') < {_lit(filtro['ts_ate'])}")
    if filtro.get("entidade"):
        alvos = filtro["entidade"] if isinstance(filtro["entidade"], list) else [filtro["entidade"]]
        chaves = [a for a in alvos if not a.endswith(":*")]
        tipos = [a[:-2] for a in alvos if a.endswith(":*")]
        partes = []
        if chaves:
            partes.append(f"(e.tipo || ':' || e.valor) IN ({', '.join(_lit(a) for a in chaves)})")
        if tipos:
            partes.append(f"e.tipo IN ({', '.join(_lit(t) for t in tipos)})")
        conds.append(f"coalesce(len(list_filter(from_json(entidades, {_lit(ENT_T)}), lambda e: "
                     f"{' OR '.join(partes)})) > 0, false)")
    for campo, esperado in (filtro.get("campos") or {}).items():
        x = _jcampo(campo)
        if esperado == "*":
            conds.append(f"coalesce({x} IS NOT NULL AND {x} <> '', false)")
        elif isinstance(esperado, list):
            conds.append(f"coalesce(lower({x}) IN ({', '.join(_lit(_txt_sql(e).lower()) for e in esperado)}), "
                         "false)")
        elif isinstance(esperado, str) and esperado.startswith("~"):
            conds.append(f"coalesce(regexp_matches({x}, {_lit(esperado[1:])}, 'i'), false)")
        else:
            conds.append(f"coalesce(lower({x}) = {_lit(_txt_sql(esperado).lower())}, false)")
    return " AND ".join(conds) if conds else "true"


# ------------------------------------------------------------------ valores de evento


def _txt(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (dict, list)):
        return canon(v)
    return str(v)


def valores(ev, por):
    """Valores de `por` no evento (lista; entidade pode ter vários). Vazio se ausente."""
    if por.startswith("entidade:"):
        por = "ent:" + por[len("entidade:"):]
    if por.startswith("campo:"):
        por = por[len("campo:"):]
        v = (ev.get("campos") or {}).get(por)
        return [] if v in (None, "") else [_txt(v)]
    if por in TOPO:
        v = ev.get(por)
        return [] if v in (None, "") else [_txt(v)]
    if por.startswith("ent:"):
        tipo, _, papel = por[4:].partition(":")
        vs = []
        for e in ev.get("entidades") or []:
            if e.get("tipo") == tipo and (not papel or e.get("papel") == papel) and e.get("valor") not in vs:
                vs.append(e["valor"])
        return vs
    v = (ev.get("campos") or {}).get(por)
    return [] if v in (None, "") else [_txt(v)]


def bucket_s(texto):
    m = re.fullmatch(r"(\d+)\s*([smhd]?)", str(texto or "1h").strip())
    if not m:
        raise ErroConsulta(f"bucket inválido: {texto!r} (use 30s, 15m, 1h, 1d)")
    n = int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    if n <= 0:
        raise ErroConsulta("bucket deve ser positivo")
    return n


def _epoch(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def _iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------ forma comum


def _limite_stdlib(caso_dir, executor):
    if executor in (None, "stdlib"):
        n = _store.indice(caso_dir)["n_eventos"]
        if n > int(tetos()["eventos_stdlib"]):
            raise ErroConsulta(f"{n} eventos no store, acima do teto do executor stdlib "
                               f"({tetos()['eventos_stdlib']}); rode scripts/setup.sh (motor) e use --executor duckdb",
                               motivo="volume-acima-do-fallback")


def comum(caso_dir, filtro=None, agregar=None, por=None, bucket=None, limite=None, executor=None):
    """Forma comum. Devolve (meta, itens, total_itens). `itens` são valores de log (vão para o envelope)."""
    t0 = time.monotonic()
    t = tetos()
    if filtro:
        from cti.evento import FiltroInvalido, validar_filtro
        try:
            validar_filtro(filtro)
        except FiltroInvalido as e:
            raise ErroConsulta(str(e)) from None
    if agregar not in (None,) + AGREGACOES:
        raise ErroConsulta(f"agregação desconhecida: {agregar} (use {', '.join(AGREGACOES)})")
    if agregar in ("top", "distintos") and not por:
        raise ErroConsulta(f"--agregar {agregar} exige --por")
    _limite_stdlib(caso_dir, executor)
    exe = "duckdb" if executor == "duckdb" else "stdlib"
    evs = _store.eventos(caso_dir, filtro, exe)
    meta = {"forma": "comum", "executor": exe, "agregar": agregar or "linhas", "por": por,
            "consulta_efetiva": canon({"filtro": filtro or {}, "agregar": agregar, "por": por, "bucket": bucket})}
    lim = min(int(limite or t["itens"]), int(t["itens_max"]))
    n_ev, itens, total = 0, [], 0
    if agregar == "contar":
        n_ev = sum(1 for _ in evs)
    elif agregar in ("top", "distintos"):
        cont, refs, sem = {}, {}, 0
        for ev in evs:
            n_ev += 1
            vs = valores(ev, por)
            if not vs:
                sem += 1
            for v in vs:
                cont[v] = cont.get(v, 0) + 1
                r = refs.setdefault(v, [])
                if len(r) < t["ev_refs_item"]:
                    r.append(ev["ev_ref"])
        meta["n_sem_valor"] = sem
        meta["n_valores"] = len(cont)
        if agregar == "top":
            itens = [{"valor": v, "n": n, "ev_refs": refs[v]} for v, n in sorted(cont.items(), key=lambda x: (-x[1], x[0]))]
        else:
            itens = [{"valor": v, "n": n} for v, n in sorted(cont.items())]
        total = len(itens)
    elif agregar == "serie":
        b = bucket_s(bucket)
        cont, sem = {}, 0
        for ev in evs:
            n_ev += 1
            if not ev.get("ts"):
                sem += 1
                continue
            k0 = int(_epoch(ev["ts"]) // b) * b
            for v in (valores(ev, por) or [None]) if por else [None]:
                cont[(k0, v)] = cont.get((k0, v), 0) + 1
        meta.update({"bucket_s": b, "n_sem_ts": sem})
        chaves = sorted(cont, key=lambda k: (k[0], -cont[k], k[1] or ""))
        itens = [{"bucket": _iso(k), "n": cont[(k, v)], **({"valor": v} if por else {})} for k, v in chaves]
        total = len(itens)
    else:
        for ev in evs:
            n_ev += 1
            if len(itens) < lim:
                itens.append({k: ev.get(k) for k in ("ev_ref", "ts", "fonte", "classe", "acao", "resultado")}
                             | {"campos": ev.get("campos") or {}})
        total = n_ev
        meta["contagem"] = "exata"
        meta["linhas_totais"] = n_ev
        meta["linhas_devolvidas"] = len(itens)
        meta["execucao"] = "parcial(truncado)" if n_ev > len(itens) else "completo"
    meta["n_eventos"] = n_ev
    meta.setdefault("execucao", "completo")
    if agregar == "contar":
        meta["n"] = n_ev
    meta["n_total"] = total
    meta["tempo_s"] = round(time.monotonic() - t0, 3)
    return meta, (None if agregar == "contar" else itens), total


# ------------------------------------------------------------------ SQL nativo


def _py(v):
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    if isinstance(v, (list, tuple)):
        return [_py(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _py(x) for k, x in v.items()}
    return str(v)


def sql_nativo(caso_dir, sql, limite=None, timeout_s=None):
    """SQL `duckdb-sql` só leitura. Devolve (meta, itens, total)."""
    t0 = time.monotonic()
    t = tetos()
    meta = {"forma": "nativa", "dialeto": "duckdb-sql", "executor": "duckdb", "consulta_efetiva": sql}
    if duckdb_modulo() is None:
        return {**meta, "execucao": "nao-executado", "motivo": "indisponivel(dependencia: duckdb)"}, None, 0
    from . import duck  # noqa: PLC0415
    duckdb = duckdb_modulo()
    sql = sql.strip().rstrip(";").strip()
    try:
        tipos = duck.tipos_instrucao(sql)
    except duckdb.Error as e:
        return {**meta, "execucao": "falhou", "motivo": "sql-invalido", "detalhe": str(e)[:200]}, None, 0
    if tipos != ["SELECT"]:
        return {**meta, "execucao": "nao-executado", "motivo": "so-leitura", "instrucoes": tipos}, None, 0
    _store.sincronizar_duckdb(caso_dir)
    lim = min(int(limite or t["itens"]), int(t["itens_max"]))
    timeout_s = float(timeout_s or t["timeout_s"])
    con = duck.conectar(_store.work(caso_dir))
    try:
        _, contagem = duck.executar(con, f"SELECT count(*) FROM ({sql}) AS _q", timeout_s=timeout_s)
        total = contagem[0][0]
        cols, linhas = duck.executar(con, sql, timeout_s=timeout_s, limite=lim)
    except duck.Timeout:
        return {**meta, "execucao": "parcial(timeout)", "timeout_s": timeout_s}, None, 0
    except duckdb.PermissionException as e:
        return {**meta, "execucao": "nao-executado", "motivo": "sandbox", "detalhe": str(e)[:200]}, None, 0
    except duckdb.Error as e:
        return {**meta, "execucao": "falhou", "motivo": type(e).__name__, "detalhe": str(e)[:200]}, None, 0
    finally:
        con.close()
    itens = [{c: _py(v) for c, v in zip(cols, ln)} for ln in linhas]
    meta.update({"execucao": "parcial(truncado)" if total > len(itens) else "completo", "contagem": "exata",
                 "linhas_totais": total, "linhas_devolvidas": len(itens), "colunas": cols,
                 "tempo_s": round(time.monotonic() - t0, 3)})
    return meta, itens, total


def casa(ev, filtro):
    """Atalho para quem usa o motor como biblioteca."""
    return evento.casa_filtro(ev, filtro)
