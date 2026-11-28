"""Executor DuckDB opcional (ADR 0013 §9): store `work/motor.duckdb` e conexões em sandbox.

- Construção: lê o JSONL de eventos de `work/` (única pasta liberada em `allowed_directories`) e grava
  `eventos_todos`, a vista `eventos` (sem duplicatas), `ingestoes`, `rejeitados` e `meta`.
- Consulta: `read_only`, `enable_external_access=false`, autoload/autoinstall/community desligados,
  `lock_configuration`, `threads=1`, `memory_limit`; timeout por `interrupt()` → `parcial(timeout)`.
Sem `import duckdb`, nada aqui é chamado: quem chama declara `indisponivel(dependencia: duckdb)`.
"""
import os
import threading
from pathlib import Path

from . import duckdb_modulo

ARQUIVO = "motor.duckdb"
COLUNAS = {"seq": "BIGINT", "ev_ref": "VARCHAR", "ts": "VARCHAR", "ts_bruto": "VARCHAR", "tz_origem": "VARCHAR",
           "ts_assumido": "BOOLEAN", "fonte": "VARCHAR", "classe": "VARCHAR", "acao": "VARCHAR",
           "resultado": "VARCHAR", "campos": "JSON", "entidades": "JSON", "nativo": "JSON", "pos": "BIGINT",
           "raw_sha256": "VARCHAR", "h": "VARCHAR", "dup_de": "VARCHAR"}
JSON_COLS = ("campos", "entidades", "nativo")
CONFIG = {"autoload_known_extensions": False, "autoinstall_known_extensions": False,
          "allow_community_extensions": False, "threads": 1, "memory_limit": "1GB"}


class Timeout(Exception):
    pass


def _lit(texto):
    return "'" + str(texto).replace("'", "''") + "'"


def construir(work, versao_store):
    """Recria o `.duckdb` a partir dos JSONL do store stdlib (atômico por rename)."""
    duckdb = duckdb_modulo()
    work = Path(work)
    novo = work / (ARQUIVO + ".novo")
    for p in (novo, Path(str(novo) + ".wal")):
        if p.exists():
            p.unlink()
    con = duckdb.connect(str(novo), config=CONFIG)
    try:
        con.execute(f"SET allowed_directories=[{_lit(str(work.resolve()) + os.sep)}]")
        con.execute("SET enable_external_access=false")
        con.execute("SET lock_configuration=true")
        cols = ", ".join(f"{k} {v}" for k, v in COLUNAS.items())
        con.execute(f"CREATE TABLE eventos_todos ({cols})")
        ev = work / "eventos.jsonl"
        if ev.exists() and ev.stat().st_size:
            spec = "{" + ", ".join(f"{_lit(k)}: {_lit(v)}" for k, v in COLUNAS.items()) + "}"
            con.execute(f"INSERT INTO eventos_todos SELECT * FROM read_json({_lit(ev.resolve())}, "
                        f"format='newline_delimited', columns={spec}, maximum_object_size=67108864)")
        con.execute("CREATE VIEW eventos AS SELECT * FROM eventos_todos WHERE dup_de IS NULL")
        for nome in ("ingestoes", "rejeitados"):
            p = work / f"{nome}.jsonl"
            if p.exists() and p.stat().st_size:
                con.execute(f"CREATE TABLE {nome} AS SELECT * FROM read_json_auto({_lit(p.resolve())}, "
                            "format='newline_delimited')")
            else:
                con.execute(f"CREATE TABLE {nome} (raw_sha256 VARCHAR)")
        con.execute("CREATE TABLE meta (chave VARCHAR, valor VARCHAR)")
        con.execute("INSERT INTO meta VALUES ('schema_motor', '1'), ('versao_store', ?), ('duckdb', ?)",
                    [str(versao_store), duckdb.__version__])
    finally:
        con.close()
    os.replace(novo, work / ARQUIVO)


def versao_construida(work):
    p = Path(work) / ARQUIVO
    if not p.exists():
        return None
    try:
        con = conectar(work)
    except Exception:  # noqa: BLE001  (arquivo corrompido ou de outra versão: reconstrói)
        return None
    try:
        r = con.execute("SELECT valor FROM meta WHERE chave = 'versao_store'").fetchone()
        return int(r[0]) if r else None
    except Exception:  # noqa: BLE001
        return None
    finally:
        con.close()


def conectar(work):
    """Conexão somente leitura, sem acesso a arquivo externo, configuração travada."""
    duckdb = duckdb_modulo()
    con = duckdb.connect(str(Path(work) / ARQUIVO), read_only=True, config=CONFIG)
    con.execute("SET enable_external_access=false")
    con.execute("SET lock_configuration=true")
    return con


def tipos_instrucao(sql):
    duckdb = duckdb_modulo()
    return [s.type.name for s in duckdb.extract_statements(sql)]


def executar(con, sql, params=None, timeout_s=30, limite=None):
    """Executa com timeout. Devolve (colunas, linhas). `limite`: busca só as primeiras N linhas."""
    duckdb = duckdb_modulo()
    t = threading.Timer(float(timeout_s), con.interrupt)
    t.start()
    try:
        cur = con.execute(sql, params or [])
        colunas = [d[0] for d in cur.description] if cur.description else []
        linhas = cur.fetchmany(limite) if limite is not None else cur.fetchall()
        return colunas, linhas
    except duckdb.InterruptException:
        raise Timeout(timeout_s) from None
    finally:
        t.cancel()
