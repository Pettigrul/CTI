#!/usr/bin/env python3
"""Conexão com o Postgres. Mesmo padrão do ingester do ASM.

psycopg2 quando existir (runner/local, mais rápido); pg8000 puro-Python como fallback
(Lambda — evita camada com binário compilado). A API DB-API 2.0 é a mesma nos dois, então
o resto do código não sabe a diferença.

Env: DB_HOST DB_PORT DB_NAME DB_USER DB_PASSWORD  (ou DB_DSN)
"""
import os
import sys


def _log(m):
    sys.stderr.write(f"[db] {m}\n")
    sys.stderr.flush()


def conectar():
    dsn = os.environ.get("DB_DSN")
    host = os.environ.get("DB_HOST", "localhost")
    port = int(os.environ.get("DB_PORT", "5432"))
    nome = os.environ.get("DB_NAME", "cti_db")
    user = os.environ.get("DB_USER", "cti")
    senha = os.environ.get("DB_PASSWORD", "")
    try:
        import psycopg2
        c = psycopg2.connect(dsn) if dsn else psycopg2.connect(
            host=host, port=port, dbname=nome, user=user, password=senha,
            sslmode=os.environ.get("DB_SSLMODE", "require"))
        c.autocommit = False
        return c
    except ImportError:
        pass
    import pg8000.dbapi as pg8000
    import ssl as _ssl
    ctx = _ssl.create_default_context()
    if os.environ.get("DB_SSLMODE", "require") == "require":
        # `require` no Postgres significa "cifre", não "valide a cadeia". O RDS usa CA
        # própria; validar exigiria embarcar o bundle da Amazon. Cifra sim, valida não —
        # é o mesmo trade-off do ingester do ASM, e o tráfego é VPC interna.
        ctx.check_hostname = False
        ctx.verify_mode = _ssl.CERT_NONE
    c = pg8000.connect(host=host, port=port, database=nome, user=user,
                       password=senha, ssl_context=ctx)
    c.autocommit = False
    return c


def aplicar_schema(conn, caminho=None):
    """Aplica o schema.sql. Idempotente (CREATE IF NOT EXISTS / CREATE OR REPLACE).

    Split por ';' porque o pg8000 não aceita múltiplos statements numa execute só.
    Statement que falha é logado e PULADO — um CREATE EXTENSION sem permissão não pode
    impedir o resto do schema de subir.
    """
    caminho = caminho or os.path.join(os.path.dirname(os.path.abspath(__file__)), "schema.sql")
    with open(caminho, encoding="utf-8") as f:
        sql = f.read()
    # Remove comentários de linha inteira para não confundir o split ingênuo por ';'.
    linhas = [l for l in sql.splitlines() if not l.strip().startswith("--")]
    cur = conn.cursor()
    ok = falhou = 0
    for stmt in "\n".join(linhas).split(";"):
        s = stmt.strip()
        if not s:
            continue
        try:
            cur.execute(s)
            ok += 1
        except Exception as e:
            conn.rollback()
            falhou += 1
            _log(f"schema: statement pulado ({type(e).__name__}): {s[:70]}...")
        else:
            conn.commit()
    _log(f"schema aplicado: {ok} ok, {falhou} pulado(s)")
    return falhou == 0
