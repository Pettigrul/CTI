"""Motor local de logs do caso (ADR 0013; spec §6; contratos.md §1–§3).

Núcleo só stdlib (NF-02). O executor DuckDB é opcional e declarado: sem `import duckdb`, tudo roda no executor
stdlib (o oráculo de paridade) e a resposta diz `fallback(dependencia: duckdb)`. O motor nunca abre socket (NF-03)
e só escreve dentro de `cases/<id>/` (`raw/telemetria/`, `work/`, `artefatos/` e o ledger).

Módulos:
  envelope  tetos de `vocab('motor.tetos')` e o envelope `dado_nao_confiavel` (NF-07, NF-08)
  formatos  leitores JSONL, JSON, CSV/TSV, Zeek TSV, syslog e texto key=value, com detecção por assinatura
  mapas     carga e detecção dos mapas de dados (`knowledge/curado/mapas/`, `cases/<id>/mapas/`)
  ingest    ingestão: bruto imutável, normalização, rejeitados, duplicatas, fuso e a `evidencia`
  store     store do caso em `work/` (JSONL de eventos + índice; `motor.duckdb` quando houver DuckDB)
  duck      conexão DuckDB em sandbox (só leitura, sem acesso externo, timeout por interrupção)
  consulta  filtro DSL com agregações COUNT-FIRST e SQL nativo somente leitura
  perfil    presença, cardinalidade, top-N, janela e buracos por fonte e campo
  runner    executa técnicas de `tecnicas/` e grava `artefato` + `resultado`
  cli       o `motorctl`
"""
import hashlib
import json

from .. import vocab

SCHEMA_MOTOR = 1
AUTOR = "ferramenta:motorctl"
# Padrões do ADR 0013 §10 para o que o vocabulário ainda não declara (pedidos no relatório da Etapa D).
_TETOS_PADRAO = {"itens": 20, "itens_max": 100, "bytes": 8192, "bytes_max": 32768, "valor": 256, "valor_max": 1024, "timeout_s": 120,
                 "eventos_stdlib": 200000, "artefato_itens": 1000, "ev_refs_item": 3, "bruto": 1, "bruto_max": 5,
                 "bruto_bytes": 8192}


def tetos():
    """Tetos efetivos: `motor.tetos` do vocabulário sobre os padrões do ADR."""
    return {**_TETOS_PADRAO, **(vocab("motor.tetos") or {})}


def versao_nucleo():
    return str(vocab("motor.versao_nucleo") or "1.0")


def canon(obj):
    """JSON canônico (chaves ordenadas, sem espaços): base de todo hash de conteúdo (NF-04)."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def sha256(texto):
    if isinstance(texto, str):
        texto = texto.encode("utf-8")
    return hashlib.sha256(texto).hexdigest()


def duckdb_modulo():
    """O módulo duckdb, ou None. Nunca instala nada."""
    try:
        import duckdb  # noqa: PLC0415
        return duckdb
    except ImportError:
        return None


def disponibilidade_duckdb():
    m = duckdb_modulo()
    return ("disponivel", m.__version__) if m else ("indisponivel(dependencia: duckdb)", None)
