"""Registro das técnicas analíticas executáveis pelo motor (ADR 0011, ADR 0013; spec §7).

Contrato fixo de cada módulo deste pacote (módulos iniciados por `_` são auxiliares e não são técnicas):

    ID = "<familia>.<slug>"                 # o mesmo de knowledge/curado/tecnicas.yaml
    VERSAO = "1.0"
    EXECUTORES = ("stdlib",)                # ou ("stdlib", "duckdb")
    def executar(eventos, params, ctx) -> dict
    def sql(params) -> str                  # opcional, só com "duckdb" em EXECUTORES

`eventos` é uma LISTA de eventos normalizados (ordem do store, `seq`) já filtrados por `params.get("filtro")`.
`ctx = {"caso_dir", "executor", "semente", "tetos", "truncado", "execucao_entrada"}`.
O retorno traz `itens` (lista em ordem determinística) e `n_total`; opcionais `denominador`, `aprendizado`,
`corte`, `podados`, `observacao` ("observado"/"nao-observado"), `notas`, `arestas`, `nos`, `insuficiente`,
`avisos`, `detalhe`. As chaves do runner (`cobertura`, `semente`) não chegam a `params`.

`sql(params)`: um SELECT sobre a vista `eventos` (o runner a recria como TEMP VIEW já filtrada) cujas linhas
são exatamente os `itens` (nome de coluna = chave do item, mesma ordem). Com o executor DuckDB, o runner roda os
dois e confere a paridade pelo hash canônico dos itens (NF-04).
"""
import functools
import importlib
import pkgutil

EXECUTORES_VALIDOS = {"stdlib", "duckdb"}


@functools.lru_cache(maxsize=1)
def descobrir():
    """Devolve (registro{id: módulo}, erros{módulo: motivo}). Módulo inválido não derruba os outros."""
    registro, erros = {}, {}
    for info in sorted(pkgutil.iter_modules(__path__), key=lambda i: i.name):
        if info.name.startswith("_"):
            continue
        try:
            mod = importlib.import_module(f"{__name__}.{info.name}")
        except Exception as e:  # noqa: BLE001  (técnica de outra frente quebrada não derruba o motor)
            erros[info.name] = f"import: {type(e).__name__}: {str(e)[:120]}"
            continue
        motivo = _validar(mod)
        if motivo:
            erros[info.name] = motivo
            continue
        if mod.ID in registro:
            erros[info.name] = f"ID duplicado: {mod.ID}"
            continue
        registro[mod.ID] = mod
    return dict(sorted(registro.items())), erros


def _validar(mod):
    if not isinstance(getattr(mod, "ID", None), str) or "." not in mod.ID:
        return "sem ID '<familia>.<slug>'"
    if not isinstance(getattr(mod, "VERSAO", None), str):
        return "sem VERSAO"
    exe = getattr(mod, "EXECUTORES", None)
    if not isinstance(exe, (tuple, list)) or not exe or not set(exe) <= EXECUTORES_VALIDOS:
        return f"EXECUTORES inválido: {exe!r}"
    if not callable(getattr(mod, "executar", None)):
        return "sem executar()"
    if "duckdb" in exe and not callable(getattr(mod, "sql", None)):
        return None  # roda no DuckDB só por meio dos eventos; sem paridade SQL
    return None


def obter(tid):
    return descobrir()[0].get(tid)


def listar():
    reg, erros = descobrir()
    out = [{"id": t, "versao": m.VERSAO, "executores": list(m.EXECUTORES), "sql": callable(getattr(m, "sql", None))}
           for t, m in reg.items()]
    return out, erros
