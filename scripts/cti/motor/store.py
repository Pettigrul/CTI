"""Store do caso em `cases/<id>/work/` (ADR 0013 §7–§8). Fora do git, descartável e reconstruível.

Executor stdlib (sempre disponível), em JSONL canônico:
  eventos.jsonl     um evento normalizado por linha, com `seq`, `pos`, `raw_sha256`, `h` (hash do bruto) e
                    `dup_de` (duplicata marcada, nunca apagada)
  ingestoes.jsonl   uma linha por ingestão (E-id, mapa, formato, contagens, `eventos_sha256`)
  rejeitados.jsonl  posição, classe do erro e hash da linha rejeitada (nunca o conteúdo)
  dedup.tsv         `h<TAB>ev_ref` do primeiro visto, para marcar duplicatas entre ingestões
  indice.json       contadores por fonte e classe, janela e `versao_store`
Executor DuckDB (quando `import duckdb` funciona): `work/motor.duckdb`, refeito a partir dos JSONL quando a
`versao_store` muda (`duck.construir`).
"""
import fcntl
import json
import os
from contextlib import contextmanager
from pathlib import Path

from .. import caso_path, evento
from . import SCHEMA_MOTOR, canon, disponibilidade_duckdb, duckdb_modulo, formatos

ARQS = ("eventos.jsonl", "ingestoes.jsonl", "rejeitados.jsonl", "dedup.tsv", "indice.json", "motor.duckdb")


class ErroStore(ValueError):
    def __init__(self, msg, motivo="erro"):
        super().__init__(msg)
        self.motivo = motivo


def caso_dir_de(caso):
    p = caso_path(caso)
    if not (Path(p) / "case.md").exists():
        raise ErroStore(f"caso não encontrado ou sem case.md: {caso}", motivo="caso-inexistente")
    return Path(p)


def work(caso_dir):
    w = Path(caso_dir) / "work"
    w.mkdir(parents=True, exist_ok=True)
    return w


@contextmanager
def trava(caso_dir):
    """Serializa escritas no store (ingestão e reconstrução)."""
    p = work(caso_dir) / ".trava"
    with open(p, "a+") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


# ------------------------------------------------------------------ leitura do índice


def indice(caso_dir):
    p = Path(caso_dir) / "work" / "indice.json"
    if not p.exists():
        return {"schema_motor": SCHEMA_MOTOR, "versao_store": 0, "n_eventos": 0, "n_dup": 0, "n_rejeitados": 0,
                "por_fonte": {}, "por_classe": {}}
    return json.loads(p.read_text(encoding="utf-8"))


def _jsonl(p):
    if not p.exists():
        return []
    return [json.loads(x) for x in p.read_text(encoding="utf-8").split("\n") if x.strip()]  # não splitlines: U+2028 é válido dentro do JSON


def ingestoes(caso_dir):
    return _jsonl(Path(caso_dir) / "work" / "ingestoes.jsonl")


def rejeitados(caso_dir):
    return _jsonl(Path(caso_dir) / "work" / "rejeitados.jsonl")


def dedup(caso_dir):
    p = Path(caso_dir) / "work" / "dedup.tsv"
    out = {}
    if p.exists():
        with open(p, encoding="utf-8") as f:
            for ln in f:
                h, _, ref = ln.rstrip("\n").partition("\t")
                out.setdefault(h, ref)
    return out


# ------------------------------------------------------------------ escrita (pela ingestão)


def acrescentar(caso_dir, ingestao, tmp_eventos, rejeit, novos_dedup, resumo):
    """Anexa uma ingestão ao store. `tmp_eventos` é o arquivo temporário já em JSONL canônico."""
    w = work(caso_dir)
    with open(w / "eventos.jsonl", "ab") as dst, open(tmp_eventos, "rb") as src:
        for bloco in iter(lambda: src.read(1 << 20), b""):
            dst.write(bloco)
    os.unlink(tmp_eventos)
    with open(w / "ingestoes.jsonl", "a", encoding="utf-8") as f:
        f.write(canon(ingestao) + "\n")
    with open(w / "rejeitados.jsonl", "a", encoding="utf-8") as f:
        for r in rejeit:
            f.write(canon(r) + "\n")
    with open(w / "dedup.tsv", "a", encoding="utf-8") as f:
        for h, ref in novos_dedup:
            f.write(f"{h}\t{ref}\n")
    idx = indice(caso_dir)
    idx["versao_store"] = int(idx.get("versao_store", 0)) + 1
    idx["n_eventos"] += resumo["n_ok"]
    idx["n_dup"] += resumo["n_dup"]
    idx["n_rejeitados"] += resumo["n_rejeitados"]
    idx["seq"] = resumo["seq_fim"]
    for fonte, x in resumo["por_fonte"].items():
        a = idx["por_fonte"].setdefault(fonte, {"n": 0, "ts_min": None, "ts_max": None})
        a["n"] += x["n"]
        for k, f in (("ts_min", min), ("ts_max", max)):
            vals = [v for v in (a[k], x[k]) if v]
            a[k] = f(vals) if vals else None
    for classe, n in resumo["por_classe"].items():
        idx["por_classe"][classe] = idx["por_classe"].get(classe, 0) + n
    idx["por_fonte"] = dict(sorted(idx["por_fonte"].items()))
    idx["por_classe"] = dict(sorted(idx["por_classe"].items()))
    (w / "indice.json").write_text(canon(idx) + "\n", encoding="utf-8")
    sincronizar_duckdb(caso_dir)
    return idx


def limpar(caso_dir):
    w = work(caso_dir)
    for a in ARQS:
        p = w / a
        if p.exists():
            p.unlink()


def sincronizar_duckdb(caso_dir, forcar=False):
    """Refaz o `motor.duckdb` se a versão do store mudou. Devolve o estado do executor DuckDB."""
    if duckdb_modulo() is None:
        return disponibilidade_duckdb()[0]
    from . import duck  # noqa: PLC0415
    w = work(caso_dir)
    versao = indice(caso_dir).get("versao_store", 0)
    if forcar or duck.versao_construida(w) != versao:
        duck.construir(w, versao)
    return "disponivel"


# ------------------------------------------------------------------ API de leitura


def _resolver_executor(executor):
    if executor in (None, "stdlib"):
        return "stdlib"
    if executor == "duckdb":
        if duckdb_modulo() is None:
            raise ErroStore("executor duckdb indisponível", motivo="indisponivel(dependencia: duckdb)")
        return "duckdb"
    raise ErroStore(f"executor desconhecido: {executor}", motivo="executor-desconhecido")


def eventos(caso_dir, filtro=None, executor=None, incluir_dup=False):
    """Iterador de eventos normalizados (ordem do store, `seq`), filtrados por `cti.evento.casa_filtro`."""
    if _resolver_executor(executor) == "duckdb":
        yield from _eventos_duckdb(caso_dir, filtro, incluir_dup)
        return
    p = Path(caso_dir) / "work" / "eventos.jsonl"
    if not p.exists():
        return
    with open(p, encoding="utf-8") as f:
        for ln in f:
            ev = json.loads(ln)
            if ev.get("dup_de") and not incluir_dup:
                continue
            if evento.casa_filtro(ev, filtro):
                yield ev


def _eventos_duckdb(caso_dir, filtro, incluir_dup):
    from . import consulta, duck  # noqa: PLC0415
    sincronizar_duckdb(caso_dir)
    con = duck.conectar(Path(caso_dir) / "work")
    try:
        base = "eventos_todos" if incluir_dup else "eventos"
        where = consulta.filtro_sql(filtro)
        cur = con.execute(f"SELECT * FROM {base} WHERE {where} ORDER BY seq")
        cols = [d[0] for d in cur.description]
        while True:
            lote = cur.fetchmany(5000)
            if not lote:
                break
            for linha in lote:
                ev = dict(zip(cols, linha))
                for c in duck.JSON_COLS:
                    ev[c] = json.loads(ev[c]) if ev[c] is not None else ({} if c != "entidades" else [])
                if ev.get("ts_assumido") is None:
                    ev.pop("ts_assumido", None)
                yield ev
    finally:
        con.close()


def contar(caso_dir, filtro=None, executor=None, incluir_dup=False):
    if _resolver_executor(executor) == "duckdb":
        from . import consulta, duck  # noqa: PLC0415
        sincronizar_duckdb(caso_dir)
        con = duck.conectar(Path(caso_dir) / "work")
        try:
            base = "eventos_todos" if incluir_dup else "eventos"
            return con.execute(f"SELECT count(*) FROM {base} WHERE {consulta.filtro_sql(filtro)}").fetchone()[0]
        finally:
            con.close()
    if not filtro:
        idx = indice(caso_dir)
        return idx["n_eventos"] + (idx["n_dup"] if incluir_dup else 0)
    return sum(1 for _ in eventos(caso_dir, filtro, "stdlib", incluir_dup))


def ingestao_de(caso_dir, ev_ref):
    """A ingestão a que um `ev_ref` (`<fonte>:<sha8>:<pos>`) pertence, e a posição."""
    partes = str(ev_ref).rsplit(":", 2)
    if len(partes) != 3 or not partes[2].isdigit():
        raise ErroStore(f"ev_ref malformado: {ev_ref}", motivo="ev_ref-invalido")
    rotulo, sha8, pos = partes[0], partes[1], int(partes[2])
    for ing in ingestoes(caso_dir):
        if ing["raw_sha256"].startswith(sha8) and ing["rotulo"] == rotulo:
            return ing, pos
    raise ErroStore(f"ev_ref sem ingestão no caso: {ev_ref}", motivo="ev_ref-inexistente")


def bruto(caso_dir, ev_ref):
    """O registro bruto de `raw/telemetria/` na posição do `ev_ref` (re-lido do arquivo imutável)."""
    ing, pos = ingestao_de(caso_dir, ev_ref)
    caminho = Path(caso_dir) / ing["raw_ref"]
    if not caminho.exists():
        raise ErroStore(f"bruto ausente: {ing['raw_ref']}", motivo="bruto-ausente")
    dados, _ = formatos.abrir(caminho.read_bytes())
    linha = None
    for p, reg, erro, _h in formatos.ler(dados, ing["formato"], ing.get("opcoes") or {}):
        if p == pos:
            if ing["formato"] not in ("json",):
                linha = _linha_fisica(dados, pos)
            return {"ev_ref": ev_ref, "raw_ref": ing["raw_ref"], "evidencia": ing.get("evidencia"), "pos": pos,
                    "formato": ing["formato"], "rejeitado": erro, "registro": reg, "linha": linha}
        if p > pos:
            break
    raise ErroStore(f"posição {pos} não encontrada no bruto", motivo="ev_ref-inexistente")


def _linha_fisica(dados, pos):
    for i, b in enumerate(dados.split(b"\n"), 1):
        if i == pos:
            return b.rstrip(b"\r").decode("utf-8", errors="replace")
    return None


def estado(caso_dir):
    idx = indice(caso_dir)
    duck_estado, duck_versao = disponibilidade_duckdb()
    sinc = None
    if duck_versao:
        from . import duck  # noqa: PLC0415
        v = duck.versao_construida(Path(caso_dir) / "work")
        sinc = "sincronizado" if v == idx.get("versao_store") else ("ausente" if v is None else "desatualizado")
    ings = [{"evidencia": i.get("evidencia"), "raw": i["raw_sha256"][:12], "rotulo": i["rotulo"],
             "mapa": i["mapa"], "formato": i["formato"], "n_ok": i["n_ok"], "n_rejeitados": i["n_rejeitados"],
             "n_dup": i["n_dup"], "tz_assumida": i["tz_assumida"], "ts_min": i["ts_min"], "ts_max": i["ts_max"]}
            for i in ingestoes(caso_dir)]
    arts = Path(caso_dir) / "artefatos"
    return {"schema_motor": idx.get("schema_motor", SCHEMA_MOTOR), "versao_store": idx.get("versao_store", 0),
            "n_eventos": idx["n_eventos"], "n_dup": idx["n_dup"], "n_rejeitados": idx["n_rejeitados"],
            "por_fonte": idx["por_fonte"], "por_classe": idx["por_classe"], "ingestoes": ings,
            "executores": {"stdlib": "disponivel", "duckdb": duck_estado},
            "duckdb": {"versao": duck_versao, "store": sinc},
            "artefatos": len(list(arts.glob("*.json"))) if arts.exists() else 0}
