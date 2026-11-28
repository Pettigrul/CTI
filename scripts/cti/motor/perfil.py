"""`op.perfil`: o que há no store, por fonte e por campo (ADR 0013 §5; spec §8).

Roda sobre todos os registros (sem amostra, que esconde o campo raro). Por fonte: n, janela, classes, fuso
assumido, ts nulo e buracos temporais simples (intervalo entre eventos consecutivos acima de
`cobertura.limiares.buraco_horas`). Por campo, normalizado (`campos.*`) e nativo (`nativo.*`, achatado):
presença (fração não nula), cardinalidade, top-N e `sem_mapa` (campo nativo que o mapa não lê). O perfil
completo vai para `work/perfil.json`; ao contexto volta o resumo dentro dos tetos.
"""
import json
from datetime import datetime, timezone
from pathlib import Path

from .. import vocab
from . import canon, sha256
from . import store as _store

LIMITE_DISTINTOS = 10000
TOP = 5
PROFUNDIDADE = 6


def _achatar(obj, prefixo="", nivel=0, out=None):
    out = {} if out is None else out
    for k, v in obj.items():
        c = f"{prefixo}{k}"
        if isinstance(v, dict) and v and nivel < PROFUNDIDADE:
            _achatar(v, c + ".", nivel + 1, out)
        elif isinstance(v, list):
            out[c + "[]"] = canon(v) if v else None
        else:
            out[c] = v
    return out


class _Campo:
    __slots__ = ("n", "cont", "aprox")

    def __init__(self):
        self.n, self.cont, self.aprox = 0, {}, False

    def ver(self, v):
        if v in (None, "", [], {}):
            return
        self.n += 1
        s = v if isinstance(v, str) else canon(v)
        if s in self.cont:
            self.cont[s] += 1
        elif len(self.cont) < LIMITE_DISTINTOS:
            self.cont[s] = 1
        else:
            self.aprox = True


def _epoch(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def _iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def perfil(caso_dir, fonte=None, campo=None, executor=None):
    filtro = {"fonte": fonte} if fonte else None
    refs = {i["raw_sha256"]: set(i.get("referenciados") or []) for i in _store.ingestoes(caso_dir)}
    fontes = {}
    for ev in _store.eventos(caso_dir, filtro, "duckdb" if executor == "duckdb" else "stdlib"):
        f = fontes.setdefault(ev["fonte"], {"n": 0, "ts": [], "classes": {}, "tz_assumida": 0, "ts_nulo": 0,
                                            "campos": {}, "nativo": {}, "referenciados": set(), "raws": set()})
        f["n"] += 1
        if ev.get("ts"):
            f["ts"].append(_epoch(ev["ts"]))
        else:
            f["ts_nulo"] += 1
        if ev.get("ts_assumido"):
            f["tz_assumida"] += 1
        chave = f"{ev['classe']}/{ev.get('acao') or '-'}"
        f["classes"][chave] = f["classes"].get(chave, 0) + 1
        if ev["raw_sha256"] not in f["raws"]:
            f["raws"].add(ev["raw_sha256"])
            f["referenciados"] |= refs.get(ev["raw_sha256"], set())
        for k, v in (ev.get("campos") or {}).items():
            f["campos"].setdefault(k, _Campo()).ver(v)
        for k, v in _achatar(ev.get("nativo") or {}).items():
            f["nativo"].setdefault(k, _Campo()).ver(v)
    limiar_h = float((vocab("cobertura.limiares") or {}).get("buraco_horas", 2))
    completo, resumo, itens = {}, [], []
    for nome in sorted(fontes):
        f = fontes[nome]
        ts = sorted(f["ts"])
        buracos = []
        for a, b in zip(ts, ts[1:]):
            if b - a > limiar_h * 3600:
                buracos.append({"de": _iso(a), "ate": _iso(b), "horas": round((b - a) / 3600, 2)})
        buracos.sort(key=lambda x: (-x["horas"], x["de"]))
        info = {"fonte": nome, "n": f["n"], "ts_min": _iso(ts[0]) if ts else None, "ts_max": _iso(ts[-1]) if ts else None,
                "ts_nulo": f["ts_nulo"], "tz_assumida": f["tz_assumida"], "n_buracos": len(buracos),
                "buracos": buracos[:3], "limiar_buraco_horas": limiar_h,
                "classes": dict(sorted(f["classes"].items(), key=lambda x: (-x[1], x[0]))[:8]),
                "n_campos": len(f["campos"]), "n_campos_nativos": len(f["nativo"]),
                "n_sem_mapa": sum(1 for k in f["nativo"] if _sem_mapa(k, f["referenciados"]))}
        resumo.append(info)
        det = []
        for origem in ("campos", "nativo"):
            for k in sorted(f[origem]):
                c = f[origem][k]
                top = sorted(c.cont.items(), key=lambda x: (-x[1], x[0]))
                d = {"fonte": nome, "origem": origem, "campo": k, "presenca": round(c.n / f["n"], 4) if f["n"] else 0,
                     "n": c.n, "cardinalidade": len(c.cont), "cardinalidade_aprox": c.aprox,
                     "top": [[v, n] for v, n in top[:TOP]]}
                if origem == "nativo":
                    d["sem_mapa"] = _sem_mapa(k, f["referenciados"])
                det.append(d)
        completo[nome] = {**info, "buracos": buracos, "campos": det}
        itens += det
    w = _store.work(caso_dir)
    texto = canon({"versao": 1, "fontes": completo}) + "\n"
    (w / "perfil.json").write_text(texto, encoding="utf-8")
    if campo:
        itens = [i for i in itens if i["campo"] == campo]
        for i in itens:
            c = fontes[i["fonte"]][i["origem"]][campo]
            i["top"] = [[v, n] for v, n in sorted(c.cont.items(), key=lambda x: (-x[1], x[0]))[:20]]
    else:
        itens.sort(key=lambda i: (i["fonte"], i["origem"] != "campos", -i["presenca"], i["campo"]))
        for i in itens:
            i["top"] = i["top"][:3]
    meta = {"execucao": "completo", "op": "op.perfil", "fontes": resumo, "perfil_ref": "work/perfil.json",
            "perfil_sha256": sha256(texto), "n_itens": len(itens)}
    return meta, itens


def _sem_mapa(caminho, referenciados):
    base = caminho[:-2] if caminho.endswith("[]") else caminho
    if base in referenciados:
        return False
    return not any(base.startswith(r + ".") or r.startswith(base + ".") for r in referenciados)


def carregar(caso_dir):
    p = Path(caso_dir) / "work" / "perfil.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None
