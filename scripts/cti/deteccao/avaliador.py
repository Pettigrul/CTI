"""Avaliador local da lógica de referência e gate G5 (fixtures positivas, negativas e de efetividade de filtro).

Fixture: arquivo JSONL. Cada linha é um evento normalizado (`cti/evento.py`) ou um registro nativo; neste caso a
primeira linha declara o mapa: `{"_meta": {"mapa": "winlogbeat"}}` (procurado em `testes/`, `cases/<id>/mapas/` e
`knowledge/curado/mapas/`). `_meta.disparos` fixa a contagem exata de disparos esperada.
"""
import json
import re
from datetime import datetime
from pathlib import Path

from .. import knowledge_dir, miniyaml
from ..evento import CAMPOS, aplicar_mapa, ev_ref, sha8
from .regra import CHAVES_TOPO, avaliar_ast, compara


class ErroFixture(ValueError):
    pass


# ---------------------------------------------------------------- fixtures
def _achar_mapa(nome, det_dir):
    det_dir = Path(det_dir)
    caso_dir = det_dir.parent.parent
    for p in (det_dir / "testes" / nome, det_dir / "testes" / f"{nome}.yaml", caso_dir / "mapas" / f"{nome}.yaml",
              knowledge_dir() / "curado" / "mapas" / f"{nome}.yaml"):
        if p.is_file():
            return miniyaml.load(p)
    raise ErroFixture(f"mapa {nome!r} não encontrado (testes/, mapas/ do caso, knowledge/curado/mapas/)")


def normalizado(reg):
    return isinstance(reg, dict) and isinstance(reg.get("campos"), dict) and "classe" in reg


def ler_eventos(caminho, det_dir=None):
    """Devolve (eventos_normalizados, meta)."""
    caminho = Path(caminho)
    meta, eventos, mapa = {}, [], None
    for n, linha in enumerate(caminho.read_text(encoding="utf-8").splitlines(), 1):
        if not linha.strip():
            continue
        try:
            reg = json.loads(linha)
        except json.JSONDecodeError as e:
            raise ErroFixture(f"{caminho.name}:{n}: JSON inválido ({e.msg})") from e
        if isinstance(reg, dict) and "_meta" in reg and len(reg) == 1:
            meta = reg["_meta"] or {}
            if meta.get("mapa"):
                mapa = _achar_mapa(meta["mapa"], det_dir or caminho.parent)
            continue
        if normalizado(reg):
            reg.setdefault("ev_ref", f"fixture:{caminho.stem}:{n}")
            eventos.append(reg)
        elif mapa is not None:
            eventos.append(aplicar_mapa(reg, mapa, ev_ref(mapa.get("fonte", "nativo"), sha8(linha), n)))
        else:
            raise ErroFixture(f"{caminho.name}:{n}: evento nativo sem mapa (declare {{\"_meta\": {{\"mapa\": ...}}}})")
    return eventos, meta


# ---------------------------------------------------------------- avaliação
def _valor(ev, campo):
    if campo in CHAVES_TOPO:
        return ev.get(campo)
    return (ev.get("campos") or {}).get(campo)


def _num(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def casa_predicado(ev, campo, op, todos, valores):
    v = _valor(ev, campo)
    if op == "exists":
        presente = v not in (None, "", [], {})
        return all(presente == bool(x) for x in valores)
    if v is None:
        return False
    sv = str(v).lower()

    def um(x):
        if op == "eq":
            nv, nx = _num(v), _num(x)
            if nv is not None and nx is not None and not isinstance(x, str):
                return nv == nx
            return sv == str(x).lower()
        if op == "contains":
            return str(x).lower() in sv
        if op == "startswith":
            return sv.startswith(str(x).lower())
        if op == "endswith":
            return sv.endswith(str(x).lower())
        if op == "re":
            return re.search(str(x), str(v)) is not None
        if op in ("gte", "lte"):
            nv = _num(v)
            return nv is not None and (nv >= x if op == "gte" else nv <= x)
        raise ValueError(op)

    return all(um(x) for x in valores) if todos else any(um(x) for x in valores)


def casa_selecao(ev, alternativas):
    return any(all(casa_predicado(ev, *p) for p in alt) for alt in alternativas)


def casa_logsource(ev, regra):
    ls = regra.get("logsource") or {}
    if ls.get("classe") and ev.get("classe") != ls["classe"]:
        return False
    if ls.get("acao") and ev.get("acao") != ls["acao"]:
        return False
    if ls.get("fonte") and str(ev.get("fonte") or "").lower() != str(ls["fonte"]).lower():
        return False
    return True


def casa_evento(ev, regra, compilada, forcar=None):
    if not casa_logsource(ev, regra):
        return False
    valores = {n: casa_selecao(ev, alts) for n, alts in compilada["selecoes"].items()}
    return avaliar_ast(compilada["ast"], valores, forcar)


def _epoch(ts):
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def executar(regra, compilada, eventos, forcar=None):
    """Devolve a lista de disparos. Sem agregação: um por evento casado. Com agregação: um por grupo e janela."""
    casados = [ev for ev in eventos if casa_evento(ev, regra, compilada, forcar)]
    agg = compilada.get("agregacao")
    if not agg:
        return [{"ev_ref": ev.get("ev_ref"), "ts": ev.get("ts")} for ev in casados]
    grupos = {}
    for ev in casados:
        chave = tuple(str(_valor(ev, c)).lower() if _valor(ev, c) is not None else None for c in agg["por"])
        t = _epoch(ev.get("ts"))
        if None in chave or t is None:
            continue
        grupos.setdefault(chave, []).append((t, ev))
    disparos = []
    for chave in sorted(grupos, key=lambda k: tuple(map(str, k))):
        evs = sorted(grupos[chave], key=lambda x: (x[0], str(x[1].get("ev_ref"))))
        ini = 0
        for fim in range(len(evs)):
            while evs[fim][0] - evs[ini][0] > agg["janela_s"]:
                ini += 1
            janela = evs[ini:fim + 1]
            if agg["funcao"] == "count":
                valor = len(janela)
            else:
                valor = len({str(_valor(e, agg["campo"])).lower() for _, e in janela
                             if _valor(e, agg["campo"]) is not None})
            if compara(valor, agg["operador"], agg["limiar"]):
                disparos.append({"grupo": dict(zip(agg["por"], chave)), "valor": valor,
                                 "inicio": janela[0][1].get("ts"), "fim": janela[-1][1].get("ts"),
                                 "eventos": [e.get("ev_ref") for _, e in janela]})
                ini = fim + 1  # janela consumida: um disparo por rajada
    return disparos


# ---------------------------------------------------------------- G5
def _arquivos(d):
    return sorted(p for p in Path(d).glob("*.jsonl") if p.is_file()) if Path(d).is_dir() else []


def g5(regra, compilada, det_dir, catalogo_extra=()):
    """Devolve (resultado, detalhes, avisos, resumo)."""
    det_dir = Path(det_dir)
    testes = det_dir / "testes"
    erros, avisos, detalhes = [], [], []
    resumo = {"positivos": {}, "negativos": {}, "efetividade": {}}
    conhecidos = set(CAMPOS) | set(catalogo_extra)
    desconhecidos = set()

    def carregar(p):
        try:
            evs, meta = ler_eventos(p, det_dir)
        except ErroFixture as e:
            erros.append(str(e))
            return None, {}
        for ev in evs:
            desconhecidos.update(k for k in (ev.get("campos") or {}) if k not in conhecidos)
        if not evs:
            erros.append(f"{p.relative_to(det_dir)}: sem eventos")
            return None, meta
        return evs, meta

    pos = _arquivos(testes / "positivos")
    neg = _arquivos(testes / "negativos")
    if not pos:
        erros.append("nenhuma fixture positiva em testes/positivos/*.jsonl")
    if not neg:
        erros.append("nenhuma fixture negativa em testes/negativos/*.jsonl")
    for p in pos:
        evs, meta = carregar(p)
        if evs is None:
            continue
        n = len(executar(regra, compilada, evs))
        resumo["positivos"][p.name] = n
        esperado = meta.get("disparos")
        if esperado is not None and n != esperado:
            erros.append(f"positivo {p.name}: {n} disparo(s), esperado {esperado}")
        elif n == 0:
            erros.append(f"positivo {p.name}: a regra não disparou (lint verde que não dispara é o defeito D07)")
        else:
            detalhes.append(f"positivo {p.name}: {n} disparo(s)")
    for p in neg:
        evs, _meta = carregar(p)
        if evs is None:
            continue
        n = len(executar(regra, compilada, evs))
        resumo["negativos"][p.name] = n
        if n:
            erros.append(f"negativo {p.name}: {n} disparo(s), esperado 0")
        else:
            detalhes.append(f"negativo {p.name}: silencia")
    efet = {p.stem: p for p in _arquivos(testes / "efetividade")}
    for f in compilada["filtros"]:
        p = efet.pop(f, None)
        if p is None:
            erros.append(f"filtro {f} sem prova de efetividade (testes/efetividade/{f}.jsonl)")
            continue
        evs, _meta = carregar(p)
        if evs is None:
            continue
        sem = len(executar(regra, compilada, evs, forcar={f: False}))
        com = len(executar(regra, compilada, evs))
        resumo["efetividade"][f] = {"sem_filtro": sem, "com_filtro": com}
        if sem == 0:
            erros.append(f"efetividade {f}: os eventos não disparam nem sem o filtro (fixture não exercita a regra)")
        elif com != 0:
            erros.append(f"efetividade {f}: o filtro não remove os eventos ({com} disparo(s) com o filtro)")
        else:
            detalhes.append(f"efetividade {f}: {sem} disparo(s) sem o filtro, 0 com o filtro")
    for stem in sorted(efet):
        erros.append(f"testes/efetividade/{stem}.jsonl não corresponde a nenhum filtro negado na condição")
    if not compilada["filtros"]:
        detalhes.append("sem filtros de exclusão: efetividade não se aplica")
    if desconhecidos:
        avisos.append(f"campos das fixtures fora do catálogo: {sorted(desconhecidos)}")
    return ("reprovado" if erros else "aprovado"), erros or detalhes, avisos, resumo
