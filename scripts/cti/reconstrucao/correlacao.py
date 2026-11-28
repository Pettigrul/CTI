"""Junção por chave de mecanismo e sequência ordenada (técnicas `correlacao.mecanismo` e `sequencia.ordenada`).

R-G1/R-V5: aresta causal só sai de chave `ativa` do catálogo com base `relacao-comprovada`. Chave `candidata`
gera pista (`correlacao-entidade`), com o `rel` causal rebaixado a `relacionado` e guardado em `rel_proposta`.
R-T3: ordem é `precede` (`correlacao-temporal`) só acima da tolerância de relógio; abaixo, `indeterminada`.
"""
from collections import defaultdict

from ..evento import SENTINELAS, casa_filtro
from . import chaves as K
from .base import causais, epoch, host_de, limpar, refs_ordenadas, sha8, teto

MAX_REFS = 50


def ordenar_eventos(eventos):
    return sorted((e for e in eventos if e.get("ts") and e.get("ev_ref")), key=lambda e: (e["ts"], e["ev_ref"]))


def atributos_origem(ev, no):
    """Atributos do nó tirados do registro que o origina (início do processo, logon da sessão)."""
    c = ev.get("campos") or {}
    tipo = no["tipo"]
    if tipo == "processo" and ev.get("acao") == "process_start" and \
            str(c.get("processo.guid", "")).lower() == no["valor"]:
        return {"nome": limpar(c.get("processo.nome"), 60), "linha_comando": limpar(c.get("processo.linha_comando")),
                "pai_nome": limpar(c.get("processo.pai_nome"), 60),
                "pai_guid": str(c.get("processo.pai_guid") or "").lower() or None,
                "usuario": limpar(c.get("usuario"), 60), "pid": c.get("processo.pid"), "origem": ev["ev_ref"],
                "ts_origem": ev["ts"]}
    if tipo == "sessao" and ev.get("acao") == "logon" and str(c.get("sessao", "")).lower() == no["valor"]:
        return {"logon_tipo": str(c.get("logon_tipo")) if c.get("logon_tipo") is not None else None,
                "usuario": limpar(c.get("usuario"), 60), "src_ip": c.get("src_ip"), "origem": ev["ev_ref"],
                "ts_origem": ev["ts"]}
    return {}


class Acumulador:
    """Nós e arestas fundidos de forma determinística."""

    def __init__(self):
        self.nos, self.arestas = {}, {}

    def no(self, no, ev):
        n = self.nos.get(no["id"])
        if n is None:
            n = self.nos[no["id"]] = {**no, "ts": ev["ts"], "sustentada_por": set(), "atributos": {},
                                      "base": "observado", "estado": "ocorreu"}
        n["sustentada_por"].add(ev["ev_ref"])
        n["ts"] = min(n["ts"], ev["ts"])
        attrs = atributos_origem(ev, n)
        for k, v in attrs.items():
            if v not in (None, ""):
                n["atributos"].setdefault(k, v)
        if n.get("rotulo") in (None, n.get("valor")) and no.get("rotulo"):
            n["rotulo"] = no["rotulo"]
        return n

    def aresta(self, de, para, rel, base, chave, mecanismo, ev_de, ev_para, rel_proposta=None):
        if rel in causais() and base != "relacao-comprovada":
            raise ValueError(f"R-V5: aresta causal {rel} com base {base} ({de} -> {para})")
        if base == "relacao-comprovada" and not mecanismo:
            raise ValueError("R-G1: relacao-comprovada exige mecanismo")
        aid = "ar:" + sha8(de, para, rel, base, chave)
        a = self.arestas.get(aid)
        refs = {ev_de["ev_ref"], ev_para["ev_ref"]}
        if a is None:
            a = self.arestas[aid] = {
                "id": aid, "de": de, "para": para, "rel": rel, "base": base,
                "mecanismo": mecanismo if base == "relacao-comprovada" else None, "chave": chave,
                "confianca": teto(base), "estado": "ocorreu" if base == "relacao-comprovada" else "indeterminado",
                "sustentada_por": set(), "n_eventos": 0, "ts_de": ev_de["ts"], "ts": ev_para["ts"],
                "dt_s": round(epoch(ev_para["ts"]) - epoch(ev_de["ts"]), 3)}
            if rel_proposta:
                a["rel_proposta"] = rel_proposta
        a["sustentada_por"] |= refs
        a["n_eventos"] += 1
        if (ev_para["ts"], ev_de["ts"]) < (a["ts"], a["ts_de"]):
            a["ts"], a["ts_de"] = ev_para["ts"], ev_de["ts"]
            a["dt_s"] = round(epoch(ev_para["ts"]) - epoch(ev_de["ts"]), 3)
        return a

    def exportar(self):
        nos = []
        for n in sorted(self.nos.values(), key=lambda x: x["id"]):
            nos.append({**n, "sustentada_por": refs_ordenadas(n["sustentada_por"], MAX_REFS),
                        "n_eventos": len(n["sustentada_por"])})
        arestas = []
        for a in sorted(self.arestas.values(), key=lambda x: (x["ts"], x["de"], x["para"], x["rel"], x["chave"])):
            arestas.append({**a, "sustentada_por": refs_ordenadas(a["sustentada_por"], MAX_REFS)})
        return nos, arestas


def _valido(chave, t_de, t_para):
    dt = t_para - t_de
    tol = float(chave.get("tolerancia_s") or 0)
    v = chave["validade"]
    if v == "de_antes_de_para":
        return dt >= -tol
    if v == "janela":
        return -tol <= dt <= float(chave["janela_s"])
    if v == "janela_simetrica":
        return abs(dt) <= float(chave["janela_s"])
    return True


def _escolher(chave, candidatos, t_para):
    """Determinístico: `de_antes_de_para` = o mais recente antes; janelas = o mais próximo; empate por ev_ref."""
    if chave["validade"] == "de_antes_de_para":
        return max(candidatos, key=lambda c: (c[0], c[1]["ev_ref"]))
    return min(candidatos, key=lambda c: (abs(t_para - c[0]), c[1]["ev_ref"]))


def correlacionar(eventos, chaves=None, estados=("ativa", "candidata"), ids=None):
    """Aplica o catálogo aos eventos. Devolve {nos, arestas, contadores{chave: {...}}, podados{motivo: n}}."""
    chaves = K.carregar() if chaves is None else chaves
    evs = ordenar_eventos(eventos)
    t = {e["ev_ref"]: epoch(e["ts"]) for e in evs}
    acc = Acumulador()
    contadores, podados = {}, defaultdict(int)
    for ch in sorted(chaves, key=lambda c: c["id"]):
        if ch.get("estado") not in estados or (ids and ch["id"] not in ids):
            continue
        cont = {"pares": 0, "arestas": 0, "sentinela": 0, "sem_par_de": 0, "sem_par_para": 0, "fora_validade": 0,
                "sem_escopo": 0, "sem_nodo": 0, "estado": ch["estado"]}
        ativa = ch["estado"] == "ativa"
        if ativa:
            base = ch["base"]
        else:  # candidata: só pista, nunca mais forte que correlação entre entidades
            base = "correlacao-temporal" if ch["base"] == "correlacao-temporal" else "correlacao-entidade"
        rel, rel_proposta = ch["rel"], None
        if rel in causais() and base != "relacao-comprovada":
            rel, rel_proposta = "relacionado", ch["rel"]
        mec = ch.get("mecanismo") or ch["id"]
        de_idx, de_usados, n_de = defaultdict(list), set(), 0

        def chave_escopo(ev, v, ch=ch):
            if ch["escopo"] == "host":
                h = host_de(ev)
                return None if h is None else (h,) + v
            return v

        mesmo = ch["validade"] == "mesmo_registro"
        if not mesmo:
            for ev in evs:
                if not casa_filtro(ev, ch["de"]["filtro"]):
                    continue
                vals = K.valores(ev, ch["de"])
                if not vals:
                    continue
                n_de += 1
                for v in vals:
                    if v is None or K.sentinela(v, ch):
                        cont["sentinela"] += 1
                        continue
                    k = chave_escopo(ev, v)
                    if k is None:
                        cont["sem_escopo"] += 1
                        continue
                    de_idx[k].append((t[ev["ev_ref"]], ev))
        for ev in evs:
            if not casa_filtro(ev, ch["para"]["filtro"]):
                continue
            if mesmo and not casa_filtro(ev, ch["de"]["filtro"]):
                continue
            vals = K.valores(ev, ch["para"])
            if not vals:
                continue
            achou = False
            for v in vals:
                if v is None or K.sentinela(v, ch):
                    cont["sentinela"] += 1
                    continue
                if mesmo:
                    ev_de = ev
                else:
                    k = chave_escopo(ev, v)
                    if k is None:
                        cont["sem_escopo"] += 1
                        continue
                    cands = [c for c in de_idx.get(k, []) if c[1]["ev_ref"] != ev["ev_ref"]]
                    if not cands:
                        continue
                    validos = [c for c in cands if _valido(ch, c[0], t[ev["ev_ref"]])]
                    if not validos:
                        cont["fora_validade"] += 1
                        achou = True
                        continue
                    ev_de = _escolher(ch, validos, t[ev["ev_ref"]])[1]
                no_de, no_para = K.nodo(ev_de, ch["de"]["nodo"]), K.nodo(ev, ch["para"]["nodo"])
                if no_de is None or no_para is None or no_de["id"] == no_para["id"]:
                    cont["sem_nodo"] += 1
                    achou = True
                    continue
                acc.no(no_de, ev_de)
                acc.no(no_para, ev)
                antes = len(acc.arestas)
                acc.aresta(no_de["id"], no_para["id"], rel, base, ch["id"], mec, ev_de, ev, rel_proposta)
                cont["pares"] += 1
                cont["arestas"] += len(acc.arestas) - antes
                de_usados.add(ev_de["ev_ref"])
                achou = True
            if not achou and any(v is not None and not K.sentinela(v, ch) for v in vals):
                cont["sem_par_para"] += 1
        cont["sem_par_de"] = 0 if mesmo else max(0, n_de - len(de_usados))
        contadores[ch["id"]] = cont
        for motivo, k in (("sentinela", "sentinela"), ("sem-par", "sem_par_para"),
                          ("fora-de-validade", "fora_validade")):
            podados[motivo] += cont[k]
    nos, arestas = acc.exportar()
    return {"nos": nos, "arestas": arestas, "contadores": contadores, "podados": dict(sorted(podados.items()))}


# ---------------------------------------------------------------- sequência ordenada (R-T3)

DESCONHECIDA = "desconhecida"


def tolerancia(fa, fb, tolerancias, mesma_fonte_s=0.0):
    """Tolerância de relógio entre fontes (`a|b` ordenado, ou por fonte somada); sem medida, `desconhecida`."""
    tolerancias = tolerancias or {}
    if fa == fb:
        v = tolerancias.get(fa, mesma_fonte_s)
        return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else float(mesma_fonte_s)
    par = tolerancias.get("|".join(sorted([str(fa), str(fb)])))
    if isinstance(par, (int, float)) and not isinstance(par, bool):
        return float(par)
    a, b = tolerancias.get(fa), tolerancias.get(fb)
    if all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in (a, b)):
        return float(a) + float(b)
    return DESCONHECIDA


def relacao_par(ev_a, ev_b, idx_chave, tolerancias, mesma_fonte_s=0.0, tipos_entidade=None):
    """Relação entre dois eventos: chave do catálogo > entidade compartilhada > ordem acima da tolerância."""
    ta, tb = epoch(ev_a["ts"]), epoch(ev_b["ts"])
    tol = tolerancia(ev_a.get("fonte"), ev_b.get("fonte"), tolerancias, mesma_fonte_s)
    dt = round(tb - ta, 3)
    if tol == DESCONHECIDA or abs(dt) <= tol:
        ordem = "indeterminada"
    else:
        ordem = "precede" if dt > 0 else "sucede"
    rel = {"de": ev_a["ev_ref"], "para": ev_b["ev_ref"], "dt_s": dt, "tolerancia_s": tol, "ordem": ordem}
    ch = idx_chave.get((ev_a["ev_ref"], ev_b["ev_ref"])) or idx_chave.get((ev_b["ev_ref"], ev_a["ev_ref"]))
    if ch:
        rel.update(base="relacao-comprovada" if ch["base"] == "relacao-comprovada" else ch["base"],
                   rel=ch["rel"], mecanismo=ch.get("mecanismo"), chave=ch["chave"])
        return rel
    ents_a = {(e["tipo"], e["valor"]) for e in ev_a.get("entidades") or []
              if tipos_entidade is None or e["tipo"] in tipos_entidade}
    ents_b = {(e["tipo"], e["valor"]) for e in ev_b.get("entidades") or []
              if tipos_entidade is None or e["tipo"] in tipos_entidade}
    comum = sorted(ents_a & ents_b)
    if comum:
        rel.update(base="correlacao-entidade", rel="mesma-entidade", mecanismo=None,
                   entidades=[f"{t}:{v}" for t, v in comum[:5]])
    elif ordem in ("precede", "sucede"):
        rel.update(base="correlacao-temporal", rel="precede", mecanismo=None)
    else:
        rel.update(base=None, rel=None, mecanismo=None)
    return rel


def indice_pares_eventos(eventos, chaves=None):
    """Índice exato de pares por chave, recalculado por par de eventos (não depende da fusão de arestas)."""
    chaves = K.carregar() if chaves is None else chaves
    idx = {}
    evs = ordenar_eventos(eventos)
    for ch in chaves:
        if ch.get("estado") != "ativa":
            continue
        sub = correlacionar(evs, [ch], estados=("ativa",))
        for a in sub["arestas"]:
            for r1 in a["sustentada_por"]:
                for r2 in a["sustentada_por"]:
                    if r1 != r2:
                        idx.setdefault((r1, r2), a)
    return idx


def sentinela_valor(v):
    return str(v).strip().lower() in {str(x).lower() for x in SENTINELAS}


def sequencia(eventos, passos, janela_s, tolerancias=None, mesma_fonte_s=0.0, agrupar_por=None, chaves=None,
              teto_instancias=1000):
    """Instâncias da sequência de passos (filtros comuns) dentro de `janela_s`, com a relação de cada par.

    Escolha gulosa e determinística: para cada evento do primeiro passo, o primeiro evento de cada passo seguinte
    com ts >= ts do anterior menos a tolerância. `agrupar_por` (tipo de entidade, p.ex. `host`) exige o mesmo
    valor em todos os passos.
    """
    evs = ordenar_eventos(eventos)
    idx = indice_pares_eventos(evs, chaves)
    por_passo = [[e for e in evs if casa_filtro(e, p.get("filtro") or {})] for p in passos]

    def grupo(ev):
        if not agrupar_por:
            return None
        v = (ev.get("campos") or {}).get(agrupar_por)  # campo comum (p.ex. src_ip) ou tipo de entidade (p.ex. host)
        if v not in (None, "") and not sentinela_valor(v):
            return (str(v).lower(),)
        return tuple(sorted(e["valor"] for e in ev.get("entidades") or [] if e["tipo"] == agrupar_por)) or None

    instancias, podados = [], defaultdict(int)
    vistos = set()
    for e0 in por_passo[0] if por_passo else []:
        cadeia, g0, t0 = [e0], grupo(e0), epoch(e0["ts"])
        if agrupar_por and g0 is None:
            podados["sem-entidade-de-grupo"] += 1
            continue
        for i in range(1, len(passos)):
            ant = cadeia[-1]
            t_ant = epoch(ant["ts"])
            usados = {c["ev_ref"] for c in cadeia}
            prox = None
            for e in por_passo[i]:
                te = epoch(e["ts"])
                if e["ev_ref"] in usados:
                    continue
                tol = tolerancia(ant.get("fonte"), e.get("fonte"), tolerancias, mesma_fonte_s)
                if te < t_ant - (0.0 if tol == DESCONHECIDA else tol):
                    continue
                if te - t0 > janela_s:
                    break
                if agrupar_por and grupo(e) != g0:
                    continue
                prox = e
                break
            if prox is None:
                cadeia = None
                break
            cadeia.append(prox)
        if not cadeia:
            podados["incompleta"] += 1
            continue
        chave_inst = tuple(e["ev_ref"] for e in cadeia)
        if chave_inst in vistos:
            continue
        vistos.add(chave_inst)
        pares = [relacao_par(cadeia[i], cadeia[i + 1], idx, tolerancias, mesma_fonte_s)
                 for i in range(len(cadeia) - 1)]
        instancias.append({"eventos": list(chave_inst), "ts": [e["ts"] for e in cadeia],
                           "duracao_s": round(epoch(cadeia[-1]["ts"]) - t0, 3), "pares": pares,
                           "grupo": list(g0) if g0 else None})
        if len(instancias) >= teto_instancias:
            podados["teto-instancias"] += len(por_passo[0]) - len(instancias)
            break
    return {"instancias": instancias, "podados": dict(sorted(podados.items())),
            "por_passo": [len(p) for p in por_passo]}
