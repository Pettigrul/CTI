"""Reconstrução de cadeia de ataque e atividade adversária (composição C8 + C7 + C1 + C5 + C12 + C15 + C14; spec §4,
ADR 0007; issues 36 e 37).

Funções puras sobre (a) eventos normalizados (`cti/evento.py`) e (b) registros do ledger. Nada aqui grava no
ledger: `escrever` só escreve arquivos em `vistas/reconstrucao/`, e o plugin `cases.py reconstruir` registra os
`artefato`s quando pedido. Afirmação é do agente ou do especialista; `propor_afirmacoes` só monta os corpos.

    res = reconstruir(eventos, registros, contexto, semente="ip:198.51.100.23")
    res["grafo"]        nós/arestas com base, confiança, avaliação, estado e sustentada_por
    res["escopo"]       matriz C15 entidade × estado, observado × potencial, pendências R-G6
    res["mermaid"]      texto dentro do teto `relatorio.mermaid` (recorte declarado acima dele)

Garantias verificadas por código: aresta causal só por chave do catálogo (R-G1, R-V5); pista não propaga rastreio
(R-T4); requer sem provê vira lacuna (R-G3); adulteração rebaixa a cobertura (R-G4); alvo sem cobertura verificada é
`desconhecido` (R-G5); elemento sem referência não é desenhado nem materializado (NF-06); mesma entrada, mesmo hash
(NF-04).
"""
from collections import defaultdict
from pathlib import Path

from . import analises, md, vistas
from .base import canon, mecanica, sha256_texto
from .chaves import carregar as carregar_chaves
from .correlacao import correlacionar, ordenar_eventos, sequencia
from .grafo import Grafo, prioridade_aresta, rastreio_frente, rastreio_tras
from .ledger_io import (
    grafo_de_ledger,
    mapa_evidencias,
    propor_afirmacoes,
    propor_lacunas,
)

__all__ = [
    "carregar_chaves",
    "correlacionar",
    "escrever",
    "grafo_de_ledger",
    "mapa_evidencias",
    "propor_afirmacoes",
    "propor_lacunas",
    "reconstruir",
    "render_ledger",
    "sequencia",
]

VERSAO = "1.0"
ORCAMENTO = {"teto_nos": 200, "teto_hub": 25}


def _alerta(n):
    return n.get("classe_evento") == "alerta"


def resolver_semente(g, semente):
    if not semente:
        return []
    if semente in g.nos:
        return [semente]
    tipo, _, valor = semente.partition(":")
    valor = valor.lower()
    achados = [nid for nid, n in g.nos.items() if n["tipo"] == tipo and str(n.get("valor", "")).lower() == valor]
    if not achados and tipo == "host":
        achados = [nid for nid, n in g.nos.items() if n.get("host") == valor and n["tipo"] == "processo"
                   and (n.get("avaliacao") in ("suspeita", "maliciosa"))]
    return sorted(achados)


def _lacunas_parada(g, paradas, contexto):
    tele = (contexto or {}).get("telemetria")
    out = []
    for p in paradas:
        if p["motivo"] != "lacuna":
            continue
        n = g.nos.get(p["no"])
        if not n or _alerta(n) or n["tipo"] in ("usuario", "host", "ip", "dominio"):
            continue
        at = n.get("atributos") or {}
        if n["tipo"] == "processo":
            texto = (f"início do processo pai {at.get('pai_nome') or '?'} de {n.get('rotulo')} em {n.get('host')} "
                     f"não observado (ProcessGuid sem par)")
            fecharia = f"Sysmon EID 1 do processo {at.get('pai_guid') or 'pai'} em {n.get('host')}"
            fontes = ("sysmon", "edr")
        elif n["tipo"] == "sessao":
            texto = f"origem da sessão {n.get('valor')} em {n.get('host')} não explicada por mecanismo"
            fecharia = "4648/4624 com LogonGuid no host de origem, ou log de VPN/IdP"
            fontes = ("windows-security",)
        else:
            texto = f"origem de {n.get('rotulo') or n['id']} não explicada por mecanismo"
            fecharia = "evento de origem com chave do catálogo"
            fontes = ()
        fh = (tele or {}).get(n.get("host")) if tele is not None else None
        classe = "nao-observavel" if tele is not None and fontes and not analises.cobre(fontes, fh) \
            else "necessario-nao-observado"
        out.append({"id": "lacuna:" + analises.sha8("parada", n["id"]), "tipo": "lacuna", "classe": classe,
                    "texto": texto, "dados_que_fechariam": fecharia, "no": n["id"], "host": n.get("host"),
                    "motivo": "insuficiente(sem-fonte)" if classe == "nao-observavel" else None,
                    "sustentada_por": n["sustentada_por"][:3]})
    return out


def _lacunas_orfaos(g, nos, contexto):
    """Processo do escopo cujo pai (ProcessGuid do próprio registro) não tem início observado: R-G3, sem nó inventado."""
    tele = (contexto or {}).get("telemetria")
    _, entrada = g.adj()
    out = []
    for nid in sorted(nos):
        n = g.nos.get(nid) or {}
        at = n.get("atributos") or {}
        if n.get("tipo") != "processo" or not at.get("pai_guid"):
            continue
        if any(a["rel"] == "originou" and mecanica(a) for a in entrada.get(nid, [])):
            continue
        fh = (tele or {}).get(n.get("host")) if tele is not None else None
        classe = "nao-observavel" if tele is not None and not analises.cobre(("sysmon", "edr"), fh) \
            else "necessario-nao-observado"
        out.append({"id": "lacuna:" + analises.sha8("orfao", nid), "tipo": "lacuna", "classe": classe,
                    "texto": f"início do processo pai {at.get('pai_nome') or '?'} de {n.get('rotulo')} em "
                             f"{n.get('host')} não observado (ProcessGuid sem par)",
                    "dados_que_fechariam": f"Sysmon EID 1 de {at['pai_guid']} em {n.get('host')} (retenção anterior)",
                    "no": nid, "host": n.get("host"), "sustentada_por": n["sustentada_por"][:3],
                    "motivo": "insuficiente(sem-fonte)" if classe == "nao-observavel" else None})
    return out


def _fases_hipoteses(hs):
    tec = {"vetor-anexo-email": ("T1566.001", "TA0001"), "vetor-sessao-remota": ("T1133", "TA0001")}
    for h in hs:
        slug = h["id"].split(":", 1)[-1]
        if slug in tec and h.get("a_favor"):
            t, tat = tec[slug]
            h["fases"] = [analises.fase(tat, t, "hipotese", h["texto"], "hipotese", h["a_favor"])]
    return hs


def reconstruir(eventos=(), registros=(), contexto=None, semente=None, de=None, ate=None, profundidade=6,
                chaves=None, orcamento=None, nome="reconstrucao", ledger_head=None):
    contexto = dict(contexto or {})
    orc = {**ORCAMENTO, **(orcamento or {})}
    registros = list(registros or [])
    evs = [e for e in ordenar_eventos(eventos) if (not de or e["ts"] >= de) and (not ate or e["ts"] < ate)]
    evmap = mapa_evidencias(registros, evs)
    chaves = carregar_chaves() if chaves is None else chaves
    corr = correlacionar(evs, chaves)
    g = Grafo(corr["nos"], corr["arestas"])
    analises.pistas(g, evs, contexto)
    det = analises.deteccoes(g, evs)
    analises.aplicar_fases(g, evs)
    gl, lac_led, hip_led = grafo_de_ledger(registros)
    for n in gl.nos.values():
        atual = g.nos.get(n["id"])
        g.add_no(n)
        if atual is not None and n.get("afirmacao"):
            g.nos[n["id"]].update({k: n[k] for k in ("avaliacao", "confianca") if n.get(k)})
    for a in gl.lista_arestas():
        g.add_aresta(a)

    # rastreio: semente -> raiz suspeita mais antiga (para trás) -> escopo (para frente)
    com_mecanismo = {x for a in g.arestas.values() if mecanica(a) for x in (a["de"], a["para"])}
    # sem semente: nós suspeitos ligados por mecanismo; o que só tem pista fica na fronteira (R-T4)
    sementes = resolver_semente(g, semente) if semente else sorted(
        nid for nid, n in g.nos.items() if n.get("avaliacao") in ("maliciosa", "suspeita") and not _alerta(n)
        and nid in com_mecanismo)
    nao_resolvida = bool(semente) and not sementes
    paradas, tras_nos, raizes, pod_tras = [], set(), set(), defaultdict(int)
    for s in sementes:
        t = rastreio_tras(g, s, saltos=profundidade, teto_nos=orc["teto_nos"], ts_de=de)
        paradas += t["paradas"]
        tras_nos |= set(t["nos"])
        for k, v in t["podados"].items():
            pod_tras[k] += v
        susp = [n for n in t["nos"] if g.nos[n].get("avaliacao") in ("maliciosa", "suspeita") and not _alerta(g.nos[n])]
        raizes.add(min(susp or [s], key=lambda n: (g.nos[n].get("ts") or "", n)))
    prio = prioridade_aresta(g, contexto.get("frequencia_arestas"), contexto.get("denominador_arestas"))
    comprometidos, pod_frente, fronteira = set(), defaultdict(int), {}
    for r in sorted(raizes):
        f = rastreio_frente(g, r, saltos=profundidade, teto_nos=orc["teto_nos"], ts_ate=ate, teto_hub=orc["teto_hub"],
                            prioridade=prio["escores"], hubs_conhecidos=contexto.get("hubs_conhecidos") or ())
        comprometidos |= {n for n in f["nos"] if not _alerta(g.nos[n])}
        for k, v in f["podados"].items():
            pod_frente[k] += v
        for x in f["fronteira"]:
            fronteira[x["aresta"]] = x
    paradas = sorted({(p["no"], p["motivo"]) for p in paradas})
    paradas = [{"no": n, "motivo": m} for n, m in paradas]

    # lacunas: parada sem entrada, requer/provê, adulteração, fonte ausente, e as do ledger
    rp = analises.requer_prove(g, evs, contexto)
    lacunas = {}
    for lac in _lacunas_parada(g, paradas, contexto) + _lacunas_orfaos(g, tras_nos | comprometidos, contexto) \
            + rp["lacunas"] + analises.lacunas_contexto(g, evs, contexto) \
            + lac_led:
        lacunas.setdefault(lac["id"], lac)
    # a lacuna já gravada no ledger substitui a recalculada de mesmo conteúdo (mantém o G-xxxx)
    gravadas = {(x["classe"], x["texto"]) for x in lac_led}
    lacunas = [lacunas[k] for k in sorted(lacunas)
               if lacunas[k].get("registro") or (lacunas[k]["classe"], lacunas[k]["texto"]) not in gravadas]
    adult = analises.adulterados(lacunas)

    hipoteses = _fases_hipoteses(analises.hipoteses_vetor(g, evs, raizes, paradas)) + hip_led

    contas = set()
    for a in g.lista_arestas():
        de_n, para_n = g.nos.get(a["de"], {}), g.nos.get(a["para"], {})
        if mecanica(a) and de_n.get("tipo") == "usuario" and a["para"] in comprometidos:
            contas.add(de_n["valor"])
        if mecanica(a) and para_n.get("tipo") == "usuario" and a["de"] in comprometidos:
            contas.add(para_n["valor"])
    alc = analises.alcance_acesso(evs, contas, contexto)
    esc = analises.escopo(g, comprometidos, contexto, lacunas, alc, adult)
    if pod_frente:
        esc["pendencias"].insert(1, "(b) rastreio para frente parou no orçamento: " +
                                 ", ".join(f"{k}={v}" for k, v in sorted(pod_frente.items())))
        esc["escopo_fechado"] = False
    else:
        esc["atendidos"].insert(1, "(b) rastreio para frente completo dentro da janela, sem poda")
    if fronteira:
        esc["pendencias"].append(f"fronteira de pistas não seguidas: {len(fronteira)} (podem abrir linha C1)")
        esc["escopo_fechado"] = False

    # materialização (NF-06: sem referência, fora)
    sem_ref = {"nos": 0, "arestas": 0, "lacunas": 0, "hipoteses": 0}
    nos_out = []
    for nid in sorted(g.nos):
        n = g.nos[nid]
        if not n.get("sustentada_por"):
            sem_ref["nos"] += 1
            continue
        nos_out.append({**n, "avaliacao": n.get("avaliacao") or "indeterminada",
                        "confianca": n.get("confianca") or analises.teto(n.get("base") or "observado"),
                        "evidencias": vistas.refs_vistas(n["sustentada_por"], evmap, 10),
                        "escopo": "comprometido" if nid in comprometidos else "rastreado" if nid in tras_nos else "fora"})
    ids = {n["id"] for n in nos_out}
    arestas_out = []
    for a in g.lista_arestas():
        if not a.get("sustentada_por") or a["de"] not in ids or a["para"] not in ids:
            sem_ref["arestas"] += 1
            continue
        arestas_out.append({**a, "evidencias": vistas.refs_vistas(a["sustentada_por"], evmap, 10)})
    for k, lista in (("lacunas", lacunas), ("hipoteses", hipoteses)):
        sem_ref[k] = sum(1 for x in lista if not x.get("sustentada_por"))
    lacunas = [x for x in lacunas if x.get("sustentada_por")]
    hipoteses = [x for x in hipoteses if x.get("sustentada_por")]
    for x in lacunas + hipoteses:
        x["evidencias"] = vistas.refs_vistas(x["sustentada_por"], evmap, 10)
    g_out = Grafo(nos_out, arestas_out)

    fases_por_ref = defaultdict(set)
    for n in nos_out:
        for f in n.get("fases") or []:
            for r in f.get("sustentada_por") or []:
                fases_por_ref[r].add(f["tecnica"])
    tl = vistas.timeline(evs, contexto, evmap, fases_por_ref)
    mat = vistas.matriz_attack(g_out, lacunas, hipoteses, contexto, evmap)
    fas = vistas.fases(g_out, mat, lacunas, hipoteses, contexto, evmap)
    prioridade_nos = sorted(comprometidos & ids, key=lambda n: (g_out.nos[n].get("ts") or "", n)) + \
        sorted((tras_nos - comprometidos) & ids)
    mm = vistas.mermaid(g_out, lacunas, hipoteses, prioridade_nos, evmap, titulo=nome)
    lat = vistas.lateral(g_out, evmap)
    hosts_lat = {x for m in lat["movimentos"] for x in (m["de"], m["para"])}
    g_lat = Grafo([n for n in nos_out if n["tipo"] == "host" and n["valor"] in hosts_lat],
                  [a for a in arestas_out if a["id"] in {m["aresta"] for m in lat["movimentos"]}
                   and g_out.nos[a["de"]]["tipo"] == "host" and g_out.nos[a["para"]]["tipo"] == "host"])
    entidades_tl = sorted({e for e in ([semente] if semente else []) if e} |
                          {x["entidade"] for x in esc["matriz"] if x["estado"] == "comprometido" and x["tipo"] == "host"})
    res = {
        "versao": VERSAO, "nome": nome, "ledger_head": ledger_head,
        "parametros": {"semente": semente, "de": de, "ate": ate, "profundidade": profundidade, "orcamento": orc,
                       "chaves": sorted(c["id"] for c in chaves), "n_eventos": len(evs)},
        "grafo": {"versao": VERSAO, "nos": nos_out, "arestas": arestas_out, "lacunas": lacunas, "hipoteses": hipoteses,
                  "contadores": {"nos": len(nos_out), "arestas": len(arestas_out),
                                 "causais": sum(1 for a in arestas_out if mecanica(a) and a["rel"] in analises_causais()),
                                 "pistas": sum(1 for a in arestas_out if not mecanica(a)),
                                 "lacunas": len(lacunas), "hipoteses": len(hipoteses), "sem_referencia": sem_ref}},
        "correlacao": {"contadores": corr["contadores"], "podados": corr["podados"]},
        "_nos_rastreio": sorted(tras_nos | comprometidos | set(sementes)) if semente else None,
        "rastreio": {"sementes": sementes, "semente_nao_resolvida": nao_resolvida, "raizes": sorted(raizes),
                     "paradas": paradas, "para_tras": sorted(tras_nos), "comprometidos": sorted(comprometidos),
                     "podados_tras": dict(sorted(pod_tras.items())), "podados_frente": dict(sorted(pod_frente.items())),
                     "fronteira": [fronteira[k] for k in sorted(fronteira)],
                     "prioridade": {"insuficiente": prio["insuficiente"], "aprendizado": prio["aprendizado"],
                                    "top": prio["itens"][:10]}},
        "timeline": tl,
        "timelines_entidade": {e: vistas.timeline_entidade(tl, e) for e in entidades_tl},
        "processos": vistas.arvore_processos(g_out, evmap),
        "lateral": lat,
        "identidade": vistas.identidade(g_out, evmap),
        "attack": mat,
        "fases": fas,
        "navigator": vistas.navigator(mat, fas, nome=f"Reconstrução {nome}"),
        "escopo": esc,
        "alcance": alc,
        "vetor": hipoteses,
        "deteccoes": det,
        "requer_prove": {"itens": rp["itens"], "contadores": rp["contadores"]},
        "mermaid": mm,
        "mermaid_lateral": vistas.mermaid(g_lat, evmap=evmap, titulo=f"{nome} lateral"),
    }
    res["_grafo_obj"] = g_out
    res["_evmap"] = evmap
    return res


def grafo_de_eventos(eventos, grafo=None, chaves=None, contexto=None, com_pistas=True):
    """Grafo para as técnicas do motor: o `grafo` recebido ({nos, arestas}) ou o calculado dos eventos."""
    if grafo:
        return Grafo(grafo.get("nos") or [], grafo.get("arestas") or [])
    evs = ordenar_eventos(eventos)
    corr = correlacionar(evs, chaves)
    g = Grafo(corr["nos"], corr["arestas"])
    if com_pistas:
        analises.pistas(g, evs, contexto)
    analises.deteccoes(g, evs)
    analises.aplicar_fases(g, evs)
    g.correlacao = corr
    return g


def analises_causais():
    from .base import causais
    return causais()


VISTAS_JSON = ("grafo", "timeline", "timelines_entidade", "processos", "lateral", "identidade", "attack", "fases",
               "navigator", "escopo", "alcance", "vetor", "deteccoes", "requer_prove", "correlacao", "rastreio")


def publico(res):
    """O resultado sem os objetos internos (serializável e canônico)."""
    return {k: v for k, v in res.items() if not k.startswith("_")}


def escrever(caso_dir, res, subdir="vistas/reconstrucao"):
    """Escreve JSON canônico, Markdown e Mermaid. Devolve [(caminho relativo, sha256)] em ordem determinística."""
    caso_dir = Path(caso_dir)
    destino = caso_dir / subdir
    destino.mkdir(parents=True, exist_ok=True)
    arquivos = {}
    for nome in VISTAS_JSON:
        arquivos[f"{nome}.json"] = canon(res[nome], indent=1) + "\n"
    arquivos["grafo.mmd"] = res["mermaid"]["texto"]
    arquivos["lateral.mmd"] = res["mermaid_lateral"]["texto"]
    for nome, texto in md.renderizar(res).items():
        arquivos[nome] = texto
    out = []
    for nome in sorted(arquivos):
        p = destino / nome
        p.write_text(arquivos[nome], encoding="utf-8")
        out.append((str(p.relative_to(caso_dir)), sha256_texto(arquivos[nome])))
    return out


def render_ledger(caso_dir, registros, ledger_head=None):
    """`grafo.json` (raiz do caso) e `vistas/grafo.mmd` só a partir do ledger. Sem nó ou aresta, não escreve."""
    g, lacunas, hipoteses = grafo_de_ledger(registros)
    if not g.nos and not g.arestas:
        return []
    caso_dir = Path(caso_dir)
    nos = [n for n in sorted(g.nos.values(), key=lambda n: n["id"]) if n.get("sustentada_por")]
    ids = {n["id"] for n in nos}
    arestas = [a for a in g.lista_arestas() if a.get("sustentada_por") and a["de"] in ids and a["para"] in ids]
    obj = {"versao": VERSAO, "origem": "ledger", "ledger_head": ledger_head, "nos": nos, "arestas": arestas,
           "lacunas": lacunas, "hipoteses": hipoteses,
           "contadores": {"nos": len(nos), "arestas": len(arestas), "lacunas": len(lacunas),
                          "hipoteses": len(hipoteses)}}
    (caso_dir / "grafo.json").write_text(canon(obj, indent=1) + "\n", encoding="utf-8")
    mm = vistas.mermaid(Grafo(nos, arestas), lacunas, hipoteses, titulo=f"grafo do ledger {ledger_head}")
    (caso_dir / "vistas").mkdir(exist_ok=True)
    (caso_dir / "vistas" / "grafo.mmd").write_text(mm["texto"], encoding="utf-8")
    return ["grafo.json", "vistas/grafo.mmd"]
