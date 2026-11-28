"""Reconstrução de cadeia de ataque (spec §4; C8, C15) sobre o cenário sintético multi-fonte.

Cenário (`tests/fixtures/reconstrucao/`): anexo de e-mail -> WINWORD -> powershell -enc -> C2 -> acesso ao lsass
-> 4648 + logon tipo 3 em SRV-APP-02 -> serviço, conta nova, grupo, log limpo -> POST grande para fora sem processo
observado (SRV-APP-02 não tem Sysmon). Ramo benigno paralelo: OneDrive, filho do mesmo explorer, conectando no mesmo
segundo que o powershell. Nomes fictícios, IPs RFC 5737 e domínios `.example`.
"""
import copy
import json
import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / "fixtures" / "reconstrucao"))
import cenario
from cti import miniyaml
from cti import reconstrucao as R
from cti.reconstrucao import chaves as K
from cti.reconstrucao import vistas as V
from cti.reconstrucao.base import canon, causais, mecanica
from cti.reconstrucao.correlacao import (
    Acumulador,
    correlacionar,
    relacao_par,
)
from cti.reconstrucao.grafo import Grafo

G = "{5e1d0000-0000-0000-0000-%012d}"
WINWORD = f"processo:ws-fin-01:{G % 101}"
PS = f"processo:ws-fin-01:{G % 102}"
ONEDRIVE = f"processo:ws-fin-01:{G % 201}"


@pytest.fixture(scope="module")
def res():
    return R.reconstruir(cenario.eventos(), [], cenario.contexto())


def _nos(res):
    return {n["id"]: n for n in res["grafo"]["nos"]}


def _escopo(res):
    return {x["entidade"]: x for x in res["escopo"]["matriz"]}


# ------------------------------------------------------------------ catálogo de chaves

def test_chaves_yaml_igual_ao_pyyaml_e_valido():
    yaml = pytest.importorskip("yaml")
    caminho = K.caminho_catalogo()
    dado = miniyaml.load(str(caminho))
    assert dado == yaml.safe_load(caminho.read_text(encoding="utf-8"))
    assert K.validar(dado["chaves"]) == []
    ids = [c["id"] for c in dado["chaves"]]
    assert len(ids) == len(set(ids))


def test_catalogo_recusa_chave_causal_sem_relacao_comprovada():
    ch = copy.deepcopy(next(c for c in K.carregar() if c["id"] == "ProcessGuid"))
    ch["base"] = "correlacao-temporal"
    assert any("relacao-comprovada" in e for e in K.validar([ch]))


# ------------------------------------------------------------------ árvore de processos

def test_arvore_de_processos(res):
    raizes = res["processos"]["hosts"]["ws-fin-01"]
    por_rotulo = {r["rotulo"]: r for r in raizes}
    ww = por_rotulo["WINWORD.EXE"]
    assert ww["orfao"] and ww["pai_nao_observado"]["nome"] == "explorer.exe"
    assert [f["rotulo"] for f in ww["filhos"]] == ["powershell.exe"]
    od = por_rotulo["OneDrive.exe"]  # irmão benigno: raiz própria, nunca filho do WINWORD
    assert od["orfao"] and od["filhos"] == []
    assert "csrss.exe" not in por_rotulo  # pai sentinela (GUID zero) não vira aresta nem nó inventado
    # o pai explorer não é nó: só atributo do filho + lacuna nomeada
    assert not any(n.get("rotulo") == "explorer.exe" for n in res["grafo"]["nos"])
    assert any("explorer.exe" in lac["texto"] for lac in res["grafo"]["lacunas"])


# ------------------------------------------------------------------ causalidade só por chave

def test_aresta_causal_so_por_chave_do_catalogo(res):
    ativas = {c["id"]: c for c in K.carregar() if c["estado"] == "ativa"}
    causais_ = [a for a in res["grafo"]["arestas"] if a["rel"] in causais()]
    assert len(causais_) >= 15
    for a in causais_:
        assert a["base"] == "relacao-comprovada" and a["mecanismo"], a
        assert a["chave"] in ativas or a["chave"] == "alerta-ProcessGuid", a
        assert a["confianca"] in ("confirmado", "provavel")
    # chave candidata nunca gera causal: vira pista com a relação proposta guardada
    for a in res["grafo"]["arestas"]:
        if a.get("rel_proposta"):
            assert a["rel"] == "relacionado" and a["base"] in ("correlacao-entidade", "correlacao-temporal")


def test_aresta_causal_sem_mecanismo_e_recusada():
    with pytest.raises(ValueError):
        Grafo().add_aresta({"id": "x", "de": "a", "para": "b", "rel": "originou", "base": "correlacao-temporal"})
    with pytest.raises(ValueError):
        Grafo().add_aresta({"id": "x", "de": "a", "para": "b", "rel": "executou", "base": "relacao-comprovada"})
    acc = Acumulador()
    with pytest.raises(ValueError):
        acc.aresta({"id": "a", "tipo": "processo"}, {"id": "b", "tipo": "processo"}, "originou",
                   "correlacao-entidade", None, "X", [], None)


def test_proximidade_temporal_sem_chave_nunca_e_causal(res):
    arestas = res["grafo"]["arestas"]
    # powershell e OneDrive: mesmo host, mesma sessão, 1 s de diferença, conexões no mesmo segundo
    entre = [a for a in arestas if {a["de"], a["para"]} == {PS, ONEDRIVE}]
    assert entre == []
    # o C2 vem do powershell por ProcessGuid; o IP do OneDrive nunca é ligado ao powershell
    c2 = [a for a in arestas if a["para"] == "ip:198.51.100.23" and a["rel"] == "conectou-a"]
    assert [a["de"] for a in c2] == [PS]
    assert not [a for a in arestas if a["de"] == PS and a["para"] == "ip:203.0.113.80"]
    # DNS -> conexão é correlação temporal (resolve-para), nunca causal
    dns = [a for a in arestas if a["rel"] == "resolve-para"]
    assert dns and all(a["base"] == "correlacao-temporal" and not mecanica(a) for a in dns)
    # o POST de exfiltração (sem processo observado) só tem pistas chegando
    exfil = [a for a in arestas if a["para"] == "evento:proxy:c6b09c24:2"]
    assert exfil and all(a["rel"] not in causais() for a in exfil)
    # o OneDrive não entra no escopo comprometido
    assert ONEDRIVE not in res["rastreio"]["comprometidos"]
    assert PS in res["rastreio"]["comprometidos"]


def test_par_sem_chave_e_so_temporal():
    base = {"classe": "rede", "acao": "conexao", "campos": {}, "entidades": []}
    a = {**base, "ev_ref": "a:00000000:0", "fonte": "a", "ts": "2026-11-20T10:00:00.000Z"}
    b = {**base, "ev_ref": "b:00000000:0", "fonte": "b", "ts": "2026-11-20T10:00:00.500Z"}
    assert correlacionar([a, b])["arestas"] == []
    r = relacao_par(a, b, {}, {"a": 1, "b": 1})
    assert r["ordem"] == "indeterminada" and r["rel"] is None and r["base"] is None  # abaixo da tolerância: nada
    r = relacao_par(a, b, {}, {"a": 0.1, "b": 0.1})
    assert (r["rel"], r["base"], r["ordem"], r["mecanismo"]) == ("precede", "correlacao-temporal", "precede", None)
    assert relacao_par(a, b, {}, None)["ordem"] == "indeterminada"  # tolerância desconhecida


# ------------------------------------------------------------------ fases, lacunas, lateral, escopo

def test_fase_sem_dado_e_lacuna_e_nao_e_preenchida(res):
    fases = {f["tatica"]: f for f in res["fases"]}
    for t in ("TA0009", "TA0007"):  # coleta e descoberta: nada observado
        assert fases[t]["estado"] == "lacuna" and fases[t]["tecnicas"] == [] and fases[t]["nos"] == []
        assert all(e.startswith("lacuna:") for e in fases[t]["evidencias"])  # aponta só para a lacuna nomeada
    assert fases["TA0009"]["lacunas"]  # coleta: requer/provê nomeou a etapa ausente
    assert fases["TA0040"]["estado"] == "nao-observado"
    assert fases["TA0006"]["estado"] == "observado" and "T1003.001" in fases["TA0006"]["tecnicas"]
    lac = {(x["classe"], x.get("host")) for x in res["grafo"]["lacunas"]}
    assert ("nao-observavel", "srv-app-02") in lac  # coleta e executor do envio: srv-app-02 sem Sysmon
    # requer/provê nunca cria nó concreto para a etapa ausente
    assert not any(n["tipo"] == "processo" and n.get("host") == "srv-app-02" for n in res["grafo"]["nos"])
    # Navigator: técnica só com evidência; fase vazia não vira técnica
    tecs = res["navigator"]["techniques"]
    assert tecs and all(t["metadata"] for t in tecs)


def test_movimento_lateral_detectado(res):
    lat = res["lateral"]
    assert lat["comprovados"] == 1
    mov = [m for m in lat["movimentos"] if m["via"] == "moveu-para"]
    assert [(m["de"], m["para"]) for m in mov] == [("ws-fin-01", "srv-app-02")]
    assert mov[0]["base"] == "relacao-comprovada" and "LogonGuid" in mov[0]["mecanismo"]
    pista = [m for m in lat["movimentos"] if m["via"] == "relacionado"]
    assert pista and pista[0]["rel_proposta"] == "moveu-para"  # IP de origem: pista, não prova
    fases = {f["tatica"]: f for f in res["fases"]}
    assert "T1021.002" in fases["TA0008"]["tecnicas"]
    cadeias = {c["conta"]: c for c in res["identidade"]["cadeias"]}
    assert any(o["mecanismo"] for o in cadeias["svc-backup"]["origem"])


def test_escopo_c15_desconhecido_onde_falta_telemetria(res):
    esc = _escopo(res)
    assert esc["host:ws-fin-01"]["estado"] == "comprometido"
    assert esc["host:srv-app-02"]["estado"] == "comprometido"
    assert esc["host:srv-app-02"]["cobertura"].startswith("adulterada desde")
    assert esc["host:srv-file-03"]["estado"] == "desconhecido"
    assert esc["host:srv-file-03"]["cobertura"] == "insuficiente(sem-fonte)"
    assert esc["host:dc-01"]["estado"] == "desconhecido"  # tem winsec, mas sem varredura verificada
    assert esc["host:srv-db-04"]["estado"] == "nao-comprometido"  # varredura verificada + evidência benigna
    assert esc["usuario:svc-backup"]["estado"] == "comprometido"
    assert esc["usuario:suporte.tmp"]["estado"] == "comprometido"
    assert esc["usuario:ana.souza"]["estado"] == "suspeito" and esc["usuario:ana.souza"]["alcance"] == "exposta"
    assert res["escopo"]["escopo_fechado"] is False
    # potencial (export de acesso) nunca vira comprometido
    pot = {i["alvo"] for i in res["alcance"]["itens"] if i["tipo"] == "potencial"}
    assert "host:srv-file-03" in pot and esc["host:srv-file-03"]["estado"] != "comprometido"


def test_hipoteses_de_vetor_concorrem(res):
    ids = {h["id"] for h in res["vetor"]}
    assert {"hipotese:vetor-anexo-email", "hipotese:vetor-nao-observado"} <= ids
    for h in res["vetor"]:
        assert h["base"] == "hipotese" and h["estado"] == "hipotetico"


# ------------------------------------------------------------------ Mermaid e referências

def test_mermaid_dentro_do_teto_e_estilos(res):
    mm = res["mermaid"]
    assert mm["nos"] <= 40 and mm["arestas"] <= 60
    txt = mm["texto"]
    assert txt.startswith("flowchart LR") and "%% recorte_exibicao" in txt
    assert "stroke-dasharray:6 4" in txt  # correlação tracejada
    assert "classDef lacuna" in txt and ":::lacuna" in txt and ":::hipotese" in txt
    # sólida só para mecanismo; correlação e hipótese nunca saem sólidas
    solidas = [ln for ln in txt.splitlines() if " -->|" in ln]
    tracejadas = [ln for ln in txt.splitlines() if " -.->|" in ln]
    mec = sum(1 for a in res["grafo"]["arestas"] if mecanica(a))
    assert solidas and len(solidas) <= mec
    assert not any("correlacao-" in ln or "hipotese" in ln for ln in solidas)
    assert tracejadas and all("correlacao-" in ln or "hipotese" in ln for ln in tracejadas)


def test_mermaid_corta_acima_do_teto():
    nos = [{"id": f"processo:h:{i}", "tipo": "processo", "valor": str(i), "rotulo": f"p{i}.exe", "host": "h",
            "ts": f"2026-11-20T10:{i // 60:02d}:{i % 60:02d}.000Z", "sustentada_por": [f"sysmon:0000000{i % 10}:{i}"],
            "avaliacao": "suspeita"} for i in range(90)]
    arestas = [{"id": f"ar:{i}", "de": f"processo:h:{i}", "para": f"processo:h:{i + 1}", "rel": "originou",
                "base": "relacao-comprovada", "mecanismo": "ProcessGuid", "chave": "ProcessGuid",
                "sustentada_por": [f"sysmon:0000000{i % 10}:{i + 1}"], "ts": nos[i + 1]["ts"]} for i in range(89)]
    nos.append({"id": "ip:192.0.2.99", "tipo": "ip", "valor": "192.0.2.99", "sustentada_por": []})
    out = V.mermaid(Grafo(nos, arestas), [], [], None, {}, V.teto_mermaid(), "teste")
    assert out["nos"] <= 40 and out["arestas"] <= 60
    assert out["recorte"]["omitidos_nos"] == 50 and out["recorte"]["sem_referencia"] == 1
    assert "omitidos nos=50" in out["texto"] and "192.0.2.99" not in out["texto"]


def test_nenhum_elemento_sem_referencia(res):
    g = res["grafo"]
    for coll in ("nos", "arestas", "lacunas", "hipoteses"):
        for x in g[coll]:
            assert x.get("sustentada_por"), (coll, x["id"])
    assert all(v == 0 for v in g["contadores"]["sem_referencia"].values())
    assert res["mermaid"]["recorte"]["sem_referencia"] == 0
    for lin in res["timeline"]["linhas"]:
        assert lin["ev_ref"]
    for x in res["escopo"]["matriz"]:
        assert x["evidencias"], x["entidade"]


# ------------------------------------------------------------------ determinismo e saneamento

def test_determinismo(res, tmp_path):
    evs = cenario.eventos()
    random.Random(7).shuffle(evs)
    outro = R.reconstruir(evs, [], cenario.contexto())
    assert canon(R.publico(res)) == canon(R.publico(outro))
    a = R.escrever(tmp_path / "a", res)
    b = R.escrever(tmp_path / "b", outro)
    assert a == b and len(a) >= 20


def test_valor_de_log_saneado():
    evs = cenario.eventos(("sysmon",))
    ev = next(e for e in evs if e["campos"].get("processo.nome") == "powershell.exe" and e["acao"] == "process_start")
    ev["campos"]["processo.linha_comando"] = "powershell -enc AAA\u202e\x1b[31m" + "x" * 5000
    g = R.reconstruir(evs, [], {})
    lc = next(n for n in g["grafo"]["nos"] if n["id"] == PS)["atributos"]["linha_comando"]
    assert "\u202e" not in lc and "\x1b" not in lc and len(lc) <= 200


def test_janela_e_semente(res):
    r = R.reconstruir(cenario.eventos(), [], cenario.contexto(), semente="ip:198.51.100.23")
    assert r["rastreio"]["sementes"] == ["ip:198.51.100.23"]
    assert WINWORD in r["rastreio"]["raizes"]
    r = R.reconstruir(cenario.eventos(), [], cenario.contexto(), semente="ip:192.0.2.250")
    assert r["rastreio"]["semente_nao_resolvida"] is True
    r = R.reconstruir(cenario.eventos(), [], cenario.contexto(), de="2026-11-20T10:10:00Z")
    assert all(x["ts"] >= "2026-11-20T10:10:00" for x in r["timeline"]["linhas"])


def test_timeline_relogio_e_fuso(res):
    tl = res["timeline"]
    proxy = [x for x in tl["linhas"] if x["fonte"] == "proxy"]
    assert proxy and all(x["fuso"] == "assumido" for x in proxy)
    relog = {r["fonte"]: r for r in tl["relogios"]}
    assert relog["proxy"]["tolerancia_s"] == 60
    ent = res["timelines_entidade"]
    assert ent.get("host:srv-app-02")


def test_md_tem_coluna_de_evidencia(tmp_path, res):
    escritos = dict(R.escrever(tmp_path, res))
    for nome in ("escopo.md", "attack.md", "lateral.md", "identidade.md", "vetor.md", "timeline.md"):
        txt = (tmp_path / "vistas" / "reconstrucao" / nome).read_text(encoding="utf-8")
        assert "Evidência" in txt and "<!-- gerado: cases.py reconstruir" in txt
    nav = json.loads((tmp_path / "vistas" / "reconstrucao" / "navigator.json").read_text())
    assert nav["domain"] == "enterprise-attack" and nav["techniques"]
    assert "vistas/reconstrucao/grafo.mmd" in escritos
