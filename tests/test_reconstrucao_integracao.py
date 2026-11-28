"""Reconstrução integrada: ledger (evidência -> proposta -> afirmação do agente -> render), CLI `cases.py reconstruir`,
registro de técnicas do motor e sequência com relógios defasados (R-T3)."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / "fixtures" / "reconstrucao"))
import cenario
from conftest import rodar
from cti import reconstrucao as R
from cti.ledger import Ledger, registrar_evidencia
from cti.motor import tecnicas as T

MINHAS = ("correlacao.mecanismo", "sequencia.ordenada", "grafo.ego", "grafo.rastreio-tras", "grafo.rastreio-frente",
          "grafo.alcance-acesso", "grafo.requer-prove", "grafo.deteccoes", "raridade.prioridade-aresta")


def _registrar(caso):
    for f in cenario.FONTES:
        registrar_evidencia(caso, f, f"export sintético {f}", arquivo=cenario.arquivo(f), classe="telemetria")


def _eventos_jsonl(tmp_path):
    p = tmp_path / "eventos.jsonl"
    p.write_text("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in cenario.eventos()), encoding="utf-8")
    return p


# ------------------------------------------------------------------ ledger

def test_propostas_gravadas_pelo_agente_e_render(caso):
    _registrar(caso)
    led = Ledger(caso)
    res = R.reconstruir(cenario.eventos(), led.ler(), cenario.contexto())
    afs, pend = R.propor_afirmacoes(res["_grafo_obj"], res["_evmap"])
    assert afs and pend == {}
    assert all(r.startswith("E-") for a in afs for r in a["corpo"]["sustentada_por"])
    for a in afs:  # nenhuma recusa: base e confiança dentro do teto, causal só com mecanismo
        c = a["corpo"]
        if c["relacao"]["rel"] in R.base.causais():
            assert c["base"] == "relacao-comprovada" and c["relacao"]["mecanismo"]
        led.acrescentar("afirmacao", c, autor="agente:investigador")
    for lac in R.propor_lacunas(res["grafo"]["lacunas"], res["_evmap"]):
        led.acrescentar("lacuna", lac["corpo"], autor="agente:investigador")

    escritos = R.render_ledger(caso, led.ler(), led.head())
    assert escritos == ["grafo.json", "vistas/grafo.mmd"]
    gj = json.loads((caso / "grafo.json").read_text())
    assert gj["ledger_head"] == led.head() and gj["arestas"]
    assert all(a["afirmacao"].startswith("A-") for a in gj["arestas"])

    # só do ledger, sem eventos: a mesma cadeia causal e o mesmo movimento lateral
    so_ledger = R.reconstruir([], led.ler(), cenario.contexto())
    assert so_ledger["grafo"]["contadores"]["causais"] == res["grafo"]["contadores"]["causais"]
    assert so_ledger["lateral"]["comprovados"] == 1
    esc = {x["entidade"]: x["estado"] for x in so_ledger["escopo"]["matriz"]}
    assert esc["host:srv-app-02"] == "comprometido" and esc["host:srv-file-03"] == "desconhecido"
    # eventos + ledger: arestas fundidas, sem duplicação; lacunas gravadas substituem as recalculadas
    junto = R.reconstruir(cenario.eventos(), led.ler(), cenario.contexto())
    assert junto["grafo"]["contadores"]["arestas"] == res["grafo"]["contadores"]["arestas"]
    assert all(lac.get("registro") for lac in junto["grafo"]["lacunas"])


def test_render_sem_grafo_no_ledger_nao_escreve(caso):
    _registrar(caso)
    assert R.render_ledger(caso, Ledger(caso).ler(), Ledger(caso).head()) == []
    assert not (caso / "grafo.json").exists()


# ------------------------------------------------------------------ CLI

def test_cli_reconstruir_gravar_so_artefatos(caso, tmp_path):
    _registrar(caso)
    antes = Ledger(caso).ler()
    evs = _eventos_jsonl(tmp_path)
    r = rodar("scripts/cases.py", "reconstruir", caso.name, "--eventos", evs, "--contexto",
              cenario.DIR / "contexto.json", "--gravar")
    assert "escopo: comprometido=4" in r.stdout and "artefatos:" in r.stdout
    novos = Ledger(caso).ler()[len(antes):]
    assert novos and {n["tipo"] for n in novos} == {"artefato"}  # nunca grava afirmação
    for n in novos:
        assert n["autor"] == "ferramenta:reconstrucao" and n["tipo_artefato"] == "vista"
        assert len(n["sha256"]) == 64 and n["derivado_de"] and (caso / n["caminho"]).exists()
    mmd = (caso / "vistas" / "reconstrucao" / "grafo.mmd").read_text()
    assert mmd.startswith("flowchart LR")


def test_cli_propor_imprime_json(caso, tmp_path):
    _registrar(caso)
    r = rodar("scripts/cases.py", "reconstruir", caso.name, "--eventos", _eventos_jsonl(tmp_path), "--contexto",
              cenario.DIR / "contexto.json", "--propor")
    dado = json.loads(r.stdout)
    assert dado["afirmacoes"] and dado["lacunas"]
    assert not any(n["tipo"] in ("afirmacao", "artefato") for n in Ledger(caso).ler())
    assert not (caso / "vistas" / "reconstrucao").exists()


def test_cli_semente_inexistente_avisa(caso, tmp_path):
    r = rodar("scripts/cases.py", "reconstruir", caso.name, "--eventos", _eventos_jsonl(tmp_path),
              "--entidade", "ip:192.0.2.250")
    assert "AVISO semente ip:192.0.2.250" in r.stdout


# ------------------------------------------------------------------ técnicas do motor

def test_tecnicas_descobertas_e_contrato():
    T.descobrir.cache_clear()
    reg, erros = T.descobrir()
    assert not {k: v for k, v in erros.items() if any(k.endswith(m.replace(".", "_").replace("-", "_")) or k == m
                                                     for m in MINHAS)}
    for tid in MINHAS:
        assert tid in reg, tid
        assert reg[tid].VERSAO == "1.0" and reg[tid].EXECUTORES == ("stdlib",)


@pytest.mark.parametrize("tid,params", [
    ("correlacao.mecanismo", {}),
    ("grafo.ego", {"semente": "ip:198.51.100.23"}),
    ("grafo.rastreio-tras", {"semente": "ip:198.51.100.23", "max_saltos": 6}),
    ("grafo.rastreio-frente", {"semente": f"processo:ws-fin-01:{{5e1d0000-0000-0000-0000-{101:012d}}}",
                               "max_saltos": 6}),
    ("grafo.alcance-acesso", {"principal": "usuario:svc-backup"}),
    ("grafo.requer-prove", {}),
    ("grafo.deteccoes", {}),
    ("raridade.prioridade-aresta", {}),
])
def test_tecnica_deterministica(tid, params):
    reg, _ = T.descobrir()
    a = reg[tid].executar(cenario.eventos(), dict(params), {})
    b = reg[tid].executar(list(reversed(cenario.eventos())), dict(params), {})
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    assert {"itens", "n_total"} <= set(a) and a["n_total"] >= len(a["itens"])
    for a_ in a.get("arestas") or []:
        if a_["rel"] in R.base.causais():
            assert a_["base"] == "relacao-comprovada" and a_["mecanismo"]


def test_tecnica_recusa_parametro_desconhecido():
    reg, _ = T.descobrir()
    with pytest.raises(ValueError):
        reg["grafo.ego"].executar([], {"semente": "x", "inventado": 1}, {})


def test_rastreio_tras_para_na_entrada_e_conta_pistas():
    reg, _ = T.descobrir()
    r = reg["grafo.rastreio-tras"].executar(cenario.eventos(), {"semente": "ip:198.51.100.23", "max_saltos": 6}, {})
    motivos = {p["no"]: p["motivo"] for p in r["detalhe"]["paradas"]}
    assert motivos.get("sessao:ws-fin-01:0x1a2b3") == "entrada"  # logon interativo
    assert "processo:ws-fin-01:{5e1d0000-0000-0000-0000-000000000201}" not in {i["chave"] for i in r["itens"]}


def test_rastreio_frente_respeita_orcamento():
    reg, _ = T.descobrir()
    semente = "processo:ws-fin-01:{5e1d0000-0000-0000-0000-000000000101}"
    r = reg["grafo.rastreio-frente"].executar(cenario.eventos(), {"semente": semente, "max_saltos": 6,
                                                                   "max_nos": 5}, {})
    assert len(r["itens"]) == 5 and r["podados"].get("orcamento-nos", 0) > 0


def test_raridade_sem_baseline_e_insuficiente():
    reg, _ = T.descobrir()
    r = reg["raridade.prioridade-aresta"].executar(cenario.eventos(), {}, {})
    assert r["insuficiente"] == "sem-baseline" and r["itens"]


# ------------------------------------------------------------------ sequência com relógios defasados (R-T3)

PASSOS = [{"filtro": {"classe": "rede", "acao": "conexao"}}, {"filtro": {"classe": "http"}}]


def _seq(passos, tolerancias):
    reg, _ = T.descobrir()
    return reg["sequencia.ordenada"].executar(cenario.eventos(), {"passos": passos, "chave": "src_ip",
                                                                  "tolerancias": tolerancias}, {})


def test_sequencia_relogio_defasado_ordem_indeterminada():
    # Sysmon 10:00:04 e proxy 10:00:05 (fuso assumido); tolerância do proxy 60 s: 1 s não ordena
    r = _seq(PASSOS, {"sysmon": 1, "proxy": 60})
    pares = [p for i in r["itens"] for p in i["subescores"]["pares"]]
    assert pares and all(p["ordem"] == "indeterminada" for p in pares)
    assert all(p["rel"] not in R.base.causais() for p in pares)
    # invertidos, ainda casam dentro da tolerância; sem tolerância, não
    assert _seq(PASSOS[::-1], {"sysmon": 1, "proxy": 60})["n_total"] == 2
    assert _seq(PASSOS[::-1], {"sysmon": 0, "proxy": 0})["n_total"] == 0


def test_sequencia_relogio_bom_ordena_e_sem_tolerancia_avisa():
    r = _seq(PASSOS, {"sysmon": 0.1, "proxy": 0.1})
    assert {p["ordem"] for i in r["itens"] for p in i["subescores"]["pares"]} == {"precede"}
    r = _seq(PASSOS, None)
    assert "pre_requisito_ausente(temporal.relogio)" in r["avisos"]
    assert {p["ordem"] for i in r["itens"] for p in i["subescores"]["pares"]} == {"indeterminada"}


def test_sequencia_com_chave_do_catalogo_e_causal():
    passos = [{"filtro": {"acao": "process_start", "campos": {"processo.nome": "WINWORD.EXE"}}},
              {"filtro": {"acao": "process_start", "campos": {"processo.nome": "powershell.exe"}}}]
    reg, _ = T.descobrir()
    r = reg["sequencia.ordenada"].executar(cenario.eventos(), {"passos": passos, "chave": "host",
                                                               "tolerancias": {"sysmon": 1}}, {})
    (par,) = r["itens"][0]["subescores"]["pares"]
    assert (par["rel"], par["base"], par["chave"]) == ("originou", "relacao-comprovada", "ProcessGuid")
