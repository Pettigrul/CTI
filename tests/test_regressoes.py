"""Regressões dos bugs achados pela avaliação ponta a ponta (Etapa D)."""
import json
import sys
from pathlib import Path

from conftest import ROOT, rodar

from cti import janela, miniyaml
from cti.evento import aplicar_mapa
from cti.ledger import Ledger


def test_janela_aceita_texto_e_objeto():
    assert janela("2026-01-01T00:00:00Z/2026-01-02T00:00:00Z") == ("2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z")
    assert janela({"de": "a", "ate": "b"}) == ("a", "b")
    assert janela(None) == (None, None)


def test_reconstruir_com_lacuna_de_janela_em_texto(caso, tmp_path):
    led = Ledger(caso)
    L = led.acrescentar("linha", {"titulo": "t", "capacidade": "C8", "finalidade": "f", "escopo": {"x": 1}})["id"]
    led.acrescentar("lacuna", {"linha": L, "classe": "lacuna-telemetria", "texto": "buraco",
                               "dados_que_fechariam": "reexportar",
                               "janela": "2026-01-01T00:00:00Z/2026-01-02T00:00:00Z"})
    vazio = tmp_path / "vazio.jsonl"
    vazio.write_text("")
    r = rodar("scripts/cases.py", "reconstruir", caso.name, "--eventos", vazio)
    assert "escopo" in r.stdout


def test_mapa_windows_security_servico_e_log_limpo():
    mapa = miniyaml.load(ROOT / "knowledge/curado/mapas/windows-security.yaml")
    ev = aplicar_mapa({"@timestamp": "2026-01-01T00:00:00Z", "winlog": {"event_id": 4697, "computer_name": "SRV1",
                       "event_data": {"SubjectUserName": "svc", "ServiceFileName": "C:\\x.exe"}}}, mapa, "w:1:1")
    assert (ev["classe"], ev["acao"]) == ("processo", "servico_instalado")
    ev = aplicar_mapa({"@timestamp": "2026-01-01T00:00:00Z", "winlog": {"event_id": 1102}}, mapa, "w:1:2")
    assert ev["acao"] == "log_limpo"


def test_familias_de_fonte():
    from cti.reconstrucao.analises import cobre
    assert cobre(["windows-security"], ["winlogbeat"]) and cobre(["winsec"], ["windows-security"])
    assert not cobre(["sysmon"], ["proxy"])


def test_cobertura_declarada_sem_sonda_e_rebaixada(caso):
    led = Ledger(caso)
    L = led.acrescentar("linha", {"titulo": "t", "capacidade": "C1", "finalidade": "f", "escopo": {"x": 1}})["id"]
    P = led.acrescentar("passo", {"linha": L, "proposito": "p"})["id"]
    dados = caso / "ev.jsonl"
    dados.write_text(json.dumps({"timestamp": "2026-01-01T00:00:00Z", "host": "h1", "user": "u1"}) + "\n")
    rodar("scripts/motorctl", "ingerir", dados, "--caso", caso.name, "--mapa", "generico")
    r = rodar("scripts/motorctl", "tecnica", "estatistica.stacking", "--caso", caso.name, "--passo", P, "--params",
              json.dumps({"chave": ["host"], "filtro": {"campos": {"host": "nao-existe"}},
                          "cobertura": "verificada(positivo, h1, 2026-01-01)"}), check=False)
    x = [r for r in Ledger(caso).ler() if r["tipo"] == "resultado"][-1]
    assert x["cobertura"] == "nao-verificada"
    assert any("sem sonda" in a for a in x.get("avisos", []))


def test_lexico_de_negativa_inclui_ausencia_de_evidencia():
    from cti import vocab
    neg = vocab("grounding.lexicos.negativa") or vocab("relatorio.lexicos.negativa") or []
    if not neg:
        import cti
        v = cti.curado("vocabulario.yaml")
        neg = next(x["negativa"] for x in _todos(v) if isinstance(x, dict) and "negativa" in x
                   and isinstance(x["negativa"], list))
    assert "ausência de evidência" in neg and "sem hit" in neg


def _todos(v):
    if isinstance(v, dict):
        yield v
        for x in v.values():
            yield from _todos(x)
    elif isinstance(v, list):
        for x in v:
            yield from _todos(x)
