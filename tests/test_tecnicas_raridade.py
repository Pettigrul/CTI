"""Técnicas `raridade.*` stdlib: prevalência, first seen e poda de hubs (R-T1: raro e novo com denominador)."""
import importlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "fixtures" / "tecnicas"))
import sinteticos as S  # noqa: E402

prev = importlib.import_module("cti.motor.tecnicas.raridade_prevalencia")
fs = importlib.import_module("cti.motor.tecnicas.raridade_first_seen")
poda = importlib.import_module("cti.motor.tecnicas.raridade_poda_hubs")

HOSTS = [f"ws{k:02d}" for k in range(20)]


def _processos(raro=True):
    g, evs = S.Gerador(), []
    for k, h in enumerate(HOSTS):
        evs.append(g.ev(S.T0 + k, host=h, classe="processo", processo__nome="explorer.exe",
                        processo__pai_nome="userinit.exe"))
        evs.append(g.ev(S.T0 + 100 + k, host=h, classe="processo", processo__nome="chrome.exe",
                        processo__pai_nome="explorer.exe"))
    if raro:
        evs.append(g.ev(S.T0 + 500, host="ws07", classe="processo", processo__nome="certutil.exe",
                        processo__pai_nome="winword.exe"))
    return evs


# --- prevalência ----------------------------------------------------------------------------------------------

def test_prevalencia_positivo_com_populacao_declarada():
    out = S.contrato(prev.executar(_processos(), {"valor": "processo.nome", "populacao": 20,
                                                  "populacao_fonte": "inventario-teste"}, {}))
    assert [i["chave"] for i in out["itens"]] == ["certutil.exe"]
    assert out["itens"][0]["subescores"] == {"prevalencia": 0.05, "entidades_com_valor": 1, "populacao": 20}
    assert out["denominador"]["populacao_tipo"] == "declarada" and out["avisos"] == []


def test_prevalencia_negativo_valor_comum():
    out = S.contrato(prev.executar(_processos(raro=False), {"valor": "processo.nome", "populacao": 20}, {}))
    assert out["itens"] == [] and out["observacao"] == "nao-observado"


def test_prevalencia_vistas_declara_superestimativa():
    out = S.contrato(prev.executar(_processos(), {"valor": "processo.nome"}, {}))
    assert out["denominador"]["populacao_tipo"] == "vistas"
    assert "pre_requisito_ausente(populacao)" in out["avisos"]


def test_prevalencia_chave_composta_pai_filho():
    out = prev.executar(_processos(), {"valor": ["processo.pai_nome", "processo.nome"], "populacao": 20}, {})
    assert [i["chave"] for i in out["itens"]] == ["winword.exe|certutil.exe"]


def test_prevalencia_insuficiente_truncado_e_populacao_pequena():
    assert prev.executar(_processos(), {"valor": "processo.nome"}, {"truncado": True})["insuficiente"] == \
        "entrada-truncada"
    poucos = [e for e in _processos() if e["campos"]["host"] in ("ws01", "ws07")]
    assert prev.executar(poucos, {"valor": "processo.nome"}, {})["insuficiente"] == "populacao-pequena"


def test_prevalencia_determinismo():
    evs = _processos()
    assert prev.executar(evs, {"valor": "processo.nome"}, {}) == \
        prev.executar(list(reversed(evs)), {"valor": "processo.nome"}, {})


# --- first seen -----------------------------------------------------------------------------------------------

APR = {"de": S.iso(S.T0), "ate": S.iso(S.T0 + 7 * S.D)}


def _historico(novo=True, dias=8):
    g, evs = S.Gerador(), []
    for d in range(dias):
        for h in ("ws01", "ws02", "ws03"):
            evs.append(g.ev(S.T0 + d * S.D + 3600, host=h, classe="processo", processo__nome="svchost.exe"))
    if novo:
        evs.append(g.ev(S.T0 + 7 * S.D + 7200, host="ws02", classe="processo", processo__nome="rclone.exe"))
        evs.append(g.ev(S.T0 + 7 * S.D + 7300, host="ws02", classe="processo", processo__nome="rclone.exe"))
    return evs


def test_first_seen_positivo():
    out = S.contrato(fs.executar(_historico(), {"valor": "processo.nome", "aprendizado": APR}, {}))
    assert [i["chave"] for i in out["itens"]] == ["ws02|rclone.exe"]
    it = out["itens"][0]
    assert it["subescores"]["first_seen"] == S.iso(S.T0 + 7 * S.D + 7200) and it["subescores"]["eventos"] == 2
    assert out["aprendizado"]["dias_efetivos"] == round(7.0 - 3600 / S.D, 6)  # começa no 1º evento, não no 'de'
    assert out["denominador"]["chaves_no_baseline"] == 3


def test_first_seen_negativo_valor_conhecido():
    out = S.contrato(fs.executar(_historico(novo=False), {"valor": "processo.nome", "aprendizado": APR}, {}))
    assert out["itens"] == []


def test_first_seen_cold_start_nao_afirma_novo():
    curto = {"de": S.iso(S.T0 + 6 * S.D), "ate": S.iso(S.T0 + 7 * S.D)}
    out = S.contrato(fs.executar(_historico(), {"valor": "processo.nome", "aprendizado": curto}, {}))
    assert out["insuficiente"] == "cold-start" and out["itens"] == []
    assert out["aprendizado"]["cold_start"] is True


def test_first_seen_baseline_persistente_e_truncado():
    out = fs.executar(_historico(), {"valor": "processo.nome", "aprendizado": APR,
                                     "baseline_vistos": ["ws02|rclone.exe"]}, {})
    assert out["itens"] == []
    assert fs.executar(_historico(), {"valor": "processo.nome", "aprendizado": APR},
                       {"truncado": True})["insuficiente"] == "entrada-truncada"


def test_first_seen_determinismo():
    evs = _historico()
    p = {"valor": "processo.nome", "aprendizado": APR}
    assert fs.executar(evs, p, {}) == fs.executar(list(reversed(evs)), p, {})


# --- poda de hubs ---------------------------------------------------------------------------------------------

def _conexoes(hub=True):
    g, evs = S.Gerador(), []
    for k, h in enumerate(HOSTS):
        if hub and k < 18:
            evs.append(g.ev(S.T0 + k, host=h, classe="rede", dst_ip="198.51.100.10"))
        evs.append(g.ev(S.T0 + 100 + k, host=h, classe="rede", dst_ip="192.0.2.53"))
    evs.append(g.ev(S.T0 + 999, host="ws05", classe="rede", dst_ip="203.0.113.66"))
    return evs


def test_poda_positivo_conta_por_motivo():
    out = S.contrato(poda.executar(_conexoes(), {"campo": "dst_ip", "hubs_conhecidos": ["192.0.2.53"]}, {}))
    motivos = {i["chave"]: i["motivo"] for i in out["itens"]}
    assert motivos == {"192.0.2.53": "hub-conhecido", "198.51.100.10": "fracao-populacao"}
    assert out["podados"] == {"fracao-populacao": 1, "hub-conhecido": 1}
    assert "203.0.113.66" not in out["detalhe"]["exclusao"]["valores"]
    assert out["denominador"]["nos_mantidos"] == 1 and out["avisos"] == []


def test_poda_negativo_destino_raro_fica():
    out = S.contrato(poda.executar(_conexoes(hub=False), {"campo": "dst_ip", "fracao_max": 1.0,
                                                          "hubs_conhecidos": []}, {}))
    assert out["itens"] == [] and out["podados"] == {}
    assert "pre_requisito_ausente(hubs_conhecidos)" in out["avisos"]


def test_poda_grau_max_e_determinismo():
    evs = _conexoes()
    p = {"campo": "dst_ip", "grau_max": 10, "fracao_max": 1.0}
    out = poda.executar(evs, p, {})
    assert out["podados"] == {"grau": 2}
    assert out == poda.executar(list(reversed(evs)), p, {})
