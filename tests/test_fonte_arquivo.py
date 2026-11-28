"""Adaptador arquivo e conhecimento curado da fonte (mapas UDM/Datadog, tipos UDM, cartões YARA-L e Datadog)."""
import glob
import hashlib
import json
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures" / "fonte"))
import apoio  # noqa: E402

from cti import fonte, miniyaml  # noqa: E402
from cti.evento import ACOES, CAMPOS, CLASSES, aplicar_mapa  # noqa: E402
from cti.ledger import Ledger  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
CURADO = ROOT / "knowledge" / "curado"
ARQS = ["mapas/secops-udm.yaml", "mapas/datadog-logs.yaml", "udm-event-types.yaml", *[
    str(Path(p).relative_to(CURADO)) for p in sorted(glob.glob(str(CURADO / "yaral" / "*.yaml")) +
                                                      glob.glob(str(CURADO / "datadog" / "*.yaml")))]]


@pytest.mark.parametrize("rel", ARQS)
def test_yaml_no_subconjunto_do_miniyaml(rel):
    p = CURADO / rel
    assert miniyaml.load(p) == yaml.safe_load(p.read_text())


@pytest.mark.parametrize("nome", ["secops-udm", "datadog-logs"])
def test_mapas_usam_vocabulario(nome):
    m = miniyaml.load(CURADO / "mapas" / f"{nome}.yaml")
    assert m["fonte"] == nome
    assert set(m["campos"]) <= set(CAMPOS), set(m["campos"]) - set(CAMPOS)
    de_regra = set()
    for r in m["classificacao"]:
        assert r["classe"] in CLASSES
        assert set(r.get("campos") or {}) <= set(CAMPOS)
        de_regra |= set(r.get("campos") or {})
    for e in m["entidades"]:
        assert e["campo"] in set(m["campos"]) | de_regra


def test_classificacao_udm_igual_a_tabela_de_tipos():
    tipos = miniyaml.load(CURADO / "udm-event-types.yaml")
    mapa = miniyaml.load(CURADO / "mapas" / "secops-udm.yaml")
    for tipo, alvo in tipos["tipos"].items():
        ev = aplicar_mapa({"metadata": {"event_type": tipo, "event_timestamp": "2026-11-20T00:00:00Z"}}, mapa, "t:0:0")
        assert (ev["classe"], ev["acao"]) == (alvo["classe"], alvo["acao"]), tipo
        if alvo["acao"] in ACOES.get(alvo["classe"], []):
            pass  # ação sugerida do vocabulário; as demais são verbos novos declarados na tabela
    ev = aplicar_mapa({"metadata": {"event_type": "USER_LOGIN"}, "security_result": [{"action": "BLOCK"}],
                       "target": {"user": {"userid": "Svc-Backup"}}, "principal": {"user": {"userid": "x"}}},
                      mapa, "t:0:1")
    assert ev["acao"] == "logon_falha" and ev["resultado"] == "falha"
    assert ev["campos"]["usuario"] == "Svc-Backup"  # USER_LOGIN: a conta que autentica (pedido do detctl, G3)


def test_udm_process_open_alvo():
    mapa = miniyaml.load(CURADO / "mapas" / "secops-udm.yaml")
    ev = aplicar_mapa({"metadata": {"event_type": "PROCESS_OPEN"},
                       "principal": {"process": {"file": {"full_path": "C:\\x\\mimi.exe"}}},
                       "target": {"process": {"file": {"full_path": "C:\\Windows\\System32\\lsass.exe"}}}}, mapa, "t:0:2")
    assert ev["acao"] == "process_access" and ev["campos"]["processo.alvo_nome"] == "lsass.exe"


def test_exemplos_declaram_parametros():
    import re
    for p in ("yaral/exemplos.yaml", "datadog/exemplos.yaml"):
        for ex in miniyaml.load(CURADO / p)["exemplos"]:
            usados = set(re.findall(r"\{\{(\w+)\}\}", ex.get("texto", "") + ex.get("corpo", "")))
            assert usados == set(ex["parametros"]), ex["id"]
            if ex.get("corpo"):
                json.loads(ex["corpo"])
    for ex in miniyaml.load(CURADO / "yaral/exemplos.yaml")["exemplos"]:
        texto = ex["texto"]
        for k in ex["parametros"]:
            texto = texto.replace("{{" + k + "}}", "X")
        v = fonte.obter("secops").validar(fonte.normalizar_consulta(texto, janela="2026-11-20T00:00:00Z/2026-11-21T00:00:00Z"))
        assert not [e for e in v["erros"] if "regra" in e or "aspas" in e or "parênteses" in e], (ex["id"], v["erros"])


def test_arquivo_count_first_evidencia_e_bruto_original(casos):
    c, L, P = apoio.novo_caso(casos)
    arq = apoio.escrever_jsonl(c / "raw" / "export" / "sysmon.jsonl", apoio.registros_udm())
    with open(arq, "a") as fh:
        fh.write("{linha quebrada\n")
    f = fonte.obter("arquivo", caminho=str(arq), mapa="secops-udm", rotulo="sysmon-wks")
    q = {"filtro": {"classe": "processo", "campos": {"processo.linha_comando": "~rundll32"}}}
    r = f.executar(q, c, P, janela=apoio.JANELA, max_linhas=5)
    assert r["execucao"] == "parcial(truncado)" and r["linhas_totais"] > 5 and r["linhas_devolvidas"] == 5
    e = Ledger(c).por_id()[r["evidencia"]]
    assert e["raw_sha256"] == hashlib.sha256(arq.read_bytes()).hexdigest() and e["fonte"] == "sysmon-wks"
    assert e["raw_ref"].startswith("raw/telemetria/") and e["raw_ref"].endswith(".jsonl")
    assert e["transformacoes"] == ["aplicar_mapa:secops-udm"]
    ref = r["dado_nao_confiavel"]["amostra"][0]["ev_ref"]
    assert ref.startswith(f"sysmon-wks:{e['raw_sha256'][:8]}:")
    assert any("rejeitado" in a for a in r["avisos"])
    zero = f.executar({"filtro": {"campos": {"processo.linha_comando": "~users\\\\public"}}}, c, P, janela=apoio.JANELA)
    assert zero["execucao"] == "completo" and zero["observacao"] == "nao-observado"
    assert zero["cobertura"] == "nao-verificada"


def test_arquivo_recusa_forma_nativa_e_filtro_invalido(casos):
    c, L, P = apoio.novo_caso(casos)
    arq = apoio.escrever_jsonl(c / "x.jsonl", apoio.registros_udm()[:3])
    f = fonte.obter("arquivo", caminho=str(arq), mapa="secops-udm")
    assert not f.validar("SELECT * FROM eventos")["ok"]
    v = f.validar({"filtro": {"classe": "bogus", "ts_de": "x"}})
    assert not v["ok"] and len(v["erros"]) == 2
    v = f.validar({"filtro": {}})
    assert v["ok"] and "janela do arquivo" in v["avisos"][-1]


def test_arquivo_descrever_mede_presenca(casos):
    c, L, P = apoio.novo_caso(casos)
    arq = apoio.escrever_jsonl(c / "x.jsonl", apoio.registros_udm())
    m = fonte.obter("arquivo", caminho=str(arq), mapa="secops-udm").descrever()
    pres = m["camadas"]["presenca"]["valor"]
    assert pres["ts_min"].startswith("2026-11-18") and pres["n_rejeitados"] == 0
    assert "processo.linha_comando" in m["camadas"]["schema"]["valor"]
