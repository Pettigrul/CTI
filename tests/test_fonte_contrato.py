"""Contrato de fonte: só leitura por construção (N0), manifesto em camadas, plano e fontes.yaml do caso."""
import inspect
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures" / "fonte"))
import servidor  # noqa: E402

from cti import fonte  # noqa: E402
from cti.fonte import caso as FC  # noqa: E402
from cti.fonte.base import CAMADAS, ConsultaInvalida, normalizar_consulta  # noqa: E402
from cti.fonte.http import Cliente, EscritaRecusada  # noqa: E402

ESCRITA = ("criar", "create", "update", "atualizar", "delete", "apagar", "remover", "publicar", "publish", "ingest",
           "ingerir", "gravar_regra", "escrever", "write", "patch", "put", "upsert", "test_rule", "retrohunt")


@pytest.fixture
def credenciais(monkeypatch):
    monkeypatch.setenv("SECOPS_ACCESS_TOKEN", "tok-teste-nao-real")
    monkeypatch.setenv("SECOPS_PROJECT", "p")
    monkeypatch.setenv("SECOPS_REGION", "us")
    monkeypatch.setenv("SECOPS_INSTANCE", "i")
    monkeypatch.setenv("DD_API_KEY", "ddapi-teste-nao-real")
    monkeypatch.setenv("DD_APP_KEY", "ddapp-teste-nao-real")


def test_nenhum_metodo_de_escrita_nos_adaptadores():
    for nome in fonte.adaptadores():
        cls = type(fonte.obter(nome, caminho="x")) if nome == "arquivo" else type(fonte.obter(nome))
        publicos = [m for m, _ in inspect.getmembers(cls, callable) if not m.startswith("_")]
        assert {"descrever", "validar", "executar", "amostrar"} <= set(publicos)
        assert not [m for m in publicos if any(m.lower() == p or m.lower().startswith(p + "_") or
                                               m.lower().endswith("_" + p) for p in ESCRITA)], (nome, publicos)


@pytest.mark.parametrize("nome,metodo,caminho", [
    ("secops", "POST", "/v1alpha/projects/p/locations/us/instances/i/rules"),
    ("secops", "PATCH", "/v1alpha/projects/p/locations/us/instances/i/rules/ru_1"),
    ("secops", "DELETE", "/v1alpha/projects/p/locations/us/instances/i/referenceLists/l1"),
    ("secops", "POST", "/v1alpha/projects/p/locations/us/instances/i/referenceLists"),
    ("secops", "POST", "/v1alpha/projects/p/locations/us/instances/i/legacy:legacyRunTestRule"),
    ("secops", "POST", "/v1alpha/projects/p/locations/us/instances/i/events:import"),
    ("secops", "GET", "/v1alpha/projects/p/locations/us/instances/i/rules"),
    ("secops", "POST", "/v1alpha/projects/p/locations/us/instances/i:udmSearch"),
    ("secops", "GET", "/v1alpha/projects/outro/locations/us/instances/x:udmSearch"),
    ("datadog", "POST", "/api/v2/security_monitoring/rules"),
    ("datadog", "POST", "/api/v2/security_monitoring/rules/test"),
    ("datadog", "PUT", "/api/v1/logs/config/indexes/main"),
    ("datadog", "DELETE", "/api/v1/dashboard/abc"),
    ("datadog", "POST", "/api/v1/monitor"),
    ("datadog", "POST", "/api/v2/logs"),
    ("datadog", "POST", "/api/v2/siem-historical-detections/jobs"),
    ("datadog", "GET", "/api/v2/logs/events/search"),
    ("datadog", "POST", "/api/v2/logs/events/search/../../security_monitoring/rules"),
])
def test_n0_endpoint_fora_da_allowlist_e_recusado_sem_rede(credenciais, nome, metodo, caminho):
    with servidor.Servidor(lambda req: (200, None, {})) as s:
        f = fonte.obter(nome, base_url=s.url)
        c = Cliente(s.url, f.allowlist(), cabecalhos=lambda: {})
        with pytest.raises(EscritaRecusada):
            c.requisitar(metodo, caminho, corpo={"x": 1})
        assert s.requisicoes == [], "nenhuma requisição pode chegar ao SIEM"


def test_allowlist_so_tem_leitura(credenciais):
    for nome in ("secops", "datadog"):
        for metodo, rx in fonte.obter(nome).allowlist():
            assert metodo in ("GET", "POST")
            if metodo == "POST":  # POST só nas rotas de busca/agregação do Datadog, que não alteram estado
                assert rx in (r"/api/v2/logs/events/search", r"/api/v2/logs/analytics/aggregate"), rx


def test_http_sem_tls_so_local():
    with pytest.raises(ValueError):
        Cliente("http://siem.exemplo.test", [])
    Cliente("http://127.0.0.1:9", [])
    Cliente("https://chronicle.us.rep.googleapis.com", [])


def test_descrever_manifesto_em_camadas_estatico(monkeypatch):
    for v in ("SECOPS_ACCESS_TOKEN", "DD_API_KEY", "DD_APP_KEY", "DD_APPLICATION_KEY"):
        monkeypatch.delenv(v, raising=False)
    for nome in ("secops", "datadog"):
        m = fonte.obter(nome).descrever()
        assert set(CAMADAS) <= set(m["camadas"])
        assert m["credencial"]["estado"] == "nao-disponivel"
        assert m["somente_leitura"]["allowlist"]
        for s in m["superficies"]:
            assert s["origem"]["tipo"] == "manifesto-estatico" and s["origem"]["data"] == "2026-11-27"
            assert s["origem"]["url"] and s["estado"] == "nao-verificado"
        assert not any(v in json.dumps(m) for v in ("tok-", "ddapi-", "ddapp-"))
    sec = {s["id"]: s for s in fonte.obter("secops").descrever()["superficies"]}
    assert sec["busca"]["max_linhas"] == 10000 and sec["estatistica"]["janela_max_dias"] == 90
    dd = {s["id"]: s for s in fonte.obter("datadog").descrever()["superficies"]}
    assert dd["busca"]["pagina_max"] == 1000 and dd["agregacao"]["max_linhas"] == 10000


def test_descrever_api_secops_viewer_sem_permissao_no_catalogo(credenciais):
    with servidor.Servidor(servidor.secops(cenario="viewer")) as s:
        m = fonte.obter("secops", base_url=s.url).descrever(api=True)
    assert m["camadas"]["catalogo"]["estado"] == "sem-permissao"
    assert m["camadas"]["restricao"]["valor"]["dataRetentionDuration"] == "31536000s"


def test_descrever_api_datadog_indices(credenciais):
    with servidor.Servidor(servidor.datadog()) as s:
        m = fonte.obter("datadog", base_url=s.url).descrever(api=True)
    assert [i["name"] for i in m["camadas"]["catalogo"]["valor"]] == ["main", "security"]
    assert m["camadas"]["restricao"]["valor"]["rate_limited"] == ["security"]


def test_plano_normalizado():
    c = normalizar_consulta('{"filtro": {"classe": "processo"}}', janela="2026-11-20T00:00:00Z/2026-11-21T00:00:00Z")
    assert c["forma"] == "comum" and c["janela"]["de"] == "2026-11-20T00:00:00.000Z"
    assert normalizar_consulta("metadata.event_type = \"X\"")["forma"] == "nativa"
    with pytest.raises(ConsultaInvalida):
        normalizar_consulta("x", janela="2026-11-20")


@pytest.mark.parametrize("nome,consulta,trecho", [
    ("secops", "rule x {\n meta:\n events:\n  $e.metadata.event_type = \"X\"\n condition:\n  $e\n}", "regra YARA-L"),
    ("secops", '{"filtro": {"campos": {"processo.nome": "~^pwsh"}}}', "sem tradução exata"),
    ("datadog", '{"filtro": {"campos": {"processo.linha_comando": "x"}}}', "não é produzido pelo mapa"),
    ("secops", 'principal.hostname = "a', "aspas"),
    ("datadog", "@usr.id:(ana OR bruno", "parênteses"),
])
def test_validar_local_recusa(credenciais, nome, consulta, trecho):
    v = fonte.obter(nome).validar(normalizar_consulta(consulta, janela="2026-11-20T00:00:00Z/2026-11-21T00:00:00Z"))
    assert not v["ok"] and any(trecho in e for e in v["erros"]), v["erros"]


def test_validar_exige_janela_e_respeita_limite(credenciais):
    f = fonte.obter("secops")
    assert any("janela obrigatória" in e for e in f.validar('metadata.event_type = "X"')["erros"])
    v = f.validar(normalizar_consulta('metadata.event_type = "X"', janela="2026-01-01T00:00:00Z/2026-06-01T00:00:00Z"))
    assert any("acima do limite de 90" in e for e in v["erros"])
    assert fonte.obter("datadog").validar(normalizar_consulta("*", janela="2026-11-20T00:00:00Z/2026-11-21T00:00:00Z"))["ok"]


def test_fontes_yaml_valida_e_recusa_segredo(tmp_path):
    ok = {"fontes": [{"nome": "dd-prod", "adaptador": "datadog", "config": {"site": "datadoghq.com"},
                      "retencao_dias": 15, "latencia_horas": 1, "fronteira": "canal-cliente",
                      "populacao_esperada": {"entidade": "host", "denominador": "inventario", "ref": "inventario.yaml#web"},
                      "campos": ["host", "usuario"]}]}
    assert FC.validar(ok) == []
    ruim = {"fontes": [{"nome": "dd", "adaptador": "datadog", "config": {"api_key": "x"}},
                       {"nome": "s", "adaptador": "secops", "config": {"cred": "Bearer abc"}},
                       {"nome": "s", "adaptador": "splunk", "populacao_esperada": {"entidade": "host",
                                                                                  "denominador": "declarado",
                                                                                  "valores": ["a"]}}]}
    erros = " | ".join(FC.validar(ruim))
    assert "api_key" in erros and "credencial" in erros and "Bearer" not in erros
    assert "cred" in erros and "nome repetido" in erros and "splunk" in erros and "decisao" in erros
    (tmp_path / "fontes.yaml").write_text(
        "fontes:\n  - nome: sysmon\n    adaptador: arquivo\n    config: {caminho: raw/x.jsonl, mapa: secops-udm}\n"
        "    retencao_dias: 30\n    populacao_esperada:\n      entidade: host\n      denominador: declarado\n"
        "      decisao: D-0001\n      valores: [wks-001, wks-002]\n")
    f = FC.fonte(tmp_path, "sysmon")
    assert FC.populacao(f)["valores"] == ["wks-001", "wks-002"]
    a = FC.instanciar(f, caso_dir=tmp_path)
    assert a.rotulo == "sysmon" and str(a.caminho).startswith(str(tmp_path))


def test_inventario_em_knowledge_ambiente(tmp_path, monkeypatch):
    monkeypatch.setenv("CTI_KNOWLEDGE", str(tmp_path))
    (tmp_path / "ambiente").mkdir()
    (tmp_path / "ambiente" / "inventario.yaml").write_text("estacoes: [wks-001, wks-002]\nweb:\n  - web-01\n")
    (tmp_path / "ambiente" / "inventario.csv").write_text("host,dono\nweb-01,ti\nweb-02,ti\n")
    assert FC.carregar_inventario("inventario.yaml#estacoes") == ["wks-001", "wks-002"]
    assert FC.carregar_inventario("inventario.csv#host") == ["web-01", "web-02"]
    with pytest.raises(FileNotFoundError):
        FC.carregar_inventario("nao-existe.yaml")
