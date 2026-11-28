"""Adaptador mock (RF-10, ROADMAP H-12): cada perfil reproduz o estado de execução e o motivo da sonda que declara."""
import hashlib
import ipaddress
import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures" / "fonte"))
import apoio  # noqa: E402
from conftest import rodar  # noqa: E402

from cti import fonte  # noqa: E402
from cti.fonte import caso as FC  # noqa: E402
from cti.fonte.mock import FalhaLeitura, gerar, perfis, resolver  # noqa: E402
from cti.ledger import Ledger  # noqa: E402

J = "2026-11-20T00:00:00Z/2026-11-21T00:00:00Z"
FILTRO = '{"filtro": {"classe": "processo"}}'
ESCOPO = {"entidade": "host", "janela": J,
          "requisito": {"filtro": {"classe": "processo", "acao": "process_start"},
                        "campos": ["processo.linha_comando", "processo.hash"]}}
CONTROLE = {"tipo": "declarado", "decisao": "D-0001"}
PERFIS = perfis()["perfis"]
MOTIVO_LACUNA = {"parcial(cota)": "parcial(cota)", "parcial(timeout)": "parcial(timeout)",
                 "falhou(sem-credencial)": "falhou(sem-credencial)",
                 "nao-executado(sem-credencial)": "falhou(sem-credencial)",
                 "parcial(sem-permissao)": "insuficiente(sem-permissao)"}


def test_perfis_cobrem_todo_motivo_e_estado():
    from cti import vocab
    motivos = set(vocab("eixos.cobertura_insuficiente"))
    esperados = {p["espera"]["sonda"] for p in PERFIS.values()}
    cobertos = {m for s in esperados if s.startswith("insuficiente(") for m in s[13:-1].split("|")}
    assert motivos <= cobertos, motivos - cobertos
    execs = {p["espera"]["execucao"] for p in PERFIS.values()}
    assert {"completo", "parcial(truncado)", "parcial(sem-permissao)", "parcial(cota)", "parcial(timeout)",
            "falhou(sem-credencial)", "nao-executado(sem-credencial)"} <= execs


@pytest.mark.parametrize("nome", sorted(PERFIS))
def test_executar_por_perfil(casos, nome):
    c, L, P = apoio.novo_caso(casos, f"2026-11-28-mock-{nome}")
    r = fonte.obter("mock", perfil=nome).executar(FILTRO, c, P, janela=J)
    esp = PERFIS[nome]["espera"]
    assert r["execucao"] == esp["execucao"], r
    assert r["cobertura"] != "verificada"  # o adaptador nunca afirma verificada
    led = Ledger(c)
    assert led.verificar_cadeia()[0]
    reg = led.por_id()
    x = reg[r["resultado"]]
    assert x["autor"] == "ferramenta:fonte-mock" and x["passo"] == P
    motivo = MOTIVO_LACUNA.get(esp["execucao"])
    if motivo:
        assert [reg[g]["motivo"] for g in r["lacunas"]] == [motivo]
        assert reg[r["lacunas"][0]]["linha"] == L
    else:
        assert not r["lacunas"]
    if r["evidencia"]:
        e = reg[r["evidencia"]]
        bruto = (c / e["raw_ref"]).read_bytes()
        assert hashlib.sha256(bruto).hexdigest() == e["raw_sha256"]
        doc = json.loads(bruto)
        assert doc["perfil"] == nome and e["adaptador"] == "mock" and e["plataforma"] == "mock:google-secops"
        assert len(doc["registros"]) == r["linhas_devolvidas"]


@pytest.mark.parametrize("nome", sorted(PERFIS))
def test_sonda_por_perfil_pela_cli(casos, nome):
    c, L, P = apoio.novo_caso(casos, f"2026-11-28-sonda-{nome}")
    r = rodar("scripts/fonte", "sonda", "--caso", c.name, "--passo", P, "--fonte", "mock", "--perfil", nome,
              "--escopo", json.dumps(ESCOPO), "--controle", json.dumps(CONTROLE), "--agora", "2026-11-28T00:00:00Z",
              check=False)
    out = json.loads(r.stdout)
    esp = PERFIS[nome]["espera"]["sonda"]
    reg = Ledger(c).por_id()
    if esp == "lacuna":  # a leitura falhou: lacuna gravada, sem sonda e sem leitura vazia em silêncio
        assert r.returncode == 1 and out["lacuna"] and reg[out["lacuna"]]["classe"] == "lacuna-telemetria"
        assert out["execucao"] == PERFIS[nome]["espera"]["execucao"].replace("nao-executado", "falhou")
        return
    assert r.returncode == 0, r.stdout
    if esp == "verificada":
        assert out["cobertura"].startswith("verificada(controle=declarado, populacao=10/10"), out["cobertura"]
    else:
        assert out["cobertura"] == esp, out
        motivos = {reg[g]["motivo"] for g in out["lacunas"]}  # população global parcial não vira lacuna própria
        assert motivos and motivos <= {f"insuficiente({m})" for m in esp[13:-1].split("|")}, motivos
    assert out["origem_eventos"] == "fonte" and out["evidencias"]
    e = reg[out["evidencias"][0]]
    assert e["adaptador"] == "mock" and json.loads((c / e["raw_ref"]).read_bytes())["operacao"] == "sonda"


def test_campo_fora_do_schema_nao_executa(casos):
    c, L, P = apoio.novo_caso(casos)
    r = fonte.obter("mock", perfil="sem-campo").executar(
        '{"filtro": {"classe": "processo", "campos": {"processo.hash": "*"}}}', c, P, janela=J)
    assert r["execucao"] == PERFIS["sem-campo"]["espera"]["filtro_no_campo"] == "nao-executado(validacao)"
    assert any("fora do schema" in a for a in r["avisos"]) and r["evidencia"] is None


def test_validacao_que_exigiria_escrita(casos):
    c, L, P = apoio.novo_caso(casos)
    regra = 'rule x {\n meta:\n events:\n  $e.metadata.event_type = "X"\n condition:\n  $e\n}'
    r = fonte.obter("mock").executar(regra, c, P, janela=J)
    assert r["execucao"] == "nao-executado(validacao)" and any("exigiria escrita" in a for a in r["avisos"])
    r = fonte.obter("mock").executar('metadata.event_type = "X"', c, P, janela=J)
    assert r["execucao"] == "nao-executado(validacao)" and any("só a forma comum" in a for a in r["avisos"])


def test_campo_de_rotulo_recusado(casos):
    c, L, P = apoio.novo_caso(casos)
    r = fonte.obter("mock").executar('{"filtro": {"campos": {"gabarito": "malicioso"}}}', c, P, janela=J)
    assert r["execucao"] == "nao-executado(validacao)" and any("rótulo" in a for a in r["avisos"])


def test_chave_desconhecida_no_filtro_e_erro(casos):
    c, L, P = apoio.novo_caso(casos)
    r = fonte.obter("mock").executar('{"filtro": {"processo.nome": "x"}}', c, P, janela=J)
    assert r["execucao"] == "nao-executado(validacao)" and any("campos" in a for a in r["avisos"])


def test_truncado_por_config_e_contagem_exata(casos):
    c, L, P = apoio.novo_caso(casos)
    r = fonte.obter("mock", perfil="completo", max_linhas=3).executar(FILTRO, c, P, janela=J)
    assert r["execucao"] == "parcial(truncado)" and r["linhas_devolvidas"] == 3 and r["linhas_totais"] > 3
    assert Ledger(c).por_id()[r["evidencia"]]["truncado"] is True


def test_amostrar_sem_contagem_tambem_ve_a_falha(casos):
    c, L, P = apoio.novo_caso(casos)
    r = fonte.obter("mock", perfil="cota").amostrar(FILTRO, c, P, janela=J)
    assert r["execucao"] == "parcial(cota)" and r["lacunas"]
    assert Ledger(c).por_id()[r["evidencia"]]["cota"]["retry-after"] == "60"


def test_restricao_parcial_devolve_o_visivel(casos):
    c, L, P = apoio.novo_caso(casos)
    r = fonte.obter("mock", perfil="restricao-parcial").executar('{"filtro": {"entidade": "host:wks-002"}}',
                                                                  c, P, janela=J)
    assert r["execucao"] == "parcial(sem-permissao)" and r["linhas_devolvidas"] == 0
    assert any("ocultou" in a for a in r["avisos"])


def test_achado_plantado_e_controle_positivo(casos):
    c, L, P = apoio.novo_caso(casos)
    q = '{"filtro": {"classe": "processo", "campos": {"processo.linha_comando": "~shell32\\\\.dll"}}}'
    r = fonte.obter("mock").executar(q, c, P, janela=J)
    assert r["execucao"] == "completo" and r["observacao"] == "observado" and r["linhas_totais"] > 0
    am = r["dado_nao_confiavel"]["amostra"][0]
    assert am["campos"]["processo.nome"] == "rundll32.exe" and am["ev_ref"].startswith("mock:")


def test_determinismo_e_semente(casos):
    c, L, P = apoio.novo_caso(casos)
    a = fonte.obter("mock").executar(FILTRO, c, P, janela=J)
    b = fonte.obter("mock").executar(FILTRO, c, P, janela=J)
    d = fonte.obter("mock", semente=8).executar(FILTRO, c, P, janela=J)
    assert a["raw_sha256"] == b["raw_sha256"] != d["raw_sha256"]
    assert json.dumps(gerar(resolver("completo"))) == json.dumps(gerar(resolver("completo")))


def test_dados_sinteticos_so_com_ips_de_documentacao_e_dominio_example():
    doc = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    texto = json.dumps(gerar(resolver("completo", adulterar=[{"host": "wks-001", "h": 1}])))
    ips = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", texto))
    assert ips and all(any(ipaddress.ip_address(i) in n for n in doc) for i in ips), ips
    dominios = set(re.findall(r'"(?:hostname)": "([^"]+)"', texto))
    assert dominios and all(d.endswith(".example") for d in dominios), dominios


def test_descrever_catalogo_sem_permissao_e_perfis():
    m = fonte.obter("mock", perfil="catalogo-sem-permissao").descrever()
    assert m["camadas"]["catalogo"]["estado"] == "sem-permissao"
    assert m["perfil"]["nome"] == "catalogo-sem-permissao" and set(PERFIS) == set(m["perfis"])
    assert fonte.obter("mock").descrever()["camadas"]["catalogo"]["valor"] == ["WINDOWS_SECURITY", "WINDOWS_SYSMON"]
    s = fonte.obter("mock", perfil="sem-campo").descrever()["camadas"]["schema"]
    assert "processo.hash" not in s["valor"] and s["nao_registra"] == ["processo.hash"]


def test_perfil_inexistente():
    with pytest.raises(ValueError, match="perfil do mock inexistente"):
        fonte.obter("mock", perfil="nao-existe")


def test_eventos_com_falha_levanta():
    with pytest.raises(FalhaLeitura) as e:
        fonte.obter("mock", perfil="timeout").eventos()
    assert e.value.estado == "timeout"


def test_cli_help_descrever_e_executar(casos):
    assert "mock" in rodar("scripts/fonte", "-h").stdout
    out = json.loads(rodar("scripts/fonte", "descrever", "mock", "--perfil", "buraco").stdout)
    assert out["perfil"]["nome"] == "buraco" and "buraco" in out["perfis"]
    c, L, P = apoio.novo_caso(casos)
    out = json.loads(rodar("scripts/fonte", "executar", "mock", "--perfil", "truncado", "--caso", c.name, "--passo", P,
                           "--consulta", FILTRO, "--janela", J).stdout)
    assert out["execucao"] == "parcial(truncado)" and out["linhas_devolvidas"] == 5
    out = json.loads(rodar("scripts/fonte", "executar", "mock", "--config", '{"perfil": "cota"}', "--caso", c.name,
                           "--passo", P, "--consulta", FILTRO, "--janela", J).stdout)
    assert out["execucao"] == "parcial(cota)"


def test_mock_em_fontes_yaml(casos):
    c, L, P = apoio.novo_caso(casos)
    (c / "fontes.yaml").write_text("fontes:\n  - nome: siem-simulado\n    adaptador: mock\n"
                                   "    config: {perfil: buraco}\n    retencao_dias: 30\n")
    assert FC.validar(FC.ler(c)) == []
    f = FC.instanciar(FC.fonte(c, "siem-simulado"), caso_dir=c)
    assert f.rotulo == "siem-simulado" and f.perfil == "buraco"
    out = json.loads(rodar("scripts/fonte", "sonda", "--caso", c.name, "--passo", P, "--fonte", "siem-simulado",
                           "--escopo", json.dumps(ESCOPO), "--controle", json.dumps(CONTROLE),
                           "--agora", "2026-11-28T00:00:00Z").stdout)
    assert out["cobertura"] == "insuficiente(buraco-temporal)"


def test_mock_sobre_registros_de_arquivo(casos, tmp_path):
    dados = json.loads((Path(__file__).parent / "fixtures" / "fonte" / "secops_udmsearch.json").read_text())
    arq = tmp_path / "eventos.json"
    arq.write_text(json.dumps(dados))
    c, L, P = apoio.novo_caso(casos)
    r = fonte.obter("mock", caminho=str(arq)).executar('{"filtro": {"entidade": "host:wks-001"}}', c, P, janela=J)
    assert r["execucao"] == "completo" and r["linhas_totais"] == 2
