"""detctl: engenharia de detecção offline (C13; ADR 0004, spec §13, contratos §6.14).

Quatro regras de exemplo sobre dados sintéticos (nomes fictícios, IPs de documentação, domínios .example):
DET-001 PowerShell -enc filho de Office (T1059.001), DET-002 password spray (T1110.003), DET-003 acesso ao lsass
(T1003.001) e DET-004 serviço remoto (T1543.003/T1021.002).
"""
import json
import shutil
import socket
import sys
import types
from pathlib import Path

import pytest

from conftest import ROOT, rodar

from cti.deteccao import cli, sha256_arvore
from cti.deteccao import gates as G
from cti.ledger import Ledger

FIX = ROOT / "tests" / "fixtures" / "deteccao"
SNAP = FIX / "snapshots"
CASO_ID = "2026-01-01-teste"
DETS = ["DET-001-powershell-enc-office", "DET-002-password-spray", "DET-003-lsass-acesso", "DET-004-servico-remoto"]


@pytest.fixture
def kb(tmp_path, monkeypatch):
    """Conhecimento isolado: só o vocabulário e a tabela de campos (sem mapas de outras entregas)."""
    d = tmp_path / "knowledge"
    (d / "curado" / "deteccao").mkdir(parents=True)
    shutil.copy(ROOT / "knowledge/curado/vocabulario.yaml", d / "curado/vocabulario.yaml")
    shutil.copy(ROOT / "knowledge/curado/deteccao/campos.yaml", d / "curado/deteccao/campos.yaml")
    monkeypatch.setenv("CTI_KNOWLEDGE", str(d))
    return d


@pytest.fixture
def caso(casos, kb):
    d = casos / CASO_ID
    d.mkdir()
    (d / "case.md").write_text("---\nid: 2026-01-01-teste\nstatus: aberto\n---\n# caso de teste\n")
    Ledger(d).acrescentar("afirmacao", {"texto": "macro do Office lançou PowerShell codificado em ws-fin-012",
                                        "base": "observado", "confianca": "provavel",
                                        "sustentada_por": ["https://intel.example/relatorio-1"]},
                          autor="agente:investigador")
    return d


def copiar(caso_dir, nome):
    destino = caso_dir / "deteccoes" / nome
    shutil.copytree(FIX / nome, destino)
    return destino


def detctl(*args):
    return cli.main([str(a) for a in args])


def gates_de(det_dir):
    return json.loads((det_dir / "gates.json").read_text())


# ------------------------------------------------------------------ as quatro regras
@pytest.mark.parametrize("nome", DETS)
def test_regra_de_exemplo_chega_a_testado_offline(caso, nome, capsys):
    d = copiar(caso, nome)
    assert detctl("validar", CASO_ID, nome[:7]) == 0
    g = gates_de(d)
    for k in ("G1", "G2", "G3", "G4", "G5"):
        assert g["gates"][k]["resultado"] == "aprovado", (k, g["gates"][k])
        assert g["gates"][k]["execucao"] == "completo"
    assert g["gates"]["G6"]["resultado"] == "pendente_online"
    assert g["status_offline"] == "testado-offline"
    assert g["pendente_online"] and g["logica_sha256"] and g["formas_sha256"] and g["fixtures_sha256"]
    assert g["gates"]["G2"]["existencia_tecnica"] == "nao-verificado(sem-catalogo-attack)"
    assert "status: testado-offline" in (d / "regra.yaml").read_text()
    for rel in ("nativo/yaral.txt", "nativo/yaral-config.json", "nativo/datadog.txt", "nativo/datadog-regra.json",
                "README.md"):
        assert (d / rel).exists(), rel
    assert json.loads((d / "nativo/yaral-config.json").read_text()) == {"alerting": False, "enabled": False,
                                                                       "run_frequency": "LIVE"}
    assert json.loads((d / "nativo/datadog-regra.json").read_text())["isEnabled"] is False
    led = Ledger(caso)
    art = [r for r in led.ler() if r["tipo"] == "artefato"]
    assert len(art) == 1 and art[0]["tipo_artefato"] == "deteccao" and art[0]["autor"] == "ferramenta:detctl"
    assert art[0]["caminho"] == f"deteccoes/{nome}" and art[0]["status"] == "testado-offline"
    assert art[0]["sha256"] == sha256_arvore(d)
    assert art[0]["gates"]["G6"] == "pendente_online"
    assert led.verificar_cadeia()[0]


def test_contagens_de_positivo_negativo_e_efetividade(caso):
    for nome in DETS:
        copiar(caso, nome)
        G.validar(caso, caso / "deteccoes" / nome)
    r = {n[:7]: gates_de(caso / "deteccoes" / n)["gates"]["G5"]["resumo"] for n in DETS}
    assert r["DET-001"]["positivos"] == {"word-enc.jsonl": 2}
    assert r["DET-001"]["negativos"] == {"benignos.jsonl": 0, "nativo-sysmon.jsonl": 0}
    assert r["DET-001"]["efetividade"] == {"filtro_estacoes_automacao": {"sem_filtro": 1, "com_filtro": 0}}
    # spray: um disparo para o IP com 10 usuários em 10 min; nada abaixo do limiar, fora da janela ou espalhado
    assert r["DET-002"]["positivos"] == {"spray-10-usuarios.jsonl": 1}
    assert r["DET-002"]["negativos"] == {"abaixo-do-limiar-e-fora-da-janela.jsonl": 0}
    assert r["DET-002"]["efetividade"]["filtro_senha_expirada"] == {"sem_filtro": 1, "com_filtro": 0}
    # lsass: `not 1 of filtro_*` gera dois filtros, cada um com prova própria
    assert set(r["DET-003"]["efetividade"]) == {"filtro_sistema", "filtro_edr"}
    assert r["DET-003"]["efetividade"]["filtro_sistema"] == {"sem_filtro": 2, "com_filtro": 0}
    assert r["DET-004"]["positivos"] == {"sc-e-powershell.jsonl": 2}
    assert r["DET-004"]["efetividade"]["filtro_conta_implantacao"] == {"sem_filtro": 1, "com_filtro": 0}


# ------------------------------------------------------------------ traduções (snapshot)
@pytest.mark.parametrize("det,nome", [("DET-001", DETS[0]), ("DET-002", DETS[1])])
def test_traducao_yaral_e_datadog_igual_ao_snapshot(caso, det, nome, capsys):
    d = copiar(caso, nome)
    assert detctl("validar", CASO_ID, det) == 0
    for arq in ("yaral.txt", "datadog.txt", "datadog-regra.json"):
        assert (d / "nativo" / arq).read_text() == (SNAP / f"{det}-{arq}").read_text(), arq
    capsys.readouterr()
    assert detctl("traduzir", CASO_ID, det, "--alvo", "yaral") == 0
    assert capsys.readouterr().out == (SNAP / f"{det}-yaral.txt").read_text()
    # a tradução é determinística: traduzir de novo não muda as formas nem o status
    assert G.status_calculado(d)[0] == "testado-offline"


def test_traducao_do_spray_usa_match_e_cardinalidade(caso):
    d = copiar(caso, DETS[1])
    G.validar(caso, d)
    y = (d / "nativo/yaral.txt").read_text()
    assert "$src_ip over 10m" in y and "#usuario >= 10" in y and "$e.target.user.userid = $usuario" in y
    p = json.loads((d / "nativo/datadog-regra.json").read_text())
    q = p["queries"][0]
    assert q["aggregation"] == "cardinality" and q["distinctFields"] == ["@usr.name"]
    assert q["groupByFields"] == ["@network.client.ip"] and p["cases"][0]["condition"] == "a >= 10"
    assert p["options"]["evaluationWindow"] == 600


def test_escape_de_valores_nas_traducoes(caso):
    d = copiar(caso, DETS[2])
    G.validar(caso, d)
    y = (d / "nativo/yaral.txt").read_text()
    assert '"C:\\\\Program Files\\\\ContosoEDR\\\\agente.exe" nocase' in y
    assert "`^C:\\\\Windows\\\\System32\\\\`" in y
    dd = (d / "nativo/datadog.txt").read_text()
    assert "@process.executable:C\\:\\\\Program\\ Files\\\\ContosoEDR\\\\agente.exe" in dd
    assert "-(" in dd  # exclusão dos filtros


# ------------------------------------------------------------------ maturidade calculada
def test_editar_logica_ou_fixture_volta_a_candidato(caso, capsys):
    d = copiar(caso, DETS[0])
    G.validar(caso, d)
    assert G.status_calculado(d)[0] == "testado-offline"
    regra = (d / "regra.yaml").read_text()
    # mudar só a linha de status não altera a lógica
    (d / "regra.yaml").write_text(regra.replace("status: testado-offline", "status: candidato"))
    assert G.status_calculado(d)[0] == "testado-offline"
    (d / "regra.yaml").write_text(regra.replace("mspub.exe", "visio.exe"))
    st, motivo = G.status_calculado(d)
    assert st == "candidato" and "logica_sha256" in motivo
    detctl("listar", CASO_ID)
    assert "candidato" in capsys.readouterr().out
    (d / "regra.yaml").write_text(regra)
    assert G.status_calculado(d)[0] == "testado-offline"
    with open(d / "testes/negativos/benignos.jsonl", "a") as f:
        f.write(json.dumps({"ts": "2026-01-01T15:00:00Z", "classe": "processo", "acao": "process_start",
                            "fonte": "sysmon", "campos": {"processo.nome": "notepad.exe"}}) + "\n")
    assert G.status_calculado(d) == ("candidato", "editado depois da validação (fixtures_sha256)")
    (d / "nativo/yaral.txt").write_text((d / "nativo/yaral.txt").read_text() + "\n")
    assert "formas_sha256" in G.status_calculado(d)[1]


def test_regra_que_nao_dispara_reprova_g5(caso):
    """Defeito D07: lint verde e regra que não dispara."""
    d = copiar(caso, DETS[0])
    (d / "regra.yaml").write_text((d / "regra.yaml").read_text().replace('" -enc ", ', ""))
    p = d / "testes/positivos/word-enc.jsonl"
    p.write_text(p.read_text().replace("-enc SQB", "-Enc_ SQB"))
    doc = G.validar(caso, d)
    assert doc["gates"]["G5"]["resultado"] == "reprovado"
    assert any("esperado 2" in x for x in doc["gates"]["G5"]["detalhes"])
    assert doc["status"] == "candidato"
    assert "status: candidato" in (d / "regra.yaml").read_text()


def test_negativo_que_dispara_reprova(caso):
    d = copiar(caso, DETS[2])
    shutil.copy(d / "testes/positivos/dump-por-ferramenta.jsonl", d / "testes/negativos/extra.jsonl")
    doc = G.validar(caso, d)
    assert doc["gates"]["G5"]["resultado"] == "reprovado"
    assert any("negativo extra.jsonl: 2 disparo(s)" in x for x in doc["gates"]["G5"]["detalhes"])


def test_efetividade_de_filtro_exigida_e_conferida(caso):
    d = copiar(caso, DETS[3])
    efet = d / "testes/efetividade/filtro_conta_implantacao.jsonl"
    conteudo = efet.read_text()
    efet.unlink()
    doc = G.validar(caso, d)
    assert any("filtro_conta_implantacao sem prova de efetividade" in x for x in doc["gates"]["G5"]["detalhes"])
    # filtro que não remove nada: o evento dispara mesmo com o filtro
    efet.write_text(conteudo.replace("svc_sccm", "elisa.prado"))
    doc = G.validar(caso, d)
    assert any("o filtro não remove" in x for x in doc["gates"]["G5"]["detalhes"])
    # fixture que nem sem o filtro dispara não prova nada
    efet.write_text(conteudo.replace("create", "query"))
    doc = G.validar(caso, d)
    assert any("nem sem o filtro" in x for x in doc["gates"]["G5"]["detalhes"])
    # arquivo de efetividade sem filtro correspondente
    efet.write_text(conteudo)
    (d / "testes/efetividade/filtro_inexistente.jsonl").write_text(conteudo)
    doc = G.validar(caso, d)
    assert any("filtro_inexistente" in x for x in doc["gates"]["G5"]["detalhes"])
    (d / "testes/efetividade/filtro_inexistente.jsonl").unlink()
    assert G.validar(caso, d)["status"] == "testado-offline"


def test_fixture_nativa_com_mapa(caso):
    d = copiar(caso, DETS[0])
    nativo = json.loads((d / "testes/negativos/nativo-sysmon.jsonl").read_text().splitlines()[1])
    nativo["winlog"]["event_data"]["CommandLine"] = "powershell.exe -w hidden -enc SQBFAFgA"
    (d / "testes/positivos/nativo.jsonl").write_text(json.dumps({"_meta": {"mapa": "sysmon-teste", "disparos": 1}})
                                                     + "\n" + json.dumps(nativo) + "\n")
    doc = G.validar(caso, d)
    assert doc["gates"]["G5"]["resumo"]["positivos"]["nativo.jsonl"] == 1
    assert doc["status"] == "testado-offline"
    (d / "testes/positivos/sem-mapa.jsonl").write_text(json.dumps(nativo) + "\n")
    doc = G.validar(caso, d)
    assert any("evento nativo sem mapa" in x for x in doc["gates"]["G5"]["detalhes"])


# ------------------------------------------------------------------ G1–G4
def test_g1_chave_duplicada_e_condicao_invalida(caso):
    d = copiar(caso, DETS[0])
    original = (d / "regra.yaml").read_text()
    (d / "regra.yaml").write_text(original.replace("nivel: alto\n", "nivel: alto\nnivel: baixo\n"))
    doc = G.validar(caso, d)
    assert doc["gates"]["G1"]["resultado"] == "reprovado"
    assert "chave repetida 'nivel'" in doc["gates"]["G1"]["detalhes"][0]
    assert doc["gates"]["G5"]["resultado"].startswith("nao-verificado")
    (d / "regra.yaml").write_text(original.replace("and not filtro_estacoes_automacao", "and not sel_inexistente"))
    doc = G.validar(caso, d)
    assert any("seleção inexistente" in x for x in doc["gates"]["G1"]["detalhes"])
    (d / "regra.yaml").write_text(original.replace("origem: {caso: 2026-01-01-teste, afirmacoes: [A-0001]",
                                                   "origem: {caso: 2026-01-01-teste, afirmacoes: [A-0099]"))
    doc = G.validar(caso, d)
    assert any("A-0099" in x for x in doc["gates"]["G1"]["detalhes"])


def test_g2_taxonomia(caso, kb):
    d = copiar(caso, DETS[0])
    original = (d / "regra.yaml").read_text()
    (d / "regra.yaml").write_text(original.replace("tatica: execution, tecnicas: [T1059.001]",
                                                   "tatica: execucao, tecnicas: [T1059.1]"))
    doc = G.validar(caso, d)
    det = " ".join(doc["gates"]["G2"]["detalhes"])
    assert doc["gates"]["G2"]["resultado"] == "reprovado" and "execucao" in det and "T1059.1" in det
    # com bundle STIX local: existência e revogação conferidas
    bundle = {"type": "bundle", "objects": [
        {"type": "attack-pattern", "external_references": [{"source_name": "mitre-attack", "external_id": "T1059.001"}],
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}]},
        {"type": "attack-pattern", "revoked": True,
         "external_references": [{"source_name": "mitre-attack", "external_id": "T1086"}]}]}
    (kb / "catalogo/attack").mkdir(parents=True)
    (kb / "catalogo/attack/enterprise-attack-teste.json").write_text(json.dumps(bundle))
    (d / "regra.yaml").write_text(original)
    doc = G.validar(caso, d)
    assert doc["gates"]["G2"]["resultado"] == "aprovado"
    assert doc["gates"]["G2"]["existencia_tecnica"].startswith("verificado(")
    (d / "regra.yaml").write_text(original.replace("tecnicas: [T1059.001]", "tecnicas: [T1086]"))
    doc = G.validar(caso, d)
    assert any("revogada" in x for x in doc["gates"]["G2"]["detalhes"])
    # catálogo compilado (kb build) tem precedência e indica o redirecionamento
    (kb / "catalogo/attack/enterprise.jsonl").write_text("\n".join(json.dumps(r) for r in [
        {"tipo": "tatica", "id": "TA0002", "atalho": "execution"},
        {"tipo": "tecnica", "id": "T1059.001", "taticas": ["execution"], "revogada": False, "obsoleta": False},
        {"tipo": "tecnica", "id": "T1086", "taticas": ["execution"], "revogada": True,
         "revogada_por": ["T1059.001"]}]) + "\n")
    (kb / "catalogo/manifest.json").write_text(json.dumps({"fontes": {"attack-enterprise": {"versao": "2026-11-04"}}}))
    doc = G.validar(caso, d)
    assert any("revogada em attack-enterprise@2026-11-04; use T1059.001" in x
               for x in doc["gates"]["G2"]["detalhes"])
    (d / "regra.yaml").write_text(original)
    doc = G.validar(caso, d)
    assert doc["gates"]["G2"]["existencia_tecnica"] == "verificado(attack-enterprise@2026-11-04)"


def test_g3_campos_contra_o_catalogo(caso, kb):
    d = copiar(caso, DETS[0])
    original = (d / "regra.yaml").read_text()
    (d / "regra.yaml").write_text(original.replace("host|startswith: ti-auto-", "hostname_errado: ti-auto-"))
    doc = G.validar(caso, d)
    assert doc["gates"]["G3"]["resultado"] == "reprovado"
    assert any("hostname_errado" in x for x in doc["gates"]["G3"]["detalhes"])
    assert doc["gates"]["G4"]["resultado"].startswith("nao-verificado")
    (d / "regra.yaml").write_text(original.replace("host|startswith: ti-auto-", "host|gte: 3"))
    doc = G.validar(caso, d)
    assert any("comparação numérica" in x for x in doc["gates"]["G3"]["detalhes"])
    # processo.alvo_nome entrou em evento.CAMPOS: aprovado sem aviso de extensão local
    d3 = copiar(caso, DETS[2])
    doc = G.validar(caso, d3)
    assert doc["gates"]["G3"]["resultado"] == "aprovado"
    assert not any("processo.alvo_nome: extensão local" in x for x in doc["gates"]["G3"]["avisos"])
    # com mapa secops-udm: divergência avisada e campo ausente na tabela derivado do mapa
    (kb / "curado/mapas").mkdir()
    (kb / "curado/mapas/secops-udm.yaml").write_text(
        "fonte: secops-udm\ncampos:\n  host: [principal.asset.hostname]\n  processo.nome:\n"
        "    - {caminho: target.process.file.full_path, basename: true}\n")
    (d / "regra.yaml").write_text(original)
    doc = G.validar(caso, d)
    assert doc["gates"]["G3"]["resultado"] == "aprovado"
    assert any("host: tabela traduz para principal.hostname" in x for x in doc["gates"]["G3"]["avisos"])
    assert not any("processo.nome: tabela" in x for x in doc["gates"]["G3"]["avisos"])


def test_g3_sem_catalogo_fica_nao_verificado(caso, kb):
    d = copiar(caso, DETS[0])
    (kb / "curado/deteccao/campos.yaml").unlink()
    doc = G.validar(caso, d)
    assert doc["gates"]["G3"]["resultado"] == "nao-verificado(sem-catalogo)"
    assert doc["status"] == "candidato"


def test_g4_n0_forma_habilitada_reprova(caso, capsys):
    d = copiar(caso, DETS[0])
    original = (d / "regra.yaml").read_text()
    (d / "regra.yaml").write_text(original.replace("yaral: {enabled: false}", "yaral: {enabled: true}"))
    doc = G.validar(caso, d)
    assert doc["gates"]["G4"]["resultado"] == "reprovado" and doc["status"] == "candidato"
    assert "N0" in doc["gates"]["G4"]["detalhes"][0]
    assert detctl("traduzir", CASO_ID, "DET-001", "--alvo", "yaral") == 2
    assert "N0" in capsys.readouterr().err
    # forma deixada habilitada no diretório também reprova (e não é sobrescrita em silêncio)
    (d / "regra.yaml").write_text(original)
    (d / "nativo").mkdir(exist_ok=True)
    (d / "nativo/datadog-regra.json").write_text(json.dumps({"isEnabled": True}))
    doc = G.validar(caso, d)
    assert doc["gates"]["G4"]["resultado"] == "reprovado"
    assert json.loads((d / "nativo/datadog-regra.json").read_text())["isEnabled"] is True


def test_g4_regex_nao_traduzivel_para_datadog(caso):
    d = copiar(caso, DETS[0])
    original = (d / "regra.yaml").read_text()
    com_re = original.replace('processo.linha_comando|contains: [" -enc ", " -e ", " -ec ", " -en ", " -encodedcommand "]',
                              "processo.linha_comando|re: '(?i)\\s-(e|ec|en|enc|encodedcommand)\\s'")
    (d / "regra.yaml").write_text(com_re)
    doc = G.validar(caso, d)
    assert doc["gates"]["G4"]["resultado"] == "reprovado"
    assert any("datadog" in x and "regex" in x for x in doc["gates"]["G4"]["detalhes"])
    (d / "regra.yaml").write_text(com_re.replace("alvos: [yaral, datadog]", "alvos: [yaral]"))
    doc = G.validar(caso, d)
    assert doc["status"] == "testado-offline"
    assert not (d / "nativo/datadog.txt").exists()
    assert "re.regex($e.target.process.command_line, `(?i)\\s-(e|ec|en|enc|encodedcommand)\\s`)" in (
        d / "nativo/yaral.txt").read_text()


def test_lint_yaral_estrutural():
    from cti.deteccao import yaral
    bom = (SNAP / "DET-002-yaral.txt").read_text()
    cfg = {"enabled": False, "alerting": False}
    assert yaral.lint(bom, cfg) == ([], [])
    casos_ruins = {
        "sem fechar": bom.replace("#usuario >= 10\n}", "#usuario >= 10\n"),
        "seção obrigatória ausente: condition": bom.replace("  condition:\n    #usuario >= 10\n", ""),
        "não é placeholder": bom.replace("$src_ip over 10m", "$host over 10m"),
        "RE2": bom.replace('not ($e.security_result.description = "senha_expirada" nocase)',
                           "re.regex($e.principal.hostname, `^(?!dc)`)"),
        "fora da ordem": bom.replace("  match:\n    $src_ip over 10m\n\n", "").replace(
            "  meta:", "  match:\n    $src_ip over 10m\n  meta:"),
        "nome de regra": bom.replace("rule det_002_password_spray {", "rule Det-002 {"),
        "cabeçalho": bom.replace("rule det_002_password_spray {", "regra det_002 {"),
    }
    for esperado, texto in casos_ruins.items():
        erros, _ = yaral.lint(texto, cfg)
        assert any(esperado in e for e in erros), (esperado, erros)
    assert any("N0" in e for e in yaral.lint(bom, {"enabled": True, "alerting": False})[0])


def test_lint_datadog_estrutural():
    from cti.deteccao import datadog
    consulta = (SNAP / "DET-001-datadog.txt").read_text().strip()
    payload = json.loads((SNAP / "DET-001-datadog-regra.json").read_text())
    assert datadog.lint(consulta, payload) == ([], [])
    for ruim, esperado in [(consulta + " AND", "termina"), ("(" + consulta, "sem fechar"),
                           ("@process.name:C:\\x", "sem escape"), ("AND @a:b", "sem termo antes"),
                           ("process name", "atributo:valor")]:
        assert any(esperado in e for e in datadog.lint_consulta(ruim)), (ruim, datadog.lint_consulta(ruim))
    erros, _ = datadog.lint(consulta, {**payload, "isEnabled": True})
    assert any("N0" in e for e in erros)
    erros, _ = datadog.lint(consulta, {**payload, "options": {**payload["options"], "evaluationWindow": 123}})
    assert any("evaluationWindow" in e for e in erros)
    assert datadog.escapar('a b:c"d*') == 'a\\ b\\:c\\"d\\*'


# ------------------------------------------------------------------ validação operacional
def test_validado_operacionalmente_so_com_referencia_e_especialista(caso, capsys):
    d = copiar(caso, DETS[1])
    # candidato não pode ser atestado
    assert detctl("registrar-validacao", CASO_ID, "DET-002", "--referencia", "CHG-1234",
                  "--autor", "especialista:ana") == 2
    assert "candidato" in capsys.readouterr().err
    G.validar(caso, d)
    for args, msg in [(["--referencia", "", "--autor", "especialista:ana"], "--referencia"),
                      (["--referencia", "  ", "--autor", "especialista:ana"], "--referencia"),
                      (["--referencia", "CHG-1234", "--autor", "agente:investigador"], "especialista"),
                      (["--referencia", "CHG-1234", "--autor", "ferramenta:detctl"], "especialista")]:
        assert detctl("registrar-validacao", CASO_ID, "DET-002", *args) == 2
        assert msg in capsys.readouterr().err
    with pytest.raises(SystemExit):
        detctl("registrar-validacao", CASO_ID, "DET-002", "--autor", "especialista:ana")
    assert not (d / "validacao.json").exists()
    assert G.status_calculado(d)[0] == "testado-offline"
    # o harness nunca infere: escrever o status à mão não muda o calculado
    (d / "regra.yaml").write_text((d / "regra.yaml").read_text().replace(
        "status: testado-offline", "status: validado-operacionalmente"))
    assert G.status_calculado(d)[0] == "testado-offline"
    assert G.validar(caso, d)["status"] == "testado-offline"
    assert detctl("registrar-validacao", CASO_ID, "DET-002", "--referencia", "https://siem.example/regras/42",
                  "--autor", "especialista:ana", "--plataforma", "secops", "--fp", "3 em 7 dias / 2.1M eventos") == 0
    assert G.status_calculado(d)[0] == "validado-operacionalmente"
    assert "status: validado-operacionalmente" in (d / "regra.yaml").read_text()
    led = Ledger(caso)
    dec = [r for r in led.ler() if r["tipo"] == "decisao"]
    assert len(dec) == 1 and dec[0]["tipo_decisao"] == "atestacao" and dec[0]["autor"] == "especialista:ana"
    assert dec[0]["referencia"] == "https://siem.example/regras/42" and dec[0]["alvo"] == "DET-002"
    assert json.loads((d / "validacao.json").read_text())["decisao"] == dec[0]["id"]
    assert led.verificar_cadeia()[0]
    # editar a lógica derruba a validação para candidato; revalidar volta só a testado-offline
    (d / "regra.yaml").write_text((d / "regra.yaml").read_text().replace(">= 10 within 10m", ">= 12 within 10m"))
    assert G.status_calculado(d)[0] == "candidato"
    p = d / "testes/positivos/spray-10-usuarios.jsonl"
    linhas = p.read_text().splitlines()
    extra = [json.loads(linhas[1]) for _ in range(2)]
    for i, e in enumerate(extra):
        e["campos"]["usuario"] = f"extra.{i}"
        e["ts"] = "2026-01-02T03:09:50Z"
    p.write_text("\n".join(linhas + [json.dumps(e) for e in extra]) + "\n")
    doc = G.validar(caso, d)
    assert doc["status"] == "testado-offline" and "outra versão" in doc["motivo_status"]


# ------------------------------------------------------------------ novo, listar, testar, caso
def test_novo_esqueleto_e_numeracao(caso, capsys):
    assert detctl("novo", CASO_ID, "macro-office", "--de-afirmacao", "A-0001", "--tecnica", "T1059.001") == 0
    d = caso / "deteccoes/DET-001-macro-office"
    texto = (d / "regra.yaml").read_text()
    assert "id: DET-001" in texto and "afirmacoes: [A-0001]" in texto and "tecnicas: [T1059.001]" in texto
    for sub in ("testes/positivos", "testes/negativos", "testes/efetividade"):
        assert (d / sub).is_dir()
    doc = G.validar(caso, d)
    assert doc["status"] == "candidato" and "escrever:" in doc["gates"]["G1"]["detalhes"][0]
    assert detctl("novo", "--caso", str(caso), "spray") == 0
    assert (caso / "deteccoes/DET-002-spray").is_dir()
    # o número nunca é reaproveitado: DET-001 está no ledger mesmo se o diretório sumir
    shutil.rmtree(d)
    assert detctl("novo", CASO_ID, "outra") == 0
    assert (caso / "deteccoes/DET-003-outra").is_dir()
    capsys.readouterr()
    assert detctl("novo", CASO_ID, "x", "--de-afirmacao", "A-0042") == 2
    assert "A-0042" in capsys.readouterr().err
    assert detctl("novo", CASO_ID, "x", "--tecnica", "T59") == 2
    assert detctl("novo", CASO_ID, "Slug Ruim") == 2
    assert detctl("novo", "caso-que-nao-existe", "x") == 2
    assert "caso não encontrado" in capsys.readouterr().err


def test_listar_mostra_calculado_e_declarado(caso, capsys):
    copiar(caso, DETS[0])
    d2 = copiar(caso, DETS[1])
    G.validar(caso, d2)
    capsys.readouterr()
    assert detctl("listar", CASO_ID, "--json") == 0
    linhas = json.loads(capsys.readouterr().out)
    assert [(l["det"], l["status"]) for l in linhas] == [("DET-001", "candidato"), ("DET-002", "testado-offline")]


def test_testar_sobre_eventos_e_store(caso, capsys, monkeypatch, tmp_path):
    d = copiar(caso, DETS[1])
    corpus = tmp_path / "corpus.jsonl"
    corpus.write_text((d / "testes/positivos/spray-10-usuarios.jsonl").read_text()
                      + (d / "testes/negativos/abaixo-do-limiar-e-fora-da-janela.jsonl").read_text())
    assert detctl("testar", CASO_ID, "DET-002", "--eventos", corpus, "--json") == 0
    out = json.loads(capsys.readouterr().out)
    assert out["disparos"] == 1 and out["eventos"] == 10 + 9 + 12 + 30 + 12
    assert out["amostra"][0]["grupo"] == {"src_ip": "203.0.113.50"}
    monkeypatch.setitem(sys.modules, "cti.motor", None)
    assert detctl("testar", CASO_ID, "DET-002") == 2
    assert "store do motor" in capsys.readouterr().err
    eventos = [json.loads(l) for l in corpus.read_text().splitlines()[1:] if not l.startswith('{"_meta"')]
    falso = types.ModuleType("cti.motor.store")
    falso.eventos = lambda caso_dir: eventos
    monkeypatch.setitem(sys.modules, "cti.motor", types.ModuleType("cti.motor"))
    monkeypatch.setitem(sys.modules, "cti.motor.store", falso)
    assert detctl("testar", CASO_ID, "DET-002", "--json") == 0
    assert json.loads(capsys.readouterr().out)["fonte"] == "store do motor"
    falso.eventos = lambda caso_dir: iter(())
    assert detctl("testar", CASO_ID, "DET-002") == 2
    assert "vazio" in capsys.readouterr().err


def test_cli_por_subprocesso_e_caso_por_caminho(caso):
    copiar(caso, DETS[3])
    r = rodar("scripts/detctl", "validar", "--caso", str(caso), "DET-004")
    assert "testado-offline" in r.stdout
    r = rodar("scripts/detctl", "listar", CASO_ID)
    assert "DET-004  testado-offline" in r.stdout
    r = rodar("scripts/detctl", "validar", CASO_ID, "DET-009", check=False)
    assert r.returncode == 2 and "DET-009" in r.stderr


# ------------------------------------------------------------------ sem rede, ledger íntegro
def test_nenhum_socket_em_nenhum_subcomando(caso, monkeypatch, capsys, tmp_path):
    def proibido(*a, **k):
        raise AssertionError("detctl tentou abrir socket (NF-03)")

    monkeypatch.setattr(socket, "socket", proibido)
    monkeypatch.setattr(socket, "create_connection", proibido)
    monkeypatch.setattr(socket, "getaddrinfo", proibido)
    for nome in DETS:
        copiar(caso, nome)
        assert detctl("validar", CASO_ID, nome[:7]) == 0
        assert detctl("traduzir", CASO_ID, nome[:7], "--alvo", "datadog") == 0
    assert detctl("novo", CASO_ID, "nova", "--tecnica", "T1003.001") == 0
    assert detctl("listar", CASO_ID) == 0
    ev = tmp_path / "e.jsonl"
    shutil.copy(caso / "deteccoes" / DETS[2] / "testes/positivos/dump-por-ferramenta.jsonl", ev)
    assert detctl("testar", CASO_ID, "DET-003", "--eventos", ev) == 0
    assert detctl("registrar-validacao", CASO_ID, "DET-003", "--referencia", "INC-0001",
                  "--autor", "especialista:bruno") == 0
    led = Ledger(caso)
    ok, msg = led.verificar_cadeia()
    assert ok, msg
    arts = [r for r in led.ler() if r["tipo"] == "artefato"]
    assert len(arts) == 5 and {a["det"] for a in arts} == {"DET-001", "DET-002", "DET-003", "DET-004"}


def test_codigo_do_detctl_nao_importa_rede():
    """Nenhum caminho de código chama API de escrita: o pacote não importa bibliotecas de rede."""
    proibidos = ("import socket", "import urllib", "import http", "from urllib", "from http", "import requests",
                 "import ssl", "subprocess")
    for p in sorted((ROOT / "scripts/cti/deteccao").glob("*.py")) + [ROOT / "scripts/detctl"]:
        texto = p.read_text()
        for x in proibidos:
            assert x not in texto, (p.name, x)
