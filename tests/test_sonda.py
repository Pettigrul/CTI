"""Sonda de cobertura (ADR 0010; spec §8): o cenário do protótipo, controles, R-V4 e gravação no ledger."""
import importlib.util
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures" / "fonte"))
import apoio  # noqa: E402

from cti import miniyaml, sonda as S  # noqa: E402
from cti.evento import aplicar_mapa, ev_ref  # noqa: E402
from cti.ledger import Ledger  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
MAPA = miniyaml.load(ROOT / "knowledge" / "curado" / "mapas" / "secops-udm.yaml")
AGORA = apoio.iso(apoio.FIM)
ESCOPO = {"entidade": "host", "janela": apoio.JANELA,
          "requisito": {"descricao": "rundll32 carregando DLL de C:\\Users\\Public", "attack": "T1218.011",
                        "filtro": {"classe": "processo", "acao": "process_start"},
                        "campos": ["processo.linha_comando"]}}
MANIFESTO = {"nome": "sysmon-wks", "adaptador": "arquivo", "latencia_horas": 3, "retencao_dias": 30,
             "populacao_esperada": {"entidade": "host", "denominador": "inventario", "valores": apoio.INVENTARIO}}
CLASSE = {"tipo": "positivo-de-classe", "filtro": {"classe": "processo", "campos": {"processo.linha_comando": "~^rundll32"}}}


def eventos(**kw):
    return [aplicar_mapa(r, MAPA, ev_ref("sysmon", "0" * 8, i)) for i, r in enumerate(apoio.registros_udm(**kw))]


def sondar(manifesto=MANIFESTO, controle=("relaxado", CLASSE), **kw):
    return S.sondar(eventos(**kw), ESCOPO, manifesto, list(controle) if controle else None, agora=AGORA)


def test_cenario_do_prototipo_tres_subescopos():
    r = sondar()
    sub = r["subescopos"]
    assert sub["verificada"]["entidades"] == ["wks-001", "wks-002", "wks-003", "wks-005", "wks-006", "wks-008"]
    assert sorted((x["entidade"], x["motivo"]) for x in sub["nao-observavel"]) == [
        ("wks-009", "sem-fonte"), ("wks-010", "sem-fonte")]
    lac = {(x["entidade"], x["motivo"]) for x in sub["lacuna"]}
    assert ("wks-004", "buraco-temporal") in lac and ("wks-007", "populacao-parcial") in lac
    assert (None, "buraco-temporal") in lac  # o fim da janela cortado pela latência declarada
    assert r["janela_efetiva"] == "2026-11-18T00:00:00.000Z/2026-11-19T21:00:00.000Z"
    assert r["cobertura"] == "insuficiente(buraco-temporal|populacao-parcial|sem-fonte)"
    assert sub["verificada"]["cobertura"].startswith("verificada(controle=relaxado+positivo-de-classe, populacao=6/6")
    assert r["frase"].startswith("não observado em 6 de 10 host(s) na janela 2026-11-18T00:00:00.000Z/")
    assert "ausência de evidência" in r["frase"]
    assert r["medidas"]["continuidade"]["buracos"]["wks-004"]["maior_h"] >= 7
    assert r["medidas"]["campos"]["abaixo_do_limiar"]["wks-007"]["processo.linha_comando"] < 0.95
    for m in ("disponibilidade", "populacao", "continuidade", "campos", "latencia_retencao"):
        assert r["medidas"][m]["metodo"] and r["medidas"][m]["medido_em"] == AGORA.replace("Z", ".000Z")


def test_sem_inventario_nao_verificada():
    man = {k: v for k, v in MANIFESTO.items() if k != "populacao_esperada"}
    r = sondar(manifesto=man)
    assert r["cobertura"] == "nao-verificada" and r["denominador"]["tipo"] == "proxy-baseline"
    assert r["subescopos"]["verificada"]["entidades"] == []
    assert "wks-001" in r["subescopos"]["nao-verificada"]
    assert r["frase"].startswith("ausência de evidência")


def test_sem_controle_nao_verifica():
    r = sondar(controle=None)
    assert r["cobertura"] == "nao-verificada" and r["subescopos"]["verificada"]["entidades"] == []
    assert len(r["subescopos"]["nao-verificada"]) == 6
    assert r["subescopos"]["nao-observavel"] and r["subescopos"]["lacuna"]  # lacunas continuam nomeadas
    assert any("sem controle" in a for a in r["avisos"])


def test_controle_positivo_que_falha_bloqueia():
    pos = {"tipo": "positivo", "filtro": {"campos": {"processo.linha_comando": "~users\\\\public"}}}
    r = sondar(controle=(pos,))
    assert r["cobertura"] == "nao-verificada" and r["controle"]["resultado"][0] == {
        "tipo": "positivo", "ok": False, "n": 0, "metodo": "consulta sobre a janela efetiva"}
    assert any("controle positivo falhou" in a for a in r["avisos"])


def test_declarado_exige_decisao():
    assert sondar(controle=({"tipo": "declarado"},))["cobertura"] == "nao-verificada"
    r = sondar(controle=({"tipo": "declarado", "decisao": "D-0001"},))
    assert r["subescopos"]["verificada"]["cobertura"].startswith("verificada(controle=declarado")
    with pytest.raises(ValueError):
        sondar(controle=("bogus",))


def test_tudo_verificado():
    man = {**MANIFESTO, "populacao_esperada": {"entidade": "host", "denominador": "declarado", "decisao": "D-0001",
                                               "valores": ["wks-001", "wks-002", "wks-003"]}}
    r = sondar(manifesto=man)
    # o corte de latência é uma lacuna temporal: global insuficiente, subescopo verificado na janela efetiva
    assert r["cobertura"] == "insuficiente(buraco-temporal)"
    assert r["subescopos"]["verificada"]["entidades"] == ["wks-001", "wks-002", "wks-003"]
    r = S.sondar(eventos(latencia_h=0), ESCOPO, {**man, "latencia_horas": None}, ["relaxado"],
                 agora=AGORA)
    assert r["cobertura"].startswith("verificada(controle=relaxado, populacao=3/3")
    assert r["subescopos"]["lacuna"] == []


def test_latencia_medida_sem_declaracao():
    man = {**MANIFESTO, "latencia_horas": None}
    r = sondar(manifesto=man)
    cortes = r["medidas"]["latencia_retencao"]["cortes"]
    assert cortes and cortes[0]["metodo"].startswith("latência medida")
    assert r["janela_efetiva"].endswith("Z") and r["janela_efetiva"] < "2026-11-18T00:00:00.000Z/2026-11-19T22:00"


def test_retencao_corta_inicio():
    r = S.sondar(eventos(), ESCOPO, {**MANIFESTO, "retencao_dias": 1.5}, ["relaxado"], agora=AGORA)
    assert r["janela_efetiva"].startswith("2026-11-18T12:00:00.000Z/")
    assert "fora-da-retencao" in r["motivos"]


def test_sem_campo_declarado_e_nao_observavel():
    r = sondar(manifesto={**MANIFESTO, "nao_registra": ["processo.linha_comando"]})
    assert {x["motivo"] for x in r["subescopos"]["nao-observavel"]} == {"sem-campo"}
    assert len(r["subescopos"]["nao-observavel"]) == 10 and r["subescopos"]["verificada"]["entidades"] == []


def test_adulterada():
    r = sondar(adulterar="wks-002")
    assert ("wks-002", "adulterada") in {(x["entidade"], x["motivo"]) for x in r["subescopos"]["lacuna"]}
    assert "wks-002" not in r["subescopos"]["verificada"]["entidades"]
    assert r["medidas"]["adulteracao"]["entidades"]["wks-002"].startswith("2026-11-19T06:00")


def test_parsing_ruim_nao_verifica_ninguem():
    r = sondar(manifesto={**MANIFESTO, "parsing": {"lidos": 1000, "rejeitados": 200}})
    assert r["subescopos"]["verificada"]["entidades"] == []
    assert r["medidas"]["parsing"]["ok"] is False


@pytest.mark.parametrize("motivo,classe", [("sem-fonte", "nao-observavel"), ("sem-campo", "nao-observavel"),
                                           ("adulterada", "telemetria-adulterada"),
                                           ("buraco-temporal", "lacuna-telemetria"),
                                           ("populacao-parcial", "lacuna-telemetria"),
                                           ("fora-da-retencao", "lacuna-telemetria")])
def test_rv4_classes(motivo, classe):
    assert S.classe_lacuna(motivo) == classe


def test_registrar_no_ledger(casos):
    c, L, P_hunt = apoio.novo_caso(casos)
    P = apoio.novo_passo(c, L)
    g = S.registrar(c, P, sondar(adulterar="wks-002"), avalia=P_hunt)
    led = Ledger(c)
    assert led.verificar_cadeia()[0]
    reg = led.por_id()
    a, x = reg[g["artefato"]], reg[g["resultado"]]
    assert a["tipo_artefato"] == "sonda" and a["executor"] == "stdlib"
    import hashlib
    assert hashlib.sha256((c / a["caminho"]).read_bytes()).hexdigest() == a["sha256"]
    assert x["avalia"] == P_hunt and x["artefato"] == a["id"] and x["cobertura"].startswith("insuficiente(")
    assert x["autor"] == "ferramenta:sonda-cobertura"
    classes = {reg[i]["motivo"]: reg[i]["classe"] for i in g["lacunas"]}
    assert classes == {"insuficiente(sem-fonte)": "nao-observavel", "insuficiente(adulterada)": "telemetria-adulterada",
                       "insuficiente(buraco-temporal)": "lacuna-telemetria",
                       "insuficiente(populacao-parcial)": "lacuna-telemetria"}
    nao_obs = next(reg[i] for i in g["lacunas"] if reg[i]["classe"] == "nao-observavel")
    assert nao_obs["subescopo"]["entidades"] == ["wks-009", "wks-010"] and nao_obs["linha"] == L


def test_tecnica_do_motor():
    caminho = ROOT / "scripts" / "cti" / "motor" / "tecnicas" / "cobertura_sonda.py"
    spec = importlib.util.spec_from_file_location("cobertura_sonda", caminho)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert (mod.ID, mod.VERSAO, mod.EXECUTORES) == ("cobertura.sonda", "1.0", ("stdlib",))
    params = {"escopo": ESCOPO, "manifesto": MANIFESTO, "controle": ["relaxado", CLASSE], "top_n": 3}
    out = mod.executar(eventos(), params, {"agora": AGORA})
    assert out["n_total"] == 10 and len(out["itens"]) == 3 and out["itens"][0]["base"] == "verificada"
    assert out["insuficiente"] == "buraco-temporal|populacao-parcial|sem-fonte"
    trunc = mod.executar(eventos(), params, {"agora": AGORA, "execucao_entrada": "parcial(truncado)"})
    assert trunc["cobertura"] == "nao-verificada" and trunc["insuficiente"] == "entrada-truncada"
    assert trunc["subescopos"]["verificada"]["entidades"] == []
    with pytest.raises(ValueError):
        mod.executar([], {"escopo": ESCOPO, "bogus": 1}, {})


def test_cli_sonda_com_fontes_yaml(casos, tmp_path):
    from conftest import rodar
    c, L, P_hunt = apoio.novo_caso(casos)
    P = apoio.novo_passo(c, L)
    apoio.escrever_jsonl(c / "raw" / "export" / "sysmon.jsonl", apoio.registros_udm())
    inv = tmp_path / "inventario.yaml"
    inv.write_text("estacoes: [" + ", ".join(f"{h}.exemplo.test" for h in apoio.INVENTARIO) + "]\n")
    (c / "fontes.yaml").write_text(
        "fontes:\n  - nome: sysmon-wks\n    adaptador: arquivo\n"
        "    config: {caminho: raw/export/sysmon.jsonl, mapa: secops-udm}\n"
        "    latencia_horas: 3\n    populacao_esperada:\n      entidade: host\n      denominador: inventario\n"
        f"      ref: '{inv}#estacoes'\n    campos: [host, processo.linha_comando]\n")
    r = rodar("scripts/fonte", "fontes", "--caso", str(c))
    assert json.loads(r.stdout)["erros"] == []
    r = rodar("scripts/fonte", "sonda", "--caso", str(c), "--passo", P, "--avalia", P_hunt, "--fonte", "sysmon-wks",
              "--escopo", json.dumps(ESCOPO), "--controle", json.dumps(["relaxado", CLASSE]), "--origem", "fonte",
              "--agora", AGORA)
    out = json.loads(r.stdout)
    assert out["subescopos"]["verificada"] == ["wks-001", "wks-002", "wks-003", "wks-005", "wks-006", "wks-008"]
    assert out["evidencias"] == ["E-0001"] and out["artefato"] == "R-0001" and len(out["lacunas"]) == 3
    reg = Ledger(c).por_id()
    assert reg["E-0001"]["raw_ref"].startswith("raw/telemetria/") and reg[out["resultado"]]["evidencias"] == ["E-0001"]
    assert Ledger(c).verificar_cadeia()[0]
