import json
import sys
import types
from collections import Counter
from pathlib import Path

import pytest
from conftest import ROOT, rodar

sys.path.insert(0, str(ROOT / "tests" / "fixtures" / "ciclo"))
import cenarios as S  # noqa: E402

import cti  # noqa: E402
from cti import ciclo  # noqa: E402
from cti.ledger import Ledger  # noqa: E402


def movs(caso, linha=None):
    return [g["movimento"] for ln in ciclo.gatilhos(caso, linha)["linhas"] for g in ln["gatilhos"]]


def test_prototipo_oito_gatilhos_pela_cli(caso):
    ids = S.prototipo_ciclo(caso)
    r = rodar("scripts/cases.py", "proximo", caso.name, "--json")
    ln = json.loads(r.stdout)["linhas"][0]
    assert Counter(g["movimento"] for g in ln["gatilhos"]) == Counter(
        {"redirecionar": 2, "sondar": 3, "aprofundar": 1, "testar-alternativa": 1, "escalar": 1})
    assert all(g["suporte"] and g["motivo"] for g in ln["gatilhos"])
    esc = next(g for g in ln["gatilhos"] if g["movimento"] == "escalar")
    assert esc["suporte"] == ["P-0004"] and "cdn-x.test" in esc["motivo"]
    assert ids["H2"] in next(g for g in ln["gatilhos"] if g["movimento"] == "testar-alternativa")["suporte"]
    texto = rodar("scripts/cases.py", "proximo", caso.name).stdout
    assert "ACH" in texto and len(texto.splitlines()) <= 12


def test_escalar_some_com_decisao(caso):
    S.prototipo_ciclo(caso)
    Ledger(caso).acrescentar("decisao", {"tipo_decisao": "pivo-fora-da-base", "alvo": "P-0004",
                                         "texto": "solicitante autorizou cdn-x.test"})
    assert "escalar" not in movs(caso)


def test_pivotar_a_partir_de_evidencia_nova(caso):
    led = Ledger(caso)
    L = S.linha(led)
    p = led.acrescentar("passo", {"linha": L, "proposito": "processos do host"})["id"]
    e = S.ev(caso)
    S.res(led, p, "observado(3)", "nao-verificada", [e])
    g = [x for x in ciclo.gatilhos(caso)["linhas"][0]["gatilhos"] if x["movimento"] == "pivotar"]
    assert g and g[0]["suporte"] == [e]
    led.acrescentar("passo", {"linha": L, "pai": p, "proposito": "pivô", "motivado_por": e,
                              "pivo": {"chave": "host:wks-001", "alvo": "wks-001"}})
    assert "pivotar" not in movs(caso)


def test_refinar_alargar_e_sondar(caso):
    led = Ledger(caso)
    L = S.linha(led)
    p1 = led.acrescentar("passo", {"linha": L, "proposito": "a"})["id"]
    S.res(led, p1, "observado(500)", "nao-verificada", [S.ev(caso, consulta="a")], execucao="parcial(truncado)")
    p2 = led.acrescentar("passo", {"linha": L, "proposito": "b"})["id"]
    S.res(led, p2, "nao-observado", "insuficiente(fora-da-retencao)")
    p3 = led.acrescentar("passo", {"linha": L, "proposito": "c"})["id"]
    S.res(led, p3, "nao-observado", "desconhecida")
    m = movs(caso)
    assert {"refinar", "alargar", "sondar"} <= set(m)
    # sonda registrada (resultado com `avalia`) tira o gatilho de sondar
    p4 = led.acrescentar("passo", {"linha": L, "proposito": "sonda", "tecnica": "cobertura.sonda@1.0"})["id"]
    S.res(led, p4, "observado(1)", "verificada(positivo)", avalia=p3)
    assert "sondar" not in movs(caso)


def test_contestar_atribuicao_ate_revisao_isolada(caso):
    led = Ledger(caso)
    L = S.linha(led, capacidade="C14")
    e1, e2 = S.ev(caso, "vt"), S.ev(caso, "otx")
    a = led.acrescentar("afirmacao", {"linha": L, "texto": "atividade do grupo X", "base": "inferencia",
                                      "confianca": "provavel", "sustentada_por": [e1, e2],
                                      "no": {"tipo": "ator", "valor": "grupo-x"}})["id"]
    assert "contestar" in movs(caso)
    led.acrescentar("afirmacao", {"revisa": a, "parecer": "aceita", "entrada": e1, "texto": "ok",
                                  "performer": {"contexto": "mesmo-contexto"}}, autor="agente:contestador#1")
    assert "contestar" in movs(caso), "mesmo-contexto não conta"
    led.acrescentar("afirmacao", {"revisa": a, "parecer": "aceita", "entrada": e1, "texto": "ok",
                                  "performer": {"contexto": "isolado"}}, autor="agente:contestador#2")
    assert "contestar" not in movs(caso)


def test_orcamento_esgotado_sugere_parar_e_decisao_amplia(caso):
    led = Ledger(caso)
    L = S.linha(led)
    for i in range(12):
        led.acrescentar("passo", {"linha": L, "proposito": f"consulta {i}"})
    g = [x for x in ciclo.gatilhos(caso)["linhas"][0]["gatilhos"] if x["movimento"] == "parar-inconclusivo"]
    assert g and "inconclusiva(orcamento)" in g[0]["motivo"]
    led.acrescentar("decisao", {"tipo_decisao": "orcamento", "alvo": L, "orcamento": {"consultas": 20},
                                "texto": "linha crítica"})
    assert "parar-inconclusivo" not in movs(caso)


def test_encerrar_reformular_e_nova_hipotese(caso):
    led = Ledger(caso)
    L = S.linha(led)
    h = led.acrescentar("hipotese", {"linha": L, "texto": "x", "prediz": ["a"], "refuta_se": ["b"]})["id"]
    assert "nova-hipotese" in movs(caso)
    h2 = led.acrescentar("hipotese", {"linha": L, "texto": "y", "prediz": ["c"], "refuta_se": ["d"],
                                      "papel": "alternativa-benigna"})["id"]
    e = S.ev(caso)
    led.acrescentar("afirmacao", {"linha": L, "texto": "contra ambas", "base": "observado", "confianca": "confirmado",
                                  "sustentada_por": [e], "avalia_hipoteses": {h: "I", h2: "II"}})
    assert "reformular" in movs(caso)
    led.acrescentar("transicao", {"alvo": h, "de": "aberta", "para": "refutada", "motivo": "m"})
    led.acrescentar("transicao", {"alvo": h2, "de": "aberta", "para": "refutada", "motivo": "m"})
    assert "encerrar" in movs(caso)


def test_formalismo_leve_reduz_o_menu(caso):
    S.prototipo_ciclo(caso)
    md = caso / "case.md"
    md.write_text(md.read_text().replace("status: aberto", "status: aberto\nformalismo: leve"))
    res = ciclo.gatilhos(caso)
    assert res["leve"]
    classes = {g["classe"] for g in res["linhas"][0]["gatilhos"]}
    assert classes <= ciclo.CLASSES_LEVE and classes
    assert set(movs(caso)) == {"redirecionar", "sondar", "escalar"}


def test_disponibilidade_oculta_gatilho(caso, monkeypatch):
    S.prototipo_ciclo(caso)
    falso = types.ModuleType("cti.disponibilidade")
    falso.estado_capacidade = lambda caso_dir=None, capacidade=None: (
        {"estado": "indisponivel(dependencia: motor)"} if capacidade == "C12" else {"estado": "disponivel"})
    monkeypatch.setitem(sys.modules, "cti.disponibilidade", falso)
    monkeypatch.setattr(cti, "disponibilidade", falso, raising=False)
    assert "sondar" not in movs(caso) and "escalar" in movs(caso)


def test_ach_comando_grava_artefato(caso):
    led = Ledger(caso)
    L = S.linha(led)
    h1 = led.acrescentar("hipotese", {"linha": L, "texto": "malicioso", "prediz": ["a"], "refuta_se": ["b"]})["id"]
    h2 = led.acrescentar("hipotese", {"linha": L, "texto": "benigno", "prediz": ["c"], "refuta_se": ["d"],
                                      "papel": "alternativa-benigna"})["id"]
    for av in ({h1: "C", h2: "I"}, {h1: "C", h2: "II"}, {h1: "N", h2: "N"}):
        led.acrescentar("afirmacao", {"linha": L, "texto": "fato", "base": "observado", "confianca": "confirmado",
                                      "sustentada_por": [S.ev(caso, consulta=str(av))], "avalia_hipoteses": av})
    r = rodar("scripts/cases.py", "ach", caso.name, "--linha", L)
    assert f"vencedora: {h1}" in r.stdout
    art = Ledger(caso).do_tipo("artefato", tipo_artefato="julgamento.ach")[0]
    from cti.ledger import sha256_arquivo
    assert sha256_arquivo(caso / art["caminho"]) == art["sha256"]
    d = json.loads((caso / art["caminho"]).read_text())
    assert d["ranking"][0]["hipotese"] == h1 and d["ranking"][1]["inconsistencias"] == 3
    assert d["diagnosticidade"]["A-0003"] == 0.0  # N/N não discrimina


@pytest.mark.parametrize("nome", ["julgamento_ach", "julgamento_contestacao", "julgamento_convergencia",
                                  "julgamento_premissas"])
def test_tecnicas_no_contrato_do_motor(nome):
    t = ciclo.tecnica(nome)
    assert t.ID == "julgamento." + nome.split("_", 1)[1] and t.VERSAO == "1.0" and t.EXECUTORES == ("stdlib",)
    out = t.executar([], {}, {}) if nome != "julgamento_contestacao" else None
    if out is not None:
        assert {"itens", "n_total", "avisos"} <= set(out)


def test_convergencia_e_premissas(caso):
    led = Ledger(caso)
    L = S.linha(led)
    e1, e2 = S.ev(caso, "vt"), S.ev(caso, "otx")
    e3 = S.ev(caso, "feed-b", origem="vt")
    a = led.acrescentar("afirmacao", {"linha": L, "texto": "x", "base": "observado", "confianca": "confirmado",
                                      "sustentada_por": [e1, e2]})["id"]
    b = led.acrescentar("afirmacao", {"linha": L, "texto": "y", "base": "observado", "confianca": "confirmado",
                                      "sustentada_por": [e1, e3, "kb:attack:T1566@20.1"]})["id"]
    regs = list(led.estado().values())
    conv = {i["chave"]: i["escore"] for i in ciclo.tecnica("julgamento_convergencia").executar(regs, {}, {})["itens"]}
    assert conv[a] == 2 and conv[b] == 1
    hip = led.acrescentar("afirmacao", {"linha": L, "texto": "palpite", "base": "hipotese",
                                        "confianca": "nao-verificado", "sustentada_por": [a]})["id"]
    c = led.acrescentar("afirmacao", {"linha": L, "texto": "julgamento", "base": "inferencia", "confianca": "provavel",
                                      "sustentada_por": [hip, b], "premissas": ["o horário é de expediente"]})["id"]
    r = ciclo.tecnica("julgamento_premissas").executar(list(led.estado().values()), {"alvo": c}, {})
    est = {i["chave"]: i["estado"] for i in r["itens"]}
    assert est[hip] == "fragil" and est[f"{c}#premissa-1"] == "declarada"
    assert not r["detalhe"]["pronto_para_julgamento"]
