import json
from multiprocessing import Process

import pytest
from conftest import rodar

from cti import miniyaml
from cti.ledger import Ledger, Recusado, importar_legado, registrar_evidencia


def _linha(led):
    return led.acrescentar("linha", {"titulo": "t", "capacidade": "C1", "finalidade": "f",
                                     "escopo": {"entidades": ["host:h1"], "janela": "2026-01-01/2026-01-02"}})["id"]


def test_ids_e_cadeia(caso):
    led = Ledger(caso)
    L = _linha(led)
    assert L == "L-0001"
    H = led.acrescentar("hipotese", {"linha": L, "texto": "x", "prediz": ["a"], "refuta_se": ["b"]})["id"]
    assert H == "H-0001"
    assert led.verificar_cadeia()[0]


@pytest.mark.parametrize("tipo,corpo,autor,trecho", [
    ("bogus", {}, None, "tipo desconhecido"),
    ("linha", {"titulo": "t"}, None, "faltam"),
    ("passo", {"id": "P-9999", "linha": "L-0001", "proposito": "x"}, None, "reservados"),
    ("passo", {"linha": "L-0042", "proposito": "x"}, None, "inexistente"),
    ("resultado", {"passo": "P-0001", "execucao": "completo", "observacao": "observado",
                   "cobertura": "desconhecida"}, None, "só é gravado por ferramenta"),
    ("linha", {"titulo": "t", "capacidade": "C1", "finalidade": "f", "escopo": {"x": 1}}, "agente:contestador#1", "R-A5"),
    ("afirmacao", {"texto": "x", "base": "palpite", "confianca": "provavel", "sustentada_por": ["L-0001"]}, None,
     "fora de"),
])
def test_recusas_n1(caso, tipo, corpo, autor, trecho):
    led = Ledger(caso)
    _linha(led)
    with pytest.raises(Recusado) as e:
        led.acrescentar(tipo, corpo, autor=autor)
    assert trecho in str(e.value) and e.value.nivel == "N1"


def test_n2_override_gera_decisao(caso):
    led = Ledger(caso)
    L = _linha(led)
    ev = registrar_evidencia(caso, "teste", "q", conteudo=b"{}", ferramenta="ferramenta:teste")["id"]
    corpo = {"linha": L, "texto": "A causou B", "base": "correlacao-temporal", "confianca": "provavel",
             "sustentada_por": [ev], "relacao": {"rel": "originou", "de": "host:a", "para": "host:b"}}
    with pytest.raises(Recusado) as e:
        led.acrescentar("afirmacao", corpo)
    assert e.value.nivel == "N2" and any("R-V5" in r for r in e.value.regras)
    a = led.acrescentar("afirmacao", corpo, override="especialista confirmou por telefone")
    d = led.por_id()[a["override"]]
    assert d["tipo"] == "decisao" and d["tipo_decisao"] == "override" and d["regras"]
    assert any("R-V6" in r for r in d["regras"])


def test_rv6_duas_fontes_independentes(caso):
    led = Ledger(caso)
    _linha(led)
    e1 = registrar_evidencia(caso, "vt", "q", conteudo=b"1", ferramenta="ferramenta:t")["id"]
    e2 = registrar_evidencia(caso, "otx", "q", conteudo=b"2", ferramenta="ferramenta:t")["id"]
    led.acrescentar("afirmacao", {"texto": "x", "base": "inferencia", "confianca": "confirmado",
                                  "sustentada_por": [e1, e2]})


def test_correcao_e_transicao(caso):
    led = Ledger(caso)
    L = _linha(led)
    H = led.acrescentar("hipotese", {"linha": L, "texto": "x", "prediz": ["a"], "refuta_se": ["b"]})["id"]
    led.acrescentar("correcao", {"supersede": H, "motivo": "m", "registro": {"texto": "y"}})
    led.acrescentar("transicao", {"alvo": H, "de": "aberta", "para": "refutada", "motivo": "m"})
    h = led.estado()[H]
    assert h["texto"] == "y" and h["status"] == "refutada"


def test_negativa_sem_cobertura_e_n2(caso):
    led = Ledger(caso)
    L = _linha(led)
    with pytest.raises(Recusado) as e:
        led.acrescentar("transicao", {"alvo": L, "de": "aberta", "para": "encerrada", "motivo": "nada achado",
                                      "desfecho": {"veredito": "nao-observado-no-escopo"}})
    assert e.value.nivel == "N2"


def _escritor(caso, L, k):
    led = Ledger(caso)
    for i in range(40):
        led.acrescentar("passo", {"linha": L, "proposito": f"{k}-{i}"})


def test_concorrencia_2x40(caso):
    L = _linha(Ledger(caso))
    ps = [Process(target=_escritor, args=(caso, L, k)) for k in range(2)]
    [p.start() for p in ps]
    [p.join() for p in ps]
    regs = Ledger(caso).ler()
    ids = [r["id"] for r in regs]
    assert len(ids) == len(set(ids)) == 81
    assert Ledger(caso).verificar_cadeia()[0]


def test_importar_legado(caso):
    (caso / "evidence-log.md").write_text(
        "| ID | Timestamp (UTC) | Fonte | Consulta | Resumo | SHA-256 | Artefato |\n|---|---|---|---|---|---|---|\n"
        f"| E-0001 | 2025-01-01T00:00:00Z | VT | `domain x` | ok | `{'a' * 64}` | `raw/a.json` |\n")
    assert importar_legado(caso) == 1
    assert importar_legado(caso) == 0
    assert Ledger(caso).ler()[0]["gravado_por"] == "legado"


def test_cli_add_render_check(caso):
    r = rodar("scripts/cases.py", "add", caso.name, "linha", "--json",
              json.dumps({"titulo": "t", "capacidade": "C8", "finalidade": "f", "escopo": {"entidades": []}}))
    assert r.stdout.strip() == "L-0001"
    r = rodar("scripts/cases.py", "add", caso.name, "afirmacao", "--json",
              json.dumps({"texto": "x", "base": "hipotese", "confianca": "provavel", "sustentada_por": ["L-0001"]}),
              check=False)
    assert r.returncode == 2 and "N2" in r.stderr
    rodar("scripts/cases.py", "render", caso.name)
    assert "ledger=L-0001" in (caso / "evidence-log.md").read_text()
    r = rodar("scripts/cases.py", "check", caso.name, check=False)
    assert "FAIL" not in r.stdout, r.stdout


def test_vocab_parity_pyyaml():
    yaml = pytest.importorskip("yaml")
    from cti import knowledge_dir
    for f in (knowledge_dir() / "curado").rglob("*.yaml"):
        assert miniyaml.load(f) == yaml.safe_load(f.read_text()), f


def test_filtro_com_chave_desconhecida_e_erro():
    from cti.evento import FiltroInvalido, casa_filtro
    ev = {"classe": "processo", "campos": {"processo.nome": "cmd.exe"}, "entidades": []}
    with pytest.raises(FiltroInvalido) as e:
        casa_filtro(ev, {"processo.nome": "cmd.exe"})
    assert "campos" in str(e.value)
    assert casa_filtro(ev, {"campos": {"processo.nome": "cmd.exe"}})
