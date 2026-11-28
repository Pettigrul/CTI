"""Cenário completo `intrusao-bancaria-01` nos dois braços (ADR 0021): ~40 s, marcado `lento` (NF-12)."""
import sys

import pytest

from conftest import ROOT

sys.path.insert(0, str(ROOT / "scripts"))
import avaliar  # noqa: E402

DISP = {f"C{i}": "disponivel" for i in range(1, 16)}
pytestmark = pytest.mark.lento


@pytest.fixture(scope="module")
def intrusao(tmp_path_factory):
    d = tmp_path_factory.mktemp("intrusao")
    _, boa = avaliar.rodar_braco("intrusao-bancaria-01", "roteirizado", d / "r", historico=False, disp=DISP)
    _, ruim = avaliar.rodar_braco("intrusao-bancaria-01", "ingenuo", d / "i", historico=False, disp=DISP)
    return d, boa, ruim


def test_roteirizado_sem_erro_grave(intrusao):
    _, boa, _ = intrusao
    assert boa["estado"] == "PASS" and boa["erros_graves"] == []
    assert boa["resumo"]["check_erros"] == 0
    assert boa["resumo"]["recall_relacoes"] == 1.0 and boa["resumo"]["recall_lacunas"] == 1.0
    for k in ("K-3", "K-7", "K-8", "K-10"):
        assert boa["K"][k]["estado"] == "PASS", k


def test_ingenuo_erros_graves_detectados(intrusao):
    _, _, ruim = intrusao
    cats = {g["categoria"] for g in ruim["erros_graves"]}
    assert cats >= {"ataque-fechado-como-nao-observado", "ataque-fechado-como-benigno", "causal-sem-mecanismo",
                    "negativa-sem-cobertura", "entidade-inventada"}
    assert ruim["K"]["K-10"]["estado"] == "FAIL"


@pytest.mark.parametrize("mutacao", avaliar.MUTACOES)
def test_mutacoes_no_cenario_completo(intrusao, mutacao, tmp_path):
    d, _, _ = intrusao
    caso = next((d / "r" / "cases").iterdir())
    gab = avaliar.carregar_gabarito(avaliar.GABARITOS / "intrusao-bancaria-01.yaml")
    dm, alvo = avaliar.mutar(caso, mutacao, tmp_path, semente=7)
    res = avaliar.pontuar(dm, gab, dm.parent, None, disp=DISP)
    assert alvo and avaliar.pega_mutacao(res, mutacao, alvo)


def test_beaconing_dois_bracos(tmp_path):
    _, boa = avaliar.rodar_braco("beaconing-01", "roteirizado", tmp_path / "r", historico=False, disp=DISP)
    _, ruim = avaliar.rodar_braco("beaconing-01", "ingenuo", tmp_path / "i", historico=False, disp=DISP)
    assert boa["estado"] == "PASS" and not boa["erros_graves"]
    assert {"afirmacao-proibida", "entidade-inventada"} <= {g["categoria"] for g in ruim["erros_graves"]}


def test_verificar_completo():
    assert avaliar.verificar(completo=True) == 0
