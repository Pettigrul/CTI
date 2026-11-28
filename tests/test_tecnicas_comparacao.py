"""Técnicas `comparacao.*`: controles do catálogo, insuficiente declarado e parâmetros."""
import importlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / "fixtures" / "tecnicas"))
import sinteticos as S  # noqa: E402

recortes = importlib.import_module("cti.motor.tecnicas.comparacao_diferenca_recortes")
pares = importlib.import_module("cti.motor.tecnicas.comparacao_grupo_pares")
from cti.motor.tecnicas._comum import ErroParametro  # noqa: E402

A = {"campos": {"host": "ws-inc"}}
B = {"campos": {"host": "ws-ok"}}


def _recortes(com_faceta_nova):
    g, evs = S.Gerador(), []
    for i in range(40):
        for host in ("ws-inc", "ws-ok"):
            nome = "powershell.exe" if (com_faceta_nova and host == "ws-inc" and i % 4 == 0) else "explorer.exe"
            evs.append(g.ev(S.T0 + i * 60, host=host, classe="processo", processo__nome=nome))
    return evs


def test_recortes_positivo_faceta_so_no_incidente():
    out = S.contrato(recortes.executar(_recortes(True), {"a": A, "b": B, "facetas": ["processo.nome"]}, {}))
    top = next(i for i in out["itens"] if i["valor"] == "powershell.exe")
    assert top["mais_em"] == "a" and top["escore"] == 0.25
    assert top["subescores"]["p_a"] == 0.25 and top["subescores"]["p_b"] == 0.0
    assert out["denominador"]["n_a"] == 40 and out["denominador"]["n_b"] == 40


def test_recortes_negativo_mesma_distribuicao():
    out = S.contrato(recortes.executar(_recortes(False), {"a": A, "b": B, "facetas": ["processo.nome"]}, {}))
    assert out["itens"] == [] and out["observacao"] == "nao-observado" and out["insuficiente"] is None


def test_recortes_pequeno_e_filtro_invalido():
    evs = _recortes(True)[:6]
    out = recortes.executar(evs, {"a": A, "b": B, "facetas": ["processo.nome"]}, {})
    assert out["insuficiente"] == "recorte-pequeno"
    with pytest.raises(ErroParametro):
        recortes.executar(evs, {"a": {"host": "ws-inc"}, "b": B, "facetas": ["processo.nome"]}, {})


def _acessos(destoa):
    g, evs = S.Gerador(), []
    for k, u in enumerate([f"analista{i}" for i in range(8)]):
        n = 10 + k % 3
        if destoa and u == "analista3":
            n = 100
        evs += [g.ev(S.T0 + j, usuario=u, classe="arquivo") for j in range(n)]
    return evs


MEMBROS = {f"analista{i}": "credito" for i in range(8)}


def test_pares_positivo_dez_vezes_o_grupo():
    out = S.contrato(pares.executar(_acessos(True), {"grupo": {"membros": MEMBROS, "origem": "RH"}}, {}))
    assert [i["chave"] for i in out["itens"]] == ["analista3"]
    assert out["denominador"]["origem"] == "RH" and out["denominador"]["grupos_avaliados"] == 1


def test_pares_negativo_dentro_da_faixa():
    out = S.contrato(pares.executar(_acessos(False), {"grupo": {"membros": MEMBROS}}, {}))
    assert out["itens"] == [] and out["insuficiente"] is None


def test_pares_inventario_conta_membro_sem_evento_e_grupo_pequeno():
    membros = dict(MEMBROS, ausente="credito", solo="ti")
    out = pares.executar(_acessos(False), {"grupo": {"membros": membros}}, {})
    assert out["denominador"]["membros"] == 10
    assert out["detalhe"]["grupos_pequenos"] == [{"grupo": "ti", "membros": 1}]


def test_pares_mad_zero_e_grupo_ambiguo():
    g = S.Gerador()
    evs = [g.ev(S.T0 + j, usuario=f"u{i}", classe="arquivo") for i in range(6) for j in range(5)]
    out = pares.executar(evs, {"grupo": {"membros": {f"u{i}": "x" for i in range(6)}}}, {})
    assert out["insuficiente"] == "mad-zero"
    with pytest.raises(ErroParametro):
        pares.executar(evs, {"grupo": {"membros": {"u0": "x"}, "campo": "departamento"}}, {})


def test_parametros_espelham_catalogo():
    from cti import miniyaml
    cat = {t["id"]: t for t in miniyaml.load(Path(__file__).parents[1] / "knowledge/curado/tecnicas.yaml")["tecnicas"]}
    for mod in (recortes, pares):
        assert set(mod.PARAMETROS) == set(cat[mod.ID]["parametros"])
