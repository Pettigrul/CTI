"""Conhecimento curado desta entrega: YAML no subconjunto do miniyaml, procedência e IDs existentes (ADR 0009)."""
import re

import pytest
import yaml
from conftest import ROOT

from cti import kb, miniyaml
from cti.kb.consulta import _indice_attack

CUR = ROOT / "knowledge" / "curado"
MEUS_YAML = [CUR / "regras.yaml", CUR / "cti-para-hunt.yaml", CUR / "papeis.yaml", ROOT / "knowledge" / "indice.yaml",
             ROOT / "knowledge" / "catalogo" / "fontes.yaml", *sorted((CUR / "ameacas").glob("*.yaml"))]
CARTOES = sorted((CUR / "cartoes").glob("*.md"))
VERIF = {"nao-verificado", "doc", "fixture", "humana"}


@pytest.mark.parametrize("p", MEUS_YAML, ids=lambda p: p.name)
def test_yaml_igual_ao_safe_load(p):
    assert miniyaml.load(p) == yaml.safe_load(p.read_text(encoding="utf-8"))


@pytest.mark.parametrize("p", CARTOES, ids=lambda p: p.stem)
def test_cartao(p):
    front = re.match(r"^---\n(.*?)\n---\n", p.read_text(encoding="utf-8"), re.S).group(1)
    meta = miniyaml.loads(front)
    assert meta == yaml.safe_load(front)
    assert meta["id"] == p.stem and meta["verificacao"] in VERIF and meta["fontes"]
    assert all("url" in f and "lido_em" in f for f in meta["fontes"])
    corpo = p.read_text(encoding="utf-8")
    for secao in ("Pergunta de hunt", "Hipóteses (ABLE)", "Observáveis por fonte", "Técnicas e receitas",
                  "Armadilhas e benignos", "Lacunas típicas", "Referências"):
        assert f"## {secao}" in corpo
    idx = _indice_attack()
    if idx:
        for t in meta["attack"]:
            assert t in idx and not idx[t].get("revogada"), t
    analiticas = {t["id"] for t in kb.tecnicas_analiticas()}
    if analiticas:
        usados = list(meta["analiticas"]) + [r["tecnica"] for r in meta.get("receitas", [])]
        assert set(usados) <= analiticas, set(usados) - analiticas
    assert set(meta["capacidades"]) <= {c["id"] for c in kb.capacidades()}


def test_ameacas_so_com_ttps_do_attack():
    idx = _indice_attack()
    assert len(kb.ameacas()) >= 3
    for aid, a in kb.ameacas().items():
        assert a["verificacao"] in VERIF and a["fontes"]
        assert set(a["cartoes"]) <= {p.stem for p in CARTOES}
        if idx:
            usa = set().union(*(set(idx[s]["usa"]) for s in a["attack_ids"]))
            assert set(a["ttps"]) <= usa, (aid, set(a["ttps"]) - usa)


def test_regras_tem_niveis_validos():
    regras = miniyaml.load(CUR / "regras.yaml")["regras"]
    assert {r["nivel"] for r in regras} <= {"N0", "N1", "N2", "N3", "N4", None}
    por_id = {r["id"]: r["nivel"] for r in regras}
    assert por_id["R-X1"] == "N2" and por_id["R-A5"] == "N1" and por_id["G-1"] == "N3" and por_id["R-A4"] == "N4"


def test_cti_para_hunt_cobre_tipos_do_adr():
    tipos = {o["tipo_objeto"]: o for o in miniyaml.load(CUR / "cti-para-hunt.yaml")["objetos"]}
    assert {"ator", "ioc", "campanha", "vulnerabilidade"} <= set(tipos)
    assert tipos["ioc"]["forma"] == "varredura" and tipos["ioc"]["capacidade"] == "C5"
    assert tipos["ator"]["por_ttp"] is True
