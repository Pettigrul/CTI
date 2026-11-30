"""Projetos: casos agrupados, fatos append-only, índice SQLite (grafo + FTS5) e memória destilada."""
import json
import sqlite3
import sys

import pytest
from conftest import ROOT, rodar

sys.path.insert(0, str(ROOT / "tests" / "fixtures" / "ciclo"))
import cenarios as S  # noqa: E402

from cti import caso_path, projeto as P, projeto_de, todos_casos  # noqa: E402
from cti.ledger import Ledger  # noqa: E402


@pytest.fixture
def proj(casos):
    rodar("scripts/cases.py", "projeto", "novo", "inc-x", "--titulo", "Incidente X", "--base", "INC-TESTE")
    return P.caminho("inc-x")


def _novo_caso(slug, projeto=None, tlp="amber"):
    extra = ["--projeto", projeto] if projeto else []
    rodar("scripts/cases.py", "new", slug, "--tipo", "incidente", "--tlp", tlp, "--base", "INC-TESTE",
          "--date", "2026-11-30", *extra)
    return caso_path(f"2026-11-30-{slug}")


def test_novo_projeto_cria_estrutura(proj):
    for f in ("projeto.md", "memoria.md", "fatos.jsonl", ".memoria.db"):
        assert (proj / f).exists(), f
    assert (proj / "casos").is_dir() and (proj / "relatorios").is_dir()
    assert P.meta("inc-x")["base_autorizacao"] == "INC-TESTE"
    r = rodar("scripts/cases.py", "projeto", "novo", "inc-x", "--titulo", "y", "--base", "z", check=False)
    assert r.returncode == 2 and "já existe" in r.stderr


def test_slug_invalido(casos):
    r = rodar("scripts/cases.py", "projeto", "novo", "Inc X", "--titulo", "y", "--base", "z", check=False)
    assert r.returncode == 2


def test_caso_no_projeto_e_localizavel(proj, casos):
    c = _novo_caso("a", "inc-x")
    avulso = _novo_caso("b")
    assert c.parent == proj / "casos"
    assert projeto_de(c) == "inc-x" and projeto_de(avulso) is None
    assert "projeto: inc-x" in (c / "case.md").read_text()
    assert {p.name for p in todos_casos()} == {"2026-11-30-a", "2026-11-30-b"}
    # comandos de caso funcionam só com o id
    chk = rodar("scripts/cases.py", "check", "2026-11-30-a", check=False).stdout
    assert "2026-11-30-a: caso aberto sem 'Próximo passo'" in chk and "não encontrado" not in chk
    st = rodar("scripts/cases.py", "status").stdout
    assert "2026-11-30-a (projeto inc-x)" in st and "projeto inc-x [1 casos]" in st
    rodar("scripts/cases.py", "index")
    assert "../projetos/inc-x/casos/2026-11-30-a/case.md" in (casos / "INDEX.md").read_text()


def test_caso_em_projeto_inexistente(casos):
    r = rodar("scripts/cases.py", "new", "a", "--projeto", "nao-existe", "--base", "x", check=False)
    assert r.returncode != 0 and "projeto não encontrado" in r.stderr


def test_ledger_vira_grafo_busca_e_memoria(proj):
    c = _novo_caso("a", "inc-x")
    ids = S.enriquecimento(c)
    Ledger(c).acrescentar("afirmacao", {"linha": ids["L"], "texto": "o domínio phish.example resolve para 192.0.2.10",
                                        "base": "observado", "confianca": "confirmado", "sustentada_por": [ids["E1"]],
                                        "relacao": {"de": "dominio:phish.example", "rel": "resolve-para",
                                                    "para": "ip:192.0.2.10"}})
    n = P.consolidar("inc-x")
    assert n["casos"] == 1 and n["nos"] >= 3
    g = P.grafo("inc-x", "ip:192.0.2.10", saltos=1)
    nomes = {f"{x['tipo']}:{x['valor']}" for x in g["nos"]}
    assert {"ip:192.0.2.10", "dominio:phish.example", "caso:2026-11-30-a"} <= nomes
    assert any(a["rel"] == "resolve-para" for a in g["arestas"])
    hits = P.buscar("inc-x", "phish marca")
    assert hits and hits[0]["caso"] == "2026-11-30-a"
    mem = (proj / "memoria.md").read_text()
    assert "`ip:192.0.2.10`" in mem and "<!-- escrever:contexto -->" in mem


def test_lembrar_substituir_e_buscar(proj):
    f1 = P.lembrar("inc-x", "O operador usa o ASN 64500", entidades=["asn:64500"], origem="2026-11-30-a/A-0001")
    assert f1["id"] == "F-0001"
    f2 = P.lembrar("inc-x", "O operador migrou para o ASN 64501", entidades=["asn:64501"], substitui="F-0001",
                   confianca="confirmado")
    vig = {f["id"] for f in P.fatos_vigentes("inc-x")}
    assert vig == {f2["id"]}
    P.lembrar("inc-x", "Pergunta antiga", tipo="pergunta", valido_ate="2020-01-01")
    assert any(f.get("expirado") for f in P.fatos_vigentes("inc-x"))
    assert P.buscar("inc-x", "migrou")[0]["ref"] == "F-0002"
    with pytest.raises(ValueError):
        P.lembrar("inc-x", "x", substitui="F-9999")
    with pytest.raises(ValueError):
        P.lembrar("inc-x", "x", entidades=["sem-tipo"])
    # append-only: as três linhas continuam no arquivo
    assert len((proj / "fatos.jsonl").read_text().splitlines()) == 3


def test_blocos_escritos_sobrevivem_a_consolidacao(proj):
    mem = proj / "memoria.md"
    texto = mem.read_text().replace(P.ESCREVER_MEMORIA["licoes"][1], "Não confiar no WHOIS do registrador Y.")
    mem.write_text(texto)
    P.consolidar("inc-x")
    assert "Não confiar no WHOIS do registrador Y." in mem.read_text()


def test_conflito_de_avaliacao_entre_casos(proj):
    for slug, aval in (("a", "maliciosa"), ("b", "benigna")):
        c = _novo_caso(slug, "inc-x")
        ids = S.enriquecimento(c)
        Ledger(c).acrescentar("afirmacao", {"linha": ids["L"], "texto": f"192.0.2.99 é {aval}", "base": "observado",
                                            "confianca": "provavel", "sustentada_por": [ids["E1"]],
                                            "avaliacao": aval, "no": "ip:192.0.2.99"})
    P.consolidar("inc-x")
    assert any(k["entidade"] == "ip:192.0.2.99" for k in P.conflitos("inc-x"))
    assert "conflito de avaliação" in (proj / "memoria.md").read_text()


def test_tlp_da_memoria_e_o_mais_restrito(proj):
    _novo_caso("a", "inc-x", tlp="red")
    P.consolidar("inc-x")
    assert "TLP:RED" in (proj / "memoria.md").read_text()


def test_indice_e_reconstruivel_e_detecta_mudanca(proj):
    c = _novo_caso("a", "inc-x")
    P.consolidar("inc-x")
    assert not P.velho("inc-x")
    S.enriquecimento(c)
    assert P.velho("inc-x")
    P.db_path("inc-x").unlink()
    assert P.buscar("inc-x", "reputação")  # reconstrói sozinho
    with sqlite3.connect(P.db_path("inc-x")) as con:
        assert con.execute("SELECT count(*) FROM casos").fetchone()[0] == 1


def test_mover_caso_avulso(proj, casos):
    c = _novo_caso("solto")
    rodar("scripts/cases.py", "projeto", "mover", c.name, "inc-x")
    novo = proj / "casos" / c.name
    assert novo.exists() and not c.exists()
    assert "projeto: inc-x" in (novo / "case.md").read_text()


def test_contexto_e_grafo_cli(proj):
    c = _novo_caso("a", "inc-x")
    S.enriquecimento(c)
    out = rodar("scripts/cases.py", "projeto", "contexto", "inc-x").stdout
    assert "Projeto inc-x" in out and "Entidades-chave" in out and "192.0.2.10" in out
    js = json.loads(rodar("scripts/cases.py", "projeto", "grafo", "inc-x", "--formato", "json").stdout)
    assert js["nos"]
    mm = rodar("scripts/cases.py", "projeto", "grafo", "inc-x", "--entidade", "ip:192.0.2.10",
               "--formato", "mermaid").stdout
    assert mm.startswith("graph LR")


def test_busca_sem_operadores_fts(proj):
    assert P.buscar("inc-x", 'NEAR( "x" OR') == [] or True  # não levanta erro de sintaxe do FTS5
    assert P._fts_consulta('a" OR b') == '"OR"*'
