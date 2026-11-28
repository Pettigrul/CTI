import json
import re
import sys

from conftest import ROOT, rodar

sys.path.insert(0, str(ROOT / "tests" / "fixtures" / "ciclo"))
import cenarios as S  # noqa: E402

from cti import relatorio as R  # noqa: E402
from cti.ledger import Ledger, registrar_evidencia  # noqa: E402


def gerar(caso, *extra, check=True):
    return rodar("scripts/cases.py", "relatorio", caso.name, *extra, check=check)


def blocos(caso, nome="relatorio.md"):
    return [(s["tipo"], s["nome"]) for s in R.segmentos((caso / nome).read_text()) if s["tipo"] != "fora"]


def test_esqueleto_comum_e_bloco_por_modalidade(caso):
    S.enriquecimento(caso)
    gerar(caso)
    nomes = [n for _, n in blocos(caso)]
    for b in ("cabecalho", "resumo", "linhas", "consultas", "cobertura", "conclusao", "acoes", "overrides", "iocs"):
        assert b in nomes
    assert "hipoteses" not in nomes and "negativa" not in nomes
    md = (caso / "relatorio.md").read_text()
    assert re.search(r"<!-- gerado:iocs ledger=A-0001 sha=[0-9a-f]{8} -->", md)
    assert "| 192.0.2.10 | ip | maliciosa | Confirmado | A-0001 |" in md
    assert "## Resumo executivo" in md and "## Ações recomendadas" in md  # legível para quem conhece o template


def test_tipo_do_caso_nao_muda_blocos(caso):
    S.prototipo_ciclo(caso)
    gerar(caso)
    antes = blocos(caso)
    md = caso / "case.md"
    md.write_text(md.read_text().replace("tipo: hunt", "tipo: enriquecimento"))
    (caso / "relatorio.md").unlink()
    gerar(caso)
    assert blocos(caso) == antes
    assert ("gerado", "hipoteses") in antes


def test_regeneracao_preserva_escrever_e_texto_fora(caso):
    ids = S.enriquecimento(caso)
    gerar(caso)
    p = caso / "relatorio.md"
    md = p.read_text()
    md = md.replace("_2–4 frases: veredito, severidade e confiança, cada afirmação com rótulo (Confirmado/Provável/Não "
                    "verificado) e ID citado (A-xxxx, E-xxxx)._", f"Texto do analista [{ids['A']}].")
    md += "\nNota livre do especialista fora dos marcadores.\n"
    p.write_text(md)
    led = Ledger(caso)
    led.acrescentar("lacuna", {"classe": "nao-observavel", "texto": "sem passive DNS", "dados_que_fechariam": "chave",
                               "linha": ids["L"]})
    gerar(caso)
    novo = p.read_text()
    assert f"Texto do analista [{ids['A']}]." in novo
    assert "Nota livre do especialista fora dos marcadores." in novo
    assert "ledger=G-0001" in novo and "G-0001 [nao-observavel] sem passive DNS" in novo
    assert novo.count("<!-- escrever:resumo -->") == 1


def test_bloco_obrigatorio_sem_dado_cita_lacuna(caso):
    led = Ledger(caso)
    L = led.acrescentar("linha", {"titulo": "escopo", "capacidade": "C15", "finalidade": "até onde foi?",
                                  "escopo": {"entidades": ["host:h1"], "janela": "2026-11-01"}})["id"]
    led.acrescentar("lacuna", {"classe": "lacuna-telemetria", "texto": "sem EDR", "dados_que_fechariam": "EDR",
                               "linha": L, "bloco": "timeline"})
    gerar(caso)
    md = (caso / "relatorio.md").read_text()
    nomes = [n for _, n in blocos(caso)]
    for b in R.RECONSTRUCAO:
        assert b in nomes
    assert "## Linha do tempo\n\nNão avaliado: sem dado no ledger para este bloco [G-0001]." in md
    assert "Não avaliado:" in md and "N/A" not in md


def test_bloco_editado_a_mao_pede_confirmacao(caso):
    S.enriquecimento(caso)
    gerar(caso)
    p = caso / "relatorio.md"
    p.write_text(p.read_text().replace("| 192.0.2.10 | ip |", "| 192.0.2.99 | ip |"))
    S.ev(caso, "shodan", "ip")
    r = gerar(caso)
    assert "editado à mão" in r.stdout and "192.0.2.99" in p.read_text()
    gerar(caso, "--sobrescrever")
    assert "192.0.2.99" not in p.read_text()


def test_render_nao_toca_relatorio(caso):
    S.enriquecimento(caso)
    gerar(caso)
    antes = (caso / "relatorio.md").read_text()
    rodar("scripts/cases.py", "render", caso.name)
    assert (caso / "relatorio.md").read_text() == antes


def test_template_vira_esqueleto_mas_relatorio_manual_nao_e_sobrescrito(caso):
    S.enriquecimento(caso)
    assert "_2–4 frases" in (caso / "relatorio.md").read_text()  # template do new
    gerar(caso)
    assert "<!-- gerado:cabecalho" in (caso / "relatorio.md").read_text()
    (caso / "relatorio.md").write_text("# Relatório escrito à mão\n\nConteúdo.\n")
    r = gerar(caso)
    assert "não sobrescrevo" in r.stdout and (caso / "relatorio.md").read_text().startswith("# Relatório escrito")


def test_publico_omite_internos_e_gestao_e_curto(caso):
    ids = S.enriquecimento(caso)
    registrar_evidencia(caso, "edr", "consulta-secreta-interna", conteudo=b"x", classe="interno",
                        ferramenta="ferramenta:teste")
    gerar(caso)
    gerar(caso, "--publico")
    pub = (caso / "relatorio-publico.md").read_text()
    assert "consulta-secreta-interna" not in pub and "(interno, omitido)" in pub
    assert "Base de autorização" not in pub
    assert "consulta-secreta-interna" in (caso / "relatorio.md").read_text()
    g = (caso / "relatorio-gestao.md").read_text()
    assert g.startswith("# ") and "## Desfecho por linha" in g and len(g.splitlines()) < 40
    assert ids["L"] in g


def test_misp_em_red_sem_decisao_nao_gera(caso):
    S.enriquecimento(caso)
    md = caso / "case.md"
    md.write_text(md.read_text().replace("tlp: amber", "tlp: red"))
    r = gerar(caso, "--publico", "misp", check=False)
    assert r.returncode == 2 and not (caso / "vistas" / "misp-evento.json").exists()
    Ledger(caso).acrescentar("decisao", {"tipo_decisao": "tlp_representacao", "texto": "dono autorizou"},
                             autor="especialista:ana")
    gerar(caso, "--publico", "misp")
    ev = json.loads((caso / "vistas" / "misp-evento.json").read_text())
    assert ev["Event"]["Attribute"][0]["comment"] == "A-0001"


def test_grafo_mermaid_cita_ids_e_ach_obrigatorio_na_atribuicao(caso):
    ids = S.enriquecimento(caso)
    led = Ledger(caso)
    led.acrescentar("afirmacao", {"linha": ids["L"], "texto": "o IP resolve para phish.test", "base": "observado",
                                  "confianca": "confirmado", "sustentada_por": [ids["E1"]],
                                  "relacao": {"rel": "resolve-para", "de": "ip:192.0.2.10", "para": "dominio:phish.test"}})
    led.acrescentar("afirmacao", {"linha": ids["L"], "texto": "do grupo X", "base": "inferencia",
                                  "confianca": "provavel", "sustentada_por": [ids["E1"], ids["E2"]],
                                  "relacao": {"rel": "atribuido-a", "de": "ip:192.0.2.10", "para": "ator:grupo-x"}})
    gerar(caso)
    md = (caso / "relatorio.md").read_text()
    assert "```mermaid" in md and "-.->|resolve-para A-0002 E-0001|" in md
    assert "## ACH — hipóteses concorrentes\n\nNão avaliado:" in md
    gerar(caso, "--exportar", "evidencias")
    evs = json.loads((caso / "vistas" / "evidencias.json").read_text())
    assert [e["id"] for e in evs["evidencias"]] == [ids["E1"], ids["E2"]]


def test_entidade_recorta(caso):
    ids = S.enriquecimento(caso)
    led = Ledger(caso)
    L2 = led.acrescentar("linha", {"titulo": "outro", "capacidade": "C6", "finalidade": "f",
                                   "escopo": {"entidades": ["dominio:outro.test"]}})["id"]
    gerar(caso, "--entidade", "ip:192.0.2.10")
    md = (caso / "relatorio-entidade-ip-192.0.2.10.md").read_text()
    assert f"### {ids['L']}" in md and f"### {L2}" not in md
