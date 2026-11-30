"""Versão HTML do relatório: autocontida, sem rede, dados escapados, IDs clicáveis, legado e avisos de escrita."""
import json
import re
import sys

from conftest import ROOT, rodar

sys.path.insert(0, str(ROOT / "tests" / "fixtures" / "ciclo"))
import cenarios as S  # noqa: E402

from cti import relatorio as R  # noqa: E402
from cti import relatorio_html as H  # noqa: E402
from cti.ledger import Ledger  # noqa: E402


def gerar(caso, *extra):
    return rodar("scripts/cases.py", "relatorio", caso.name, *extra)


def dados(html):
    m = re.search(r'<script type="application/json" id="dados">(.*?)</script>', html, re.S)
    assert m
    return json.loads(m.group(1))


def recursos_externos(html):
    """src/href que buscariam algo fora do arquivo (âncoras, data: e links de texto com target=_blank à parte)."""
    out = []
    for m in re.finditer(r'<(\w+)[^>]*?\s(src|href)="([^"]*)"', html):
        tag, attr, url = m.groups()
        if url.startswith(("#", "data:")) or (tag == "a" and attr == "href"):
            continue
        out.append(m.group(0))
    return out + re.findall(r"@import|url\((?!['\"]?data:|['\"]?#)[^)]*\)", html)


def test_relatorio_gera_html_autocontido(caso):
    ids = S.enriquecimento(caso)
    r = gerar(caso)
    assert "relatorio.html" in r.stdout
    html = (caso / "relatorio.html").read_text()
    assert "Content-Security-Policy" in html and "default-src 'none'" in html
    assert recursos_externos(html) == []
    d = dados(html)
    assert ids["A"] in d["registros"] and d["registros"][ids["A"]]["campos"]["confianca"] == "confirmado"
    assert any(i["valor"] == "192.0.2.10" and i["avaliacao"] == "maliciosa" for i in d["iocs"])
    assert f'data-ref="{ids["A"]}"' in html  # ID citado no markdown vira botão que abre o registro


def test_sem_html(caso):
    S.enriquecimento(caso)
    r = gerar(caso, "--sem-html")
    assert "relatorio.html" not in r.stdout and not (caso / "relatorio.html").exists()


def test_publico_gera_html_proprio(caso):
    S.enriquecimento(caso)
    gerar(caso, "--publico")
    assert (caso / "relatorio-publico.html").exists()
    html = (caso / "relatorio-publico.html").read_text()
    assert "TICKET-TESTE" not in html  # a base de autorização não vai para fora


def test_dados_hostis_sao_escapados(caso):
    ids = S.enriquecimento(caso)
    Ledger(caso).acrescentar("lacuna", {"classe": "nao-observavel", "texto": "</script><script>alert(1)</script>  ",
                                        "dados_que_fechariam": "<img src=x onerror=alert(1)>", "linha": ids["L"]})
    gerar(caso)
    html = (caso / "relatorio.html").read_text()
    assert "<script>alert(1)" not in html and "<img src=x" not in html
    lac = [x for x in dados(html)["lacunas"] if "alert" in json.dumps(x)]
    assert lac and "</script>" in json.dumps(lac, ensure_ascii=False)  # o dado chega íntegro ao JS


def test_ledger_aceita_separadores_unicode_no_texto(caso):
    """U+2028, \\x0b e \\x85 vêm de log e são válidos dentro de string JSON; o ledger não pode quebrar a linha neles."""
    ids = S.enriquecimento(caso)
    Ledger(caso).acrescentar("lacuna", {"classe": "nao-observavel", "texto": "a\u2028b\x0bc\x85d",
                                        "dados_que_fechariam": "x", "linha": ids["L"]})
    assert Ledger(caso).ler()[-1]["texto"] == "a\u2028b\x0bc\x85d"
    gerar(caso)
    assert "\u2028" not in (caso / "relatorio.html").read_text().split('id="dados">')[1]  # escapado no JSON


def test_inline_markdown_seguro():
    out = H.inline("ver [x](javascript:alert(1)) e [y](https://exemplo.example/a) A-0001 **Confirmado**")
    assert 'href="javascript' not in out  # o link perigoso vira texto
    assert 'href="https://exemplo.example/a"' in out and 'rel="noopener noreferrer"' in out
    assert 'data-ref="A-0001"' in out and "<strong>" in out


def test_legado_por_markdown(tmp_path):
    md = tmp_path / "rel.md"
    md.write_text("# Caso legado\n\n## Resumo\n\nO domínio cobranca-bv.example e o IP 203.0.113.9 são maliciosos. "
                  "Fonte: [VT](https://www.virustotal.com/gui/domain/x) e config.json.\n\n"
                  "| Indicador | Veredito |\n|---|---|\n| 203.0.113.9 | Malicioso |\n| 198.51.100.4 | Suspeito |\n\n"
                  "```mermaid\ngraph LR\n  a[cobranca-bv.example] --> b[203.0.113.9]\n```\n", encoding="utf-8")
    r = rodar("scripts/cases.py", "relatorio", "--html", str(md))
    assert "rel.html" in r.stdout
    html = (tmp_path / "rel.html").read_text()
    assert recursos_externos(html) == []
    d = dados(html)
    valores = {i["valor"] for i in d["iocs"]}
    assert {"cobranca-bv.example", "203.0.113.9"} <= valores
    assert "www.virustotal.com" not in valores and "config.json" not in valores  # referência e arquivo não são IOC
    assert d["legado"] and 'class="grafo-md"' in html


def test_avisos_de_escrita_curta_ou_sem_id():
    curto = "## Resumo executivo\n\n<!-- escrever:resumo -->\nTudo malicioso.\n<!-- /escrever:resumo -->\n"
    av = R.avisos_escrita(curto)
    assert any("palavras" in a for a in av) and any("não cita" in a for a in av)
    longo = " ".join(["O IP 192.0.2.10 serve phishing da marca [A-0001], visto em duas fontes [E-0001]."] * 12)
    bom = f"<!-- escrever:resumo -->\n{longo}\n<!-- /escrever:resumo -->\n"
    assert R.avisos_escrita(bom) == []
    guia = f"<!-- escrever:resumo -->\n{R.ESCREVER['resumo'][1]}\n<!-- /escrever:resumo -->\n"
    assert R.avisos_escrita(guia) == []  # bloco ainda não escrito é assunto do check, não deste aviso


def test_aviso_de_escrita_nao_bloqueia(caso):
    S.enriquecimento(caso)
    gerar(caso)
    p = caso / "relatorio.md"
    p.write_text(p.read_text().replace(R.ESCREVER["resumo"][1], "Curto."))
    r = gerar(caso)
    assert r.returncode == 0 and "AVISO escrita: bloco escrever:resumo" in r.stdout
    assert (caso / "relatorio.html").exists()


def test_timeline_da_reconstrucao_agrupa_e_filtra(caso):
    ids = S.enriquecimento(caso)
    vista = caso / "vistas" / "reconstrucao"
    vista.mkdir(parents=True)
    ruido = [{"ts": f"2026-11-02T0{i}:00:00Z", "fonte": "win", "resumo": "logon rotina", "fases": [],
              "entidades": ["host:h1"], "evidencia": ids["E1"]} for i in range(5)]
    alvo = [{"ts": f"2026-11-03T0{i}:00:00Z", "fonte": "proxy", "resumo": "beacon", "fases": [],
             "entidades": ["ip:192.0.2.10"], "evidencia": ids["E1"]} for i in range(4)]
    fase = [{"ts": "2026-11-01T00:00:00Z", "fonte": "mail", "resumo": "anexo", "fases": ["T1566.001"],
             "entidades": [], "evidencia": ids["E2"]}]
    (vista / "timeline.json").write_text(json.dumps({"linhas": ruido + alvo + fase, "buracos": [
        {"de": "2026-11-02T00:00:00Z", "ate": "2026-11-02T06:00:00Z", "fonte": "win", "horas": 6}]}))
    d = H.dados_ledger(R.Ctx(caso))
    textos = [e["texto"] for e in d["timeline"]]
    assert len(d["timeline"]) == 2  # ruído de host fora; quatro beacons viram um item
    assert textos[0].startswith("anexo") and "fase T1566.001" in textos[0]
    assert "×4" in textos[1] and d["timeline"][1]["avaliacao"] == "maliciosa"
    assert d["timeline"][0]["avaliacao"] == "indeterminada"  # fase sem julgamento não vira malicioso
    assert d["buracos"][0]["fonte"] == "win"
