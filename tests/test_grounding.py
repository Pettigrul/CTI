import re
import sys

import pytest
from conftest import ROOT, rodar

sys.path.insert(0, str(ROOT / "tests" / "fixtures" / "ciclo"))
import cenarios as S  # noqa: E402

from cti import grounding  # noqa: E402
from cti.ledger import Ledger  # noqa: E402

PROTO = ROOT / "docs/specs/th-harness-evolution/prototipos/grounding/relatorio-exemplo.md"


def relatorio(caso):
    rodar("scripts/cases.py", "relatorio", caso.name)
    return (caso / "relatorio.md").read_text()


def escrever(caso, nome, texto):
    p = caso / "relatorio.md"
    md = p.read_text()
    md2 = re.sub(rf"(<!-- escrever:{re.escape(nome)} -->\n).*?(\n<!-- /escrever:{re.escape(nome)} -->)",
                 lambda m: m.group(1) + texto + m.group(2), md, flags=re.S)
    assert md2 != md
    p.write_text(md2)


def concluir(caso):
    p = caso / "case.md"
    md = p.read_text().replace("status: aberto", "status: concluido")
    md = md.replace("_O que já está verificado, com referência à evidência (E-0001, raw/...)._", "Verificado [A-0001].")
    p.write_text(md)


def check(caso):
    r = rodar("scripts/cases.py", "check", caso.name, check=False)
    return r.returncode, r.stdout


def preencher_minimo(caso, ids):
    escrever(caso, "resumo", f"- **Confirmado:** 192.0.2.10 serve phishing da marca [{ids['A']}].")
    escrever(caso, "conclusao", f"O IP é malicioso. **Confirmado** [{ids['A']}].")
    escrever(caso, "acoes", f"- Bloquear 192.0.2.10 [{ids['A']}].")
    escrever(caso, f"achados-{ids['L']}", f"- **Confirmado:** reputação maliciosa em duas fontes [{ids['E1']}, {ids['E2']}].")


# ---------- protótipo ----------
def test_reproduz_prototipo_7_falhas_0_falso_positivo(caso):
    led = Ledger(caso)
    for i in range(9):
        S.ev(caso, consulta=f"q{i}")
    a1 = led.acrescentar("afirmacao", {"texto": "documento indexado", "base": "observado", "confianca": "confirmado",
                                       "sustentada_por": ["E-0004"]})["id"]
    led.acrescentar("afirmacao", {"texto": "documento indexado no servidor", "base": "observado",
                                  "confianca": "confirmado", "sustentada_por": ["E-0004"]})
    led.acrescentar("correcao", {"supersede": a1, "motivo": "duplicada", "registro": {"substituida_por": "A-0002"}})
    v = grounding.checar_relatorio(PROTO.read_text(), led)
    por_linha = {}
    for x in v:
        n = int(re.search(r"relatorio\.md:(\d+)", x["msg"]).group(1))
        por_linha.setdefault(n, set()).add(x["regra"])
    assert por_linha == {12: {"G-1"}, 18: {"G-4"}, 19: {"G-1", "G-3"}, 20: {"G-2", "G-3"}, 21: {"G-5"},
                         22: {"G-3"}, 23: {"G-2"}}


def test_legado_so_g1_g2_como_aviso(tmp_path):
    (tmp_path / "evidence-log.md").write_text("| E-0001 | x |\n")
    texto = ("## Achados relevantes\n\n- **Confirmado:** algo [E-0001].\n- **Provável:** o host causou tudo [E-0007].\n"
             "- Nenhum arquivo encontrado.\n")
    v = grounding.checar_relatorio(texto, None, caso_dir=tmp_path)
    assert {x["regra"] for x in v} == {"G-1", "G-2"} and {x["nivel"] for x in v} == {"N4"}
    (tmp_path / "relatorio.md").write_text(texto)
    erros, avisos = grounding.checar_legado(tmp_path)
    assert erros == [] and len(avisos) == 2 and all(a.startswith(("G-1", "G-2")) for a in avisos)


# ---------- níveis ----------
def test_caso_minimo_de_enriquecimento_fecha(caso):
    ids = S.enriquecimento(caso)
    relatorio(caso)
    preencher_minimo(caso, ids)
    concluir(caso)
    rc, out = check(caso)
    assert rc == 0, out


def test_unidade_sem_citacao_aviso_em_aberto_erro_ao_concluir_override_libera(caso):
    ids = S.enriquecimento(caso)
    relatorio(caso)
    preencher_minimo(caso, ids)
    escrever(caso, "resumo", "- **Confirmado:** o IP serve phishing da marca.")
    rc, out = check(caso)
    assert rc == 0 and "WARN" in out and "G-1" in out and "G-3" in out
    concluir(caso)
    rc, out = check(caso)
    assert rc == 1 and re.search(r"FAIL .*G-1 ", out)
    r = rodar("scripts/cases.py", "override", caso.name, "--justificativa", "confirmado por telefone com o dono")
    assert "D-0001" in r.stdout
    relatorio(caso)  # o override muda o head; regenerar traz o apêndice
    assert "⚠ D-0001" in (caso / "relatorio.md").read_text()
    rc, out = check(caso)
    assert rc == 0, out
    assert "override D-0001" in out


def test_causal_exige_relacao_comprovada(caso):
    ids = S.enriquecimento(caso)
    relatorio(caso)
    preencher_minimo(caso, ids)
    escrever(caso, "conclusao", f"**Provável:** o IP originou a campanha [{ids['A']}].")
    concluir(caso)
    rc, out = check(caso)
    assert rc == 1 and "G-4" in out
    led = Ledger(caso)
    r = led.acrescentar("afirmacao", {"linha": ids["L"], "texto": "o IP originou a conexão", "base":
                                      "relacao-comprovada", "confianca": "confirmado", "sustentada_por": [ids["E1"]],
                                      "relacao": {"rel": "originou", "de": "ip:192.0.2.10", "para": "host:h1",
                                                  "mecanismo": "ProcessGuid"}})["id"]
    relatorio(caso)
    escrever(caso, "conclusao", f"**Provável:** o IP originou a conexão [{r}].")
    rc, out = check(caso)
    assert "G-4" not in out, out


def test_negativa_exige_cobertura_ou_ausencia(caso):
    ids = S.enriquecimento(caso)
    relatorio(caso)
    preencher_minimo(caso, ids)
    escrever(caso, "conclusao", f"Nenhum host comprometido [{ids['A']}].")
    concluir(caso)
    rc, out = check(caso)
    assert rc == 1 and "G-5" in out
    escrever(caso, "conclusao", f"Ausência de evidência de host comprometido: a cobertura não foi verificada "
                                f"[{ids['A']}].")
    rc, out = check(caso)
    assert "G-5" not in out
    led = Ledger(caso)
    p = led.acrescentar("passo", {"linha": ids["L"], "proposito": "sonda"})["id"]
    x = S.res(led, p, "nao-observado", "verificada(positivo)", [S.ev(caso, "edr", "sonda")])
    relatorio(caso)
    escrever(caso, "conclusao", f"Nenhum host comprometido no escopo [{x}].")
    rc, out = check(caso)
    assert "G-5" not in out, out


def test_rotulo_acima_da_confianca(caso):
    ids = S.enriquecimento(caso)
    led = Ledger(caso)
    a = led.acrescentar("afirmacao", {"linha": ids["L"], "texto": "hospedado no ASN X", "base": "inferencia",
                                      "confianca": "provavel", "sustentada_por": [ids["E1"]]})["id"]
    relatorio(caso)
    preencher_minimo(caso, ids)
    escrever(caso, "conclusao", f"- **Confirmado:** hospedado no ASN X [{a}].")
    rc, out = check(caso)
    assert rc == 0 and "G-3 " in out and "acima da confiança vigente" in out


def test_override_de_gravacao_exige_marca(caso):
    ids = S.enriquecimento(caso)
    led = Ledger(caso)
    a = led.acrescentar("afirmacao", {"linha": ids["L"], "texto": "o IP causou o vazamento", "base": "correlacao-temporal",
                                      "confianca": "provavel", "sustentada_por": [ids["E1"]],
                                      "relacao": {"rel": "originou", "de": "ip:192.0.2.10", "para": "host:h1"}},
                        override="especialista aceitou o risco")["id"]
    relatorio(caso)
    preencher_minimo(caso, ids)
    escrever(caso, "conclusao", f"- **Provável:** relação com o vazamento [{a}].")
    _, out = check(caso)
    assert "G-8" in out
    escrever(caso, "conclusao", f"- **Provável:** relação com o vazamento ⚠ [{a}].")
    _, out = check(caso)
    assert "G-8" not in out


def test_icd203_palavra_e_faixa(caso):
    ids = S.enriquecimento(caso)
    relatorio(caso)
    preencher_minimo(caso, ids)
    escrever(caso, "conclusao", f"É muito provável (55–80%) que o IP seja do ator [{ids['A']}].")
    _, out = check(caso)
    assert "G-9" in out
    escrever(caso, "conclusao", f"É muito provável (80–95%) que o IP seja do ator [{ids['A']}].")
    _, out = check(caso)
    assert "G-9" not in out


def test_bloco_gerado_desatualizado(caso):
    ids = S.enriquecimento(caso)
    relatorio(caso)
    preencher_minimo(caso, ids)
    S.ev(caso, "shodan", "ip")
    _, out = check(caso)
    assert "G-7" in out and "desatualizado" in out
    concluir(caso)
    rc, out = check(caso)
    assert rc == 1 and re.search(r"FAIL .*G-7", out)
    relatorio(caso)
    rc, out = check(caso)
    assert rc == 0, out


def test_escrever_vazio_e_nao_avaliado_sem_lacuna_falham_ao_concluir(caso):
    led = Ledger(caso)
    led.acrescentar("linha", {"titulo": "escopo", "capacidade": "C15", "finalidade": "até onde foi?",
                              "escopo": {"entidades": ["host:h1"], "janela": "2026-11-01"}})
    relatorio(caso)
    concluir(caso)
    rc, out = check(caso)
    assert rc == 1 and "ESCREVER" in out and "'Não avaliado' sem lacuna" in out and "R-G6" in out


def test_formalismo_leve_silencia_aberto_mas_nao_concluido(caso):
    ids = S.enriquecimento(caso)
    relatorio(caso)
    preencher_minimo(caso, ids)
    escrever(caso, "conclusao", "Sem referência nenhuma aqui.")
    md = caso / "case.md"
    md.write_text(md.read_text().replace("status: aberto", "status: aberto\nformalismo: leve"))
    rc, out = check(caso)
    assert "G-1" not in out
    concluir(caso)
    rc, out = check(caso)
    assert rc == 1 and "G-1" in out


def test_atribuicao_sem_contestacao_isolada_falha_ao_concluir(caso, tmp_path):
    ids = S.enriquecimento(caso)
    led = Ledger(caso)
    a = led.acrescentar("afirmacao", {"linha": ids["L"], "texto": "infraestrutura do grupo X", "base": "inferencia",
                                      "confianca": "provavel", "sustentada_por": [ids["E1"], ids["E2"]],
                                      "relacao": {"rel": "atribuido-a", "de": "ip:192.0.2.10", "para": "ator:grupo-x"}})["id"]
    relatorio(caso)
    preencher_minimo(caso, ids)
    concluir(caso)
    rc, out = check(caso)
    assert rc == 1 and "R-A1" in out and "G-6" in out
    # contestação no mesmo contexto não conta
    saida = tmp_path / "saida.json"
    saida.write_text('{"revisoes": [{"revisa": "%s", "parecer": "aceita", "justificativa": "ok"}]}' % a)
    rodar("scripts/cases.py", "revisar", caso.name, "--papel", "contestador", "--runtime", "manual", "--alvo", a,
          "--saida", saida, "--contexto", "mesmo-contexto")
    rodar("scripts/cases.py", "ach", caso.name, "--linha", ids["L"])
    relatorio(caso)
    rc, out = check(caso)
    assert rc == 1 and "R-A1" in out and "G-6" not in out
    rodar("scripts/cases.py", "revisar", caso.name, "--papel", "contestador", "--runtime", "manual", "--alvo", a,
          "--saida", saida, "--contexto", "isolado")
    relatorio(caso)
    rc, out = check(caso)
    assert rc == 0, out


def test_refutada_sem_rodada_so_avisa_e_malicioso_confirmado_exige_atestacao(caso):
    led = Ledger(caso)
    L = S.linha(led, raciocinio="r", fronteiras="f", escopo={"entidades": ["host:wks-001"], "janela": "2026-11-20",
                                                             "denominador": "1 host"})
    h = led.acrescentar("hipotese", {"linha": L, "texto": "x", "prediz": ["a"], "refuta_se": ["b"]})["id"]
    h2 = led.acrescentar("hipotese", {"linha": L, "texto": "y", "prediz": ["c"], "refuta_se": ["d"],
                                      "papel": "alternativa-benigna"})["id"]
    e = S.ev(caso)
    p = led.acrescentar("passo", {"linha": L, "testa": h2, "proposito": "assinatura da DLL"})["id"]
    S.res(led, p, "observado(1)", "nao-verificada", [e])
    a = led.acrescentar("afirmacao", {"linha": L, "texto": "DLL sem assinatura", "base": "observado",
                                      "confianca": "confirmado", "sustentada_por": [e], "avalia_hipoteses": {h: "C", h2: "I"}})["id"]
    led.acrescentar("transicao", {"alvo": h2, "de": "aberta", "para": "refutada", "motivo": "DLL sem assinatura"})
    led.acrescentar("transicao", {"alvo": L, "de": "aberta", "para": "encerrada(malicioso-confirmado)", "motivo": "m",
                                  "desfecho": {"veredito": "malicioso-confirmado"}})
    relatorio(caso)
    for nome, txt in (("resumo", f"- **Confirmado:** DLL sem assinatura [{a}]."), ("conclusao", f"Malicioso [{a}]."),
                      ("acoes", f"Isolar [{a}].")):
        escrever(caso, nome, txt)
    _, out = check(caso)
    assert re.search(rf"WARN .*R-A1 {h2} refutada", out)
    concluir(caso)
    rc, out = check(caso)
    assert rc == 1 and "R-V10" in out
    assert not re.search(rf"FAIL .*R-A1 {h2}", out), "R-A1 fora de atribuição é só aviso"
    led.acrescentar("decisao", {"tipo_decisao": "atestacao", "alvo": L, "texto": "IR confirmou na máquina"},
                    autor="especialista:ana")
    relatorio(caso)
    rc, out = check(caso)
    assert "R-V10" not in out and rc == 0, out


def test_objecao_sem_resposta_falha_ao_concluir_e_passa_com_override(caso, tmp_path):
    ids = S.enriquecimento(caso)
    saida = tmp_path / "s.json"
    saida.write_text('{"revisoes": [{"revisa": "%s", "parecer": "objeta", "objecao": "explicacao-alternativa", '
                     '"justificativa": "pode ser CDN compartilhada", "sustentada_por": ["%s"]}]}' % (ids["A"], ids["E1"]))
    rodar("scripts/cases.py", "revisar", caso.name, "--papel", "contestador", "--runtime", "manual", "--alvo",
          ids["A"], "--saida", saida, "--contexto", "isolado")
    relatorio(caso)
    preencher_minimo(caso, ids)
    concluir(caso)
    rc, out = check(caso)
    assert rc == 1 and "R-A3" in out
    rodar("scripts/cases.py", "override", caso.name, "--justificativa", "CDN descartada por contato direto")
    relatorio(caso)
    rc, out = check(caso)
    assert rc == 0, out


def test_ra4_correcao_que_sobe_confianca_avisa(caso):
    ids = S.enriquecimento(caso)
    led = Ledger(caso)
    a = led.acrescentar("afirmacao", {"linha": ids["L"], "texto": "z", "base": "observado", "confianca": "provavel",
                                      "sustentada_por": [ids["E1"]]})["id"]
    led.acrescentar("correcao", {"supersede": a, "motivo": "revi", "registro": {"confianca": "confirmado"}})
    regs = led.ler()
    v = grounding._ra4(regs)
    assert v and v[0]["regra"] == "R-A4" and v[0]["nivel"] == "N4"


def test_narrativa_frase_a_frase(caso):
    ids = S.enriquecimento(caso)
    texto = ("<!-- escrever:narrativa -->\nO IP respondeu ao alerta [%s]. Depois ele executou o payload. "
             "A conta foi usada [%s].\n<!-- /escrever:narrativa -->\n" % (ids["E1"], ids["A"]))
    v = grounding.checar_relatorio(texto, Ledger(caso))
    assert [x["regra"] for x in v].count("R-G7") == 2  # frase sem referência + verbo causal sem relacao-comprovada


@pytest.mark.parametrize("texto,esperado", [
    ("- Ações gerais.", "N4"),
])
def test_acoes_so_aviso(caso, texto, esperado):
    S.enriquecimento(caso)
    v = grounding.checar_relatorio(f"<!-- escrever:acoes -->\n{texto}\n<!-- /escrever:acoes -->\n", Ledger(caso))
    assert v and {x["nivel"] for x in v} == {esperado}
