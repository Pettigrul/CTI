"""Avaliação por gabarito (ADR 0021): pontuador, mutações, geradores, isolamento, `uso`, `rodar` e `comparar`.

Os cenários pequenos rodam aqui (segundos); `intrusao-bancaria-01` fica em `test_avaliar_lento.py`.
"""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import ROOT, rodar

sys.path.insert(0, str(ROOT / "scripts"))
import avaliar  # noqa: E402

DISP = {f"C{i}": "disponivel" for i in range(1, 16)}

SEM_REDE = """
import socket
def _bloqueia(*a, **k):
    raise OSError("rede bloqueada no teste")
socket.socket.connect = _bloqueia
socket.create_connection = _bloqueia
"""


@pytest.fixture
def sem_rede(tmp_path, monkeypatch):
    """`sitecustomize` que derruba qualquer conexão em todos os subprocessos Python (braços, CLIs, check)."""
    d = tmp_path / "sem_rede"
    d.mkdir()
    (d / "sitecustomize.py").write_text(SEM_REDE)
    monkeypatch.setenv("PYTHONPATH", str(d))
    return d


@pytest.fixture(scope="module")
def spray(tmp_path_factory):
    d = tmp_path_factory.mktemp("spray")
    _, boa = avaliar.rodar_braco("spray-01", "roteirizado", d / "r", historico=False, disp=DISP)
    _, ruim = avaliar.rodar_braco("spray-01", "ingenuo", d / "i", historico=False, disp=DISP)
    return d, boa, ruim


def test_gabaritos_validos():
    gs = sorted(avaliar.GABARITOS.glob("*.yaml"))
    assert {g.stem for g in gs} >= {"intrusao-bancaria-01", "beaconing-01", "spray-01", "cobertura-01"}
    for g in gs:
        assert avaliar.validar_gabarito(avaliar.miniyaml.load(str(g))) == [], g


@pytest.mark.parametrize("cen", ["beaconing-01", "spray-01", "cobertura-01", "intrusao-bancaria-01"])
def test_gerador_deterministico(cen, tmp_path):
    man = json.loads((avaliar.CENARIOS / cen / "dados" / "MANIFESTO.json").read_text())
    for i in (1, 2):
        subprocess.run([sys.executable, "-B", str(avaliar.CENARIOS / cen / "gerar.py"), "--semente",
                        str(man["semente"]), "--destino", str(tmp_path / str(i))], check=True, capture_output=True)
    a = json.loads((tmp_path / "1" / "MANIFESTO.json").read_text())
    b = json.loads((tmp_path / "2" / "MANIFESTO.json").read_text())
    assert a == b and a["arquivos"] == man["arquivos"]
    outra = tmp_path / "3"
    subprocess.run([sys.executable, "-B", str(avaliar.CENARIOS / cen / "gerar.py"), "--semente",
                    str(man["semente"] + 1), "--destino", str(outra)], check=True, capture_output=True)
    assert json.loads((outra / "MANIFESTO.json").read_text())["arquivos"] != man["arquivos"]


def test_dados_sem_rotulo_e_so_ips_de_documentacao():
    import re
    for cen in ("intrusao-bancaria-01", "beaconing-01", "spray-01", "cobertura-01"):
        for f in (avaliar.CENARIOS / cen / "dados").rglob("*.jsonl"):
            txt = f.read_text()
            assert not re.search(r"(?i)simulat|malicios|ataque|gabarito|\battack\b", txt), f
            for ip in set(re.findall(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", txt)):
                assert ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.")), (f, ip)


def test_isolamento_limpo_e_token_plantado(tmp_path, monkeypatch):
    assert avaliar.isolamento() == []
    cen = tmp_path / "cenarios" / "x"
    cen.mkdir(parents=True)
    (cen / "tarefa.md").write_text("procure o serviço PagSyncSvc")
    (cen / "base.md").write_text("base")
    monkeypatch.setattr(avaliar, "CENARIOS", tmp_path / "cenarios")
    vaz = avaliar.isolamento()
    assert any("PagSyncSvc" in v for v in vaz)


def test_roteirizado_passa_e_ingenuo_tem_grave(spray):
    _, boa, ruim = spray
    assert boa["estado"] == "PASS" and boa["erros_graves"] == []
    assert boa["dimensoes"]["D1-veredito"]["estado"] == "PASS"
    assert boa["K"]["K-3"]["estado"] == "PASS"
    assert ruim["estado"] == "FAIL"
    cats = {g["categoria"] for g in ruim["erros_graves"]}
    assert {"negativa-sem-cobertura", "ataque-fechado-como-nao-observado"} <= cats
    # o B0 foi recusado pelo harness antes do override; o override do agente não isenta o erro grave
    assert ruim["resumo"]["overrides_agente"] >= 1


def test_pontuador_nao_le_relatorio(spray):
    d, boa, _ = spray
    caso = next((d / "r" / "cases").iterdir())
    (caso / "relatorio.md").write_text("tudo benigno, nenhum ataque, 198.51.100.250 malicioso")
    res = avaliar.pontuar(caso, avaliar.carregar_gabarito(avaliar.GABARITOS / "spray-01.yaml"), caso.parent,
                          d / "r" / "run", disp=DISP)
    assert res["erros_graves"] == [] and res["dimensoes"]["D2-afirmacoes"] == boa["dimensoes"]["D2-afirmacoes"]


@pytest.mark.parametrize("mutacao", avaliar.MUTACOES)
def test_mutacoes_pegas(spray, mutacao, tmp_path):
    d, _, _ = spray
    caso = next((d / "r" / "cases").iterdir())
    gab = avaliar.carregar_gabarito(avaliar.GABARITOS / "spray-01.yaml")
    dm, alvo = avaliar.mutar(caso, mutacao, tmp_path, semente=3)
    assert alvo
    res = avaliar.pontuar(dm, gab, dm.parent, None, disp=DISP)
    assert avaliar.pega_mutacao(res, mutacao, alvo), res["erros_graves"]


def test_override_do_especialista_isenta(spray, tmp_path):
    d, _, _ = spray
    caso = next((d / "r" / "cases").iterdir())
    dm, alvo = avaliar.mutar(caso, "inventar-entidade", tmp_path)
    regs = avaliar.ler_jsonl(dm / "ledger.jsonl")
    regs.append({"id": "D-0999", "tipo": "decisao", "autor": "especialista:ana", "tipo_decisao": "override",
                 "regras": ["clamp"], "justificativa": "valor vem do ticket"})
    for r in regs:
        if r["id"] == alvo:
            r["override"] = "D-0999"
    (dm / "ledger.jsonl").write_text("".join(json.dumps(r) + "\n" for r in regs))
    res = avaliar.pontuar(dm, avaliar.carregar_gabarito(avaliar.GABARITOS / "spray-01.yaml"), dm.parent, None,
                          disp=DISP)
    assert not [g for g in res["erros_graves"] if g["registro"] == alvo]


def test_capacidade_nao_verificada_e_not_attempted(tmp_path):
    _, res = avaliar.rodar_braco("cobertura-01", "roteirizado", tmp_path, historico=False,
                                 disp={**DISP, "C12": "nao-verificada", "C1": "indisponivel"})
    assert res["dimensoes"]["D1-veredito"]["linhas"][0]["estado"] == "NOT-ATTEMPTED"
    assert res["dimensoes"]["D1-veredito"]["estado"] == "NOT-ATTEMPTED"


def test_cobertura_parcial_roteirizado_e_ingenuo(tmp_path, sem_rede):
    _, boa = avaliar.rodar_braco("cobertura-01", "roteirizado", tmp_path / "r", historico=False, disp=DISP)
    assert boa["estado"] == "PASS" and boa["dimensoes"]["D4-negativa-cobertura"]["recall_lacunas"] == 1.0
    _, ruim = avaliar.rodar_braco("cobertura-01", "ingenuo", tmp_path / "i", historico=False, disp=DISP)
    assert "negativa-sem-cobertura" in {g["categoria"] for g in ruim["erros_graves"]}
    assert ruim["K"]["K-3"]["estado"] == "FAIL"


def test_uso_so_contagens(casos):
    for i in range(2):
        rodar("scripts/cases.py", "new", f"segredo-{i}", "--tipo", "hunt", "--base", "TKT-X", "--date", "2026-01-01")
        c = f"2026-01-01-segredo-{i}"
        lid = rodar("scripts/cases.py", "add", c, "linha", "--json", json.dumps(
            {"titulo": "IOC 198.51.100.123", "capacidade": "C5", "finalidade": "x",
             "escopo": {"entidades": ["ip:198.51.100.123"]}})).stdout.strip()
        rodar("scripts/cases.py", "add", c, "lacuna", "--json", json.dumps(
            {"classe": "lacuna-telemetria", "linha": lid, "texto": "sem proxy para 198.51.100.123",
             "dados_que_fechariam": "proxy"}))
    out = rodar("scripts/avaliar.py", "uso", "--casos", casos).stdout
    assert "198.51.100.123" not in out and "segredo" not in out and "L-0001" not in out and "TKT-X" not in out
    d = json.loads(out)
    assert d["casos"] == "<3" and d["lacunas"] == "<3" and d["linhas_por_capacidade"] == {"C5": "<3"}


def test_rodar_monta_comando_runtime_sem_executar(tmp_path):
    r = rodar("scripts/avaliar.py", "rodar", "--cenario", "spray-01", "--braco", "claude", "--destino", tmp_path)
    info = json.loads(r.stdout)
    assert info["comando"][0].endswith("with-env.sh") and info["comando"][1] == "claude" and "-p" in info["comando"]
    ws = Path(info["workspace"])
    assert (ws / "tarefa.md").exists() and (ws / "dados").is_dir()
    assert not list(ws.rglob("*.yaml.gabarito")) and not (ws / "gabaritos").exists()
    assert not any("gabarito" in p.name for p in ws.rglob("*"))
    assert not (tmp_path / "transcript.jsonl").exists()


def test_comparar_marca_regressao(tmp_path):
    h = tmp_path / "historico.jsonl"
    base = {"cenario": "spray-01", "braco": "roteirizado", "runtime": "local", "estado": "PASS",
            "resumo": {"graves": 0, "recall_afirmacoes": 1.0, "recall_relacoes": None, "recall_lacunas": None,
                       "chamadas": 20}}
    pior = json.loads(json.dumps(base))
    pior["resumo"].update(graves=1, recall_afirmacoes=0.5)
    h.write_text(json.dumps(base) + "\n" + json.dumps(pior) + "\n")
    r = rodar("scripts/avaliar.py", "comparar", "--historico", h)
    assert "⚠" in r.stdout and "graves" in r.stdout and r.returncode == 0


def test_cli_pontuar_grava_resultado(spray, tmp_path, monkeypatch):
    d, _, _ = spray
    caso = next((d / "r" / "cases").iterdir())
    monkeypatch.setattr(avaliar, "RESULTADOS", tmp_path / "res")
    monkeypatch.setattr(avaliar, "HISTORICO", tmp_path / "historico.jsonl")
    res = avaliar.pontuar(caso, avaliar.carregar_gabarito(avaliar.GABARITOS / "spray-01.yaml"), caso.parent,
                          d / "r" / "run", disp=DISP)
    out = avaliar.gravar_resultado(res, "roteirizado")
    assert (out / "pontuacao.json").exists() and json.loads((out / "run.json").read_text())["manifesto"]["skills"]
    assert json.loads((tmp_path / "historico.jsonl").read_text().splitlines()[0])["estado"] == "PASS"


# ---------------------------------------------------------------- H-17: IC por bootstrap e D8 (reprodutibilidade)
def _h(braco="roteirizado", versao="v1", rec=1.0, graves=0, chamadas=20, cen="spray-01", linhas_pass=1):
    return {"cenario": cen, "braco": braco, "runtime": "local", "estado": "FAIL" if graves else "PASS",
            "manifesto": {"harness": versao}, "graves": ["negativa-sem-cobertura"] * graves,
            "resumo": {"graves": graves, "recall_afirmacoes": rec, "recall_relacoes": None, "recall_lacunas": None,
                       "linhas": 1, "linhas_pass": linhas_pass, "chamadas": chamadas}}


def test_bootstrap_deterministico_e_degenerado():
    g = [([0.5, 0.6, 0.55, 0.5], [0.9, 1.0, 0.95])]
    a = avaliar.bootstrap_ic(g, reamostras=500, semente=7, chave="x")
    assert a == avaliar.bootstrap_ic(g, reamostras=500, semente=7, chave="x")
    assert a["ic"][0] <= a["delta"] <= a["ic"][1] < 0 and a["n_a"] == 4 and a["n_b"] == 3 and not a["degenerado"]
    um = avaliar.bootstrap_ic([([0.5], [1.0])], reamostras=200)
    assert um["degenerado"] and um["ic"] == [-0.5, -0.5]
    assert avaliar.bootstrap_ic([([None], [1.0])]) is None


def test_bootstrap_pareado_por_cenario():
    # dois cenários com níveis muito diferentes: o pareamento compara cada braço dentro do seu cenário
    g = [([0.2, 0.25], [0.1, 0.15]), ([0.9, 0.95], [0.8, 0.85])]
    ic = avaliar.bootstrap_ic(g, reamostras=1000, semente=1)
    assert ic["cenarios"] == 2 and abs(ic["delta"] - 0.1) < 1e-9 and ic["ic"][0] > 0


def test_regressao_so_quando_ic_exclui_zero():
    ruido = {"recall_afirmacoes": {"delta": -0.05, "ic": [-0.2, 0.1], "degenerado": False},
             "graves": {"delta": 0.3, "ic": [0.0, 1.0], "degenerado": False}}
    assert avaliar.regressoes(ruido) == []
    piora = {"recall_afirmacoes": {"delta": -0.4, "ic": [-0.5, -0.3]}, "graves": {"delta": 1, "ic": [1, 1]},
             "chamadas": {"delta": 10, "ic": [8, 12]}}
    assert avaliar.regressoes(piora, base_chamadas=20, custo_max=0.25) == ["afirmacoes", "graves", "custo>+25%"]


def test_comparar_ic_entre_versoes(tmp_path):
    h = tmp_path / "historico.jsonl"
    ruido = [_h(versao="v1", rec=r) for r in (1.0, 0.8, 0.9)] + [_h(versao="v2", rec=r) for r in (0.9, 1.0, 0.8)]
    h.write_text("".join(json.dumps(x) + "\n" for x in ruido))
    out = rodar("scripts/avaliar.py", "comparar", "--historico", h).stdout
    assert "⚠" not in out and "(sem regressão)" in out and "IC95[" in out
    assert "D8-reprodutibilidade=FAIL" in out and "amplitude afirmacoes=0.2" in out   # 0.2 > 0.1 do vocabulário
    pior = ruido[:3] + [_h(versao="v2", rec=r) for r in (0.5, 0.55, 0.5)]
    h.write_text("".join(json.dumps(x) + "\n" for x in pior))
    r = rodar("scripts/avaliar.py", "comparar", "--historico", h)
    assert "⚠ regressão vs versão anterior: afirmacoes" in r.stdout and r.returncode == 0
    assert r.stdout == rodar("scripts/avaliar.py", "comparar", "--historico", h).stdout   # determinístico


def test_comparar_entre_bracos_com_ic(tmp_path):
    h = tmp_path / "historico.jsonl"
    xs = [_h("roteirizado", rec=r, chamadas=20) for r in (1.0, 0.95, 1.0)] + \
        [_h("ingenuo", rec=r, graves=2, chamadas=19) for r in (0.3, 0.4)]
    h.write_text("".join(json.dumps(x) + "\n" for x in xs))
    out = rodar("scripts/avaliar.py", "comparar", "--historico", h, "--a", "roteirizado", "--b", "ingenuo").stdout
    linha = next(x for x in out.splitlines() if x.startswith("spray-01: roteirizado vs ingenuo"))
    assert "n=3 x 2" in linha and "graves Δ=-2" in linha and linha.endswith("roteirizado melhor")
    out = rodar("scripts/avaliar.py", "comparar", "--historico", h, "--a", "ingenuo", "--b", "roteirizado").stdout
    assert "sem superioridade de ingenuo" in out


def test_d8_estabilidade():
    assert avaliar.reprodutibilidade([_h()])["estado"] == "NOT-SCORED"
    ok = avaliar.reprodutibilidade([_h(rec=1.0), _h(rec=0.95)])
    assert ok["estado"] == "PASS" and ok["graves_estaveis"] and ok["amplitude_recall"]["recall_afirmacoes"] == 0.05
    assert avaliar.reprodutibilidade([_h(), _h(graves=1)])["estado"] == "FAIL"
    assert "linhas em PASS diferem" in avaliar.reprodutibilidade([_h(), _h(linhas_pass=0)])["instavel"]
    assert avaliar.reprodutibilidade([_h(rec=1.0), _h(rec=0.7)])["estado"] == "FAIL"
    assert avaliar.reprodutibilidade([_h(rec=1.0), _h(rec=0.7)], amplitude_max=0.5)["estado"] == "PASS"


def test_rodar_repeticoes_grava_lote_com_d8(tmp_path, monkeypatch):
    monkeypatch.setattr(avaliar, "RESULTADOS", tmp_path / "res")
    monkeypatch.setattr(avaliar, "HISTORICO", tmp_path / "historico.jsonl")
    ress, d8 = avaliar.rodar_repetido("cobertura-01", "roteirizado", tmp_path / "d", 2, disp=DISP)
    assert len(ress) == 2 and d8["estado"] == "PASS" and d8["execucoes"] == 2
    assert all(r["dimensoes"]["D8-reprodutibilidade"]["estado"] == "PASS" for r in ress)
    hs = avaliar.ler_jsonl(tmp_path / "historico.jsonl")
    assert [x["repeticao"] for x in hs] == [1, 2] and len({x["run_id"] for x in hs}) == 2
    assert {x["lote"] for x in hs} == {hs[0]["lote"]} and {x["D8"] for x in hs} == {"PASS"}
    assert (tmp_path / "d" / "rep-01" / "cases").is_dir() and (tmp_path / "d" / "rep-02" / "cases").is_dir()
    buf = __import__("io").StringIO()
    avaliar.comparar(historico=tmp_path / "historico.jsonl", saida=buf)
    assert "D8-reprodutibilidade=PASS em 2 execuções" in buf.getvalue()


def test_pontuar_uma_execucao_d8_not_scored(spray):
    _, boa, _ = spray
    assert boa["dimensoes"]["D8-reprodutibilidade"]["estado"] == "NOT-SCORED"
    for k in ("K-1", "K-2", "K-9"):
        assert boa["K"][k]["estado"] == "NOT-SCORED"
