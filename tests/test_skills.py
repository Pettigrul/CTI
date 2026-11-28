"""Skills de .agents/skills: limites (NF-15, decisão 7), ficha, evals, comandos citados e exemplos trabalhados."""
import json
import shutil

import pytest

import skills_check as sc

ESPERADAS = {
    "ciclo-investigativo", "hunt-telemetria", "logs-fornecidos", "reconstrucao-intrusao", "secops", "datadog",
    "engenharia-deteccao", "hunt-campanha", "fraude-canal-cliente", "cti-investigation", "osint-investigation",
    "dork-exposure-audit", "dork-threat-hunt", "google-dorking",
}


@pytest.fixture(scope="module")
def resultado():
    return sc.verificar()


def test_as_quatorze_skills_passam(resultado):
    rel, sks, soma = resultado
    assert {s["nome"] for s in sks} == ESPERADAS
    assert rel.erros == [], "\n".join(rel.erros)
    assert soma <= sc.DESC_SOMA_MAX


def test_toda_capacidade_tem_skill(resultado):
    _, sks, _ = resultado
    servidas = {s["capacidade"] for sk in sks for s in sk["ficha"].get("serve") or []}
    assert servidas == {f"C{i}" for i in range(1, 16)}


def test_bloco_agents_cabe_e_cobre_todas(resultado):
    _, sks, _ = resultado
    bloco = sc.bloco_agents(sks)
    assert len(bloco.encode("utf-8")) <= sc.BLOCO_MAX
    linhas = bloco.strip().splitlines()
    assert len(linhas) == len(ESPERADAS)
    for nome in ESPERADAS:
        assert sum(f"`{nome}`" in ln for ln in linhas) == 1
    assert sc.main(["--bloco"]) == 0


def test_exemplos_nao_tocam_cases_real(resultado):
    # os exemplos rodaram (fixture do módulo) com CTI_CASES temporário: nenhum caso de exemplo no cases/ real
    for caso in ("2026-11-20-rundll32", "2026-11-20-spray-bastion", "2026-11-20-ws-fin-01", "2026-11-20-pix-cli-0042"):
        assert not (sc.ROOT / "cases" / caso).exists()


# ------------------------------------------------------------ o validador pega as violações
@pytest.fixture
def copia(tmp_path, monkeypatch):
    """Cópia das skills num diretório temporário, para mutar uma delas."""
    dst = tmp_path / "skills"
    shutil.copytree(sc.SKILLS, dst, symlinks=True, ignore=shutil.ignore_patterns("data", "__pycache__"))
    monkeypatch.setattr(sc, "SKILLS", dst)
    return dst


def _erros(nome, rapido=True):
    rel, _, _ = sc.verificar([nome], rapido=rapido)
    return [e for e in rel.erros if e.startswith(nome)]


def test_description_longa_e_sem_roteamento(copia):
    p = copia / "secops" / "SKILL.md"
    t = p.read_text()
    p.write_text(t.replace("Não use para Datadog: use datadog; para arquivo entregue: logs-fornecidos; "
                           "para escolher o que caçar: hunt-telemetria.", "x" * 300))
    erros = " ".join(_erros("secops"))
    assert "caracteres" in erros and "roteamento negativo" in erros


def test_armadilhas_primeiro_e_formato(copia):
    p = copia / "datadog" / "SKILL.md"
    t = p.read_text()
    p.write_text(t.replace("## Armadilhas", "## Notas", 1))
    assert any("primeira seção" in e for e in _erros("datadog"))
    p.write_text(t.replace("→ ponha o filtro em `texto`", "; ponha o filtro em `texto`", 1))
    assert any("sintoma → causa → correção" in e for e in _erros("datadog"))


def test_passo_sem_conclusao(copia):
    p = copia / "logs-fornecidos" / "SKILL.md"
    t = p.read_text()
    i = t.index("## Procedimento")
    j = t.index("Concluído quando", i)
    p.write_text(t[:j] + "Termina quando" + t[j + len("Concluído quando"):])
    assert any("concluído quando" in e for e in _erros("logs-fornecidos"))


def test_comando_e_flag_inexistentes(copia):
    p = copia / "engenharia-deteccao" / "SKILL.md"
    p.write_text(p.read_text() + "\n```bash\nscripts/detctl publicar <caso> DET-001\n"
                 "python3 scripts/cases.py proximo <caso> --tudo\n```\n")
    erros = " ".join(_erros("engenharia-deteccao"))
    assert "publicar" in erros and "--tudo" in erros


def test_ficha_invalida(copia):
    p = copia / "hunt-campanha" / "skill.yaml"
    t = p.read_text()
    p.write_text(t.replace("capacidade: C4,", "capacidade: C99,").replace("cobertura.sonda@1.0", "cobertura.sonda@9.9"))
    erros = " ".join(_erros("hunt-campanha"))
    assert "C99" in erros and "cobertura.sonda" in erros


def test_evals_insuficientes(copia):
    g = copia / "fraude-canal-cliente" / "evals" / "gatilhos.json"
    itens = json.loads(g.read_text())
    g.write_text(json.dumps([x for x in itens if x["should_trigger"]][:3]))
    e = copia / "fraude-canal-cliente" / "evals" / "evals.json"
    d = json.loads(e.read_text())
    d["evals"] = d["evals"][:1]
    e.write_text(json.dumps(d))
    erros = " ".join(_erros("fraude-canal-cliente"))
    assert "gatilhos" in erros and "evals" in erros


def test_numero_do_vocabulario_no_texto(copia):
    p = copia / "ciclo-investigativo" / "SKILL.md"
    p.write_text(p.read_text().replace("## Ponteiros", "Pare depois de 12 consultas na linha.\n\n## Ponteiros"))
    assert any("vocabul" in e for e in _erros("ciclo-investigativo"))


def test_exemplo_divergente(copia):
    s = copia / "google-dorking" / "evals" / "fixtures" / "lint-ext" / "saida.txt"
    s.write_text(s.read_text().replace("ext-unreliable", "ext-ok"))
    assert any("exemplo" in e for e in _erros("google-dorking", rapido=False))
