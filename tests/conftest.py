"""Fixtures comuns: casos e estado local num diretório temporário (nunca em cases/ real)."""
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


def pytest_configure(config):
    config.addinivalue_line("markers", "lento: testes acima de 20 s (NF-12)")


@pytest.fixture
def casos(tmp_path, monkeypatch):
    d = tmp_path / "cases"
    d.mkdir()
    monkeypatch.setenv("CTI_CASES", str(d))
    monkeypatch.setenv("CTI_PROJETOS", str(tmp_path / "projetos"))
    monkeypatch.setenv("CTI_ESTADO", str(tmp_path / ".cti"))
    return d


def rodar(*args, env=None, check=True, entrada=None):
    """Roda `python3 scripts/<cmd>` com o ambiente atual (CTI_CASES do fixture)."""
    r = subprocess.run([sys.executable, *map(str, args)], cwd=ROOT, capture_output=True, text=True,
                       env={**os.environ, **(env or {})}, input=entrada)
    if check and r.returncode != 0:
        raise AssertionError(f"{args} saiu {r.returncode}\nstdout:{r.stdout}\nstderr:{r.stderr}")
    return r


@pytest.fixture
def caso(casos):
    """Um caso novo, aberto pela CLI, com próximo passo preenchido."""
    r = rodar("scripts/cases.py", "new", "teste", "--tipo", "hunt", "--base", "TICKET-TESTE", "--date", "2026-01-01")
    path = casos / "2026-01-01-teste"
    md = (path / "case.md").read_text()
    path.joinpath("case.md").write_text(md.replace("_Uma ação concreta para a próxima sessão._", "Rodar o teste."))
    return path
