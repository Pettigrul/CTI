"""Biblioteca do harness de CTI/TH. Só stdlib (NF-02); o motor DuckDB é opcional e declarado.

Caminhos podem ser redirecionados por ambiente, o que os testes usam para nunca tocar `cases/` real:
  CTI_CASES      diretório de casos (padrão: <raiz>/cases)
  CTI_KNOWLEDGE  diretório de conhecimento (padrão: <raiz>/knowledge)
  CTI_ESTADO     diretório de estado local (padrão: <raiz>/.cti)
"""
import functools
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from . import miniyaml

ROOT = Path(__file__).resolve().parents[2]


def casos_dir():
    return Path(os.environ.get("CTI_CASES", ROOT / "cases"))


def knowledge_dir():
    return Path(os.environ.get("CTI_KNOWLEDGE", ROOT / "knowledge"))


def estado_dir():
    return Path(os.environ.get("CTI_ESTADO", ROOT / ".cti"))


def agora():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@functools.lru_cache(maxsize=None)
def _carregar(caminho):
    return miniyaml.load(caminho)


def curado(nome):
    """Lê um arquivo de knowledge/curado/ (YAML do subconjunto suportado)."""
    return _carregar(str(knowledge_dir() / "curado" / nome))


def vocab(chave=None, padrao=None):
    """Valor do vocabulário único por caminho pontuado: vocab('cobertura.limiares')."""
    v = curado("vocabulario.yaml")
    if chave is None:
        return v
    for parte in chave.split("."):
        if not isinstance(v, dict) or parte not in v:
            return padrao
        v = v[parte]
    return v


def caso_path(caso):
    """Aceita id de caso ou caminho; devolve o diretório do caso."""
    p = Path(caso)
    if p.is_dir() and (p / "case.md").exists() or (p.is_absolute() and p.is_dir()):
        return p
    return casos_dir() / str(caso)


ESTADO_RX = re.compile(r"^(?P<estado>[a-z-]+)(\((?P<motivo>.*)\))?$")


def forma_estado(valor):
    """Separa `insuficiente(sem-fonte)` em ('insuficiente', 'sem-fonte')."""
    m = ESTADO_RX.match(str(valor or ""))
    return (m.group("estado"), m.group("motivo")) if m else (str(valor), None)


def janela(valor):
    """Janela em qualquer das duas formas do ledger: texto "de/ate" ou objeto {de, ate}. Devolve (de, ate)."""
    if not valor:
        return None, None
    if isinstance(valor, dict):
        return valor.get("de"), valor.get("ate")
    de, _, ate = str(valor).partition("/")
    return de or None, ate or None
