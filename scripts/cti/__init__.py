"""Biblioteca do harness de CTI/TH. Só stdlib (NF-02); o motor DuckDB é opcional e declarado.

Caminhos podem ser redirecionados por ambiente, o que os testes usam para nunca tocar `cases/` real:
  CTI_CASES      diretório de casos avulsos (padrão: <raiz>/cases)
  CTI_PROJETOS   diretório de projetos (padrão: vizinho de CTI_CASES, isto é, <raiz>/projetos); cada projeto guarda seus casos em <projeto>/casos/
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


def projetos_dir():
    """Vizinho de casos_dir(): um CTI_CASES temporário (testes, avaliação) nunca enxerga os projetos reais."""
    return Path(os.environ.get("CTI_PROJETOS") or casos_dir().parent / "projetos")


def _subdirs(d):
    return sorted(p for p in d.iterdir() if p.is_dir() and not p.name.startswith(".")) if d.is_dir() else []


def todos_casos():
    """Casos avulsos (cases/<id>) e casos de projeto (projetos/<p>/casos/<id>), ordenados pelo id."""
    dirs = _subdirs(casos_dir())
    for proj in _subdirs(projetos_dir()):
        dirs += _subdirs(proj / "casos")
    return sorted(dirs, key=lambda p: p.name)


def projeto_de(caso_dir):
    """Slug do projeto que contém o caso, ou None para caso avulso."""
    caso_dir = Path(caso_dir).resolve()
    if caso_dir.parent.name == "casos" and caso_dir.parent.parent.parent == projetos_dir().resolve():
        return caso_dir.parent.parent.name
    return None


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
    avulso = casos_dir() / str(caso)
    if not avulso.exists() and "/" not in str(caso):
        for proj in _subdirs(projetos_dir()):
            if (proj / "casos" / str(caso)).is_dir():
                return proj / "casos" / str(caso)
    return avulso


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
