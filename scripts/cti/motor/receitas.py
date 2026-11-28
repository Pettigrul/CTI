"""Receitas analíticas: parametrizações de técnicas do catálogo com conhecimento de domínio (ADR 0011 §3).

A receita mora na seção `receitas` de `knowledge/curado/tecnicas.yaml` e cita o ID de uma técnica. Ela não é
técnica: `motorctl tecnica --receita <nome>` resolve para `(ID, parametros)` e roda a técnica como qualquer
outra, registrando a receita no passo. Parâmetros passados na linha de comando sobrepõem os da receita.
"""
import copy

from .. import curado

ARQUIVO = "tecnicas.yaml"


class ReceitaDesconhecida(KeyError):
    pass


def _catalogo():
    return curado(ARQUIVO) or {}


def listar():
    """[(id, tecnica, descricao)] em ordem do catálogo."""
    return [(r["id"], r["tecnica"], r.get("descricao", "")) for r in _catalogo().get("receitas") or []]


def obter(nome):
    """A entrada completa da receita (cópia)."""
    for r in _catalogo().get("receitas") or []:
        if r["id"] == nome:
            return copy.deepcopy(r)
    conhecidas = ", ".join(sorted(r[0] for r in listar()))
    raise ReceitaDesconhecida(f"receita desconhecida: {nome!r} (conhecidas: {conhecidas})")


def resolver(nome_receita, sobrepor=None):
    """-> (ID da técnica, parâmetros). `sobrepor` (dict) vence os parâmetros da receita, chave a chave."""
    r = obter(nome_receita)
    ids = {t["id"] for t in _catalogo().get("tecnicas") or []}
    if r["tecnica"] not in ids:
        raise ReceitaDesconhecida(f"receita {nome_receita!r} cita técnica fora do catálogo: {r['tecnica']}")
    params = copy.deepcopy(r.get("parametros") or {})
    params.update(copy.deepcopy(sobrepor or {}))
    return r["tecnica"], params
