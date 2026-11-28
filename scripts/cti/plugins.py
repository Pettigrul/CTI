"""Descoberta dos módulos de `cti/comandos/`.

Cada módulo pode definir:
  registrar(sub)              acrescenta subcomandos ao `cases.py` (argparse)
  render(caso_dir) -> [str]   gera vistas extras no `cases.py render`
  checar(caso_dir, meta, led, concluir) -> (erros, avisos)   regras extras no `cases.py check`
  disponibilidade() -> [dict] entradas para `cases.py disponivel`
A ordem é alfabética pelo nome do módulo, para saída determinística.
"""
import importlib
import pkgutil

from . import comandos


def modulos():
    out = []
    for info in sorted(pkgutil.iter_modules(comandos.__path__), key=lambda i: i.name):
        if not info.name.startswith("_"):
            out.append(importlib.import_module(f"cti.comandos.{info.name}"))
    return out
