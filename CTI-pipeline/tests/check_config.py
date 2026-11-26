#!/usr/bin/env python3
"""Valida o config/feeds.yaml contra o catálogo real de coletores.

Roda no CI. Existe porque o modo de falha mais caro deste tipo de pipeline é config
apontando para função que não existe: a fase devolve 0, ninguém percebe, e o painel
fica "calmo" por semanas. No ASM isso custou dois incidentes (#91, #141).
"""
import os
import sys

RAIZ = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(RAIZ, "src", "collect"))
sys.path.insert(0, os.path.join(RAIZ, "src", "orchestrator"))

import yaml            # noqa: E402
import sources         # noqa: E402

erros = []

with open(os.path.join(RAIZ, "config", "feeds.yaml"), encoding="utf-8") as f:
    cfg = yaml.safe_load(f)

with open(os.path.join(RAIZ, "config", "profile.yaml"), encoding="utf-8") as f:
    profile = yaml.safe_load(f) or {}

for fase, bloco in (cfg or {}).items():
    if not isinstance(bloco, dict):
        continue
    for s in bloco.get("sources") or []:
        nome, fn = s.get("name"), s.get("fn")
        if not fn:
            erros.append(f"{fase}/{nome}: sem `fn`")
            continue
        if not callable(getattr(sources, fn, None)):
            erros.append(f"{fase}/{nome}: função `{fn}` não existe em src/collect/sources.py")
        ent = s.get("input")
        if isinstance(ent, str) and ent.startswith("profile."):
            alvo, chave = profile, ent.split(".")[1:]
            for k in chave:
                alvo = (alvo or {}).get(k) if isinstance(alvo, dict) else None
            if alvo is None:
                erros.append(f"{fase}/{nome}: `input: {ent}` não existe no profile.yaml")

# pirs.yaml: toda view citada tem que existir no schema
with open(os.path.join(RAIZ, "config", "pirs.yaml"), encoding="utf-8") as f:
    pirs = yaml.safe_load(f) or {}
with open(os.path.join(RAIZ, "src", "ingester", "schema.sql"), encoding="utf-8") as f:
    schema = f.read()
for p in pirs.get("pirs") or []:
    v = p.get("view")
    if v and f"cti.{v}" not in schema:
        erros.append(f"{p.get('id')}: view `cti.{v}` não existe no schema.sql")

if erros:
    print("config inválido:")
    for e in erros:
        print(f"  ✗ {e}")
    sys.exit(1)
print("config/feeds.yaml, profile.yaml e pirs.yaml consistentes com o código")
