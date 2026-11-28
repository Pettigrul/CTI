#!/usr/bin/env python3
"""Gera o cenário `beaconing-01` (ADR 0021 §2). A lógica mora em `evals/cenarios/pequenos.py`.

    python3 evals/cenarios/beaconing-01/gerar.py [--semente N] [--destino DIR]
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import pequenos  # noqa: E402

if __name__ == "__main__":
    sys.exit(pequenos.main("beaconing-01"))
