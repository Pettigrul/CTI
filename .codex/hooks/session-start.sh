#!/usr/bin/env bash
# SessionStart: injeta no contexto os casos abertos e o próximo passo de cada um.
cd "$(dirname "$0")/../.." && python3 scripts/cases.py status 2>/dev/null || true
