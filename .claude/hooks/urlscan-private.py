#!/usr/bin/env python3
"""PreToolUse: bloqueia urlscan_submit com visibilidade diferente de 'private'.

Submissão pública avisa o operador da campanha de que foi detectado. Para liberar
'public'/'unlisted', o analista roda a submissão manualmente fora do agente.
"""
import json
import sys

event = json.load(sys.stdin)
visibility = (event.get("tool_input") or {}).get("visibility", "private")
if visibility != "private":
    print(f"urlscan_submit bloqueado: visibility='{visibility}'. Use 'private' "
          "(regra do harness, ver AGENTS.md).", file=sys.stderr)
    sys.exit(2)
