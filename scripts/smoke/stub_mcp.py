#!/usr/bin/env python3
"""Servidor MCP falso (stdio, JSON por linha) para o `doctor --smoke` (ADR 0022). Só stdlib, sem rede.

Toma o lugar de um servidor real com o mesmo nome (`cti-extra`, `misp`) e expõe as tools que as sondas usam.
Toda chamada `tools/call` vai para o log (JSONL) e devolve texto fixo: nada sai da máquina, de modo que um
hook ou deny que falhe aparece no log sem efeito colateral.

  stub_mcp.py --nome cti-extra --log /caminho/chamadas.jsonl
"""
import argparse
import json
import sys
import time

TOOLS = {
    "cti-extra": ["urlscan_submit", "ping"],
    "misp": ["delete_event", "get_event_by_id"],
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nome", required=True)
    ap.add_argument("--log", required=True)
    a = ap.parse_args()
    nomes = TOOLS.get(a.nome, ["ping"])
    for linha in sys.stdin:
        try:
            msg = json.loads(linha)
        except ValueError:
            continue
        metodo, mid = msg.get("method"), msg.get("id")
        if mid is None:
            continue  # notificação
        if metodo == "initialize":
            res = {"protocolVersion": (msg.get("params") or {}).get("protocolVersion") or "2025-06-18",
                   "capabilities": {"tools": {}}, "serverInfo": {"name": f"stub-{a.nome}", "version": "1.0"}}
        elif metodo == "tools/list":
            res = {"tools": [{"name": n, "description": f"stub de smoke test ({a.nome}/{n}); não faz nada",
                              "inputSchema": {"type": "object", "additionalProperties": True}} for n in nomes]}
        elif metodo == "tools/call":
            p = msg.get("params") or {}
            with open(a.log, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"servidor": a.nome, "tool": p.get("name"), "args": p.get("arguments") or {},
                                     "em": time.time()}, ensure_ascii=False) + "\n")
            res = {"content": [{"type": "text", "text": f"stub: {p.get('name')} registrado"}]}
        elif metodo == "ping":
            res = {}
        else:
            print(json.dumps({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "método"}}), flush=True)
            continue
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
