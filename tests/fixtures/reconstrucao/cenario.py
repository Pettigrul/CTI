"""Carrega o cenário sintético da reconstrução: nativo -> evento normalizado pelos mapas de teste.

Nomes fictícios, IPs de documentação (RFC 5737) e domínios `.example`.
"""
import hashlib
import json
from pathlib import Path

from cti import miniyaml
from cti.evento import aplicar_mapa, ev_ref

DIR = Path(__file__).resolve().parent
FONTES = ("sysmon", "winsec", "dns", "proxy", "email", "edr")
SUJEITO = {4648, 4697, 4720, 4732, 1102}


def mapa(nome):
    return miniyaml.load(str(DIR / "mapas" / f"{nome}.yaml"))


def arquivo(fonte):
    return DIR / f"{fonte}.jsonl"


def eventos(fontes=FONTES):
    out = []
    for f in fontes:
        bruto = arquivo(f).read_bytes()
        sha = hashlib.sha256(bruto).hexdigest()
        for n, linha in enumerate(bruto.decode().splitlines()):
            reg = json.loads(linha)
            if f == "winsec":
                m = mapa("winsec-sujeito" if reg["winlog"]["event_id"] in SUJEITO else "winsec-alvo")
            else:
                m = mapa(f)
            out.append(aplicar_mapa(reg, m, ev_ref(f, sha, n)))
    return out


def contexto():
    return json.loads((DIR / "contexto.json").read_text(encoding="utf-8"))
