"""Apoio dos testes de fonte e sonda: caso mínimo com linha e passo, e o cenário sintético da sonda.

Cenário (o do protótipo `prototipos/cobertura/sonda.py`, determinístico): 10 estações, 48 h, sysmon em UDM.
  wks-009 e wks-010 não enviam a fonte (sem-fonte → nao-observavel)
  wks-004 tem um buraco de 7 h (buraco-temporal → lacuna)
  wks-007 tem command_line nulo em ~40% dos eventos (populacao-parcial → lacuna)
  as 2 h finais não foram ingeridas (latência)
"""
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cti.ledger import Ledger

INICIO = datetime(2026, 11, 18, tzinfo=timezone.utc)
FIM = INICIO + timedelta(hours=48)
JANELA = f"{INICIO:%Y-%m-%dT%H:%M:%SZ}/{FIM:%Y-%m-%dT%H:%M:%SZ}"
INVENTARIO = [f"wks-{i:03d}" for i in range(1, 11)]


def novo_caso(casos, nome="2026-11-27-teste-fonte"):
    d = Path(casos) / nome
    d.mkdir(parents=True)
    (d / "case.md").write_text("---\nid: teste\n---\n# teste\n")
    led = Ledger(d)
    L = led.acrescentar("linha", {"titulo": "hunt rundll32", "capacidade": "C1", "finalidade": "teste",
                                  "escopo": {"entidades": ["host:*"], "janela": JANELA}})["id"]
    P = led.acrescentar("passo", {"linha": L, "proposito": "consulta"})["id"]
    return d, L, P


def novo_passo(caso_dir, linha, proposito="sonda"):
    return Ledger(caso_dir).acrescentar("passo", {"linha": linha, "proposito": proposito})["id"]


def iso(d):
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def registros_udm(semente=17, latencia_h=2, adulterar=None):
    """Registros UDM nativos do cenário (o que um export do SecOps ou o arquivo do operador traria)."""
    rnd = random.Random(semente)
    out = []
    for h in INVENTARIO[:8]:
        t = INICIO
        while t < FIM - timedelta(hours=latencia_h):
            if h == "wks-004" and INICIO + timedelta(hours=20) <= t < INICIO + timedelta(hours=27):
                t += timedelta(minutes=30)
                continue
            img = rnd.choice(["chrome.exe", "outlook.exe", "svchost.exe", "rundll32.exe"])
            cmd = f"{img} C:\\Windows\\System32\\shell32.dll,Control_RunDLL" if img == "rundll32.exe" else img
            if h == "wks-007" and rnd.random() < 0.4:
                cmd = None
            proc = {"file": {"full_path": f"C:\\Windows\\System32\\{img}"}, "pid": rnd.randint(100, 9000)}
            if cmd:
                proc["command_line"] = cmd
            out.append({"metadata": {"event_timestamp": iso(t), "event_type": "PROCESS_LAUNCH",
                                     "log_type": "WINDOWS_SYSMON"},
                        "principal": {"hostname": f"{h}.exemplo.test"}, "target": {"process": proc}})
            t += timedelta(minutes=rnd.randint(10, 40))
    if adulterar:
        out.append({"metadata": {"event_timestamp": iso(INICIO + timedelta(hours=30)),
                                 "event_type": "SYSTEM_AUDIT_LOG_WIPE", "log_type": "WINDOWS_SYSMON"},
                    "principal": {"hostname": f"{adulterar}.exemplo.test"}})
    out.sort(key=lambda r: r["metadata"]["event_timestamp"])
    return out


def escrever_jsonl(caminho, registros):
    Path(caminho).parent.mkdir(parents=True, exist_ok=True)
    Path(caminho).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in registros))
    return Path(caminho)
