"""NF-12: o executor stdlib ingere e faz stacking de 200 mil eventos sintéticos em tempo razoável.

Medido em 2026-11-28 (Python 3.14.8, sem DuckDB): ingestão 16,5 s + stacking 7,0 s (≈ 24 s), por isso
`@pytest.mark.lento`; o tempo de cada rodada sai com `pytest -s`. O teto de tempo do teste
é folgado (120 s) para não falhar em máquina lenta; o objetivo é pegar regressão de ordem de grandeza.
"""
import json
import time

import pytest

from cti.ledger import Ledger
from cti.motor import ingest, runner, store

N = 200_000


def _gerar(p):
    imagens = ["chrome.exe", "outlook.exe", "explorer.exe", "svchost.exe", "teams.exe"]
    with open(p, "w") as f:
        for i in range(N):
            h = f"wks-{i % 500:03d}"
            img = "rundll32.exe" if i % 50_000 == 7 else imagens[i % 5]
            f.write(json.dumps({"@timestamp": f"2026-11-20T{(i // 3600) % 24:02d}:{(i // 60) % 60:02d}:{i % 60:02d}Z",
                                "winlog": {"computer_name": h, "channel": "Microsoft-Windows-Sysmon/Operational",
                                           "event_id": 1, "record_id": i,
                                           "event_data": {"ProcessGuid": f"{{g-{i}}}", "User": f"CORP\\u{i % 900}",
                                                          "Image": f"C:\\Windows\\{img}"}}}) + "\n")


@pytest.mark.lento
def test_ingerir_e_stacking_200k(caso, tmp_path):
    arq = tmp_path / "grande.jsonl"
    _gerar(arq)
    t0 = time.monotonic()
    r = ingest.ingerir(caso, arq, mapa="sysmon", formato="jsonl")
    t_ing = time.monotonic() - t0
    assert r["n_ok"] == N and r["n_rejeitados"] == 0
    led = Ledger(caso)
    L = led.acrescentar("linha", {"titulo": "t", "capacidade": "C2", "finalidade": "f", "escopo": {"x": 1}})["id"]
    P = led.acrescentar("passo", {"linha": L, "proposito": "stacking"})["id"]
    t1 = time.monotonic()
    out = runner.executar_tecnica(caso, "estatistica.stacking", P,
                                  {"chave": ["processo.nome"], "contar_distintos": "ent:host", "denominador": 500},
                                  executor="stdlib")
    t_st = time.monotonic() - t1
    print(f"\n[NF-12] ingestão {N}: {t_ing:.1f} s; stacking stdlib: {t_st:.1f} s")
    assert out["dado_nao_confiavel"]["itens"][0]["chave"] == "rundll32.exe"
    assert store.indice(caso)["n_eventos"] == N
    assert t_ing + t_st < 120
