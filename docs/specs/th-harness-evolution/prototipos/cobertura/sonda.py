#!/usr/bin/env python3
"""Protótipo descartável da sonda de cobertura (ticket 17). Só stdlib, dados sintéticos com semente fixa.

Cenário: hunt por "rundll32 carregando DLL de C:\\Users\\Public" em 10 estações durante 48 h. A query dá zero.
A sonda decide, por código, o que esse zero vale, medindo:
  - população: hosts com a fonte na janela / hosts esperados (inventário ou proxy de baseline);
  - continuidade: buracos por host acima do limiar;
  - campos: presença dos campos que a query exige (aqui command_line);
  - latência: fim da janela mais recente que o atraso de ingestão declarado;
  - controle relaxado: a mesma query sem o predicado discriminante devolve a população esperada?
  - controle positivo: algum evento conhecido do comportamento (ou da classe) é achado pela mesma query?
Saída: cobertura nos valores do ADR 0002 por (requisito, escopo, janela), com o que sustenta cada um.

Uso: sonda.py [--sem-inventario]
"""
import json
import random
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone

INICIO = datetime(2026, 11, 18, tzinfo=timezone.utc)
FIM = INICIO + timedelta(hours=48)
LIMIAR = {"populacao": 0.9, "buraco_h": 2, "campo": 0.95}  # padrão do vocabulário; o caso pode mudar (registro decisao)
CARTAO = {  # o que a sonda precisa do cartão de fonte (o formato é do ticket de conhecimento especializado)
    "fonte": "sysmon-arquivo", "eventos": {"PROCESS_LAUNCH": {"attack": {"name": "sysmon", "channel": "1"}}},
    "latencia_declarada_h": 3, "retencao_declarada_d": 30,
    "problemas_conhecidos": ["command_line truncado acima de 8 KiB"]}


def gerar():
    rnd = random.Random(17)
    inventario = [f"wks-{i:03d}" for i in range(1, 11)]
    eventos = []
    for h in inventario[:8]:  # wks-009 e wks-010 não enviam sysmon
        t = INICIO
        while t < FIM - timedelta(hours=CARTAO["latencia_declarada_h"] - 1):  # últimas horas ainda não ingeridas
            if h == "wks-004" and INICIO + timedelta(hours=20) <= t < INICIO + timedelta(hours=27):
                t += timedelta(minutes=30)  # buraco de 7 h
                continue
            img = rnd.choice(["chrome.exe", "outlook.exe", "svchost.exe", "rundll32.exe"])
            cmd = f"{img} C:\\Windows\\System32\\shell32.dll,Control_RunDLL" if img == "rundll32.exe" else img
            if h == "wks-007" and rnd.random() < 0.4:
                cmd = None  # parser descarta o campo
            eventos.append({"ts": t, "host": h, "event_type": "PROCESS_LAUNCH", "image": img, "command_line": cmd})
            t += timedelta(minutes=rnd.randint(10, 40))
    return inventario, eventos


def query(eventos, pred):
    return [e for e in eventos if INICIO <= e["ts"] < FIM and e["event_type"] == "PROCESS_LAUNCH" and pred(e)]


def sonda(inventario, eventos, usar_inventario=True):
    hunt = lambda e: (e["command_line"] or "").lower().startswith("rundll32") and "\\users\\public\\" in \
        (e["command_line"] or "").lower()
    relaxado = lambda e: e["command_line"] is not None  # sem o predicado discriminante, só exige o campo
    classe = lambda e: (e["command_line"] or "").lower().startswith("rundll32")  # controle positivo de classe
    hits = query(eventos, hunt)
    por_host = defaultdict(list)
    for e in query(eventos, lambda e: True):
        por_host[e["host"]].append(e["ts"])
    esperados = inventario if usar_inventario else sorted(por_host)  # sem inventário: proxy = hosts vistos
    denom = "inventario" if usar_inventario else "proxy-hosts-vistos"
    vistos = [h for h in esperados if h in por_host]
    buracos = {}
    for h, ts in por_host.items():
        ts = sorted(ts)
        maior = max((b - a for a, b in zip(ts, ts[1:])), default=timedelta(0))
        if maior > timedelta(hours=LIMIAR["buraco_h"]):
            buracos[h] = round(maior.total_seconds() / 3600, 1)
    campo = defaultdict(lambda: [0, 0])
    for e in query(eventos, lambda e: True):
        campo[e["host"]][0] += e["command_line"] is not None
        campo[e["host"]][1] += 1
    campo_ruim = {h: round(a / b, 2) for h, (a, b) in campo.items() if a / b < LIMIAR["campo"]}
    ultimo = max(e["ts"] for e in eventos)
    sem_ingestao_h = round((FIM - ultimo).total_seconds() / 3600, 1)
    rel = {h for h in (e["host"] for e in query(eventos, relaxado))}
    pos = len(query(eventos, classe))
    cobertos = [h for h in vistos if h not in buracos and h not in campo_ruim and h in rel]
    motivos = []
    if [h for h in esperados if h not in por_host]:
        motivos.append(("sem-fonte", [h for h in esperados if h not in por_host]))
    if buracos:
        motivos.append(("buraco-temporal", buracos))
    if campo_ruim:
        motivos.append(("populacao-parcial", {"campo command_line nulo": campo_ruim}))  # parcial = lacuna;
        # sem-campo (não observável, R-V4) só quando a fonte inteira não tem o campo
    if sem_ingestao_h > 0:
        motivos.append(("buraco-temporal", {"fim-da-janela-nao-ingerido_h": sem_ingestao_h,
                                            "latencia_declarada_h": CARTAO["latencia_declarada_h"]}))
    frac = len(cobertos) / len(esperados)
    if not usar_inventario:
        estado = "nao-verificada"  # sem denominador real, a população não se mede
    elif frac >= LIMIAR["populacao"] and not motivos:
        estado = f"verificada(controle=relaxado+positivo-de-classe, populacao={len(cobertos)}/{len(esperados)}, " \
                 f"janela={INICIO:%Y-%m-%dT%HZ}/{FIM:%Y-%m-%dT%HZ})"
    else:
        estado = "insuficiente(" + "|".join(sorted({m for m, _ in motivos} | ({"populacao-parcial"} if frac <
                                                                            LIMIAR["populacao"] else set()))) + ")"
    return {
        "requisito": {"comportamento": "rundll32 carregando DLL de C:\\Users\\Public", "attack": "T1218.011",
                      "fonte": CARTAO["fonte"], "evento": CARTAO["eventos"]["PROCESS_LAUNCH"]["attack"],
                      "campos": ["command_line"]},
        "hunt": {"execucao": "completo", "observacao": "nao-observado" if not hits else f"observado({len(hits)})"},
        "denominador": denom, "esperados": len(esperados), "com_fonte": len(vistos), "cobertos": len(cobertos),
        "fracao_coberta": round(frac, 2), "motivos": motivos,
        "controles": {"relaxado_hosts": len(rel), "positivo_classe_n": pos},
        "cobertura": estado,
        "o_que_o_relatorio_pode_dizer": (
            f"Não observado em {len(cobertos)} de {len(esperados)} estações entre {INICIO:%d/%m %H}h e "
            f"{FIM - timedelta(hours=sem_ingestao_h):%d/%m %H}h UTC; nos demais, ausência de evidência "
            "(sem fonte, buraco ou campo ausente), que não sustenta benigno (R-V2)." if not hits else "ver hits"),
        "por_subescopo": {  # a cobertura vale por subescopo: o zero é negativa só onde a cobertura é verificada
            "verificada": {"hosts": sorted(cobertos), "cobertura":
                           f"verificada(controle=relaxado+positivo-de-classe, populacao={len(cobertos)}/{len(cobertos)}, "
                           f"janela={INICIO:%Y-%m-%dT%HZ}/{FIM - timedelta(hours=sem_ingestao_h):%Y-%m-%dT%HZ})"}
            if usar_inventario and cobertos else None,
            "nao_observavel": [h for h in esperados if h not in por_host],
            "lacuna": sorted(set(buracos) | set(campo_ruim))},
    }


if __name__ == "__main__":
    inv, ev = gerar()
    print(json.dumps(sonda(inv, ev, "--sem-inventario" not in sys.argv), ensure_ascii=False, indent=1, default=str))
