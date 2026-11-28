#!/usr/bin/env python3
"""Protótipo descartável do índice de entidades entre casos (ticket 23). Só stdlib.

Lê cases/*/ (ledger se houver; senão iocs.csv, evidence-log.md, case.md e relatorio*.md do legado), extrai entidades
estruturadas (IPv4, domínio, sha256), normaliza e monta o índice: entidade → [(caso, status, tlp, origem)]. O índice
guarda só metadados estruturados, nunca texto livre, para não propagar injeção persistida (T8 L-10).

Por padrão imprime só contagens e pares de casos, sem os valores (o índice real fica fora do git).
Uso: indice.py <dir-cases> [--mostrar]
"""
import re
import sys
from collections import defaultdict
from itertools import combinations
from pathlib import Path

IPV4 = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
DOM = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|br|io|xyz|top|online|site|app|info|"
                 r"shop|live|club|cc|ru|cn|me|co|dev)\b", re.I)
SHA256 = re.compile(r"\b[a-f0-9]{64}\b")
IGNORAR = {"github.com", "google.com", "virustotal.com", "urlscan.io", "shodan.io", "censys.io", "gov.br", "com.br"}


def meta(case_md):
    m = {}
    if case_md.exists():
        for l in case_md.read_text(errors="ignore").splitlines()[1:15]:
            if ":" in l and not l.startswith("#"):
                k, v = l.split(":", 1)
                m[k.strip()] = v.strip()
    return m


def entidades(caso):
    achou = defaultdict(set)
    arquivos = [caso / "iocs.csv", caso / "case.md"] + sorted(caso.glob("relatorio*.md"))
    for f in arquivos:  # o evidence-log não entra: os hashes de lá são de artefatos, não IOCs
        if not f.exists():
            continue
        t = f.read_text(errors="ignore")
        for ip in IPV4.findall(t):
            if not ip.startswith(("10.", "192.168.", "127.", "0.")):
                achou[("ip", ip)].add(f.name)
        for d in DOM.findall(t):
            d = d.lower().strip(".")
            if d not in IGNORAR and not d.endswith((".md", ".json")):
                achou[("dominio", d)].add(f.name)
        if f.name in ("iocs.csv",) or f.name.startswith("relatorio"):
            for h in SHA256.findall(t):
                achou[("sha256", h)].add(f.name)
    return achou


def main():
    raiz, mostrar = Path(sys.argv[1]), "--mostrar" in sys.argv
    indice = defaultdict(list)
    for caso in sorted(p for p in raiz.iterdir() if p.is_dir()):
        m = meta(caso / "case.md")
        for (tipo, valor), origem in entidades(caso).items():
            indice[(tipo, valor)].append({"caso": caso.name, "status": m.get("status"), "tlp": m.get("tlp"),
                                          "origem": sorted(origem)})
    por_tipo = defaultdict(int)
    for (tipo, _), _v in indice.items():
        por_tipo[tipo] += 1
    cruzadas = {k: v for k, v in indice.items() if len({x["caso"] for x in v}) > 1}
    pares = defaultdict(int)
    for v in cruzadas.values():
        for a, b in combinations(sorted({x["caso"] for x in v}), 2):
            pares[(a, b)] += 1
    print(f"entidades distintas: {len(indice)} {dict(por_tipo)}")
    print(f"entidades em mais de um caso: {len(cruzadas)}")
    for (a, b), n in sorted(pares.items(), key=lambda kv: -kv[1]):
        print(f"  {n:3d}  {a} × {b}")
    if mostrar:
        for (tipo, valor), v in sorted(cruzadas.items()):
            print(tipo, valor, [x["caso"] for x in v])


if __name__ == "__main__":
    main()
