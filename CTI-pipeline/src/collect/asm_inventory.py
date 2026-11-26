#!/usr/bin/env python3
"""Importa o inventário do ASM a partir do repo bVtron/ASM-recon.

POR QUE ASSIM: o ASM roda em OUTRA conta AWS, com OUTRO RDS. Em vez de acoplar as duas
contas (FDW, VPC peering, replicação — tudo caro de operar e um ponto de falha novo),
tratamos o ASM como FONTE: ele já publica sozinho, a cada scan, um pacote por alvo no
repo privado `ASM-recon` (ver ASM-pipeline/docs/RECON-RELEASES.md). Aqui só se faz
`git clone --depth 1` e lê os arquivos.

Vantagens: zero mudança do lado do ASM · funciona cross-account e cross-cloud ·
o histórico do git dá o "desde quando" de graça · o CTI degrada sozinho se o repo
sumir (correlação some, coleta continua).

O preço: a correlação enxerga o inventário do ÚLTIMO scan publicado (defasagem de até
~2 dias, a cadência do ASM). Para vuln intel e marca isso é irrelevante. Se um dia
precisar de tempo real, o caminho é o ASM publicar um evento — não o CTI ler o RDS dele.

Arquivos lidos de targets/<alvo>/:
    hosts.csv      [subdominio,status,servidor,titulo,tech,o_que_e_ia]
    services.csv   [host,porta,protocolo,web,fonte]
    cve-leads.json [{_host|host, cve, fonte, ip, ports}]
    exposures.json [{tipo, chave, ...}]
    origem.json    [{ip, origem, verified, serves, ...}]
    subdomains.txt
"""
import os
import re
import csv
import json
import shutil
import subprocess
import sys
import tempfile

def _log(m):
    sys.stderr.write(f"[asm_inventory] {m}\n")
    sys.stderr.flush()


# httpx devolve tech como "Nginx:1.18.0" ou "PHP" ou "Cloudflare". Separar produto de
# versão é o que permite casar com o CPE do NVD (cpe:2.3:a:nginx:nginx:1.18.0:*...).
_RE_TECH = re.compile(r"^(?P<produto>[^:]+?)\s*(?::\s*(?P<versao>[0-9][\w.\-+]*))?$")


def parse_tech(bruto):
    """"Nginx:1.18.0" -> ("nginx", "1.18.0"). Sem versão -> (produto, None)."""
    b = (bruto or "").strip()
    if not b:
        return None, None
    m = _RE_TECH.match(b)
    if not m:
        return b.lower(), None
    return m.group("produto").strip().lower(), (m.group("versao") or None)


def _clone(repo, token, destino):
    """Clone raso do repo privado. Token vem de env — nunca fica no comando logado."""
    url = f"https://x-access-token:{token}@github.com/{repo}.git" if token \
          else f"https://github.com/{repo}.git"
    try:
        subprocess.run(["git", "clone", "--depth", "1", "--quiet", url, destino],
                       check=True, capture_output=True, timeout=600)
        return True
    except subprocess.CalledProcessError as e:
        # stderr pode conter a URL com token; corta para não vazar em log de CI.
        _log(f"git clone falhou (rc={e.returncode}) — confira ASM_RECON_TOKEN e acesso ao repo")
    except Exception as e:
        _log(f"git clone falhou: {type(e).__name__}")
    return False


def _read_csv(path):
    if not os.path.isfile(path):
        return []
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        return list(csv.DictReader(f))


def _read_json(path):
    if not os.path.isfile(path):
        return []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            d = json.load(f)
        return d if isinstance(d, list) else []
    except (json.JSONDecodeError, OSError):
        return []


def _read_lines(path):
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8", errors="replace") as f:
        return [l.strip() for l in f if l.strip()]


def parse_target(dir_alvo, alvo):
    """Lê um targets/<alvo>/ e devolve o inventário estruturado desse alvo."""
    assets, techs, cves, expos = {}, [], [], []

    for r in _read_csv(os.path.join(dir_alvo, "hosts.csv")):
        host = (r.get("subdominio") or r.get("host") or "").strip().lower()
        if not host:
            continue
        status = r.get("status")
        try:
            status = int(status) if status not in (None, "") else None
        except ValueError:
            status = None
        assets[host] = {"alvo": alvo, "host": host, "status": status,
                        "servidor": (r.get("servidor") or "").strip() or None,
                        "titulo": (r.get("titulo") or "").strip() or None,
                        "o_que_e": (r.get("o_que_e_ia") or "").strip() or None,
                        "ips": [], "origem": False}
        for t in (r.get("tech") or "").split(","):
            produto, versao = parse_tech(t)
            if produto:
                techs.append({"host": host, "produto": produto, "versao": versao, "bruto": t.strip()})

    # subdomains.txt cobre o que o httpx não respondeu: o host existe mesmo sem estar vivo
    # na hora do scan. Inventário incompleto é pior que inventário com host morto.
    for host in _read_lines(os.path.join(dir_alvo, "subdomains.txt")):
        h = host.strip().lower()
        if h and h not in assets:
            assets[h] = {"alvo": alvo, "host": h, "status": None, "servidor": None,
                         "titulo": None, "o_que_e": None, "ips": [], "origem": False}

    for r in _read_json(os.path.join(dir_alvo, "cve-leads.json")):
        host = (r.get("_host") or r.get("host") or "").strip().lower()
        cve = (r.get("cve") or "").strip().upper()
        if cve:
            cves.append({"host": host or None, "cve": cve,
                         "fonte": r.get("fonte"), "ip": r.get("ip")})

    for r in _read_json(os.path.join(dir_alvo, "exposures.json")):
        if r.get("tipo") and r.get("chave"):
            expos.append({"alvo": alvo, "host": r.get("_host") or r.get("host"),
                          "tipo": r["tipo"], "chave": r["chave"], "detalhe": r})

    # origem.json: IP de origem atrás do CDN. Só o CONFIRMADO vira flag de asset —
    # o resto é candidato e não deve inflar o inventário como se fosse ativo nosso.
    for r in _read_json(os.path.join(dir_alvo, "origem.json")):
        ip, serves = r.get("ip"), (r.get("serves") or "").strip().lower()
        if not ip or not r.get("verified"):
            continue
        alvo_host = serves or alvo
        a = assets.setdefault(alvo_host, {"alvo": alvo, "host": alvo_host, "status": None,
                                          "servidor": None, "titulo": None, "o_que_e": None,
                                          "ips": [], "origem": False})
        a["origem"] = True
        if ip not in a["ips"]:
            a["ips"].append(ip)

    return {"assets": list(assets.values()), "tech": techs,
            "cve_leads": cves, "exposures": expos}


def coletar(cfg):
    """Ponto de entrada (chamado pelo run_intel). Devolve o inventário de TODOS os alvos."""
    modo = cfg.get("mode", "repo")
    base, tmp = None, None
    try:
        if modo == "file":
            base = cfg.get("local_dir") or ""
            if not os.path.isdir(base):
                _log(f"mode=file mas local_dir inexistente: {base}")
                return None
        elif modo == "repo":
            tmp = tempfile.mkdtemp(prefix="asm-recon-")
            if not _clone(cfg.get("repo", "bVtron/ASM-recon"),
                          os.environ.get("ASM_RECON_TOKEN"), tmp):
                return None
            base = os.path.join(tmp, cfg.get("path", "targets"))
        else:
            _log(f"mode={modo} não implementado (use repo|file)")
            return None

        if not os.path.isdir(base):
            _log(f"diretório de alvos não encontrado: {base}")
            return None

        total = {"assets": [], "tech": [], "cve_leads": [], "exposures": []}
        alvos = sorted(d for d in os.listdir(base) if os.path.isdir(os.path.join(base, d)))
        for alvo in alvos:
            inv = parse_target(os.path.join(base, alvo), alvo)
            for k in total:
                total[k].extend(inv[k])
        _log(f"{len(alvos)} alvo(s) · {len(total['assets'])} hosts · "
             f"{len(total['tech'])} tech · {len(total['cve_leads'])} cve-leads")
        return total
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Importa inventário do ASM-recon")
    ap.add_argument("--mode", default="repo", choices=["repo", "file"])
    ap.add_argument("--repo", default="bVtron/ASM-recon")
    ap.add_argument("--local-dir", default="")
    ap.add_argument("--out", default="-")
    a = ap.parse_args()
    inv = coletar({"mode": a.mode, "repo": a.repo, "local_dir": a.local_dir})
    saida = json.dumps(inv or {}, ensure_ascii=False, indent=2)
    if a.out == "-":
        print(saida)
    else:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(saida)
