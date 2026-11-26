#!/usr/bin/env python3
"""Fontes de CTI — UMA função simples por API, cada uma só sabe da SUA API.

Padrão herdado do `sources.py` do ASM: assinatura única, retorno único, erro nunca
propaga. Adicionar fonte = escrever uma função aqui + uma linha no config/feeds.yaml.

    def minha_fonte(cfg) -> list[dict]

`cfg` é o bloco da fonte no feeds.yaml (mais `_profile` com o config/profile.yaml).
O retorno é uma lista de registros FROUXOS — quem canoniza é normalize/harmonize.py.
O mínimo que um registro precisa é `value`; o resto o harmonize infere ou deixa nulo.

ROBUSTEZ: qualquer erro (rede, key ausente, formato novo) -> lista vazia + log no stderr.
Uma fonte fora NUNCA derruba a rodada. O preço disso é que "0 resultados" fica ambíguo
entre "nada novo" e "quebrou" — por isso o run registra o erro em cti.sources.ultimo_erro
e existe a view v_saude_fontes: feed morto é o modo de falha silencioso do CTI.

Endpoints públicos mudam e passam a exigir auth sem aviso (o abuse.ch fez isso em 2024).
Antes de confiar num número do painel, rode: python3 src/collect/selftest_sources.py
"""
import os
import csv
import time
import io
import json
import sys
import gzip
import subprocess
import urllib.parse
import urllib.request
import urllib.error
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

UA = {"User-Agent": "cti-pipeline"}
TIMEOUT = int(os.environ.get("CTI_HTTP_TIMEOUT", "30"))


def _log(m):
    sys.stderr.write(f"[sources] {m}\n")
    sys.stderr.flush()


def _req(url, headers=None, data=None, timeout=None, raw=False, codigos_ok=()):
    """GET/POST cru. Devolve bytes (raw) ou texto. Falha -> None.

    `codigos_ok` lista códigos HTTP de erro cujo CORPO ainda é resposta útil. Parece
    exótico, mas é necessário: o GreyNoise responde **404 com JSON válido** para dizer
    "este IP não foi observado varrendo a internet" — que é justamente o veredito que
    queremos. Tratar esse 404 como falha jogaria fora metade do sinal de desscoring.
    """
    h = dict(UA)
    if headers:
        h.update(headers)
    body = None
    if data is not None:
        body = urllib.parse.urlencode(data).encode() if isinstance(data, dict) else data
        h.setdefault("Content-Type", "application/x-www-form-urlencoded")

    def _descomprime(b):
        if url.endswith(".gz"):
            try:
                return gzip.decompress(b)
            except (OSError, EOFError):
                pass
        return b

    try:
        req = urllib.request.Request(url, headers=h, data=body)
        with urllib.request.urlopen(req, timeout=timeout or TIMEOUT) as r:
            b = r.read()
            if r.headers.get("Content-Encoding") == "gzip":
                try:
                    b = gzip.decompress(b)
                except (OSError, EOFError):
                    pass
            b = _descomprime(b)
            return b if raw else b.decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        if e.code in codigos_ok:
            b = _descomprime(e.read())
            return b if raw else b.decode("utf-8", "replace")
        _log(f"HTTP {e.code} em {url.split('?')[0]}")
    except Exception as e:
        _log(f"erro em {url.split('?')[0]}: {type(e).__name__}")
    return None


def _json(url, headers=None, data=None, timeout=None, tentativas=1, espera=5, codigos_ok=()):
    """GET/POST que espera JSON.

    `Accept: application/json` é explícito porque nem toda API se comporta sem ele — a
    ransomware.live devolve **404** para o mesmo endpoint quando o header falta (medido
    2026-09-19). Sem isto, a fonte parece morta e o painel fica "calmo" por engano.

    `tentativas` existe para as APIs que sinalizam rate limit com o código errado
    (novamente a ransomware.live: 404, não 429). Backoff linear, sem jitter — são poucas
    tentativas e um único cliente, não há efeito manada a dessincronizar.
    """
    h = {"Accept": "application/json"}
    if headers:
        h.update(headers)
    for i in range(max(1, tentativas)):
        t = _req(url, h, data, timeout, codigos_ok=codigos_ok)
        if t:
            try:
                return json.loads(t)
            except json.JSONDecodeError:
                _log(f"resposta não-JSON em {url.split('?')[0]}")
                return None
        if i < tentativas - 1:
            time.sleep(espera * (i + 1))
    return None


def _abusech_headers():
    """abuse.ch passou a exigir Auth-Key em 2024. Sem key, a maioria dos endpoints dá 401."""
    k = os.environ.get("ABUSECH_AUTH_KEY")
    return {"Auth-Key": k} if k else {}


# =============================================================================
# MISSÃO 1 — IOC / reputação
# =============================================================================

def threatfox_recent(cfg):
    """IOCs recentes do ThreatFox (abuse.ch). C2, payload delivery, botnet."""
    dias = int(cfg.get("days", 1))
    d = _json("https://threatfox-api.abuse.ch/api/v1/",
              headers={**_abusech_headers(), "Content-Type": "application/json"},
              data=json.dumps({"query": "get_iocs", "days": dias}).encode())
    if not d or d.get("query_status") != "ok":
        return []
    out = []
    for r in d.get("data", []) or []:
        out.append({
            "value": r.get("ioc"),
            "cls_type": "c2-server" if "c2" in (r.get("threat_type") or "").lower()
                        else "malware-distribution",
            "cls_identifier": r.get("malware_printable") or r.get("malware"),
            "malware_name": r.get("malware_printable"),
            "confidence": r.get("confidence_level"),
            "time_source": r.get("first_seen"),
            "descricao": r.get("threat_type_desc"),
            "ref_url": f"https://threatfox.abuse.ch/ioc/{r.get('id')}/" if r.get("id") else None,
            "tags": r.get("tags"),
        })
    return out


def urlhaus_recent(cfg):
    """URLs de distribuição de malware (URLHaus). CSV público, sem key."""
    t = _req("https://urlhaus.abuse.ch/downloads/csv_recent/", headers=_abusech_headers())
    if not t:
        return []
    out = []
    # O CSV vem com preâmbulo de comentários (#) antes do header.
    linhas = [l for l in t.splitlines() if l and not l.startswith("#")]
    for row in csv.reader(linhas):
        if len(row) < 8:
            continue
        _id, dateadded, url, status, threat, tags, link, reporter = row[:8]
        if status.strip().lower() == "offline":
            continue          # offline continua no banco do URLHaus; aqui só o que está vivo
        out.append({
            "value": url.strip('"'),
            "cls_type": "malware-distribution",
            "cls_identifier": threat,
            "time_source": dateadded,
            "ref_url": link,
            "descricao": f"tags: {tags}" if tags else None,
        })
    return out


def bazaar_recent(cfg):
    """Amostras recentes do MalwareBazaar — hashes com família atribuída."""
    d = _json("https://mb-api.abuse.ch/api/v1/", headers=_abusech_headers(),
              data={"query": "get_recent", "selector": cfg.get("selector", "time")})
    if not d or d.get("query_status") != "ok":
        return []
    return [{
        "value": r.get("sha256_hash"),
        "obs_type": "hash-sha256",
        "cls_type": "infected-system",
        "cls_identifier": r.get("signature"),
        "malware_name": r.get("signature"),
        "time_source": r.get("first_seen"),
        "descricao": f"{r.get('file_type')} · {r.get('file_name')}",
        "ref_url": f"https://bazaar.abuse.ch/sample/{r.get('sha256_hash')}/",
    } for r in (d.get("data") or [])]


def feodo_blocklist(cfg):
    """C2 de banking trojan (Feodo Tracker). Lista curta e de altíssima confiança."""
    d = _json("https://feodotracker.abuse.ch/downloads/ipblocklist.json",
              headers=_abusech_headers())
    if not isinstance(d, list):
        return []
    return [{
        "value": r.get("ip_address"),
        "obs_type": "ip",
        "cls_type": "c2-server",
        "cls_identifier": r.get("malware"),
        "malware_name": r.get("malware"),
        "time_source": r.get("first_seen"),
        "confidence": 95,
        "descricao": f"porta {r.get('port')} · status {r.get('status')}",
        "asn": f"AS{r.get('as_number')}" if r.get("as_number") else None,
        "country": r.get("country"),
    } for r in d]


def otx_subscribed(cfg):
    """Pulses do AlienVault OTX que VOCÊ assina.

    O valor do OTX está na curadoria de quem você segue — assinar tudo devolve
    firehose sem contexto. Configure as assinaturas na conta, não aqui.
    """
    key = os.environ.get("OTX_API_KEY")
    if not key:
        _log("OTX: sem OTX_API_KEY — pulando")
        return []
    desde = (datetime.now(timezone.utc) - timedelta(days=int(cfg.get("days", 2)))).isoformat()
    url = ("https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&modified_since="
           + urllib.parse.quote(desde))
    out = []
    while url:
        d = _json(url, headers={"X-OTX-API-KEY": key})
        if not d:
            break
        for p in d.get("results", []) or []:
            atores = p.get("adversary") or None
            for ind in p.get("indicators", []) or []:
                out.append({
                    "value": ind.get("indicator"),
                    "cls_type": "undetermined",
                    "cls_identifier": (p.get("malware_families") or [None])[0],
                    "threat_actor": atores,
                    "time_source": ind.get("created"),
                    "descricao": p.get("name"),
                    "ref_url": f"https://otx.alienvault.com/pulse/{p.get('id')}",
                    "tags": p.get("tags"),
                })
        url = d.get("next")
        if len(out) > int(cfg.get("cap", 20000)):
            break
    return out


def abuseipdb_blacklist(cfg):
    """Blacklist do AbuseIPDB acima de um limiar de confiança."""
    key = os.environ.get("ABUSEIPDB_API_KEY")
    if not key:
        return []
    d = _json(f"https://api.abuseipdb.com/api/v2/blacklist?confidenceMinimum={cfg.get('min_confidence', 90)}",
              headers={"Key": key, "Accept": "application/json"})
    if not d:
        return []
    return [{
        "value": r.get("ipAddress"), "obs_type": "ip",
        "cls_type": "scanner", "confidence": r.get("abuseConfidenceScore"),
        "time_source": r.get("lastReportedAt"), "country": r.get("countryCode"),
    } for r in (d.get("data") or [])]


def greynoise_bulk(cfg):
    """DESSCORING — marca como benigno o IP que é scanner de massa da internet.

    Isto NÃO acrescenta ameaça: remove ruído. Entre 30% e 60% do volume de "IP malicioso"
    dos feeds é fundo de internet (Censys, Shodan, pesquisador, botnet de varredura
    indiscriminada). Sem esta passada, o painel fica dominado por IP que varre todo
    mundo e não tem nada a ver com você.

    Marca `benigno=true` em cti.observables — NUNCA apaga: o mesmo IP pode virar C2 amanhã.
    `cfg['ips']` é injetado pelo orquestrador com os IPs novos da rodada.
    """
    key = os.environ.get("GREYNOISE_API_KEY")
    ips = cfg.get("ips") or []
    if not ips:
        return []
    out = []
    if key:
        # Endpoint em lote (plano pago) — uma chamada para todos.
        d = _json("https://api.greynoise.io/v2/noise/multi/quick",
                  headers={"key": key, "Content-Type": "application/json"},
                  data=json.dumps({"ips": ips[:1000]}).encode())
        for r in (d or []):
            out.append({"value": r.get("ip"), "obs_type": "ip", "_desscoring": True,
                        "benigno": bool(r.get("noise")),
                        "motivo": r.get("classification") or "noise"})
        return out
    # Community API: sem key, 1 IP por chamada e cota baixa. Amostra o topo, não a fila toda.
    #
    # ATENÇÃO ao 404: o endpoint community devolve **404 com JSON válido** quando o IP
    # NÃO foi observado varrendo a internet (`{"noise": false, "message": "IP not
    # observed scanning the internet."}`). Isso é um veredito — e o mais importante
    # deles, porque significa "este IP não é fundo de internet, merece atenção".
    # Verificado ao vivo em 2026-09-19. Por isso `codigos_ok=(404,)`.
    for ip in ips[:int(cfg.get("community_cap", 50))]:
        d = _json(f"https://api.greynoise.io/v3/community/{ip}", codigos_ok=(404,))
        if not d:
            continue
        observado = bool(d.get("noise"))
        classificacao = d.get("classification")
        out.append({"value": ip, "obs_type": "ip", "_desscoring": True,
                    # Só é ruído de fundo se o GreyNoise VIU o IP varrendo e o classificou
                    # como benigno/desconhecido. IP não observado nunca vira benigno.
                    "benigno": observado and classificacao in ("benign", "unknown"),
                    "motivo": classificacao or d.get("message")})
    return out


# =============================================================================
# MISSÃO 2 — Vuln intel
# =============================================================================

def cisa_kev(cfg):
    """CISA Known Exploited Vulnerabilities — explorado NA PRÁTICA, não em teoria.

    É a lista mais acionável de vulnerabilidade que existe de graça: se está aqui,
    alguém está usando isso hoje contra alguém.
    """
    d = _json("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    if not d:
        return []
    return [{
        "value": v.get("cveID"), "obs_type": "cve",
        "cls_type": "vulnerable-system", "confidence": 100,
        "time_source": v.get("dateAdded"),
        "descricao": v.get("shortDescription"),
        "_vuln": {"cve": v.get("cveID"), "kev": True, "kev_added": v.get("dateAdded"),
                  "kev_due_date": v.get("dueDate"),
                  "kev_ransomware": (v.get("knownRansomwareCampaignUse") or "").lower() == "known",
                  "descricao": v.get("shortDescription"),
                  "vendor": v.get("vendorProject"), "produto": v.get("product")},
    } for v in (d.get("vulnerabilities") or [])]


def epss_top(cfg):
    """EPSS (FIRST) — probabilidade de exploração nos próximos 30 dias.

    Complementa o CVSS, não substitui: CVSS mede o quanto DÓI, EPSS o quanto é PROVÁVEL.
    Priorizar por CVSS sozinho é o erro clássico — gera 4 mil "críticas" por trimestre.
    """
    limiar = cfg.get("min_epss", 0.1)
    out, offset = [], 0
    while True:
        d = _json(f"https://api.first.org/data/v1/epss?epss-gt={limiar}&limit=1000&offset={offset}")
        if not d or not d.get("data"):
            break
        for r in d["data"]:
            out.append({
                "value": r.get("cve"), "obs_type": "cve", "cls_type": "vulnerable-system",
                "_vuln": {"cve": r.get("cve"), "epss": r.get("epss"),
                          "epss_percentil": r.get("percentile")},
            })
        offset += 1000
        if offset >= int(d.get("total", 0)) or offset >= int(cfg.get("cap", 10000)):
            break
    return out


def nvd_recent(cfg):
    """NVD — CVSS + CPE das CVEs modificadas recentemente.

    O CPE é a razão de o NVD estar aqui: é o identificador que casa com a tecnologia
    que o ASM detectou. Sem CPE, "CVE do Confluence" não vira "CVE do MEU Confluence".
    Sem key a cota é 5 req / 30 s; com NVD_API_KEY sobe para 50.
    """
    key = os.environ.get("NVD_API_KEY")
    h = {"apiKey": key} if key else {}
    dias = int(cfg.get("days", 2))
    ini = (datetime.now(timezone.utc) - timedelta(days=dias)).strftime("%Y-%m-%dT%H:%M:%S.000")
    fim = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")
    out, start = [], 0
    while True:
        url = ("https://services.nvd.nist.gov/rest/json/cves/2.0"
               f"?lastModStartDate={ini}&lastModEndDate={fim}&resultsPerPage=2000&startIndex={start}")
        d = _json(url, headers=h, timeout=60)
        if not d:
            break
        for item in d.get("vulnerabilities", []) or []:
            c = item.get("cve") or {}
            cve = c.get("id")
            if not cve:
                continue
            desc = next((x.get("value") for x in c.get("descriptions", [])
                         if x.get("lang") == "en"), None)
            score, vetor = None, None
            metrics = c.get("metrics") or {}
            for chave in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if metrics.get(chave):
                    dados = metrics[chave][0].get("cvssData") or {}
                    score, vetor = dados.get("baseScore"), dados.get("vectorString")
                    break
            cpes = []
            for cfgn in c.get("configurations", []) or []:
                for node in cfgn.get("nodes", []) or []:
                    for m in node.get("cpeMatch", []) or []:
                        if m.get("criteria"):
                            cpes.append(m["criteria"])
            out.append({
                "value": cve, "obs_type": "cve", "cls_type": "vulnerable-system",
                "descricao": desc, "time_source": c.get("published"),
                "_vuln": {"cve": cve, "descricao": desc, "cvss": score, "cvss_vector": vetor,
                          "published": c.get("published"), "modified": c.get("lastModified"),
                          "cpes": sorted(set(cpes))[:200]},
            })
        start += 2000
        if start >= int(d.get("totalResults", 0)):
            break
    return out


def vulners_exploits(cfg):
    """Vulners — CVEs com exploit público conhecido (exige key)."""
    key = os.environ.get("VULNERS_API_KEY")
    if not key:
        return []
    d = _json("https://vulners.com/api/v3/search/lucene/",
              headers={"Content-Type": "application/json"},
              data=json.dumps({"query": cfg.get("query", "type:exploitdb AND published:[NOW-7DAYS TO NOW]"),
                               "size": 200, "apiKey": key}).encode())
    if not d or d.get("result") != "OK":
        return []
    out = []
    for doc in ((d.get("data") or {}).get("search") or []):
        src = doc.get("_source") or {}
        for cve in (src.get("cvelist") or []):
            out.append({"value": cve, "obs_type": "cve", "cls_type": "exploit",
                        "descricao": src.get("title"), "ref_url": src.get("href"),
                        "time_source": src.get("published"),
                        "_vuln": {"cve": cve, "refs": {"exploit": src.get("href")}}})
    return out


# =============================================================================
# MISSÃO 3 — Marca, vazamento, typosquatting
# =============================================================================

def dnstwist_fuzz(cfg):
    """Domínios parecidos com os seus, REGISTRADOS. Precisa do binário dnstwist.

    Só `--registered` interessa: a permutação não registrada é ruído matemático
    (o dnstwist gera milhares). O filtro de "vivo" (resolve + MX/cert) é aplicado
    depois, na view do PIR-2 — aqui grava-se tudo, para ter histórico de registro.
    """
    marcas = cfg.get("_resolved_input") or []
    out = []
    for dom in marcas:
        try:
            p = subprocess.run(["dnstwist", "--registered", "--format", "json", "--mx", dom],
                               capture_output=True, text=True, timeout=cfg.get("timeout", 600))
            registros = json.loads(p.stdout or "[]")
        except FileNotFoundError:
            _log("dnstwist: binário ausente — instale (pip install dnstwist) ou desligue no feeds.yaml")
            return []
        except Exception as e:
            _log(f"dnstwist falhou em {dom}: {type(e).__name__}")
            continue
        for r in registros:
            nome = r.get("domain") or r.get("domain-name")
            if not nome or nome == dom:
                continue
            ips = r.get("dns_a") or r.get("dns-a") or []
            out.append({
                "value": nome, "obs_type": "domain", "cls_type": "masquerade",
                "_brand": {"tipo": "typosquat", "marca": dom, "valor": nome,
                           "resolve": bool(ips), "tem_mx": bool(r.get("dns_mx") or r.get("dns-mx")),
                           "tem_cert": False,
                           "detalhe": {"fuzzer": r.get("fuzzer"), "ips": ips,
                                       "ns": r.get("dns_ns"), "mx": r.get("dns_mx")}},
            })
    return out


# Tamanho mínimo da marca para a busca por SUBSTRING no crt.sh. Medido em 2026-09-19:
# a marca "bv" devolveu 8.439 certificados — quase todos de terceiros que só contêm
# essas duas letras ("bvb", "ebv", "lbv"...). Marca curta não filtra nada e afoga o
# painel. Marca curta deve ser vigiada pelo dnstwist (que permuta o DOMÍNIO exato),
# não pela busca textual do CT.
CT_MARCA_MIN = int(os.environ.get("CT_MARCA_MIN", "4"))


def ct_brand_watch(cfg):
    """Certificate Transparency — cert novo contendo o nome da sua marca.

    Pega o fraudador ANTES do phishing ir ao ar: ele emite o cert antes de publicar.
    O ASM já roda um monitor de CT para o SEU escopo; aqui é o oposto — o nome da
    marca em domínio que NÃO é seu.

    O crt.sh é instável (502 frequente, medido). Um 502 devolve lista vazia igual a
    "nenhum cert novo" — ambiguidade perigosa. Por isso: retry, e log EXPLÍCITO quando
    a fonte não responde, para o resumo da rodada distinguir os dois casos.
    """
    marcas = cfg.get("_resolved_input") or []
    meus = set(cfg.get("_meus_dominios") or [])
    minimo = int(cfg.get("marca_min", CT_MARCA_MIN))
    out = []
    for marca in marcas:
        if len(marca) < minimo:
            _log(f"crt.sh: marca '{marca}' tem menos de {minimo} caracteres — PULADA "
                 "(busca por substring devolveria milhares de certs de terceiros). "
                 "Cubra essa marca com o dnstwist, via profile.typosquat_domains.")
            continue
        d = _json(f"https://crt.sh/?q=%25{urllib.parse.quote(marca)}%25&output=json",
                  timeout=90, tentativas=int(cfg.get("tentativas", 3)), espera=15)
        if not isinstance(d, list):
            _log(f"crt.sh indisponível para '{marca}' (502/timeout) — NÃO é o mesmo que "
                 "'nenhum cert novo'. Será tentado na próxima rodada.")
            continue
        for r in d:
            for nome in (r.get("name_value") or "").split("\n"):
                nome = nome.strip().lstrip("*.").lower()
                if not nome or any(nome == m or nome.endswith("." + m) for m in meus):
                    continue     # é seu: o ASM já cuida
                out.append({
                    "value": nome, "obs_type": "domain", "cls_type": "masquerade",
                    "time_source": r.get("entry_timestamp"),
                    "descricao": f"cert emitido por {r.get('issuer_name')}",
                    "_brand": {"tipo": "cert", "marca": marca, "valor": nome, "tem_cert": True,
                               "detalhe": {"issuer": r.get("issuer_name"),
                                           "not_before": r.get("not_before"),
                                           "crtsh_id": r.get("id")}},
                })
    return out


def stealer_by_domain(cfg):
    """Credenciais dos seus domínios em logs de infostealer (Hudson Rock, tier público).

    Este é o vazamento que importa mais e é o menos visível: a máquina de um funcionário
    infectada por stealer entrega cookie de sessão e senha de SSO — MFA inclusive, via
    roubo de sessão. Não aparece em nenhum feed de IOC.
    """
    out = []
    for dom in (cfg.get("_resolved_input") or []):
        d = _json("https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain"
                  f"?domain={urllib.parse.quote(dom)}")
        if not d:
            continue
        # CUIDADO (medido 2026-09-19): `total` é do DOMÍNIO; `totalStealers` é o tamanho
        # GLOBAL da base do Hudson Rock (36.497.778, idêntico para todo domínio). Escrever
        # `d.get("total") or d.get("totalStealers")` faz o zero-falsy trocar um por outro e
        # o painel anuncia "36 milhões de credenciais vazadas". Nunca usar totalStealers.
        total = d.get("total") or 0
        if not total:
            continue
        # employees x users NÃO é a mesma ameaça e não pode virar um número só:
        #   employees   -> máquina de FUNCIONÁRIO infectada: credencial corporativa, SSO,
        #                  cookie de sessão. Contorna MFA por roubo de sessão. Crítico.
        #   users       -> CLIENTE infectado: risco de fraude no canal, não de invasão.
        #   third_parties -> terceiro com acesso: supply chain.
        funcionarios = d.get("employees") or 0
        clientes = d.get("users") or 0
        terceiros = d.get("third_parties") or 0
        partes = []
        if funcionarios:
            partes.append(f"{funcionarios} funcionário(s)")
        if clientes:
            partes.append(f"{clientes} cliente(s)")
        if terceiros:
            partes.append(f"{terceiros} terceiro(s)")
        out.append({
            "value": dom, "obs_type": "domain", "cls_type": "data-leak", "confidence": 85,
            "descricao": f"{total} máquina(s) infectada(s) com credencial de {dom}"
                         + (f" — {', '.join(partes)}" if partes else ""),
            "_brand": {"tipo": "stealer", "marca": dom, "valor": dom,
                       "detalhe": {"total": total, "employees": funcionarios,
                                   "users": clientes, "third_parties": terceiros,
                                   "urls": ((d.get("data") or {}).get("all_urls") or [])[:20]}},
        })
    return out


def hibp_domain(cfg):
    """Have I Been Pwned — vazamentos que atingem seu domínio (exige key paga)."""
    key = os.environ.get("HIBP_API_KEY")
    if not key:
        return []
    out = []
    for dom in (cfg.get("_resolved_input") or []):
        d = _json(f"https://haveibeenpwned.com/api/v3/breacheddomain/{urllib.parse.quote(dom)}",
                  headers={"hibp-api-key": key})
        for conta, breaches in (d or {}).items():
            out.append({
                "value": f"{conta}@{dom}", "obs_type": "email", "cls_type": "data-leak",
                "confidence": 95, "descricao": ", ".join(breaches or []),
                "_brand": {"tipo": "leak", "marca": dom, "valor": f"{conta}@{dom}",
                           "detalhe": {"breaches": breaches}},
            })
    return out


def intelx_domain(cfg):
    """Intelligence X — pastes e dumps citando seu domínio (exige key; ruidoso)."""
    key = os.environ.get("INTELX_API_KEY")
    if not key:
        return []
    out = []
    for dom in (cfg.get("_resolved_input") or []):
        d = _json("https://2.intelx.io/intelligent/search",
                  headers={"x-key": key, "Content-Type": "application/json"},
                  data=json.dumps({"term": dom, "maxresults": 100, "media": 0,
                                   "sort": 4, "terminate": []}).encode())
        ident = (d or {}).get("id")
        if not ident:
            continue
        res = _json(f"https://2.intelx.io/intelligent/search/result?id={ident}&limit=100",
                    headers={"x-key": key})
        for r in ((res or {}).get("records") or []):
            out.append({
                "value": r.get("name") or dom, "obs_type": "unknown", "cls_type": "data-leak",
                "time_source": r.get("added"), "descricao": r.get("bucket"),
                "_brand": {"tipo": "paste", "marca": dom, "valor": r.get("systemid") or r.get("name"),
                           "detalhe": {"bucket": r.get("bucket"), "media": r.get("media")}},
            })
    return out


# =============================================================================
# MISSÃO 4 — Adversário, campanha, ransomware
# =============================================================================

def mitre_attack_sync(cfg):
    """Sincroniza o ATT&CK Enterprise (técnicas + grupos + software + relações).

    É o vocabulário compartilhado do CTI: sem ele, "phishing com anexo" é texto livre
    e não agrega entre relatórios. Com T1566.001, agrega.
    O bundle STIX tem ~35 MB — por isso a cadência é semanal, não horária.
    """
    url = cfg.get("url", "https://raw.githubusercontent.com/mitre/cti/master/"
                         "enterprise-attack/enterprise-attack.json")
    d = _json(url, timeout=180)
    if not d:
        return []
    out = []
    for o in d.get("objects", []) or []:
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        tipo = o.get("type")
        ext = next((r for r in (o.get("external_references") or [])
                    if r.get("source_name") == "mitre-attack"), {})
        if tipo == "attack-pattern" and ext.get("external_id"):
            out.append({"_attack_technique": {
                "tech_id": ext["external_id"], "nome": o.get("name"),
                "tatica": ",".join(p.get("phase_name", "") for p in (o.get("kill_chain_phases") or [])),
                "descricao": (o.get("description") or "")[:2000],
                "plataformas": o.get("x_mitre_platforms") or []}})
        elif tipo in ("intrusion-set", "malware", "tool", "campaign"):
            out.append({"_entity": {
                "stix_type": "threat-actor" if tipo == "intrusion-set" else tipo,
                "nome": o.get("name"), "aliases": o.get("aliases") or o.get("x_mitre_aliases") or [],
                "descricao": (o.get("description") or "")[:2000],
                "refs": {"mitre": ext.get("external_id"), "url": ext.get("url")},
                "_stix_id": o.get("id")}})
        elif tipo == "relationship" and o.get("relationship_type") == "uses":
            out.append({"_stix_rel": {"src": o.get("source_ref"), "dst": o.get("target_ref"),
                                      "tipo": "uses"}})
    return out


# Schema verificado ao vivo em 2026-09-19:
#   victim · group · activity (= setor) · country · attackdate · discovered · domain
#   url · claim_url · press · infostealer · data_size · ransom · description · screenshot
# CUIDADO: a API limita por IP de forma agressiva e sinaliza o limite com 404, não 429 —
# duas chamadas seguidas já bastam para derrubar. Por isso a cadência é 24h e há retry.
def ransomware_recent(cfg):
    """Vítimas recentes publicadas em sites de vazamento (ransomware.live)."""
    d = _json(cfg.get("url", "https://api.ransomware.live/v2/recentvictims"),
              timeout=60, tentativas=int(cfg.get("tentativas", 3)), espera=10)
    if not isinstance(d, list):
        return []
    out = []
    for r in d:
        vitima = r.get("victim")
        grupo = r.get("group")
        if not vitima or not grupo:
            continue
        out.append({
            "value": f"{vitima} ({grupo})", "obs_type": "unknown",
            "cls_type": "ransomware", "cls_identifier": grupo,
            "time_source": r.get("attackdate") or r.get("discovered"),
            "descricao": (r.get("description") or "")[:1000],
            "ref_url": r.get("url"),
            "country": r.get("country"),
            "_ransom": {"grupo": grupo, "vitima": vitima,
                        "dominio": r.get("domain") or None,
                        "setor": r.get("activity") or None,
                        "pais": (r.get("country") or "")[:2].upper() or None,
                        "publicado_em": r.get("attackdate") or r.get("discovered"),
                        "url": r.get("url")},
        })
    return out


def ransomware_by_sector(cfg):
    """Vítimas no SEU setor — o sinal de que um grupo virou a mira para cá.

    O setor precisa ser o rótulo LITERAL da ransomware.live ("Financial Services", não
    "financial-services"): a API casa por string exata e devolve 404 para o que não
    conhece. E 404 aqui é ambíguo — pode ser "setor sem vítimas" ou rate limit. Nos dois
    casos a resposta certa é a mesma: seguir sem dado e tentar na próxima rodada.
    Lista de setores válidos: GET /v2/sectors.
    """
    setor = (cfg.get("_resolved_input") or [None])[0] or cfg.get("sector")
    if not setor:
        return []
    d = _json(f"https://api.ransomware.live/v2/sectorvictims/{urllib.parse.quote(str(setor))}",
              timeout=60, tentativas=int(cfg.get("tentativas", 2)), espera=10)
    if not isinstance(d, list):
        _log(f"ransomware.live: sem vítimas para o setor '{setor}' (ou rate limit). "
             "Confira o rótulo exato em /v2/sectors.")
        return []
    out = []
    for r in d:
        vitima, grupo = r.get("victim"), r.get("group")
        if not vitima or not grupo:
            continue
        out.append({
            "value": f"{vitima} ({grupo})", "obs_type": "unknown",
            "cls_type": "ransomware", "cls_identifier": grupo,
            "time_source": r.get("attackdate") or r.get("discovered"),
            "ref_url": r.get("url"),
            "_ransom": {"grupo": grupo, "vitima": vitima, "setor": r.get("activity") or setor,
                        "dominio": r.get("domain") or None,
                        "pais": (r.get("country") or "")[:2].upper() or None,
                        "publicado_em": r.get("attackdate") or r.get("discovered"),
                        "url": r.get("url")},
        })
    return out


def vendor_reports_rss(cfg):
    """Relatórios de fornecedor via RSS — a entrada da extração de TTP por IA.

    Aqui só se coleta o METADADO (título/link/data/resumo). Baixar e mandar o corpo
    inteiro para o modelo em toda rodada seria caro e redundante: a extração roda depois,
    só no que é novo (change-detection por corpo_sig), igual ao ai_summarize do ASM.
    """
    feeds = cfg.get("_resolved_input") or cfg.get("feeds") or []
    out = []
    for url in feeds:
        t = _req(url, timeout=45)
        if not t:
            continue
        try:
            root = ET.fromstring(t)
        except ET.ParseError:
            _log(f"RSS inválido: {url}")
            continue
        ns = {"atom": "http://www.w3.org/2005/Atom"}
        itens = root.findall(".//item") or root.findall(".//atom:entry", ns)
        for it in itens:
            def _t(tag):
                el = it.find(tag) or it.find(f"atom:{tag}", ns)
                return (el.text or "").strip() if el is not None and el.text else None
            link = _t("link")
            if not link:
                el = it.find("atom:link", ns)
                link = el.get("href") if el is not None else None
            titulo = _t("title")
            if not titulo or not link:
                continue
            out.append({
                "value": link, "obs_type": "url", "cls_type": "intel-report",
                "time_source": _t("pubDate") or _t("published") or _t("updated"),
                "descricao": titulo, "ref_url": link,
                "_report": {"titulo": titulo, "url": link, "fonte": url,
                            "publicado_em": _t("pubDate") or _t("published"),
                            "resumo": (_t("description") or _t("summary") or "")[:4000]},
            })
    return out
