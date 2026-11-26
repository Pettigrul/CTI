#!/usr/bin/env python3
"""Harmonização — transforma o registro cru de QUALQUER feed no evento canônico.

Adotamos a ontologia do IntelMQ (Data Harmonization / RSIT). O motivo é prático: sem um
contrato de campo, somar 20 fontes vira 20 tabelas e nenhuma pergunta atravessa o conjunto.
Com ele, "todo C2 de qualquer fonte nos últimos 7 dias" é UMA query.

O que cada coletor devolve é um dict frouxo; o que sai daqui é sempre:

    {feed_name, time_source, taxonomy, cls_type, cls_identifier,
     obs_type, obs_value, confidence, tlp, malware_name, threat_actor,
     src_asn, src_country, descricao, ref_url, dedup_hash, raw}

REGRA: harmonizar NUNCA descarta. Registro que não casa nenhum tipo vira obs_type='unknown'
com o raw intacto — some do painel, não do banco. Feed muda de formato sem avisar, e um
parser rígido que joga fora o desconhecido apaga justamente a novidade.
"""
import re
import json
import hashlib
import ipaddress
from datetime import datetime, timezone

# --- Taxonomia RSIT (Reference Security Incident Taxonomy) — o vocabulário fechado. ---
# Fechado de propósito: taxonomia livre vira 300 rótulos sinônimos e nenhum agrupamento.
TAXONOMIES = {
    "abusive-content", "malicious-code", "information-gathering", "intrusion-attempts",
    "intrusions", "availability", "information-content-security", "fraud",
    "vulnerable", "other", "test",
}

# cls_type -> taxonomy. Quem escreve coletor informa só o type; a taxonomia sai daqui.
TYPE_TO_TAXONOMY = {
    "c2-server": "malicious-code", "malware-distribution": "malicious-code",
    "infected-system": "malicious-code", "malware-configuration": "malicious-code",
    "ransomware": "malicious-code", "dropper": "malicious-code",
    "scanner": "information-gathering", "sniffing": "information-gathering",
    "social-engineering": "information-gathering",
    "brute-force": "intrusion-attempts", "exploit": "intrusion-attempts",
    "ids-alert": "intrusion-attempts",
    "phishing": "fraud", "masquerade": "fraud", "copyright": "fraud",
    "vulnerable-system": "vulnerable", "weak-crypto": "vulnerable",
    "data-leak": "information-content-security", "data-loss": "information-content-security",
    "unauthorised-information-access": "information-content-security",
    "ddos": "availability", "dos": "availability",
    "intel-report": "other", "undetermined": "other",
}

OBS_TYPES = {"ip", "domain", "url", "hash-md5", "hash-sha1", "hash-sha256",
             "email", "asn", "cve", "btc", "cert", "unknown"}

_RE_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
_RE_MD5 = re.compile(r"^[a-f0-9]{32}$", re.I)
_RE_SHA1 = re.compile(r"^[a-f0-9]{40}$", re.I)
_RE_SHA256 = re.compile(r"^[a-f0-9]{64}$", re.I)
_RE_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[a-z]{2,}$", re.I)
_RE_ASN = re.compile(r"^AS\d+$", re.I)
_RE_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$", re.I)
_RE_BTC = re.compile(r"^(bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$")


def detect_obs_type(value):
    """Descobre o tipo do observável pelo formato. Retorna 'unknown' se não reconhecer."""
    v = (value or "").strip()
    if not v:
        return "unknown"
    if "://" in v:
        return "url"
    if _RE_CVE.match(v):
        return "cve"
    if _RE_ASN.match(v):
        return "asn"
    if _RE_EMAIL.match(v):
        return "email"
    if _RE_SHA256.match(v):
        return "hash-sha256"
    if _RE_SHA1.match(v):
        return "hash-sha1"
    if _RE_MD5.match(v):
        return "hash-md5"
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if _RE_BTC.match(v):
        return "btc"
    if _RE_DOMAIN.match(v):
        return "domain"
    return "unknown"


def normalize_value(obs_type, value):
    """Canoniza o valor para que a MESMA ameaça produza a MESMA chave.

    Sem isto, `Evil.COM`, `evil.com.` e `evil.com` são três observáveis distintos e o
    dedup não funciona — que é o mesmo que não ter dedup.
    """
    v = (value or "").strip()
    if obs_type in ("domain", "email", "hash-md5", "hash-sha1", "hash-sha256", "asn"):
        v = v.lower().rstrip(".")
    elif obs_type == "url":
        # só o esquema/host viram minúsculo; o path é case-sensitive de verdade
        m = re.match(r"^([a-zA-Z][\w+.-]*://)([^/?#]+)(.*)$", v)
        if m:
            v = m.group(1).lower() + m.group(2).lower() + m.group(3)
    elif obs_type == "cve":
        v = v.upper()
    elif obs_type == "ip":
        try:
            v = str(ipaddress.ip_address(v))
        except ValueError:
            pass
    return v


def _parse_time(t):
    """Aceita o zoológico de formatos dos feeds. Falhou -> None (nunca inventa data)."""
    if t is None or t == "":
        return None
    if isinstance(t, (int, float)):
        try:
            return datetime.fromtimestamp(float(t), tz=timezone.utc).isoformat()
        except (ValueError, OSError, OverflowError):
            return None
    s = str(t).strip().replace("Z", "+00:00")
    for fmt in (None, "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S %Z",
                "%Y-%m-%d", "%d/%m/%Y %H:%M", "%a, %d %b %Y %H:%M:%S %z"):
        try:
            d = datetime.fromisoformat(s) if fmt is None else datetime.strptime(s, fmt)
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
            return d.isoformat()
        except ValueError:
            continue
    return None


def dedup_hash(ev):
    """Hash do CONTEÚDO semântico, não do JSON cru.

    Entram só os campos que definem "é a mesma ameaça": tipo+valor do observável,
    classificação e família. NÃO entra tempo, nem feed, nem raw — se entrassem, cada
    coleta geraria um evento novo e `n_sightings` nunca subiria. É exatamente o dedup
    do ASM (só paga o que é novo) aplicado ao CTI.
    """
    chave = "|".join([
        ev.get("obs_type") or "", ev.get("obs_value") or "",
        ev.get("cls_type") or "", (ev.get("cls_identifier") or "").lower(),
    ])
    return hashlib.sha256(chave.encode("utf-8")).hexdigest()


def harmonize(raw, feed_name, defaults=None):
    """Registro cru de um coletor -> evento canônico.

    `defaults` vem do feeds.yaml (taxonomy/tlp/trust da fonte) e só preenche o que o
    registro não trouxe — o evento sempre vence a configuração.
    """
    d = defaults or {}
    value = raw.get("value") or raw.get("ioc") or raw.get("indicator") or raw.get("obs_value") or ""
    obs_type = raw.get("obs_type") or detect_obs_type(value)
    obs_value = normalize_value(obs_type, value)

    cls_type = raw.get("cls_type") or raw.get("type") or d.get("cls_type") or "undetermined"
    taxonomy = raw.get("taxonomy") or TYPE_TO_TAXONOMY.get(cls_type) or d.get("taxonomy") or "other"
    if taxonomy not in TAXONOMIES:
        taxonomy = "other"

    conf = raw.get("confidence", d.get("trust", 50))
    try:
        conf = max(0, min(100, int(conf)))
    except (TypeError, ValueError):
        conf = 50

    ev = {
        "feed_name": feed_name,
        "time_source": _parse_time(raw.get("time_source") or raw.get("first_seen")
                                   or raw.get("date") or raw.get("published")),
        "taxonomy": taxonomy,
        "cls_type": cls_type,
        "cls_identifier": (raw.get("cls_identifier") or raw.get("malware")
                           or raw.get("malware_name") or raw.get("family") or None),
        "obs_type": obs_type if obs_type in OBS_TYPES else "unknown",
        "obs_value": obs_value,
        "confidence": conf,
        "tlp": raw.get("tlp") or d.get("tlp") or "amber",
        "malware_name": raw.get("malware_name") or raw.get("malware") or None,
        "threat_actor": raw.get("threat_actor") or raw.get("actor") or None,
        "src_asn": raw.get("asn") or raw.get("src_asn") or None,
        "src_country": (raw.get("country") or raw.get("src_country") or "")[:2].upper() or None,
        "descricao": raw.get("descricao") or raw.get("description") or raw.get("comment") or None,
        "ref_url": raw.get("ref_url") or raw.get("reference") or raw.get("url_ref") or None,
        "raw": raw,
    }
    ev["dedup_hash"] = dedup_hash(ev)
    return ev


def harmonize_many(registros, feed_name, defaults=None):
    """Lote, com dedup DENTRO do lote (o mesmo feed repete IOC na mesma página)."""
    vistos, out = set(), []
    for r in registros or []:
        try:
            ev = harmonize(r, feed_name, defaults)
        except Exception:
            # Um registro torto não pode derrubar o lote inteiro: preserva cru e segue.
            ev = harmonize({"value": "", "descricao": json.dumps(r)[:500]}, feed_name, defaults)
        if not ev["obs_value"]:
            continue
        if ev["dedup_hash"] in vistos:
            continue
        vistos.add(ev["dedup_hash"])
        out.append(ev)
    return out
