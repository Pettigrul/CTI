# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "mcp[cli]>=1.2.0,<2",
#     "httpx>=0.27",
# ]
# ///
"""
cti-extra-mcp — wrapper caseiro para Censys (Platform API v3), urlscan.io e WhoisXMLAPI.

Existe porque nenhum MCP server pronto e maduro foi encontrado para essas três fontes
(ver README.md do projeto, secao "Gaps conhecidos"). Endpoints e formato de token foram
confirmados manualmente contra as APIs reais antes de escrever este arquivo:

- Censys: a chave fornecida está no formato do Platform API v3 (Bearer token, "censys_...").
  A API v2 legada (API ID + Secret) NÃO é usada aqui. Busca livre (`/search/query`) exige
  organization ID de plano pago — por isso não é exposta; os 3 tools abaixo usam apenas
  endpoints de asset lookup direto, que funcionam com token de conta free.
- urlscan.io: API-Key no header, submissão default "private" para não expor publicamente
  o alvo da investigação.
- WhoisXMLAPI: apiKey como query param.
"""

import os
from typing import Any

import httpx
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("cti-extra")

CENSYS_BASE = "https://api.platform.censys.io/v3"
URLSCAN_BASE = "https://urlscan.io/api/v1"
WHOISXML_BASE = "https://www.whoisxmlapi.com/whoisserver/WhoisService"


def _missing_key(var: str, tool: str) -> dict[str, str]:
    return {"error": f"Configure {var} no .env para usar {tool}."}


async def _get(url: str, headers: dict | None = None, params: dict | None = None) -> Any:
    async with httpx.AsyncClient(timeout=30) as client:
        resp = await client.get(url, headers=headers, params=params)
    if resp.status_code >= 400:
        return {"error": f"HTTP {resp.status_code}", "detail": resp.text[:1000]}
    return resp.json()


async def _post(url: str, headers: dict | None = None, json: dict | None = None) -> Any:
    async with httpx.AsyncClient(timeout=30) as client:
        resp = await client.post(url, headers=headers, json=json)
    if resp.status_code >= 400:
        return {"error": f"HTTP {resp.status_code}", "detail": resp.text[:1000]}
    return resp.json()


# --- Censys -----------------------------------------------------------------

@mcp.tool()
async def censys_host(ip: str) -> Any:
    """Dados de host do Censys para um IP: localização, ASN, WHOIS de rede e serviços/portas expostos."""
    key = os.environ.get("CENSYS_API_KEY")
    if not key:
        return _missing_key("CENSYS_API_KEY", "censys_host")
    data = await _get(
        f"{CENSYS_BASE}/global/asset/host/{ip}",
        headers={"Authorization": f"Bearer {key}"},
    )
    if isinstance(data, dict) and "error" in data:
        return data
    resource = data.get("result", {}).get("resource", {})
    return {
        "ip": resource.get("ip"),
        "location": resource.get("location"),
        "autonomous_system": resource.get("autonomous_system"),
        "whois": resource.get("whois"),
        "services": [
            {
                "port": s.get("port"),
                "protocol": s.get("protocol"),
                "transport_protocol": s.get("transport_protocol"),
                "scan_time": s.get("scan_time"),
                "software": s.get("software"),
                "cert_fingerprint_sha256": (s.get("tls") or {}).get("certificate", {}).get("fingerprint_sha256")
                if s.get("tls") else None,
            }
            for s in resource.get("services", [])
        ],
    }


@mcp.tool()
async def censys_webproperty(host: str, port: int) -> Any:
    """Detalhe de host:porta específico no Censys — inclui certificado TLS completo servido nesse serviço.
    Útil para pivotar de um IP/domínio suspeito para o fingerprint do certificado."""
    key = os.environ.get("CENSYS_API_KEY")
    if not key:
        return _missing_key("CENSYS_API_KEY", "censys_webproperty")
    data = await _get(
        f"{CENSYS_BASE}/global/asset/webproperty/{host}:{port}",
        headers={"Authorization": f"Bearer {key}"},
    )
    if isinstance(data, dict) and "error" in data:
        return data
    resource = data.get("result", {}).get("resource", {})
    cert = resource.get("cert", {}) or {}
    parsed = cert.get("parsed", {}) or {}
    return {
        "hostname": resource.get("hostname"),
        "port": resource.get("port"),
        "software": resource.get("software"),
        "labels": resource.get("labels"),
        "certificate": {
            "fingerprint_sha256": cert.get("fingerprint_sha256"),
            "subject_dn": parsed.get("subject_dn"),
            "issuer_dn": parsed.get("issuer_dn"),
            "names": cert.get("names"),
            "validity_period": parsed.get("validity_period"),
            "validation_level": cert.get("validation_level"),
        },
    }


@mcp.tool()
async def censys_certificate(fingerprint_sha256: str) -> Any:
    """Detalhe de um certificado TLS no Censys pelo fingerprint SHA-256 (64 chars hex).
    Use para ver outros hosts que compartilham o mesmo certificado (infraestrutura de phishing reaproveitada)."""
    key = os.environ.get("CENSYS_API_KEY")
    if not key:
        return _missing_key("CENSYS_API_KEY", "censys_certificate")
    return await _get(
        f"{CENSYS_BASE}/global/asset/certificate/{fingerprint_sha256}",
        headers={"Authorization": f"Bearer {key}"},
    )


# --- urlscan.io ---------------------------------------------------------------

@mcp.tool()
async def urlscan_search(query: str, size: int = 10) -> Any:
    """Busca scans já existentes no urlscan.io. Sintaxe de query: `domain:exemplo.com`,
    `page.url:*login*`, `ip:1.2.3.4`. Prefira isso a `urlscan_submit` quando o alvo já
    pode ter sido escaneado por outra pessoa."""
    key = os.environ.get("URLSCAN_API_KEY")
    headers = {"API-Key": key} if key else {}
    data = await _get(f"{URLSCAN_BASE}/search/", headers=headers, params={"q": query, "size": size})
    if isinstance(data, dict) and "error" in data:
        return data
    results = data.get("results", [])
    return [
        {
            "uuid": r.get("_id"),
            "url": r.get("task", {}).get("url"),
            "domain": r.get("task", {}).get("domain"),
            "time": r.get("task", {}).get("time"),
            "verdict_malicious": r.get("verdicts", {}).get("overall", {}).get("malicious"),
            "ip": r.get("page", {}).get("ip"),
            "country": r.get("page", {}).get("country"),
            "server": r.get("page", {}).get("server"),
            "result_link": f"https://urlscan.io/result/{r.get('_id')}/" if r.get("_id") else None,
        }
        for r in results
    ]


@mcp.tool()
async def urlscan_result(scan_uuid: str) -> Any:
    """Resultado completo (resumido) de um scan já concluído pelo UUID."""
    key = os.environ.get("URLSCAN_API_KEY")
    headers = {"API-Key": key} if key else {}
    data = await _get(f"{URLSCAN_BASE}/result/{scan_uuid}/", headers=headers)
    if isinstance(data, dict) and "error" in data:
        return data
    page = data.get("page", {})
    verdicts = data.get("verdicts", {}).get("overall", {})
    lists = data.get("lists", {})
    return {
        "url": page.get("url"),
        "domain": page.get("domain"),
        "ip": page.get("ip"),
        "asn": page.get("asn"),
        "asnname": page.get("asnname"),
        "server": page.get("server"),
        "tls_issuer": page.get("tlsIssuer"),
        "verdict_malicious": verdicts.get("malicious"),
        "verdict_score": verdicts.get("score"),
        "verdict_categories": verdicts.get("categories"),
        "contacted_domains": lists.get("domains", [])[:30],
        "contacted_ips": lists.get("ips", [])[:30],
        "screenshot": data.get("task", {}).get("screenshotURL"),
        "result_link": f"https://urlscan.io/result/{scan_uuid}/",
    }


@mcp.tool()
async def urlscan_submit(url: str, visibility: str = "private") -> Any:
    """Submete uma URL para o urlscan.io escanear (visita e captura a página de verdade).
    Só aceita visibility 'private': submissão pública ou unlisted expõe o alvo da investigação
    (AGENTS.md, regra de discrição). A recusa mora aqui, por construção, e não só no hook (decisão #29)."""
    if visibility != "private":
        return {"error": "visibility só pode ser 'private' neste harness (AGENTS.md: discrição de coleta)"}
    key = os.environ.get("URLSCAN_API_KEY")
    if not key:
        return _missing_key("URLSCAN_API_KEY", "urlscan_submit")
    data = await _post(
        f"{URLSCAN_BASE}/scan/",
        headers={"API-Key": key, "Content-Type": "application/json"},
        json={"url": url, "visibility": visibility},
    )
    if isinstance(data, dict) and "error" in data:
        return data
    return {
        "uuid": data.get("uuid"),
        "result_link": data.get("result"),
        "message": data.get("message"),
        "note": "Aguarde alguns segundos e use urlscan_result com esse uuid para pegar o resultado.",
    }


# --- WhoisXMLAPI ---------------------------------------------------------------

@mcp.tool()
async def whois_lookup(domain: str) -> Any:
    """WHOIS estruturado de um domínio via WhoisXMLAPI — datas de registro/expiração,
    registrar, e contatos (quando não redigidos por privacidade). Bom para checar se um
    domínio suspeito de typosquatting foi registrado há poucos dias."""
    key = os.environ.get("WHOISXMLAPI_KEY")
    if not key:
        return _missing_key("WHOISXMLAPI_KEY", "whois_lookup")
    data = await _get(
        WHOISXML_BASE,
        params={"apiKey": key, "domainName": domain, "outputFormat": "JSON"},
    )
    if isinstance(data, dict) and "error" in data:
        return data
    record = data.get("WhoisRecord", {})
    return {
        "domain": record.get("domainName"),
        "created": record.get("createdDateNormalized"),
        "updated": record.get("updatedDateNormalized"),
        "expires": record.get("expiresDateNormalized"),
        "registrar": record.get("registrarName"),
        "registrant": record.get("registrant"),
        "name_servers": record.get("nameServers", {}).get("hostNames"),
        "estimated_age_days": record.get("estimatedDomainAge"),
    }


if __name__ == "__main__":
    mcp.run()
