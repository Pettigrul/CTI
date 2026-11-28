"""Utilidades comuns da reconstrução: tempo, identidade de nó, base epistêmica e saneamento de valores de log."""
import hashlib
import json
import re
import unicodedata
from datetime import datetime, timezone

from .. import forma_estado, vocab
from ..evento import SENTINELAS, normalizar_valor

TIPOS_HOST = {"processo", "sessao", "arquivo", "chave-registro"}  # identidade só vale dentro do host
ORDEM_BASE = ["hipotese", "correlacao-temporal", "inferencia", "correlacao-entidade", "relacao-comprovada",
              "observado"]
ORDEM_CONF = ["nao-verificado", "provavel", "confirmado"]
LOGON_INTERATIVO = {"2", "7", "11"}


def causais():
    return set(vocab("ledger.relacoes_causais") or [])


def base_de(valor):
    return forma_estado(valor)[0] if valor else None


def mecanica(aresta):
    """Aresta que propaga rastreamento (R-T4): só `relacao-comprovada` com mecanismo."""
    return base_de(aresta.get("base")) == "relacao-comprovada" and bool(aresta.get("mecanismo"))


def teto(base):
    return (vocab("ledger.teto_confianca") or {}).get(base_de(base), "nao-verificado")


def epoch(ts):
    if ts in (None, ""):
        return None
    return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def sha8(*partes):
    return hashlib.sha256("\x1f".join(map(str, partes)).encode()).hexdigest()[:8]


def canon(obj, indent=None):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, indent=indent,
                      separators=None if indent else (",", ":"))


def sha256_texto(texto):
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def teto_valor():
    return int((vocab("motor.tetos") or {}).get("valor", 120))


def limpar(valor, n=None):
    """Valor de log como dado: sem caracteres de controle/formatação (Cc, Cf) e com teto de tamanho (NF-08)."""
    if valor is None:
        return None
    s = "".join(c if unicodedata.category(c) not in ("Cc", "Cf") else " " for c in str(valor))
    n = n or teto_valor()
    return s if len(s) <= n else s[: n - 1] + "…"


def basename(v):
    return re.split(r"[\\/]", str(v))[-1] if v else v


def host_de(ev):
    h = (ev.get("campos") or {}).get("host")
    return normalizar_valor("host", h) if h not in (None, "") else None


def valor_no(tipo, valor):
    if valor in (None, "", [], {}):
        return None
    s = str(valor).strip()
    if s.lower() in SENTINELAS:
        return None
    if tipo in ("host", "ip", "dominio", "usuario", "email", "hash"):
        return normalizar_valor(tipo, s)
    if tipo in ("processo", "sessao", "arquivo", "chave-registro", "url", "app", "conta-cloud"):
        return s.lower()
    return s


def id_no(tipo, valor, host=None):
    if tipo in TIPOS_HOST and host:
        return f"{tipo}:{host}:{valor}"
    return f"{tipo}:{valor}"


def mais_forte(bases):
    bs = [base_de(b) for b in bases if b]
    return max(bs, key=ORDEM_BASE.index) if bs else None


def refs_ordenadas(refs, maximo=50):
    return sorted({r for r in refs if r})[:maximo]
