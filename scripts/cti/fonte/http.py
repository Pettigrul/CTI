"""Cliente HTTP só de leitura com allowlist explícita (restrição permanente N0: SIEM só leitura).

Cada adaptador declara a lista fechada de (método, caminho) que pode chamar. Qualquer outro par é recusado
**antes** de abrir conexão, com `EscritaRecusada`. Não existe parâmetro que desligue a checagem.

- Os cabeçalhos de autenticação nunca entram no bruto: `Troca.para_bruto()` guarda só método, caminho,
  parâmetros, corpo, status, corpo da resposta e os cabeçalhos de cota da allowlist `CABECALHOS_BRUTO`.
- `http://` só é aceito para 127.0.0.1/localhost (mock de teste); fora disso, só `https://`.
"""
import json
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request

CABECALHOS_BRUTO = ("content-type", "retry-after", "x-ratelimit-limit", "x-ratelimit-period", "x-ratelimit-remaining",
                    "x-ratelimit-reset", "x-ratelimit-name")
HOSTS_LOCAIS = ("127.0.0.1", "localhost", "::1")


class EscritaRecusada(PermissionError):
    """N0: endpoint fora da allowlist de leitura. Nunca vira lacuna: é erro de programa ou tentativa de escrita."""


class Troca:
    """Uma requisição e sua resposta, na forma que entra no bruto."""

    def __init__(self, metodo, caminho, params=None, corpo=None):
        self.metodo, self.caminho, self.params, self.corpo = metodo, caminho, params or {}, corpo
        self.status, self.cabecalhos, self.resposta, self.erro, self.tempo_s = None, {}, b"", None, 0.0

    def json(self):
        try:
            return json.loads(self.resposta.decode("utf-8") or "null")
        except (ValueError, UnicodeDecodeError):
            return None

    def cota(self):
        c = {k: v for k, v in self.cabecalhos.items() if k.startswith("x-ratelimit") or k == "retry-after"}
        return c or None

    def para_bruto(self):
        return {"metodo": self.metodo, "caminho": self.caminho, "params": self.params, "corpo": self.corpo,
                "status": self.status, "cabecalhos": self.cabecalhos, "erro": self.erro,
                "resposta": self.resposta.decode("utf-8", "replace")}


class Cliente:
    def __init__(self, base_url, allowlist, cabecalhos=None, timeout=60):
        """allowlist: [(METODO, regex do caminho)], casada por inteiro contra o caminho sem query string."""
        u = urllib.parse.urlparse(base_url)
        if u.scheme not in ("https", "http") or not u.hostname:
            raise ValueError(f"base_url inválida: {base_url!r}")
        if u.scheme == "http" and u.hostname not in HOSTS_LOCAIS:
            raise ValueError("http sem TLS só para 127.0.0.1/localhost (mock); use https")
        self.base = base_url.rstrip("/")
        self.allowlist = [(m.upper(), re.compile(rx)) for m, rx in allowlist]
        self._cabecalhos = cabecalhos or (lambda: {})
        self.timeout = timeout
        self.trocas = []

    def permitido(self, metodo, caminho):
        caminho = caminho.split("?", 1)[0]
        return any(m == metodo.upper() and rx.fullmatch(caminho) for m, rx in self.allowlist)

    def requisitar(self, metodo, caminho, params=None, corpo=None):
        metodo = metodo.upper()
        if not self.permitido(metodo, caminho):
            raise EscritaRecusada(f"N0: {metodo} {caminho} fora da allowlist de leitura deste adaptador")
        t = Troca(metodo, caminho, params, corpo)
        url = self.base + caminho
        if params:
            url += "?" + urllib.parse.urlencode(params, doseq=True)
        dados = json.dumps(corpo).encode() if corpo is not None else None
        cab = {"Accept": "application/json", **({"Content-Type": "application/json"} if dados else {}),
               **self._cabecalhos()}
        req = urllib.request.Request(url, data=dados, method=metodo, headers=cab)
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                t.status, t.resposta = r.status, r.read()
                t.cabecalhos = _filtrar(r.headers)
        except urllib.error.HTTPError as e:
            t.status, t.resposta = e.code, e.read() or b""
            t.cabecalhos = _filtrar(e.headers or {})
        except (socket.timeout, TimeoutError):
            t.erro = "timeout"
        except urllib.error.URLError as e:
            t.erro = "timeout" if isinstance(e.reason, (socket.timeout, TimeoutError)) else f"rede: {e.reason}"
        t.tempo_s = round(time.monotonic() - t0, 3)
        self.trocas.append(t)
        return t


def _filtrar(cabecalhos):
    return {k.lower(): v for k, v in dict(cabecalhos).items() if k.lower() in CABECALHOS_BRUTO}


def classificar(t):
    """Estado de uma troca: ok, cota, sem-permissao, timeout, sintaxe, sem-credencial, erro."""
    if t.erro == "timeout":
        return "timeout"
    if t.erro:
        return "erro"
    if t.status == 429:
        return "cota"
    if t.status == 401:
        return "sem-credencial"
    if t.status == 403:
        return "sem-permissao"
    if t.status in (400, 422):
        return "sintaxe"
    if t.status in (408, 504):
        return "timeout"
    if t.status and 200 <= t.status < 300:
        return "ok"
    return "erro"


def mensagem_erro(t):
    """Extrai a mensagem do corpo de erro (Google: error.message; Datadog: errors[])."""
    j = t.json()
    if isinstance(j, dict):
        if isinstance(j.get("error"), dict):
            return str(j["error"].get("message") or j["error"].get("status"))[:300]
        if j.get("errors"):
            return "; ".join(map(str, j["errors"]))[:300]
    return (t.erro or t.resposta.decode("utf-8", "replace"))[:300]
