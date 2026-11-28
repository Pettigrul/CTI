"""Servidores mock locais (127.0.0.1, porta efêmera) que imitam as respostas documentadas do Google SecOps
(udmSearch, validateQuery, logTypes) e do Datadog (Logs Search v2 com cursor, Logs Aggregate, índices).

Nenhuma rede externa: o servidor escuta só em 127.0.0.1 e registra cada requisição (método, caminho, query, corpo
e se veio cabeçalho de autenticação) para os testes conferirem que nada de escrita chegou ao "SIEM".
"""
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

FIX = Path(__file__).resolve().parent
INST = "/v1alpha/projects/p/locations/us/instances/i"
RATE = {"X-RateLimit-Limit": "300", "X-RateLimit-Period": "3600", "X-RateLimit-Remaining": "299",
        "X-RateLimit-Reset": "1800", "X-RateLimit-Name": "logs_query"}


def carregar(nome):
    return json.loads((FIX / nome).read_text())


class Servidor:
    """with Servidor(roteador) as s: s.url ... s.requisicoes"""

    def __init__(self, roteador):
        self.roteador = roteador
        self.requisicoes = []
        dono = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _tratar(self):
                u = urllib.parse.urlparse(self.path)
                n = int(self.headers.get("Content-Length") or 0)
                corpo = json.loads(self.rfile.read(n) or b"null") if n else None
                req = {"metodo": self.command, "caminho": u.path, "query": dict(urllib.parse.parse_qsl(u.query)),
                       "corpo": corpo, "auth": {k.lower(): bool(v) for k, v in self.headers.items()
                                                if k.lower() in ("authorization", "dd-api-key", "dd-application-key")},
                       "cabecalhos": {k.lower(): v for k, v in self.headers.items()}}
                dono.requisicoes.append(req)
                status, cab, resp = dono.roteador(req)
                dados = json.dumps(resp).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(dados)))
                for k, v in (cab or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(dados)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _tratar

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def __enter__(self):
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()


# ---------------------------------------------------------------- SecOps

def secops(cenario="ok", total=3):
    """cenario: ok | truncado | cota | cota-busca | sem-permissao | viewer (logTypes 403)."""
    eventos = carregar("secops_udmsearch.json")["events"]

    def rota(req):
        if not req["auth"].get("authorization"):
            return 401, None, {"error": {"code": 401, "status": "UNAUTHENTICATED", "message": "no token"}}
        q = req["query"].get("query", "") or req["query"].get("rawQuery", "")
        if req["metodo"] != "GET":
            return 405, None, {"error": {"code": 405, "message": "método não suportado no mock"}}
        if req["caminho"] == INST + ":validateQuery":
            return 200, None, carregar("secops_validate_erro.json" if "SINTAXE_RUIM" in q else "secops_validate_ok.json")
        if req["caminho"] == INST + "/logTypes":
            if cenario == "viewer":
                return 403, None, carregar("secops_erro_403_logtypes.json")
            return 200, None, {"logTypes": [{"name": INST[8:] + "/logTypes/WINDOWS_SYSMON",
                                             "lastIngestedTime": "2026-11-20T23:59:00Z"}]}
        if req["caminho"] == INST:
            return 200, None, {"name": INST[9:], "entitlement": {"packageTier": "LEVEL_TWO",
                                                                 "dataRetentionDuration": "31536000s"}}
        if req["caminho"] != INST + ":udmSearch":
            return 404, None, {"error": {"code": 404, "message": "not found"}}
        if "SINTAXE_RUIM" in q:
            return 400, None, carregar("secops_erro_400.json")
        if cenario == "sem-permissao":
            return 403, None, carregar("secops_erro_403.json")
        stats = "outcome:" in q
        if cenario == "cota" or (cenario == "cota-busca" and not stats):
            return 429, {"Retry-After": "60"}, carregar("secops_erro_429.json")
        if stats and "count(metadata.id)" in q and "match:" not in q:
            return 200, None, {"stats": {"results": [{"column": "n", "values": [{"value": {"int64Val": str(total)}}]}]}}
        if stats:
            return 200, None, carregar("secops_stats_agrupado.json")
        lim = int(req["query"].get("limit", 10000))
        evs = (eventos * 10)[:total]
        return 200, None, {"events": evs[:lim], "moreDataAvailable": len(evs) > lim}

    return rota


# ---------------------------------------------------------------- Datadog

def datadog(cenario="ok", n=None, cota_na_pagina=None):
    """cenario: ok | sem-permissao | cota | timeout. `n` replica os logs do fixture até n itens."""
    base = carregar("datadog_logs.json")
    logs = base if n is None else [dict(base[i % len(base)], id=f"AQ-{i:05d}") for i in range(n)]
    estado = {"paginas": 0}

    def rota(req):
        if not (req["auth"].get("dd-api-key") and req["auth"].get("dd-application-key")):
            return 403, RATE, carregar("datadog_erro_403.json")
        if cenario == "sem-permissao":
            return 403, RATE, carregar("datadog_erro_403.json")
        if req["metodo"] == "GET" and req["caminho"] == "/api/v1/logs/config/indexes":
            return 200, RATE, carregar("datadog_indexes.json")
        if req["metodo"] != "POST" or req["caminho"] not in ("/api/v2/logs/events/search",
                                                             "/api/v2/logs/analytics/aggregate"):
            return 404, RATE, {"errors": ["not found"]}
        filtro = (req["corpo"] or {}).get("filter") or {}
        if "SINTAXE_RUIM" in filtro.get("query", ""):
            return 400, RATE, carregar("datadog_erro_400.json")
        if cenario == "cota":
            return 429, {**RATE, "X-RateLimit-Remaining": "0"}, carregar("datadog_erro_429.json")
        if req["caminho"].endswith("/aggregate"):
            corpo = req["corpo"]
            if cenario == "timeout":
                return 200, RATE, {"data": {"buckets": []}, "meta": {"status": "timeout", "elapsed": 30000}}
            if corpo.get("group_by"):
                g = corpo["group_by"][0]
                cont = {}
                for lg in logs:
                    ip = lg["attributes"]["attributes"].get("network", {}).get("client", {}).get("ip", "sem_ip")
                    cont[ip] = cont.get(ip, 0) + 1
                bks = [{"by": {g["facet"]: k}, "computes": {"c0": v}} for k, v in sorted(cont.items())]
                return 200, RATE, {"data": {"buckets": bks[:int(g.get("limit", 10))]}, "meta": {"status": "done"}}
            return 200, RATE, {"data": {"buckets": [{"by": {}, "computes": {"c0": len(logs)}}]},
                               "meta": {"status": "done", "elapsed": 12}}
        estado["paginas"] += 1
        if cota_na_pagina and estado["paginas"] >= cota_na_pagina:
            return 429, {**RATE, "X-RateLimit-Remaining": "0"}, carregar("datadog_erro_429.json")
        pagina = (req["corpo"] or {}).get("page") or {}
        ini = int(pagina.get("cursor") or 0)
        lim = min(int(pagina.get("limit", 10)), 1000)
        fatia = logs[ini:ini + lim]
        prox = ini + lim
        meta = {"elapsed": 5, "request_id": "req-1", "status": "done"}
        if prox < len(logs):
            meta["page"] = {"after": str(prox)}
        return 200, RATE, {"data": fatia, "meta": meta,
                           "links": {"next": "https://api.datadoghq.com/api/v2/logs/events?page[cursor]=x"}
                           if prox < len(logs) else {}}

    return rota
