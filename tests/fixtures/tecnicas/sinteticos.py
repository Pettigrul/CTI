"""Gerador de eventos normalizados sintéticos para os testes de técnicas (cti/evento.py).

Só dados fictícios: usuários inventados, IPs de documentação (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) e
domínios `.example`. Determinístico: o `ev_ref` vem de um contador e do conteúdo.
"""
import hashlib
import json
from datetime import datetime, timezone

T0 = datetime(2026, 1, 5, tzinfo=timezone.utc).timestamp()  # segunda-feira, 00:00 UTC
H = 3600
D = 86400

ENTIDADES = {"host": ("host", "observador"), "usuario": ("usuario", "principal"), "usuario.alvo": ("usuario", "alvo"),
             "src_ip": ("ip", "origem"), "dst_ip": ("ip", "destino"), "dominio": ("dominio", "destino"),
             "processo.nome": ("processo", "principal"), "processo.hash": ("hash", "principal"),
             "url": ("url", "destino")}


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class Gerador:
    def __init__(self):
        self.n = 0

    def ev(self, t, fonte="sysmon", classe="outro", acao=None, resultado=None, **campos):
        """Evento normalizado. Campos com ponto vão como `processo__nome` → `processo.nome`."""
        campos = {k.replace("__", "."): v for k, v in campos.items()}
        self.n += 1
        sha = hashlib.sha256(json.dumps([t, fonte, campos], sort_keys=True, default=str).encode()).hexdigest()
        ents = []
        for c, v in sorted(campos.items()):
            if c in ENTIDADES and v is not None:
                tipo, papel = ENTIDADES[c]
                ents.append({"tipo": tipo, "papel": papel, "valor": str(v).lower()})
        return {"ev_ref": f"{fonte}:{sha[:8]}:{self.n}", "ts": iso(t), "fonte": fonte, "classe": classe,
                "acao": acao, "resultado": resultado, "campos": campos, "entidades": ents, "nativo": {}}


class Rng:
    """LCG determinístico (independe da versão do `random` do Python)."""

    def __init__(self, semente=7):
        self.s = semente

    def u(self):
        self.s = (1103515245 * self.s + 12345) % (2 ** 31)
        return self.s / 2 ** 31

    def inteiro(self, a, b):
        return a + int(self.u() * (b - a + 1))

    def expo(self, media):
        import math
        return -media * math.log(1 - self.u() * 0.999999)


CHAVES_SAIDA = {"itens", "n_total", "denominador", "aprendizado", "corte", "podados", "observacao", "notas"}


def contrato(saida):
    """Confere o contrato de saída comum (ADR 0011 §9) e devolve a saída."""
    assert CHAVES_SAIDA <= set(saida), CHAVES_SAIDA - set(saida)
    assert isinstance(saida["itens"], list) and isinstance(saida["n_total"], int)
    assert saida["observacao"] in ("observado", "nao-observado")
    assert isinstance(saida["podados"], dict) and isinstance(saida["notas"], list)
    for it in saida["itens"]:
        assert "chave" in it and "ev_refs" in it, it
    json.dumps(saida, sort_keys=True)  # serializável
    return saida
