"""Contrato de fonte de telemetria (ADR 0003; spec §6 "Fonte de telemetria"; RF-10, RF-11).

    from cti import fonte
    f = fonte.obter("datadog")                       # credencial só do ambiente
    f.descrever()                                    # manifesto em camadas (estático, ou api=True)
    f.validar("@evt.outcome:failure", )              # sintaxe, escopo e janela, sem rede
    f.executar(consulta, caso_dir, "P-0003", janela="2026-11-20T00:00:00Z/2026-11-21T00:00:00Z")

Adaptadores: `arquivo` (logs exportados, parse pelo motor), `mock` (SIEM simulado com perfis de ambiente),
`secops` (Chronicle API) e `datadog` (Logs API v2). A forma comum `{"filtro": …}` vale em todos: `arquivo` e `mock`
a avaliam localmente; `secops` e `datadog` a traduzem para a consulta nativa (`traducao.py`), que aparece em
`consulta_efetiva`. Todos só leem: não existe método de escrita, e o cliente HTTP recusa (N0) qualquer endpoint fora
da allowlist.
"""
from .base import ConsultaInvalida, Fonte, normalizar_consulta, normalizar_janela
from .http import EscritaRecusada


def _registro():
    from .arquivo import FonteArquivo
    from .datadog import FonteDatadog
    from .mock import FonteMock
    from .secops import FonteSecOps
    return {"arquivo": FonteArquivo, "mock": FonteMock, "secops": FonteSecOps, "datadog": FonteDatadog}


def adaptadores():
    return sorted(_registro())


def obter(nome, **config):
    reg = _registro()
    if nome not in reg:
        raise KeyError(f"adaptador desconhecido: {nome} (disponíveis: {', '.join(sorted(reg))})")
    return reg[nome](**config)


__all__ = ["ConsultaInvalida", "EscritaRecusada", "Fonte", "adaptadores", "normalizar_consulta",
           "normalizar_janela", "obter"]
