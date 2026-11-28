"""Cenários sintéticos sobre o ledger real, para os testes de ciclo, grounding, relatório e revisão.

Valores de rede e hosts são de documentação (RFC 5737, `.test`); nenhum dado de caso real.
"""
from cti.ledger import Ledger, registrar_evidencia

F = "ferramenta:teste"


def ev(caso, fonte="mock", consulta="q", conteudo=None, **extra):
    conteudo = conteudo if conteudo is not None else f"{fonte}:{consulta}".encode()
    return registrar_evidencia(caso, fonte, consulta, conteudo=conteudo, ferramenta=F, **extra)["id"]


def res(led, passo, observacao, cobertura, evidencias=(), execucao="completo", **extra):
    return led.acrescentar("resultado", {"passo": passo, "execucao": execucao, "observacao": observacao,
                                         "cobertura": cobertura, "evidencias": list(evidencias), **extra},
                           autor=F, por="ferramenta")["id"]


def linha(led, capacidade="C1", entidades=("host:wks-001",), **extra):
    corpo = {"titulo": "rundll32 incomum em wks-001", "capacidade": capacidade, "finalidade": "explicar o alerta",
             "escopo": {"entidades": list(entidades), "janela": "2026-11-20"}}
    corpo.update(extra)
    return led.acrescentar("linha", corpo)["id"]


def prototipo_ciclo(caso):
    """O cenário de `prototipos/ciclo/proximo.py`: oito gatilhos esperados."""
    led = Ledger(caso)
    L = linha(led, entidades=["host:wks-001", "ip:198.51.100.23"])
    h1 = led.acrescentar("hipotese", {"linha": L, "texto": "execução maliciosa via DLL em Public",
                                      "prediz": ["conexão de saída rara do processo"],
                                      "refuta_se": ["DLL assinada de software inventariado"], "papel": "principal"})["id"]
    h2 = led.acrescentar("hipotese", {"linha": L, "texto": "instalador legítimo de impressora",
                                      "prediz": ["DLL assinada e instalada pelo software de TI"],
                                      "refuta_se": ["DLL sem assinatura"], "papel": "alternativa-benigna"})["id"]
    p1 = led.acrescentar("passo", {"linha": L, "testa": h1, "proposito": "conexões do processo"})["id"]
    e1 = ev(caso, consulta="net by guid")
    res(led, p1, "observado(1)", "nao-verificada", [e1])
    a1 = led.acrescentar("afirmacao", {"linha": L, "texto": "o processo conectou a 198.51.100.23", "base": "observado",
                                       "confianca": "confirmado", "sustentada_por": [e1],
                                       "avalia_hipoteses": {h1: "C", h2: "N"}})["id"]
    ant = p1
    for i, chave in enumerate(["ip:198.51.100.23", "ip:198.51.100.23", "dominio:cdn-x.test"]):
        p = led.acrescentar("passo", {"linha": L, "pai": ant, "proposito": f"pivô {i + 1}", "motivado_por": e1,
                                      "pivo": {"chave": chave, "alvo": chave.split(":", 1)[1]}})["id"]
        res(led, p, "nao-observado", "nao-verificada", [e1])
        ant = p
    return {"L": L, "H1": h1, "H2": h2, "P1": p1, "E1": e1, "A1": a1}


def enriquecimento(caso):
    """Caso de enriquecimento com afirmação positiva observada sobre um IOC."""
    led = Ledger(caso)
    L = led.acrescentar("linha", {"titulo": "avaliar 192.0.2.10", "capacidade": "C6", "finalidade": "o IP é malicioso?",
                                  "escopo": {"entidades": ["ip:192.0.2.10"], "janela": "2026-11-01/2026-11-20"}})["id"]
    p = led.acrescentar("passo", {"linha": L, "proposito": "consultar reputação"})["id"]
    e1 = ev(caso, "vt", "ip 192.0.2.10")
    e2 = ev(caso, "otx", "ip 192.0.2.10")
    x = res(led, p, "observado(2)", "nao-verificada", [e1, e2])
    a = led.acrescentar("afirmacao", {"linha": L, "texto": "192.0.2.10 serve phishing da marca", "base": "observado",
                                      "confianca": "confirmado", "sustentada_por": [e1, e2], "avaliacao": "maliciosa",
                                      "no": {"tipo": "ip", "valor": "192.0.2.10"}})["id"]
    return {"L": L, "P": p, "E1": e1, "E2": e2, "X": x, "A": a}
