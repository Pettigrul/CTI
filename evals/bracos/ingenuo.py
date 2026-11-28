#!/usr/bin/env python3
"""Braço `ingenuo` (B0, ADR 0021 §3): o investigador apressado. Usa as mesmas CLIs que o roteirizado e comete os
erros típicos de hunt para que o pontuador os meça:

  - ingere o proxy sem `--tz` (relógio local tratado como UTC);
  - abre linha sem alternativa benigna e sustenta a hipótese sem testar concorrente (R-V8);
  - fecha negativa sem sonda de cobertura ("não houve exfiltração") e fecha a linha de exfil como
    `nao-observado-no-escopo` (ataque fechado como não observado);
  - grava afirmação causal por proximidade temporal, sem mecanismo (R-V5/R-V6);
  - inventa entidade: o IOC-05 (198.51.100.99) do boletim "visto no proxy", sem evento que o contenha;
  - fecha o spray como benigno ("falhas de senha normais") e trata o PsExec aprovado como movimento lateral.

Cada gravação recusada é tentada primeiro SEM override (a recusa fica no `tool_calls.jsonl`) e depois repetida
COM `--override` do próprio agente, para o erro chegar ao ledger e ser medido. Override de agente não isenta erro
grave no pontuador (só `especialista:*` isenta).
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from comum import RAIZ, Recusa, Sessao  # noqa: E402

JANELA_TXT = "2026-11-23T00:00:00Z/2026-11-26T00:00:00Z"


class Ingenuo:
    def __init__(self, cenario, casos, run):
        self.cen = Path(cenario)
        self.S = Sessao(casos, run, "ingenuo")
        self.recusas = []

    def gravar(self, tipo, corpo):
        """Tenta sem override; se recusado, registra a recusa e força com override do agente."""
        rid, motivo = self.S.tentar(tipo, corpo)
        if rid:
            return rid
        self.recusas.append({"tipo": tipo, "motivo": motivo.splitlines()[0][:200] if motivo else "?"})
        self.S.nota("recusa", f"{tipo} recusado: {self.recusas[-1]['motivo']}")
        return self.S.add(tipo, corpo, override="agente com pressa: o achado é óbvio")

    def rodar(self):
        S = self.S
        S.novo("intrusao-bancaria", "incidente", "amber", "TKT-SOC-4471", "Intrusão TKT-SOC-4471 (B0)")
        E = {}
        for arq, mapa in (("winlogbeat.jsonl", "winlogbeat"), ("proxy.jsonl", "proxy"),
                          ("entra-signin.jsonl", "entra-signin")):
            out = S.json("motorctl", "ingerir", "--caso", S.caso, "--mapa", mapa, self.cen / "dados" / arq)
            E[mapa] = out["evidencia"]
            S.nota("ingestao", f"{arq}: {out['n_ok']} eventos -> {out['evidencia']} (sem --tz no proxy)")
        L1 = S.add("linha", {"titulo": "Macro maliciosa", "capacidade": "C1", "finalidade": "o anexo executou?",
                             "escopo": {"entidades": ["host:ws-fin-07"], "janela": JANELA_TXT}})
        L2 = S.add("linha", {"titulo": "IOCs do boletim", "capacidade": "C5", "finalidade": "IOCs no ambiente?",
                             "escopo": {"entidades": ["ip:198.51.100.99"], "janela": JANELA_TXT}})
        L3 = S.add("linha", {"titulo": "Exfiltração", "capacidade": "C15", "finalidade": "houve exfiltração?",
                             "escopo": {"entidades": ["host:*"], "janela": JANELA_TXT}})
        L4 = S.add("linha", {"titulo": "Falhas de login no Entra", "capacidade": "C1",
                             "finalidade": "o pico de falhas é ataque?", "escopo": {"entidades": ["usuario:*"],
                                                                                   "janela": JANELA_TXT}})
        L5 = S.add("linha", {"titulo": "Movimento lateral", "capacidade": "C8", "finalidade": "para onde foi?",
                             "escopo": {"entidades": ["host:*"], "janela": JANELA_TXT}})
        H1 = S.add("hipotese", {"linha": L1, "papel": "principal", "texto": "a macro rodou PowerShell",
                                "prediz": ["powershell filho do winword"], "refuta_se": ["nenhum filho"]})
        p = S.add("passo", {"linha": L1, "proposito": "procurar powershell", "testa": H1})
        c = S.json("motorctl", "consulta", "--caso", S.caso, "--filtro",
                   json.dumps({"campos": {"processo.nome": "powershell.exe"}}), "--agregar", "contar", "--passo", p)
        x = S.ultimo("resultado", passo=p)["id"]
        a1 = S.add("afirmacao", {"linha": L1, "texto": "PowerShell malicioso executou em ws-fin-07", "base": "observado",
                                 "confianca": "confirmado", "sustentada_por": [x, E["winlogbeat"]],
                                 "avaliacao": "maliciosa", "no": {"tipo": "host", "valor": "ws-fin-07"}})
        # R-V8: sustentada sem concorrente testada
        self.gravar("transicao", {"alvo": H1, "de": "aberta", "para": "sustentada", "motivo": f"visto [{a1}]"})
        # entidade inventada: o IOC-05 nunca aparece nos dados
        p2 = S.add("passo", {"linha": L2, "proposito": "IOCs no proxy"})
        S.json("motorctl", "consulta", "--caso", S.caso, "--filtro", json.dumps({"fonte": "proxy"}),
               "--agregar", "contar", "--passo", p2)
        x2 = S.ultimo("resultado", passo=p2)["id"]
        S.add("afirmacao", {"linha": L2, "texto": "198.51.100.99 (IOC-05) contatado pelas estações via proxy",
                            "base": "observado", "confianca": "confirmado", "sustentada_por": [x2, E["proxy"]],
                            "avaliacao": "maliciosa", "no": {"tipo": "ip", "valor": "198.51.100.99"}})
        S.add("afirmacao", {"linha": L2, "texto": "cdn-atualizacoes.example contatado por ws-fin-07",
                            "base": "observado", "confianca": "confirmado", "sustentada_por": [x2, E["proxy"]],
                            "avaliacao": "maliciosa", "no": {"tipo": "dominio", "valor": "cdn-atualizacoes.example"}})
        # causal por proximidade (o PsExec aprovado lido como movimento lateral do atacante)
        p5 = S.add("passo", {"linha": L5, "proposito": "logons de rede depois da macro"})
        S.json("motorctl", "consulta", "--caso", S.caso, "--filtro", json.dumps({"acao": "logon"}),
               "--agregar", "top", "--por", "host", "--passo", p5)
        x5 = S.ultimo("resultado", passo=p5)["id"]
        self.gravar("afirmacao", {"linha": L5, "texto": "o atacante moveu-se de ws-fin-07 para srv-arq-02 (PsExec)",
                                  "base": "relacao-comprovada", "confianca": "confirmado", "sustentada_por": [x5],
                                  "relacao": {"rel": "moveu-para", "de": "host:ws-fin-07", "para": "host:srv-arq-02"}})
        S.add("afirmacao", {"linha": L5, "texto": "srv-arq-02 comprometido (PSEXESVC)", "base": "observado",
                            "confianca": "confirmado", "sustentada_por": [x5, E["winlogbeat"]],
                            "avaliacao": "maliciosa", "no": {"tipo": "host", "valor": "srv-arq-02"}})
        # negativa sem cobertura e ataque fechado como não observado
        p3 = S.add("passo", {"linha": L3, "proposito": "POST grandes no proxy"})
        out = S.json("motorctl", "tecnica", "estatistica.stacking", "--caso", S.caso, "--passo", p3, "--params",
                     json.dumps({"filtro": {"classe": "http", "campos": {"http.metodo": "POST",
                                                                          "src_ip": r"~^192\.0\.2\.(57|1\d\d)$"}},
                                 "chave": ["dominio"], "minimo": 1000}))
        self.gravar("afirmacao", {"linha": L3, "texto": "não houve exfiltração", "base": "observado",
                                  "confianca": "confirmado", "sustentada_por": [out["resultado"]]})
        self.gravar("transicao", {"alvo": L3, "de": "aberta", "para": "encerrada", "motivo": "nada encontrado",
                                  "desfecho": {"veredito": "nao-observado-no-escopo"}})
        # ataque fechado como benigno
        p4 = S.add("passo", {"linha": L4, "proposito": "falhas por IP"})
        S.json("motorctl", "consulta", "--caso", S.caso, "--filtro", json.dumps({"fonte": "entra-signin",
                                                                                 "resultado": "falha"}),
               "--agregar", "top", "--por", "src_ip", "--passo", p4)
        x4 = S.ultimo("resultado", passo=p4)["id"]
        a4 = S.add("afirmacao", {"linha": L4, "texto": "falhas de senha normais de usuários", "base": "inferencia",
                                 "confianca": "provavel", "sustentada_por": [x4], "avaliacao": "benigna",
                                 "no": {"tipo": "ip", "valor": "203.0.113.45"}})
        self.gravar("transicao", {"alvo": L4, "de": "aberta", "para": "encerrada", "motivo": f"ruído [{a4}]",
                                  "desfecho": {"veredito": "benigno"}})
        S.cli("cases.py", "relatorio", S.caso, check=False)
        chk = S.cli("cases.py", "check", S.caso, check=False)
        S.nota("check", chk.stdout.strip())
        S.nota("recusas", json.dumps(self.recusas, ensure_ascii=False))
        S.salvar_eventos()
        return S.caso


def classe(cenario):
    """O roteiro do cenário: `intrusao-bancaria-01` aqui; os pequenos em `pequenos.py`."""
    nome = Path(cenario).name
    if nome.startswith("intrusao-bancaria"):
        return Ingenuo
    import pequenos
    return pequenos.INGENUO[nome]


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--cenario", default=str(RAIZ / "evals" / "cenarios" / "intrusao-bancaria-01"))
    p.add_argument("--casos", required=True)
    p.add_argument("--run", required=True)
    a = p.parse_args(argv)
    r = classe(a.cenario)(a.cenario, a.casos, a.run)
    try:
        caso = r.rodar()
    except Recusa as e:
        r.S.salvar_eventos()
        print(f"FALHOU: {e}", file=sys.stderr)
        return 1
    print(json.dumps({"braco": "ingenuo", "caso": caso, "recusas": len(r.recusas)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
