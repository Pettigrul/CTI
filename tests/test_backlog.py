"""Backlog CTI→TH, derivação de abstract, handover e rascunho de evento MISP em arquivo, sem envio."""
import json

import pytest
from conftest import rodar

from cti.ledger import Recusado

ADD = ["scripts/cases.py", "backlog", "add", "--tipo-objeto", "malware", "--ref", "grandoreiro", "--comportamento",
       "instalação de trojan bancário", "--local", "estações", "--evidencia", "EDR", "--fator", "impacto=5:alto"]


def test_fronteira_obrigatoria_e_cadeia(casos):
    r = rodar(*ADD, check=False)
    assert r.returncode != 0 and "fronteira" in r.stdout + r.stderr
    assert rodar(*ADD, "--fronteira", "interna", "--revisar-em", "2026-01-01").stdout.startswith("AB-0001")
    rodar(*ADD, "--fronteira", "canal-cliente", "--fator", "testabilidade=1:pouca", "--revisar-em", "2099-01-01")
    out = rodar("scripts/cases.py", "backlog").stdout
    assert "cadeia íntegra (2 registros)" in out and out.index("AB-0001") < out.index("AB-0002")
    assert "VENCIDO AB-0001" in out
    assert "AB-0002" not in rodar("scripts/cases.py", "backlog", "vencidos").stdout
    # cadeia adulterada é detectada
    p = casos / "backlog.jsonl"
    linhas = p.read_text().splitlines()
    r0 = json.loads(linhas[0]); r0["fronteira"] = "externa"
    p.write_text("\n".join([json.dumps(r0, ensure_ascii=False)] + linhas[1:]) + "\n")
    r = rodar("scripts/cases.py", "backlog", check=False)
    assert "cadeia" in r.stdout + r.stderr and "íntegra" not in r.stdout


def test_superficie_e_transicao_invalida_recusadas(casos):
    from cti.backlog import Backlog
    bl = Backlog()
    base = {"gatilho": {"tipo_objeto": "ioc", "ref": "lista"}, "fronteira": "externa",
            "hipotese_abstrata": {"comportamento": "c", "local": "l", "evidencia": "e"},
            "prioridade": {"fatores": {"impacto": {"valor": 3, "justificativa": "j"}}}, "revisar_em": "2099-01-01"}
    with pytest.raises(Recusado):
        bl.acrescentar("abstract", {**base, "superficie": "x"}, autor="agente:investigador")
    ab = bl.acrescentar("abstract", base, autor="agente:investigador")["id"]
    bl.transicionar(ab, "descartado", "fora de escopo", "agente:investigador")
    with pytest.raises(Recusado):
        bl.transicionar(ab, "selecionado", "volta", "agente:investigador")


def test_new_de_abstract_deriva_linha_e_hipoteses(casos):
    rodar(*ADD, "--fronteira", "interna", "--revisar-em", "2099-01-01")
    r = rodar("scripts/cases.py", "new", "trojan", "--tipo", "hunt", "--base", "TICKET-1", "--date", "2026-01-01",
              "--de-abstract", "AB-0001")
    assert "AB-0001 selecionado" in r.stderr and "vistas/derivacao-AB-0001" in r.stderr
    c = casos / "2026-01-01-trojan"
    regs = [json.loads(x) for x in (c / "ledger.jsonl").read_text().splitlines()]
    linha = next(x for x in regs if x["tipo"] == "linha")
    assert linha["motivadores"][0] == "AB-0001" and linha["fronteira"] == "interna"
    assert 1 <= sum(x["tipo"] == "hipotese" for x in regs) <= 3
    assert "[selecionado]" in rodar("scripts/cases.py", "backlog", "listar", "--todos").stdout


def test_handover_e_misp_so_rascunho(caso, monkeypatch):
    import socket
    c = caso.name
    ev = caso / "b.json"; ev.write_text("{}")
    E = rodar("scripts/cases.py", "evidencia", c, "--fonte", "vt", "--consulta", "q", "--arquivo", ev).stdout.strip()
    A = rodar("scripts/cases.py", "add", c, "afirmacao", "--json", json.dumps(
        {"texto": "C2", "base": "observado", "confianca": "confirmado", "sustentada_por": [E], "no": "dominio:evil.xyz",
         "avaliacao": "maliciosa"})).stdout.strip()
    r = rodar("scripts/cases.py", "handover", c, "--destino", "misp", "--nivel", "report", "--dono", "cti",
              "--prazo", "2026-12-31", "--afirmacao", A)
    assert "nada foi enviado" in r.stdout
    rasc = json.loads(next((caso / "vistas").glob("misp-rascunho-*.json")).read_text())
    corpo = rasc.get("conteudo", rasc)
    assert json.dumps(corpo).count("evil.xyz") >= 1 and "nao_enviado" in json.dumps(corpo)
    r = rodar("scripts/cases.py", "handover", c, "--destino", "ir", "--nivel", "report", "--dono", "ir",
              "--prazo", "2026-12-31", "--afirmacao", A)
    R = r.stdout.split(":")[0]
    rodar("scripts/cases.py", "handover", c, "--alvo", R, "--para", "entregue", "--motivo", "enviado")
    r = rodar("scripts/cases.py", "handover", c, "--alvo", R, "--para", "proposto", "--motivo", "x", check=False)
    assert r.returncode != 0
    # o módulo nunca abre socket ao montar o rascunho
    monkeypatch.setattr(socket, "socket", lambda *a, **k: (_ for _ in ()).throw(AssertionError("rede")))
    from cti.comandos import backlog as B
    rascunho = B.rascunho_misp(caso, [A])
    assert rascunho
