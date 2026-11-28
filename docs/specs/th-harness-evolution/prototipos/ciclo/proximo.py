#!/usr/bin/env python3
"""Protótipo descartável de `cases.py proximo` (ticket 18). Só stdlib; usa o protótipo do ledger.

O código não escolhe o próximo passo: lê o ledger e lista os gatilhos verdadeiros (aprofundar, alargar, sondar,
redirecionar, reformular, testar alternativa, encerrar, inconclusivo por orçamento, escalar), cada um com o registro
que o disparou. O LLM escolhe entre eles e justifica; o especialista pode ignorar todos.

Uso: proximo.py <dir-vazio>   (monta o cenário e imprime os gatilhos)
"""
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "ledger"))
import ledger as L  # noqa: E402

ORCAMENTO = {"consulta": 12, "enriquecimento-pago": 5, "sonda": 3, "contestacao": 3}  # por linha; o caso pode mudar
SEM_NOVIDADE = 3  # pivôs seguidos sem evidência nova


def gatilhos(d, linha, base_autorizacao):
    v = L.estado(L.ler(d))
    regs = list(v.values())
    passos = [r for r in regs if r["tipo"] == "passo" and r["linha"] == linha]
    res = {r["passo"]: r for r in regs if r["tipo"] == "resultado"}
    hips = [r for r in regs if r["tipo"] == "hipotese" and r["linha"] == linha and r.get("status", "aberta") == "aberta"]
    afs = [r for r in regs if r["tipo"] == "afirmacao" and r.get("linha") == linha and not r.get("_substituido_por")]
    out = []
    # redirecionar: N pivôs seguidos sem evidência nova, ou pivô repetido
    vistas, seguidos = set(), 0
    for p in passos:
        ev = set(res.get(p["id"], {}).get("evidencias", []))
        seguidos = seguidos + 1 if p.get("pai") and not (ev - vistas) else 0
        vistas |= ev
    if seguidos >= SEM_NOVIDADE:
        out.append(("redirecionar", f"{seguidos} pivôs seguidos sem evidência nova"))
    rep = [k for k, n in Counter((p.get("pivo") or {}).get("chave") for p in passos if p.get("pivo")).items() if n > 1]
    if rep:
        out.append(("redirecionar", f"pivô repetido: {rep}"))
    # alargar ou sondar: vazio com cobertura não verificada
    for p in passos:
        r = res.get(p["id"])
        if r and r["observacao"] == "nao-observado" and not str(r["cobertura"]).startswith("verificada"):
            out.append(("sondar-ou-alargar", f"{p['id']} vazio com cobertura {r['cobertura']} (R-V2)"))
    # aprofundar: hipótese com evidência, mas sem aresta causal por mecanismo
    for h in hips:
        sup = [a for a in afs if h["id"] in a.get("avalia_hipoteses", {}) and a["avalia_hipoteses"][h["id"]] in ("C", "CC")]
        causal = [a for a in sup if (a.get("relacao") or {}).get("mecanismo")]
        if sup and not causal:
            out.append(("aprofundar", f"{h['id']} tem suporte ({', '.join(a['id'] for a in sup)}) sem aresta causal"))
    # testar alternativa (anti-âncora, R-V8): nenhuma evidência diagnóstica contra a alternativa líder
    testadas = {p.get("testa") for p in passos}
    for h in hips:
        if h.get("papel") == "alternativa-benigna" and h["id"] not in testadas:
            out.append(("testar-alternativa", f"{h['id']} (benigna) nunca foi testada; R-V8 recusará 'sustentada'"))
    # reformular: refuta_se observado, ou todas as hipóteses com inconsistência diagnóstica
    incons = {h["id"]: sum(1 for a in afs if a.get("avalia_hipoteses", {}).get(h["id"]) in ("I", "II")) for h in hips}
    if hips and all(incons.values()):
        out.append(("reformular", f"todas as hipóteses têm inconsistência: {incons}"))
    # orçamento por classe de ação
    uso = Counter(p.get("classe", "consulta") for p in passos)
    for c, n in uso.items():
        if n >= ORCAMENTO.get(c, 99):
            out.append(("parar-inconclusivo", f"orçamento de {c} esgotado ({n}/{ORCAMENTO[c]}): inconclusiva(orcamento)"))
    # escalar: pivô fora da base de autorização sem decisão registrada
    decididos = {x.get("alvo") for x in regs if x["tipo"] == "decisao"}
    for p in passos:
        alvo = (p.get("pivo") or {}).get("alvo", "")
        if alvo and not any(alvo.endswith(b) or alvo == b for b in base_autorizacao) and alvo not in decididos:
            out.append(("escalar", f"{p['id']} pivota para {alvo}, fora da base; pedir confirmação e gravar decisao"))
    # ranking ACH (Heuer): menos inconsistências primeiro
    ach = sorted(incons.items(), key=lambda kv: kv[1])
    return {"linha": linha, "gatilhos": out, "ach_por_inconsistencias": ach, "uso_orcamento": dict(uso)}


def cenario(d):
    Path(d).mkdir(parents=True, exist_ok=True)
    F = lambda tipo, corpo, **k: L.acrescentar(d, tipo, corpo, **k)["id"]
    l1 = F("linha", {"titulo": "rundll32 incomum em wks-001", "capacidade": "C1", "finalidade": "explicar o alerta",
                     "escopo": {"entidades": ["host:wks-001"], "janela": "2026-11-20"}})
    h1 = F("hipotese", {"linha": l1, "texto": "execução maliciosa via DLL em Public", "prediz": "conexão de saída "
                        "rara do processo", "refuta_se": "DLL assinada de software inventariado", "papel": "principal"})
    h2 = F("hipotese", {"linha": l1, "texto": "instalador legítimo de impressora", "prediz": "DLL assinada e "
                        "instalada pelo software de TI", "refuta_se": "DLL sem assinatura", "papel": "alternativa-benigna"})
    p1 = F("passo", {"linha": l1, "testa": h1, "proposito": "conexões do processo"})
    e1 = F("evidencia", {"fonte": "mock", "consulta": "net by guid", "coletado_em": "2026-11-27T10:00:00Z",
                         "raw_sha256": "0" * 64}, por="ferramenta")
    F("resultado", {"passo": p1, "execucao": "completo", "observacao": "observado(1)", "cobertura": "nao-verificada",
                    "evidencias": [e1]}, por="ferramenta")
    F("afirmacao", {"linha": l1, "texto": "o processo conectou a 198.51.100.23", "base": "observado",
                    "confianca": "confirmado", "sustentada_por": [e1], "avalia_hipoteses": {h1: "C", h2: "N"}})
    ant = p1
    for i, chave in enumerate(["ip:198.51.100.23", "ip:198.51.100.23", "dominio:cdn-x.test"]):
        p = F("passo", {"linha": l1, "pai": ant, "proposito": f"pivô {i + 1}",
                        "pivo": {"chave": chave, "alvo": chave.split(":", 1)[1], "motivado_por": e1}})
        F("resultado", {"passo": p, "execucao": "completo", "observacao": "nao-observado",
                        "cobertura": "nao-verificada", "evidencias": [e1]}, por="ferramenta")
        ant = p
    return l1


if __name__ == "__main__":
    linha = cenario(sys.argv[1])
    print(json.dumps(gatilhos(sys.argv[1], linha, ["wks-001", "198.51.100.23"]), ensure_ascii=False, indent=1))
