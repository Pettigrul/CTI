#!/usr/bin/env python3
"""Protótipo descartável do grounding determinístico do relatório (ticket 25). Só stdlib.

Unidade verificável: item de lista, linha de tabela ou parágrafo que (a) carrega rótulo de confiança, ou
(b) está numa seção de afirmação (Resumo executivo, IOCs, Achados, Conclusão). Para cada unidade:
  G-1  cita ao menos uma referência (ID do ledger, kb: ou URL);
  G-2  todo ID citado existe e não foi substituído por correção;
  G-3  o rótulo não excede a confiança da afirmação citada; Confirmado exige observação (E-id ou afirmação de base
       observado/relacao-comprovada); kb: nunca sustenta sozinho (ADR 0009);
  G-4  verbo causal exige afirmação citada com base relacao-comprovada (R-V5, R-G7);
  G-5  negativa exige resultado ou afirmação com cobertura verificada; senão, o texto deve dizer "ausência de evidência";
  G-8  afirmação citada com override precisa da marca ⚠ no texto.
Uso: checar.py relatorio.md ledger.jsonl
"""
import json
import re
import sys
from pathlib import Path

ROTULO = re.compile(r"\b(Confirmado|Provável|Não verificado)\b")
REF_ID = re.compile(r"\b([EAXGDLHPCRT]-\d{2,4})\b")
REF_KB = re.compile(r"kb:[\w.-]+:[\w.-]+@[\w.]+")
REF_URL = re.compile(r"https?://\S+")
SECOES_AFIRMACAO = ("resumo executivo", "iocs", "achados", "conclus", "veredito")
CAUSAL = re.compile(r"\b(caus\w+|originou|resultou em|levou a|executou|comprometeu|exfiltr\w+|moveu-se)\b", re.I)
NEGATIVA = re.compile(r"\b(não foi observad\w*|não observad\w*|nenhum\w*|não houve|limpo|benign\w+)\b", re.I)
ORDEM = {"Não verificado": 0, "Provável": 1, "Confirmado": 2}
CONF = {"nao-verificado": 0, "provavel": 1, "confirmado": 2}


def unidades(md):
    secao, out = "", []
    for n, l in enumerate(md.splitlines(), 1):
        s = l.strip()
        if s.startswith("#"):
            secao = s.lstrip("#").strip().lower()
            continue
        if not s or set(s) <= set("|-: "):
            continue
        if s.startswith("|") and s.lower().startswith("| ioc"):
            continue  # cabeçalho de tabela
        # em prosa, a unidade é o parágrafo: partir em frases separa a afirmação da referência que a segue
        for p in [s]:
            if ROTULO.search(p) or any(k in secao for k in SECOES_AFIRMACAO):
                out.append((n, secao, p))
    return out


def checar(md, ledger):
    regs = {r["id"]: r for r in ledger}
    subst = {r["supersede"] for r in ledger if r["tipo"] == "correcao"}
    achados = []
    for n, secao, u in unidades(md):
        err = []
        ids, kbs, urls = REF_ID.findall(u), REF_KB.findall(u), REF_URL.findall(u)
        rot = (ROTULO.search(u) or [None])[0] if ROTULO.search(u) else None
        if not (ids or kbs or urls):
            err.append("G-1 sem referência")
        for i in ids:
            if i not in regs:
                err.append(f"G-2 {i} não existe no ledger")
            elif i in subst:
                err.append(f"G-2 {i} foi substituída por correção; cite a vigente")
        vivos = [regs[i] for i in ids if i in regs and i not in subst]
        afs = [r for r in vivos if r["tipo"] == "afirmacao"]
        obs = [r for r in vivos if r["tipo"] == "evidencia"] + \
              [a for a in afs if a["base"] in ("observado", "relacao-comprovada")]
        if rot:
            for a in afs:
                if ORDEM[rot] > CONF[a["confianca"]]:
                    err.append(f"G-3 rótulo {rot} acima da confiança de {a['id']} ({a['confianca']})")
            if rot == "Confirmado" and not obs:
                err.append("G-3 Confirmado sem observação citada" + (" (kb: é link, não evidência)" if kbs else ""))
        if CAUSAL.search(u) and not any(a["base"] == "relacao-comprovada" for a in afs):
            err.append(f"G-4 verbo causal '{CAUSAL.search(u)[0]}' sem afirmação de relacao-comprovada")
        if NEGATIVA.search(u) and "ausência de evidência" not in u.lower():
            cobertas = [r for r in vivos if str(r.get("cobertura", "")).startswith("verificada")]
            if not cobertas:
                err.append("G-5 negativa sem cobertura verificada citada; escreva 'ausência de evidência' ou cite a sonda")
        for a in afs:
            if a.get("override") and "⚠" not in u:
                err.append(f"G-8 {a['id']} tem override; o texto precisa da marca ⚠")
        achados.append({"linha": n, "secao": secao, "unidade": u[:90], "erros": err})
    return achados


if __name__ == "__main__":
    md = Path(sys.argv[1]).read_text()
    ledger = [json.loads(l) for l in Path(sys.argv[2]).read_text().splitlines() if l.strip()]
    res = checar(md, ledger)
    for r in res:
        print(f"{'ERRO' if r['erros'] else 'ok  '} L{r['linha']:<3} {r['unidade']}")
        for e in r["erros"]:
            print(f"      - {e}")
    ruins = sum(1 for r in res if r["erros"])
    print(f"\n{len(res)} unidades verificáveis, {ruins} com erro")
