#!/usr/bin/env python3
"""Protótipo descartável do estado do caso (ticket 13). Só stdlib.

Prova que o contrato decidido cabe em código simples:
  - ledger.jsonl append-only, um registro por linha, com lock de arquivo, ID curto alocado sob o lock
    e cadeia de hash (`prev`), de modo que dois escritores concorrentes não colidem;
  - integridade referencial e esquema por tipo de registro: referência inexistente ou campo obrigatório
    ausente é recusado (dado malformado);
  - regras epistêmicas (R-V5, R-V6, R-G1) recusam por padrão, mas o especialista passa com `override`
    justificado, que fica gravado e aparece nas vistas (ADR 0006);
  - correção por `supersede`, nunca edição;
  - importação do evidence-log.md legado e vistas geradas (evidence-log.md, linhas.md).

Uso:
  ledger.py demo <dir>                       # roda o roteiro de demonstração num diretório vazio
  ledger.py add <dir> <tipo> '<json>'        # acrescenta um registro
  ledger.py render <dir>                     # gera as vistas
"""
import fcntl
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

PREFIXO = {"linha": "L", "hipotese": "H", "passo": "P", "resultado": "X", "evidencia": "E", "afirmacao": "A",
           "lacuna": "G", "transicao": "T", "decisao": "D", "correcao": "C", "artefato": "R"}
LARGURA = {"E": 4, "P": 4, "X": 4, "A": 4}
ESCRITO_POR_CODIGO = {"resultado", "evidencia"}  # execução e observação: só por ferramenta (autocaptura)
OBRIGATORIOS = {
    "linha": ["titulo", "capacidade", "finalidade", "escopo"],
    "hipotese": ["linha", "texto", "prediz", "refuta_se"],
    "passo": ["linha", "proposito"],
    "resultado": ["passo", "execucao", "observacao", "cobertura"],
    "evidencia": ["fonte", "consulta", "coletado_em", "raw_sha256"],
    "afirmacao": ["texto", "base", "confianca", "sustentada_por"],
    "lacuna": ["classe", "texto", "dados_que_fechariam"],
    "transicao": ["alvo", "de", "para", "motivo"],
    "decisao": ["texto", "autor"],
    "correcao": ["supersede", "motivo"],
    "artefato": ["tipo_artefato", "caminho", "sha256"],
}
REFS = {"linha": ["deriva_de"], "hipotese": ["linha"], "passo": ["linha", "testa", "pai"],
        "resultado": ["passo", "evidencias"], "afirmacao": ["sustentada_por", "linha"],
        "lacuna": ["linha", "no"], "transicao": ["alvo"], "correcao": ["supersede"]}
TETO = {"observado": "confirmado", "relacao-comprovada": "confirmado", "correlacao-entidade": "provavel",
        "inferencia": "provavel", "correlacao-temporal": "nao-verificado", "hipotese": "nao-verificado"}
ORDEM = ["nao-verificado", "provavel", "confirmado"]
CAUSAIS = {"originou", "executou-em", "conectou-a", "acessou", "autenticou-em", "criou", "modificou", "degradou"}


class Recusado(Exception):
    pass


def agora():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ler(d):
    p = Path(d) / "ledger.jsonl"
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()] if p.exists() else []


def regras_epistemicas(r):
    """Devolve as violações; o chamador recusa, salvo override justificado."""
    v = []
    if r["tipo"] != "afirmacao":
        return v
    base, conf = r["base"], r["confianca"]
    if base in TETO and ORDEM.index(conf) > ORDEM.index(TETO[base]):
        v.append(f"R-V6: confiança {conf} acima do teto de {base} ({TETO[base]})")
    rel = (r.get("relacao") or {}).get("rel")
    if rel in CAUSAIS and base != "relacao-comprovada":
        v.append(f"R-V5/R-G1: relação causal '{rel}' com base {base}")
    if base == "relacao-comprovada" and not (r.get("relacao") or {}).get("mecanismo"):
        v.append("R-G1: relacao-comprovada sem mecanismo")
    return v


def acrescentar(d, tipo, corpo, autor="agente", por="cli"):
    """Valida, aloca ID sob lock e acrescenta. Devolve o registro gravado."""
    if tipo not in PREFIXO:
        raise Recusado(f"tipo desconhecido: {tipo}")
    if tipo in ESCRITO_POR_CODIGO and por not in ("ferramenta", "legado"):
        raise Recusado(f"{tipo} só é gravado por ferramenta (autocaptura), não por {por}")
    reservados = {"id", "ts", "tipo", "autor", "gravado_por", "prev"} & set(corpo)
    if reservados:
        raise Recusado(f"campos reservados no corpo: {sorted(reservados)}")
    falta = [c for c in OBRIGATORIOS[tipo] if corpo.get(c) in (None, "", [])]
    if falta:
        raise Recusado(f"{tipo}: faltam {falta}")
    p = Path(d) / "ledger.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a+", encoding="utf-8") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            f.seek(0)
            linhas = [json.loads(l) for l in f.read().splitlines() if l.strip()]
            ids = {x["id"] for x in linhas}
            for campo in REFS.get(tipo, []):
                alvo = corpo.get(campo)
                for ref in (alvo if isinstance(alvo, list) else [alvo] if alvo else []):
                    if ref not in ids and not str(ref).startswith(("host:", "ip:", "proc:", "conta:", "http")):
                        raise Recusado(f"{tipo}.{campo}: referência inexistente {ref}")
            r = {"tipo": tipo, **corpo}
            viol = regras_epistemicas(r)
            if viol and not (corpo.get("override") or {}).get("justificativa"):
                raise Recusado("; ".join(viol) + " — para seguir assim, passe override.justificativa")
            if viol:
                r["override"] = {**corpo["override"], "regras": viol}
            pre = PREFIXO[tipo]
            n = 1 + max([int(x["id"].split("-")[1]) for x in linhas if x["id"].startswith(pre + "-")] or [0])
            r = {"id": f"{pre}-{n:0{LARGURA.get(pre, 2)}d}", "ts": agora(), "autor": autor, "gravado_por": por, **r}
            r["prev"] = hashlib.sha256(json.dumps(linhas[-1], sort_keys=True).encode()).hexdigest()[:16] \
                if linhas else None
            f.seek(0, os.SEEK_END)
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)
    return r


def estado(registros):
    """Aplica correções e transições: o estado vigente que as vistas mostram."""
    vig = {r["id"]: r for r in registros}
    for r in registros:
        if r["tipo"] == "correcao":
            vig[r["supersede"]] = {**vig[r["supersede"]], "_substituido_por": r["id"], "_motivo": r["motivo"]}
        if r["tipo"] == "transicao":
            vig[r["alvo"]] = {**vig[r["alvo"]], "status": r["para"]}
    return vig


def importar_legado(d, md):
    """Converte linhas do evidence-log.md antigo em registros de evidência gravados por 'legado'."""
    linha = re.compile(r"^\| (E-\d{4}) \| ([^|]+) \| ([^|]+) \| `(.+)` \| ([^|]+) \| `([0-9a-f]{64})` \| `([^`]+)` \|$")
    n = 0
    for l in Path(md).read_text().splitlines():
        m = linha.match(l.strip())
        if m:
            acrescentar(d, "evidencia", {"id_legado": m[1], "coletado_em": m[2].strip(), "fonte": m[3].strip(),
                                         "consulta": m[4], "resumo": m[5].strip(), "raw_sha256": m[6],
                                         "raw_ref": m[7]}, autor="legado", por="legado")
            n += 1
    return n


def render(d):
    regs = ler(d)
    vig = estado(regs)
    ev = ["<!-- Gerado de ledger.jsonl por ledger.py render. Não edite. -->",
          "| ID | Timestamp (UTC) | Fonte | Consulta | Resumo | SHA-256 | Artefato |", "|---|---|---|---|---|---|---|"]
    for r in regs:
        if r["tipo"] == "evidencia":
            ev.append(f"| {r['id']} | {r['coletado_em']} | {r['fonte']} | `{r['consulta']}` | {r.get('resumo', '')} | "
                      f"`{r['raw_sha256']}` | `{r.get('raw_ref', '')}` |")
    (Path(d) / "evidence-log.md").write_text("\n".join(ev) + "\n")
    out = ["<!-- Gerado de ledger.jsonl por ledger.py render. Não edite. -->", "# Linhas de investigação", ""]
    for l in (x for x in vig.values() if x["tipo"] == "linha"):
        out.append(f"## {l['id']} {l['titulo']} — {l['capacidade']} — {l.get('status', 'aberta')}")
        if l.get("deriva_de"):
            out.append(f"Deriva de: {', '.join(l['deriva_de'])}")
        out.append(f"Finalidade: {l['finalidade']}. Escopo: {json.dumps(l['escopo'], ensure_ascii=False)}")
        for h in (x for x in vig.values() if x["tipo"] == "hipotese" and x["linha"] == l["id"]):
            out.append(f"- {h['id']} hipótese ({h.get('status', 'aberta')}): {h['texto']} | prediz: {h['prediz']} | "
                       f"refuta se: {h['refuta_se']}")
        for p in (x for x in vig.values() if x["tipo"] == "passo" and x["linha"] == l["id"]):
            res = [x for x in vig.values() if x["tipo"] == "resultado" and x["passo"] == p["id"]]
            eixo = "; ".join(f"{x['id']} {x['execucao']}/{x['observacao']}/{x['cobertura']} → "
                             f"{', '.join(x.get('evidencias', []))}" for x in res) or "sem resultado"
            out.append(f"- {p['id']} passo{' (pivô de ' + p['pai'] + ')' if p.get('pai') else ''}: "
                       f"{p['proposito']} — {eixo}")
        for a in (x for x in vig.values() if x["tipo"] == "afirmacao" and x.get("linha") == l["id"]):
            marca = f" ~~substituída por {a['_substituido_por']}: {a['_motivo']}~~" if a.get("_substituido_por") else ""
            ov = f" ⚠ override: {a['override']['justificativa']} ({'; '.join(a['override']['regras'])})" \
                if a.get("override") else ""
            out.append(f"- {a['id']} [{a['confianca']}; {a['base']}] {a['texto']} "
                       f"({', '.join(a['sustentada_por'])}){ov}{marca}")
        for g in (x for x in vig.values() if x["tipo"] == "lacuna" and x.get("linha") == l["id"]):
            out.append(f"- {g['id']} lacuna {g['classe']}: {g['texto']} — fecharia com: {g['dados_que_fechariam']}")
        out.append("")
    (Path(d) / "linhas.md").write_text("\n".join(out))


def verificar_cadeia(d):
    regs, ant = ler(d), None
    for r in regs:
        esperado = hashlib.sha256(json.dumps(ant, sort_keys=True).encode()).hexdigest()[:16] if ant else None
        if r["prev"] != esperado:
            return f"cadeia quebrada em {r['id']}"
        ant = r
    return f"cadeia íntegra ({len(regs)} registros)"


def escritor(d, linha, k):
    for i in range(40):
        acrescentar(d, "passo", {"linha": linha, "proposito": f"escritor {k}, passo {i}"})


def demo(d):
    from multiprocessing import Process
    Path(d).mkdir(parents=True, exist_ok=True)
    here = Path(__file__).parent
    print("importados do legado:", importar_legado(d, here / "evidence-log-legado-anon.md"))
    L1 = acrescentar(d, "linha", {"titulo": "Exposição do servidor 192.0.2.10", "capacidade": "C6",
                                  "finalidade": "achar documentos da MARCA-X indexados",
                                  "escopo": {"entidades": ["ip:192.0.2.10"], "janela": "indexação atual"},
                                  "motivadores": [{"tipo": "origem", "texto": "pedido do caso"}]})["id"]
    H1 = acrescentar(d, "hipotese", {"linha": L1, "texto": "o servidor expõe documentos da MARCA-X",
                                     "prediz": "resultado com 'MARCA-X' em site:", "refuta_se":
                                     "zero resultados com cobertura verificada"})["id"]
    P1 = acrescentar(d, "passo", {"linha": L1, "testa": H1, "proposito": "dork site: com o nome da marca"})["id"]
    try:
        acrescentar(d, "resultado", {"passo": P1, "execucao": "completo", "observacao": "observado",
                                     "cobertura": "nao-verificada"})
    except Recusado as e:
        print("recusado (agente gravando resultado):", e)
    X1 = acrescentar(d, "resultado", {"passo": P1, "execucao": "completo", "observacao": "observado",
                                      "cobertura": "nao-verificada", "evidencias": ["E-0004"]},
                     autor="dorkctl", por="ferramenta")["id"]
    for corpo in ({"linha": L1, "texto": "o servidor causou o vazamento", "base": "inferencia",
                   "confianca": "provavel", "sustentada_por": ["E-0004"],
                   "relacao": {"rel": "originou", "de": "ip:192.0.2.10", "para": "http://exemplo"}},
                  {"linha": L1, "texto": "um documento da MARCA-X está indexado", "base": "observado",
                   "confianca": "confirmado", "sustentada_por": ["E-9999"]}):
        try:
            acrescentar(d, "afirmacao", corpo)
        except Recusado as e:
            print("recusado:", e)
    A1 = acrescentar(d, "afirmacao", {"linha": L1, "texto": "um documento da MARCA-X está indexado no servidor",
                                      "base": "inferencia", "confianca": "confirmado", "sustentada_por": ["E-0004", X1],
                                      "override": {"justificativa": "abri o PDF no sandbox e conferi o cabeçalho",
                                                   "autor": "especialista"}}, autor="especialista")["id"]
    acrescentar(d, "afirmacao", {"linha": L1, "texto": "um documento da MARCA-X está indexado no servidor",
                                 "base": "observado", "confianca": "confirmado", "sustentada_por": ["E-0004"]})
    acrescentar(d, "correcao", {"supersede": A1, "motivo": "base correta é observado (E-0004), não inferência"})
    acrescentar(d, "lacuna", {"linha": L1, "classe": "nao-observavel", "texto": "o índice do Google não mostra o que "
                              "não foi indexado", "dados_que_fechariam": "listagem do servidor pelo dono do ativo"})
    L2 = acrescentar(d, "linha", {"titulo": "Mesmo hospedeiro em outras portas", "capacidade": "C7",
                                  "finalidade": "relacionar serviços do host", "deriva_de": [L1],
                                  "escopo": {"entidades": ["ip:192.0.2.10"]}})["id"]
    acrescentar(d, "transicao", {"alvo": L2, "de": "aberta", "para": "suspensa", "motivo": "fora da base de "
                                 "autorização até confirmação"})
    # concorrência: dois escritores, 40 passos cada
    ps = [Process(target=escritor, args=(d, L1, k)) for k in range(2)]
    [p.start() for p in ps]
    [p.join() for p in ps]
    ids = [r["id"] for r in ler(d)]
    print("registros:", len(ids), "ids únicos:", len(set(ids)) == len(ids), "|", verificar_cadeia(d))
    render(d)
    print(open(Path(d) / "linhas.md").read()[:2400])


if __name__ == "__main__":
    cmd, d = sys.argv[1], sys.argv[2]
    if cmd == "demo":
        demo(d)
    elif cmd == "add":
        print(json.dumps(acrescentar(d, sys.argv[3], json.loads(sys.argv[4])), ensure_ascii=False))
    elif cmd == "render":
        render(d)
