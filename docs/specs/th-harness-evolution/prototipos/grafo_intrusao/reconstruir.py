#!/usr/bin/env python3
"""Protótipo descartável do grafo de intrusão (ticket 37). Só stdlib.

Prova que o contrato decidido cabe em código determinístico:
  - arestas só por chave de mecanismo, com escopo da chave (ProcessGuid, LogonGuid, LogonId@host);
  - correlação entre entidades e correlação temporal como arestas de base própria, nunca causais;
  - teto de confiança pela base (R-V6) e causalidade só com mecanismo (R-V5) checados por código;
  - lacuna por requer/provê e por telemetria degradada (Defense Impairment), sem preencher etapa;
  - escopo observado × blast radius potencial, com o critério de escopo fechado;
  - vistas (timeline, árvore de processo, cadeia lateral, matriz ATT&CK, narrativa) geradas do grafo.

Uso: reconstruir.py cenario.jsonl contexto.json [semente]   (semente padrão: E-0004)
"""
import json
import sys
from collections import defaultdict
from pathlib import Path

TETO = {"observado": "confirmado", "relacao-comprovada": "confirmado", "correlacao-entidade": "provavel",
        "inferencia": "provavel", "correlacao-temporal": "nao-verificado", "hipotese": "nao-verificado"}
ORDEM = ["nao-verificado", "provavel", "confirmado"]
CAUSAIS = {"originou", "conectou-a", "acessou", "autenticou-em", "executou-em", "degradou"}
JANELA_TEMPORAL_S = 120


def ts(e):
    from datetime import datetime
    return datetime.fromisoformat(e["ts"].replace("Z", "+00:00")).timestamp()


class Grafo:
    def __init__(self):
        self.nos, self.arestas, self.lacunas, self.hipoteses = {}, [], [], []

    def no(self, nid, tipo, **attrs):
        n = self.nos.setdefault(nid, {"id": nid, "tipo": tipo, "evidencias": set(), "fases": [], **attrs})
        return n

    def aresta(self, de, para, rel, base, evid, mecanismo=None, confianca=None):
        if rel in CAUSAIS and base != "relacao-comprovada":
            raise ValueError(f"R-V5: aresta causal {rel} sem mecanismo ({de}->{para})")
        if base == "relacao-comprovada" and not mecanismo:
            raise ValueError("relacao-comprovada exige mecanismo nomeado")
        for a in self.arestas:  # mesma relação entre os mesmos nós: funde evidências, não duplica
            if (a["de"], a["para"], a["rel"], a["base"]) == (de, para, rel, base):
                a["evidencias"] = sorted(set(a["evidencias"]) | set(evid))
                return a
        conf = confianca or TETO[base]
        if ORDEM.index(conf) > ORDEM.index(TETO[base]):
            raise ValueError(f"R-V6: confiança {conf} acima do teto de {base}")
        a = {"id": f"A-{len(self.arestas) + 1:03d}", "de": de, "para": para, "rel": rel, "base": base,
             "mecanismo": mecanismo, "evidencias": sorted(set(evid)), "confianca": conf}
        self.arestas.append(a)
        return a


def construir(eventos, ctx):
    g = Grafo()
    por_guid, logon_guid, logon_id = {}, {}, {}
    for e in eventos:
        h = e.get("host")
        if h:
            g.no(f"host:{h}", "host")["evidencias"].add(e["E"])
        if e.get("usuario"):
            g.no(f"usuario:{e['usuario']}", "usuario")["evidencias"].add(e["E"])
        if e["tipo"] == "PROCESS_LAUNCH":
            pid = f"proc:{h}:{e['ProcessGuid']}"
            n = g.no(pid, "processo", imagem=e["Image"], host=h, ts=e["ts"])
            n["evidencias"].add(e["E"])
            if "attack" in e:
                n["fases"].append(e["attack"])
            por_guid[e["ProcessGuid"]] = pid
            pai = por_guid.get(e["ParentProcessGuid"])
            if pai:
                g.aresta(pai, pid, "originou", "relacao-comprovada", [e["E"]], mecanismo="ParentProcessGuid")
            else:  # requer/provê: o pai não foi observado -> lacuna, não um nó inventado
                g.lacunas.append({"id": f"L-{len(g.lacunas) + 1:02d}", "tipo": "necessario-nao-observado",
                                  "no": pid, "requer": "processo pai", "chave": e["ParentProcessGuid"],
                                  "dados_que_fechariam": f"Sysmon EID 1 de {e['ParentProcessGuid']} em {h}"})
            g.aresta(pid, f"host:{h}", "executou-em", "relacao-comprovada", [e["E"]], mecanismo="host do evento")
        elif e["tipo"] == "NETWORK_CONNECTION":
            ip = g.no(f"ip:{e['dst_ip']}", "ip")
            ip["evidencias"].add(e["E"])
            g.aresta(por_guid[e["ProcessGuid"]], ip["id"], "conectou-a", "relacao-comprovada", [e["E"]],
                     mecanismo="ProcessGuid")
            g.nos[por_guid[e["ProcessGuid"]]]["fases"].append(e["attack"])
            g.nos[por_guid[e["ProcessGuid"]]]["evidencias"].add(e["E"])
        elif e["tipo"] == "PROCESS_ACCESS":
            alvo = g.no(f"proc:{h}:lsass", "processo", imagem="lsass.exe", host=h)
            alvo["evidencias"].add(e["E"])
            g.aresta(por_guid[e["SourceProcessGuid"]], alvo["id"], "acessou", "relacao-comprovada", [e["E"]],
                     mecanismo="SourceProcessGuid")
            g.nos[por_guid[e["SourceProcessGuid"]]]["fases"].append(e["attack"])
            g.nos[por_guid[e["SourceProcessGuid"]]]["evidencias"].add(e["E"])
        elif e["tipo"] == "4648":
            logon_guid[e["LogonGuid"]] = (por_guid[e["ProcessGuid"]], e)
            g.no(f"conta:{e['conta_alvo']}", "conta")["evidencias"].add(e["E"])
        elif e["tipo"] == "4624":
            sess = g.no(f"sessao:{h}:{e['LogonId']}", "sessao", host=h, conta=e["conta"])
            sess["evidencias"].add(e["E"])
            logon_id[(h, e["LogonId"])] = sess["id"]  # LogonId só vale no mesmo host e boot
            g.aresta(f"conta:{e['conta']}", sess["id"], "autenticou-em", "relacao-comprovada", [e["E"]],
                     mecanismo="conta do 4624")
            if e["LogonGuid"] in logon_guid:
                origem, ev = logon_guid[e["LogonGuid"]]
                g.aresta(origem, sess["id"], "autenticou-em", "relacao-comprovada", [ev["E"], e["E"]],
                         mecanismo="LogonGuid (4648 no cliente = 4624 no servidor)")
                g.nos[sess["id"]]["fases"].append(ev["attack"])
        elif e["tipo"] in ("7045", "1102"):
            sess = logon_id.get((h, e["SubjectLogonId"]))
            nid = f"acao:{h}:{e['E']}"
            g.no(nid, "acao", descricao=e["tipo"], host=h, ts=e["ts"], fases=[e["attack"]])["evidencias"].add(e["E"])
            g.aresta(sess, nid, "originou", "relacao-comprovada", [e["E"]], mecanismo="SubjectLogonId@host")
            if e["tipo"] == "1102":  # Defense Impairment: rebaixa a força das ausências a jusante no host
                g.lacunas.append({"id": f"L-{len(g.lacunas) + 1:02d}", "tipo": "telemetria-adulterada",
                                  "no": f"host:{h}", "a_partir_de": e["ts"], "cobertura": "insuficiente(adulterada)",
                                  "dados_que_fechariam": f"forense de disco ou EDR independente do log em {h}"})
        elif e["tipo"] == "HTTP_UPLOAD":
            g.no(f"host:{h}", "host")["evidencias"].add(e["E"])
            # mesma infraestrutura, sem chave de mecanismo: correlação entre entidades
            g.aresta(f"host:{h}", f"ip:{e['dst_ip']}", "mesma-infraestrutura", "correlacao-entidade", [e["E"]])
            if "sysmon" not in ctx["telemetria"].get(h, []):
                g.lacunas.append({"id": f"L-{len(g.lacunas) + 1:02d}", "tipo": "nao-observavel", "no": f"host:{h}",
                                  "cobertura": "insuficiente(sem-fonte)", "requer": "processo que fez o upload",
                                  "dados_que_fechariam": f"telemetria de endpoint em {h}"})
    # correlação temporal: só sugere, nunca vira causal
    okta = [e for e in eventos if e["fonte"] == "okta"]
    for o in okta:
        for e in eventos:
            if e is not o and e.get("usuario") == o["usuario"] and e["fonte"] == "sysmon" and \
                    0 <= ts(e) - ts(o) <= JANELA_TEMPORAL_S:
                g.no(f"sessao-idp:{o['rootSessionId']}", "sessao", fonte="okta")["evidencias"].add(o["E"])
                g.aresta(f"sessao-idp:{o['rootSessionId']}", por_guid[e["ProcessGuid"]], "precede",
                         "correlacao-temporal", [o["E"], e["E"]])
    # hipóteses de vetor de entrada (linhas C1), concorrentes
    g.hipoteses = [
        {"id": "H-01", "texto": "acesso inicial por anexo de e-mail (fatura_1120.docm) aberto no winword",
         "base": "correlacao-entidade", "suporte": ["E-0001", "E-0002"],
         "mecanismo_faltante": "evento de escrita do arquivo (Sysmon EID 11) ou do anexo salvo pelo cliente de e-mail",
         "status": "aberta"},
        {"id": "H-02", "texto": "acesso inicial por sessão de IdP com credencial válida (Okta 203.0.113.9)",
         "base": "correlacao-temporal", "suporte": ["E-0011"], "contra": ["E-0002: winword abre o .docm do Downloads"],
         "status": "aberta"},
    ]
    return g


def rastrear(g, semente, sentido, max_saltos=6):
    adj = defaultdict(list)
    for a in g.arestas:
        if a["base"] == "relacao-comprovada":  # só mecanismo propaga; o resto fica como pista
            (adj[a["para"]] if sentido == "tras" else adj[a["de"]]).append(
                a["de"] if sentido == "tras" else a["para"])
    vistos, fila = {semente}, [(semente, 0)]
    while fila:
        n, d = fila.pop(0)
        for m in adj[n]:
            if m not in vistos and d < max_saltos:
                vistos.add(m)
                fila.append((m, d + 1))
    return vistos


def escopo(g, ctx, raiz):
    comprometidos = {n for n in rastrear(g, raiz, "frente")} | {raiz}
    hosts = {g.nos[n].get("host") for n in comprometidos if g.nos[n].get("host")}
    contas = {n.split(":", 1)[1] for n in g.nos if n.startswith("conta:") and
              any(a["de"] == n and a["para"] in comprometidos for a in g.arestas)}
    matriz = []
    for h in sorted(ctx["telemetria"]):
        if h in hosts:
            estado, base = "comprometido", "relacao-comprovada"
        elif any(a["de"] == f"host:{h}" and a["base"] == "correlacao-entidade" for a in g.arestas):
            estado, base = "suspeito", "correlacao-entidade"
        else:
            estado, base = "desconhecido", None
        matriz.append({"entidade": f"host:{h}", "estado": estado, "base": base,
                       "telemetria": ctx["telemetria"][h] or ["nenhuma"]})
    for c in sorted(n.split(":", 1)[1] for n in g.nos if n.startswith(("conta:", "usuario:"))):
        nome = c
        if nome in contas:
            estado, base = "comprometido", "relacao-comprovada"
        elif any(g.nos[n].get("host") in hosts and f"usuario:{nome}" in g.nos and
                 g.nos[n]["evidencias"] & g.nos[f"usuario:{nome}"]["evidencias"] for n in comprometidos):
            estado, base = "suspeito", "correlacao-entidade"  # sessão do usuário rodou o processo; credencial não provada
        else:
            estado, base = "desconhecido", None
        matriz.append({"entidade": f"identidade:{nome}", "estado": estado, "base": base})
    potencial = sorted({alvo for c in contas for alvo in ctx["acesso_potencial"].get(c, {}).get("admin_em", [])})
    varridos = {v["alvo"]: v for v in ctx["varreduras"]}
    fila_prospectiva = []
    for alvo in potencial:
        if alvo in hosts:
            continue
        v = varridos.get(alvo)
        if not v or v["execucao"] != "completo":
            fila_prospectiva.append({"alvo": alvo, "situacao": "nao-varrido", "cobertura": (v or {}).get("cobertura")})
        elif v["cobertura"] != "verificada":
            fila_prospectiva.append({"alvo": alvo, "situacao": "ausencia-de-evidencia (R-V2), não 'limpo'"})
    pendencias = []
    if any(l["tipo"] == "necessario-nao-observado" for l in g.lacunas):
        pendencias.append("(a) há nó do escopo sem aresta de entrada explicada por mecanismo")
    if fila_prospectiva:
        pendencias.append(f"(d) {len(fila_prospectiva)} alvo(s) potencial(is) sem varredura com cobertura verificada")
    pendencias.append("(c) persistência: nenhum mecanismo identificado nos dados; não afirmar ausência")
    return {"observado": matriz, "contas_comprometidas": sorted(contas), "potencial": potencial,
            "fila_prospectiva": fila_prospectiva, "escopo_fechado": False, "pendencias": pendencias}


def vistas(g, eventos):
    timeline = [{"ts": e["ts"], "E": e["E"], "fonte": e["fonte"], "tipo": e["tipo"],
                 "entidade": e.get("host") or e.get("usuario")} for e in sorted(eventos, key=ts)]
    arvore = [f"{a['de']} --{a['rel']}--> {a['para']}" for a in g.arestas
              if a["rel"] == "originou" and a["de"].startswith("proc:")]
    lateral = [f"{a['de']} --autenticou-em [{a['mecanismo']}]--> {a['para']}" for a in g.arestas
               if a["rel"] == "autenticou-em" and a["de"].startswith("proc:")]
    attack = defaultdict(list)
    for n in g.nos.values():
        for f in n["fases"]:
            attack[(f["tatica"], f["tecnica"])].append({"no": n["id"], "evidencias": sorted(n["evidencias"]),
                                                        "versao": f["versao"], "justificativa": f["justificativa"]})
    narrativa = []
    for a in g.arestas:
        if a["base"] == "relacao-comprovada" and a["rel"] in ("originou", "conectou-a", "acessou", "autenticou-em"):
            narrativa.append(f"{a['de']} {a['rel']} {a['para']} ({a['confianca']}; {a['mecanismo']}; "
                             f"{', '.join(a['evidencias'])}) [{a['id']}]")
    for a in g.arestas:
        if a["base"] != "relacao-comprovada":
            narrativa.append(f"Pista, sem causalidade: {a['de']} {a['rel']} {a['para']} ({a['base']}, "
                             f"{a['confianca']}; {', '.join(a['evidencias'])}) [{a['id']}]")
    for l in g.lacunas:
        narrativa.append(f"Lacuna {l['id']} ({l['tipo']}) em {l['no']}: falta {l.get('requer', 'dado confiável')}; "
                         f"fecharia com {l['dados_que_fechariam']}.")
    return {"timeline": timeline, "arvore_processos": arvore, "cadeia_lateral": lateral,
            "matriz_attack": {f"{k[0]} {k[1]}": v for k, v in sorted(attack.items())}, "narrativa": narrativa}


def main():
    eventos = [json.loads(l) for l in Path(sys.argv[1]).read_text().splitlines() if l.strip()]
    ctx = json.loads(Path(sys.argv[2]).read_text())
    semente_e = sys.argv[3] if len(sys.argv) > 3 else "E-0004"
    g = construir(eventos, ctx)
    no_semente = next(n for n, d in g.nos.items() if semente_e in d["evidencias"] and d["tipo"] == "processo")
    tras = rastrear(g, no_semente, "tras")
    frente = rastrear(g, no_semente, "frente")
    raiz = min((n for n in tras if g.nos[n]["tipo"] == "processo"), key=lambda n: g.nos[n].get("ts", "9"))
    out = {"semente": {"evento": semente_e, "no": no_semente},
           "retrospectivo": sorted(tras), "prospectivo": sorted(frente),
           "nos": [{**n, "evidencias": sorted(n["evidencias"])} for n in g.nos.values()],
           "arestas": g.arestas, "lacunas": g.lacunas, "hipoteses_vetor_entrada": g.hipoteses,
           "escopo": escopo(g, ctx, raiz), "vistas": vistas(g, eventos)}
    json.dump(out, sys.stdout, ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
