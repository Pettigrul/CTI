"""Análises sobre o grafo: fases ATT&CK, detecções, requer/provê, alcance de acesso, vetor de entrada e escopo C15.

Nada aqui preenche etapa ausente: fase sem evidência fica `lacuna`, `nao-observado` (com cobertura verificada) ou
`hipotese`; recurso requerido e não provido vira lacuna `necessario-nao-observado` (R-G3), ou `nao-observavel`
quando o host não tem fonte que o registraria; alvo sem cobertura verificada é `desconhecido` (R-G5).
"""
import re
from collections import defaultdict

from .. import forma_estado
from ..evento import caminho, casa_filtro, normalizar_valor
from . import chaves as K
from .base import basename, epoch, host_de, limpar, mecanica, refs_ordenadas, sha8, teto

VERSAO_ATTACK = "20.1"
# Táticas ATT&CK Enterprise v20 (TA0005 = Stealth e TA0112 = Defense Impairment, desde a divisão da Defense Evasion).
TATICAS = [
    ("TA0043", "reconnaissance", "Reconnaissance", "in"),
    ("TA0042", "resource-development", "Resource Development", "in"),
    ("TA0001", "initial-access", "Initial Access", "in"),
    ("TA0002", "execution", "Execution", "through"),
    ("TA0003", "persistence", "Persistence", "in"),
    ("TA0004", "privilege-escalation", "Privilege Escalation", "through"),
    ("TA0005", "stealth", "Stealth", "in"),
    ("TA0112", "defense-impairment", "Defense Impairment", "in"),
    ("TA0006", "credential-access", "Credential Access", "through"),
    ("TA0007", "discovery", "Discovery", "through"),
    ("TA0008", "lateral-movement", "Lateral Movement", "through"),
    ("TA0009", "collection", "Collection", "out"),
    ("TA0011", "command-and-control", "Command and Control", "in"),
    ("TA0010", "exfiltration", "Exfiltration", "out"),
    ("TA0040", "impact", "Impact", "out"),
]
TATICA = {t[0]: {"id": t[0], "curto": t[1], "nome": t[2], "ukc": t[3]} for t in TATICAS}

# Regras de fase (comportamento observado -> técnica). `observado`: o evento é a própria técnica; `inferido`: a
# técnica é interpretação do evento. Fica aqui até existir `knowledge/curado/` próprio (pedido no relatório).
REGRAS_FASE = [
    {"id": "entrega-anexo-ativo", "quando": {"classe": "email", "acao": "recebido",
                                             "campos": {"arquivo.caminho": r"~\.(docm|xlsm|pptm|iso|img|lnk|hta|js|vbs)$"}},
     "nodo": {"tipo": "evento"}, "tecnica": "T1566.001", "tatica": "TA0001", "estado": "inferido",
     "justificativa": "anexo com macro ou contêiner executável entregue ao usuário"},
    {"id": "office-abre-macro", "quando": {"acao": "process_start",
                                           "campos": {"processo.nome": r"~^(winword|excel|powerpnt)\.exe$",
                                                      "processo.linha_comando": r"~\.(docm|xlsm|pptm)"}},
     "nodo": {"tipo": "processo", "campo": "processo.guid"}, "tecnica": "T1204.002", "tatica": "TA0002",
     "estado": "inferido", "justificativa": "o usuário abriu documento com macro"},
    {"id": "powershell-codificado", "quando": {"acao": "process_start",
                                               "campos": {"processo.nome": r"~^(powershell|pwsh)\.exe$",
                                                          "processo.linha_comando": r"~\s-(e|en|enc|encodedcommand)\s"}},
     "nodo": {"tipo": "processo", "campo": "processo.guid"}, "tecnica": "T1059.001", "tatica": "TA0002",
     "estado": "observado", "justificativa": "PowerShell executado com comando codificado"},
    {"id": "powershell-ofuscado", "quando": {"acao": "process_start",
                                             "campos": {"processo.nome": r"~^(powershell|pwsh)\.exe$",
                                                        "processo.linha_comando": r"~\s-(e|en|enc|encodedcommand)\s"}},
     "nodo": {"tipo": "processo", "campo": "processo.guid"}, "tecnica": "T1027.010", "tatica": "TA0005",
     "estado": "inferido", "justificativa": "comando em base64 esconde o conteúdo da linha de comando"},
    {"id": "c2-web", "quando": {"classe": "rede", "acao": "conexao",
                                "campos": {"processo.nome": r"~^(powershell|pwsh|rundll32|regsvr32|mshta)\.exe$",
                                           "dst_porta": ["443", "80", "8080"]}},
     "nodo": {"tipo": "processo", "campo": "processo.guid"}, "tecnica": "T1071.001", "tatica": "TA0011",
     "estado": "inferido", "justificativa": "interpretador abriu canal web de saída"},
    {"id": "lsass-acesso", "quando": {"acao": "process_access"},
     "nativo": {"winlog.event_data.TargetImage": r"~lsass\.exe$"},
     "nodo": {"tipo": "processo", "campo": "processo.guid"}, "tecnica": "T1003.001", "tatica": "TA0006",
     "estado": "observado", "justificativa": "handle aberto para a memória do LSASS"},
    {"id": "dump-arquivo", "quando": {"classe": "arquivo", "acao": "criado", "campos": {"arquivo.caminho": r"~\.dmp$"}},
     "nodo": {"tipo": "arquivo", "campo": "arquivo.caminho"}, "tecnica": "T1003.001", "tatica": "TA0006",
     "estado": "inferido", "justificativa": "arquivo de dump gravado em disco"},
    {"id": "run-key", "quando": {"classe": "registro", "acao": "valor_definido",
                                 "campos": {"registro.chave": r"~\\currentversion\\run(once)?\\"}},
     "nodo": {"tipo": "chave-registro", "campo": "registro.chave"}, "tecnica": "T1547.001", "tatica": "TA0003",
     "estado": "observado", "justificativa": "valor de autoexecução gravado na chave Run"},
    {"id": "credencial-de-outra-conta", "quando": {"acao": "logon_explicito"}, "diferente": ["usuario", "usuario.alvo"],
     "nodo": {"tipo": "evento"}, "tecnica": "T1078.002", "tatica": "TA0004", "estado": "inferido",
     "justificativa": "credencial de domínio de outra conta usada a partir da sessão do usuário"},
    {"id": "servico-instalado", "quando": {"acao": "servico_instalado"}, "nodo": {"tipo": "evento"},
     "tecnica": "T1543.003", "tatica": "TA0003", "estado": "observado", "justificativa": "serviço do Windows instalado"},
    {"id": "servico-execucao", "quando": {"acao": "servico_instalado"}, "nodo": {"tipo": "evento"},
     "tecnica": "T1569.002", "tatica": "TA0002", "estado": "inferido",
     "justificativa": "serviço instalado por sessão remota para executar binário"},
    {"id": "conta-criada", "quando": {"acao": "usuario_criado"}, "nodo": {"tipo": "evento"}, "tecnica": "T1136.002",
     "tatica": "TA0003", "estado": "observado", "justificativa": "conta criada"},
    {"id": "grupo-privilegiado", "quando": {"acao": ["grupo_alterado", "privilegio_concedido"]},
     "nodo": {"tipo": "evento"}, "tecnica": "T1098.007", "tatica": "TA0003", "estado": "observado",
     "justificativa": "conta adicionada a grupo"},
    {"id": "log-limpo", "quando": {"acao": "log_limpo"}, "nodo": {"tipo": "evento"}, "tecnica": "T1070.001",
     "tatica": "TA0112", "estado": "observado", "justificativa": "log de segurança limpo degrada a telemetria a jusante",
     "adultera": True},
    {"id": "exfil-web", "quando": {"classe": "http", "acao": "requisicao", "campos": {"http.metodo": ["POST", "PUT"]}},
     "minimo": {"bytes_out": 10_000_000}, "nodo": {"tipo": "evento"}, "tecnica": "T1041", "tatica": "TA0010",
     "estado": "inferido", "justificativa": "envio volumoso por HTTP(S) para destino externo"},
]
# Movimento lateral sustentado por mecanismo: rótulo no nó da sessão de destino.
FASE_LATERAL = {"tecnica": "T1021.002", "tatica": "TA0008", "estado": "inferido",
                "justificativa": "sessão remota aberta com credencial usada no host de origem (LogonGuid)"}

REQUER_PROVE = [
    {"id": "credencial-para-uso", "texto": "uso de credencial de outra conta requer material de credencial no host",
     "requer": {"quando": {"acao": "logon_explicito"}, "diferente": ["usuario", "usuario.alvo"],
                "recurso": "credencial@{host}"},
     "provem": [{"quando": {"acao": "process_access"}, "nativo": {"winlog.event_data.TargetImage": r"~lsass\.exe$"}},
                {"quando": {"classe": "arquivo", "acao": "criado", "campos": {"arquivo.caminho": r"~\.dmp$"}}}],
     "fontes": ["sysmon", "edr"], "tatica": "TA0006",
     "fechariam": "Sysmon EID 10/11 ou EDR no host de origem antes do uso da credencial"},
    {"id": "sessao-para-servico", "texto": "instalar serviço requer sessão autenticada no host",
     "requer": {"quando": {"acao": "servico_instalado"}, "recurso": "sessao@{host}"},
     "provem": [{"quando": {"classe": "autenticacao", "acao": "logon", "resultado": "sucesso"}}],
     "fontes": ["windows-security"], "tatica": "TA0004", "fechariam": "Windows Security 4624 no host do serviço"},
    {"id": "executor-para-envio", "texto": "envio de dados requer processo executor no host de origem",
     "requer": {"quando": {"classe": "http", "acao": "requisicao", "campos": {"http.metodo": ["POST", "PUT"]}},
                "minimo": {"bytes_out": 10_000_000}, "recurso": "processo@{host}"},
     "provem": [{"quando": {"classe": "processo", "acao": "process_start"}},
                {"quando": {"classe": "rede", "acao": "conexao"}}],
     "fontes": ["sysmon", "edr"], "tatica": "TA0002",
     "fechariam": "telemetria de endpoint (Sysmon EID 1/3 ou EDR) no host de origem do envio"},
    {"id": "coleta-para-envio", "texto": "exfiltração requer dados coletados ou preparados (staging)",
     "requer": {"quando": {"classe": "http", "acao": "requisicao", "campos": {"http.metodo": ["POST", "PUT"]}},
                "minimo": {"bytes_out": 10_000_000}, "recurso": "dados@{host}"},
     "provem": [{"quando": {"classe": "arquivo", "acao": "criado",
                            "campos": {"arquivo.caminho": r"~\.(zip|7z|rar|tar|gz|cab)$"}}},
                {"quando": {"classe": "arquivo", "acao": "lido"}}],
     "fontes": ["sysmon", "edr"], "tatica": "TA0009",
     "fechariam": "eventos de arquivo (Sysmon EID 11, auditoria de acesso a objeto) no host de origem"},
    {"id": "persistencia-para-reexecucao",
     "texto": "reexecução automática a partir de caminho gravável requer persistência",
     "requer": {"quando": {"acao": "process_start",
                           "campos": {"processo.pai_nome": ["userinit.exe", "services.exe", "taskeng.exe",
                                                            "taskhostw.exe"],
                                      "processo.linha_comando": r"~\\(users\\public|temp|appdata)\\"}},
                "recurso": "persistencia@{host}"},
     "provem": [{"quando": {"classe": "registro", "acao": "valor_definido",
                            "campos": {"registro.chave": r"~\\currentversion\\run"}}},
                {"quando": {"acao": "servico_instalado"}}],
     "fontes": ["sysmon", "windows-security"], "tatica": "TA0003",
     "fechariam": "Sysmon EID 13 ou Windows Security 4697/4698 antes da reexecução"},
]


# Famílias de fonte: o nome exigido por uma regra casa com qualquer fonte da família declarada no host.
# `winlogbeat` é o export composto (Sysmon + Security); `winsec` é apelido antigo de windows-security.
FAMILIAS_FONTE = {"sysmon": {"sysmon", "winlogbeat", "secops-udm"}, "edr": {"edr", "secops-udm"},
                  "windows-security": {"windows-security", "winsec", "winlogbeat", "secops-udm"},
                  "winsec": {"windows-security", "winsec", "winlogbeat", "secops-udm"}}


def cobre(exigidas, do_host):
    """Alguma fonte exigida (ou da família dela) está entre as fontes do host?"""
    do_host = set(do_host or ())
    return any(do_host & FAMILIAS_FONTE.get(f, {f}) for f in exigidas)


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def casa_regra(ev, regra):
    if not casa_filtro(ev, regra.get("quando") or {}):
        return False
    for path, rx in (regra.get("nativo") or {}).items():
        v = caminho(ev.get("nativo") or {}, path)
        if v is None or not re.search(rx.lstrip("~"), str(v), re.IGNORECASE):
            return False
    for campo, minimo in (regra.get("minimo") or {}).items():
        x = _num((ev.get("campos") or {}).get(campo))
        if x is None or x < minimo:
            return False
    dif = regra.get("diferente")
    if dif:
        c = ev.get("campos") or {}
        a, b = (normalizar_valor("usuario", c.get(x)) if c.get(x) else None for x in dif)
        if not a or not b or a == b:
            return False
    return True


def host_evento(ev, inventario=None):
    h = host_de(ev)
    if h:
        return h, "observado"
    ip = (ev.get("campos") or {}).get("src_ip")
    item = (inventario or {}).get(str(ip)) if ip else None
    if item:
        return normalizar_valor("host", item["host"] if isinstance(item, dict) else item), "inventario"
    return None, None


def fase(tatica, tecnica, estado, justificativa, fonte, refs):
    return {"versao_attack": VERSAO_ATTACK, "tatica": tatica, "tecnica": tecnica, "estado": estado,
            "justificativa": justificativa, "fonte": fonte, "sustentada_por": refs_ordenadas(refs, 10)}


def aplicar_fases(g, eventos, regras=None):
    """Rótulos de fase nos nós do grafo. Não cria nó: evento sem nó no grafo não recebe rótulo."""
    n = 0
    for ev in eventos:
        for r in regras or REGRAS_FASE:
            if not casa_regra(ev, r):
                continue
            nd = K.nodo(ev, r["nodo"])
            if not nd or nd["id"] not in g.nos:
                continue
            no = g.nos[nd["id"]]
            f = fase(r["tatica"], r["tecnica"], r["estado"], r["justificativa"], f"regra:{r['id']}", [ev["ev_ref"]])
            if not any((x["tecnica"], x["tatica"]) == (f["tecnica"], f["tatica"]) for x in no["fases"]):
                no["fases"].append(f)
                n += 1
            if no.get("avaliacao") in (None, "indeterminada"):
                no["avaliacao"] = "suspeita"
            if r.get("adultera"):
                no.setdefault("atributos", {})["adultera"] = True
    for a in g.lista_arestas():
        if a["rel"] == "moveu-para" and mecanica(a):
            for s in (x for x in g.lista_arestas() if x.get("chave") == "LogonGuid"
                      and set(x["sustentada_por"]) & set(a["sustentada_por"])):
                no = g.nos.get(s["para"])
                if no and not any(x["tecnica"] == FASE_LATERAL["tecnica"] for x in no["fases"]):
                    no["fases"].append(fase(FASE_LATERAL["tatica"], FASE_LATERAL["tecnica"], FASE_LATERAL["estado"],
                                            FASE_LATERAL["justificativa"], "regra:lateral-mecanismo",
                                            a["sustentada_por"]))
                    n += 1
    return n


# ---------------------------------------------------------------- pistas por entidade e inventário

def pistas(g, eventos, contexto=None, classes=("email", "http")):
    """Eventos sem chave (e-mail, proxy) entram como nó `evento` ligado por pista `correlacao-entidade` ao nó que
    compartilha a entidade, ou ao host pelo inventário. Nunca causal (R-V5)."""
    contexto = contexto or {}
    inv = contexto.get("inventario") or {}
    ref_ctx = contexto.get("ref")
    novas = 0
    indice = defaultdict(set)
    for nid, n in g.nos.items():
        if n["tipo"] in ("usuario", "dominio", "ip", "host", "url"):
            indice[(n["tipo"], n["valor"])].add(nid)
    for ev in eventos:
        if ev.get("classe") not in classes:
            continue
        nd = K.nodo(ev, {"tipo": "evento"})
        alvos = []
        for e in ev.get("entidades") or []:
            for nid in sorted(indice.get((e["tipo"], e["valor"]), ())):
                alvos.append((nid, [ev["ev_ref"]] + g.nos[nid]["sustentada_por"][:1], f"entidade {e['tipo']}"))
        h, origem = host_evento(ev, inv)
        if origem == "inventario":
            item = inv.get(str((ev.get("campos") or {}).get("src_ip")))
            ref = (item or {}).get("ref") if isinstance(item, dict) else None
            hid = f"host:{h}"
            g.add_no({"id": hid, "tipo": "host", "valor": h, "host": h, "rotulo": h, "base": "correlacao-entidade",
                      "estado": "indeterminado", "sustentada_por": [x for x in (ref or ref_ctx,) if x],
                      "ts": ev["ts"]})
            alvos.append((hid, [ev["ev_ref"]] + [x for x in (ref or ref_ctx,) if x], "inventario src_ip"))
        if not alvos and not g.nos.get(nd["id"]):
            continue
        if nd["id"] not in g.nos:
            g.add_no({**nd, "ts": ev["ts"], "base": "observado", "estado": "ocorreu", "sustentada_por": [ev["ev_ref"]],
                      "atributos": {"host_inferido": h} if origem == "inventario" else {}})
        ja = {(a["de"], a["para"]) for a in g.arestas.values()}
        for nid, refs, motivo in alvos:
            de, para = (nid, nd["id"])
            if (de, para) in ja:
                continue
            aid = "ar:" + sha8(de, para, "relacionado", "correlacao-entidade", motivo)
            if aid in g.arestas:
                continue
            g.add_aresta({"id": aid, "de": de, "para": para, "rel": "relacionado", "base": "correlacao-entidade",
                          "mecanismo": None, "chave": None, "motivo": motivo, "confianca": teto("correlacao-entidade"),
                          "estado": "indeterminado", "sustentada_por": refs_ordenadas(refs), "ts": ev["ts"],
                          "ts_de": ev["ts"]})
            novas += 1
    return novas


# ---------------------------------------------------------------- detecções (grafo.deteccoes)

def deteccoes(g, eventos):
    """Sobrepõe alertas ao grafo: ligação por mecanismo (ProcessGuid@host do alerta) ou só por entidade."""
    itens, cont = [], defaultdict(int)
    for ev in eventos:
        if ev.get("classe") != "alerta":
            continue
        c = ev.get("campos") or {}
        nd = K.nodo(ev, {"tipo": "evento"})
        nd["rotulo"] = limpar(c.get("alerta.nome") or "alerta", 60)
        ligados, ligacao = [], "nenhuma"
        h = host_de(ev)
        guid = str(c.get("processo.guid") or "").lower()
        pid = f"processo:{h}:{guid}" if h and guid else None
        if pid and pid in g.nos:
            ligados, ligacao = [pid], "mecanismo"
        elif h and f"host:{h}" in g.nos:
            ligados, ligacao = [f"host:{h}"], "entidade"
        else:
            for e in ev.get("entidades") or []:
                for nid in sorted(g.nos):
                    n = g.nos[nid]
                    if (n["tipo"], n.get("valor")) == (e["tipo"], e["valor"]) or (e["tipo"] == "host" and n.get("host") == e["valor"]
                                                                                   and n["tipo"] == "processo"):
                        ligados.append(nid)
                if ligados:
                    ligacao = "entidade"
                    ligados = sorted(set(ligados))[:5]
                    break
        cont[ligacao] += 1
        tec = c.get("tecnica_attack")
        fases = []
        if tec:
            tat = c.get("tatica_attack") or _tatica_padrao(tec)
            fases = [fase(tat, tec, "inferido", f"alerta: {nd['rotulo']}", "alerta", [ev["ev_ref"]])]
        g.add_no({**nd, "ts": ev["ts"], "base": "observado", "estado": "ocorreu", "avaliacao": "suspeita",
                  "sustentada_por": [ev["ev_ref"]], "fases": fases})
        for nid in ligados:
            base = "relacao-comprovada" if ligacao == "mecanismo" else "correlacao-entidade"
            g.add_aresta({"id": "ar:" + sha8(nd["id"], nid, "observado-em", base), "de": nd["id"], "para": nid,
                          "rel": "observado-em", "base": base,
                          "mecanismo": "ProcessGuid@host (alerta)" if ligacao == "mecanismo" else None,
                          "chave": "alerta-ProcessGuid" if ligacao == "mecanismo" else None,
                          "confianca": teto(base), "estado": "ocorreu" if ligacao == "mecanismo" else "indeterminado",
                          "sustentada_por": refs_ordenadas([ev["ev_ref"]] + g.nos[nid]["sustentada_por"][:1]),
                          "ts": ev["ts"], "ts_de": ev["ts"]})
            if g.nos[nid].get("avaliacao") in (None, "indeterminada"):
                g.nos[nid]["avaliacao"] = "suspeita"
        itens.append({"chave": ev["ev_ref"], "alerta": nd["rotulo"], "tecnica": tec, "ligacao": ligacao,
                      "nos": ligados, "ev_refs": [ev["ev_ref"]],
                      "base": "relacao-comprovada" if ligacao == "mecanismo" else
                      ("correlacao-entidade" if ligados else None)})
    return {"itens": itens, "contadores": dict(sorted(cont.items())),
            "nota": "a ordem das táticas é rótulo, não sequência obrigatória"}


_TATICA_POR_TECNICA = {"T1003": "TA0006", "T1059": "TA0002", "T1071": "TA0011", "T1566": "TA0001", "T1204": "TA0002",
                       "T1547": "TA0003", "T1543": "TA0003", "T1136": "TA0003", "T1098": "TA0003", "T1070": "TA0112",
                       "T1041": "TA0010", "T1567": "TA0010", "T1021": "TA0008", "T1078": "TA0004", "T1027": "TA0005"}


def _tatica_padrao(tecnica):
    return _TATICA_POR_TECNICA.get(str(tecnica).split(".")[0])


# ---------------------------------------------------------------- requer/provê (grafo.requer-prove)

def requer_prove(g, eventos, contexto=None, regras=None, tolerancia_s=2.0):
    """Lista requer/provê. Requisito sem provedor anterior no mesmo host vira lacuna (R-G3), nunca nó concreto."""
    contexto = contexto or {}
    inv, tele = contexto.get("inventario") or {}, contexto.get("telemetria")
    itens, lacunas = [], []
    for r in regras or REQUER_PROVE:
        provedores = defaultdict(list)
        for ev in eventos:
            if any(casa_regra(ev, p) for p in r["provem"]):
                h, _ = host_evento(ev, inv)
                if h:
                    provedores[h].append(ev)
        for ev in eventos:
            if not casa_regra(ev, r["requer"]):
                continue
            h, origem = host_evento(ev, inv)
            t = epoch(ev["ts"])
            prov = [p for p in provedores.get(h, []) if p["ev_ref"] != ev["ev_ref"]
                    and epoch(p["ts"]) <= t + tolerancia_s] if h else []
            recurso = r["requer"]["recurso"].replace("{host}", h or "?")
            nid = _no_do_evento(g, ev)
            item = {"chave": f"{r['id']}:{ev['ev_ref']}", "regra": r["id"], "recurso": recurso, "host": h,
                    "host_origem": origem, "requer": ev["ev_ref"], "no": nid,
                    "provido_por": refs_ordenadas([p["ev_ref"] for p in prov], 5), "tatica": r["tatica"],
                    "ev_refs": [ev["ev_ref"]], "base": "observado" if prov else None}
            if not prov:
                fontes_host = (tele or {}).get(h) if h else None
                if tele is not None and (h is None or fontes_host is None or not cobre(r["fontes"], fontes_host)):
                    classe, motivo = "nao-observavel", "insuficiente(sem-fonte)"
                else:
                    classe, motivo = "necessario-nao-observado", None
                lac = {"id": "lacuna:" + sha8(r["id"], ev["ev_ref"]), "tipo": "lacuna", "classe": classe,
                       "texto": f"{r['texto']}: {recurso} não observado", "dados_que_fechariam": r["fechariam"],
                       "no": nid, "motivo": motivo, "host": h, "tatica": r["tatica"], "regra": r["id"],
                       "sustentada_por": refs_ordenadas([ev["ev_ref"]] + ([contexto["ref"]] if contexto.get("ref")
                                                                          and classe == "nao-observavel" else []))}
                item["lacuna"] = lac["id"]
                lacunas.append(lac)
            itens.append(item)
    itens.sort(key=lambda i: i["chave"])
    lacunas.sort(key=lambda x: x["id"])
    return {"itens": itens, "lacunas": lacunas,
            "contadores": {"requisitos": len(itens), "sem_provedor": len(lacunas)}}


def _no_do_evento(g, ev):
    nid = f"evento:{ev['ev_ref']}"
    if nid in g.nos:
        return nid
    c = ev.get("campos") or {}
    h = host_de(ev)
    if c.get("processo.guid") and h:
        pid = f"processo:{h}:{str(c['processo.guid']).lower()}"
        if pid in g.nos:
            return pid
    return None


# ---------------------------------------------------------------- lacunas de adulteração e de fonte

def lacunas_contexto(g, eventos, contexto=None, inventario=None):
    """R-G4 (adulteração a partir do timestamp) e alvos sem fonte (nao-observavel)."""
    contexto = contexto or {}
    out = []
    for nid, n in sorted(g.nos.items()):
        if (n.get("atributos") or {}).get("adultera") and n.get("host"):
            out.append({"id": "lacuna:" + sha8("adulterada", nid), "tipo": "lacuna", "classe": "telemetria-adulterada",
                        "texto": f"telemetria de {n['host']} adulterada a partir de {n.get('ts')} ({n.get('rotulo')})",
                        "dados_que_fechariam": f"forense de disco ou EDR independente do log em {n['host']}",
                        "no": f"host:{n['host']}" if f"host:{n['host']}" in g.nos else nid,
                        "motivo": "insuficiente(adulterada)", "host": n["host"], "a_partir_de": n.get("ts"),
                        "tatica": "TA0112", "sustentada_por": n["sustentada_por"][:5]})
    tele = contexto.get("telemetria") or {}
    for h in sorted(tele):
        if not tele[h]:
            ref = contexto.get("ref")
            out.append({"id": "lacuna:" + sha8("sem-fonte", h), "tipo": "lacuna", "classe": "nao-observavel",
                        "texto": f"{h} sem nenhuma fonte de telemetria no caso",
                        "dados_que_fechariam": f"coleta de endpoint ou de logs de {h}",
                        "no": f"host:{h}" if f"host:{h}" in g.nos else None, "motivo": "insuficiente(sem-fonte)",
                        "host": h, "sustentada_por": [ref] if ref else []})
    return out


def adulterados(lacunas):
    """host -> ts a partir do qual ausências não sustentam não ocorrência (R-G4)."""
    out = {}
    for lac in lacunas:
        if lac["classe"] == "telemetria-adulterada" and lac.get("host"):
            ts = lac.get("a_partir_de") or ""  # sem início conhecido: adulterada desde sempre
            out[lac["host"]] = min(out.get(lac["host"], ts), ts)
    return out


# ---------------------------------------------------------------- alcance de acesso (grafo.alcance-acesso)

def alcance_acesso(eventos, contas, contexto=None):
    """Alvos que as contas alcançam: acesso observado nos eventos e acesso potencial no export (AD/IAM).
    O potencial nunca é evidência de comprometimento (P-37.2)."""
    contexto = contexto or {}
    contas = {normalizar_valor("usuario", c) for c in contas if c}
    obs = defaultdict(set)
    for ev in eventos:
        c = ev.get("campos") or {}
        u = normalizar_valor("usuario", c["usuario"]) if c.get("usuario") else None
        if u not in contas or ev.get("resultado") == "falha":
            continue
        if ev.get("classe") == "autenticacao" and ev.get("acao") == "logon" and host_de(ev):
            obs[(u, f"host:{host_de(ev)}")].add(ev["ev_ref"])
        elif ev.get("classe") == "app" and c.get("app.nome"):
            obs[(u, f"app:{str(c['app.nome']).lower()}")].add(ev["ev_ref"])
    itens = [{"chave": f"{u}->{alvo}", "conta": u, "alvo": alvo, "tipo": "observado", "ev_refs": refs_ordenadas(r, 5),
              "base": "observado"} for (u, alvo), r in sorted(obs.items())]
    export = contexto.get("acesso_potencial")
    sem_export = []
    for u in sorted(contas):
        item = (export or {}).get(u)
        if item is None:
            sem_export.append(u)
            continue
        for h in item.get("admin_em") or []:
            itens.append({"chave": f"{u}->host:{normalizar_valor('host', h)}#potencial", "conta": u,
                          "alvo": f"host:{normalizar_valor('host', h)}", "tipo": "potencial", "via": "admin",
                          "fonte": item.get("fonte"), "ev_refs": [x for x in (item.get("ref"),) if x], "base": "inferencia"})
        for a in item.get("apps") or []:
            itens.append({"chave": f"{u}->app:{str(a).lower()}#potencial", "conta": u, "alvo": f"app:{str(a).lower()}",
                          "tipo": "potencial", "via": "app", "fonte": item.get("fonte"),
                          "ev_refs": [x for x in (item.get("ref"),) if x], "base": "inferencia"})
    itens.sort(key=lambda i: i["chave"])
    notas = []
    if export is None:
        notas.append("sem dado de acesso (AD/IAM/BloodHound): blast radius potencial não avaliado (P-37.2)")
    elif sem_export:
        notas.append(f"contas sem entrada no export de acesso: {', '.join(sem_export)}")
    return {"itens": itens, "notas": notas}


# ---------------------------------------------------------------- hipóteses de vetor de entrada

def hipoteses_vetor(g, eventos, raizes, paradas):
    """Hipóteses concorrentes de vetor (C1), com evidência a favor, contra e lacunas. O código não as julga."""
    hs = []
    for raiz in sorted(raizes):
        no = g.nos.get(raiz)
        if not no:
            continue
        at = no.get("atributos") or {}
        user = normalizar_valor("usuario", at["usuario"]) if at.get("usuario") else None
        cmd = str(at.get("linha_comando") or "").lower()
        favor = []
        emails = [e for e in eventos if e.get("classe") == "email" and e["ts"] <= (no.get("ts") or "9")
                  and any(x["tipo"] == "usuario" and x["valor"] == user for x in e.get("entidades") or [])]
        anexos = [e for e in emails if basename((e.get("campos") or {}).get("arquivo.caminho") or "\x00").lower() in cmd]
        favor += [e["ev_ref"] for e in anexos]
        if anexos and at.get("origem"):
            favor.append(at["origem"])
        sess = [p["no"] for p in paradas if p["motivo"] == "entrada" and g.nos.get(p["no"], {}).get("tipo") == "sessao"]
        sess_refs = [ref for s in sess for ref in g.nos[s]["sustentada_por"][:1]]
        if anexos:
            hs.append(_hip("anexo-email", f"acesso inicial por anexo de e-mail aberto pelo usuário ({no.get('rotulo')})",
                           raiz, favor, [], ["escrita do anexo em disco pelo cliente de e-mail não observada"],
                           "evento de escrita do arquivo (Sysmon EID 11) ou do anexo salvo pelo cliente de e-mail",
                           "TA0001"))
        remotos = [e for e in eventos if e.get("classe") == "autenticacao" and e.get("acao") == "logon"
                   and str((e.get("campos") or {}).get("logon_tipo")) in ("3", "10") and user
                   and normalizar_valor("usuario", (e.get("campos") or {}).get("usuario") or "") == user
                   and e["ts"] <= (no.get("ts") or "9") and host_de(e) == no.get("host")]
        hs.append(_hip("sessao-remota", "acesso inicial por sessão remota com credencial válida", raiz,
                       [e["ev_ref"] for e in remotos], sess_refs,
                       [] if remotos else ["nenhum logon remoto do usuário observado antes da raiz"],
                       "4624 tipo 3/10 ou log de VPN/IdP com origem externa", "TA0001"))
        lac = [p["no"] for p in paradas if p["motivo"] == "lacuna"]
        # a alternativa "não observado" sempre concorre (ACH precisa de alternativas)
        lacunas = [f"origem de {g.nos[x].get('rotulo') or x} não explicada por mecanismo" for x in lac[:5]]
        lacunas += ["sem telemetria de navegação, VPN ou mídia removível na janela anterior à raiz"]
        hs.append(_hip("nao-observado", "vetor de entrada não observado (outro vetor ou etapa sem telemetria)",
                       raiz, no["sustentada_por"][:2], [], lacunas,
                       "telemetria do vetor (e-mail, web, VPN, mídia removível) na janela anterior à raiz", "TA0001"))
    vistos, out = set(), []
    for h in hs:
        if h["id"] not in vistos:
            vistos.add(h["id"])
            out.append(h)
    return out


def _hip(slug, texto, raiz, favor, contra, lacunas, faltante, tatica):
    return {"id": f"hipotese:vetor-{slug}", "tipo": "hipotese", "texto": texto, "base": "hipotese",
            "confianca": "nao-verificado", "status": "aberta", "raiz": raiz, "a_favor": refs_ordenadas(favor),
            "contra": refs_ordenadas(contra), "lacunas": lacunas, "mecanismo_faltante": faltante, "tatica": tatica,
            "estado": "hipotetico", "sustentada_por": refs_ordenadas(list(favor) + list(contra))}


# ---------------------------------------------------------------- escopo C15

ESTADOS_ESCOPO = ("comprometido", "suspeito", "nao-comprometido", "desconhecido")


def escopo(g, comprometidos, contexto, lacunas, alcance, adulterado):
    """Matriz entidade × estado (spec §4: comprometido | suspeito | nao-comprometido | desconhecido) com base e
    evidência; coluna `alcance` separa o observado do potencial (exposta | alcancavel). Pendências R-G6."""
    contexto = contexto or {}
    tele = contexto.get("telemetria") or {}
    varr = {normalizar_valor("host", v["alvo"]): v for v in contexto.get("varreduras") or []}
    comp_nos = {n for n in comprometidos if n in g.nos}
    hosts_comp = defaultdict(set)
    for nid in comp_nos:
        n = g.nos[nid]
        if n.get("host") and n["tipo"] != "host":
            hosts_comp[n["host"]].update(n["sustentada_por"][:2])
    for a in g.lista_arestas():
        if a["rel"] == "moveu-para" and mecanica(a) and g.nos.get(a["de"], {}).get("valor") in hosts_comp:
            hosts_comp[g.nos[a["para"]]["valor"]].update(a["sustentada_por"][:2])
    hosts_pista = defaultdict(set)
    for a in g.lista_arestas():
        if mecanica(a):
            continue
        for lado, outro in ((a["de"], a["para"]), (a["para"], a["de"])):
            n, o = g.nos.get(lado, {}), g.nos.get(outro, {})
            if n.get("tipo") == "host" and (outro in comp_nos or o.get("avaliacao") in ("suspeita", "maliciosa")):
                hosts_pista[n["valor"]].update(a["sustentada_por"][:2])
    # contas
    contas_comp, contas_exp = defaultdict(set), defaultdict(set)
    hosts_credencial = {n.get("host") for nid, n in g.nos.items() if nid in comp_nos and any(
        f["tatica"] == "TA0006" for f in n.get("fases") or [])}
    for a in g.lista_arestas():
        de, para = g.nos.get(a["de"], {}), g.nos.get(a["para"], {})
        if de.get("tipo") == "usuario" and para.get("tipo") == "sessao" and mecanica(a):
            if a["para"] in comp_nos:
                contas_comp[de["valor"]].update(a["sustentada_por"][:2])
            elif para.get("host") in hosts_credencial:
                contas_exp[de["valor"]].update(a["sustentada_por"][:2])
        if para.get("tipo") == "usuario" and a["de"] in comp_nos and mecanica(a):
            contas_comp[para["valor"]].update(a["sustentada_por"][:2])
    potencial = defaultdict(set)
    for it in alcance.get("itens") or []:
        if it["tipo"] == "potencial":
            potencial[it["alvo"]].update(it["ev_refs"])
    linhas = []
    todos_hosts = sorted(set(tele) | {n["valor"] for n in g.nos.values() if n["tipo"] == "host"} |
                         set(hosts_comp) | {a.split(":", 1)[1] for a in potencial if a.startswith("host:")})
    for h in todos_hosts:
        fontes = tele.get(h)
        v = varr.get(h)
        alc = "alcancavel" if f"host:{h}" in potencial else None
        refs_pot = sorted(potencial.get(f"host:{h}", ()))
        if h in hosts_comp:
            est, base, refs = "comprometido", "relacao-comprovada", sorted(hosts_comp[h])
            alc = "observado"
        elif h in hosts_pista:
            est, base, refs = "suspeito", "correlacao-entidade", sorted(hosts_pista[h])
        elif v and forma_estado(v.get("cobertura"))[0] == "verificada" and v.get("observacao") == "nao-observado" \
                and v.get("evidencia_benigna"):
            est, base, refs = "nao-comprometido", "observado", [x for x in (v.get("ref"), v["evidencia_benigna"]) if x]
        else:
            est, base, refs = "desconhecido", None, refs_pot or [x for x in (contexto.get("ref"),) if x]
        cob = "adulterada desde " + (adulterado[h] or "início desconhecido") if h in adulterado else (v or {}).get("cobertura") or (
            "insuficiente(sem-fonte)" if fontes == [] else "nao-verificada" if fontes else "desconhecida")
        linhas.append({"entidade": f"host:{h}", "tipo": "host", "estado": est, "base": base, "alcance": alc,
                       "telemetria": fontes if fontes is not None else None, "cobertura": cob,
                       "evidencias": refs[:6], "potencial_via": refs_pot[:3]})
    contas = sorted({n["valor"] for n in g.nos.values() if n["tipo"] == "usuario"} | set(contas_comp))
    for u in contas:
        if u in contas_comp:
            est, base, refs, alc = "comprometido", "relacao-comprovada", sorted(contas_comp[u]), "observado"
        elif u in contas_exp:
            est, base, refs, alc = "suspeito", "inferencia", sorted(contas_exp[u]), "exposta"
        else:
            refs = g.nos.get(f"usuario:{u}", {}).get("sustentada_por", [])[:2]
            est, base, alc = "desconhecido", None, None
        linhas.append({"entidade": f"usuario:{u}", "tipo": "usuario", "estado": est, "base": base, "alcance": alc,
                       "telemetria": None, "cobertura": "nao-verificada", "evidencias": list(refs)[:6]})
    for alvo in sorted(a for a in potencial if a.startswith("app:")):
        linhas.append({"entidade": alvo, "tipo": "app", "estado": "desconhecido", "base": None, "alcance": "alcancavel",
                       "telemetria": None, "cobertura": "desconhecida", "evidencias": sorted(potencial[alvo])[:3]})
    # R-G6
    pend, ok = [], []
    _, entrada = g.adj()
    lac_nos = {lac.get("no") for lac in lacunas}
    sem_entrada = [n for n in sorted(comp_nos) if not any(mecanica(a) for a in entrada.get(n, []))
                   and n not in lac_nos]
    (pend if sem_entrada else ok).append(
        f"(a) {len(sem_entrada)} nó(s) do escopo sem entrada por mecanismo nem lacuna nomeada" if sem_entrada
        else "(a) todo nó do escopo tem entrada por mecanismo ou lacuna nomeada")
    persist = sorted({nid for nid in comp_nos if any(f["tatica"] == "TA0003" for f in g.nos[nid].get("fases") or [])})
    (ok if persist else pend).append(
        f"(c) persistência identificada em {len(persist)} nó(s); lugares não procurados seguem sem cobertura declarada"
        if persist else "(c) persistência não identificada; não afirmar ausência sem cobertura declarada")
    fila = []
    for alvo in sorted(potencial):
        if not alvo.startswith("host:"):
            continue
        h = alvo.split(":", 1)[1]
        if h in hosts_comp:
            continue
        v = varr.get(h)
        if not v or v.get("execucao") != "completo":
            fila.append({"alvo": alvo, "situacao": "nao-varrido", "cobertura": (v or {}).get("cobertura")})
        elif forma_estado(v.get("cobertura"))[0] != "verificada":
            fila.append({"alvo": alvo, "situacao": "ausencia-de-evidencia (R-V2), não limpo",
                         "cobertura": v.get("cobertura")})
    if fila:
        pend.append(f"(d) {len(fila)} alvo(s) potencial(is) sem varredura com cobertura verificada")
    elif potencial:
        ok.append("(d) alvos potenciais varridos com cobertura verificada")
    else:
        pend.append("(d) alvos potenciais não enumerados: falta dado de acesso (AD/IAM)")
    pend_lac = [lac for lac in lacunas if lac["classe"] in ("necessario-nao-observado", "nao-observavel",
                                                             "telemetria-adulterada")]
    if pend_lac:
        pend.append(f"lacunas abertas no escopo: {len(pend_lac)}")
    linhas.sort(key=lambda x: (x["tipo"], x["entidade"]))
    contagem = defaultdict(int)
    for x in linhas:
        contagem[x["estado"]] += 1
    return {"matriz": linhas, "contagem": dict(sorted(contagem.items())),
            "observado": sorted(x["entidade"] for x in linhas if x["estado"] == "comprometido"),
            "potencial": sorted(potencial), "fila_prospectiva": fila, "pendencias": pend, "atendidos": ok,
            "escopo_fechado": not pend, "regra_reabertura": "(e) achado novo reabre o escopo e os dois rastreios"}
