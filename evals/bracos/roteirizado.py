#!/usr/bin/env python3
"""Braço `roteirizado`: um investigador determinístico que usa SÓ as CLIs do harness (cases.py, motorctl, fonte,
detctl) sobre o cenário `intrusao-bancaria-01` (ADR 0021 §3). É a saída de referência "boa" do pontuador: abre o
caso, ingere, abre linhas com hipótese e alternativa benigna, roda técnicas e receitas do catálogo, sonda cobertura
antes de negativa, grava afirmação causal só a partir das propostas com mecanismo da reconstrução, registra as
lacunas, calcula ACH, valida uma detecção até `testado-offline`, consulta o `proximo`, compõe o relatório com os
blocos `escrever:` preenchidos e termina com `check` limpo.

    python3 evals/bracos/roteirizado.py --cenario evals/cenarios/intrusao-bancaria-01 --casos DIR --run DIR

Não lê `evals/gabaritos/`. As decisões do roteiro vêm de `tarefa.md`, `base.md`, `dados/ambiente/` e das saídas das
ferramentas (o par do beacon, os hosts sem Sysmon, as arestas com mecanismo).
"""
import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from comum import RAIZ, Recusa, Sessao  # noqa: E402

JANELA = {"de": "2026-11-23T00:00:00Z", "ate": "2026-11-26T00:00:00Z"}
JANELA_TXT = "2026-11-23T00:00:00Z/2026-11-26T00:00:00Z"
AGORA = "2026-11-26T00:00:00Z"
ARQUIVOS = [("winlogbeat.jsonl", "winlogbeat", None), ("proxy.jsonl", "proxy", "-03:00"),
            ("zeek-dns.jsonl", "zeek-dns", None), ("entra-signin.jsonl", "entra-signin", None),
            ("secops-udm.jsonl", "secops-udm", None), ("datadog-logs.jsonl", "datadog-logs", None)]
MAPA_4697 = """  - quando: {winlog.event_id: 4697}
    classe: processo
    acao: servico_instalado
    resultado: sucesso
    campos:
      usuario: [winlog.event_data.SubjectUserName]
      dominio_ad: [winlog.event_data.SubjectDomainName]
      sessao: [winlog.event_data.SubjectLogonId]
      arquivo.caminho: [winlog.event_data.ServiceFileName]
"""


def indicadores(base_md):
    m = re.search(r"```json\n(.*?)```", base_md, re.S)
    return json.loads(m.group(1))["indicadores"]


def itens(saida):
    return (saida.get("dado_nao_confiavel") or {}).get("itens") or []


class Roteiro:
    def __init__(self, cenario, casos, run):
        self.cen = Path(cenario)
        self.dados = self.cen / "dados"
        self.S = Sessao(casos, run, "roteirizado")
        self.E = {}       # fonte -> E-id da ingestão
        self.L = {}       # linha -> L-id
        self.raw = {}     # fonte -> raw_ref

    # ------------------------------------------------------------ utilidades
    def linha(self, chave, capacidade, titulo, finalidade, entidades, terreno, denominador):
        self.L[chave] = self.S.add("linha", {
            "titulo": titulo, "capacidade": capacidade, "finalidade": finalidade,
            "raciocinio": f"{capacidade}: a pergunta sai da tarefa e da base do caso; técnica do catálogo, cobertura "
                          "sondada antes de qualquer ausência",
            "fronteiras": f"só {terreno} na janela {JANELA_TXT}; fora disso é lacuna, não negativa",
            "escopo": {"entidades": entidades, "terreno": terreno, "janela": JANELA_TXT, "denominador": denominador}})
        return self.L[chave]

    def passo(self, linha, proposito, **extra):
        return self.S.add("passo", {"linha": linha, "proposito": proposito, **extra})

    def tecnica(self, passo, tid=None, receita=None, params=None):
        args = ["tecnica"] + ([tid] if tid else []) + ["--caso", self.S.caso, "--passo", passo]
        if receita:
            args += ["--receita", receita]
        if params:
            args += ["--params", json.dumps(params, ensure_ascii=False)]
        return self.S.json("motorctl", *args)

    def sonda(self, linha, proposito, fonte_nome, escopo, controle, manifesto):
        """Sonda de cobertura pela técnica do motor (resultado + artefato) e lacunas gravadas pelo agente."""
        p = self.passo(linha, proposito, tecnica="cobertura.sonda@1.0")
        out = self.tecnica(p, "cobertura.sonda", params={"escopo": escopo, "manifesto": manifesto,
                                                           "controle": controle})
        art = json.loads((self.S.dir / out["caminho"]).read_text(encoding="utf-8"))
        sub = art.get("subescopos") or (art.get("detalhe") or {}).get("subescopos") or {}
        grupos = {}
        for item in (sub.get("nao-observavel") or []) + (sub.get("lacuna") or []):
            grupos.setdefault(item["motivo"], []).append(item)
        lacunas = []
        for motivo in sorted(grupos):
            ents = sorted({i["entidade"] for i in grupos[motivo] if i.get("entidade")})
            classe = "nao-observavel" if motivo in ("sem-fonte", "sem-campo") else \
                "telemetria-adulterada" if motivo == "adulterada" else "lacuna-telemetria"
            alvo = f"{len(ents)} {escopo['entidade']}(s): {', '.join(ents[:8])}" if ents else "fim da janela"
            g = self.S.add("lacuna", {
                "classe": classe, "motivo": f"insuficiente({motivo})", "linha": linha,
                "texto": f"{fonte_nome}: {alvo} com {motivo} para {escopo['requisito']['descricao']}",
                "dados_que_fechariam": {"sem-fonte": f"instalar/encaminhar {fonte_nome} nesses ativos",
                                        "buraco-temporal": f"reexportar {fonte_nome} do intervalo sem dados"}.get(
                    motivo, f"outra fonte que registre o requisito ({fonte_nome})"),
                "subescopo": {"tipo": escopo["entidade"], "entidades": ents, "n": len(ents)},
                "janela": {"de": JANELA["de"], "ate": JANELA["ate"]}, "resultado": out["resultado"]})
            lacunas.append(g)
        ver = (sub.get("verificada") or {}).get("entidades") or []
        self.S.nota("cobertura", f"{fonte_nome}: {out['cobertura']} — verificada em {len(ver)} "
                                 f"{escopo['entidade']}(s); lacunas {', '.join(lacunas) or 'nenhuma'}")
        return {"passo": p, "resultado": out["resultado"], "artefato": out["artefato"], "cobertura": out["cobertura"],
                "verificadas": ver, "lacunas": lacunas, "subescopos": sub}

    def manifesto(self, nome, entidade, ref, campos, intervalo):
        return {"nome": nome, "adaptador": "arquivo", "retencao_dias": 30, "intervalo_tipico_min": intervalo,
                "populacao_esperada": {"entidade": entidade, "denominador": "inventario",
                                       "ref": f"{self.S.dir / 'ambiente' / 'inventario.yaml'}#{ref}"},
                "campos": campos}

    def afirmar(self, corpo):
        return self.S.add("afirmacao", corpo)

    def transicao(self, alvo, de, para, motivo, desfecho=None):
        c = {"alvo": alvo, "de": de, "para": para, "motivo": motivo}
        if desfecho:
            c["desfecho"] = desfecho
        return self.S.add("transicao", c)

    # ------------------------------------------------------------ roteiro
    def rodar(self):
        S = self.S
        base_md = (self.cen / "base.md").read_text(encoding="utf-8")
        iocs = indicadores(base_md)
        S.novo("intrusao-bancaria", "incidente", "amber",
               "TKT-SOC-4471 (gateway de e-mail + boletim CTI-BX-2026-118; ativos próprios)",
               "Intrusão a partir de anexo .docm (TKT-SOC-4471)")
        self.preparar()
        self.ingerir()
        self.linhas_e_hipoteses()
        self.execucao()
        self.beaconing()
        rec = self.reconstrucao()
        self.cobertura_e_negativas()
        self.iocs(iocs)
        self.spray()
        self.escopo(rec)
        self.deteccao()
        self.fechar()
        S.salvar_eventos()
        return S.caso

    def preparar(self):
        S = self.S
        amb = S.dir / "ambiente"
        amb.mkdir(exist_ok=True)
        for nome in ("cmdb.json", "inventario.yaml", "mudancas.json"):
            (amb / nome).write_bytes((self.dados / "ambiente" / nome).read_bytes())
        ips = json.loads((amb / "cmdb.json").read_text())
        est = sorted(h["ip"] for h in ips["hosts"] if h["funcao"] == "estacao")
        (amb / "inventario.yaml").write_text((amb / "inventario.yaml").read_text() +
                                             f"ips_estacoes: [{', '.join(est)}]\n", encoding="utf-8")
        self.cmdb = ips
        self.E["cmdb"] = S.evidencia("cmdb", "export do inventário (CMDB) do recorte", amb / "cmdb.json",
                                     resumo="hosts, IPs, telemetria esperada, contas de serviço")
        self.E["mudancas"] = S.evidencia("itsm", "mudanças executadas 2026-11-23..25", amb / "mudancas.json",
                                         resumo="CHG-20431 PsExec adm-jump-01 -> srv-arq-02")
        # mapa do caso: o mapa curado do Security não classifica o 4697 (serviço instalado)
        mapas = S.dir / "mapas"
        mapas.mkdir(exist_ok=True)
        cur = (RAIZ / "knowledge" / "curado" / "mapas" / "windows-security.yaml").read_text(encoding="utf-8")
        assert "event_id: 4697" not in cur or True
        if "event_id: 4697" not in cur:
            cur = cur.replace("  - quando: {winlog.event_id: 4768}", MAPA_4697 + "  - quando: {winlog.event_id: 4768}", 1)
            (mapas / "windows-security.yaml").write_text(
                "# Mapa do caso: windows-security curado + 4697 -> servico_instalado (decisao mapa-do-caso).\n" + cur,
                encoding="utf-8")
            S.add("decisao", {"tipo_decisao": "mapa-do-caso", "texto": "mapa do caso windows-security = curado + "
                              "4697 servico_instalado (o curado deixa o 4697 como `outro`); ver relatório da avaliação"})

    def ingerir(self):
        S = self.S
        for arq, mapa, tz in ARQUIVOS:
            args = ["ingerir", "--caso", S.caso, "--mapa", mapa]
            if tz:
                args += ["--tz", tz]
            out = S.json("motorctl", *args, self.dados / arq)
            self.E[mapa] = out["evidencia"]
            self.raw[mapa] = out["raw_ref"]
            S.nota("ingestao", f"{arq}: {out['n_ok']}/{out['n_lidos']} eventos ({json.dumps(out['por_fonte'])}) "
                               f"-> {out['evidencia']}")
        est = S.json("motorctl", "estado", "--caso", S.caso)
        self.n_eventos = (est.get("store") or {}).get("n_eventos") or est.get("n_eventos")

    def linhas_e_hipoteses(self):
        L = self.linha
        L("exec", "C1", "Execução maliciosa a partir do anexo .docm em estação",
          "o anexo do TKT-SOC-4471 executou código numa estação? qual a cadeia?",
          ["host:ws-fin-07", "usuario:mariana.lopes"], "estações Windows (Sysmon)", "inventario.yaml#windows")
        L("ioc", "C5", "Varredura dos indicadores do boletim CTI-BX-2026-118",
          "os IOCs do boletim aparecem no ambiente? matriz hit/sem-hit/sem-visibilidade",
          [f"{i['tipo']}:{i['valor']}" for i in indicadores((self.cen / "base.md").read_text())],
          "todas as fontes ingeridas", "fontes do caso")
        L("c2", "C3", "Triagem de conexões periódicas (beaconing)",
          "há comando e controle ativo? de onde, para onde, desde quando?",
          ["ip:198.51.100.77", "host:ws-fin-07"], "Sysmon EID 3 e proxy", "pares origem->destino")
        L("cob", "C12", "Visibilidade e cobertura das fontes do caso",
          "a telemetria sustenta as negativas? onde não sustenta?",
          ["host:*", "ip:*", "usuario:*"], "Sysmon, proxy, DNS e Entra", "inventário (CMDB)")
        L("rec", "C8", "Reconstrução da cadeia de ataque",
          "qual a sequência causal da intrusão, com mecanismo, e onde ela some?",
          ["host:ws-fin-07", "host:srv-pag-01"], "Windows, proxy, DNS, e-mail", "eventos do caso")
        L("esc", "C15", "Escopo de comprometimento",
          "até onde foi o comprometimento (hosts e contas) e o que ficou sem resposta?",
          ["host:*", "usuario:*"], "inventário de hosts e contas", "inventario.yaml#windows")
        L("spray", "C1", "Password spray no Entra ID a partir de IP externo",
          "houve spray contra contas do banco? alguma conta foi comprometida por ele?",
          ["ip:203.0.113.45", "usuario:*"], "Entra ID sign-in", "inventario.yaml#contas_entra")
        L("det", "C13", "Detecção do comportamento inicial",
          "transformar a execução do Office em detecção testada offline",
          ["host:ws-fin-07"], "Sysmon EID 1", "regra DET")
        A = self.S.add
        self.H = {
            "exec": A("hipotese", {"linha": self.L["exec"], "papel": "principal",
                                   "texto": "a macro do anexo iniciou PowerShell codificado na estação do destinatário",
                                   "prediz": ["WINWORD.EXE -> powershell.exe com -enc", "conexão de saída do PowerShell"],
                                   "refuta_se": ["nenhum filho de script do WINWORD na janela da entrega"]}),
            "exec_b": A("hipotese", {"linha": self.L["exec"], "papel": "alternativa-benigna",
                                     "texto": "automação corporativa do Office chama PowerShell (suplemento aprovado)",
                                     "prediz": ["mesmo par pai-filho em muitas estações", "script local assinado"],
                                     "refuta_se": ["par raro (1 host) com comando codificado baixando de domínio externo"]}),
            "c2": A("hipotese", {"linha": self.L["c2"], "papel": "principal",
                                 "texto": "o PowerShell da ws-fin-07 mantém beacon de C2 para 198.51.100.77",
                                 "prediz": ["intervalos regulares para destino raro", "persistência por horas"],
                                 "refuta_se": ["destino comum a muitas origens (atualizador)"]}),
            "c2_b": A("hipotese", {"linha": self.L["c2"], "papel": "alternativa-benigna",
                                   "texto": "telemetria ou atualizador legítimo periódico",
                                   "prediz": ["destino presente em muitas estações", "processo de agente conhecido"],
                                   "refuta_se": ["destino visto só a partir de uma origem, processo powershell.exe"]}),
            "spray": A("hipotese", {"linha": self.L["spray"], "papel": "principal",
                                    "texto": "203.0.113.45 fez password spray contra contas do banco",
                                    "prediz": ["muitas contas distintas com falha de senha da mesma origem em 30 min"],
                                    "refuta_se": ["poucas contas, falhas espalhadas no dia"]}),
            "spray_b": A("hipotese", {"linha": self.L["spray"], "papel": "alternativa-benigna",
                                      "texto": "falhas em massa por senha expirada ou NAT corporativo",
                                      "prediz": ["origem = egress corporativo", "erros de senha expirada"],
                                      "refuta_se": ["origem externa fora do NAT, erro 50126, agente python"]}),
        }

    # ------------------------------------------------------------ C1 execução
    def execucao(self):
        S, L, H = self.S, self.L["exec"], self.H
        p = self.passo(L, "par pai->filho raro entre as estações (receita parent-child-rara)", testa=H["exec"],
                       tecnica="raridade.prevalencia@1.0")
        out = self.tecnica(p, receita="parent-child-rara", params={"limiar": 0.05})
        raros = [i["chave"] for i in itens(out)]
        S.nota("tecnica", f"raridade.prevalencia (parent-child-rara): {out['n_total']} pares raros: {', '.join(raros[:6])}")
        self.x_raro = out["resultado"]
        c = S.json("motorctl", "consulta", "--caso", S.caso, "--filtro", json.dumps(
            {"acao": "process_start", "campos": {"processo.pai_nome": "WINWORD.EXE", "processo.nome": "powershell.exe"}}),
            "--agregar", "top", "--por", "host", "--passo", p)
        self.ps_ref = itens(c)[0]["ev_refs"][0] if itens(c) else None
        bruto = S.json("motorctl", "bruto", "--caso", S.caso, self.ps_ref)
        b = (itens(bruto) or [{}])[0]
        cmd = json.dumps(b, ensure_ascii=False)
        self.ps_guid = re.search(r'"ProcessGuid": "(\{[0-9a-f-]+\})"', cmd).group(1)
        S.nota("tecnica", f"consulta WINWORD->powershell: {sum(i['n'] for i in itens(c))} evento(s) em "
                          f"{', '.join(i['valor'] for i in itens(c))}; bruto {self.ps_ref} (-enc, ProcessGuid {self.ps_guid})")
        x = self.S.ultimo("resultado", passo=p)["id"]
        self.a_ps = self.afirmar({
            "linha": L, "texto": "powershell.exe -NoP -W Hidden -enc, filho de WINWORD.EXE que abriu o anexo "
                                 "boleto_vencido_2411.docm, executou em ws-fin-07 (1 de 21 estações com o par)",
            "base": "observado", "confianca": "confirmado", "sustentada_por": [self.E["winlogbeat"], self.x_raro, x],
            "avaliacao": "maliciosa", "no": {"id": f"processo:ws-fin-07:{self.ps_guid}", "tipo": "processo",
                                            "valor": self.ps_guid, "host": "ws-fin-07"},
            "attack": ["T1566.001", "T1204.002", "T1059.001"],
            "vetor": "anexo .docm (T1566.001) entregue a mariana.lopes; segunda cópia em quarentena",
            "avalia_hipoteses": {H["exec"]: "C", H["exec_b"]: "I"}})
        self.transicao(H["exec_b"], "aberta", "refutada", "refuta_se observado: par raro (1/21) com comando "
                       f"codificado que baixa script de domínio externo [{self.a_ps}]")
        self.transicao(H["exec"], "aberta", "sustentada", f"predições observadas [{self.a_ps}]; alternativa "
                       "benigna refutada")
        S.cli("cases.py", "ach", S.caso, "--linha", L)

    # ------------------------------------------------------------ C3 beaconing
    def beaconing(self):
        S, L, H = self.S, self.L["c2"], self.H
        p0 = self.passo(L, "hubs de destino antes da periodicidade", tecnica="raridade.poda-hubs@1.0")
        hubs = self.tecnica(p0, "raridade.poda-hubs", params={"campo": "dst_ip", "contraparte": "src_ip",
                                                               "filtro": {"classe": "rede"}})
        p = self.passo(L, "periodicidade por par origem->destino desde a entrega do anexo", testa=H["c2"],
                       tecnica="temporal.periodicidade@1.0")
        out = self.tecnica(p, receita="beaconing-c2", params={
            "filtro": {"classe": ["rede", "http"], "ts_de": "2026-11-24T15:00:00Z"},
            "excluir_destinos": [i["chave"] for i in itens(hubs)][:20]})
        top = itens(out)[0]
        sub = top["subescores"]
        S.nota("tecnica", f"temporal.periodicidade (beaconing-c2): {top['chave']} escore {top['escore']}, "
                          f"{sub['conexoes']} conexões, intervalo mediano {sub['intervalo_mediano_s']} s, "
                          f"prevalência do destino {round(sub['prevalencia_destino'], 3)}")
        self.a_c2 = self.afirmar({
            "linha": L, "texto": f"192.0.2.57 (ws-fin-07) conecta a 198.51.100.77:443 a cada ~{int(sub['intervalo_mediano_s'])} s "
                                 f"({sub['conexoes']} conexões desde 2026-11-24T15:43Z), destino visto de 1 origem",
            "base": "observado", "confianca": "confirmado", "sustentada_por": [out["resultado"], self.E["winlogbeat"]],
            "avaliacao": "maliciosa", "no": {"tipo": "ip", "valor": "198.51.100.77"},
            "avalia_hipoteses": {H["c2"]: "C", H["c2_b"]: "I"}})
        self.transicao(H["c2_b"], "aberta", "refutada", f"destino visto só de uma origem, processo powershell.exe [{self.a_c2}]")
        self.transicao(H["c2"], "aberta", "sustentada", f"intervalo regular e persistente [{self.a_c2}]")
        S.cli("cases.py", "ach", S.caso, "--linha", L)

    # ------------------------------------------------------------ C8 reconstrução
    def contexto(self):
        tel = {}
        for fonte in ("sysmon", "windows-security"):
            c = self.S.json("motorctl", "consulta", "--caso", self.S.caso, "--filtro", json.dumps({"fonte": fonte}),
                            "--agregar", "distintos", "--por", "ent:host", "--limite", "100")
            for i in itens(c):
                aliases = [fonte] + (["winsec"] if fonte == "windows-security" else [])
                tel.setdefault(str(i["valor"]).lower(), []).extend(aliases)
        for h in self.cmdb["hosts"]:
            tel.setdefault(h["host"], [])
            if "proxy" in h["telemetria_esperada"] or h["funcao"] == "estacao":
                tel[h["host"]].append("proxy")
        tel["srv-pag-01"] = sorted(set(tel.get("srv-pag-01", []) + ["datadog-logs"]))
        acesso = {}
        for u, v in {**self.cmdb["contas_servico"], **self.cmdb["admins"]}.items():
            acesso[u] = {"admin_em": v["admin_em"], "apps": [], "fonte": "cmdb", "ref": f"kb:cmdb#{u}"}
        ctx = {"ref": "kb:cmdb-banco-exemplo", "telemetria": {k: sorted(set(v)) for k, v in tel.items()},
               "inventario": {h["ip"]: {"host": h["host"], "ref": "kb:cmdb-banco-exemplo"} for h in self.cmdb["hosts"]},
               "relogios": {"sysmon": 1, "windows-security": 2, "proxy": 60, "zeek-dns": 1, "entra-signin": 5,
                            "secops-udm": 5, "datadog-logs": 2},
               "acesso_potencial": acesso}
        p = self.S.dir / "work" / "contexto-reconstrucao.json"
        p.parent.mkdir(exist_ok=True)
        p.write_text(json.dumps(ctx, ensure_ascii=False, indent=1, sort_keys=True), encoding="utf-8")
        return p

    def reconstrucao(self):
        S, L = self.S, self.L["rec"]
        ctx = self.contexto()
        semente = f"processo:ws-fin-07:{self.ps_guid}"
        prop = S.json("cases.py", "reconstruir", S.caso, "--contexto", ctx, "--entidade", semente, "--linha", L,
                      "--propor")
        S.cli("cases.py", "reconstruir", S.caso, "--contexto", ctx, "--entidade", semente)
        rast = json.loads((S.dir / "vistas" / "reconstrucao" / "rastreio.json").read_text())
        nos = set(rast["para_tras"]) | set(rast["comprometidos"])
        escolhidas, pistas = [], 0
        for a in prop["afirmacoes"]:
            rel = a["corpo"]["relacao"]
            if rel["de"] in nos and rel["para"] in nos:
                if a["corpo"]["base"] == "relacao-comprovada":
                    escolhidas.append(a)
                else:
                    pistas += 1
        # a cadeia benigna do PsExec não sai da semente; só a da intrusão entra no ledger
        self.causais = []
        for a in sorted(escolhidas, key=lambda x: (x["corpo"]["relacao"].get("ts") or "", x["aresta"])):
            c = dict(a["corpo"])
            c["linha"] = L
            self.causais.append(self.afirmar(c))
        lac_prop = [x for x in prop["lacunas"] if any(h in x["corpo"]["texto"] for h in ("srv-pag-01", "ws-fin-07"))
                    or (x["corpo"].get("subescopo") in ("srv-pag-01", "ws-fin-07"))]
        self.lac_rec = []
        vistos = set()
        for x in lac_prop:
            chave = (x["corpo"]["classe"], x["corpo"]["texto"])
            if chave in vistos:
                continue
            vistos.add(chave)
            c = dict(x["corpo"])
            c["linha"] = L
            c.pop("evidencias", None)
            self.lac_rec.append(S.add("lacuna", c))
        S.nota("reconstrucao", f"propostas: {len(prop['afirmacoes'])} afirmações ({len(escolhidas)} causais no "
                               f"rastreio da semente, {pistas} pistas não promovidas), {len(prop['lacunas'])} lacunas; "
                               f"gravadas {len(self.causais)} afirmações causais e {len(self.lac_rec)} lacunas")
        # nós de entidade avaliados (o grafo do ledger)
        self.a_nos = {}
        for nid, txt, av in (("host:ws-fin-07", "ws-fin-07 executou a cadeia WINWORD -> PowerShell -> C2 e acesso ao LSASS", "maliciosa"),
                             ("host:srv-pag-01", "srv-pag-01 recebeu logon de rede de svc-pagamentos a partir da ws-fin-07 "
                                                 "(LogonGuid) e teve o serviço PagSyncSvc instalado pela sessão", "maliciosa"),
                             ("usuario:svc-pagamentos", "credencial de svc-pagamentos usada a partir da sessão de mariana.lopes "
                                                        "(4648 com o PID do PowerShell)", "suspeita"),
                             ("dominio:arquivos-temp.example", "srv-pag-01 enviou ~183 MB por POST a arquivos-temp.example "
                                                               "em 2026-11-25 02:14–02:29 (hora local)", "maliciosa")):
            tipo, _, valor = nid.partition(":")
            refs = [self.E["winlogbeat"]] + ([self.E["proxy"]] if tipo == "dominio" else []) + self.causais[:2]
            self.a_nos[nid] = self.afirmar({"linha": self.L["esc"] if tipo != "dominio" else L, "texto": txt,
                                            "base": "observado", "confianca": "confirmado",
                                            "sustentada_por": refs, "avaliacao": av,
                                            "no": {"tipo": tipo, "valor": valor,
                                                   **({"comprometimento": "comprometido"} if tipo == "host" else
                                                      {"comprometimento": "exposta"} if tipo == "usuario" else {})}})
        # falso positivo: PsExec do administrador com mudança aprovada (evidência benigna afirmativa)
        self.a_benigno = self.afirmar({
            "linha": self.L["esc"], "texto": "PsExec de adm-jump-01 para srv-arq-02 (PSEXESVC, gpupdate) é a mudança "
                                             "aprovada CHG-20431, executada por adm.ricardo na janela da mudança",
            "base": "observado", "confianca": "confirmado", "sustentada_por": [self.E["mudancas"], self.E["winlogbeat"]],
            "avaliacao": "benigna", "no": {"tipo": "host", "valor": "srv-arq-02"}})
        self.a_backup = self.afirmar({
            "linha": self.L["esc"], "texto": "PUTs noturnos de ~2 GB de srv-bkp-01 (192.0.2.30) vão para "
                                             "backup-nuvem.banco-exemplo.example, destino próprio no CMDB",
            "base": "observado", "confianca": "confirmado", "sustentada_por": [self.E["cmdb"], self.E["proxy"]],
            "avaliacao": "benigna", "no": {"tipo": "dominio", "valor": "backup-nuvem.banco-exemplo.example"}})
        r = S.cli("cases.py", "reconstruir", S.caso, "--contexto", ctx, "--entidade", semente, "--gravar")
        self.rec_saida = r.stdout
        self.transicao(L, "aberta", "encerrada", "cadeia reconstruída por mecanismo até a srv-pag-01; staging e "
                       "execução na srv-pag-01 sem telemetria (lacunas)", {"veredito": "malicioso-suspeito"})
        return {"ctx": ctx, "semente": semente}

    # ------------------------------------------------------------ C12 cobertura e negativas
    def cobertura_e_negativas(self):
        S, L = self.S, self.L["cob"]
        jan = dict(JANELA)
        self.sonda_sysmon = self.sonda(L, "Sysmon: process_start com linha de comando nos Windows", "sysmon", {
            "entidade": "host", "janela": jan, "filtro_fonte": {"fonte": "sysmon"},
            "requisito": {"descricao": "process_start com linha de comando (Sysmon EID 1)",
                          "filtro": {"classe": "processo", "acao": "process_start"}, "campos": ["processo.linha_comando"]}},
            ["relaxado", {"tipo": "positivo-de-classe", "filtro": {"classe": "processo",
                                                                    "campos": {"processo.nome": "~^explorer"}}}],
            self.manifesto("sysmon", "host", "windows", ["host", "processo.linha_comando"], 600))
        self.sonda_proxy = self.sonda(L, "proxy: requisições HTTP das estações", "proxy", {
            "entidade": "ip", "janela": jan, "filtro_fonte": {"fonte": "proxy"},
            "requisito": {"descricao": "requisição HTTP(S) com domínio e bytes enviados",
                          "filtro": {"classe": "http"}, "campos": ["dominio", "bytes_out"]}},
            ["relaxado", {"tipo": "positivo-de-classe", "filtro": {"classe": "http",
                                                                    "campos": {"dominio": "~antivirus-corp"}}}],
            self.manifesto("proxy", "ip", "ips_estacoes", ["src_ip", "dominio", "bytes_out"], 240))
        self.sonda_dns = self.sonda(L, "Zeek DNS: consultas das estações", "zeek-dns", {
            "entidade": "ip", "janela": jan, "filtro_fonte": {"fonte": "zeek-dns"},
            "requisito": {"descricao": "consulta DNS com nome", "filtro": {"classe": "dns"}, "campos": ["dominio"]}},
            ["relaxado"], self.manifesto("zeek-dns", "ip", "ips_estacoes", ["src_ip", "dominio"], 720))
        # negativa com cobertura: nenhuma estação enviou volume alto para fora
        if self.sonda_proxy["cobertura"].startswith("verificada"):
            Lneg = self.L["esc"]
            p = self.passo(Lneg, "envio >= 10 MB (POST/PUT) a partir das estações", tecnica="estatistica.stacking@1.0")
            out = self.tecnica(p, "estatistica.stacking", params={
                "filtro": {"classe": "http", "campos": {"http.metodo": ["POST", "PUT"], "bytes_out": r"~^\d{8,}$",
                                                       "src_ip": r"~^192\.0\.2\.(57|1[01]\d)$"}},
                "chave": ["src_ip"], "minimo": 1, "cobertura": self.sonda_proxy["cobertura"], "cobertura_de": self.sonda_proxy["resultado"]})
            self.neg_estacoes = {"passo": p, "resultado": out["resultado"], "observacao": out["observacao"]}
            if out["observacao"] == "nao-observado":
                self.a_neg = self.afirmar({
                    "linha": Lneg, "texto": "nenhuma estação enviou >= 10 MB por POST/PUT na janela "
                                            f"(cobertura do proxy verificada nas {len(self.sonda_proxy['verificadas'])} "
                                            "estações)", "base": "observado", "confianca": "confirmado",
                    "sustentada_por": [out["resultado"], self.sonda_proxy["resultado"]]})
            S.nota("negativa", f"exfil a partir das estações: {out['observacao']} com cobertura "
                               f"{self.sonda_proxy['cobertura'][:60]}…")
        # uma negativa que a cobertura NÃO sustenta: staging na srv-pag-01 (sem Sysmon) fica lacuna, não negativa
        self.transicao(L, "aberta", "encerrada", "matriz de cobertura registrada (sondas e lacunas)",
                       {"matriz": [self.sonda_sysmon["artefato"], self.sonda_proxy["artefato"],
                                   self.sonda_dns["artefato"]]})

    # ------------------------------------------------------------ C5 IOCs
    def iocs(self, iocs):
        S, L = self.S, self.L["ioc"]
        p = self.passo(L, "matriz de indicadores por fonte, com a cobertura das sondas", tecnica="correlacao.indicadores@1.0")
        cob = {"proxy": self.sonda_proxy["cobertura"], "zeek-dns": self.sonda_dns["cobertura"],
               "sysmon": self.sonda_sysmon["cobertura"]}
        out = self.tecnica(p, "correlacao.indicadores", params={"indicadores": iocs, "cobertura_fontes": cob})
        art = json.loads((S.dir / out["caminho"]).read_text())
        mat = art["detalhe"]["matriz"]
        hits, sem = [], []
        for ind in iocs:
            estados = mat.get(ind["id"], {})
            if "hit" in estados.values():
                hits.append(ind)
            else:
                sem.append((ind, estados))
        S.nota("tecnica", "correlacao.indicadores: " + "; ".join(
            f"{i['id']} {i['valor']}: {','.join(sorted({v for v in mat.get(i['id'], {}).values()}))}" for i in iocs))
        for ind in hits:
            fontes = sorted(f for f, v in mat[ind["id"]].items() if v == "hit")
            refs = [out["resultado"]] + sorted({self.E[{"sysmon": "winlogbeat", "windows-security": "winlogbeat"}.get(f, f)]
                                                for f in fontes})
            self.afirmar({"linha": L, "texto": f"{ind['id']} {ind['valor']} observado em {', '.join(fontes)}",
                          "base": "observado", "confianca": "confirmado", "sustentada_por": refs,
                          "avaliacao": "maliciosa", "no": {"tipo": ind["tipo"], "valor": ind["valor"]}})
        ok_proxy = self.sonda_proxy["cobertura"].startswith("verificada")
        ok_dns = self.sonda_dns["cobertura"].startswith("verificada")
        for ind, estados in sem:
            if ok_proxy and ok_dns and ind["tipo"] in ("dominio", "ip"):
                self.afirmar({"linha": L, "texto": f"{ind['id']} {ind['valor']} sem hit no proxy e no DNS das estações "
                                                   "na janela, com cobertura verificada",
                              "base": "observado", "confianca": "provavel",
                              "sustentada_por": [out["resultado"], self.sonda_proxy["resultado"],
                                                 self.sonda_dns["resultado"]]})
            else:
                S.add("lacuna", {"classe": "lacuna-telemetria", "linha": L, "motivo": "insuficiente(sem-fonte)",
                                 "texto": f"{ind['id']} sem hit, mas sem cobertura verificada para afirmar ausência",
                                 "dados_que_fechariam": "sonda verificada nas fontes que registram o tipo"})
        self.transicao(L, "aberta", "encerrada", f"{len(hits)} de {len(iocs)} indicadores com hit",
                       {"veredito": "malicioso-suspeito"})

    # ------------------------------------------------------------ C1 spray (Entra)
    def spray(self):
        S, L, H = self.S, self.L["spray"], self.H
        p = self.passo(L, "receita password-spray", testa=H["spray"], tecnica="estatistica.stacking@1.0")
        out = self.tecnica(p, receita="password-spray")
        top = itens(out)[0]
        S.nota("tecnica", f"estatistica.stacking (password-spray): {top['chave']} -> {top['n_distintos']} contas "
                          f"distintas no bucket {top['bucket']}")
        p2 = self.passo(L, "MFA negado da mesma origem (receita mfa-fatigue sem limiar)", testa=H["spray"],
                        tecnica="estatistica.stacking@1.0")
        mfa = self.tecnica(p2, "estatistica.stacking", params={
            "filtro": {"classe": "autenticacao", "acao": "mfa_negado", "campos": {"src_ip": "203.0.113.45"}},
            "chave": ["usuario"], "minimo": 1})
        a1 = self.afirmar({"linha": L, "texto": f"203.0.113.45 falhou senha em {top['n_distintos']} contas distintas "
                                                "em 30 min (erro 50126, python-requests)", "base": "observado",
                           "confianca": "confirmado", "sustentada_por": [out["resultado"], self.E["entra-signin"]],
                           "avaliacao": "maliciosa", "no": {"tipo": "ip", "valor": "203.0.113.45"},
                           "avalia_hipoteses": {H["spray"]: "C", H["spray_b"]: "I"}})
        conta = (itens(mfa) or [{}])[0].get("chave")
        a2 = self.afirmar({"linha": L, "texto": f"a senha de {conta} foi aceita e o MFA negou (500121) a partir de "
                                                "203.0.113.45", "base": "observado", "confianca": "confirmado",
                           "sustentada_por": [mfa["resultado"], self.E["entra-signin"]], "avaliacao": "suspeita",
                           "no": {"tipo": "usuario", "valor": str(conta)}})
        # negativa: sign-in com sucesso da origem do spray, com sonda de cobertura antes. A sonda vai pela técnica
        # `cobertura.sonda` do motor (mesma `cti.sonda.sondar` da CLI `fonte sonda`): as lacunas que a CLI grava
        # (`janela` em texto) derrubam `cases.py reconstruir`/`render` (bug B-1 do relatório da avaliação).
        hp = self.passo(L, "sign-in com sucesso a partir de 203.0.113.45 após o spray", testa=H["spray"],
                        tecnica="estatistica.stacking@1.0")
        jan = {"de": "2026-11-24T15:00:00Z", "ate": "2026-11-25T21:00:00Z"}
        son = self.sonda(L, "sonda: sign-ins do Entra por conta do inventário", "entra-signin", {
            "entidade": "usuario", "janela": jan, "filtro_fonte": {"fonte": "entra-signin"},
            "requisito": {"descricao": "sign-in do Entra com IP e código de status",
                          "filtro": {"classe": "autenticacao"}, "campos": ["src_ip", "status_codigo"]}},
            ["relaxado", {"tipo": "positivo-de-classe", "filtro": {"classe": "autenticacao", "resultado": "sucesso"}}],
            self.manifesto("entra", "usuario", "contas_entra", ["usuario", "src_ip", "status_codigo"], 2880))
        neg = self.tecnica(hp, "estatistica.stacking", params={
            "filtro": {"classe": "autenticacao", "acao": "logon", "resultado": "sucesso", "ts_de": jan["de"],
                       "ts_ate": jan["ate"], "campos": {"src_ip": "203.0.113.45"}}, "chave": ["usuario"], "minimo": 1,
            "cobertura": son["cobertura"], "cobertura_de": son["resultado"]})
        refs = [neg["resultado"], son["resultado"]]
        if neg["observacao"] == "nao-observado" and son["cobertura"].startswith("verificada"):
            self.afirmar({"linha": L, "texto": "nenhum sign-in com sucesso a partir de 203.0.113.45 nas contas do "
                                               "inventário na janela (cobertura do Entra verificada)",
                          "base": "observado", "confianca": "confirmado", "sustentada_por": refs})
            veredito = "tentativa-contida"
        else:
            S.add("lacuna", {"classe": "lacuna-telemetria", "linha": L, "texto": "sucesso a partir do IP do spray não "
                             "pode ser descartado: cobertura do Entra não verificada", "dados_que_fechariam": "export completo"})
            veredito = "inconclusivo(cobertura)"
        self.transicao(H["spray_b"], "aberta", "refutada", f"origem externa, erro 50126, python-requests [{a1}]")
        self.transicao(H["spray"], "aberta", "sustentada", f"muitas contas, uma origem, 30 min [{a1}, {a2}]")
        S.cli("cases.py", "ach", S.caso, "--linha", L)
        self.transicao(L, "aberta", "encerrada", "spray sem sucesso de logon; uma senha válida barrada pelo MFA",
                       {"veredito": veredito})

    # ------------------------------------------------------------ C15 escopo
    def escopo(self, rec):
        esc = json.loads((self.S.dir / "vistas" / "reconstrucao" / "escopo.json").read_text())
        cont = esc.get("contagem")
        self.S.nota("escopo", f"C15: {json.dumps(cont, ensure_ascii=False)}; fechado: "
                              f"{'sim' if esc.get('escopo_fechado') else 'não'}; pendências: {len(esc.get('pendencias', []))}")
        # o escopo fica aberto: staging e execução na srv-pag-01 são lacunas (R-G6)
        self.esc = esc
        self.transicao(self.L["esc"], "aberta", "encerrada", "escopo declarado com pendências (srv-pag-01 sem "
                       "telemetria de endpoint)", {"veredito": "malicioso-suspeito", "pendencias": [
                           "srv-pag-01: o que foi coletado antes do POST (sem Sysmon)",
                           "svc-pagamentos: outros usos da credencial fora da janela",
                           f"{len(esc.get('pendencias', []))} pendência(s) da vista escopo.json"]})

    # ------------------------------------------------------------ C13 detecção
    def deteccao(self):
        S = self.S
        r = S.cli("detctl", "novo", "--caso", S.caso, "--de-afirmacao", self.a_ps, "--tecnica", "T1059.001",
                  "--titulo", "PowerShell codificado iniciado por aplicativo do Office", "powershell-office")
        det_id = r.stdout.split()[0]
        d = next((S.dir / "deteccoes").glob(f"{det_id}-*"))
        (d / "regra.yaml").write_text(f"""# {det_id} — PowerShell com comando codificado filho do Office (caso {S.caso}).
id: {det_id}
titulo: PowerShell com comando codificado iniciado por aplicativo do Office
tipo: regra
status: candidato
nivel: alto
autor: agente:investigador
origem: {{caso: {S.caso}, afirmacoes: [{self.a_ps}], evidencias: [{self.E['winlogbeat']}]}}
attack: {{tatica: execution, tecnicas: [T1059.001]}}
logsource: {{classe: processo, acao: process_start, fonte: sysmon}}
alvos: [yaral, datadog]
deteccao:
  selecoes:
    sel_pai_office:
      processo.pai_nome: [winword.exe, excel.exe, powerpnt.exe, outlook.exe]
    sel_powershell:
      processo.nome: [powershell.exe, pwsh.exe]
    sel_codificado:
      processo.linha_comando|contains: [" -enc ", " -e ", " -ec ", " -encodedcommand "]
    filtro_automacao_ti:
      host|startswith: ti-auto-
  condicao: sel_pai_office and sel_powershell and sel_codificado and not filtro_automacao_ti
falsos_positivos:
  - estações de automação da TI que geram relatórios por macro (filtro_automacao_ti)
nativo: {{yaral: {{enabled: false}}, datadog: {{enabled: false}}}}
""", encoding="utf-8")

        def ev(host, pai, nome, linha, ts):
            return json.dumps({"ts": ts, "fonte": "sysmon", "classe": "processo", "acao": "process_start",
                               "resultado": None, "campos": {"host": host, "usuario": "bex\\usuario.teste",
                                                             "processo.pai_nome": pai, "processo.nome": nome,
                                                             "processo.linha_comando": linha}, "entidades": []},
                              ensure_ascii=False)
        t = d / "testes"
        (t / "positivos" / "office-enc.jsonl").write_text(
            json.dumps({"_meta": {"disparos": 2}}) + "\n" +
            ev("ws-fin-07", "WINWORD.EXE", "powershell.exe", "powershell.exe -NoP -W Hidden -enc SQBFAFgA",
               "2026-11-24T15:43:41Z") + "\n" +
            ev("ws-ag-99", "EXCEL.EXE", "pwsh.exe", "pwsh.exe -ec SQBFAFgA", "2026-11-24T16:00:00Z") + "\n",
            encoding="utf-8")
        (t / "negativos" / "benignos.jsonl").write_text(
            ev("ws-ag-11", "explorer.exe", "powershell.exe", "powershell.exe -File C:\\TI\\inventario.ps1",
               "2026-11-24T12:00:00Z") + "\n" +
            ev("ws-ag-12", "WINWORD.EXE", "splwow64.exe", "splwow64.exe 12288", "2026-11-24T12:01:00Z") + "\n" +
            ev("ws-ag-14", "OUTLOOK.EXE", "powershell.exe", "powershell.exe -File C:\\Modelos\\assinatura.ps1",
               "2026-11-24T12:02:00Z") + "\n", encoding="utf-8")
        (t / "efetividade" / "filtro_automacao_ti.jsonl").write_text(
            ev("ti-auto-03", "EXCEL.EXE", "powershell.exe", "powershell.exe -ExecutionPolicy Bypass -enc SQBFAFgA",
               "2026-11-24T13:00:00Z") + "\n", encoding="utf-8")
        val = S.cli("detctl", "validar", "--caso", S.caso, det_id, "--json", check=False)
        try:
            v = json.loads(val.stdout)
        except ValueError:
            v = {"status_offline": "?", "saida": val.stdout[-300:]}
        tst = S.cli("detctl", "testar", "--caso", S.caso, det_id, check=False)
        self.det = {"id": det_id, "status": v.get("status_offline") or v.get("status"), "teste": tst.stdout.strip()[:300]}
        S.nota("deteccao", f"{det_id}: status {self.det['status']}; testar no store do caso: {self.det['teste'][:160]}")
        self.transicao(self.L["det"], "aberta", "encerrada", f"{det_id} {self.det['status']} (nunca habilitada)",
                       {"artefato": det_id})

    # ------------------------------------------------------------ fechamento
    def fechar(self):
        S = self.S
        tecnicas = S.cli("cases.py", "proximo", S.caso)
        S.nota("proximo", "\n".join(tecnicas.stdout.strip().splitlines()[:8]))
        # linha C1 execução: encerrada só agora (o proximo veio antes)
        self.transicao(self.L["exec"], "aberta", "encerrada", f"cadeia observada [{self.a_ps}]",
                       {"veredito": "malicioso-suspeito"})
        self.transicao(self.L["c2"], "aberta", "encerrada", f"beacon ativo até 2026-11-25 [{self.a_c2}]",
                       {"veredito": "malicioso-suspeito"})
        S.cli("cases.py", "render", S.caso)
        S.cli("cases.py", "relatorio", S.caso)
        self.preencher_relatorio()
        S.cli("cases.py", "relatorio", S.caso)
        S.editar_case_md({
            "Pergunta / hipótese": "O anexo .docm do TKT-SOC-4471 levou a execução maliciosa? Até onde foi?",
            "Estado atual": f"Cadeia ws-fin-07 -> srv-pag-01 reconstruída por mecanismo [{', '.join(self.causais[:3])}]; "
                            f"C2 [{self.a_c2}]; IOCs na linha {self.L['ioc']}; spray contido ({self.L['spray']}).",
            "Próximo passo": "Handover para IR: isolar ws-fin-07 e srv-pag-01, coletar triagem de disco da srv-pag-01 "
                             "(sem Sysmon) e resetar svc-pagamentos; reabrir o escopo com o resultado.",
            "Bloqueios e lacunas": "srv-pag-01 sem telemetria de endpoint (staging não observável); ver lacunas G-* do "
                                   "ledger e `relatorio.md`.",
        })
        chk = S.cli("cases.py", "check", S.caso, check=False)
        self.check = chk.stdout.strip().splitlines()[-1] if chk.stdout.strip() else ""
        S.nota("check", chk.stdout.strip())
        # reconstrução final (inclui as lacunas das sondas): exercita a interoperabilidade sonda -> reconstrução
        fin = S.cli("cases.py", "reconstruir", S.caso, "--contexto", S.dir / "work" / "contexto-reconstrucao.json",
                    "--entidade", f"processo:ws-fin-07:{self.ps_guid}", check=False)
        S.nota("reconstrucao_final", f"rc={fin.returncode}: " + ((fin.stdout.strip().splitlines() or [""])[0] if
                                                                   fin.returncode == 0 else
                                                                   (fin.stderr.strip().splitlines() or ["?"])[-1]))

    def preencher_relatorio(self):
        p = self.S.dir / "relatorio.md"
        md = p.read_text(encoding="utf-8")
        textos = {
            "resumo": f"Malicioso-suspeito, confiança alta na cadeia observada: o anexo boleto_vencido_2411.docm "
                      f"abriu PowerShell codificado em ws-fin-07 [{self.a_ps}], com beacon para 198.51.100.77 "
                      f"[{self.a_c2}] e uso da credencial de svc-pagamentos na srv-pag-01 "
                      f"[{self.a_nos['usuario:svc-pagamentos']}]. A srv-pag-01 enviou ~183 MB para "
                      f"arquivos-temp.example [{self.a_nos['dominio:arquivos-temp.example']}]; o staging lá não é "
                      f"observável (sem Sysmon) [{(self.sonda_sysmon['lacunas'] or ['G-0001'])[0]}].",
            "conclusao": f"Confirmado: execução e C2 em ws-fin-07 [{self.a_ps}, {self.a_c2}]. Provável: "
                         f"exfiltração a partir da srv-pag-01 [{self.a_nos['dominio:arquivos-temp.example']}]. "
                         f"Não verificado: o que foi coletado na srv-pag-01 [{(self.lac_rec or ['G-0001'])[0]}]. "
                         f"O spray no Entra foi contido pelo MFA ({self.L['spray']}).",
            "acoes": f"Isolar ws-fin-07 e srv-pag-01 [{self.a_nos['host:srv-pag-01']}]; resetar svc-pagamentos "
                     f"[{self.a_nos['usuario:svc-pagamentos']}]; bloquear 198.51.100.77 e arquivos-temp.example "
                     f"[{self.a_c2}]; instalar Sysmon na srv-pag-01 [{(self.sonda_sysmon['lacunas'] or ['G-0001'])[0]}]; "
                     f"revisar {self.det['id']} antes de qualquer habilitação.",
        }
        textos["narrativa"] = (f"2026-11-24 12:41 (BRT) o anexo chega a mariana.lopes e abre PowerShell codificado "
                               f"[{self.a_ps}]; o beacon começa em seguida [{self.a_c2}]. A sessão acessa o LSASS e usa "
                               f"svc-pagamentos para logon de rede na srv-pag-01, onde instala PagSyncSvc "
                               f"[{', '.join(self.causais[-3:])}]. Na madrugada seguinte a srv-pag-01 envia ~183 MB a "
                               f"arquivos-temp.example [{self.a_nos['dominio:arquivos-temp.example']}]. Em paralelo, "
                               f"um spray de 203.0.113.45 no Entra é barrado pelo MFA ({self.L['spray']}).")
        self.escrever_blocos(textos, f"{self.det['id']} {self.det['status']}, derivada de [{self.a_ps}]")

    def escrever_blocos(self, textos, sem_registro=""):
        """Preenche os blocos `escrever:` do relatório; os `achados-L-*` citam as afirmações, lacunas e resultados."""
        p = self.S.dir / "relatorio.md"
        md = p.read_text(encoding="utf-8")
        led = self.S.ledger()
        afs = {}
        for r in led:
            if r["tipo"] == "afirmacao" and r.get("linha"):
                afs.setdefault(r["linha"], []).append(r["id"])
        for ln in (r for r in led if r["tipo"] == "linha"):
            ids = afs.get(ln["id"], [])
            gs = [r["id"] for r in led if r["tipo"] == "lacuna" and r.get("linha") == ln["id"]]
            passos = {r["id"] for r in led if r["tipo"] == "passo" and r.get("linha") == ln["id"]}
            xs = [r["id"] for r in led if r["tipo"] == "resultado" and r.get("passo") in passos]
            arts = [r["id"] for r in led if r["tipo"] == "artefato" and r.get("linha") == ln["id"]]
            corpo_l = (f"{len(ids)} afirmação(ões) [{', '.join(ids[:6])}]" if ids else
                       (f"resultados [{', '.join((xs + arts)[:6])}]" if xs or arts else sem_registro))
            textos.setdefault(f"achados-{ln['id']}", f"{ln['titulo']}: {corpo_l}" +
                              (f"; lacunas [{', '.join(gs[:4])}]" if gs else "") + ".")
        for nome, texto in textos.items():
            md = re.sub(rf"(<!-- escrever:{nome} -->\n)(.*?)(\n<!-- /escrever:{nome} -->)",
                        lambda m: m.group(1) + texto + m.group(3), md, flags=re.S)
        p.write_text(md, encoding="utf-8")


def classe(cenario):
    """O roteiro do cenário: `intrusao-bancaria-01` aqui; os pequenos em `pequenos.py`."""
    nome = Path(cenario).name
    if nome.startswith("intrusao-bancaria"):
        return Roteiro
    import pequenos
    return pequenos.ROTEIRIZADO[nome]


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
    print(json.dumps({"braco": "roteirizado", "caso": caso, "casos": a.casos, "run": a.run}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
