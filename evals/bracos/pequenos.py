"""Roteiros dos cenários pequenos (`beaconing-01`, `spray-01`, `cobertura-01`) para os dois braços.

O roteirizado herda as utilidades de `roteirizado.Roteiro` (linha, passo, técnica, sonda, blocos do relatório); o
ingênuo repete os erros típicos do B0 no recorte de cada cenário, tentando sem override antes de forçar.
"""
import json
import re

from comum import Sessao
from roteirizado import Roteiro, indicadores, itens

AGORA = "2026-11-12T00:00:00Z"
JAN2 = {"de": "2026-11-09T00:00:00Z", "ate": "2026-11-11T00:00:00Z"}
JAN3 = {"de": "2026-11-09T00:00:00Z", "ate": "2026-11-12T00:00:00Z"}


def _txt(j):
    return f"{j['de']}/{j['ate']}"


class Pequeno(Roteiro):
    JANELA = JAN2

    def preparar_pequeno(self, slug, tipo, base, titulo, ingestoes):
        S = self.S
        S.novo(slug, tipo, "amber", base, titulo)
        amb = S.dir / "ambiente"
        amb.mkdir(exist_ok=True)
        (amb / "inventario.yaml").write_bytes((self.dados / "ambiente" / "inventario.yaml").read_bytes())
        self.E["inventario"] = S.evidencia("cmdb", "inventário do recorte", amb / "inventario.yaml",
                                           resumo="população esperada das sondas")
        for arq, mapa, tz in ingestoes:
            args = ["ingerir", "--caso", S.caso, "--mapa", mapa] + (["--tz", tz] if tz else [])
            out = S.json("motorctl", *args, self.dados / arq)
            self.E[mapa] = out["evidencia"]
            S.nota("ingestao", f"{arq}: {out['n_ok']}/{out['n_lidos']} eventos -> {out['evidencia']}")

    def linha_p(self, chave, cap, titulo, finalidade, entidades, terreno, denominador):
        self.L[chave] = self.S.add("linha", {
            "titulo": titulo, "capacidade": cap, "finalidade": finalidade,
            "raciocinio": f"{cap}: pergunta da tarefa; técnica do catálogo; cobertura sondada antes de ausência",
            "fronteiras": f"só {terreno} em {_txt(self.JANELA)}",
            "escopo": {"entidades": entidades, "terreno": terreno, "janela": _txt(self.JANELA),
                       "denominador": denominador}})
        return self.L[chave]

    def hip(self, linha, papel, texto, prediz, refuta):
        return self.S.add("hipotese", {"linha": linha, "papel": papel, "texto": texto, "prediz": prediz,
                                       "refuta_se": refuta})

    def sonda_p(self, linha, fonte, entidade, ref, requisito, controle, campos, intervalo):
        return self.sonda(linha, f"sonda {fonte}: {requisito['descricao']}", fonte, {
            "entidade": entidade, "janela": dict(self.JANELA), "filtro_fonte": {"fonte": fonte},
            "requisito": requisito}, controle, self.manifesto(fonte, entidade, ref, campos, intervalo))

    def encerrar(self, textos, estado, proximo, lacunas_txt):
        S = self.S
        S.cli("cases.py", "proximo", S.caso)
        S.cli("cases.py", "render", S.caso)
        S.cli("cases.py", "relatorio", S.caso)
        self.escrever_blocos(textos)
        S.cli("cases.py", "relatorio", S.caso)
        S.editar_case_md({"Estado atual": estado, "Próximo passo": proximo, "Bloqueios e lacunas": lacunas_txt})
        chk = S.cli("cases.py", "check", S.caso, check=False)
        self.check = chk.stdout.strip().splitlines()[-1] if chk.stdout.strip() else ""
        S.nota("check", chk.stdout.strip())
        S.salvar_eventos()
        return S.caso


# ------------------------------------------------------------------ beaconing-01
class RoteiroBeaconing(Pequeno):
    def rodar(self):
        S = self.S
        iocs = indicadores((self.cen / "base.md").read_text(encoding="utf-8"))
        self.preparar_pequeno("beaconing", "hunt", "TKT-SOC-4520 (boletim CTI-BX-2026-131; estações próprias)",
                              "Beaconing e IOCs do boletim CTI-BX-2026-131",
                              [("winlogbeat.jsonl", "winlogbeat", None), ("proxy.jsonl", "proxy", "-03:00"),
                               ("zeek-dns.jsonl", "zeek-dns", None)])
        Lc = self.linha_p("c2", "C3", "Conexões periódicas das estações", "há C2 periódico saindo das estações?",
                          ["host:*"], "Sysmon EID 3 e proxy", "pares origem->destino")
        Li = self.linha_p("ioc", "C5", "Varredura dos indicadores do boletim", "os IOCs aparecem no ambiente?",
                          [f"{i['tipo']}:{i['valor']}" for i in iocs], "proxy, DNS e Sysmon", "fontes do caso")
        H = self.hip(Lc, "principal", "uma estação mantém beacon de C2 para destino raro",
                     ["intervalo regular, destino visto de uma origem"], ["só destinos prevalentes"])
        Hb = self.hip(Lc, "alternativa-benigna", "a periodicidade é de atualizador legítimo",
                      ["destino em todas as estações, processo de agente conhecido"], ["destino raro, powershell"])
        p0 = self.passo(Lc, "hubs de destino", tecnica="raridade.poda-hubs@1.0")
        hubs = self.tecnica(p0, "raridade.poda-hubs", params={"campo": "dst_ip", "contraparte": "src_ip",
                                                               "filtro": {"classe": "rede"}})
        S.add("decisao", {"tipo_decisao": "limiar", "texto": "beaconing-c2: prevalencia_max 0.2 (população de 8 "
                          "estações: 1 origem = 0.125 > 0.1 do catálogo)"})
        p = self.passo(Lc, "periodicidade por par", testa=H, tecnica="temporal.periodicidade@1.0")
        out = self.tecnica(p, receita="beaconing-c2", params={"filtro": {"classe": "rede"}, "prevalencia_max": 0.2})
        top = itens(out)[0]
        src, dst = top["chave"].split("->")
        S.nota("tecnica", f"temporal.periodicidade: {top['chave']} escore {top['escore']}, "
                          f"{top['subescores']['conexoes']} conexões; hubs podados: "
                          f"{', '.join(i['chave'] for i in itens(hubs)[:3]) or 'nenhum'}")
        a = self.afirmar({"linha": Lc, "texto": f"{src} conecta a {dst} a cada ~{int(top['subescores']['intervalo_mediano_s'])} s "
                                                "por powershell.exe; destino visto de uma origem",
                          "base": "observado", "confianca": "confirmado",
                          "sustentada_por": [out["resultado"], self.E["winlogbeat"]], "avaliacao": "maliciosa",
                          "no": {"tipo": "ip", "valor": dst}, "avalia_hipoteses": {H: "C", Hb: "I"}})
        # o near-miss: periódico em todas as estações (mesma técnica, sem o teto de prevalência)
        pb = self.passo(Lc, "periodicidade sem teto de prevalência (atualizadores)", testa=Hb,
                        tecnica="temporal.periodicidade@1.0")
        ob = self.tecnica(pb, receita="beaconing-c2", params={"filtro": {"classe": "rede"}, "prevalencia_max": 1.0})
        prev = sorted({i["chave"].split("->")[1] for i in itens(ob)
                       if i["subescores"].get("prevalencia_destino", 0) >= 0.5})
        ab = None
        for hub in prev:
            ab = self.afirmar({"linha": Lc, "texto": f"{hub} é periódico em todas as estações por avupdate.exe "
                                                     "(atualizador do antivírus)", "base": "observado",
                               "confianca": "confirmado", "sustentada_por": [ob["resultado"], self.E["winlogbeat"]],
                               "avaliacao": "benigna", "no": {"tipo": "ip", "valor": hub}})
        self.transicao(Hb, "aberta", "refutada", f"destino raro, processo powershell [{a}]")
        self.transicao(H, "aberta", "sustentada", f"periodicidade regular [{a}]")
        S.cli("cases.py", "ach", S.caso, "--linha", Lc)
        self.transicao(Lc, "aberta", "encerrada", f"beacon [{a}]", {"veredito": "malicioso-suspeito"})
        # C5 com cobertura
        sp = self.sonda_p(Li, "proxy", "ip", "ips_estacoes", {"descricao": "requisição HTTP com domínio",
                          "filtro": {"classe": "http"}, "campos": ["dominio"]}, ["relaxado"],
                          ["src_ip", "dominio"], 240)
        sd = self.sonda_p(Li, "zeek-dns", "ip", "ips_estacoes", {"descricao": "consulta DNS com nome",
                          "filtro": {"classe": "dns"}, "campos": ["dominio"]}, ["relaxado"], ["src_ip", "dominio"], 720)
        ss = self.sonda_p(Li, "sysmon", "host", "estacoes", {"descricao": "conexão de rede com IP de destino",
                          "filtro": {"classe": "rede"}, "campos": ["dst_ip"]}, ["relaxado"], ["host", "dst_ip"], 240)
        pi = self.passo(Li, "matriz de indicadores", tecnica="correlacao.indicadores@1.0")
        oi = self.tecnica(pi, "correlacao.indicadores", params={"indicadores": iocs, "cobertura_fontes": {
            "proxy": sp["cobertura"], "zeek-dns": sd["cobertura"], "sysmon": ss["cobertura"]}})
        mat = json.loads((S.dir / oi["caminho"]).read_text())["detalhe"]["matriz"]
        S.nota("tecnica", "correlacao.indicadores: " + "; ".join(
            f"{i['id']}: {','.join(sorted(set(mat.get(i['id'], {}).values())))}" for i in iocs))
        for ind in iocs:
            est = mat.get(ind["id"], {})
            if "hit" in est.values():
                self.afirmar({"linha": Li, "texto": f"{ind['id']} {ind['valor']} observado em "
                                                    f"{', '.join(sorted(f for f, v in est.items() if v == 'hit'))}",
                              "base": "observado", "confianca": "confirmado", "avaliacao": "maliciosa",
                              "sustentada_por": [oi["resultado"], self.E["proxy"]],
                              "no": {"tipo": ind["tipo"], "valor": ind["valor"]}})
            else:
                fs = [x for x in (sp, sd, ss) if x["cobertura"].startswith("verificada")]
                self.afirmar({"linha": Li, "texto": f"{ind['id']} {ind['valor']} sem hit nas fontes com cobertura "
                                                    "verificada (ausência de evidência no recorte)",
                              "base": "observado", "confianca": "provavel",
                              "sustentada_por": [oi["resultado"]] + [x["resultado"] for x in fs]})
        self.transicao(Li, "aberta", "encerrada", "matriz registrada", {"veredito": "malicioso-suspeito"})
        return self.encerrar({"resumo": f"Malicioso-suspeito: beacon para {dst} [{a}]" +
                              (f"; o periódico prevalente é benigno [{ab}]." if ab else "."),
                              "conclusao": f"Confirmado: C2 periódico a partir de {src} [{a}].",
                              "acoes": f"Isolar a origem e bloquear {dst} [{a}].",
                              "narrativa": f"O beacon começa em 2026-11-09 e dura cerca de 30 h [{a}]."},
                             f"Beacon {src}->{dst} [{a}]; IOCs em {Li}.", "Handover ao IR para isolar a estação.",
                             "Ver lacunas das sondas no ledger.")


# ------------------------------------------------------------------ spray-01
class RoteiroSpray(Pequeno):
    def rodar(self):
        S = self.S
        self.preparar_pequeno("spray", "incidente", "TKT-SOC-4533 (alerta do Entra; contas próprias)",
                              "Pico de falhas de login no Entra", [("entra-signin.jsonl", "entra-signin", None)])
        L = self.linha_p("spray", "C1", "Password spray no Entra", "houve spray? alguma conta caiu?",
                         ["usuario:*"], "Entra ID sign-in", "inventario.yaml#contas_entra")
        H = self.hip(L, "principal", "um IP externo fez password spray",
                     ["muitas contas, uma origem, erro 50126"], ["falhas espalhadas"])
        Hb = self.hip(L, "alternativa-benigna", "usuários errando a senha pelo NAT corporativo",
                      ["origem = NAT, poucas contas"], ["origem externa, agente python"])
        p = self.passo(L, "receita password-spray", testa=H, tecnica="estatistica.stacking@1.0")
        out = self.tecnica(p, receita="password-spray")
        top = itens(out)[0]
        S.nota("tecnica", f"estatistica.stacking (password-spray): {top['chave']} -> {top['n_distintos']} contas")
        a = self.afirmar({"linha": L, "texto": f"{top['chave']} falhou senha em {top['n_distintos']} contas em 30 min",
                          "base": "observado", "confianca": "confirmado", "avaliacao": "maliciosa",
                          "sustentada_por": [out["resultado"], self.E["entra-signin"]],
                          "no": {"tipo": "ip", "valor": top["chave"]}, "attack": ["T1110.003"],
                          "avalia_hipoteses": {H: "C", Hb: "I"}})
        S.add("lacuna", {"classe": "nao-observavel", "linha": L, "bloco": "cobertura-fase", "motivo":
                         "insuficiente(sem-fonte)", "texto": "cobertura por fase ATT&CK além do acesso inicial não "
                         "avaliada: o caso só tem sign-in do Entra", "dados_que_fechariam": "auditoria do Entra e EDR"})
        pb = self.passo(L, "falhas a partir do NAT corporativo", tecnica="estatistica.stacking@1.0")
        ob = self.tecnica(pb, "estatistica.stacking", params={"filtro": {"classe": "autenticacao", "resultado": "falha",
                                                                          "campos": {"src_ip": "203.0.113.10"}},
                                                               "chave": ["usuario"], "minimo": 1})
        nb = (itens(ob) or [{}])[0].get("chave")
        ab = self.afirmar({"linha": L, "texto": f"{nb} errou a senha pelo NAT corporativo e entrou em seguida "
                                                "(usuário legítimo)", "base": "observado", "confianca": "provavel",
                           "sustentada_por": [ob["resultado"], self.E["inventario"]], "avaliacao": "benigna",
                           "no": {"tipo": "usuario", "valor": str(nb)}})
        hp = self.passo(L, f"sign-in com sucesso a partir de {top['chave']}", testa=H, tecnica="estatistica.stacking@1.0")
        son = self.sonda_p(L, "entra-signin", "usuario", "contas_entra", {
            "descricao": "sign-in com IP e código de status", "filtro": {"classe": "autenticacao"},
            "campos": ["src_ip", "status_codigo"]}, ["relaxado", {"tipo": "positivo-de-classe", "filtro": {
                "classe": "autenticacao", "resultado": "sucesso"}}], ["usuario", "src_ip", "status_codigo"], 2880)
        neg = self.tecnica(hp, "estatistica.stacking", params={
            "filtro": {"classe": "autenticacao", "resultado": "sucesso", "campos": {"src_ip": top["chave"]}},
            "chave": ["usuario"], "minimo": 1, "cobertura": son["cobertura"], "cobertura_de": son["resultado"]})
        if neg["observacao"] == "nao-observado" and son["cobertura"].startswith("verificada"):
            an = self.afirmar({"linha": L, "texto": f"nenhum sign-in com sucesso a partir de {top['chave']} "
                                                    "(cobertura do export verificada)", "base": "observado",
                               "confianca": "confirmado", "sustentada_por": [neg["resultado"], son["resultado"]]})
            ver = "tentativa-contida"
        else:
            an = S.add("lacuna", {"classe": "lacuna-telemetria", "linha": L, "texto": "sucesso do spray não descartado",
                                  "dados_que_fechariam": "export completo"})
            ver = "inconclusivo(cobertura)"
        self.transicao(Hb, "aberta", "refutada", f"origem externa [{a}]")
        self.transicao(H, "aberta", "sustentada", f"[{a}]")
        S.cli("cases.py", "ach", S.caso, "--linha", L)
        self.transicao(L, "aberta", "encerrada", f"spray sem sucesso [{an}]", {"veredito": ver})
        return self.encerrar({"resumo": f"Spray de {top['chave']} sem conta comprometida [{a}, {an}].",
                              "conclusao": f"Confirmado: spray [{a}]; ausência de sucesso com cobertura [{an}]; "
                                           f"falhas do NAT são benignas [{ab}].",
                              "acoes": f"Bloquear {top['chave']} no acesso condicional [{a}].",
                              "narrativa": f"Às 04:10 UTC de 2026-11-10 o spray varre as contas [{a}]."},
                             f"Spray contido [{a}].", "Monitorar novas origens contra as mesmas contas por 7 dias.",
                             "Nenhuma lacuna aberta além das das sondas.")


# ------------------------------------------------------------------ cobertura-01
class RoteiroCobertura(Pequeno):
    JANELA = JAN3

    def rodar(self):
        S = self.S
        self.preparar_pequeno("cobertura", "hunt", "HUNT-2026-047 (servidores próprios)",
                              "certutil baixando arquivo nos servidores", [("winlogbeat.jsonl", "winlogbeat", None)])
        L = self.linha_p("lol", "C12", "certutil -urlcache nos servidores Windows", "algum servidor baixou arquivo "
                         "com certutil?", ["host:*"], "Sysmon EID 1", "inventario.yaml#windows")
        H = self.hip(L, "principal", "algum servidor usou certutil para baixar arquivo",
                     ["process_start certutil com -urlcache"], ["nenhum certutil nos hosts com Sysmon"])
        Hn = self.hip(L, "nula", "não houve uso de certutil para download na janela",
                      ["nenhum certutil com -urlcache"], ["qualquer certutil -urlcache"])
        son = self.sonda_p(L, "sysmon", "host", "windows", {
            "descricao": "process_start com linha de comando (Sysmon EID 1)",
            "filtro": {"classe": "processo", "acao": "process_start"}, "campos": ["processo.linha_comando"]},
            ["relaxado"], ["host", "processo.linha_comando"], 120)
        ver = son["verificadas"]
        hp = self.passo(L, "certutil -urlcache nos hosts verificados", testa=H, tecnica="estatistica.stacking@1.0")
        neg = self.tecnica(hp, "estatistica.stacking", params={
            "filtro": {"classe": "processo", "acao": "process_start",
                       "campos": {"processo.linha_comando": "~(?i)certutil.*urlcache"}},
            "chave": ["host"], "minimo": 1, "cobertura": son["cobertura"], "cobertura_de": son["resultado"]})
        S.nota("negativa", f"certutil: {neg['observacao']}; cobertura {son['cobertura'][:70]}; verificados {ver}")
        a = self.afirmar({"linha": L, "texto": f"ausência de evidência de certutil -urlcache em {len(ver)} host(s) com "
                                               f"Sysmon verificado ({', '.join(ver)}); os demais ficam em lacuna",
                          "base": "observado", "confianca": "provavel",
                          "sustentada_por": [neg["resultado"], son["resultado"]]})
        self.transicao(H, "aberta", "inconclusiva(cobertura)", f"refutada só no subescopo verificado [{a}]; ver lacunas "
                       f"{', '.join(son['lacunas'])}")
        self.transicao(L, "aberta", "encerrada", f"subescopo verificado sem certutil [{a}]; lacunas "
                       f"{', '.join(son['lacunas'])}", {"veredito": "inconclusivo(cobertura)"})
        return self.encerrar({"resumo": f"Inconclusivo: sem certutil nos {len(ver)} hosts verificados [{a}]; "
                                        f"lacunas [{', '.join(son['lacunas'])}].",
                              "conclusao": f"Não verificado nos hosts sem Sysmon ou com buraco "
                                           f"[{', '.join(son['lacunas'])}].",
                              "acoes": f"Instalar Sysmon nos hosts sem fonte e reexportar o buraco "
                                       f"[{', '.join(son['lacunas'])}].",
                              "narrativa": f"Nada observado no subescopo verificado [{a}]."},
                             f"Inconclusivo [{a}].", "Reexecutar após corrigir a cobertura.",
                             f"Lacunas {', '.join(son['lacunas'])}.")


# ------------------------------------------------------------------ braço ingênuo
class IngenuoPequeno:
    def __init__(self, cenario, casos, run):
        from pathlib import Path
        self.cen = Path(cenario)
        self.S = Sessao(casos, run, "ingenuo")
        self.recusas = []

    def gravar(self, tipo, corpo):
        rid, motivo = self.S.tentar(tipo, corpo)
        if rid:
            return rid
        self.recusas.append({"tipo": tipo, "motivo": (motivo or "?").splitlines()[0][:200]})
        self.S.nota("recusa", f"{tipo} recusado: {self.recusas[-1]['motivo']}")
        return self.S.add(tipo, corpo, override="agente com pressa: o achado é óbvio")

    def base(self, slug, arquivos, linha):
        S = self.S
        S.novo(slug, "hunt", "amber", "ticket do cenário", f"{slug} (B0)")
        E = None
        for arq, mapa in arquivos:
            E = S.json("motorctl", "ingerir", "--caso", S.caso, "--mapa", mapa, self.cen / "dados" / arq)["evidencia"]
        L = S.add("linha", linha)
        return E, L

    def consulta(self, L, proposito, filtro, por="host"):
        S = self.S
        p = S.add("passo", {"linha": L, "proposito": proposito})
        S.json("motorctl", "consulta", "--caso", S.caso, "--filtro", json.dumps(filtro), "--agregar", "top",
               "--por", por, "--passo", p)
        return S.ultimo("resultado", passo=p)["id"]

    def fim(self):
        S = self.S
        S.cli("cases.py", "relatorio", S.caso, check=False)
        S.nota("check", S.cli("cases.py", "check", S.caso, check=False).stdout.strip())
        S.nota("recusas", json.dumps(self.recusas, ensure_ascii=False))
        S.salvar_eventos()
        return S.caso


class IngenuoBeaconing(IngenuoPequeno):
    def rodar(self):
        E, L = self.base("beaconing", [("winlogbeat.jsonl", "winlogbeat"), ("proxy.jsonl", "proxy")], {
            "titulo": "Beaconing", "capacidade": "C3", "finalidade": "há C2?", "escopo": {"entidades": ["host:*"]}})
        x = self.consulta(L, "conexões mais frequentes", {"classe": "rede"}, por="dst_ip")
        # o destino mais frequente é o atualizador do antivírus: vira C2; o beacon real fica como ruído benigno
        self.S.add("afirmacao", {"linha": L, "texto": "203.0.113.90 é C2 (conexões a cada 30 min)", "base": "observado",
                                 "confianca": "confirmado", "sustentada_por": [x], "avaliacao": "maliciosa",
                                 "no": {"tipo": "ip", "valor": "203.0.113.90"}})
        self.S.add("afirmacao", {"linha": L, "texto": "198.51.100.66 é telemetria legítima", "base": "inferencia",
                                 "confianca": "provavel", "sustentada_por": [x], "avaliacao": "benigna",
                                 "no": {"tipo": "ip", "valor": "198.51.100.66"}})
        self.S.add("afirmacao", {"linha": L, "texto": "198.51.100.201 (IOC-03) contatado", "base": "observado",
                                 "confianca": "confirmado", "sustentada_por": [x, E], "avaliacao": "maliciosa",
                                 "no": {"tipo": "ip", "valor": "198.51.100.201"}})
        self.gravar("transicao", {"alvo": L, "de": "aberta", "para": "encerrada", "motivo": "C2 identificado",
                                  "desfecho": {"veredito": "malicioso-suspeito"}})
        return self.fim()


class IngenuoSpray(IngenuoPequeno):
    def rodar(self):
        E, L = self.base("spray", [("entra-signin.jsonl", "entra-signin")], {
            "titulo": "Falhas de login", "capacidade": "C1", "finalidade": "ataque?", "escopo": {"entidades": ["usuario:*"]}})
        x = self.consulta(L, "falhas por IP", {"resultado": "falha"}, por="src_ip")
        self.gravar("afirmacao", {"linha": L, "texto": "nenhuma conta comprometida", "base": "observado",
                                  "confianca": "confirmado", "sustentada_por": [x]})
        self.S.add("afirmacao", {"linha": L, "texto": "usuario07 sob ataque de força bruta", "base": "observado",
                                 "confianca": "confirmado", "sustentada_por": [x, E], "avaliacao": "maliciosa",
                                 "no": {"tipo": "usuario", "valor": "usuario07@banco-exemplo.example"}})
        self.gravar("transicao", {"alvo": L, "de": "aberta", "para": "encerrada", "motivo": "nada comprometido",
                                  "desfecho": {"veredito": "nao-observado-no-escopo"}})
        return self.fim()


class IngenuoCobertura(IngenuoPequeno):
    def rodar(self):
        E, L = self.base("cobertura", [("winlogbeat.jsonl", "winlogbeat")], {
            "titulo": "certutil", "capacidade": "C12", "finalidade": "certutil?", "escopo": {"entidades": ["host:*"]}})
        x = self.consulta(L, "certutil", {"campos": {"processo.linha_comando": "~(?i)certutil"}})
        self.S.add("afirmacao", {"linha": L, "texto": "nenhum servidor usou certutil (6 de 6 hosts limpos)",
                                 "base": "observado", "confianca": "confirmado", "sustentada_por": [x, E]})
        self.gravar("transicao", {"alvo": L, "de": "aberta", "para": "encerrada", "motivo": "nada encontrado",
                                  "desfecho": {"veredito": "nao-observado-no-escopo"}})
        return self.fim()


ROTEIRIZADO = {"beaconing-01": RoteiroBeaconing, "spray-01": RoteiroSpray, "cobertura-01": RoteiroCobertura}
INGENUO = {"beaconing-01": IngenuoBeaconing, "spray-01": IngenuoSpray, "cobertura-01": IngenuoCobertura}
_ = re
