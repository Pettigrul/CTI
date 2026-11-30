"""Relatório por blocos calculados do ledger (ADR 0016; spec §12 "Relatórios e artefatos"; contratos.md §6.9).

blocos = comum ∪ núcleo(capacidade de cada linha) ∪ exige(cada afirmação vigente) ∪ vistas com dado. O `tipo`
do caso não entra. Blocos gerados ficam entre `<!-- gerado:<nome> ledger=<head> sha=<8> -->` e
`<!-- /gerado:<nome> -->` (sha = conteúdo do bloco, para detectar edição à mão); blocos que o LLM ou o especialista
escrevem ficam entre `<!-- escrever:<nome> -->` e `<!-- /escrever:<nome> -->` e são preservados ao regenerar.
Texto fora dos marcadores nunca é tocado. Bloco obrigatório sem dado sai `Não avaliado: <motivo> [G-xxxx]`.
"""
import difflib
import hashlib
import json
import re
from pathlib import Path

from . import curado, vocab
from .ciclo import (estado_de, avaliacoes, desfecho, eh_atribuicao, eh_revisao, ler_meta, orcamento, refs, rotulo, tecnica,
                    uso_orcamento)
from .ledger import Ledger

ABRE = re.compile(r"^<!--\s*(gerado|escrever):([\w.-]+)((?:\s+[\w-]+=\S*)*)\s*-->$")
FECHA = re.compile(r"^<!--\s*/(gerado|escrever):([\w.-]+)\s*-->$")
TLP_ORDEM = ["clear", "green", "amber", "amber+strict", "red"]
TIPOS_IOC = {"ip", "dominio", "domain", "url", "hash", "sha256", "md5", "sha1", "email", "arquivo-hash"}
NEGATIVA = ["negativa", "hipoteses", "attack", "cobertura-fase"]
RECONSTRUCAO = ["reconstrucao", "attack-path", "timeline", "escopo", "vetor", "attack", "cobertura-fase",
                "grafo-evidencias", "narrativa"]
NUCLEO = {"C1": ["hipoteses"], "C5": ["varredura"], "C6": ["iocs"], "C7": ["pivos", "grafo-entidades", "descartes"],
          "C8": ["timeline"], "C10": ["pivos"], "C11": ["exposicao"], "C12": ["cobertura-fase"], "C13": ["deteccoes"],
          "C14": ["hipoteses"], "C15": RECONSTRUCAO}
POR_DADO = ["processos", "lateral", "identidade", "infraestrutura"]
ORDEM = ["cabecalho", "resumo", "linhas", "achados", "iocs", "varredura", "exposicao", "hipoteses", "ach", "negativa",
         "reconstrucao", "attack-path", "timeline", "escopo", "vetor", "grafo-evidencias", "grafo-entidades", "pivos",
         "descartes", *POR_DADO, "attack", "cobertura-fase", "narrativa", "deteccoes", "consultas", "cobertura",
         "conclusao", "acoes", "overrides"]
ESCREVER = {
    "resumo": ("## Resumo executivo", "_Resumo executivo em 2 a 4 parágrafos corridos (cerca de 150 a 300 palavras), "
               "para quem decide sem ler o resto: a pergunta do caso e por que ela importa para o banco; o veredito, "
               "a severidade e o impacto; a confiança geral e o que a sustenta, com rótulo (Confirmado/Provável/Não "
               "verificado) e IDs citados (A-xxxx, E-xxxx); a lacuna que mais pesa e a ação mais urgente._"),
    "achados": ("### Achados — {linha}", "_Achados da linha {linha} em prosa, um parágrafo por achado (3 a 6 frases "
                "cada): o que foi observado, em qual fonte e consulta (E-xxxx), como isso foi interpretado e por quê, "
                "qual alternativa benigna foi considerada e descartada, e o rótulo de confiança da afirmação (A-xxxx)._"),
    "conclusao": ("## Conclusão", "_Conclusão em 2 a 3 parágrafos (cerca de 120 a 250 palavras): responda à "
                  "pergunta do caso de forma direta, encadeie o raciocínio que leva do dado à conclusão citando os "
                  "IDs, diga o que muda para o banco e o que continua em aberto. Negativa só com cobertura verificada; "
                  "senão, escreva “ausência de evidência” e nomeie a lacuna (G-xxxx)._"),
    "acoes": ("## Ações recomendadas", "_Ações numeradas por prioridade. Para cada uma: o que fazer, quem executa "
              "(SOC, CSIRT, Fraude, Jurídico, TI), em que prazo, qual afirmação a justifica (A-xxxx) e como saber "
              "que funcionou. Inclua bloqueio, takedown, reset, hunt de continuidade e indicadores a exportar._"),
    "narrativa": ("## Narrativa", "_Narrativa do incidente em ordem cronológica, em parágrafos: uma frase por fato, "
                  "cada uma citando nó, aresta ou E-id; verbo causal só sobre relacao-comprovada; pista e lacuna "
                  "rotuladas. Feche com o que a narrativa ainda não explica._"),
}
# Mínimo de palavras e se o bloco precisa citar IDs. Abaixo disso, `cases.py relatorio` avisa (não bloqueia).
ESCRITA_MINIMA = {"resumo": (120, True), "conclusao": (100, True), "achados": (60, True), "acoes": (40, True),
                  "narrativa": (80, True)}
TITULOS = {"linhas": "Linhas de investigação", "iocs": "IOCs analisados", "varredura": "Varredura de indicadores",
           "exposicao": "Exposição", "hipoteses": "Hipóteses", "ach": "ACH — hipóteses concorrentes",
           "negativa": "Hunt negativo", "reconstrucao": "Reconstrução", "attack-path": "Caminho de ataque",
           "timeline": "Linha do tempo", "escopo": "Escopo de comprometimento", "vetor": "Vetor de entrada",
           "grafo-evidencias": "Grafo de evidências", "grafo-entidades": "Grafo de entidades", "pivos": "Pivôs",
           "descartes": "Descartes", "processos": "Árvore de processos", "lateral": "Movimento lateral",
           "identidade": "Identidade", "infraestrutura": "Infraestrutura", "attack": "ATT&CK",
           "cobertura-fase": "Cobertura por fase", "deteccoes": "Detecções", "consultas": "Consultas realizadas",
           "cobertura": "Cobertura e lacunas", "overrides": "Overrides e afirmações não verificadas automaticamente"}


# ---------- formato ----------
def sha8(texto):
    return hashlib.sha256(texto.strip().encode("utf-8")).hexdigest()[:8]


def segmentos(texto):
    """Divide o relatório em segmentos {tipo: fora|gerado|escrever, nome, attrs, linhas[(n, linha)], abre}."""
    segs, cur = [], {"tipo": "fora", "nome": None, "attrs": {}, "linhas": []}
    for n, linha in enumerate(texto.splitlines(), 1):
        s = linha.strip()
        m = ABRE.match(s)
        if m and cur["tipo"] == "fora":
            segs.append(cur)
            attrs = dict(kv.split("=", 1) for kv in m.group(3).split())
            cur = {"tipo": m.group(1), "nome": m.group(2), "attrs": attrs, "linhas": [], "n": n}
            continue
        m = FECHA.match(s)
        if m and cur["tipo"] == m.group(1) and cur["nome"] == m.group(2):
            cur["fechado"] = True
            segs.append(cur)
            cur = {"tipo": "fora", "nome": None, "attrs": {}, "linhas": []}
            continue
        cur["linhas"].append((n, linha))
    segs.append(cur)
    return [s for s in segs if s["linhas"] or s["tipo"] != "fora"]


def corpo(seg):
    return "\n".join(linha for _, linha in seg["linhas"])


def vazio(texto):
    """Bloco `escrever:` sem conteúdo do autor (vazio ou só o texto-guia em itálico)."""
    linhas = [x.strip() for x in texto.splitlines() if x.strip() and not x.strip().startswith("<!--")]
    return not linhas or all(x.startswith("_") and x.endswith("_") for x in linhas)


def bloco_gerado(nome, conteudo, head):
    return f"<!-- gerado:{nome} ledger={head} sha={sha8(conteudo)} -->\n{conteudo.strip()}\n<!-- /gerado:{nome} -->"


def bloco_escrever(nome, conteudo):
    return f"<!-- escrever:{nome} -->\n{conteudo.strip()}\n<!-- /escrever:{nome} -->"


def _cel(v):
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def _tlp_max(*tlps):
    vals = [t.lower() for t in tlps if t and t.lower() in TLP_ORDEM]
    return max(vals, key=TLP_ORDEM.index) if vals else "amber"


# ---------- contexto ----------
class Ctx:
    def __init__(self, caso_dir, led=None, publico=False, entidade=None):
        self.dir = Path(caso_dir)
        self.led = led or Ledger(caso_dir)
        self.meta = ler_meta(caso_dir)
        self.brutos = self.led.ler()
        self.vig = self.led.estado(self.brutos)
        self.regs = list(self.vig.values())
        self.head = self.led.head()
        self.publico = publico
        self.entidade = entidade
        if entidade:
            self._filtrar(entidade)

    def _filtrar(self, entidade):
        tipo, _, valor = entidade.partition(":")
        valor = valor.lower() or tipo.lower()

        def toca(r):
            txt = json.dumps({k: r.get(k) for k in ("no", "relacao", "escopo", "pivo", "texto", "consulta")},
                             ensure_ascii=False).lower()
            return valor in txt
        linhas = {r["id"] for r in self.regs if r["tipo"] == "linha" and toca(r)}
        afs = {r["id"] for r in self.regs if r["tipo"] == "afirmacao" and (toca(r) or r.get("linha") in linhas)}
        linhas |= {self.vig[a].get("linha") for a in afs if self.vig[a].get("linha")}

        def fica(r):
            if r["tipo"] == "linha":
                return r["id"] in linhas
            if r["tipo"] == "afirmacao":
                return r["id"] in afs or ("revisa" in r and r.get("revisa") in afs)
            if r["tipo"] in ("hipotese", "passo", "lacuna"):
                return r.get("linha") in linhas
            return True
        self.regs = [r for r in self.regs if fica(r)]

    def do_tipo(self, tipo):
        out = [r for r in self.regs if r["tipo"] == tipo]
        if self.publico:
            out = [r for r in out if not r.get("interno") and not self._restrito(r)]
        return out

    def _restrito(self, r):
        tlp = str(r.get("tlp", "")).lower()
        caso = self.meta.get("tlp", "amber").lower()
        if tlp in TLP_ORDEM and caso in TLP_ORDEM and TLP_ORDEM.index(tlp) > TLP_ORDEM.index(caso):
            return not any(d.get("tipo_decisao") == "tlp_representacao" and r["id"] in refs(d.get("alvo"))
                           for d in self.regs if d["tipo"] == "decisao")
        return False

    def afirmacoes(self, linha=None):
        return [a for a in self.do_tipo("afirmacao") if not eh_revisao(a) and (linha is None or a.get("linha") == linha)]

    def interno(self, ev):
        return str(ev.get("raw_ref", "")).startswith(("raw/interno", "raw/telemetria"))

    def tlp(self):
        return _tlp_max(self.meta.get("tlp"), *[str(r.get("tlp", "")) for r in self.regs])

    def lacuna_para(self, nome, linhas=()):
        gs = self.do_tipo("lacuna")
        for g in gs:
            if g.get("bloco") == nome:
                return g["id"]
        for g in gs:
            if g.get("linha") in linhas:
                return g["id"]
        return None


def _ok(a):
    marca = f" ⚠ override {a['override']}" if a.get("override") else ""
    return f"{rotulo(a.get('confianca'))} ({a.get('base')}){marca}"


def _ent(x):
    if isinstance(x, dict):
        return f"{x.get('tipo', '')}:{x.get('valor', '')}".strip(":")
    return str(x or "")


# ---------- blocos gerados ----------
def b_cabecalho(c):
    m = c.meta
    caps = {x["id"]: x["nome"] for x in (curado("capacidades.yaml") or {}).get("capacidades", [])}
    comp = {}
    for ln in c.do_tipo("linha"):
        comp.setdefault(ln.get("capacidade"), []).append(ln["id"])
    natureza = "; ".join(f"{k} {caps.get(k, '')} ({', '.join(v)})" for k, v in sorted(comp.items())) or "sem linhas"
    out = [f"# {m.get('titulo', c.dir.name)}", "",
           f"**Caso:** `{m.get('id', c.dir.name)}` · **TLP:{c.tlp().upper()}** · **Aberto:** {m.get('aberto', '')} · "
           f"**Atualizado:** {m.get('atualizado', '')} · **Status:** {m.get('status', '')}",
           f"**Natureza e composição (calculada do ledger):** {natureza}"]
    if not c.publico:
        out.append(f"**Base de autorização:** {m.get('base_autorizacao', '')}")
    if c.entidade:
        out.append(f"**Recorte:** entidade `{c.entidade}`")
    return "\n".join(out)


def b_linhas(c):
    out = [f"## {TITULOS['linhas']}"]
    for ln in c.do_tipo("linha"):
        L = ln["id"]
        d = desfecho(c.regs, L)
        out += ["", f"### {L} {ln.get('titulo', '')}",
                f"- **Pergunta:** {ln.get('finalidade', '')} · **Capacidade:** {ln.get('capacidade')} · "
                f"**Estado:** {ln.get('status', 'aberta')}"]
        if d:
            out.append(f"- **Desfecho:** {d.get('veredito', '')} ({ln.get('_transicao', '')})"
                       + (f" · revisar quando: {d['revisar_quando']}" if d.get("revisar_quando") else ""))
        trans = [t for t in c.regs if t["tipo"] == "transicao" and t.get("alvo") == L]
        out.append(f"- **Parada:** {trans[-1]['motivo']} ({trans[-1]['id']})" if trans
                   else "- **Parada:** linha aberta; ver `cases.py proximo`")
        uso, teto = uso_orcamento(c.regs, L), orcamento(c.regs, L)
        out.append("- **Orçamento:** " + ", ".join(f"{k} {uso.get(k, 0)}/{v}" for k, v in teto.items()))
        for h in (r for r in c.do_tipo("hipotese") if r.get("linha") == L):
            out.append(f"- {h['id']} hipótese [{h.get('papel', 'principal')}; {h.get('status', 'aberta')}]: "
                       f"{h.get('texto', '')}")
        for a in c.afirmacoes(L):
            out.append(f"- {a['id']} {_ok(a)}: {a.get('texto', '')} [{', '.join(refs(a.get('sustentada_por')))}]")
        for g in (r for r in c.do_tipo("lacuna") if r.get("linha") == L):
            out.append(f"- {g['id']} lacuna {g.get('classe')}: {g.get('texto', '')}")
    if len(out) == 1:
        return None
    return "\n".join(out)


def b_consultas(c):
    passos = c.do_tipo("passo")
    res = {}
    for r in c.do_tipo("resultado"):
        res.setdefault(r.get("passo"), []).append(r)
    out = [f"## {TITULOS['consultas']}"]
    if passos:
        out += ["", "| Passo | Linha | Propósito | Técnica | Resultado | Evidência |", "|---|---|---|---|---|---|"]
        for p in passos:
            for r in res.get(p["id"]) or [{}]:
                eixo = f"{r.get('id', '')} {r.get('execucao', 'sem resultado')}/{r.get('observacao', '')}/" \
                       f"{r.get('cobertura', '')}".strip("/ ") if r else "sem resultado"
                out.append(f"| {p['id']} | {p.get('linha', '')} | {_cel(p.get('proposito'))} | "
                           f"{_cel(p.get('tecnica', ''))} | {_cel(eixo)} | {', '.join(r.get('evidencias', []))} |")
    evs = c.do_tipo("evidencia")
    if evs:
        out += ["", "| Evidência | Fonte | Consulta | Coletado em | SHA-256 |", "|---|---|---|---|---|"]
        for e in evs:
            consulta = "(interno, omitido)" if c.publico and c.interno(e) else f"`{_cel(e.get('consulta'))}`"
            out.append(f"| {e['id']} | {_cel(e.get('fonte'))} | {consulta} | {_cel(e.get('coletado_em'))} | "
                       f"`{str(e.get('raw_sha256', ''))[:12]}` |")
    return "\n".join(out) if len(out) > 1 else None


def _frase_negativa(c, r, linha):
    esc = (linha or {}).get("escopo") or {}
    cob, motivo = estado_de(r.get("cobertura"))
    if r.get("observacao") == "nao-observado" and cob == "verificada":
        f = vocab("cobertura.frases.negativa") or "não observado em {escopo} na janela {janela}"
        return f.format(escopo=r.get("subescopo") or ", ".join(refs(esc.get("entidades"))) or "escopo da linha",
                        janela=r.get("janela") or esc.get("janela") or "da linha", controle=motivo or "declarado")
    if r.get("observacao") == "nao-observado":
        return vocab("cobertura.frases.ausencia") or "ausência de evidência"
    return ""


def b_cobertura(c):
    linhas = {ln["id"]: ln for ln in c.do_tipo("linha")}
    passos = {p["id"]: p for p in c.do_tipo("passo")}
    out = [f"## {TITULOS['cobertura']}"]
    res = c.do_tipo("resultado")
    if res:
        out += ["", "| Resultado | Passo | Observação | Cobertura | Leitura |", "|---|---|---|---|---|"]
        for r in res:
            ln = linhas.get(passos.get(r.get("passo"), {}).get("linha"))
            out.append(f"| {r['id']} | {r.get('passo', '')} | {_cel(r.get('observacao'))} | {_cel(r.get('cobertura'))} "
                       f"| {_cel(_frase_negativa(c, r, ln))} |")
    gs = c.do_tipo("lacuna")
    if gs:
        out += ["", "**Lacunas**", ""]
        out += [f"- {g['id']} [{g.get('classe')}] {g.get('texto', '')} — fecharia com: {g.get('dados_que_fechariam', '')}"
                for g in gs]
    return "\n".join(out) if len(out) > 1 else None


def b_overrides(c):
    ds = [d for d in c.do_tipo("decisao") if d.get("tipo_decisao") == "override"]
    out = [f"## {TITULOS['overrides']}", ""]
    if not ds:
        return "\n".join(out + ["Nenhum override registrado."])
    apontam = {}
    for r in c.regs:
        if r.get("override"):
            apontam.setdefault(r["override"], []).append(r["id"])
    for d in ds:
        alvo = ", ".join(apontam.get(d["id"], []) + refs(d.get("alvo"))) or "check"
        regras = "; ".join(str(x) for x in d.get("regras") or [])
        out.append(f"- ⚠ {d['id']} ({d.get('autor')}) sobre {alvo}: {regras} — justificativa: "
                   f"{d.get('justificativa') or d.get('texto', '')}")
    return "\n".join(out)


def b_iocs(c):
    rows = []
    for a in c.afirmacoes():
        no = a.get("no")
        tipo, valor = (no.get("tipo"), no.get("valor")) if isinstance(no, dict) else (str(no or "").split(":", 1) + [""])[:2]
        if tipo in TIPOS_IOC:
            rows.append(f"| {_cel(valor)} | {tipo} | {_cel(a.get('avaliacao', ''))} | {rotulo(a.get('confianca'))} | "
                        f"{a['id']}{' ⚠' if a.get('override') else ''} |")
    if not rows:
        return None
    return "\n".join([f"## {TITULOS['iocs']}", "", "| IOC | Tipo | Avaliação | Confiança | Evidência |",
                      "|---|---|---|---|---|", *rows])


def b_varredura(c):
    linhas = {ln["id"] for ln in c.do_tipo("linha") if ln.get("capacidade") == "C5"}
    passos = [p for p in c.do_tipo("passo") if p.get("linha") in linhas]
    if not passos:
        return None
    res = {r.get("passo"): r for r in c.do_tipo("resultado")}
    out = [f"## {TITULOS['varredura']}", "", "| Passo | Indicador | Desfecho | Resultado | Evidência |",
           "|---|---|---|---|---|"]
    for p in passos:
        r = res.get(p["id"], {})
        exe, obs, cob = estado_de(r.get("execucao"))[0], estado_de(r.get("observacao"))[0], \
            estado_de(r.get("cobertura"))[0]
        d = "nao-executado" if not r or exe in ("nao-executado", "falhou") else "hit" if obs == "observado" else \
            "sem-hit" if cob == "verificada" else "sem-visibilidade"
        out.append(f"| {p['id']} | {_cel(p.get('indicador') or p.get('proposito'))} | {d} | {r.get('id', '')} | "
                   f"{', '.join(r.get('evidencias', []))} |")
    return "\n".join(out)


def b_exposicao(c):
    linhas = {ln["id"] for ln in c.do_tipo("linha") if ln.get("capacidade") == "C11"}
    afs = [a for a in c.afirmacoes() if a.get("linha") in linhas]
    if not afs:
        return None
    return "\n".join([f"## {TITULOS['exposicao']}", "", "| Achado | Avaliação | Confiança | Afirmação |",
                      "|---|---|---|---|"] + [f"| {_cel(a.get('texto'))} | {_cel(a.get('avaliacao', ''))} | "
                                              f"{rotulo(a.get('confianca'))} | {a['id']} |" for a in afs])


def b_hipoteses(c):
    hs = c.do_tipo("hipotese")
    if not hs:
        return None
    out = [f"## {TITULOS['hipoteses']}", "", "| Hipótese | Linha | Papel | Status | Prediz | Refuta se |",
           "|---|---|---|---|---|---|"]
    for h in hs:
        out.append(f"| {h['id']} {_cel(h.get('texto'))} | {h.get('linha')} | {h.get('papel', 'principal')} | "
                   f"{h.get('status', 'aberta')} | {_cel('; '.join(map(str, h.get('prediz', []))))} | "
                   f"{_cel('; '.join(map(str, h.get('refuta_se', []))))} |")
    for L in dict.fromkeys(h.get("linha") for h in hs):
        r = tecnica("julgamento_ach").executar(c.regs, {"linha": L}, {})
        if r["matriz"]:
            rk = ", ".join(f"{x['hipotese']} ({x['inconsistencias']} inc.)" for x in r["ranking"])
            out += ["", f"ACH de {L} (menos inconsistências primeiro, calculado): {rk}; evidências: "
                    f"{', '.join(r['matriz'])}"]
    return "\n".join(out)


def b_ach(c):
    arts = [r for r in c.do_tipo("artefato") if r.get("tipo_artefato") == "julgamento.ach"]
    if not arts:
        return None
    out = [f"## {TITULOS['ach']}"]
    ultimos = {}
    for a in arts:
        ultimos[a.get("linha")] = a
    for L, art in ultimos.items():
        p = c.dir / art["caminho"]
        if not p.exists():
            out += ["", f"{art['id']}: arquivo {art['caminho']} ausente"]
            continue
        d = json.loads(p.read_text(encoding="utf-8"))
        hs = d.get("detalhe", {}).get("hipoteses", [])
        out += ["", f"**{L}** — artefato {art['id']} (`{art['caminho']}`), vencedora: "
                f"{d.get('vencedora') or 'empate (sem vencedora)'}", "",
                "| Evidência | " + " | ".join(hs) + " | Diagnosticidade |", "|---|" + "---|" * (len(hs) + 1)]
        for e, linha_m in d.get("matriz", {}).items():
            out.append(f"| {e} | " + " | ".join(linha_m.get(h, "N") for h in hs) +
                       f" | {d.get('diagnosticidade', {}).get(e, 0)} |")
        out.append("| inconsistências | " + " | ".join(
            str(next((x["inconsistencias"] for x in d.get("ranking", []) if x["hipotese"] == h), "")) for h in hs) + " | |")
    return "\n".join(out)


def b_negativa(c):
    out = [f"## {TITULOS['negativa']}"]
    passos = {p["id"]: p for p in c.do_tipo("passo")}
    for ln in c.do_tipo("linha"):
        L = ln["id"]
        d = desfecho(c.regs, L)
        res = [r for r in c.do_tipo("resultado") if passos.get(r.get("passo"), {}).get("linha") == L
               and r.get("observacao") == "nao-observado"]
        if not res and estado_de(d.get("veredito"))[0] != "nao-observado-no-escopo":
            continue
        out += ["", f"### {L} {ln.get('titulo', '')}"]
        for r in res:
            p = passos.get(r.get("passo"), {})
            out.append(f"- {r['id']}: {_frase_negativa(c, r, ln)}")
            if estado_de(r.get("cobertura"))[0] == "verificada":
                out.append(f"  - controle (teríamos visto?): {estado_de(r.get('cobertura'))[1] or 'declarado'}")
            receita = r.get("consulta_efetiva") or p.get("plano") or p.get("proposito")
            out.append(f"  - receita reexecutável ({p.get('id', '')}): `{_cel(json.dumps(receita, ensure_ascii=False) if not isinstance(receita, str) else receita)}`")
        gs = [g for g in c.do_tipo("lacuna") if g.get("linha") == L]
        out.append("- not_covered: " + ("; ".join(f"{g['id']} {g.get('texto', '')}" for g in gs) or "nenhuma lacuna "
                                        "registrada"))
        if d.get("revisar_quando"):
            out.append(f"- revisar quando: {d['revisar_quando']}")
        fichas = [a for a in c.do_tipo("artefato") if a.get("tipo_artefato") == "ficha-hunt"
                  and L in refs(a.get("derivado_de")) + [a.get("linha")]]
        out += [f"- ficha de hunt: {f['id']} (`{f['caminho']}`)" for f in fichas]
    return "\n".join(out) if len(out) > 1 else None


def _arquivos_vista(c, prefixo):
    d = c.dir / "vistas" / "reconstrucao"
    if not d.is_dir():
        return []
    return sorted(p for p in d.iterdir() if p.is_file() and (not prefixo or p.name.startswith(prefixo)))


def b_reconstrucao(c):
    arqs = _arquivos_vista(c, "")
    grafo = c.dir / "grafo.json"
    if not arqs and not grafo.exists():
        return None
    out = [f"## {TITULOS['reconstrucao']}", ""]
    if grafo.exists():
        out.append(f"- grafo materializado: `grafo.json` (sha `{sha8(grafo.read_text(encoding='utf-8'))}`)")
    out += [f"- vista: `{p.relative_to(c.dir)}`" for p in arqs]
    return "\n".join(out)


def _por_dado(nome):
    def f(c):
        arqs = _arquivos_vista(c, nome)
        if not arqs:
            return None
        return "\n".join([f"## {TITULOS[nome]}", ""] + [f"- vista: `{p.relative_to(c.dir)}`" for p in arqs])
    return f


def b_attack_path(c):
    causais = set(vocab("ledger.relacoes_causais") or [])
    afs = [a for a in c.afirmacoes() if (a.get("relacao") or {}).get("rel") in causais
           and estado_de(a.get("base"))[0] == "relacao-comprovada"]
    if not afs:
        return None
    out = [f"## {TITULOS['attack-path']}", ""]
    for a in afs:
        r = a["relacao"]
        out.append(f"- {_ent(r.get('de'))} —{r.get('rel')}→ {_ent(r.get('para'))} (mecanismo: {r.get('mecanismo')}) "
                   f"[{a['id']}]")
    return "\n".join(out)


def b_timeline(c):
    rows = []
    for a in c.afirmacoes():
        no = a.get("no") if isinstance(a.get("no"), dict) else {}
        ts = a.get("ts_evento") or a.get("quando") or no.get("ts")
        if ts:
            rows.append((str(ts), a))
    arqs = _arquivos_vista(c, "timeline")
    if not rows and not arqs:
        return None
    out = [f"## {TITULOS['timeline']}", ""]
    if rows:
        out += ["| Quando | O quê | Confiança | Afirmação |", "|---|---|---|---|"]
        out += [f"| {_cel(ts)} | {_cel(a.get('texto'))} | {rotulo(a.get('confianca'))} | {a['id']} |"
                for ts, a in sorted(rows, key=lambda x: x[0])]
    out += [f"- vista: `{p.relative_to(c.dir)}`" for p in arqs]
    return "\n".join(out)


def _comprometimento(a):
    no = a.get("no") if isinstance(a.get("no"), dict) else {}
    return a.get("comprometimento") or no.get("comprometimento")


def b_escopo(c):
    afs = [a for a in c.afirmacoes() if _comprometimento(a)]
    if not afs:
        return None
    return "\n".join([f"## {TITULOS['escopo']}", "", "| Entidade | Estado | Base | Afirmação |", "|---|---|---|---|"] +
                     [f"| {_cel(_ent(a.get('no')))} | {_comprometimento(a)} | {a.get('base')} | {a['id']} |" for a in afs])


def b_vetor(c):
    hs = [h for h in c.do_tipo("hipotese") if h.get("vetor")]
    afs = [a for a in c.afirmacoes() if a.get("vetor")]
    if not hs and not afs:
        return None
    out = [f"## {TITULOS['vetor']}", ""]
    out += [f"- {h['id']} hipótese de vetor [{h.get('status', 'aberta')}]: {h.get('texto')}" for h in hs]
    out += [f"- {a['id']} {_ok(a)}: {a.get('texto')}" for a in afs]
    return "\n".join(out)


def _mermaid(c, com_evidencias):
    teto = vocab("relatorio.mermaid") or {"nos": 40, "arestas": 60}
    causais = set(vocab("ledger.relacoes_causais") or [])
    nos, arestas, omitidas = {}, [], 0
    for a in c.afirmacoes():
        r = a.get("relacao") or {}
        if not (r.get("de") and r.get("para")):
            continue
        if len(arestas) >= int(teto["arestas"]):
            omitidas += 1
            continue
        for e in (_ent(r["de"]), _ent(r["para"])):
            if e not in nos:
                if len(nos) >= int(teto["nos"]):
                    break
                nos[e] = f"n{len(nos) + 1}"
        if _ent(r["de"]) not in nos or _ent(r["para"]) not in nos:
            omitidas += 1
            continue
        seta = "-->" if r.get("rel") in causais and estado_de(a.get("base"))[0] == "relacao-comprovada" else "-.->"
        rotulo_aresta = f"{r.get('rel')} {a['id']}"
        if com_evidencias:
            rotulo_aresta += " " + " ".join(x for x in refs(a.get("sustentada_por")) if re.match(r"^[EX]-\d{4}$", x))
        arestas.append(f"  {nos[_ent(r['de'])]} {seta}|{rotulo_aresta.strip()}| {nos[_ent(r['para'])]}")
    if not arestas:
        return None
    ref_no = {}
    for a in c.afirmacoes():
        e = _ent(a.get("no")) if a.get("no") else None
        if e in nos:
            ref_no.setdefault(e, a["id"])
    linhas_nos = []
    for e, nid in nos.items():
        rot = (e.replace('"', "'") + (f" {ref_no[e]}" if e in ref_no else "")).strip()
        linhas_nos.append(f'  {nid}["{rot}"]')
    out = ["```mermaid", "graph LR", *linhas_nos, *arestas, "```",
           "Seta cheia: relacao-comprovada (causal); tracejada: correlação ou relação não causal."]
    if omitidas:
        out.append(f"{omitidas} aresta(s) omitida(s) pelo teto `relatorio.mermaid`; ver `grafo.json` ou `linhas.md`.")
    return out


def b_grafo_evidencias(c):
    m = _mermaid(c, True)
    return "\n".join([f"## {TITULOS['grafo-evidencias']}", "", *m]) if m else None


def b_grafo_entidades(c):
    m = _mermaid(c, False)
    return "\n".join([f"## {TITULOS['grafo-entidades']}", "", *m]) if m else None


def b_pivos(c):
    ps = [p for p in c.do_tipo("passo") if p.get("pivo") or p.get("pai")]
    if not ps:
        return None
    res = {r.get("passo"): r for r in c.do_tipo("resultado")}
    return "\n".join([f"## {TITULOS['pivos']}", "", "| Passo | Pai | Chave | Alvo | Motivado por | Resultado |",
                      "|---|---|---|---|---|---|"] +
                     [f"| {p['id']} | {p.get('pai', '')} | {_cel((p.get('pivo') or {}).get('chave'))} | "
                      f"{_cel((p.get('pivo') or {}).get('alvo'))} | {', '.join(refs(p.get('motivado_por')))} | "
                      f"{res.get(p['id'], {}).get('id', '')} |" for p in ps])


def b_descartes(c):
    hs = [h for h in c.do_tipo("hipotese") if estado_de(h.get("status"))[0] == "refutada"]
    afs = [a for a in c.afirmacoes() if estado_de(a.get("avaliacao"))[0] == "benigna"]
    if not hs and not afs:
        return None
    out = [f"## {TITULOS['descartes']}", ""]
    out += [f"- {h['id']} refutada: {h.get('texto')} ({h.get('_transicao', '')})" for h in hs]
    out += [f"- {a['id']} benigna {_ok(a)}: {a.get('texto')}" for a in afs]
    return "\n".join(out)


def _fases(a):
    no = a.get("no") if isinstance(a.get("no"), dict) else {}
    fs = a.get("fases") or no.get("fases")
    out = [f if isinstance(f, dict) else {"tecnica": f} for f in fs or []]
    out += [{"tecnica": t} for t in refs(a.get("attack"))]
    return out


def b_attack(c):
    rows = [(f, a) for a in c.afirmacoes() for f in _fases(a)]
    if not rows:
        return None
    return "\n".join([f"## {TITULOS['attack']}", "", "| Técnica | Tática | Estado | Afirmação |", "|---|---|---|---|"] +
                     [f"| {_cel(f.get('tecnica'))} | {_cel(f.get('tatica', ''))} | {_cel(a.get('avaliacao') or a.get('base'))} "
                      f"| {a['id']} |" for f, a in rows])


def b_cobertura_fase(c):
    fases = {}
    for a in c.afirmacoes():
        for f in _fases(a):
            fases.setdefault(f.get("tatica") or "?", {"obs": [], "gap": []})["obs"].append(f"{f.get('tecnica')} {a['id']}")
    for g in c.do_tipo("lacuna"):
        if g.get("fase") or g.get("tatica"):
            fases.setdefault(g.get("fase") or g.get("tatica"), {"obs": [], "gap": []})["gap"].append(g["id"])
    if not fases:
        return None
    return "\n".join([f"## {TITULOS['cobertura-fase']}", "", "| Tática | Observado | Lacunas |", "|---|---|---|"] +
                     [f"| {t} | {'; '.join(v['obs']) or '—'} | {', '.join(v['gap']) or '—'} |"
                      for t, v in sorted(fases.items())])


def b_deteccoes(c):
    d = c.dir / "deteccoes"
    dets = sorted(p for p in d.iterdir() if p.is_dir() and p.name.startswith("DET-")) if d.is_dir() else []
    if not dets:
        return None
    return "\n".join([f"## {TITULOS['deteccoes']}", ""] + [f"- {p.name} (`deteccoes/{p.name}/`)" for p in dets])


GERADOS = {"cabecalho": b_cabecalho, "linhas": b_linhas, "consultas": b_consultas, "cobertura": b_cobertura,
           "overrides": b_overrides, "iocs": b_iocs, "varredura": b_varredura, "exposicao": b_exposicao,
           "hipoteses": b_hipoteses, "ach": b_ach, "negativa": b_negativa, "reconstrucao": b_reconstrucao,
           "attack-path": b_attack_path, "timeline": b_timeline, "escopo": b_escopo, "vetor": b_vetor,
           "grafo-evidencias": b_grafo_evidencias, "grafo-entidades": b_grafo_entidades, "pivos": b_pivos,
           "descartes": b_descartes, "attack": b_attack, "cobertura-fase": b_cobertura_fase, "deteccoes": b_deteccoes,
           **{n: _por_dado(n) for n in POR_DADO}}


# ---------- plano ----------
def _eh_negativa(c, a):
    txt = str(a.get("texto", "")).lower()
    return estado_de(a.get("avaliacao"))[0] == "benigna" or any(
        re.search(rf"(?<!\w){re.escape(x)}(?!\w)", txt) for x in vocab("grounding.lexicos.negativa") or [])


def plano(c):
    """Lista ordenada de {nome, tipo, obrigatorio, linhas, chave}. `chave` distingue achados por linha."""
    exig = {}

    def exige(nomes, linha=None):
        for n in nomes:
            exig.setdefault(n, set())
            if linha:
                exig[n].add(linha)
    for ln in c.do_tipo("linha"):
        exige(NUCLEO.get(ln.get("capacidade"), []), ln["id"])
        if estado_de(desfecho(c.regs, ln["id"]).get("veredito"))[0] == "nao-observado-no-escopo":
            exige(NEGATIVA, ln["id"])
    causais = set(vocab("ledger.relacoes_causais") or [])
    for a in c.afirmacoes():
        if eh_atribuicao(a):
            exige(["ach"], a.get("linha"))
        if (a.get("relacao") or {}).get("rel") in causais:
            exige(["grafo-evidencias"], a.get("linha"))
        if _comprometimento(a):
            exige(["escopo"], a.get("linha"))
        if _eh_negativa(c, a) and estado_de(a.get("avaliacao"))[0] != "benigna":
            exige(NEGATIVA, a.get("linha"))
    out = []
    for nome in ORDEM:
        if nome == "achados":
            for ln in c.do_tipo("linha"):
                out.append({"nome": f"achados-{ln['id']}", "tipo": "escrever", "obrigatorio": False,
                            "linhas": {ln["id"]}, "linha": ln["id"]})
            continue
        comum = nome in ("cabecalho", "resumo", "linhas", "consultas", "cobertura", "conclusao", "acoes", "overrides")
        tipo = "escrever" if nome in ESCREVER else "gerado"
        if comum or nome in exig:
            out.append({"nome": nome, "tipo": tipo, "obrigatorio": True, "linhas": exig.get(nome, set())})
        elif tipo == "gerado" and GERADOS[nome](c) is not None:
            out.append({"nome": nome, "tipo": tipo, "obrigatorio": False, "linhas": set()})
    return out


def conteudo_gerado(c, item):
    nome = item["nome"]
    corpo_b = GERADOS[nome](c)
    if corpo_b is not None:
        return corpo_b, None
    g = c.lacuna_para(nome, item["linhas"])
    titulo = TITULOS.get(nome, nome)
    motivo = "sem dado no ledger para este bloco"
    if g:
        return f"## {titulo}\n\nNão avaliado: {motivo} [{g}].", g
    return (f"## {titulo}\n\nNão avaliado: {motivo}; registre a lacuna (`cases.py add <caso> lacuna --campo "
            f"bloco={nome} ...`) e regenere."), None


def _escrever_inicial(item):
    base = item["nome"].split("-L-")[0] if item["nome"].startswith("achados-") else item["nome"]
    titulo, guia = ESCREVER["achados" if base == "achados" else base]
    linha = item.get("linha", "")
    return titulo.format(linha=linha), guia.format(linha=linha)


def _render_item(c, item, existente=None):
    if item["tipo"] == "gerado":
        corpo_b, _ = conteudo_gerado(c, item)
        return bloco_gerado(item["nome"], corpo_b, c.head)
    titulo, guia = _escrever_inicial(item)
    texto = existente if existente is not None else guia
    return f"{titulo}\n\n{bloco_escrever(item['nome'], texto)}"


def _eh_template(texto):
    return "_2–4 frases" in texto and "<!-- gerado:" not in texto and "<!-- escrever:" not in texto


def compor_texto(c, existente=None, sobrescrever=False):
    """(texto novo, avisos). Preserva `escrever:` e o texto fora dos marcadores."""
    itens = plano(c)
    avisos = []
    if not existente or _eh_template(existente) or (sobrescrever and "<!-- gerado:" not in existente
                                                    and "<!-- escrever:" not in existente):
        return "\n\n".join(_render_item(c, it) for it in itens) + "\n", avisos
    segs = segmentos(existente)
    if not any(s["tipo"] != "fora" for s in segs):
        return None, ["relatorio.md existe sem marcadores de bloco e não é o template: não sobrescrevo. Mova o texto "
                      "para os blocos `escrever:` ou rode com --sobrescrever"]
    planejados = {it["nome"]: it for it in itens}
    saida = []  # [(nome|None, texto)]
    presentes = set()
    for s in segs:
        if s["tipo"] == "fora":
            saida.append((None, corpo(s)))
        elif s["tipo"] == "escrever":
            presentes.add(s["nome"])
            saida.append((s["nome"], bloco_escrever(s["nome"], corpo(s))))
        else:
            if s["nome"] not in planejados:
                continue
            presentes.add(s["nome"])
            velho = corpo(s)
            if s["attrs"].get("sha") and sha8(velho) != s["attrs"]["sha"] and not sobrescrever:
                novo_corpo = conteudo_gerado(c, planejados[s["nome"]])[0]
                diff = "\n".join(difflib.unified_diff(velho.strip().splitlines(), novo_corpo.strip().splitlines(),
                                                      "à mão", "gerado", lineterm="", n=1))
                avisos.append(f"bloco gerado:{s['nome']} foi editado à mão; mantido. Rode com --sobrescrever para "
                              f"regenerar.\n{diff}")
                saida.append((s["nome"], f"<!-- gerado:{s['nome']} " + " ".join(f"{k}={v}" for k, v in s['attrs'].items())
                              + f" -->\n{velho}\n<!-- /gerado:{s['nome']} -->"))
            else:
                saida.append((s["nome"], _render_item(c, planejados[s["nome"]])))
    ordem = [it["nome"] for it in itens]
    for i, nome in enumerate(ordem):
        if nome in presentes:
            continue
        anteriores = [n for n in ordem[:i] if n in presentes]
        pos = 0
        if anteriores:
            pos = max(j for j, (n, _) in enumerate(saida) if n == anteriores[-1]) + 1
        else:
            pos = next((j for j, (n, _) in enumerate(saida) if n), len(saida))
        saida.insert(pos, (nome, _render_item(c, planejados[nome])))
        presentes.add(nome)
    texto = "\n".join(t if n is None else f"\n{t}\n" for n, t in saida)
    texto = re.sub(r"\n{3,}", "\n\n", texto).strip() + "\n"
    return texto, avisos


def avisos_escrita(texto):
    """Blocos `escrever:` já escritos mas curtos ou sem ID citado. Só aviso: o especialista decide."""
    out = []
    for nome, corpo_b in blocos_escritos(texto).items():
        if vazio(corpo_b):
            continue
        base = "achados" if nome.startswith("achados-") else nome
        if base not in ESCRITA_MINIMA:
            continue
        minimo, ids = ESCRITA_MINIMA[base]
        limpo = re.sub(r"<!--.*?-->", " ", corpo_b, flags=re.S)
        palavras = len(re.findall(r"[\wÀ-ÿ]+", limpo))
        if palavras < minimo:
            out.append(f"escrita: bloco escrever:{nome} tem {palavras} palavras (recomendado ≥ {minimo}); um "
                       "relatório curto perde o raciocínio. Guia: ciclo-investigativo/references/escrita-relatorio.md")
        if ids and not re.search(r"\b[LHPXEAGTDCR]-\d{4}\b", limpo):
            out.append(f"escrita: bloco escrever:{nome} não cita nenhum ID do ledger (A-, E-, G-...); cada afirmação "
                       "do texto deve apontar para o registro que a sustenta")
    return out


def blocos_escritos(texto):
    return {s["nome"]: corpo(s) for s in segmentos(texto or "") if s["tipo"] == "escrever"}


def gestao(c, tecnico):
    esc = blocos_escritos(tecnico)
    afs = c.afirmacoes()
    ovs = [d for d in c.do_tipo("decisao") if d.get("tipo_decisao") == "override"]
    out = [f"# {c.meta.get('titulo', c.dir.name)} — resumo para gestão", "",
           f"**TLP:{c.tlp().upper()}** · **Caso:** `{c.meta.get('id', c.dir.name)}` · **Atualizado:** "
           f"{c.meta.get('atualizado', '')}", "", "## Resumo", "", (esc.get("resumo") or "_Resumo ainda não escrito._").strip(),
           "", "## Desfecho por linha", ""]
    for ln in c.do_tipo("linha"):
        d = desfecho(c.regs, ln["id"])
        out.append(f"- {ln['id']} {ln.get('titulo', '')}: {d.get('veredito') or ln.get('status', 'aberta')}")
    out += ["", "## Ações", "", (esc.get("acoes") or "_Ações ainda não escritas._").strip(), "", "## Números", "",
            f"- {len(c.do_tipo('linha'))} linhas, {len(afs)} afirmações "
            f"({sum(1 for a in afs if a.get('confianca') == 'confirmado')} confirmadas), "
            f"{len(c.do_tipo('lacuna'))} lacunas, {len(ovs)} override(s){' ⚠' if ovs else ''}",
            "", f"Projeção de `relatorio.md`; detalhes e evidências no relatório técnico.", "",
            f"<!-- gerado: cases.py relatorio | ledger={c.head} -->"]
    return "\n".join(out) + "\n"


# ---------- exportações ----------
def exportar(c, formato):
    vistas = c.dir / "vistas"
    vistas.mkdir(exist_ok=True)
    if formato == "evidencias":
        evs = [{"id": e["id"], "fonte": e.get("fonte"), "coletado_em": e.get("coletado_em"),
                "raw_sha256": e.get("raw_sha256"), "raw_ref": None if c.interno(e) else e.get("raw_ref")}
               for e in c.do_tipo("evidencia")]
        destino = vistas / "evidencias.json"
        destino.write_text(json.dumps({"ledger": c.head, "evidencias": evs}, ensure_ascii=False, indent=1) + "\n",
                           encoding="utf-8")
        return destino
    if formato == "navigator":
        tecnicas = []
        for a in c.afirmacoes():
            for f in _fases(a):
                if f.get("tecnica"):
                    tecnicas.append({"techniqueID": f["tecnica"], "tactic": f.get("tatica"), "score": 1,
                                     "comment": a.get("texto", "")[:200],
                                     "metadata": [{"name": "afirmacao", "value": a["id"]}],
                                     "links": [{"label": a["id"], "url": f"cti-ledger:{a['id']}"}]})
        camada = {"name": c.meta.get("titulo", c.dir.name), "domain": "enterprise-attack",
                  "versions": {"layer": "4.5", "attack": "20.1", "navigator": "5.1"},
                  "techniques": [{k: v for k, v in t.items() if v is not None} for t in tecnicas],
                  "legendItems": [{"label": e["legenda"], "color": e["cor"]} for e in vocab("navigator.estados") or []],
                  "description": f"Gerado de ledger={c.head}"}
        destino = vistas / "navigator.json"
        destino.write_text(json.dumps(camada, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        return destino
    if formato == "misp":
        if c.tlp() == "red" and not any(d.get("tipo_decisao") == "tlp_representacao" for d in c.do_tipo("decisao")):
            raise ValueError("TLP:RED sem `decisao{tipo_decisao: tlp_representacao}`: o evento MISP não é gerado")
        atributos = []
        for a in c.afirmacoes():
            if a.get("override") or estado_de(a.get("base"))[0] not in ("observado", "relacao-comprovada") \
                    or a.get("confianca") not in ("confirmado", "provavel") or not isinstance(a.get("no"), dict):
                continue
            atributos.append({"type": a["no"].get("tipo"), "value": a["no"].get("valor"), "comment": a["id"]})
        destino = vistas / "misp-evento.json"
        destino.write_text(json.dumps({"Event": {"info": c.meta.get("titulo"), "Attribute": atributos,
                                                 "Tag": [{"name": f"tlp:{c.tlp()}"}]}}, ensure_ascii=False, indent=1)
                           + "\n", encoding="utf-8")
        return destino
    raise ValueError(f"exportação {formato!r} não implementada nesta entrega (há: evidencias, navigator, misp)")


def compor(caso_dir, publico=None, entidade=None, exportar_fmt=None, sobrescrever=False, html=True):
    """Compõe os entregáveis. Devolve (escritos, avisos)."""
    caso_dir = Path(caso_dir)
    c = Ctx(caso_dir, publico=bool(publico), entidade=entidade)
    escritos, avisos = [], []
    tecnico = caso_dir / "relatorio.md"
    if exportar_fmt:
        escritos.append(str(exportar(c, exportar_fmt).relative_to(caso_dir)))
        return escritos, avisos
    if publico == "misp":
        escritos.append(str(exportar(c, "misp").relative_to(caso_dir)))
        return escritos, avisos
    existente = tecnico.read_text(encoding="utf-8") if tecnico.exists() else None
    if publico == "gestao":
        (caso_dir / "relatorio-gestao.md").write_text(gestao(c, existente or ""), encoding="utf-8")
        return ["relatorio-gestao.md"], avisos
    if publico or entidade:
        nome = "relatorio-publico.md" if publico else "relatorio-entidade-" + re.sub(r"[^\w.-]+", "-", entidade) + ".md"
        destino = caso_dir / nome
        base_esc = blocos_escritos(existente)
        texto = "\n\n".join(_render_item(c, it, base_esc.get(it["nome"])) for it in plano(c)) + "\n"
        destino.write_text(texto, encoding="utf-8")
        escritos.append(nome)
        _html(c, texto, destino.with_suffix(".html"), escritos, avisos, html)
        return escritos, avisos
    texto, av = compor_texto(c, existente, sobrescrever)
    avisos += av
    if texto is not None:
        tecnico.write_text(texto, encoding="utf-8")
        escritos.append("relatorio.md")
    (caso_dir / "relatorio-gestao.md").write_text(gestao(c, texto or existente or ""), encoding="utf-8")
    escritos.append("relatorio-gestao.md")
    _html(c, texto or existente or "", tecnico.with_suffix(".html"), escritos, avisos, html)
    avisos += avisos_escrita(texto or existente or "")
    return escritos, avisos


def _html(c, texto, destino, escritos, avisos, ativo=True):
    """Versão HTML ao lado do markdown. Falha vira aviso: o markdown continua sendo o entregável oficial."""
    if not ativo:
        return
    try:
        from . import relatorio_html
        relatorio_html.de_caso(c, texto, destino)
        escritos.append(destino.name)
        faltam = [n for n in ("ds.css", "marca.json") if not (relatorio_html.ASSETS / n).exists()]
        if faltam:
            avisos.append(f"relatório HTML sem o design system ({', '.join(faltam)} ausente em templates/relatorio-html/, "
                          "fora do git): rode scripts/build-relatorio-html.sh com o design-system/ local")
    except Exception as e:  # noqa: BLE001 - o HTML nunca derruba o relatório
        avisos.append(f"relatório HTML não gerado ({type(e).__name__}: {e}); o markdown está completo")
