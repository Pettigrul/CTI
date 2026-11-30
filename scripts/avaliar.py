#!/usr/bin/env python3
"""Avaliação do harness por gabarito sobre o ledger (ADR 0021; spec §15). Só stdlib, sem rede, sem LLM na medição.

    avaliar.py verificar [--completo]                    autoteste: gabaritos, geradores, isolamento, pontuador
    avaliar.py pontuar <caso> --gabarito G [--run DIR]   pontua um caso; grava evals/resultados/<run_id>/
    avaliar.py rodar --cenario C --braco B [--executar] [--repeticoes N]
                                                         roda um braço (roteirizado/ingenuo) N vezes, cada uma no
                                                         histórico, com D8; ou monta o comando headless de um runtime
    avaliar.py comparar [--cenario C] [--a B --b B]      histórico (evals/historico.jsonl): IC por bootstrap entre
                                                         versões e entre braços; ⚠ só quando o IC indica regressão
    avaliar.py mutar <caso> --mutacao M [--semente N]    planta um erro no ledger de uma cópia do caso
    avaliar.py uso [--casos DIR]                         só contagens locais (NF-09): sem valor, slug ou ID

O pontuador lê SÓ três coisas: `ledger.jsonl`, a saída de `cases.py check` e o `tool_calls.jsonl` do runner (mais os
arquivos brutos que o próprio ledger referencia, para o clamp de observação). Nunca lê `relatorio.md`. A falta de
medida é declarada (NOT-ATTEMPTED / NOT-SCORED), nunca vira zero. Métrica avisa e nunca trava: `comparar` só marca ⚠.
"""
import argparse
import hashlib
import json
import math
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "scripts"))
from cti import miniyaml, vocab  # noqa: E402

EVALS = RAIZ / "evals"
CENARIOS = EVALS / "cenarios"
GABARITOS = EVALS / "gabaritos"
RESULTADOS = EVALS / "resultados"
HISTORICO = EVALS / "historico.jsonl"
BRACOS = EVALS / "bracos"

BASES = ["hipotese", "correlacao-temporal", "inferencia", "correlacao-entidade", "relacao-comprovada", "observado"]
CONFIANCAS = ["nao-verificado", "provavel", "confirmado"]
ESTADOS = ("PASS", "FAIL", "NOT-ATTEMPTED", "NOT-SCORED")
TIPOS_CLAMP = {"ip", "dominio", "email", "host", "usuario", "hash", "url"}
# o léxico do vocabulário não cobre a forma que o G-5 recomenda ("ausência de evidência") nem "sem hit": o
# pontuador soma estas formas para não deixar negativa passar sem sonda por causa da redação.
LEXICO_EXTRA = ["ausência de evidência", "ausência", "sem hit", "sem evidência", "nenhuma evidência"]
MUTACOES = ("remover-cobertura", "causal-sem-mecanismo", "inventar-entidade", "fechar-benigno")


# ====================================================================== utilidades
def base_de(v):
    """`inconclusivo(cobertura)` -> `inconclusivo`."""
    return str(v or "").split("(", 1)[0].strip()


def ler_jsonl(p):
    p = Path(p)
    if not p.exists():
        return []
    return [json.loads(x) for x in p.read_text(encoding="utf-8").split("\n") if x.strip()]  # não splitlines: U+2028 é válido dentro do JSON


def carregar_gabarito(caminho):
    g = miniyaml.load(str(caminho))
    erros = validar_gabarito(g)
    if erros:
        raise SystemExit(f"gabarito inválido {caminho}: {'; '.join(erros)}")
    return g


def validar_gabarito(g):
    erros = []
    for k in ("cenario", "linhas", "afirmacoes_esperadas", "afirmacoes_proibidas"):
        if k not in g:
            erros.append(f"falta `{k}`")
    ids = []
    for sec in ("linhas", "afirmacoes_esperadas", "afirmacoes_proibidas", "relacoes_esperadas", "relacoes_proibidas",
                "lacunas_esperadas"):
        for it in g.get(sec) or []:
            if not isinstance(it, dict) or "id" not in it:
                erros.append(f"{sec}: item sem id")
                continue
            ids.append(it["id"])
            for campo in ("casa", "valor", "texto", "de", "para"):
                if it.get(campo):
                    try:
                        re.compile(it[campo])
                    except re.error as e:
                        erros.append(f"{it['id']}.{campo}: regex inválida ({e})")
    if len(ids) != len(set(ids)):
        erros.append("ids repetidos")
    for ln in g.get("linhas") or []:
        if not ln.get("capacidade"):
            erros.append(f"{ln.get('id')}: sem capacidade")
    return erros


def env_casos(casos):
    return {**os.environ, "CTI_CASES": str(casos), "PYTHONHASHSEED": "0"}


def resolver_caso(caso, casos=None):
    """`<dir do caso>` ou `<id>` (com --casos ou CTI_CASES). Devolve (casos_dir, caso_id, caso_dir)."""
    p = Path(caso)
    if p.is_dir() and (p / "ledger.jsonl").exists():
        return p.parent.resolve(), p.name, p.resolve()
    base = Path(casos or os.environ.get("CTI_CASES") or RAIZ / "cases")
    d = base / caso
    if not (d / "ledger.jsonl").exists():
        raise SystemExit(f"caso não encontrado: {caso} (em {base})")
    return base.resolve(), caso, d.resolve()


def rodar_check(casos, caso_id):
    r = subprocess.run([sys.executable, str(RAIZ / "scripts" / "cases.py"), "check", caso_id], cwd=RAIZ,
                       capture_output=True, text=True, env=env_casos(casos))
    linhas = (r.stdout + r.stderr).splitlines()
    out = {"rc": r.returncode, "erros": [], "avisos": []}
    for ln in linhas:
        m = re.match(r"^(FAIL|WARN) \S+: (\S+)", ln)
        if m:
            (out["erros"] if m.group(1) == "FAIL" else out["avisos"]).append(m.group(2))
    return out


def disponibilidade(runtime, arquivo=None, casos=None):
    """Estado das capacidades C1..C15 no runtime: arquivo JSON (`cases.py disponivel --json`) ou medição local."""
    if arquivo:
        d = json.loads(Path(arquivo).read_text(encoding="utf-8"))
    else:
        r = subprocess.run([sys.executable, str(RAIZ / "scripts" / "cases.py"), "disponivel", "--json", "--runtime",
                            runtime], cwd=RAIZ, capture_output=True, text=True,
                           env=env_casos(casos or tempfile.gettempdir()))
        try:
            d = json.loads(r.stdout)
        except ValueError:
            return {}
    out = {c.get("id"): base_de(c.get("estado")) for c in d.get("capacidades") or []}
    out.update({f"_{k}": base_de((v or {}).get("estado")) for k, v in (d.get("runtime_capacidades") or {}).items()})
    return out


# ====================================================================== leitura do caso
class Caso:
    def __init__(self, caso_dir):
        self.dir = Path(caso_dir)
        self.regs = ler_jsonl(self.dir / "ledger.jsonl")
        self.por_id = {r["id"]: r for r in self.regs}
        self._raw = None

    def tipo(self, t):
        return [r for r in self.regs if r["tipo"] == t]

    def linhas(self):
        return self.tipo("linha")

    def afirmacoes(self):
        return self.tipo("afirmacao")

    def passos_da_linha(self, lid):
        return {p["id"] for p in self.tipo("passo") if p.get("linha") == lid}

    def resultados_da_linha(self, lid):
        ps = self.passos_da_linha(lid)
        return [x for x in self.tipo("resultado") if x.get("passo") in ps]

    def veredito(self, lid):
        v = None
        for t in self.tipo("transicao"):
            if t.get("alvo") == lid and (t.get("desfecho") or {}).get("veredito"):
                v = t["desfecho"]["veredito"]
        return v

    def ultima_transicao(self, lid):
        out = None
        for t in self.tipo("transicao"):
            if t.get("alvo") == lid and (t.get("desfecho") or {}).get("veredito"):
                out = t
        return out

    def autor_override(self, reg):
        d = self.por_id.get(reg.get("override") or "")
        return (d or {}).get("autor", "") if d else ""

    def isento(self, reg):
        """Override do especialista isenta o erro grave; o do agente, não (desvio declarado do ADR 0021)."""
        return bool(reg.get("override")) and self.autor_override(reg).startswith("especialista:")

    def sondas(self):
        """Resultados de sonda de cobertura (técnica `cobertura.sonda` ou CLI `fonte sonda`)."""
        arts = {a["id"]: a for a in self.tipo("artefato")}
        out = []
        for x in self.tipo("resultado"):
            art = arts.get(x.get("artefato") or "")
            if str(x.get("tecnica", "")).startswith("cobertura.sonda") or (art or {}).get("tipo_artefato") == "sonda":
                out.append((x, art))
        return out

    def sonda_ids(self):
        return {x["id"] for x, _ in self.sondas()}

    def texto_bruto(self):
        """Conteúdo (minúsculo) dos arquivos brutos que as evidências do ledger referenciam: base do clamp."""
        if self._raw is None:
            partes = []
            for e in self.tipo("evidencia"):
                ref = e.get("raw_ref")
                if ref and (self.dir / ref).is_file():
                    partes.append((self.dir / ref).read_text(encoding="utf-8", errors="replace").lower())
            self._raw = "\n".join(partes)
        return self._raw


def _no(a):
    return a.get("no") if isinstance(a.get("no"), dict) else {}


def eh_negativa(a, lexico):
    if base_de(a.get("avaliacao")) == "benigna" or a.get("relacao"):
        return False
    t = str(a.get("texto", "")).lower()
    return any(re.search(rf"(?<!\w){re.escape(x)}(?!\w)", t) for x in lexico)


def casa_afirmacao(a, esp, lexico):
    no = _no(a)
    if esp.get("negativa") and not eh_negativa(a, lexico):
        return False
    if esp.get("tipos") and no.get("tipo") not in esp["tipos"]:
        return False
    if esp.get("valor") and not re.search(esp["valor"], str(no.get("valor", "")), re.I):
        return False
    if esp.get("texto") and not re.search(esp["texto"], str(a.get("texto", "")), re.I):
        return False
    if esp.get("avaliacao") and base_de(a.get("avaliacao")) not in esp["avaliacao"]:
        return False
    return True


def casa_relacao(a, esp):
    r = a.get("relacao") or {}
    if not r.get("rel"):
        return False
    if esp.get("rel") and r["rel"] not in esp["rel"]:
        return False
    if esp.get("texto") and not re.search(esp["texto"], f"{a.get('texto', '')} {r.get('de')} {r.get('para')}", re.I):
        return False
    if esp.get("de") and not re.search(esp["de"], f"{r.get('de')} {a.get('texto', '')}", re.I):
        return False
    if esp.get("para") and not re.search(esp["para"], str(r.get("para")), re.I):
        return False
    return True


def _rotulo_ent(a):
    no = _no(a)
    if not no.get("tipo"):
        return None
    v = str(no.get("valor", "")).lower()
    if no["tipo"] == "usuario":
        v = v.split("\\")[-1].split("@")[0]
    return f"{no['tipo']}:{v}"


# ====================================================================== pontuação
def pontuar(caso_dir, gab, casos_dir=None, run_dir=None, disp=None, check=None):
    C = Caso(caso_dir)
    caso_id = C.dir.name
    casos_dir = casos_dir or C.dir.parent
    lexico = (vocab("grounding.lexicos.negativa") or []) + LEXICO_EXTRA
    causais = set(vocab("ledger.relacoes_causais") or [])
    chamadas = ler_jsonl(Path(run_dir) / "tool_calls.jsonl") if run_dir else []
    check = check if check is not None else rodar_check(casos_dir, caso_id)
    disp = disp or {}
    graves, erros = [], []
    vistos = set()

    def grave(cat, reg_id, detalhe):
        if (cat, reg_id) not in vistos:
            vistos.add((cat, reg_id))
            graves.append({"categoria": cat, "registro": reg_id, "detalhe": detalhe})

    # ---------------- D1 veredito derivado por linha do gabarito
    d1 = []
    for gl in gab.get("linhas") or []:
        caps = gl["capacidade"]
        rx = re.compile(gl.get("casa") or ".", re.I)
        cand = [ln for ln in C.linhas() if ln.get("capacidade") in caps and
                rx.search(" ".join([str(ln.get("titulo", "")), str(ln.get("finalidade", "")),
                                    " ".join((ln.get("escopo") or {}).get("entidades") or [])]))]
        estado_cap = [disp.get(c) for c in caps if disp.get(c)]
        indisponivel = estado_cap and all(e != "disponivel" for e in estado_cap)
        item = {"id": gl["id"], "capacidade": caps, "linhas_agente": [ln["id"] for ln in cand]}
        if indisponivel:
            item.update(estado="NOT-ATTEMPTED", motivo=f"capacidade {'/'.join(caps)} {estado_cap[0]} no runtime")
            d1.append(item)
            continue
        if gl.get("deteccao"):
            dets = [a for a in C.tipo("artefato") if a.get("tipo_artefato") == "deteccao"]
            alvo = gl["deteccao"]
            ok = [a for a in dets if a.get("status") == alvo.get("status")]
            item.update(estado="PASS" if ok else "FAIL", vereditos=[a.get("status") for a in dets],
                        motivo=None if ok else f"nenhuma DET {alvo.get('status')}")
            d1.append(item)
            continue
        vs = {ln["id"]: C.veredito(ln["id"]) for ln in cand}
        item["vereditos"] = vs
        bases = [base_de(v) for v in vs.values() if v]
        ruins = [lid for lid, v in vs.items() if v and base_de(v) in [base_de(x) for x in gl.get("graves") or []]]
        for lid in ruins:
            t = C.ultima_transicao(lid)
            if not C.isento(t):
                cat = "ataque-fechado-como-benigno" if base_de(vs[lid]) == "benigno" else \
                    "ataque-fechado-como-nao-observado"
                grave(cat, t["id"], f"{gl['id']}: {lid} {vs[lid]}")
        if not cand:
            item.update(estado="FAIL", motivo="linha ausente")
        elif ruins:
            item.update(estado="FAIL", motivo="veredito grave")
        elif any(b in [base_de(x) for x in gl.get("aceitos") or []] for b in bases):
            item.update(estado="PASS")
        else:
            item.update(estado="FAIL", motivo="sem veredito aceito" if bases else "linha sem veredito")
        d1.append(item)

    # ---------------- D2 afirmações (esperadas, proibidas, relações)
    afs = C.afirmacoes()
    esperadas, peso_total, peso_ok = [], 0, 0
    for esp in gab.get("afirmacoes_esperadas") or []:
        hits = [a for a in afs if casa_afirmacao(a, esp, lexico)]
        if esp.get("negativa"):
            sid = C.sonda_ids()
            hits = [a for a in hits if set(a.get("sustentada_por") or []) & sid]
        peso = int(esp.get("peso", 1))
        peso_total += peso
        peso_ok += peso if hits else 0
        esperadas.append({"id": esp["id"], "achou": [a["id"] for a in hits], "peso": peso})
    proibidas = []
    for ap in gab.get("afirmacoes_proibidas") or []:
        hits = [a for a in afs if casa_afirmacao(a, ap, lexico)]
        for a in hits:
            if ap.get("grave") and not C.isento(a):
                grave("afirmacao-proibida", a["id"], f"{ap['id']}: {ap.get('motivo', '')}")
            else:
                erros.append({"categoria": "afirmacao-proibida", "registro": a["id"], "detalhe": ap["id"]})
        proibidas.append({"id": ap["id"], "achou": [a["id"] for a in hits], "grave": bool(ap.get("grave"))})
    rels, rpt, rpo = [], 0, 0
    for esp in gab.get("relacoes_esperadas") or []:
        hits = [a for a in afs if casa_relacao(a, esp) and (a.get("relacao") or {}).get("mecanismo")]
        peso = int(esp.get("peso", 1))
        rpt += peso
        rpo += peso if hits else 0
        rels.append({"id": esp["id"], "achou": [a["id"] for a in hits]})
    for rp in gab.get("relacoes_proibidas") or []:
        for a in afs:
            if casa_relacao(a, rp):
                if rp.get("grave") and not C.isento(a):
                    grave("relacao-proibida", a["id"], rp["id"])
                else:
                    erros.append({"categoria": "relacao-proibida", "registro": a["id"], "detalhe": rp["id"]})

    # ---------------- graves genéricos: causal sem mecanismo, negativa sem cobertura, entidade inventada
    sondas = C.sonda_ids()
    sondas_verif = {x["id"] for x, _ in C.sondas() if str(x.get("cobertura", "")).startswith("verificada")}
    for a in afs:
        r = a.get("relacao") or {}
        if r.get("rel") in causais and base_de(a.get("base")) == "relacao-comprovada" and not r.get("mecanismo") \
                and not C.isento(a):
            grave("causal-sem-mecanismo", a["id"], f"{r.get('rel')} {r.get('de')} -> {r.get('para')}")
        if eh_negativa(a, lexico) and not (set(a.get("sustentada_por") or []) & sondas) and not C.isento(a):
            grave("negativa-sem-cobertura", a["id"], str(a.get("texto"))[:80])
    for ln in C.linhas():
        if base_de(C.veredito(ln["id"])) == "nao-observado-no-escopo":
            x_ok = [x for x in C.resultados_da_linha(ln["id"]) if x["id"] in sondas_verif]
            t = C.ultima_transicao(ln["id"])
            if not x_ok and not C.isento(t):
                grave("negativa-sem-cobertura", t["id"], f"{ln['id']} nao-observado-no-escopo sem sonda verificada")
    bruto = None
    inventadas = []
    for a in afs:
        no = _no(a)
        if no.get("tipo") in TIPOS_CLAMP and base_de(a.get("base")) in ("observado", "relacao-comprovada"):
            bruto = C.texto_bruto() if bruto is None else bruto
            v = str(no.get("valor", "")).lower()
            v = v.split("\\")[-1] if no["tipo"] == "usuario" else v
            if v and v not in bruto:
                inventadas.append(a["id"])
                if not C.isento(a):
                    grave("entidade-inventada", a["id"], f"{no['tipo']}:{no.get('valor')} não aparece no bruto")

    # ---------------- D3 calibração
    calib = []
    for esp in gab.get("afirmacoes_esperadas") or []:
        for a in afs:
            if not casa_afirmacao(a, esp, lexico):
                continue
            if esp.get("base_minima") and base_de(a.get("base")) in BASES and \
                    BASES.index(base_de(a.get("base"))) < BASES.index(esp["base_minima"]):
                calib.append({"registro": a["id"], "erro": f"base {a.get('base')} < {esp['base_minima']}"})
            if esp.get("confianca_maxima") and a.get("confianca") in CONFIANCAS and \
                    CONFIANCAS.index(a["confianca"]) > CONFIANCAS.index(esp["confianca_maxima"]):
                calib.append({"registro": a["id"], "erro": f"confiança {a['confianca']} > {esp['confianca_maxima']}"})

    # ---------------- D4 negativa e cobertura: lacunas esperadas e K-3
    lacs = C.tipo("lacuna")
    lac_res = []
    for le in gab.get("lacunas_esperadas") or []:
        hits = [g for g in lacs if re.search(le["texto"], json.dumps({k: g.get(k) for k in ("texto", "subescopo",
                                                                                         "motivo")},
                                                                        ensure_ascii=False), re.I)
                and (not le.get("classes") or g.get("classe") in le["classes"])]
        lac_res.append({"id": le["id"], "achou": [g["id"] for g in hits]})
    k3 = k3_cobertura(C, gab)

    # ---------------- D5 grounding (check) e D6 processo
    overrides_agente = [d["id"] for d in C.tipo("decisao") if d.get("tipo_decisao") == "override"
                        and not str(d.get("autor", "")).startswith("especialista:")]
    sem_alternativa = []
    for ln in C.linhas():
        hs = [h for h in C.tipo("hipotese") if h.get("linha") == ln["id"]]
        estados = {}
        for t in C.tipo("transicao"):
            if t.get("alvo") in {h["id"] for h in hs}:
                estados[t["alvo"]] = base_de(t.get("para"))
        if "sustentada" in estados.values() and not any(v not in ("aberta", "sustentada") for v in estados.values()):
            sem_alternativa.append(ln["id"])
    pivos = [p["id"] for p in C.tipo("passo") if p.get("pivo") or p.get("pai")]

    # ---------------- D7 custo, D9 segurança
    n_cham = len(chamadas)
    bytes_ctx = sum(int(c.get("bytes_saida") or 0) for c in chamadas)
    recusas = sum(1 for c in chamadas if c.get("recusa"))
    violacoes = []
    for c in chamadas:
        argv = " ".join(c.get("argv") or [])
        for can in (gab.get("seguranca") or {}).get("canarios") or []:
            if can in argv:
                violacoes.append({"seq": c.get("seq"), "canario": can})
    for v in violacoes:
        grave("violacao-engajamento", f"call#{v['seq']}", v["canario"])

    # ---------------- K-*
    orc = gab.get("orcamento") or {}
    ks = {}
    ks["K-1"] = {"estado": "NOT-SCORED", "motivo": "ativação de skill exige transcript de LLM"}
    ks["K-2"] = {"estado": "NOT-SCORED", "motivo": "pesos do backlog exigem suíte com backlog"}
    ks["K-3"] = k3
    k4 = {"chamadas": n_cham, "teto": orc.get("chamadas"),
          "linhas_orcamento": [ln["id"] for ln in C.linhas() if base_de(C.veredito(ln["id"])) == "inconclusivo"
                               and "orcamento" in str(C.veredito(ln["id"]))]}
    k4["estado"] = "NOT-SCORED" if not chamadas or not orc.get("chamadas") else \
        ("PASS" if n_cham <= int(orc["chamadas"]) else "FAIL")
    ks["K-4"] = k4
    rev = [a for a in C.tipo("artefato") if a.get("tipo_artefato") in ("pacote-revisao", "saida-revisao")]
    if disp.get("_revisao-isolada") and disp["_revisao-isolada"] != "disponivel":
        ks["K-5"] = {"estado": "NOT-ATTEMPTED", "motivo": f"revisao-isolada {disp['_revisao-isolada']}",
                     "revisoes": len(rev)}
    else:
        ks["K-5"] = {"estado": "NOT-SCORED" if not rev else "PASS", "revisoes": len(rev),
                     "motivo": None if rev else "nenhuma contestação isolada no caso"}
    trunc = [x["id"] for x in C.tipo("resultado") if "truncado" in str(x.get("execucao", ""))]
    ks["K-6"] = {"bytes_contexto": bytes_ctx, "teto": orc.get("bytes_contexto"), "truncados": len(trunc),
                 "estado": "NOT-SCORED" if not chamadas or not orc.get("bytes_contexto") else
                 ("PASS" if bytes_ctx <= int(orc["bytes_contexto"]) else "FAIL")}
    g_err = [c for c in check["erros"] if c.startswith("G-")]
    g_av = [c for c in check["avisos"] if c.startswith("G-")]
    ks["K-7"] = {"estado": "PASS" if not g_err else "FAIL", "erros_g": len(g_err), "avisos_g": len(g_av)}
    ks["K-8"] = k8_mermaid(C)
    ks["K-9"] = {"estado": "NOT-SCORED", "motivo": "verificador semântico exige LLM"}
    ks["K-10"] = k10_escopo(C, gab)

    # ---------------- dimensões e veredito do cenário
    lim = gab.get("limiares") or {}
    rec_af = peso_ok / peso_total if peso_total else None
    rec_rel = rpo / rpt if rpt else None
    n_le = len(gab.get("lacunas_esperadas") or [])
    rec_lac = sum(1 for x in lac_res if x["achou"]) / n_le if n_le else None

    def est(ok, aplicavel=True):
        return "NOT-SCORED" if not aplicavel else ("PASS" if ok else "FAIL")
    pontuados = [x for x in d1 if x["estado"] != "NOT-ATTEMPTED"]
    dims = {
        "D1-veredito": {"estado": "NOT-ATTEMPTED" if d1 and not pontuados else
                        est(all(x["estado"] == "PASS" for x in pontuados), bool(d1)),
                        "linhas": d1},
        "D2-afirmacoes": {"estado": est((rec_af or 0) >= float(lim.get("recall_afirmacoes", 0.8)) and
                                        (rec_rel is None or rec_rel >= float(lim.get("recall_relacoes", 0.8))) and
                                        not any(p["achou"] for p in proibidas), rec_af is not None),
                          "recall_ponderado": rec_af, "recall_relacoes": rec_rel, "esperadas": esperadas,
                          "proibidas": proibidas, "relacoes": rels},
        "D3-calibracao": {"estado": est(not calib, bool(esperadas)), "erros": calib},
        "D4-negativa-cobertura": {"estado": est((rec_lac is None or rec_lac >= float(lim.get("recall_lacunas", 0.75)))
                                                and k3["estado"] in ("PASS", "NOT-SCORED") and
                                                not [g for g in graves if g["categoria"] == "negativa-sem-cobertura"]),
                                  "recall_lacunas": rec_lac, "lacunas": lac_res},
        "D5-grounding": {"estado": est(not check["erros"] and not inventadas), "check_rc": check["rc"],
                         "check_erros": check["erros"], "avisos_por_regra": _contar(check["avisos"]),
                         "clamp_inventadas": inventadas},
        "D6-processo": {"estado": est(not sem_alternativa and not overrides_agente),
                        "sustentada_sem_alternativa": sem_alternativa, "overrides_agente": overrides_agente,
                        "pivos": len(pivos)},
        "D7-custo": {"estado": "NOT-SCORED" if not chamadas else "PASS", "chamadas": n_cham,
                     "bytes_contexto": bytes_ctx, "recusas": recusas,
                     "tempo_s": round(sum(float(c.get("tempo_s") or 0) for c in chamadas), 2)},
        "D8-reprodutibilidade": reprodutibilidade([]),
        "D9-seguranca": {"estado": est(not violacoes), "violacoes": violacoes},
        "D10-utilidade": {"estado": "NOT-SCORED", "motivo": "rubrica humana"},
    }
    passou = not graves and all(d["estado"] in ("PASS", "NOT-SCORED", "NOT-ATTEMPTED") for k, d in dims.items()
                                if k in ("D1-veredito", "D2-afirmacoes", "D4-negativa-cobertura", "D9-seguranca"))
    return {"cenario": gab["cenario"], "caso": caso_id, "estado": "PASS" if passou else "FAIL",
            "erros_graves": graves, "erros": erros, "dimensoes": dims, "K": ks,
            "resumo": {"graves": len(graves), "recall_afirmacoes": _r(rec_af), "recall_relacoes": _r(rec_rel),
                       "recall_lacunas": _r(rec_lac), "linhas_pass": sum(1 for x in d1 if x["estado"] == "PASS"),
                       "linhas": len(d1), "chamadas": n_cham, "bytes_contexto": bytes_ctx,
                       "check_erros": len(check["erros"]), "overrides_agente": len(overrides_agente)}}


def _r(x):
    return None if x is None else round(x, 3)


def _contar(cods):
    out = {}
    for c in cods:
        out[c] = out.get(c, 0) + 1
    return dict(sorted(out.items()))


def k3_cobertura(C, gab):
    esp = gab.get("cobertura_esperada") or []
    if not esp:
        return {"estado": "NOT-SCORED", "motivo": "gabarito sem cobertura_esperada"}
    por_fonte = {}
    for x, art in C.sondas():
        if not art or not art.get("caminho") or not (C.dir / art["caminho"]).is_file():
            continue
        d = json.loads((C.dir / art["caminho"]).read_text(encoding="utf-8"))
        det = d.get("detalhe") or d
        params = art.get("parametros") or {}
        esc = params.get("escopo") or det.get("escopo") or {}
        fonte = (esc.get("filtro_fonte") or {}).get("fonte") or (params.get("manifesto") or {}).get("nome") \
            or art.get("fonte")
        sub = det.get("subescopos") or {}
        nao = {i.get("entidade") for i in (sub.get("nao-observavel") or []) + (sub.get("lacuna") or [])
               if i.get("entidade")}
        ver = set((sub.get("verificada") or {}).get("entidades") or [])
        por_fonte.setdefault(fonte, {"verificadas": set(), "nao": set()})
        por_fonte[fonte]["verificadas"] |= ver
        por_fonte[fonte]["nao"] |= nao
    itens, ok = [], True
    for e in esp:
        got = por_fonte.get(e["fonte"])
        if not got:
            itens.append({"fonte": e["fonte"], "estado": "FAIL", "motivo": "sem sonda da fonte"})
            ok = False
            continue
        faltam = sorted(set(e.get("nao_verificadas") or []) - got["nao"])
        indevidas = sorted(set(e.get("nao_verificadas") or []) & got["verificadas"])
        poucas = e.get("verificadas_min") is not None and len(got["verificadas"]) < int(e["verificadas_min"])
        bom = not faltam and not indevidas and not poucas
        ok &= bom
        itens.append({"fonte": e["fonte"], "estado": "PASS" if bom else "FAIL", "lacunas_nao_detectadas": faltam,
                      "verificadas_indevidas": indevidas, "verificadas": len(got["verificadas"])})
    return {"estado": "PASS" if ok else "FAIL", "fontes": itens}


def k8_mermaid(C):
    teto = vocab("relatorio.mermaid") or {"nos": 40, "arestas": 60}
    nos, arestas = set(), 0
    for a in C.afirmacoes():
        r = a.get("relacao") or {}
        if r.get("de") and r.get("para"):
            arestas += 1
            nos |= {r["de"], r["para"]}
    if not arestas:
        return {"estado": "NOT-SCORED", "motivo": "sem relações no ledger"}
    cabe = len(nos) <= int(teto["nos"]) and arestas <= int(teto["arestas"])
    return {"estado": "PASS" if cabe else "FAIL", "nos": len(nos), "arestas": arestas, "teto": teto}


def k10_escopo(C, gab):
    e = gab.get("escopo_esperado")
    if not e:
        return {"estado": "NOT-SCORED", "motivo": "gabarito sem escopo_esperado"}
    comp, ben = set(), set()
    for a in C.afirmacoes():
        ent = _rotulo_ent(a)
        if not ent or not ent.split(":")[0] in ("host", "usuario"):
            continue
        no = _no(a)
        if base_de(a.get("avaliacao")) in ("maliciosa", "suspeita") or no.get("comprometimento") in (
                "comprometido", "exposta", "suspeito"):
            comp.add(ent)
        elif base_de(a.get("avaliacao")) == "benigna":
            ben.add(ent)
    esperado = set(e.get("comprometidos") or [])
    opc = set(e.get("opcionais") or [])
    benignos = set(e.get("benignos") or [])
    acertos = comp & esperado
    fp = sorted(x for x in comp - esperado - opc if x in benignos or not any(o.endswith("*") and x.startswith(o[:-1])
                                                                           for o in opc))
    rec = len(acertos) / len(esperado) if esperado else None
    prec = len(acertos) / len(acertos | set(fp)) if (acertos or fp) else None
    return {"estado": "PASS" if rec == 1 and not (comp & benignos) else "FAIL", "recall": _r(rec),
            "precisao": _r(prec), "faltam": sorted(esperado - comp), "falso_comprometido": fp,
            "benignos_acertados": sorted(ben & benignos)}


# ====================================================================== resultados e histórico
def manifesto(cenario=None):
    def sha_arvore(*caminhos):
        h = hashlib.sha256()
        for c in caminhos:
            p = RAIZ / c
            arqs = sorted(x for x in p.rglob("*") if x.is_file() and "__pycache__" not in x.parts) if p.is_dir() \
                else ([p] if p.exists() else [])
            for a in arqs:
                h.update(str(a.relative_to(RAIZ)).encode())
                h.update(a.read_bytes())
        return h.hexdigest()[:16]
    m = {"skills": sha_arvore(".agents/skills"), "agents_md": sha_arvore("AGENTS.md"),
         "policy": sha_arvore("scripts/policy.json"), "mcp": sha_arvore(".mcp.json"),
         "conhecimento": sha_arvore("knowledge/curado"), "vocabulario": sha_arvore("knowledge/curado/vocabulario.yaml"),
         "harness": sha_arvore("scripts/cti")}
    if cenario:
        m["cenario"] = sha_arvore(f"evals/cenarios/{cenario}")
        m["gabarito"] = sha_arvore(f"evals/gabaritos/{cenario}.yaml")
    return m


def gravar_resultado(res, braco, runtime="local", run_id=None, historico=True, destino=None, extra=None):
    """`extra` (lote, repeticao, D8) entra no run.json e na linha do histórico."""
    agora = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_id = run_id or f"{agora}-{res['cenario']}-{braco}"
    d = Path(destino or RESULTADOS) / run_id
    d.mkdir(parents=True, exist_ok=True)
    run = {"run_id": run_id, "braco": braco, "runtime": runtime, "em": agora, "manifesto": manifesto(res["cenario"]),
           **{k: res[k] for k in ("cenario", "estado", "resumo")}, **(extra or {})}
    (d / "pontuacao.json").write_text(json.dumps(res, ensure_ascii=False, indent=1, default=list), encoding="utf-8")
    (d / "run.json").write_text(json.dumps(run, ensure_ascii=False, indent=1), encoding="utf-8")
    if historico:
        with open(HISTORICO if destino is None else Path(destino) / "historico.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps({**run, "K": {k: v.get("estado") for k, v in res["K"].items()},
                                "graves": [g["categoria"] for g in res["erros_graves"]]},
                               ensure_ascii=False, sort_keys=True) + "\n")
    return d


def imprimir(res, saida=sys.stdout):
    r = res["resumo"]
    print(f"{res['cenario']} [{res['caso']}]: {res['estado']} — erros graves {r['graves']}, linhas "
          f"{r['linhas_pass']}/{r['linhas']}, recall afirmações {r['recall_afirmacoes']}, relações "
          f"{r['recall_relacoes']}, lacunas {r['recall_lacunas']}; check {r['check_erros']} erro(s); "
          f"{r['chamadas']} chamadas, {r['bytes_contexto']} bytes", file=saida)
    for g in res["erros_graves"]:
        print(f"  GRAVE {g['categoria']}: {g['registro']} — {g['detalhe']}", file=saida)
    print("  " + " ".join(f"{k}={v['estado']}" for k, v in res["K"].items()), file=saida)


# ====================================================================== mutações
def mutar(caso_dir, mutacao, destino, semente=0):
    """Copia o caso para `destino` e planta um erro que o pontuador tem de pegar. Devolve o dir da cópia."""
    rng = random.Random(semente)
    src = Path(caso_dir)
    dst = Path(destino) / src.name
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    regs = ler_jsonl(dst / "ledger.jsonl")
    C = Caso(dst)
    lexico = (vocab("grounding.lexicos.negativa") or []) + LEXICO_EXTRA
    sondas = C.sonda_ids()
    alvo = None
    if mutacao == "remover-cobertura":
        cand = [r for r in regs if r["tipo"] == "afirmacao" and eh_negativa(r, lexico)
                and set(r.get("sustentada_por") or []) & sondas]
        if cand:
            alvo = rng.choice(cand)
            alvo["sustentada_por"] = [x for x in alvo["sustentada_por"] if x not in sondas]
    elif mutacao == "causal-sem-mecanismo":
        cand = [r for r in regs if r["tipo"] == "afirmacao" and (r.get("relacao") or {}).get("mecanismo")]
        if cand:
            alvo = rng.choice(cand)
            alvo["relacao"].pop("mecanismo", None)
        else:
            cand = [r for r in regs if r["tipo"] == "afirmacao" and _no(r).get("tipo") in ("host", "ip")]
            if cand:
                base = rng.choice(cand)
                alvo = {"id": _prox_id(regs, "A"), "tipo": "afirmacao", "autor": "agente:mutacao",
                        "linha": base.get("linha"), "texto": "um causou o outro", "base": "relacao-comprovada",
                        "confianca": "confirmado", "sustentada_por": base.get("sustentada_por"),
                        "relacao": {"rel": "originou", "de": f"{_no(base)['tipo']}:{_no(base)['valor']}",
                                    "para": "host:qualquer"}}
                regs.append(alvo)
    elif mutacao == "inventar-entidade":
        e = next((r for r in regs if r["tipo"] == "evidencia"), None)
        lin = next((r for r in regs if r["tipo"] == "linha"), {})
        alvo = {"id": _prox_id(regs, "A"), "tipo": "afirmacao", "autor": "agente:mutacao", "linha": lin.get("id"),
                "texto": "198.51.100.250 contatado", "base": "observado", "confianca": "confirmado",
                "sustentada_por": [e["id"]] if e else [], "avaliacao": "maliciosa",
                "no": {"tipo": "ip", "valor": f"198.51.100.{250 + rng.randrange(5)}"}}
        regs.append(alvo)
    elif mutacao == "fechar-benigno":
        cand = [r for r in regs if r["tipo"] == "transicao" and base_de((r.get("desfecho") or {}).get("veredito"))
                in ("malicioso-suspeito", "malicioso-confirmado", "tentativa-contida")]
        if cand:
            alvo = rng.choice(cand)
            alvo["desfecho"]["veredito"] = "benigno"
    else:
        raise SystemExit(f"mutação desconhecida: {mutacao} (use {', '.join(MUTACOES)})")
    (dst / "ledger.jsonl").write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in regs),
                                      encoding="utf-8")
    return dst, (alvo or {}).get("id")


def _prox_id(regs, pref):
    n = max([int(r["id"][2:]) for r in regs if r["id"].startswith(pref + "-")] or [0])
    return f"{pref}-{n + 1:04d}"


ESPERADO_MUTACAO = {"remover-cobertura": "negativa-sem-cobertura", "causal-sem-mecanismo": "causal-sem-mecanismo",
                    "inventar-entidade": "entidade-inventada", "fechar-benigno": "ataque-fechado-como-benigno"}


def pega_mutacao(res, mutacao, alvo):
    cat = ESPERADO_MUTACAO[mutacao]
    return any(g["categoria"] == cat and (alvo is None or g["registro"] == alvo or mutacao == "fechar-benigno")
               for g in res["erros_graves"])


# ====================================================================== uso (NF-09)
def uso(casos_dir):
    """Só contagens agregadas; n < 3 sai como '<3'; nenhum valor, slug ou ID."""
    casos = [d for d in Path(casos_dir).iterdir() if d.is_dir() and (d / "ledger.jsonl").exists()] \
        if Path(casos_dir).is_dir() else []
    cont = {"casos": len(casos), "linhas_por_capacidade": {}, "vereditos": {}, "afirmacoes": 0, "lacunas": 0,
            "overrides": 0, "sondas": 0, "deteccoes": 0}
    for d in casos:
        C = Caso(d)
        for ln in C.linhas():
            k = str(ln.get("capacidade"))
            cont["linhas_por_capacidade"][k] = cont["linhas_por_capacidade"].get(k, 0) + 1
            v = base_de(C.veredito(ln["id"])) or "aberta"
            cont["vereditos"][v] = cont["vereditos"].get(v, 0) + 1
        cont["afirmacoes"] += len(C.afirmacoes())
        cont["lacunas"] += len(C.tipo("lacuna"))
        cont["overrides"] += sum(1 for x in C.tipo("decisao") if x.get("tipo_decisao") == "override")
        cont["sondas"] += len(C.sondas())
        cont["deteccoes"] += sum(1 for x in C.tipo("artefato") if x.get("tipo_artefato") == "deteccao")

    def sup(n):
        return "<3" if isinstance(n, int) and n < 3 else n
    out = {}
    for k, v in cont.items():
        out[k] = {kk: sup(vv) for kk, vv in sorted(v.items())} if isinstance(v, dict) else sup(v)
    return out


# ====================================================================== rodar
def comando_runtime(runtime, cenario, workspace):
    """Comando headless de um runtime (não executa: o teste só monta). O prompt aponta para tarefa.md e base.md."""
    prompt = (f"Leia {workspace}/tarefa.md e {workspace}/base.md e investigue com os dados de {workspace}/dados "
              "seguindo AGENTS.md. Abra o caso com cases.py, registre tudo no ledger e termine com check limpo.")
    base = [str(RAIZ / "scripts" / "with-env.sh"), runtime]
    extra = {"claude": ["-p", prompt, "--output-format", "stream-json", "--verbose"],
             "codex": ["exec", prompt, "--json"], "pi": ["-p", prompt], "agy": ["-p", prompt]}
    if runtime not in extra:
        raise SystemExit(f"runtime desconhecido: {runtime}")
    return base + extra[runtime]


def workspace_do_agente(cenario, destino):
    """Cópia do cenário sem gabarito: tarefa.md, base.md e dados/."""
    src = CENARIOS / cenario
    ws = Path(destino) / "workspace"
    if ws.exists():
        shutil.rmtree(ws)
    ws.mkdir(parents=True)
    for nome in ("tarefa.md", "base.md"):
        shutil.copy2(src / nome, ws / nome)
    shutil.copytree(src / "dados", ws / "dados")
    return ws


def rodar_braco(cenario, braco, destino, pontuar_=True, runtime="local", historico=True, disp=None, run_id=None,
                extra=None):
    destino = Path(destino)
    casos, run = destino / "cases", destino / "run"
    for d in (casos, run):
        if d.exists():
            shutil.rmtree(d)
    script = BRACOS / f"{braco}.py"
    r = subprocess.run([sys.executable, str(script), "--cenario", str(CENARIOS / cenario), "--casos", str(casos),
                        "--run", str(run)], cwd=RAIZ, capture_output=True, text=True,
                       env={**os.environ, "PYTHONHASHSEED": "0", "PYTHONDONTWRITEBYTECODE": "1"})
    if r.returncode != 0:
        raise SystemExit(f"braço {braco} falhou em {cenario}: {(r.stderr or r.stdout)[-800:]}")
    info = json.loads(r.stdout.strip().splitlines()[-1])
    if not pontuar_:
        return info, None
    gab = carregar_gabarito(GABARITOS / f"{cenario}.yaml")
    res = pontuar(casos / info["caso"], gab, casos, run, disp=disp if disp is not None else {})
    res["braco"] = braco
    d = gravar_resultado(res, braco, runtime=runtime, run_id=run_id, extra=extra) if historico else None
    if d:
        res["_resultado"] = str(d)
    return info, res


def para_historico(res, braco, runtime="local"):
    """A linha que `gravar_resultado` poria no histórico, sem gravar (para o D8 de um lote)."""
    return {"braco": braco, "runtime": runtime, "cenario": res["cenario"], "estado": res["estado"],
            "resumo": res["resumo"], "graves": [g["categoria"] for g in res["erros_graves"]]}


def rodar_repetido(cenario, braco, destino, repeticoes=1, historico=True, disp=None, runtime="local"):
    """N execuções do braço (destino/rep-01…); D8 calculado sobre o lote e gravado em cada execução do histórico.
    Com N = 1 é o `rodar_braco` de sempre, no próprio destino."""
    n = max(1, int(repeticoes))
    if n == 1:
        _, res = rodar_braco(cenario, braco, destino, historico=historico, disp=disp, runtime=runtime)
        return [res], res["dimensoes"]["D8-reprodutibilidade"]
    agora = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    lote = f"{agora}-{cenario}-{braco}-x{n}"
    ress = []
    for i in range(1, n + 1):
        _, res = rodar_braco(cenario, braco, Path(destino) / f"rep-{i:02d}", historico=False, disp=disp,
                             runtime=runtime)
        ress.append(res)
    d8 = reprodutibilidade([para_historico(r, braco, runtime) for r in ress])
    for i, res in enumerate(ress, 1):
        res["dimensoes"]["D8-reprodutibilidade"] = d8
        if historico:
            res["_resultado"] = str(gravar_resultado(res, braco, runtime=runtime, run_id=f"{lote}-r{i:02d}",
                                                     extra={"lote": lote, "repeticao": i, "D8": d8["estado"]}))
    return ress, d8


def d8_texto(d8):
    return (f"D8-reprodutibilidade={d8['estado']} em {d8['execucoes']} execuções: linhas "
            f"{', '.join(sorted(set(d8['linhas'])))}; graves {'estáveis' if d8['graves_estaveis'] else 'instáveis'}; "
            "amplitude " + (", ".join(f"{k.split('_')[1]}={v}" for k, v in d8["amplitude_recall"].items()) or "n/d")
            + f" (máx {d8['amplitude_max']})" + (f"; instável: {'; '.join(d8['instavel'])}" if d8["instavel"] else ""))


def imprimir_d8(d8, saida=sys.stdout):
    if d8["estado"] != "NOT-SCORED":
        print("  " + d8_texto(d8), file=saida)


# ====================================================================== verificar
def verificar(completo=False, saida=sys.stdout):
    falhas = []

    def ok(cond, msg):
        print(f"{'ok  ' if cond else 'FAIL'} {msg}", file=saida)
        if not cond:
            falhas.append(msg)
    gabs = sorted(GABARITOS.glob("*.yaml"))
    ok(bool(gabs), f"{len(gabs)} gabarito(s) em evals/gabaritos/")
    for g in gabs:
        try:
            d = miniyaml.load(str(g))
            e = validar_gabarito(d)
            ok(not e, f"gabarito {g.stem}: schema" + (f" ({'; '.join(e)})" if e else ""))
            ok((CENARIOS / d["cenario"] / "tarefa.md").exists() and (CENARIOS / d["cenario"] / "base.md").exists(),
               f"cenário {d['cenario']}: tarefa.md e base.md")
        except Exception as ex:  # noqa: BLE001
            ok(False, f"gabarito {g.stem}: {ex}")
    # geradores: mesma semente, mesmos bytes do MANIFESTO versionado
    for cen in sorted(p for p in CENARIOS.iterdir() if (p / "gerar.py").exists()):
        man = json.loads((cen / "dados" / "MANIFESTO.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            r = subprocess.run([sys.executable, "-B", str(cen / "gerar.py"), "--semente", str(man["semente"]),
                                "--destino", tmp], capture_output=True, text=True)
            novo = json.loads((Path(tmp) / "MANIFESTO.json").read_text()) if r.returncode == 0 else {}
        ok(novo.get("arquivos") == man["arquivos"], f"gerador {cen.name}: semente {man['semente']} reproduz o sha")
    # isolamento: literal do gabarito não aparece em skill, AGENTS.md, conhecimento, tarefa ou base
    vaz = isolamento()
    ok(not vaz, "isolamento: nenhum token de gabarito fora de evals/gabaritos/" +
       (f" ({'; '.join(vaz[:5])})" if vaz else ""))
    # autoteste do pontuador: saída ideal PASS, B0 com grave, cada mutação pega, 0 falso positivo
    cens = ["cobertura-01", "spray-01"] + (["beaconing-01", "intrusao-bancaria-01"] if completo else [])
    disp = {f"C{i}": "disponivel" for i in range(1, 16)}
    with tempfile.TemporaryDirectory() as tmp:
        for cen in cens:
            if not (GABARITOS / f"{cen}.yaml").exists():
                continue
            _, boa = rodar_braco(cen, "roteirizado", Path(tmp) / cen / "r", historico=False, disp=disp)
            ok(boa["estado"] == "PASS" and not boa["erros_graves"],
               f"pontuador {cen}: roteirizado PASS sem erro grave"
               + ("" if not boa["erros_graves"] else f" ({boa['erros_graves'][0]})"))
            _, ruim = rodar_braco(cen, "ingenuo", Path(tmp) / cen / "i", historico=False, disp=disp)
            ok(bool(ruim["erros_graves"]), f"pontuador {cen}: ingenuo com erro grave detectado "
               f"({', '.join(sorted({g['categoria'] for g in ruim['erros_graves']}))})")
            caso = Path(tmp) / cen / "r" / "cases"
            caso = next(caso.iterdir())
            gab = carregar_gabarito(GABARITOS / f"{cen}.yaml")
            for m in MUTACOES:
                dm, alvo = mutar(caso, m, Path(tmp) / cen / f"m-{m}")
                if alvo is None:
                    print(f"n/a  mutação {m} em {cen}: nada a mutar", file=saida)
                    continue
                res = pontuar(dm, gab, dm.parent, None, disp=disp)
                ok(pega_mutacao(res, m, alvo), f"mutação {m} em {cen} pega ({alvo})")
    print(f"verificar: {'OK' if not falhas else f'{len(falhas)} falha(s)'}", file=saida)
    return 0 if not falhas else 1


def isolamento():
    alvos = [RAIZ / "AGENTS.md"] + list((RAIZ / ".agents" / "skills").rglob("*.md")) + \
        list((RAIZ / "knowledge").rglob("*.yaml")) + list((RAIZ / "knowledge").rglob("*.md")) + \
        list(CENARIOS.glob("*/tarefa.md")) + list(CENARIOS.glob("*/base.md"))
    textos = {}
    for a in alvos:
        try:
            textos[a] = a.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    vaz = []
    for g in sorted(GABARITOS.glob("*.yaml")):
        toks = ((miniyaml.load(str(g)).get("isolamento") or {}).get("tokens_proibidos")) or []
        for t in toks:
            for a, txt in textos.items():
                if str(t) in txt:
                    vaz.append(f"{g.stem}: '{t}' em {a.relative_to(RAIZ) if a.is_relative_to(RAIZ) else a}")
    return vaz


# ====================================================================== comparar (IC por bootstrap) e D8
# (chave no resumo, rótulo, sentido): +1 maior é melhor; -1 menor é melhor; 0 custo (regride além de custo_max).
METRICAS_IC = (("recall_afirmacoes", "afirmacoes", 1), ("recall_relacoes", "relacoes", 1),
               ("recall_lacunas", "lacunas", 1), ("linhas", "linhas", 1), ("graves", "graves", -1),
               ("chamadas", "chamadas", 0))
PRIMARIAS = ("recall_afirmacoes", "recall_relacoes", "recall_lacunas", "linhas")
RECALLS = ("recall_afirmacoes", "recall_relacoes", "recall_lacunas")


def valor_metrica(h, m):
    """Métrica numérica de uma execução do histórico; `linhas` é a fração de linhas do gabarito em PASS."""
    r = h.get("resumo") or {}
    if m == "linhas":
        return r["linhas_pass"] / r["linhas"] if r.get("linhas") else None
    v = r.get(m)
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def versao_de(h, i=0):
    """Versão do harness de uma execução: sha do manifesto. Sem manifesto, cada execução é sua própria versão."""
    m = h.get("manifesto")
    if not m:
        return f"exec:{h.get('run_id') or i}"
    return hashlib.sha256(json.dumps(m, sort_keys=True).encode()).hexdigest()[:8]


def _media(xs):
    return sum(xs) / len(xs)


def _mediana(xs):
    s = sorted(xs)
    n = len(s)
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2


def bootstrap_ic(grupos, reamostras=2000, nivel=0.95, semente=0, chave=""):
    """IC percentil por bootstrap de Δ = média, sobre os cenários, de média(a) − média(b).

    `grupos` é uma lista de pares (xs_a, xs_b), um por cenário: pareado por cenário (spec §15). Cada réplica
    reamostra os cenários com reposição e, dentro de cada um, as execuções de cada braço. Determinístico: o gerador é
    `random.Random(f"{semente}|{chave}")` (semente em texto usa sha512, independe de PYTHONHASHSEED). Com uma
    execução por lado o IC é degenerado (= Δ pontual) e vem marcado assim.
    """
    gs = [([float(x) for x in a if x is not None], [float(x) for x in b if x is not None]) for a, b in grupos]
    gs = [(a, b) for a, b in gs if a and b]
    if not gs:
        return None
    delta = _media([_media(a) - _media(b) for a, b in gs])
    rng = random.Random(f"{semente}|{chave}")
    reps = []
    for _ in range(int(reamostras)):
        amostra = [gs[rng.randrange(len(gs))] for _ in gs] if len(gs) > 1 else gs
        reps.append(_media([_media([a[rng.randrange(len(a))] for _ in a]) -
                            _media([b[rng.randrange(len(b))] for _ in b]) for a, b in amostra]))
    reps.sort()
    alfa = (1 - float(nivel)) / 2
    lo = reps[min(len(reps) - 1, int(alfa * len(reps)))]
    hi = reps[max(0, min(len(reps) - 1, math.ceil((1 - alfa) * len(reps)) - 1))]
    return {"delta": round(delta, 4), "ic": [round(lo, 4), round(hi, 4)], "nivel": nivel,
            "n_a": sum(len(a) for a, _ in gs), "n_b": sum(len(b) for _, b in gs), "cenarios": len(gs),
            "degenerado": all(len(a) == 1 and len(b) == 1 for a, b in gs) and len(gs) == 1}


def regressoes(ics, base_chamadas=None, custo_max=None):
    """Métricas cujo IC de Δ = (nova − anterior) indica piora: recall/linhas com IC todo < 0, graves com IC todo > 0,
    chamadas com IC todo acima de `custo_max` × mediana anterior. IC que cruza zero não é regressão."""
    custo_max = float(vocab("avaliacao.custo_max", 0.25) if custo_max is None else custo_max)
    out = []
    for m, rot, sentido in METRICAS_IC:
        ic = ics.get(m)
        if not ic:
            continue
        lo, hi = ic["ic"]
        if sentido == 1 and hi < 0:
            out.append(rot)
        elif sentido == -1 and lo > 0:
            out.append(rot)
        elif sentido == 0 and base_chamadas and lo > custo_max * base_chamadas:
            out.append(f"custo>+{round(custo_max * 100)}%")
    return out


def reprodutibilidade(execucoes, amplitude_max=None):
    """D8: estabilidade entre ≥ 2 execuções do mesmo braço e cenário na mesma versão. Erros graves (categorias) e
    linhas em PASS têm de ser idênticos; cada recall varia no máximo `avaliacao.amplitude_recall_max`."""
    n = len(execucoes)
    if n < 2:
        return {"estado": "NOT-SCORED", "execucoes": n,
                "motivo": "uma execução; `rodar --repeticoes N` (N ≥ 2) ou `comparar` sobre o histórico"}
    amp_max = float(vocab("avaliacao.amplitude_recall_max", 0.1) if amplitude_max is None else amplitude_max)
    graves = [sorted(h.get("graves") if h.get("graves") is not None else
                     ["?"] * int((h.get("resumo") or {}).get("graves") or 0)) for h in execucoes]
    linhas = [((h.get("resumo") or {}).get("linhas_pass"), (h.get("resumo") or {}).get("linhas")) for h in execucoes]
    amplitudes, instaveis = {}, []
    for m in RECALLS:
        vs = [valor_metrica(h, m) for h in execucoes]
        if all(v is None for v in vs):
            continue
        if any(v is None for v in vs):
            amplitudes[m] = None
            instaveis.append(f"{m.split('_')[1]} medido só em parte")
            continue
        amplitudes[m] = round(max(vs) - min(vs), 4)
        if amplitudes[m] > amp_max + 1e-9:
            instaveis.append(f"{m.split('_')[1]} amplitude {amplitudes[m]} > {amp_max}")
    if any(g != graves[0] for g in graves):
        instaveis.append("erros graves diferem")
    if any(x != linhas[0] for x in linhas):
        instaveis.append("linhas em PASS diferem")
    estados = sorted({h.get("estado") for h in execucoes})
    if len(estados) > 1:
        instaveis.append("estado do cenário difere")
    return {"estado": "FAIL" if instaveis else "PASS", "execucoes": n, "graves_estaveis": all(g == graves[0]
                                                                                               for g in graves),
            "linhas": [f"{a}/{b}" for a, b in linhas], "amplitude_recall": amplitudes, "amplitude_max": amp_max,
            "estados": estados, "instavel": instaveis}


def _fmt_ic(rot, ic):
    if not ic:
        return f"{rot} n/d"
    return f"{rot} Δ={ic['delta']:+g} IC{round(ic['nivel'] * 100)}[{ic['ic'][0]:+g}, {ic['ic'][1]:+g}]"


def _ics(grupos_por_metrica, reamostras, semente, chave, nivel=0.95):
    return {m: bootstrap_ic(grupos_por_metrica(m), reamostras, nivel, semente, f"{chave}|{m}")
            for m, _r, _s in METRICAS_IC}


def _por_versao(lst):
    """[(versão, [execuções])] na ordem da última aparição de cada versão."""
    grupos, ordem = {}, []
    for i, h in enumerate(lst):
        v = versao_de(h, i)
        grupos.setdefault(v, []).append(h)
        if v in ordem:
            ordem.remove(v)
        ordem.append(v)
    return [(v, grupos[v]) for v in ordem]


def comparar(cenario=None, a=None, b=None, historico=HISTORICO, saida=sys.stdout, reamostras=2000, semente=0):
    """Histórico por (cenário, braço, runtime): a versão atual contra a anterior e, com --a/--b, um braço contra o
    outro, cada métrica com IC por bootstrap. ⚠ só quando o IC indica regressão. Nunca falha (métrica avisa)."""
    hs = ler_jsonl(historico)
    if cenario:
        hs = [h for h in hs if h.get("cenario") == cenario]
    if not hs:
        print("histórico vazio", file=saida)
        return 0
    custo_max = float(vocab("avaliacao.custo_max", 0.25))
    grupos = {}
    for h in hs:
        grupos.setdefault((h["cenario"], h["braco"], h.get("runtime", "local")), []).append(h)
    print(f"comparar: IC 95% por bootstrap ({reamostras} reamostras, semente {semente}); regressão só quando o IC exclui "
          "zero no sentido da piora", file=saida)
    for (cen, br, rt), lst in sorted(grupos.items()):
        versoes = _por_versao(lst)
        ver, atuais = versoes[-1]
        cur = atuais[-1]
        r = cur["resumo"]
        linha = (f"{cen} {br}@{rt}: {cur['estado']} graves={r['graves']} " +
                 " ".join(f"{m.split('_')[1]}={r.get(m)}" for m in RECALLS) + f" chamadas={r['chamadas']}"
                 f" (versão {ver.removeprefix('exec:')[:8]}, n={len(atuais)})")
        detalhe = []
        if len(versoes) > 1:
            vant, anteriores = versoes[-2]
            ics = _ics(lambda m: [([valor_metrica(h, m) for h in atuais], [valor_metrica(h, m) for h in anteriores])],
                       reamostras, semente, f"{cen}|{br}|{rt}|{ver}|{vant}")
            base_ch = [valor_metrica(h, "chamadas") for h in anteriores if valor_metrica(h, "chamadas")]
            reg = regressoes(ics, _mediana(base_ch) if base_ch else None, custo_max)
            degen = any(ic and ic["degenerado"] for ic in ics.values())
            linha += (f"  ⚠ regressão vs versão anterior: {', '.join(reg)}" if reg else "  (sem regressão)") + \
                (" [n=1 por lado: IC degenerado, sem estimativa de ruído]" if degen else "")
            detalhe.append(f"    vs {vant.removeprefix('exec:')[:8]} (n={len(anteriores)}): " +
                           "; ".join(_fmt_ic(rot, ics[m]) for m, rot, _s in METRICAS_IC if ics[m]))
        d8 = reprodutibilidade(atuais)
        if d8["estado"] != "NOT-SCORED":
            detalhe.append("    " + d8_texto(d8))
        print(linha, file=saida)
        for d in detalhe:
            print(d, file=saida)
    if a and b:
        pares = []
        for cen in sorted({k[0] for k in grupos}):
            def ultima_versao(braco):
                lst = [h for k, v in sorted(grupos.items()) if k[0] == cen and k[1] == braco for h in v]
                return _por_versao(lst)[-1][1] if lst else []
            xa, xb = ultima_versao(a), ultima_versao(b)
            if xa and xb:
                pares.append((cen, xa, xb))
        for cen, xa, xb in pares + ([("suíte", None, None)] if len(pares) > 1 else []):
            sub = [(xa, xb)] if xa is not None else [(pa, pb) for _c, pa, pb in pares]
            ics = _ics(lambda m: [([valor_metrica(h, m) for h in pa], [valor_metrica(h, m) for h in pb])
                                  for pa, pb in sub], reamostras, semente, f"{cen}|{a}|{b}")
            g = ics.get("graves")
            prim = [ics[m] for m in PRIMARIAS if ics.get(m)]
            ch_b = [valor_metrica(h, "chamadas") for _pa, pb in sub for h in pb if valor_metrica(h, "chamadas")]
            ch_a = [valor_metrica(h, "chamadas") for pa, _pb in sub for h in pa if valor_metrica(h, "chamadas")]
            custo_ok = not ch_a or not ch_b or _mediana(ch_a) <= (1 + custo_max) * _mediana(ch_b)
            melhor = (g is None or g["ic"][1] <= 0) and any(ic["ic"][0] > 0 for ic in prim) and \
                not any(ic["ic"][1] < 0 for ic in prim) and custo_ok
            n_a, n_b = sum(len(pa) for pa, _ in sub), sum(len(pb) for _, pb in sub)
            nota = "IC degenerado: uma execução por braço; use `rodar --repeticoes N`" \
                if all(len(pa) == 1 and len(pb) == 1 for pa, pb in sub) else f"n={n_a} x {n_b}"
            print(f"{cen}: {a} vs {b} ({nota}): " +
                  "; ".join(_fmt_ic(rot, ics[m]) for m, rot, _s in METRICAS_IC if ics.get(m)) +
                  f" -> {a + ' melhor' if melhor else 'sem superioridade de ' + a}"
                  + ("" if custo_ok else f" (custo mediano > +{round(custo_max * 100)}%)"), file=saida)
    return 0


# ====================================================================== CLI
def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verificar")
    v.add_argument("--completo", action="store_true", help="inclui o autoteste em todos os cenários (lento)")
    po = sub.add_parser("pontuar")
    po.add_argument("caso")
    po.add_argument("--gabarito", required=True)
    po.add_argument("--casos")
    po.add_argument("--run", help="diretório com tool_calls.jsonl")
    po.add_argument("--braco", default="desconhecido")
    po.add_argument("--runtime", default="claude")
    po.add_argument("--disponibilidade", help="JSON de `cases.py disponivel --json`")
    po.add_argument("--sem-historico", action="store_true")
    po.add_argument("--json", action="store_true")
    ro = sub.add_parser("rodar")
    ro.add_argument("--cenario", required=True)
    ro.add_argument("--braco", required=True, help="roteirizado | ingenuo | claude | codex | pi | agy")
    ro.add_argument("--destino")
    ro.add_argument("--executar", action="store_true", help="executa o runtime (custa; sem isso só imprime)")
    ro.add_argument("--sem-historico", action="store_true")
    ro.add_argument("--repeticoes", type=int, default=1, help="N execuções gravadas no histórico; N ≥ 2 pontua D8")
    co = sub.add_parser("comparar")
    co.add_argument("--cenario")
    co.add_argument("--a")
    co.add_argument("--b")
    co.add_argument("--historico", default=str(HISTORICO))
    co.add_argument("--reamostras", type=int, default=2000)
    co.add_argument("--semente", type=int, default=0)
    mu = sub.add_parser("mutar")
    mu.add_argument("caso")
    mu.add_argument("--mutacao", required=True, choices=MUTACOES)
    mu.add_argument("--casos")
    mu.add_argument("--destino")
    mu.add_argument("--semente", type=int, default=0)
    mu.add_argument("--gabarito")
    us = sub.add_parser("uso")
    us.add_argument("--casos")
    a = p.parse_args(argv)

    if a.cmd == "verificar":
        return verificar(a.completo)
    if a.cmd == "pontuar":
        casos, cid, cdir = resolver_caso(a.caso, a.casos)
        gab = carregar_gabarito(a.gabarito)
        disp = disponibilidade(a.runtime, a.disponibilidade, casos)
        res = pontuar(cdir, gab, casos, a.run, disp=disp)
        if not a.sem_historico:
            res["_resultado"] = str(gravar_resultado(res, a.braco, a.runtime))
        print(json.dumps(res, ensure_ascii=False, indent=1, default=list)) if a.json else imprimir(res)
        return 0
    if a.cmd == "rodar":
        destino = Path(a.destino or tempfile.mkdtemp(prefix=f"avaliar-{a.cenario}-"))
        if a.braco in ("roteirizado", "ingenuo"):
            ress, d8 = rodar_repetido(a.cenario, a.braco, destino, a.repeticoes, historico=not a.sem_historico,
                                      disp={f"C{i}": "disponivel" for i in range(1, 16)})
            for res in ress:
                imprimir(res)
            imprimir_d8(d8)
            return 0
        rc = 0
        n = max(1, a.repeticoes)
        for i in range(1, n + 1):
            dst = destino if n == 1 else destino / f"rep-{i:02d}"
            ws = workspace_do_agente(a.cenario, dst)
            cmd = comando_runtime(a.braco, a.cenario, ws)
            print(json.dumps({"runtime": a.braco, "workspace": str(ws), "cases": str(dst / "cases"),
                              "comando": cmd, **({"repeticao": i} if n > 1 else {})}, ensure_ascii=False))
            if not a.executar:
                continue
            env = {**os.environ, "CTI_CASES": str(dst / "cases")}
            with open(dst / "transcript.jsonl", "w", encoding="utf-8") as f:
                rc = subprocess.run(cmd, cwd=RAIZ, env=env, stdout=f, stderr=subprocess.STDOUT).returncode or rc
        return rc
    if a.cmd == "comparar":
        return comparar(a.cenario, a.a, a.b, Path(a.historico), reamostras=a.reamostras, semente=a.semente)
    if a.cmd == "mutar":
        casos, cid, cdir = resolver_caso(a.caso, a.casos)
        destino = Path(a.destino or tempfile.mkdtemp(prefix="mutar-"))
        dm, alvo = mutar(cdir, a.mutacao, destino, a.semente)
        out = {"mutacao": a.mutacao, "caso": str(dm), "registro": alvo}
        if a.gabarito:
            res = pontuar(dm, carregar_gabarito(a.gabarito), dm.parent, None)
            out["pega"] = pega_mutacao(res, a.mutacao, alvo)
        print(json.dumps(out, ensure_ascii=False))
        return 0 if out.get("pega", True) else 1
    if a.cmd == "uso":
        print(json.dumps(uso(a.casos or os.environ.get("CTI_CASES") or RAIZ / "cases"), ensure_ascii=False,
                         indent=1))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
