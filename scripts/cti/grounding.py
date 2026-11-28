"""Grounding e regras de conclusão (ADR 0015, 0016, 0017, 0018; spec §3, §4, §9, §12; contratos.md §5).

Toda regra aqui é N3 (aviso em caso aberto, ERRO ao concluir, liberada por `decisao{tipo_decisao: override}` que
cite a chave da violação ou o código da regra) ou N4 (sempre aviso). `formalismo: leve` só silencia os avisos N3 de
caso aberto. Caso legado (sem ledger ou `status: legado`) recebe só G-1 e G-2, como aviso (NF-13).

Unidade verificável do relatório: item de lista, linha de tabela ou parágrafo com rótulo de confiança, ou dentro de
um bloco `escrever:` (no bloco `narrativa`, cada frase, R-G7). Blocos gerados ficam isentos (cobertos por G-7). Um
relatório sem marcadores (formato antigo) usa as seções de afirmação do template como no protótipo.
"""
import hashlib
import re
import unicodedata
from pathlib import Path

from . import vocab
from .ciclo import estado_de, avaliacoes, desfecho, eh_atribuicao, eh_revisao, ler_meta, refs, tecnica
from .ledger import Ledger, sha256_arquivo
from . import relatorio as R

ROTULO = re.compile(r"(?<!\w)(Confirmado|Provável|Não verificado)(?!\w)")
ID_RX = re.compile(r"(?<![\w/-])([LHPXEAGTDCR]-\d{4})(?!\d)")
KB_RX = re.compile(r"kb:[\w.:@/-]+")
URL_RX = re.compile(r"https?://[^\s)>\]`|]+")
ORDEM = {"Não verificado": 0, "Provável": 1, "Confirmado": 2}
CONF = {"nao-verificado": 0, "provavel": 1, "confirmado": 2}
SECOES_AFIRMACAO = ("resumo executivo", "iocs", "achados", "conclus", "veredito")
OBSERVADAS = ("observado", "relacao-comprovada")
FRASE = re.compile(r"(?<=[.!?])\s+(?=[A-ZÁÉÍÓÚÂÊÔÃÕÇ])")
ICD_FAIXA = re.compile(r"(\d{1,2})\s*[–-]\s*(\d{1,2})\s*%")
CONTEXTOS_ISOLADOS = ("isolado", "sequencial-limpo")


def _sem_acento(t):
    return "".join(ch for ch in unicodedata.normalize("NFD", t) if unicodedata.category(ch) != "Mn").lower()


def _lexico(chave):
    termos = vocab(f"grounding.lexicos.{chave}") or []
    return re.compile(r"(?<!\w)(" + "|".join(re.escape(t) for t in sorted(termos, key=len, reverse=True)) + r")(?!\w)",
                      re.I) if termos else None


def _v(regra, msg, alvo, nivel="N3"):
    return {"regra": regra, "msg": msg, "alvo": alvo, "nivel": nivel, "chave": f"{regra}:{alvo}"}


def _h8(t):
    return hashlib.sha256(t.strip().encode("utf-8")).hexdigest()[:8]


# ---------- unidades ----------
def unidades(texto):
    """[{n, texto, bloco, secao}] verificáveis do relatório."""
    segs = R.segmentos(texto)
    marcado = any(s["tipo"] != "fora" for s in segs)
    out, secao = [], ""
    for s in segs:
        if s["tipo"] == "gerado":
            continue
        bloco = s["nome"] if s["tipo"] == "escrever" else None
        linhas, atual = s["linhas"], []

        def fechar():
            if atual:
                txt = " ".join(x for _, x in atual)
                if bloco or ROTULO.search(txt) or (not marcado and any(k in secao for k in SECOES_AFIRMACAO)):
                    out.append({"n": atual[0][0], "texto": txt, "bloco": bloco, "secao": secao})
                atual.clear()
        for i, (n, linha) in enumerate(linhas):
            st = linha.strip()
            if not st or st.startswith("<!--"):
                fechar()
                continue
            if st.startswith("#"):
                fechar()
                secao = st.lstrip("#").strip().lower()
                continue
            if st.startswith("|"):
                fechar()
                if set(st) <= set("|-: "):
                    continue
                prox = linhas[i + 1][1].strip() if i + 1 < len(linhas) else ""
                if prox.startswith("|") and set(prox) <= set("|-: "):
                    continue  # cabeçalho de tabela
                atual.append((n, st))
                fechar()
                continue
            if re.match(r"^([-*+]|\d+[.)])\s+", st):
                fechar()
            if bloco and vazio_linha(st):
                continue
            atual.append((n, st))
        fechar()
    return out


def vazio_linha(st):
    return st.startswith("_") and st.endswith("_")


# ---------- vigência e cobertura ----------
def _vigente(r):
    return not (r.get("retirada") or r.get("vigente") is False or r.get("substituida_por"))


def _cobertas(vig):
    """IDs que carregam cobertura verificada: resultados, suas evidências e afirmações sustentadas por eles."""
    ok = set()
    for r in vig.values():
        if r["tipo"] == "resultado" and estado_de(r.get("cobertura"))[0] == "verificada":
            ok.add(r["id"])
            ok |= set(r.get("evidencias") or [])
    mudou = True
    while mudou:
        mudou = False
        for a in vig.values():
            if a["tipo"] == "afirmacao" and a["id"] not in ok and set(refs(a.get("sustentada_por"))) & ok:
                ok.add(a["id"])
                mudou = True
    return ok


class _Hashes:
    def __init__(self, caso_dir):
        self.dir, self.cache = Path(caso_dir) if caso_dir else None, {}

    def ruim(self, r):
        """Motivo se o bruto/artefato existe e o sha256 não confere; None caso contrário."""
        if not self.dir:
            return None
        caminho, esperado = (r.get("raw_ref"), r.get("raw_sha256")) if r["tipo"] == "evidencia" else \
            (r.get("caminho"), r.get("sha256")) if r["tipo"] == "artefato" else (None, None)
        if not caminho or not esperado or esperado == "sem-hash":
            return None
        p = self.dir / caminho
        if not p.is_file():
            return None
        if caminho not in self.cache:
            self.cache[caminho] = sha256_arquivo(p)
        return None if self.cache[caminho] == esperado else f"sha256 de {caminho} não confere"


# ---------- relatório ----------
def checar_relatorio(texto, led=None, legado=False, ids_legado=None, caso_dir=None, nome="relatorio.md"):
    """Violações das unidades verificáveis. Sem ledger (ou `legado`), só G-1 e G-2, como aviso (N4)."""
    vig = led.estado() if led is not None and led.existe() else {}
    legado = legado or not vig
    if ids_legado is None and legado and caso_dir and (Path(caso_dir) / "evidence-log.md").exists():
        ids_legado = set(ID_RX.findall((Path(caso_dir) / "evidence-log.md").read_text(encoding="utf-8")))
    conhecidos = set(vig) | set(ids_legado or ())
    cobertas = _cobertas(vig)
    hashes = _Hashes(caso_dir or (led.dir if led is not None else None))
    causal, negativa = _lexico("causais"), _lexico("negativa")
    ausencia = _sem_acento(vocab("cobertura.frases.ausencia", "ausência de evidência").split(":")[0])
    out = []
    for u in unidades(texto):
        partes = [u["texto"]]
        if u["bloco"] == "narrativa":
            partes = [p for p in FRASE.split(u["texto"]) if p.strip()]
        for parte in partes:
            out += _checar_unidade(parte, u, vig, conhecidos, cobertas, hashes, causal, negativa, ausencia, legado,
                                   nome)
    return out


def _checar_unidade(txt, u, vig, conhecidos, cobertas, hashes, causal, negativa, ausencia, legado, nome):
    nivel = "N4" if legado or u["bloco"] == "acoes" else "N3"
    alvo = f"{nome}#{_h8(txt)}"
    onde = f"{nome}:{u['n']}"
    trecho = f"«{txt[:70]}{'…' if len(txt) > 70 else ''}»"
    regra_ref = "R-G7" if u["bloco"] == "narrativa" else "G-1"
    v = []
    ids = ID_RX.findall(txt)
    kbs, urls = KB_RX.findall(txt), URL_RX.findall(txt)
    if not (ids or kbs or urls):
        v.append(_v(regra_ref, f"{onde} unidade sem referência (ID, kb: ou URL) {trecho}", alvo, nivel))
    vivos = []
    for i in dict.fromkeys(ids):
        if i not in conhecidos:
            v.append(_v("G-2", f"{onde} {i} não existe no {'evidence-log' if legado else 'ledger'} {trecho}", alvo, nivel))
        elif i in vig and not _vigente(vig[i]):
            v.append(_v("G-2", f"{onde} {i} não está vigente (corrigida por {vig[i].get('_corrigido_por')}); cite a "
                        f"vigente {trecho}", alvo, nivel))
        elif i in vig and hashes.ruim(vig[i]):
            v.append(_v("G-2", f"{onde} {i}: {hashes.ruim(vig[i])} {trecho}", alvo, nivel))
        elif i in vig:
            vivos.append(vig[i])
    if legado:
        return v
    afs = [r for r in vivos if r["tipo"] == "afirmacao" and not eh_revisao(r)]
    obs = [r for r in vivos if r["tipo"] in ("evidencia", "resultado")] + \
          [a for a in afs if estado_de(a.get("base"))[0] in OBSERVADAS]
    m = ROTULO.search(txt)
    if m:
        rot = m.group(1)
        if afs and ORDEM[rot] > max(CONF.get(a.get("confianca"), 0) for a in afs):
            maior = max(afs, key=lambda a: CONF.get(a.get("confianca"), 0))
            v.append(_v("G-3", f"{onde} rótulo {rot} acima da confiança vigente de {maior['id']} "
                        f"({maior.get('confianca')}) {trecho}", alvo, nivel))
        if rot == "Confirmado" and not obs:
            v.append(_v("G-3", f"{onde} Confirmado sem observação citada"
                        + (" (kb: é link, não evidência)" if kbs else "") + f" {trecho}", alvo, nivel))
        elif kbs and not ids and not urls and rot != "Confirmado":
            v.append(_v("G-3", f"{onde} kb: não sustenta afirmação sozinho {trecho}", alvo, nivel))
    mc = causal.search(txt) if causal else None
    if mc and not any(estado_de(a.get("base"))[0] == "relacao-comprovada" for a in afs):
        v.append(_v("R-G7" if u["bloco"] == "narrativa" else "G-4",
                    f"{onde} verbo causal '{mc.group(1)}' sem afirmação relacao-comprovada citada {trecho}", alvo, nivel))
    mn = negativa.search(txt) if negativa else None
    if mn and ausencia not in _sem_acento(txt) and not any(r["id"] in cobertas for r in vivos):
        v.append(_v("G-5", f"{onde} negativa '{mn.group(1)}' sem cobertura verificada citada; escreva “ausência de "
                    f"evidência” ou cite a sonda {trecho}", alvo, nivel))
    for a in afs:
        if a.get("override") and "⚠" not in txt:
            v.append(_v("G-8", f"{onde} {a['id']} tem override {a['override']}; o texto precisa da marca ⚠ {trecho}",
                        alvo, nivel))
    v += _icd_texto(txt, onde, alvo, nivel, trecho)
    return v


def _icd():
    return {_sem_acento(x["palavra"]).replace("-", " "): x["faixa"] for x in vocab("eixos.icd203") or []}


def _icd_texto(txt, onde, alvo, nivel, trecho):
    tabela, norm = _icd(), _sem_acento(txt).replace("-", " ")
    multi = [p for p in tabela if " " in p]
    achadas = [p for p in sorted(tabela, key=len, reverse=True) if re.search(rf"(?<!\w){re.escape(p)}(?!\w)", norm)]
    faixas = ICD_FAIXA.findall(txt)
    v = []
    if faixas and not achadas:
        v.append(_v("G-9", f"{onde} faixa de probabilidade sem palavra ICD 203 {trecho}", alvo, nivel))
    for p in achadas[:1]:
        esperada = tuple(int(x) for x in tabela[p].split("-"))
        if faixas:
            got = tuple(int(x) for x in faixas[0])
            if got != esperada:
                v.append(_v("G-9", f"{onde} '{p}' pede faixa {tabela[p]}%, texto diz {got[0]}–{got[1]}% {trecho}",
                            alvo, nivel))
        elif p in multi:
            v.append(_v("G-9", f"{onde} '{p}' sem a faixa ({tabela[p]}%) {trecho}", alvo, nivel))
    return v


# ---------- blocos ----------
def checar_blocos(caso_dir, texto, head, ctx):
    v = []
    segs = R.segmentos(texto)
    if not any(s["tipo"] != "fora" for s in segs):
        return [_v("BLOCO", "relatorio.md fora do formato por blocos: rode `cases.py relatorio <caso>`",
                   "relatorio.md")]
    presentes = {s["nome"]: s for s in segs if s["tipo"] != "fora"}
    for it in R.plano(ctx):
        if it["obrigatorio"] and it["nome"] not in presentes:
            v.append(_v("BLOCO", f"bloco obrigatório ausente: {it['tipo']}:{it['nome']}; regenere com `cases.py "
                        "relatorio`", it["nome"]))
    for s in segs:
        if s["tipo"] == "gerado":
            c = R.corpo(s)
            if s["attrs"].get("ledger") != str(head):
                v.append(_v("G-7", f"bloco gerado:{s['nome']} desatualizado (ledger={s['attrs'].get('ledger')}, head "
                            f"{head}); rode `cases.py relatorio`", f"{s['nome']}@{s['attrs'].get('ledger')}"))
            elif s["attrs"].get("sha") and R.sha8(c) != s["attrs"]["sha"]:
                v.append(_v("G-7", f"bloco gerado:{s['nome']} editado à mão (sha não confere); as contagens podem não "
                            "bater com as vistas", s["nome"]))
            if "Não avaliado:" in c and not re.search(r"\[G-\d{4}\]", c):
                v.append(_v("BLOCO", f"bloco {s['nome']} 'Não avaliado' sem lacuna citada [G-xxxx]", s["nome"]))
        elif s["tipo"] == "escrever" and R.vazio(R.corpo(s)):
            nivel = "N4" if s["nome"] == "acoes" or s["nome"].startswith("achados-") else "N3"
            v.append(_v("ESCREVER", f"bloco escrever:{s['nome']} ainda não escrito", s["nome"], nivel))
    return v


# ---------- regras do caso ----------
def checar_regras(caso_dir, regs, vig, meta):
    v = []
    por_id = vig
    linhas = [r for r in regs if r["tipo"] == "linha"]
    afs = [r for r in regs if r["tipo"] == "afirmacao" and not eh_revisao(r)]
    hips = [r for r in regs if r["tipo"] == "hipotese"]
    revs = [r for r in regs if eh_revisao(r)]
    decisoes = [r for r in regs if r["tipo"] == "decisao"]
    cobertas = _cobertas(vig)
    isoladas = {}
    for r in revs:
        if (r.get("performer") or {}).get("contexto") in CONTEXTOS_ISOLADOS:
            isoladas.setdefault(r.get("revisa"), []).append(r)
    abertas_max = int(vocab("ciclo.hipoteses_abertas_max", 3))

    # hipóteses: R-V7, R-V8, R-V11; > N abertas (N4)
    for ln in linhas:
        abertas = [h for h in hips if h.get("linha") == ln["id"] and estado_de(h.get("status", "aberta"))[0] == "aberta"]
        if len(abertas) > abertas_max:
            v.append(_v("HIPOTESES", f"{ln['id']} tem {len(abertas)} hipóteses abertas (máx. {abertas_max})", ln["id"],
                        "N4"))
    for h in hips:
        est, motivo = estado_de(h.get("status", "aberta"))
        trans = [t for t in regs if t["tipo"] == "transicao" and t.get("alvo") == h["id"]]
        ov = trans and trans[-1].get("override")
        if est in ("inconclusiva", "nao-testada") and not motivo:
            v.append(_v("R-V11", f"{h['id']} {est} sem motivo: use {est}(<motivo>)", h["id"]))
        avs = [a for a in afs if h["id"] in avaliacoes(a)]
        if est == "refutada":
            contra = [a for a in avs if avaliacoes(a)[h["id"]] in ("I", "II")]
            passos = {p["id"] for p in regs if p["tipo"] == "passo" and p.get("testa") == h["id"]}
            neg = [r for r in regs if r["tipo"] == "resultado" and r.get("passo") in passos
                   and r.get("observacao") == "nao-observado" and r["id"] in cobertas]
            if not contra and not neg:
                v.append(_v("R-V7", f"{h['id']} refutada sem item de refuta_se observado (afirmação I/II) nem predição "
                            "não observada com cobertura verificada", h["id"]))
        if est == "sustentada" and not ov and not any(avaliacoes(a)[h["id"]] in ("C", "CC") for a in avs):
            v.append(_v("R-V8", f"{h['id']} sustentada sem afirmação consistente (C/CC) que a avalie", h["id"]))
        if est in ("sustentada", "refutada"):
            primeiro = min([p["id"] for p in regs if p["tipo"] == "passo" and p.get("testa") == h["id"]] or [None],
                           key=lambda x: (x is None, _ordem(regs, x)))
            if primeiro and _ordem(regs, primeiro) < _ordem(regs, h["id"]):
                v.append(_v("R-V8", f"{h['id']} registrada depois do passo {primeiro} que a testa (sem pré-registro)",
                            h["id"]))
            if not isoladas.get(h["id"]):
                v.append(_v("R-A1", f"{h['id']} {est} sem contestação isolada (sugerida)", h["id"], "N4"))

    # linhas: desfecho, R-V9, R-V10, R-V11, R-G6, descritor completo
    for ln in linhas:
        d = desfecho(regs, ln["id"])
        ver, motivo = estado_de(d.get("veredito"))
        if ver in ("inconclusivo", "nao-testado") and not motivo:
            v.append(_v("R-V11", f"{ln['id']} veredito {ver} sem motivo", ln["id"]))
        if ver == "benigno":
            benignas = [a for a in afs if a.get("linha") == ln["id"] and estado_de(a.get("avaliacao"))[0] == "benigna"]
            pivos = [p for p in regs if p["tipo"] == "passo" and p.get("linha") == ln["id"] and (p.get("pivo") or p.get("pai"))]
            if not benignas or not pivos:
                v.append(_v("R-V9", f"{ln['id']} benigno exige evidência benigna afirmativa e ao menos um pivô "
                            f"(benignas: {len(benignas)}, pivôs: {len(pivos)})", ln["id"]))
        if ver == "malicioso-confirmado":
            alvos = {ln["id"]} | {a["id"] for a in afs if a.get("linha") == ln["id"]}
            atest = [x for x in decisoes if x.get("tipo_decisao") == "atestacao" and set(refs(x.get("alvo"))) & alvos]
            aceitas = [r for r in revs if r.get("revisa") in alvos and estado_de(r.get("parecer"))[0] == "aceita"
                       and (r.get("performer") or {}).get("contexto") == "isolado" and r.get("sustentada_por")]
            if not atest and not aceitas:
                v.append(_v("R-V10", f"{ln['id']} malicioso-confirmado sem atestação por outro (decisao atestacao do "
                            "especialista ou revisão isolada `aceita` com evidência)", ln["id"]))
        elif ver and ver != "inconclusivo" and not any(isoladas.get(a["id"]) for a in afs if a.get("linha") == ln["id"]) \
                and not isoladas.get(ln["id"]):
            v.append(_v("R-A1", f"{ln['id']} veredito {ver} sem contestação isolada (sugerida)", ln["id"], "N4"))
        c15 = ln.get("capacidade") == "C15"
        if c15:
            fechado = d.get("escopo_fechado") or d.get("pendencias") is not None
            if not d or not fechado:
                v.append(_v("R-G6", f"{ln['id']} (C15) sem escopo fechado declarado: `desfecho.escopo_fechado` "
                            "{a..e} ou `desfecho.pendencias[]`", ln["id"]))
        hip_veredito = any(h.get("linha") == ln["id"] and estado_de(h.get("status"))[0] in ("sustentada", "refutada")
                           for h in hips)
        if c15 or hip_veredito or ver == "nao-observado-no-escopo":
            falta = [k for k in ("raciocinio", "fronteiras") if not ln.get(k)]
            falta += [f"escopo.{k}" for k in ("denominador", "janela") if not (ln.get("escopo") or {}).get(k)]
            if falta:
                v.append(_v("DESCRITOR", f"{ln['id']} sem descritor completo (ADR 0018): falta {', '.join(falta)}",
                            ln["id"]))

    # afirmações: G-6, R-A1 (atribuição), R-G5, G-9 (julgamento)
    conv = tecnica("julgamento_convergencia")
    for a in afs:
        if eh_atribuicao(a):
            arts = [r for r in regs if r["tipo"] == "artefato" and r.get("tipo_artefato") == "julgamento.ach"
                    and (r.get("linha") == a.get("linha") or a["id"] in refs(r.get("derivado_de")))]
            n = conv.executar(regs, {"alvos": [a["id"]]}, {})["itens"][0]["escore"]
            if not arts or n < 2:
                v.append(_v("G-6", f"{a['id']} atribuição exige ACH (`cases.py ach`) e duas fontes independentes "
                            f"(ACH: {'sim' if arts else 'não'}; fontes: {n})", a["id"]))
            if not isoladas.get(a["id"]):
                mesmo = [r for r in revs if r.get("revisa") == a["id"]]
                v.append(_v("R-A1", f"{a['id']} atribuição sem contestação isolada (`cases.py revisar`; "
                            f"mesmo-contexto não conta{'; há ' + str(len(mesmo)) + ' revisão(ões) que não contam' if mesmo else ''})",
                            a["id"]))
        comp = R._comprometimento(a)
        if comp in ("nao-comprometido", "limpa", "limpo"):
            if not (set(refs(a.get("sustentada_por"))) & cobertas) or estado_de(a.get("avaliacao"))[0] != "benigna":
                v.append(_v("R-G5", f"{a['id']} {comp} exige cobertura verificada citada e avaliação benigna "
                            "afirmativa; senão é `desconhecido`", a["id"]))
        j = a.get("julgamento")
        if isinstance(j, dict):
            tabela = {x["palavra"]: x["faixa"] for x in vocab("eixos.icd203") or []}
            if j.get("palavra") not in tabela or str(j.get("faixa")) != tabela.get(j.get("palavra")):
                v.append(_v("G-9", f"{a['id']} julgamento ICD 203 incoerente: {j.get('palavra')} / {j.get('faixa')} "
                            f"(esperado {tabela.get(j.get('palavra'), '?')})", a["id"]))
            if j.get("confianca_analitica") not in (vocab("eixos.confianca_analitica") or []):
                v.append(_v("G-9", f"{a['id']} julgamento sem confiança analítica alta|media|baixa", a["id"]))

    # revisões: R-A2, R-A3, R-A6
    hashes = _Hashes(caso_dir)
    for r in revs:
        pac = por_id.get(r.get("entrada"))
        if not pac or pac.get("tipo") != "artefato" or pac.get("tipo_artefato") != "pacote-revisao":
            v.append(_v("R-A2", f"{r['id']} revisão sem pacote de revisão como entrada ({r.get('entrada')})", r["id"]))
            continue
        p = Path(caso_dir) / pac["caminho"]
        if not p.exists():
            v.append(_v("R-A2", f"{r['id']} pacote {pac['id']} ausente ({pac['caminho']})", r["id"]))
        elif hashes.ruim(pac):
            v.append(_v("R-A2", f"{r['id']} pacote {pac['id']}: {hashes.ruim(pac)}", r["id"]))
        else:
            import json  # noqa: PLC0415
            from .revisao import lint_pacote  # noqa: PLC0415
            try:
                problemas = lint_pacote(json.loads(p.read_text(encoding="utf-8")))
            except ValueError as e:
                problemas = [f"pacote ilegível: {e}"]
            if problemas:
                v.append(_v("R-A2", f"{r['id']} pacote {pac['id']} falha no lint: {'; '.join(problemas[:3])}", r["id"]))
    respostas = set()
    for x in regs:
        if x["tipo"] == "passo":
            respostas |= set(refs(x.get("motivado_por")))
        if x["tipo"] in ("decisao", "correcao"):
            respostas |= set(refs(x.get("alvo"))) | set(refs(x.get("responde")))
    for r in revs:
        if estado_de(r.get("parecer"))[0] == "objeta":
            corrigido = any(c["tipo"] == "correcao" and c.get("supersede") == r.get("revisa")
                            and _ordem(regs, c["id"]) > _ordem(regs, r["id"]) for c in regs)
            if r["id"] not in respostas and not corrigido:
                v.append(_v("R-A3", f"{r['id']} objeção ({r.get('parecer')}) a {r.get('revisa')} sem resposta: passo com "
                            f"`motivado_por: {r['id']}`, `correcao` ou `decisao{{alvo: {r['id']}}}`", r["id"]))
    for x in regs:
        autor = str(x.get("autor", ""))
        if x["tipo"] == "resultado" and autor.startswith(("agente:contestador", "agente:verificador",
                                                           "agente:revisor-deteccao")):
            v.append(_v("R-A6", f"{x['id']} resultado gravado por revisor", x["id"]))
        if x["tipo"] == "passo" and (autor.startswith("agente:executor") or (x.get("performer") or {}).get("papel") == "executor"):
            v.append(_v("R-A6", f"{x['id']} passo gravado pelo executor (o executor só roda passos já gravados)", x["id"]))
        if x["tipo"] == "resultado" and (x.get("performer") or {}).get("papel") == "executor":
            p = por_id.get(x.get("passo"), {})
            if str(p.get("autor", "")).startswith("agente:executor") or (p.get("performer") or {}).get("papel") == "executor":
                v.append(_v("R-A6", f"{x['id']} executor sem passo gravado pelo investigador", x["id"]))

    # correções: R-A4 (N4)
    v += _ra4(regs)
    return v


def _ordem(regs, rid):
    for i, r in enumerate(regs):
        if r["id"] == rid:
            return i
    return len(regs)


def _ra4(brutos):
    v = []
    for i, c in enumerate(brutos):
        if c["tipo"] != "correcao":
            continue
        mud = set(c.get("registro") or {}) & {"confianca", "status", "desfecho", "avaliacao", "base"}
        if not mud:
            continue
        j = _ordem(brutos, c["supersede"])
        entre = brutos[j + 1:i]
        if not any(r["tipo"] in ("evidencia", "resultado", "decisao") or eh_revisao(r) for r in entre):
            v.append(_v("R-A4", f"{c['id']} muda {', '.join(sorted(mud))} de {c['supersede']} sem evidência, resultado, "
                        "revisão ou decisão nova entre o original e a correção", c["id"], "N4"))
    return v


# ---------- overrides e níveis ----------
def overrides(regs):
    """[(D-id, regras:set, alvos:set)] das decisões de override."""
    return [(d["id"], {str(x) for x in d.get("regras") or []}, set(refs(d.get("alvo"))))
            for d in regs if d["tipo"] == "decisao" and d.get("tipo_decisao") == "override"]


def coberta_por(viol, ovs):
    for did, regras, alvos in ovs:
        if viol["chave"] in regras or (viol["regra"] in regras and (not alvos or viol["alvo"] in alvos)):
            return did
    return None


def violacoes(caso_dir, meta=None, led=None):
    """Todas as violações do caso, sem aplicar nível nem override."""
    caso_dir = Path(caso_dir)
    meta = meta if meta is not None else ler_meta(caso_dir)
    led = led or Ledger(caso_dir)
    brutos = led.ler()
    vig = led.estado(brutos)
    rel = caso_dir / "relatorio.md"
    texto = rel.read_text(encoding="utf-8") if rel.exists() else None
    if meta.get("status") == "legado":
        return checar_relatorio(texto, led, legado=True, caso_dir=caso_dir) if texto else []
    v = []
    if texto is not None:
        v += checar_relatorio(texto, led, caso_dir=caso_dir)
        v += checar_blocos(caso_dir, texto, led.head(), R.Ctx(caso_dir, led))
    else:
        v.append(_v("BLOCO", "relatorio.md ausente: rode `cases.py relatorio <caso>`", "relatorio.md"))
    v += checar_regras(caso_dir, list(vig.values()), vig, meta)
    vistos, out = set(), []
    for x in v:
        if x["chave"] + x["msg"] not in vistos:
            vistos.add(x["chave"] + x["msg"])
            out.append(x)
    return out


def checar_caso(caso_dir, meta, led, concluir):
    """Gancho do `cases.py check`. Devolve (erros, avisos) já com nível e override aplicados."""
    meta = meta or {}
    leve = meta.get("formalismo", "").strip().lower() == "leve"
    viol = violacoes(caso_dir, meta, led)
    ovs = overrides(led.ler())
    erros, avisos = [], []
    for x in viol:
        txt = f"{x['regra']} {x['msg']}"
        did = coberta_por(x, ovs) if x["nivel"] == "N3" else None
        if did:
            avisos.append(f"{txt} (⚠ override {did})")
        elif x["nivel"] == "N3" and concluir:
            erros.append(f"{txt} [override: chave {x['chave']}]")
        elif x["nivel"] == "N3" and leve:
            continue
        else:
            avisos.append(txt)
    return erros, avisos


def checar_legado(caso_dir):
    """Caso sem ledger (NF-13): só G-1 e G-2 do relatório contra o evidence-log.md, como aviso."""
    rel = Path(caso_dir) / "relatorio.md"
    if not rel.exists():
        return [], []
    return [], [f"{x['regra']} {x['msg']}" for x in checar_relatorio(rel.read_text(encoding="utf-8"), None,
                                                                       legado=True, caso_dir=caso_dir)]


def registrar_override(caso_dir, justificativa, autor="especialista:operador"):
    """Grava `decisao{tipo_decisao: override}` com as chaves das violações N3 atuais (para `check --override`)."""
    led = Ledger(caso_dir)
    ovs = overrides(led.ler())
    # G-7 (bloco desatualizado) se resolve regenerando, não por override.
    pend = [x for x in violacoes(caso_dir, None, led) if x["nivel"] == "N3" and x["regra"] != "G-7"
            and not coberta_por(x, ovs)]
    if not pend:
        return None
    return led.acrescentar("decisao", {"tipo_decisao": "override", "regras": sorted({x["chave"] for x in pend}),
                                       "justificativa": justificativa,
                                       "texto": f"override do check ({len(pend)} violação(ões)): {justificativa}",
                                       "violacoes": [f"{x['regra']} {x['msg']}"[:200] for x in pend]}, autor=autor)
