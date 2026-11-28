"""Ciclo investigativo por gatilhos (ADR 0012; spec §9 "Ciclo").

O código não escolhe o próximo passo: lê o ledger e lista os gatilhos verdadeiros do menu de movimentos, cada um
com o motivo e os IDs que o dispararam. Quem escolhe é o LLM ou o especialista (gatilho é sugestão, ADR 0006).

Também guarda os utilitários de leitura do caso usados pelo grounding, pelo relatório e pela revisão.
"""
import importlib
import importlib.util
import re
from collections import Counter
from pathlib import Path

from . import forma_estado, vocab

MENU = ("aprofundar", "sondar", "alargar", "refinar", "pivotar", "redirecionar", "testar-alternativa", "reformular",
        "nova-hipotese", "abrir-linha", "contestar", "encerrar", "parar-inconclusivo", "escalar")
# `formalismo: leve` reduz o `proximo` a parada, escalada e negativa sem cobertura (contratos.md §6.7).
CLASSES_LEVE = {"parada", "escalada", "negativa"}
# Movimento → capacidade/runtime de que depende; some do menu se `cti.disponibilidade` disser `indisponivel`.
DEPENDE = {"sondar": "C12", "contestar": "runtime:revisao-isolada"}
ROTULOS = {"confirmado": "Confirmado", "provavel": "Provável", "nao-verificado": "Não verificado"}
CONSISTENCIA = {"CC": 2, "C": 1, "N": 0, "NA": 0, "I": -1, "II": -2}
TIPOS_ATOR = {"ator", "campanha", "grupo", "intrusion-set", "threat-actor"}
RELS_ATRIBUICAO = {"atribuido-a", "atribuida-a", "atribuicao", "operado-por"}


# ---------- leitura do caso ----------
def estado_de(valor):
    """`forma_estado` que trata ausente como ('', None)."""
    return forma_estado(valor) if valor else ("", None)



def ler_meta(caso_dir):
    """Frontmatter do case.md como dict de strings (mesmo formato do cases.py)."""
    p = Path(caso_dir) / "case.md"
    if not p.exists():
        return {}
    m = re.match(r"^---\n(.*?)\n---\n", p.read_text(encoding="utf-8"), re.S)
    meta = {}
    for linha in (m.group(1).splitlines() if m else []):
        if ":" in linha:
            k, v = linha.split(":", 1)
            meta[k.strip()] = v.strip()
    return meta


def refs(valor):
    if valor is None:
        return []
    return [v for v in (valor if isinstance(valor, list) else [valor]) if isinstance(v, str)]


def rotulo(confianca):
    return ROTULOS.get(confianca, str(confianca))


def eh_revisao(r):
    return r.get("tipo") == "afirmacao" and "revisa" in r


def eh_atribuicao(a):
    """Afirmação que atribui atividade a ator ou campanha (G-6, R-A1)."""
    if a.get("tipo") != "afirmacao" or eh_revisao(a):
        return False
    if a.get("atribuicao"):
        return True
    no = a.get("no")
    if isinstance(no, dict) and no.get("tipo") in TIPOS_ATOR:
        return True
    rel = a.get("relacao") or {}
    return rel.get("rel") in RELS_ATRIBUICAO or str(rel.get("para", "")).split(":", 1)[0] in TIPOS_ATOR


def avaliacoes(a):
    """`avalia_hipoteses` normalizado para {H-id: C|CC|N|I|II}. Aceita dict, lista de IDs ou de objetos."""
    v = a.get("avalia_hipoteses")
    if isinstance(v, dict):
        return {k: str(x).upper() for k, x in v.items()}
    out = {}
    for item in v or []:
        if isinstance(item, str):
            out[item] = "C"
        elif isinstance(item, dict):
            h = item.get("hipotese") or item.get("id")
            if h:
                out[h] = str(item.get("consistencia") or item.get("valor") or "C").upper()
    return out


def transicoes(regs, alvo):
    return [r for r in regs if r["tipo"] == "transicao" and r.get("alvo") == alvo]


def desfecho(regs, linha_id):
    """Desfecho da última transição da linha (`{veredito, ...}`) ou {}."""
    ts = [t for t in transicoes(regs, linha_id) if t.get("desfecho")]
    return ts[-1]["desfecho"] if ts else {}


def entidades_base(meta, linha):
    """Valores que a base de autorização cobre: entidades do escopo da linha e termos da base do caso."""
    base = set()
    esc = linha.get("escopo") or {}
    for e in refs(esc.get("entidades")) + refs(esc.get("terreno")):
        base.add(e.split(":", 1)[-1].lower())
    for termo in re.split(r"[\s,;]+", meta.get("base_autorizacao", "")):
        if re.search(r"[.:]", termo) and len(termo) > 3:
            base.add(termo.strip("()[]").lower())
    return {b for b in base if b}


def orcamento(regs, linha_id):
    """Teto por classe para a linha: vocabulário, sobreposto por `decisao{tipo_decisao: orcamento, alvo: L}`."""
    teto = dict(vocab("ciclo.orcamento.linha") or {})
    for d in regs:
        if d["tipo"] == "decisao" and d.get("tipo_decisao") == "orcamento" and d.get("alvo") == linha_id:
            teto.update({k: int(v) for k, v in (d.get("orcamento") or {}).items()})
    return teto


def classe_passo(p):
    c = p.get("classe") or (p.get("orcamento_reservado") or {}).get("classe")
    if not c and str(p.get("tecnica", "")).startswith("cobertura.sonda"):
        c = "sonda"
    return {"consulta": "consultas", "enriquecimento-pago": "enriquecimento_pago",
            "enriquecimento_pago": "enriquecimento_pago", "sonda": "sondas"}.get(c or "consulta", "consultas")


def uso_orcamento(regs, linha_id):
    passos = [r for r in regs if r["tipo"] == "passo" and r.get("linha") == linha_id]
    uso = Counter(classe_passo(p) for p in passos)
    alvos = {r["id"] for r in regs if r.get("linha") == linha_id}
    uso["rodadas_contestacao"] = len({r.get("autor") for r in regs if eh_revisao(r) and r.get("revisa") in alvos
                                      and str(r.get("autor", "")).startswith("agente:contestador")})
    return {k: v for k, v in uso.items() if v}


def tecnica(nome):
    """Módulo de técnica de `cti/motor/tecnicas/` (pelo pacote, ou pelo arquivo se o pacote do motor não carregar)."""
    try:
        return importlib.import_module(f"cti.motor.tecnicas.{nome}")
    except Exception:
        caminho = Path(__file__).resolve().parent / "motor" / "tecnicas" / f"{nome}.py"
        spec = importlib.util.spec_from_file_location(f"_cti_tecnica_{nome}", caminho)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


# ---------- disponibilidade (opcional; outro componente) ----------
def _indisponivel(caso_dir, alvo):
    try:
        from . import disponibilidade as D  # noqa: PLC0415
    except Exception:  # módulo ainda não existe: tudo aparece
        return False
    for nome in ("estado_capacidade", "estado", "capacidade"):
        f = getattr(D, nome, None)
        if not callable(f):
            continue
        for chamada in (lambda: f(caso_dir=caso_dir, capacidade=alvo), lambda: f(caso_dir, alvo), lambda: f(alvo)):
            try:
                r = chamada()
            except TypeError:
                continue
            except Exception:
                return False
            est = r.get("estado") if isinstance(r, dict) else r
            return str(est or "").startswith("indisponivel")
    return False


# ---------- gatilhos ----------
def _g(mov, motivo, suporte, classe="outro", linha=None):
    return {"movimento": mov, "motivo": motivo, "suporte": list(dict.fromkeys(suporte)), "classe": classe,
            "linha": linha}


def gatilhos_linha(regs, linha, meta, vig=None):
    """Lista de gatilhos verdadeiros para uma linha. `regs` é a lista vigente (Ledger.estado().values())."""
    L = linha["id"]
    passos = [r for r in regs if r["tipo"] == "passo" and r.get("linha") == L]
    pids = {p["id"] for p in passos}
    res = {}
    for r in regs:
        if r["tipo"] == "resultado" and r.get("passo") in pids:
            res.setdefault(r["passo"], r)
    sondados = {r.get("avalia") for r in regs if r["tipo"] == "resultado" and r.get("avalia")}
    hips_todas = [r for r in regs if r["tipo"] == "hipotese" and r.get("linha") == L]
    hips = [h for h in hips_todas if estado_de(h.get("status", "aberta"))[0] == "aberta"]
    afs = [r for r in regs if r["tipo"] == "afirmacao" and r.get("linha") == L and not eh_revisao(r)]
    revisoes = [r for r in regs if eh_revisao(r)]
    out = []

    # redirecionar / parar: N pivôs seguidos sem evidência nova; pivô repetido
    vistas_ev, seguidos, cadeia = set(), 0, []
    for p in passos:
        ev = set(res.get(p["id"], {}).get("evidencias", []))
        if p.get("pai") and not (ev - vistas_ev):
            seguidos += 1
            cadeia.append(p["id"])
        else:
            seguidos, cadeia = 0, []
        vistas_ev |= ev
    n_sem = int(vocab("ciclo.pivos_sem_novidade", 3))
    if seguidos >= n_sem:
        out.append(_g("redirecionar", f"{seguidos} pivôs seguidos sem evidência nova (limite {n_sem}); redirecione "
                      "ou pare como inconclusiva(sem-novidade)", cadeia, "parada", L))
    chaves = Counter((p.get("pivo") or {}).get("chave") for p in passos if p.get("pivo"))
    for chave, n in chaves.items():
        if chave and n > 1:
            ids = [p["id"] for p in passos if (p.get("pivo") or {}).get("chave") == chave]
            out.append(_g("redirecionar", f"pivô repetido: {chave} ({n}×)", ids, "outro", L))

    # sondar / alargar / refinar: vazio sem cobertura verificada, cobertura insuficiente, resultado parcial
    for p in passos:
        r = res.get(p["id"])
        if not r:
            continue
        cob, motivo = estado_de(r.get("cobertura"))
        exe, mot_exe = estado_de(r.get("execucao"))
        if r.get("observacao") == "nao-observado" and cob in ("desconhecida", "nao-verificada") \
                and p["id"] not in sondados:
            out.append(_g("sondar", f"{p['id']} vazio com cobertura {r['cobertura']}: sonde a cobertura antes de "
                          "afirmar negativa (R-V2)", [p["id"], r["id"]], "negativa", L))
        elif r.get("observacao") == "nao-observado" and cob == "insuficiente":
            out.append(_g("alargar", f"{p['id']} vazio com cobertura insuficiente({motivo}): alargue a janela ou "
                          "troque de fonte; o vazio é ausência de evidência", [p["id"], r["id"]], "negativa", L))
        if exe == "parcial" and mot_exe in ("truncado", "cota", "timeout"):
            out.append(_g("refinar", f"{p['id']} parcial({mot_exe}): estreite a janela ou o filtro num passo com "
                          f"`refina: {p['id']}` e `mudou{{o_que, por_que}}` (R-V1/R-T2)", [p["id"], r["id"]], "outro", L))

    # pivotar: evidência ou afirmação nova que nenhum passo usou como `motivado_por`
    usados = set()
    for p in regs:
        if p["tipo"] == "passo":
            usados |= set(refs(p.get("motivado_por"))) | set(refs((p.get("pivo") or {}).get("motivado_por")))
    novos = []
    for p in passos:
        r = res.get(p["id"])
        if r and estado_de(r.get("observacao"))[0] == "observado":
            novos += [e for e in r.get("evidencias", []) if e not in usados]
    novos += [a["id"] for a in afs if a.get("no") and a["id"] not in usados
              and estado_de(a.get("avaliacao"))[0] in ("maliciosa", "suspeita", "indeterminada", "")]
    for ref in list(dict.fromkeys(novos))[:5]:
        out.append(_g("pivotar", f"{ref} é novo e ainda não motivou pivô (passo com `pai`, `pivo` e "
                      f"`motivado_por: {ref}`)", [ref], "outro", L))

    # aprofundar: hipótese com suporte, mas sem aresta causal por mecanismo
    for h in hips:
        sup = [a for a in afs if avaliacoes(a).get(h["id"]) in ("C", "CC")]
        if sup and not any((a.get("relacao") or {}).get("mecanismo") for a in sup):
            out.append(_g("aprofundar", f"{h['id']} tem suporte ({', '.join(a['id'] for a in sup)}) sem aresta "
                          "causal por mecanismo", [h["id"]] + [a["id"] for a in sup], "outro", L))

    # testar alternativa (anti-âncora, R-V8)
    testadas = {p.get("testa") for p in passos}
    for h in hips:
        if h.get("papel") in ("alternativa-benigna", "nula") and h["id"] not in testadas:
            out.append(_g("testar-alternativa", f"{h['id']} ({h.get('papel')}) nunca foi testada; R-V8 recusará "
                          "'sustentada'", [h["id"]], "outro", L))
    if hips_todas and not any(h.get("papel") in ("alternativa-benigna", "nula") for h in hips_todas):
        out.append(_g("nova-hipotese", "linha sem alternativa benigna ou nula pré-registrada (exigida para "
                      "veredito, R-V8)", [h["id"] for h in hips_todas], "outro", L))
    elif not hips_todas and linha.get("capacidade") in ("C1", "C14"):
        out.append(_g("nova-hipotese", f"linha {linha.get('capacidade')} sem hipótese pré-registrada", [L], "outro", L))

    # reformular: todas as hipóteses abertas têm inconsistência
    incons = {h["id"]: sum(1 for a in afs if avaliacoes(a).get(h["id"]) in ("I", "II")) for h in hips}
    if len(hips) > 1 and all(incons.values()):
        out.append(_g("reformular", f"todas as hipóteses abertas têm inconsistência: {incons}; registre hipótese "
                      "nova com `deriva_de`", list(incons), "outro", L))

    # contestar: atribuição, hipótese sustentada ou veredito sem revisão isolada
    isoladas = {r.get("revisa") for r in revisoes
                if (r.get("performer") or {}).get("contexto") in ("isolado", "sequencial-limpo")}
    candidatos = [a["id"] for a in afs if eh_atribuicao(a)] + \
                 [h["id"] for h in hips_todas if estado_de(h.get("status"))[0] == "sustentada"]
    rodadas = uso_orcamento(regs, L).get("rodadas_contestacao", 0)
    teto = orcamento(regs, L)
    for c in candidatos:
        if c not in isoladas and rodadas < int(teto.get("rodadas_contestacao", 3)):
            out.append(_g("contestar", f"{c} sem contestação isolada: `cases.py pacote <caso> --papel contestador "
                          f"--alvo {c}` e `cases.py revisar`", [c], "outro", L))

    # escalar: objeção sem resposta depois do teto de rodadas; pivô fora da base sem decisão
    respondidas = set()
    for r in regs:
        respondidas |= set(refs(r.get("motivado_por"))) if r["tipo"] == "passo" else set()
        if r["tipo"] == "decisao":
            respondidas |= set(refs(r.get("alvo")))
    objecoes = [r for r in revisoes if estado_de(r.get("parecer"))[0] == "objeta" and r["id"] not in respondidas
                and r.get("revisa") in {x["id"] for x in afs + hips_todas}]
    if objecoes and rodadas >= int(teto.get("rodadas_contestacao", 3)):
        out.append(_g("escalar", f"objeção sem resposta após {rodadas} rodadas: leve ao especialista",
                      [o["id"] for o in objecoes], "escalada", L))
    base = entidades_base(meta, linha)
    decididos = set()
    for d in regs:
        if d["tipo"] == "decisao" and d.get("tipo_decisao") in ("pivo-fora-da-base", None):
            decididos |= set(refs(d.get("alvo"))) | set(refs(d.get("pivo_alvo")))
            decididos |= {w.lower() for w in re.findall(r"[\w.:-]+", d.get("texto", ""))}
    for p in passos:
        alvo = str((p.get("pivo") or {}).get("alvo", "")).lower()
        if alvo and not any(alvo == b or alvo.endswith("." + b) for b in base) \
                and alvo not in decididos and p["id"] not in decididos:
            out.append(_g("escalar", f"{p['id']} pivota para {alvo}, fora da base; peça confirmação e grave "
                          "`decisao{tipo_decisao: pivo-fora-da-base}`", [p["id"]], "escalada", L))

    # parar por orçamento
    uso = uso_orcamento(regs, L)
    for classe, n in uso.items():
        if classe in teto and n >= int(teto[classe]):
            out.append(_g("parar-inconclusivo", f"orçamento de {classe} esgotado ({n}/{teto[classe]}): encerre como "
                          "inconclusiva(orcamento) ou registre `decisao{tipo_decisao: orcamento}`", [L], "parada", L))

    # encerrar: todas as hipóteses decididas, ou negativa com cobertura verificada sem hipótese aberta
    est_linha = estado_de(linha.get("status", "aberta"))[0]
    if est_linha == "aberta":
        if hips_todas and not hips:
            out.append(_g("encerrar", "todas as hipóteses da linha têm status; encerre com desfecho "
                          "(transicao com `desfecho`)", [h["id"] for h in hips_todas], "parada", L))
        elif not hips_todas and any(r.get("observacao") == "nao-observado"
                                    and estado_de(r.get("cobertura"))[0] == "verificada" for r in res.values()):
            ids = [r["id"] for r in res.values() if estado_de(r.get("cobertura"))[0] == "verificada"]
            out.append(_g("encerrar", "vazio com cobertura verificada: encerre como nao-observado-no-escopo", ids,
                          "parada", L))
    return out


def gatilhos(caso_dir, linha=None, led=None):
    """Gatilhos do caso (ou de uma linha). Devolve {linhas: [{linha, titulo, gatilhos, ach, uso, teto}], leve}."""
    from .ledger import Ledger  # noqa: PLC0415

    led = led or Ledger(caso_dir)
    meta = ler_meta(caso_dir)
    regs = list(led.estado().values())
    leve = meta.get("formalismo", "").strip().lower() == "leve"
    linhas = [r for r in regs if r["tipo"] == "linha" and (linha is None or r["id"] == linha)]
    if linha and not linhas:
        raise SystemExit(f"linha não encontrada: {linha}")
    saida = []
    for ln in linhas:
        if linha is None and estado_de(ln.get("status", "aberta"))[0] == "encerrada":
            continue
        gs = gatilhos_linha(regs, ln, meta)
        if leve:
            gs = [g for g in gs if g["classe"] in CLASSES_LEVE]
        gs = [g for g in gs if not (g["movimento"] in DEPENDE and _indisponivel(caso_dir, DEPENDE[g["movimento"]]))]
        saida.append({"linha": ln["id"], "titulo": ln.get("titulo"), "capacidade": ln.get("capacidade"),
                      "status": ln.get("status", "aberta"), "gatilhos": gs, "ach": ranking_ach(regs, ln["id"]),
                      "uso": uso_orcamento(regs, ln["id"]), "teto": orcamento(regs, ln["id"])})
    return {"leve": leve, "linhas": saida}


def ranking_ach(regs, linha_id):
    """Ranking ACH da linha (menos inconsistências primeiro), pela técnica julgamento.ach."""
    r = tecnica("julgamento_ach").executar(regs, {"linha": linha_id}, {})
    return [(x["hipotese"], x["inconsistencias"]) for x in r["ranking"]]


def formatar(res):
    out = []
    if res["leve"]:
        out.append("formalismo: leve (só parada, escalada e negativa sem cobertura)")
    for ln in res["linhas"]:
        uso = ", ".join(f"{k} {ln['uso'].get(k, 0)}/{v}" for k, v in ln["teto"].items())
        out.append(f"{ln['linha']} {ln['titulo']} [{ln['capacidade']}; {ln['status']}] — orçamento: {uso}")
        for g in ln["gatilhos"]:
            out.append(f"- {g['movimento']}: {g['motivo']} [{', '.join(g['suporte'])}]")
        if not ln["gatilhos"]:
            out.append("- nenhum gatilho; escolha o movimento e justifique")
        if ln["ach"]:
            out.append("  ACH (menos inconsistências primeiro): "
                       + ", ".join(f"{h} ({n})" for h, n in ln["ach"]))
    if not res["linhas"]:
        out.append("nenhuma linha aberta: abra uma com `cases.py add <caso> linha`")
    return "\n".join(out)
