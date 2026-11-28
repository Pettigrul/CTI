#!/usr/bin/env python3
"""Validador das skills (ADR 0014; spec §10 e NF-15; issue 20, decisões 5 a 9). Só stdlib.

    python3 scripts/skills_check.py                 # todas as skills; sai 1 se houver erro
    python3 scripts/skills_check.py --skill secops  # uma skill
    python3 scripts/skills_check.py --rapido        # pula os exemplos trabalhados
    python3 scripts/skills_check.py --atualizar-exemplos   # regrava evals/fixtures/<ex>/saida.txt
    python3 scripts/skills_check.py --bloco         # imprime o bloco `skills` do AGENTS.md

Verifica:
  - limites: description ≤ 500 caracteres, com "Use para" e roteamento negativo; soma ≤ 6 KB; SKILL.md ≤ 250
    linhas e ≤ 16 KB; references a um nível e com sumário acima de 100 linhas;
  - forma: Armadilhas como primeira seção (3 a 7, sintoma → causa → correção); nas skills de leva ≥ 1, as seções
    da decisão 5 na ordem e "concluído quando" em cada passo do Procedimento;
  - `skill.yaml`: eixo, serve (capacidades de capacidades.yaml), usa (técnicas, receitas, cartões, chaves e
    ameaças existentes), requer (`classe:valor`), evals;
  - evals: `gatilhos.json` (≥ 6 deve disparar, ≥ 4 não deve com `trap_for` de outra skill) e `evals.json`
    (formato agentskills, ≥ 3 casos);
  - comandos citados em código (`cases.py`, `kbctl`, `motorctl`, `fonte`, `detctl`, `dorkctl`): subcomando e
    opções `--x` existem no `-h`; IDs literais (capacidade, técnica, receita, cartão, chave, ameaça) existem;
  - nenhum número do vocabulário no texto corrido;
  - exemplo trabalhado (`<!-- exemplo: <nome> -->` + bloco bash + bloco text): roda contra
    `evals/fixtures/<nome>/` num diretório temporário e reproduz `saida.txt`; o trecho mostrado está na saída.

`bloco_agents()` devolve o bloco `skills` (≤ 1,5 KB, uma linha por skill: gatilho → skill → capacidades) que o
`scripts/sync-agents.py` grava no AGENTS.md.
"""
import argparse
import functools
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from cti import miniyaml  # noqa: E402

SKILLS = ROOT / ".agents" / "skills"
CURADO = ROOT / "knowledge" / "curado"

DESC_MAX = 500
DESC_SOMA_MAX = 6 * 1024
LINHAS_MAX = 250
BYTES_MAX = 16 * 1024
REF_SUMARIO_ACIMA = 100
BLOCO_MAX = 1536
ARMADILHAS = (3, 7)
GATILHOS_MIN = (6, 4)
EVALS_MIN = 3

EIXOS = ("metodo", "capacidade", "composicao", "plataforma")
MATURIDADES = ("estavel", "experimental", "aposentada")
CHAVES_FICHA = {"eixo", "leva", "gatilho", "serve", "composicao", "plataforma", "usa", "requer", "evals",
                "sem_exemplo"}
CHAVES_USA = {"tecnicas", "receitas", "cartoes", "chaves", "ameacas", "mapas"}
CLASSES_REQUER = ("dado", "ferramenta", "dependencia", "conhecimento", "autorizacao", "permissao", "runtime")
SECOES = ("Armadilhas", "Comece por", "Árvore de decisão", "Procedimento", "Interpretação", "Suficiência e parada",
          "Ponteiros")

# ferramenta -> (regex do início da invocação, comando base do -h)
FERRAMENTAS = {
    "cases.py": (r"(?:python3\s+)?(?:scripts/)?cases\.py", [sys.executable, "scripts/cases.py"]),
    "kbctl": (r"(?:scripts/)?kbctl", ["scripts/kbctl"]),
    "motorctl": (r"(?:scripts/)?motorctl", ["scripts/motorctl"]),
    "fonte": (r"(?:scripts/)?fonte", ["scripts/fonte"]),
    "detctl": (r"(?:scripts/)?detctl", ["scripts/detctl"]),
    "dorkctl": (r"(?:python3\s+)?(?:\$D|(?:\S*/)?dorkctl\.py|dorkctl)",
                [sys.executable, ".agents/skills/google-dorking/scripts/dorkctl.py"]),
}
INVOC_RX = {n: re.compile(r"(?:^|[\s;|&(`])(" + rx + r")(?=\s|$)") for n, (rx, _b) in FERRAMENTAS.items()}
FAMILIAS = ("estatistica", "raridade", "comparacao", "temporal", "sequencia", "correlacao", "grafo", "julgamento",
            "cobertura")
TECNICA_RX = re.compile(r"^(?:" + "|".join(FAMILIAS) + r")\.[a-z][a-z0-9-]*(?:@[\d.]+)?$")
EXEMPLO_RX = re.compile(r"<!--\s*exemplo:\s*([\w.-]+)\s*-->")
VOLATEIS = [
    (r'"(tempo_s|coletado_em|em|gerado_em|ts_execucao|duracao_execucao_s)":\s*("[^"]*"|[-0-9.eE]+)', r'"\1":"<volatil>"'),
]


# ---------------------------------------------------------------- dados de referência
def _yaml(p):
    return miniyaml.load(str(p)) if Path(p).exists() else {}


@functools.lru_cache(maxsize=None)
def referencia():
    cap = {c["id"]: c for c in (_yaml(CURADO / "capacidades.yaml") or {}).get("capacidades") or []}
    tec = _yaml(CURADO / "tecnicas.yaml") or {}
    tecnicas = {t["id"]: str(t.get("versao")) for t in tec.get("tecnicas") or []}
    receitas = {r["id"] for r in tec.get("receitas") or []}
    estrategias = {e["id"] for e in tec.get("estrategias") or []}
    chaves = {c["id"] for c in (_yaml(CURADO / "chaves.yaml") or {}).get("chaves") or []}
    cartoes = {p.stem for p in (CURADO / "cartoes").glob("*.md")}
    ameacas = {p.stem for p in (CURADO / "ameacas").glob("*.yaml")}
    mapas = {p.stem for p in (CURADO / "mapas").glob("*.yaml")}
    vocab = _yaml(CURADO / "vocabulario.yaml") or {}
    return {"capacidades": cap, "tecnicas": tecnicas, "receitas": receitas, "estrategias": estrategias,
            "chaves": chaves, "cartoes": cartoes, "ameacas": ameacas, "mapas": mapas, "vocab": vocab}


@functools.lru_cache(maxsize=None)
def ajuda(ferramenta, sub=None):
    """Texto do `-h` (cacheado). None se a ferramenta não roda."""
    base = FERRAMENTAS[ferramenta][1]
    cmd = [*base, *([sub] if sub else []), "-h"]
    try:
        r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return (r.stdout or "") + (r.stderr or "")


def subcomandos(ferramenta):
    h = ajuda(ferramenta)
    if not h:
        return None
    m = re.search(r"\{([\w,-]+)\}", h)
    return set(m.group(1).split(",")) if m else set()


# ---------------------------------------------------------------- leitura da skill
FRONT_RX = re.compile(r"^---\n(.*?)\n---\n", re.S)


def frontmatter(texto):
    m = FRONT_RX.match(texto)
    if not m:
        return {}, texto
    meta = {}
    for linha in m.group(1).splitlines():
        k, _, v = linha.partition(":")
        if k.strip() and not linha.startswith(" "):
            meta[k.strip()] = v.strip().strip('"')
    return meta, texto[m.end():]


def blocos_codigo(corpo):
    """[(linguagem, texto, linha_inicial)] dos blocos cercados."""
    out, lang, buf, ini = [], None, [], 0
    for i, linha in enumerate(corpo.splitlines()):
        m = re.match(r"^\s*```(\w*)\s*$", linha)
        if m and lang is None:
            lang, buf, ini = m.group(1) or "", [], i
        elif re.match(r"^\s*```\s*$", linha) and lang is not None:
            out.append((lang, "\n".join(buf), ini))
            lang = None
        elif lang is not None:
            buf.append(linha)
    return out


def sem_codigo(corpo):
    """Corpo sem blocos cercados, sem código inline e sem comentários HTML (texto corrido)."""
    t = re.sub(r"```.*?```", "", corpo, flags=re.S)
    t = re.sub(r"<!--.*?-->", "", t, flags=re.S)
    return re.sub(r"`[^`\n]*`", "", t)


def secoes(corpo):
    """[(titulo, texto)] das seções de nível 2."""
    out, atual, buf = [], None, []
    for linha in corpo.splitlines():
        m = re.match(r"^## (.+?)\s*$", linha)
        if m:
            if atual is not None:
                out.append((atual, "\n".join(buf)))
            atual, buf = m.group(1), []
        elif atual is not None:
            buf.append(linha)
    if atual is not None:
        out.append((atual, "\n".join(buf)))
    return out


def itens_topo(texto, numerado=False):
    """Itens de lista de primeiro nível (com continuação)."""
    rx = re.compile(r"^(\d+)\.\s" if numerado else r"^[-*]\s")
    itens, buf = [], None
    for linha in texto.splitlines():
        if rx.match(linha):
            if buf is not None:
                itens.append(buf)
            buf = linha
        elif buf is not None and (linha.startswith(" ") or linha.startswith("\t")) and linha.strip():
            buf += "\n" + linha
        elif buf is not None and not linha.strip():
            continue
        elif buf is not None:
            itens.append(buf)
            buf = None
    if buf is not None:
        itens.append(buf)
    return itens


def ler_skill(d):
    sk = {"nome": d.name, "dir": d, "md": None, "ficha": None}
    p = d / "SKILL.md"
    if p.exists():
        sk["texto"] = p.read_text(encoding="utf-8")
        sk["meta"], sk["corpo"] = frontmatter(sk["texto"])
        sk["md"] = p
    f = d / "skill.yaml"
    if f.exists():
        try:
            sk["ficha"] = miniyaml.load(str(f)) or {}
        except miniyaml.ErroYaml as e:
            sk["ficha"] = {"_erro": str(e)}
    return sk


def todas():
    return [ler_skill(d) for d in sorted(SKILLS.iterdir()) if d.is_dir() and not d.name.startswith(".")]


# ---------------------------------------------------------------- verificações
class Relato:
    def __init__(self):
        self.erros, self.avisos = [], []

    def erro(self, skill, msg):
        self.erros.append(f"{skill}: {msg}")

    def aviso(self, skill, msg):
        self.avisos.append(f"{skill}: {msg}")


def checar_limites(sk, rel, eixos):
    n = sk["nome"]
    if not sk["md"]:
        rel.erro(n, "SKILL.md ausente")
        return
    meta = sk["meta"]
    if meta.get("name") != n:
        rel.erro(n, f"frontmatter name '{meta.get('name')}' diverge do diretório")
    desc = meta.get("description", "")
    if not desc:
        rel.erro(n, "description ausente")
    if len(desc) > DESC_MAX:
        rel.erro(n, f"description com {len(desc)} caracteres (máx. {DESC_MAX})")
    if "Use para" not in desc:
        rel.erro(n, "description sem 'Use para'")
    eixo = (sk["ficha"] or {}).get("eixo")
    irmas = [x for x in eixos.get(eixo, []) if x != n]
    if irmas and not re.search(r"\bN[ãa]o (?:use|é) para\b|\bPara [^.]*,? use\b|\buse [a-z-]+ para\b", desc):
        rel.erro(n, f"description sem roteamento negativo ('Não use para X: use Y'); irmãs no eixo: {', '.join(irmas)}")
    linhas = sk["texto"].count("\n") + (0 if sk["texto"].endswith("\n") else 1)
    nbytes = len(sk["texto"].encode("utf-8"))
    if linhas > LINHAS_MAX:
        rel.erro(n, f"SKILL.md com {linhas} linhas (máx. {LINHAS_MAX})")
    if nbytes > BYTES_MAX:
        rel.erro(n, f"SKILL.md com {nbytes} bytes (máx. {BYTES_MAX})")
    sk["tamanho"] = (linhas, nbytes)


def checar_references(sk, rel):
    n, refs = sk["nome"], sk["dir"] / "references"
    if not refs.exists():
        return
    for p in sorted(refs.rglob("*")):
        if p.is_dir():
            rel.erro(n, f"reference aninhada (subdiretório): {p.relative_to(sk['dir'])}")
            continue
        if p.suffix != ".md":
            continue
        texto = p.read_text(encoding="utf-8")
        for alvo in re.findall(r"\]\(([^)#\s]+\.md)\)", texto) + re.findall(r"`(references/[\w./-]+\.md)`", texto):
            nome = Path(alvo).name
            if (refs / nome).exists() and nome != p.name:
                rel.erro(n, f"reference aninhada: {p.name} aponta para {nome}")
        linhas = texto.splitlines()
        if len(linhas) > REF_SUMARIO_ACIMA:
            topo = "\n".join(linhas[:25])
            if not re.search(r"^#+\s*(Sumário|Conteúdo|Índice)", topo, re.M | re.I) and \
                    not re.search(r"^\s*[-*]\s*\[[^\]]+\]\(#", topo, re.M):
                rel.erro(n, f"{p.name} tem {len(linhas)} linhas e nenhum sumário no topo")


def checar_forma(sk, rel):
    n = sk["nome"]
    if not sk["md"]:
        return
    secs = secoes(sk["corpo"])
    titulos = [t for t, _ in secs]
    if not titulos or not titulos[0].startswith("Armadilhas"):
        rel.erro(n, "a primeira seção (##) deve ser 'Armadilhas'")
    arm = next((txt for t, txt in secs if t.startswith("Armadilhas")), None)
    if arm is not None:
        itens = itens_topo(arm)
        if not ARMADILHAS[0] <= len(itens) <= ARMADILHAS[1]:
            rel.erro(n, f"{len(itens)} armadilhas (esperado {ARMADILHAS[0]} a {ARMADILHAS[1]})")
        for it in itens:
            if it.count("→") < 2:
                rel.erro(n, f"armadilha fora do formato sintoma → causa → correção: {it[:70]!r}")
    leva = (sk["ficha"] or {}).get("leva")
    presentes = [s for s in SECOES if any(t.startswith(s) for t in titulos)]
    pos = [next(i for i, t in enumerate(titulos) if t.startswith(s)) for s in presentes]
    if pos != sorted(pos):
        rel.erro(n, f"seções fora da ordem da decisão 5: {', '.join(presentes)}")
    if isinstance(leva, int) and leva >= 1:
        faltam = [s for s in SECOES if s not in presentes]
        if faltam:
            rel.erro(n, f"seções ausentes (leva {leva}): {', '.join(faltam)}")
        proc = next((txt for t, txt in secs if t.startswith("Procedimento")), "")
        passos = itens_topo(proc, numerado=True)
        if not passos:
            rel.erro(n, "Procedimento sem passos numerados")
        for p in passos:
            if "oncluído quando" not in p:
                rel.erro(n, f"passo sem 'concluído quando': {p[:60]!r}")


def checar_ficha(sk, rel, nomes):
    n, f = sk["nome"], sk["ficha"]
    ref = referencia()
    if f is None:
        rel.erro(n, "skill.yaml ausente")
        return
    if "_erro" in f:
        rel.erro(n, f"skill.yaml ilegível: {f['_erro']}")
        return
    for k in f:
        if k not in CHAVES_FICHA:
            rel.erro(n, f"skill.yaml: chave desconhecida '{k}'")
    eixo = f.get("eixo")
    if eixo not in EIXOS:
        rel.erro(n, f"skill.yaml: eixo '{eixo}' fora de {EIXOS}")
    if not isinstance(f.get("leva"), int):
        rel.erro(n, "skill.yaml: leva (inteiro 0–3) ausente")
    g = f.get("gatilho")
    if not g or len(str(g)) > 70:
        rel.erro(n, "skill.yaml: gatilho ausente ou acima de 70 caracteres (vai para o bloco do AGENTS.md)")
    serve = f.get("serve") or []
    if eixo == "plataforma":
        if serve:
            rel.erro(n, "skill de plataforma não serve capacidade (serve deve ser vazio)")
        if not f.get("plataforma"):
            rel.erro(n, "skill de plataforma sem `plataforma`")
    elif not serve:
        rel.erro(n, f"skill de {eixo} sem `serve`")
    if eixo == "composicao" and not f.get("composicao"):
        rel.erro(n, "skill de composição sem `composicao`")
    for s in serve:
        if not isinstance(s, dict) or s.get("capacidade") not in ref["capacidades"]:
            rel.erro(n, f"serve: capacidade inexistente {s!r}")
        elif s.get("maturidade") not in MATURIDADES:
            rel.erro(n, f"serve: maturidade '{s.get('maturidade')}' fora de {MATURIDADES}")
    usa = f.get("usa") or {}
    if not isinstance(usa, dict):
        rel.erro(n, "usa deve ser um mapa")
        usa = {}
    for k in usa:
        if k not in CHAVES_USA:
            rel.erro(n, f"usa: chave desconhecida '{k}'")
    for t in usa.get("tecnicas") or []:
        tid, _, ver = str(t).partition("@")
        if tid not in ref["tecnicas"]:
            rel.erro(n, f"usa.tecnicas: técnica inexistente {t}")
        elif ver and ver != ref["tecnicas"][tid]:
            rel.erro(n, f"usa.tecnicas: {tid} está na versão {ref['tecnicas'][tid]}, não {ver}")
    for campo, conj in (("receitas", "receitas"), ("cartoes", "cartoes"), ("chaves", "chaves"),
                        ("ameacas", "ameacas"), ("mapas", "mapas")):
        for x in usa.get(campo) or []:
            if x not in ref[conj]:
                rel.erro(n, f"usa.{campo}: '{x}' inexistente em knowledge/curado")
    for r in f.get("requer") or []:
        if str(r).partition(":")[0] not in CLASSES_REQUER or ":" not in str(r):
            rel.erro(n, f"requer: '{r}' fora da forma classe:valor ({', '.join(CLASSES_REQUER)})")
    ev = f.get("evals")
    if ev != "evals/":
        rel.erro(n, "skill.yaml: evals deve ser 'evals/'")
    if f.get("leva", 0) >= 1 and f.get("sem_exemplo"):
        rel.erro(n, "skill de leva ≥ 1 precisa de exemplo trabalhado (sem_exemplo não vale)")


def checar_evals(sk, rel, nomes):
    n, d = sk["nome"], sk["dir"] / "evals"
    g = d / "gatilhos.json"
    try:
        gat = json.loads(g.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        rel.erro(n, f"evals/gatilhos.json ausente ou inválido ({e.__class__.__name__})")
        gat = None
    if gat is not None:
        if not isinstance(gat, list):
            rel.erro(n, "gatilhos.json deve ser uma lista de {query, should_trigger, trap_for?}")
        else:
            pos = [x for x in gat if x.get("should_trigger") is True and x.get("query")]
            neg = [x for x in gat if x.get("should_trigger") is False and x.get("query")]
            if len(pos) < GATILHOS_MIN[0] or len(neg) < GATILHOS_MIN[1]:
                rel.erro(n, f"gatilhos.json: {len(pos)} positivos e {len(neg)} negativos "
                            f"(mín. {GATILHOS_MIN[0]} e {GATILHOS_MIN[1]})")
            for x in neg:
                t = x.get("trap_for")
                if t not in nomes or t == n:
                    rel.erro(n, f"gatilhos.json: trap_for '{t}' não é outra skill")
    e = d / "evals.json"
    try:
        evs = json.loads(e.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as ex:
        rel.erro(n, f"evals/evals.json ausente ou inválido ({ex.__class__.__name__})")
        return
    if evs.get("skill_name") != n:
        rel.erro(n, "evals.json: skill_name diverge")
    casos = evs.get("evals") or []
    if len(casos) < EVALS_MIN:
        rel.erro(n, f"evals.json: {len(casos)} casos (mín. {EVALS_MIN})")
    ids = set()
    for c in casos:
        if not (isinstance(c.get("id"), int) and c.get("prompt") and c.get("expected_output")):
            rel.erro(n, f"evals.json: caso sem id inteiro, prompt ou expected_output: {str(c)[:60]}")
        if c.get("id") in ids:
            rel.erro(n, f"evals.json: id repetido {c.get('id')}")
        ids.add(c.get("id"))
        for fp in c.get("files") or []:
            if not (sk["dir"] / fp).exists():
                rel.erro(n, f"evals.json: arquivo inexistente {fp}")


def invocacoes(texto):
    """[(ferramenta, tokens)] das linhas de código que chamam uma ferramenta do harness."""
    out = []
    texto = re.sub(r"\\\n\s*", " ", texto)
    for linha in texto.splitlines():
        linha = re.sub(r"(^|\s)#\s.*$", "", linha)  # comentário de shell
        for nome, rx in INVOC_RX.items():
            for m in rx.finditer(linha):
                resto = linha[m.end():]
                resto = re.split(r"\s(?:&&|\|\||;|\|)\s|\s>\s?|\s2>", resto)[0]
                try:
                    toks = shlex.split(resto)
                except ValueError:
                    toks = resto.split()
                out.append((nome, toks))
    return out


def checar_comandos(sk, rel):
    n = sk["nome"]
    if not sk["md"]:
        return
    ref = referencia()
    textos = [sk["corpo"]] + [p.read_text(encoding="utf-8") for p in sorted((sk["dir"] / "references").glob("*.md"))]
    fontes = [t for corpo in textos for _l, t, _i in blocos_codigo(corpo) if _l in ("", "bash", "sh", "shell", "console")]
    inline = [m for corpo in textos for m in re.findall(r"`([^`\n]+)`", re.sub(r"```.*?```", "", corpo, flags=re.S))]
    vistos = set()
    for origem, textos in (("bloco", fontes), ("inline", inline)):
        for texto in textos:
            for nome, toks in invocacoes(texto if origem == "bloco" else " " + texto):
                if origem == "inline" and nome == "fonte" and not texto.lstrip().startswith(("fonte ", "scripts/fonte")):
                    continue
                chave = (nome, tuple(toks))
                if chave in vistos:
                    continue
                vistos.add(chave)
                _checar_invocacao(n, nome, toks, rel, ref, origem)


def _checar_invocacao(n, nome, toks, rel, ref, origem):
    subs = subcomandos(nome)
    if subs is None:
        rel.erro(n, f"{nome}: a ferramenta não responde a -h")
        return
    pos0 = [t for t in toks if not t.startswith("-")]
    if not pos0:
        return
    sub = pos0[0]
    if sub.startswith("<") or sub in ("...", "…") or not re.match(r"^[a-z][\w-]*$", sub):
        return
    if sub not in subs:
        rel.erro(n, f"comando citado inexistente: {nome} {sub} (subcomandos: {', '.join(sorted(subs))})")
        return
    h = ajuda(nome, sub) or ""
    com_valor = set(re.findall(r"(--[\w-]+)[ =](?:[A-Z][A-Z_]*|\{)", h))
    pos, pular = [], False
    for t in toks[toks.index(sub) + 1:]:
        if pular:
            pular = False
        elif t.startswith("--"):
            pular = "=" not in t and t in com_valor
        elif not t.startswith("-"):
            pos.append(t)
    pos = [sub, *pos]
    for t in toks:
        if t.startswith("--"):
            flag = t.split("=", 1)[0]
            if not re.search(re.escape(flag) + r"(?![\w-])", h):
                rel.erro(n, f"opção inexistente: {nome} {sub} {flag}")
    arg = pos[1] if len(pos) > 1 else None
    literal = arg and not arg.startswith(("<", "$", "{")) and arg not in ("...", "…")
    if nome == "kbctl" and literal:
        conj = {"cartao": "cartoes", "chave": "chaves", "ameaca": "ameacas", "analitica": "tecnicas"}.get(sub)
        if sub == "capacidade" and arg not in ref["capacidades"]:
            rel.erro(n, f"kbctl capacidade {arg}: capacidade inexistente")
        if conj == "tecnicas" and arg.split("@")[0] not in ref["tecnicas"]:
            rel.erro(n, f"kbctl analitica {arg}: técnica analítica inexistente")
        elif conj in ("cartoes", "chaves") and arg not in ref[conj]:
            rel.erro(n, f"kbctl {sub} {arg}: inexistente em knowledge/curado")
        elif conj == "ameacas" and arg not in ref["ameacas"]:
            rel.aviso(n, f"kbctl ameaca {arg}: sem perfil curado (pode existir só no ATT&CK)")
    if nome == "motorctl" and sub == "tecnica":
        if literal and arg.split("@")[0] not in ref["tecnicas"]:
            rel.erro(n, f"motorctl tecnica {arg}: técnica inexistente")
        if "--receita" in toks:
            r = toks[toks.index("--receita") + 1] if toks.index("--receita") + 1 < len(toks) else ""
            if r and not r.startswith("<") and r not in ref["receitas"]:
                rel.erro(n, f"motorctl tecnica --receita {r}: receita inexistente")


def checar_ids(sk, rel):
    n = sk["nome"]
    if not sk["md"]:
        return
    ref = referencia()
    for c in set(re.findall(r"\bC(\d{1,2})\b", sk["corpo"])):
        if f"C{c}" not in ref["capacidades"]:
            rel.erro(n, f"capacidade citada inexistente: C{c}")
    for t in re.findall(r"`([^`\s]+)`", sk["corpo"]):
        if TECNICA_RX.match(t) and t.split("@")[0] not in ref["tecnicas"]:
            rel.erro(n, f"técnica analítica citada inexistente: {t}")


def _numeros_vocab():
    """[(regex, chave)] dos valores do vocabulário que não podem aparecer no texto da skill."""
    v = referencia()["vocab"]
    out = []

    def dec(x):
        s = f"{x:g}"
        return s.replace(".", "[.,]")

    lim = (v.get("cobertura") or {}).get("limiares") or {}
    for k in ("populacao", "campos"):
        if k in lim:
            out.append((r"(?<![\d.,])" + dec(lim[k]) + r"(?![\d])", f"cobertura.limiares.{k}"))
    if "buraco_horas" in lim:
        out.append((rf"\b{lim['buraco_horas']}\s*(?:h\b|horas)", "cobertura.limiares.buraco_horas"))
    ori = ((v.get("ciclo") or {}).get("orcamento") or {})
    palavras = {"consultas": "consultas", "enriquecimento_pago": "enriquecimentos?", "sondas": "sondas",
                "rodadas_contestacao": "rodadas"}
    for k, w in palavras.items():
        if k in (ori.get("linha") or {}):
            out.append((rf"\b{ori['linha'][k]}\s+{w}\b", f"ciclo.orcamento.linha.{k}"))
    if "pivos_sem_novidade" in ori:
        out.append((rf"\b{ori['pivos_sem_novidade']}\s+piv[ôo]s\b", "ciclo.orcamento.pivos_sem_novidade"))
    hm = (v.get("ciclo") or {}).get("hipoteses_abertas_max")
    if hm:
        out.append((rf"\b{hm}\s+hip[óo]teses\b", "ciclo.hipoteses_abertas_max"))
    at = (v.get("skills") or {}).get("ativacao") or {}
    for k in at:
        out.append((r"(?<![\d.,])" + dec(at[k]) + r"(?![\d])", f"skills.ativacao.{k}"))
    mer = (v.get("relatorio") or {}).get("mermaid") or {}
    if mer:
        out.append((rf"\b{mer.get('nos')}\s+n[óo]s\b", "relatorio.mermaid.nos"))
    return out


def checar_vocab(sk, rel):
    n = sk["nome"]
    if not sk["md"]:
        return
    texto = sem_codigo(sk["corpo"])
    for rx, chave in _numeros_vocab():
        m = re.search(rx, texto)
        if m:
            rel.erro(n, f"número do vocabulário no texto ({chave}: {m.group(0)!r}); cite o vocabulário")


# ---------------------------------------------------------------- exemplos trabalhados
def exemplos(sk):
    """[(nome, comandos, trecho)] dos exemplos marcados no SKILL.md."""
    out = []
    corpo = sk.get("corpo") or ""
    for m in EXEMPLO_RX.finditer(corpo):
        resto = corpo[m.end():]
        blocos = blocos_codigo(resto)
        cmd = next((b for b in blocos if b[0] in ("bash", "sh")), None)
        txt = next((b for b in blocos if b[0] == "text" and cmd and b[2] > cmd[2]), None)
        out.append((m.group(1), cmd[1] if cmd else None, txt[1] if txt else None))
    return out


def normalizar(saida, tmp, extras=()):
    s = saida.replace(str(tmp), "<tmp>")
    for rx, rep in [*VOLATEIS, *extras]:
        s = re.sub(rx, rep, s)
    return s.rstrip() + "\n"


def rodar_exemplo(sk, nome, comandos):
    fx = sk["dir"] / "evals" / "fixtures" / nome
    cfg = json.loads((fx / "exemplo.json").read_text(encoding="utf-8")) if (fx / "exemplo.json").exists() else {}
    tmp = Path(tempfile.mkdtemp(prefix="skill-exemplo-"))
    env = {**os.environ, "CTI_CASES": str(tmp / "cases"), "CTI_ESTADO": str(tmp / "estado"), "LC_ALL": "C.UTF-8",
           "PYTHONHASHSEED": "0", "TZ": "UTC"}
    env.pop("CTI_KNOWLEDGE", None)
    (tmp / "cases").mkdir()
    saidas = []
    try:
        for c in cfg.get("preparo") or []:
            r = subprocess.run(["bash", "-c", c], cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
            if r.returncode != 0:
                return None, f"preparo falhou ({c[:60]}): {(r.stderr or r.stdout)[-300:]}"
        for c in re.sub(r"\\\n\s*", " ", comandos).splitlines():
            if not c.strip() or c.lstrip().startswith("#"):
                continue
            r = subprocess.run(["bash", "-c", c], cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
            saidas.append(r.stdout + r.stderr)
        extras = [tuple(x) for x in cfg.get("normalizar") or []]
        return normalizar("".join(saidas), tmp, extras), None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def checar_exemplos(sk, rel, atualizar=False):
    n = sk["nome"]
    exs = exemplos(sk)
    f = sk["ficha"] or {}
    if not exs:
        if not f.get("sem_exemplo"):
            rel.erro(n, "sem exemplo trabalhado (<!-- exemplo: nome -->) e sem `sem_exemplo` no skill.yaml")
        return
    for nome, cmds, trecho in exs:
        fx = sk["dir"] / "evals" / "fixtures" / nome
        if not cmds or trecho is None:
            rel.erro(n, f"exemplo {nome}: falta o bloco bash ou o bloco text depois do marcador")
            continue
        if not fx.is_dir():
            rel.erro(n, f"exemplo {nome}: fixture ausente em evals/fixtures/{nome}/")
            continue
        saida, falha = rodar_exemplo(sk, nome, cmds)
        if falha:
            rel.erro(n, f"exemplo {nome}: {falha}")
            continue
        esperado = fx / "saida.txt"
        if atualizar:
            esperado.write_text(saida, encoding="utf-8")
        if not esperado.exists():
            rel.erro(n, f"exemplo {nome}: saida.txt ausente (rode --atualizar-exemplos)")
            continue
        if esperado.read_text(encoding="utf-8") != saida:
            exp = esperado.read_text(encoding="utf-8").splitlines()
            obt = saida.splitlines()
            dif = next((i for i, (a, b) in enumerate(zip(exp, obt)) if a != b), min(len(exp), len(obt)))
            rel.erro(n, f"exemplo {nome}: saída diverge do fixture na linha {dif + 1}: "
                        f"esperado {(exp[dif] if dif < len(exp) else '<fim>')[:90]!r}, "
                        f"obtido {(obt[dif] if dif < len(obt) else '<fim>')[:90]!r}")
        for linha in trecho.splitlines():
            t = linha.strip()
            if t and t not in ("…", "...") and t not in saida:
                rel.erro(n, f"exemplo {nome}: trecho mostrado não está na saída: {t[:80]!r}")


# ---------------------------------------------------------------- bloco do AGENTS.md
def bloco_agents(skills=None):
    """Bloco `skills` do AGENTS.md: uma linha por skill (gatilho → skill → capacidades), ≤ 1,5 KB."""
    skills = skills if skills is not None else todas()
    ordem = {e: i for i, e in enumerate(EIXOS)}
    linhas = []
    for sk in sorted(skills, key=lambda s: (ordem.get((s["ficha"] or {}).get("eixo"), 9), s["nome"])):
        f = sk["ficha"] or {}
        caps = " ".join(s["capacidade"] for s in f.get("serve") or [] if isinstance(s, dict))
        eixo = f.get("eixo")
        sufixo = caps if caps else ("plataforma" if eixo == "plataforma" else "-")
        linhas.append(f"- {f.get('gatilho', '?')} → `{sk['nome']}` ({sufixo})")
    return "\n".join(linhas) + "\n"


# ---------------------------------------------------------------- execução
def verificar(nomes=None, rapido=False, atualizar=False):
    rel = Relato()
    sks = todas()
    nomes_todos = {s["nome"] for s in sks}
    eixos = {}
    for s in sks:
        eixos.setdefault((s["ficha"] or {}).get("eixo"), []).append(s["nome"])
    soma = sum(len(s["meta"].get("description", "").encode("utf-8")) for s in sks if s["md"])
    if soma > DESC_SOMA_MAX:
        rel.erro("(todas)", f"soma das descriptions {soma} bytes (máx. {DESC_SOMA_MAX})")
    bloco = bloco_agents(sks)
    if len(bloco.encode("utf-8")) > BLOCO_MAX:
        rel.erro("(todas)", f"bloco skills do AGENTS.md com {len(bloco.encode('utf-8'))} bytes (máx. {BLOCO_MAX})")
    servidas = {s["capacidade"] for sk in sks for s in (sk["ficha"] or {}).get("serve") or [] if isinstance(s, dict)}
    faltam = sorted(set(referencia()["capacidades"]) - servidas, key=lambda c: int(c[1:]))
    if faltam and not nomes:
        rel.erro("(todas)", f"capacidades sem skill que as sirva: {', '.join(faltam)}")
    for sk in sks:
        if nomes and sk["nome"] not in nomes:
            continue
        checar_limites(sk, rel, eixos)
        checar_references(sk, rel)
        checar_forma(sk, rel)
        checar_ficha(sk, rel, nomes_todos)
        checar_evals(sk, rel, nomes_todos)
        checar_comandos(sk, rel)
        checar_ids(sk, rel)
        checar_vocab(sk, rel)
        if not rapido:
            checar_exemplos(sk, rel, atualizar)
    return rel, sks, soma


def main(argv=None):
    ap = argparse.ArgumentParser(description="Valida as skills de .agents/skills (ADR 0014, NF-15).")
    ap.add_argument("--skill", action="append", help="só esta skill (repetível)")
    ap.add_argument("--rapido", action="store_true", help="pula os exemplos trabalhados")
    ap.add_argument("--atualizar-exemplos", action="store_true", help="regrava saida.txt dos exemplos")
    ap.add_argument("--bloco", action="store_true", help="imprime o bloco skills do AGENTS.md e sai")
    ap.add_argument("--tabela", action="store_true", help="imprime tamanho e capacidades por skill")
    a = ap.parse_args(argv)
    if a.bloco:
        sys.stdout.write(bloco_agents())
        return 0
    rel, sks, soma = verificar(a.skill, a.rapido, a.atualizar_exemplos)
    if a.tabela:
        for sk in sks:
            f = sk["ficha"] or {}
            caps = ",".join(s["capacidade"] for s in f.get("serve") or [] if isinstance(s, dict)) or "-"
            ln, nb = sk.get("tamanho", (0, 0))
            print(f"{sk['nome']:24} {f.get('eixo', '?'):11} {caps:24} {ln:4} linhas {nb:6} bytes  "
                  f"desc {len(sk['meta'].get('description', ''))}  exemplos {len(exemplos(sk))}")
    for x in rel.avisos:
        print(f"aviso: {x}")
    for x in rel.erros:
        print(f"erro: {x}")
    print(f"skills: {len(sks)}; soma das descriptions: {soma} bytes; bloco: "
          f"{len(bloco_agents(sks).encode('utf-8'))} bytes; erros: {len(rel.erros)}; avisos: {len(rel.avisos)}")
    return 1 if rel.erros else 0


if __name__ == "__main__":
    sys.exit(main())
