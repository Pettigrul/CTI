"""Projetos: agrupam os casos de uma mesma investigação (campanha, incidente, ator) e guardam a memória entre eles.

    projetos/<slug>/
      projeto.md      objetivo, base de autorização, TLP, estado atual, próximo passo, diário (escrito)
      memoria.md      memória destilada: blocos `gerado:` (do índice) + blocos `escrever:` (contexto, lições)
      fatos.jsonl     fatos, lições e decisões do projeto, append-only, com origem (caso/ID) e validade
      casos/<id>/     os casos do projeto, cada um com o seu ledger
      relatorios/     relatório consolidado do projeto
      .memoria.db     índice SQLite (fora do git), reconstruível a qualquer momento

A fonte de verdade são os arquivos texto (ledgers, fatos.jsonl, markdown). O SQLite é só índice: grafo de entidades
(nós, arestas com proveniência) e busca textual FTS5. Apagar o .memoria.db não perde nada.

Camadas de memória:
  episódica   o ledger de cada caso (o que foi feito, coletado e afirmado)
  semântica   grafo de entidades e relações + fatos.jsonl (o que se sabe, com período e confiança)
  resumo      memoria.md (o que a IA lê antes de analisar: estado, entidades-chave, hipóteses, lições)
"""
import itertools
import json
import os
import re
import sqlite3
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path

from . import agora, forma_estado, miniyaml, projetos_dir  # noqa: F401
from .ledger import Ledger

SLUG_RX = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
FATO_TIPOS = ("fato", "licao", "decisao", "pergunta")
CONFIANCAS = ("confirmado", "provavel", "nao-verificado")
TLP_ORDEM = ["clear", "green", "amber", "amber+strict", "red"]
ABERTOS = {"aberto", "em-andamento", "aguardando"}
FRONT_RX = re.compile(r"^---\n(.*?)\n---\n(.*)$", re.S)
VISTAS_GERADAS = {"evidence-log.md", "linhas.md", "INDEX.md"}
MAX_CO = 8  # registros com mais entidades que isso não geram arestas de co-ocorrência (evita cliques enormes)

TEMPLATE_PROJETO = """---
id: {slug}
titulo: {titulo}
status: aberto
tlp: {tlp}
aberto: {data}
atualizado: {data}
base_autorizacao: {base}
---

# {titulo}

## Objetivo

{objetivo}

## Escopo

- **Dentro:** _ativos, marcas, IOCs e atores autorizados pela base_
- **Fora:** _o que não será tocado_

## Estado atual

_O que já se sabe no projeto, citando caso e ID (ex.: 2026-11-07-x/A-0003)._

## Próximo passo

_A próxima análise do projeto._

## Bloqueios e lacunas

_Nenhum registrado._

## Diário de sessões

- {data}: projeto aberto.
"""


# ---------- caminhos e metadados ----------
def caminho(slug):
    return projetos_dir() / slug


def existe(slug):
    return (caminho(slug) / "projeto.md").exists()


def exigir(slug):
    if not existe(slug):
        raise SystemExit(f"projeto não encontrado: {slug} (em {projetos_dir()}). Liste com: cases.py projeto listar")
    return caminho(slug)


def ler_md(path):
    texto = Path(path).read_text(encoding="utf-8")
    meta, corpo = {}, texto
    m = FRONT_RX.match(texto)
    if m:
        for linha in m.group(1).splitlines():
            if ":" in linha:
                k, v = linha.split(":", 1)
                meta[k.strip()] = v.strip()
        corpo = m.group(2)
    return meta, corpo


def secao(corpo, titulo):
    m = re.search(rf"^## {re.escape(titulo)}\s*\n(.*?)(?=^## |\Z)", corpo, re.M | re.S)
    return m.group(1).strip() if m else ""


def placeholder(texto):
    return not texto or (texto.startswith("_") and texto.endswith("_"))


def meta(slug):
    return ler_md(caminho(slug) / "projeto.md")[0]


def listar():
    d = projetos_dir()
    if not d.is_dir():
        return []
    return [p.name for p in sorted(d.iterdir()) if (p / "projeto.md").exists()]


def casos(slug):
    d = caminho(slug) / "casos"
    return sorted(p for p in d.iterdir() if (p / "case.md").exists()) if d.is_dir() else []


def tlp_max(*tlps):
    validos = [t for t in tlps if t in TLP_ORDEM]
    return max(validos, key=TLP_ORDEM.index) if validos else "amber"


def novo(slug, titulo, base, tlp="amber", objetivo=None, data=None):
    if not SLUG_RX.match(slug or ""):
        raise ValueError("slug: minúsculas, números e hífen, 2 a 63 caracteres (ex.: incidente-bv)")
    if tlp not in TLP_ORDEM:
        raise ValueError(f"tlp ∈ {TLP_ORDEM}")
    dest = caminho(slug)
    if dest.exists():
        raise ValueError(f"{dest} já existe; não sobrescrevo")
    data = data or date.today().isoformat()
    (dest / "casos").mkdir(parents=True)
    (dest / "relatorios").mkdir()
    dest.chmod(0o700)
    (dest / "projeto.md").write_text(TEMPLATE_PROJETO.format(
        slug=slug, titulo=titulo or slug, tlp=tlp, data=data, base=base or "a definir",
        objetivo=objetivo or "_A pergunta que o projeto responde e para quem._"), encoding="utf-8")
    (dest / "fatos.jsonl").touch()
    consolidar(slug)
    return dest


def mover_caso(caso_dir, slug):
    """Move um caso avulso (ou de outro projeto) para dentro do projeto e anota `projeto:` no case.md."""
    exigir(slug)
    caso_dir = Path(caso_dir)
    destino = caminho(slug) / "casos" / caso_dir.name
    if destino.exists():
        raise ValueError(f"{destino} já existe")
    caso_dir.rename(destino)
    md = destino / "case.md"
    texto = md.read_text(encoding="utf-8")
    m = FRONT_RX.match(texto)
    if m:
        linhas = [ln for ln in m.group(1).splitlines() if not ln.startswith("projeto:")]
        linhas.insert(next((i for i, ln in enumerate(linhas) if ln.startswith("base_autorizacao:")), len(linhas)),
                      f"projeto: {slug}")
        md.write_text("---\n" + "\n".join(linhas) + "\n---\n" + m.group(2), encoding="utf-8")
    return destino


# ---------- fatos (append-only) ----------
def fatos_path(slug):
    return caminho(slug) / "fatos.jsonl"


def ler_fatos(slug):
    p = fatos_path(slug)
    if not p.exists():
        return []
    return [json.loads(x) for x in p.read_text(encoding="utf-8").split("\n") if x.strip()]  # não splitlines: U+2028 é válido dentro do JSON


def fatos_vigentes(slug, hoje=None):
    """Fatos não substituídos. Cada um ganha `expirado: True` se `valido_ate` já passou."""
    hoje = hoje or date.today().isoformat()
    todos = ler_fatos(slug)
    substituidos = {f.get("substitui") for f in todos if f.get("substitui")}
    out = []
    for f in todos:
        if f["id"] in substituidos:
            continue
        if f.get("valido_ate") and str(f["valido_ate"])[:10] < hoje:
            f = {**f, "expirado": True}
        out.append(f)
    return out


# Além dos tipos de IOC do índice entre casos (ip, dominio, hash, url, email, host, usuario, conta-cloud), a memória
# do projeto guarda entidades de inteligência: quem, com o quê, contra quem.
EXTRAS = {"ator": r"[\w .()-]{2,80}", "campanha": r"[\w .()-]{2,80}", "malware": r"[\w .()-]{2,80}",
          "ferramenta": r"[\w .()-]{2,80}", "marca": r"[\w .()-]{2,80}", "organizacao": r"[\w .()&-]{2,120}",
          "tecnica": r"T\d{4}(\.\d{3})?", "cve": r"CVE-\d{4}-\d{4,7}", "asn": r"(AS)?\d{1,10}",
          "telefone": r"\+?[\d ()-]{8,20}", "carteira": r"[\w]{20,100}", "chave-pix": r"[\w@.+-]{5,100}",
          "app": r"[\w.]{3,150}"}
EXTRAS_APELIDOS = {"actor": "ator", "threat-actor": "ator", "intrusion-set": "ator", "campaign": "campanha",
                   "tool": "ferramenta", "attack-pattern": "tecnica", "technique": "tecnica", "vulnerability": "cve",
                   "brand": "marca", "org": "organizacao", "phone": "telefone", "wallet": "carteira", "pix": "chave-pix",
                   "package": "app", "pacote": "app"}


def entidade(x):
    """(tipo, valor) canônico: tipos de IOC pela normalização do índice entre casos, mais os EXTRAS."""
    from .comandos.entre_casos import entidade_de
    e = entidade_de(x)
    if e:
        return e
    if isinstance(x, dict):
        t, v = x.get("tipo"), x.get("valor") or x.get("value")
    elif isinstance(x, str) and ":" in x:
        t, _, v = x.partition(":")
    else:
        return None
    t = str(t or "").strip().lower()
    t = EXTRAS_APELIDOS.get(t, t)
    v = " ".join(str(v or "").split())
    if t not in EXTRAS or not re.fullmatch(EXTRAS[t], v, flags=re.I):
        return None
    if t in ("tecnica", "cve"):
        v = v.upper()
    elif t == "asn":
        v = "AS" + v.upper().removeprefix("AS")
    elif t in ("telefone",):
        v = re.sub(r"[^\d+]", "", v)
    elif t not in ("carteira",):
        v = v.lower()
    return t, v


def _entidade_txt(x):
    e = entidade(x)
    if not e:
        raise ValueError(f"entidade inválida: {x!r} (use tipo:valor, ex.: dominio:exemplo.com, ator:nome, tecnica:T1566)")
    return f"{e[0]}:{e[1]}"


def lembrar(slug, texto, tipo="fato", entidades=(), relacao=None, origem=None, confianca="provavel",
            valido_ate=None, substitui=None, autor=None):
    exigir(slug)
    if tipo not in FATO_TIPOS:
        raise ValueError(f"tipo ∈ {FATO_TIPOS}")
    if confianca not in CONFIANCAS:
        raise ValueError(f"confianca ∈ {CONFIANCAS}")
    if not (texto or "").strip():
        raise ValueError("texto vazio")
    todos = ler_fatos(slug)
    ids = {f["id"] for f in todos}
    if substitui and substitui not in ids:
        raise ValueError(f"substitui {substitui}: fato inexistente")
    reg = {"id": f"F-{len(todos) + 1:04d}", "ts": agora(), "tipo": tipo, "texto": texto.strip(),
           "confianca": confianca, "autor": autor or os.environ.get("CTI_AUTOR") or "agente"}
    ents = [_entidade_txt(e) for e in entidades or []]
    if ents:
        reg["entidades"] = ents
    if relacao:
        de, rel, para = relacao
        reg["relacao"] = {"de": _entidade_txt(de), "rel": rel, "para": _entidade_txt(para)}
    if origem:
        reg["origem"] = origem
    if valido_ate:
        reg["valido_ate"] = valido_ate
    if substitui:
        reg["substitui"] = substitui
    with fatos_path(slug).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(reg, ensure_ascii=False, sort_keys=True) + "\n")
    return reg


# ---------- índice SQLite ----------
ESQUEMA = """
CREATE TABLE nos (id INTEGER PRIMARY KEY, tipo TEXT NOT NULL, valor TEXT NOT NULL, papel TEXT,
                  primeiro TEXT, ultimo TEXT, UNIQUE(tipo, valor));
CREATE TABLE arestas (de INTEGER NOT NULL, para INTEGER NOT NULL, rel TEXT NOT NULL, caso TEXT, registro TEXT,
                      confianca TEXT, avaliacao TEXT, ts TEXT, origem TEXT);
CREATE INDEX arestas_de ON arestas(de);
CREATE INDEX arestas_para ON arestas(para);
CREATE TABLE casos (id TEXT PRIMARY KEY, titulo TEXT, status TEXT, tlp TEXT, tipo TEXT, aberto TEXT,
                    atualizado TEXT, ledger INTEGER, proximo TEXT);
CREATE VIRTUAL TABLE docs USING fts5(texto, entidades, caso UNINDEXED, ref UNINDEXED, tipo UNINDEXED,
                                     tokenize = 'unicode61 remove_diacritics 2');
CREATE TABLE info (chave TEXT PRIMARY KEY, valor TEXT);
"""


def db_path(slug):
    return caminho(slug) / ".memoria.db"


def _entradas_para_indice(slug):
    """Arquivos de que o índice depende (para saber se está velho)."""
    base = caminho(slug)
    arqs = [base / "projeto.md", base / "fatos.jsonl", base / "memoria.md"]
    for c in casos(slug):
        arqs += [c / "case.md", c / "ledger.jsonl"] + list(c.glob("*.md"))
    return [a for a in arqs if a.exists()]


def velho(slug):
    db = db_path(slug)
    if not db.exists():
        return True
    t = db.stat().st_mtime
    return any(a.stat().st_mtime > t for a in _entradas_para_indice(slug)) or \
        len(casos(slug)) != _contar_casos(db)


def _contar_casos(db):
    try:
        with sqlite3.connect(db) as con:
            return con.execute("SELECT count(*) FROM casos").fetchone()[0]
    except sqlite3.Error:
        return -1


class _Construtor:
    def __init__(self, con):
        self.con = con
        self.ids = {}

    def no(self, tipo, valor, papel=None, ts=None):
        chave = (tipo, valor)
        if chave not in self.ids:
            cur = self.con.execute("INSERT INTO nos(tipo, valor, papel, primeiro, ultimo) VALUES (?,?,?,?,?)",
                                   (tipo, valor, papel, ts, ts))
            self.ids[chave] = cur.lastrowid
        else:
            i = self.ids[chave]
            if ts:
                self.con.execute("UPDATE nos SET primeiro = min(coalesce(primeiro, ?), ?), "
                                 "ultimo = max(coalesce(ultimo, ?), ?) WHERE id = ?", (ts, ts, ts, ts, i))
            if papel:
                self.con.execute("UPDATE nos SET papel = coalesce(papel, ?) WHERE id = ?", (papel, i))
        return self.ids[chave]

    def aresta(self, de, para, rel, **kw):
        if de == para:
            return
        self.con.execute("INSERT INTO arestas(de, para, rel, caso, registro, confianca, avaliacao, ts, origem) "
                         "VALUES (?,?,?,?,?,?,?,?,?)", (de, para, rel, kw.get("caso"), kw.get("registro"),
                                                        kw.get("confianca"), kw.get("avaliacao"), kw.get("ts"),
                                                        kw.get("origem")))

    def doc(self, texto, caso, ref, tipo, entidades=()):
        texto = (texto or "").strip()
        if texto:
            self.con.execute("INSERT INTO docs(texto, entidades, caso, ref, tipo) VALUES (?,?,?,?,?)",
                             (texto, " ".join(entidades), caso, ref, tipo))


def _par(x):
    return entidade(x)


def _secoes_md(texto):
    """[(titulo, corpo)] por cabeçalho ## ou ###; comentários HTML e marcadores de bloco removidos."""
    texto = re.sub(r"<!--.*?-->", "", texto, flags=re.S)
    partes = re.split(r"^(#{1,3} .+)$", texto, flags=re.M)
    out, titulo = [], "início"
    for p in partes:
        if re.match(r"^#{1,3} ", p):
            titulo = p.lstrip("#").strip()
        elif p.strip():
            out.append((titulo, p.strip()[:6000]))
    return out


def _indexar_caso(b, caso_dir):
    from .comandos.entre_casos import entradas_caso
    from .relatorio import _fases
    cid = caso_dir.name
    m, corpo = ler_md(caso_dir / "case.md")
    led = Ledger(caso_dir)
    tem_ledger = led.existe()
    prox = secao(corpo, "Próximo passo").splitlines()
    b.con.execute("INSERT OR REPLACE INTO casos VALUES (?,?,?,?,?,?,?,?,?)",
                  (cid, m.get("titulo"), m.get("status"), m.get("tlp"), m.get("tipo"), m.get("aberto"),
                   m.get("atualizado"), int(tem_ledger), prox[0] if prox and not placeholder(prox[0]) else None))
    no_caso = b.no("caso", cid, ts=m.get("aberto"))
    # entidades do caso (ledger ou extração conservadora do legado) → aparece-em
    por_registro = defaultdict(set)
    for e in entradas_caso(caso_dir):
        ts = e.get("data") or m.get("aberto")
        n = b.no(e["tipo"], e["valor_normalizado"], e.get("papel_entidade"), ts)
        b.aresta(n, no_caso, "aparece-em", caso=cid, registro=e.get("registro"), confianca=e.get("confianca"),
                 avaliacao=e.get("avaliacao"), ts=ts, origem=e.get("origem"))
        if e.get("origem") == "ledger":
            por_registro[e["registro"]].add(n)
    for nos in por_registro.values():
        if 1 < len(nos) <= MAX_CO:
            for a, c in itertools.combinations(sorted(nos), 2):
                b.aresta(a, c, "co-ocorre", caso=cid)
    # texto do case.md e dos relatórios escritos (vale para o legado também)
    for titulo, txt in _secoes_md(corpo):
        if not placeholder(txt):
            b.doc(txt, cid, f"case.md#{titulo}", "caso")
    for f in sorted(caso_dir.glob("*.md")):
        if f.name in VISTAS_GERADAS or f.name == "case.md":
            continue
        for titulo, txt in _secoes_md(f.read_text(encoding="utf-8", errors="ignore")):
            b.doc(txt, cid, f"{f.name}#{titulo}", "relatorio")
    if not tem_ledger:
        return
    for r in led.estado(led.ler()).values():
        t, rid, ts = r["tipo"], r["id"], str(r.get("ts", ""))[:10] or None
        ents = []
        if t == "afirmacao":
            rel = r.get("relacao") or {}
            de, para = _par(rel.get("de")), _par(rel.get("para"))
            if de and para and rel.get("rel"):
                b.aresta(b.no(*de, ts=ts), b.no(*para, ts=ts), rel["rel"], caso=cid, registro=rid,
                         confianca=r.get("confianca"), avaliacao=r.get("avaliacao"), ts=ts, origem="ledger")
            for f in _fases(r):
                tec = str(f.get("tecnica") or "").upper()
                if re.match(r"^T\d{4}(\.\d{3})?$", tec):
                    n_tec = b.no("tecnica", tec, ts=ts)
                    b.aresta(n_tec, no_caso, "observada-em", caso=cid, registro=rid, confianca=r.get("confianca"),
                             ts=ts, origem="ledger")
                    alvo = _par(r.get("no"))
                    if alvo:
                        b.aresta(b.no(*alvo, ts=ts), n_tec, "usa", caso=cid, registro=rid, ts=ts, origem="ledger")
            ents = [f"{x[0]}:{x[1]}" for x in (_par(r.get("no")), de, para) if x]
            b.doc(r.get("texto"), cid, rid, "afirmacao", ents)
        elif t == "hipotese":
            b.doc(f"{r.get('texto', '')} Prediz: {r.get('prediz', '')} Refuta-se: {r.get('refuta_se', '')}",
                  cid, rid, "hipotese")
        elif t == "lacuna":
            b.doc(f"{r.get('texto', '')} Fecharia: {r.get('dados_que_fechariam', '')}", cid, rid, "lacuna")
        elif t == "decisao":
            b.doc(r.get("texto"), cid, rid, "decisao")
        elif t == "linha":
            b.doc(f"{r.get('titulo', '')}. {r.get('finalidade', '')}", cid, rid, "linha")
        elif t == "passo":
            b.doc(r.get("proposito"), cid, rid, "passo")
        elif t == "resultado":
            b.doc(str(r.get("observacao") or ""), cid, rid, "resultado")
        elif t == "evidencia":
            b.doc(f"{r.get('fonte', '')}: {r.get('consulta', '')} {r.get('resumo', '')}", cid, rid, "evidencia")


def indexar(slug):
    """Reconstrói o .memoria.db do zero (arquivo temporário + rename atômico). Devolve contagens."""
    base = exigir(slug)
    tmp = base / ".memoria.db.tmp"
    if tmp.exists():
        tmp.unlink()
    con = sqlite3.connect(tmp)
    con.executescript(ESQUEMA)
    b = _Construtor(con)
    for c in casos(slug):
        _indexar_caso(b, c)
    for f in fatos_vigentes(slug):
        ts = str(f.get("ts", ""))[:10]
        nos = []
        for e in f.get("entidades", []) or []:
            par = _par(e)
            if par:
                nos.append(b.no(*par, ts=ts))
        rel = f.get("relacao") or {}
        de, para = _par(rel.get("de")), _par(rel.get("para"))
        if de and para:
            b.aresta(b.no(*de, ts=ts), b.no(*para, ts=ts), rel.get("rel", "relacionado"), registro=f["id"],
                     confianca=f.get("confianca"), ts=ts, origem="fato")
        for a, c in itertools.combinations(sorted(set(nos)), 2):
            b.aresta(a, c, "co-ocorre", registro=f["id"], confianca=f.get("confianca"), ts=ts, origem="fato")
        b.doc(f["texto"], "projeto", f["id"], f["tipo"], f.get("entidades", []))
    _, corpo = ler_md(base / "projeto.md")
    for titulo, txt in _secoes_md(corpo):
        if not placeholder(txt):
            b.doc(txt, "projeto", f"projeto.md#{titulo}", "projeto")
    mem = base / "memoria.md"
    if mem.exists():
        from .relatorio import segmentos, corpo as corpo_seg
        for s in segmentos(mem.read_text(encoding="utf-8")):
            if s["tipo"] == "escrever" and not _vazio(corpo_seg(s)):
                b.doc(corpo_seg(s), "projeto", f"memoria.md#{s['nome']}", "memoria")
    con.execute("INSERT INTO info VALUES ('gerado_em', ?)", (agora(),))
    con.commit()
    n = {k: con.execute(f"SELECT count(*) FROM {k}").fetchone()[0] for k in ("nos", "arestas", "docs", "casos")}
    con.close()
    os.replace(tmp, db_path(slug))
    db_path(slug).chmod(0o600)
    return n


def conectar(slug):
    """Conexão com o índice; reconstrói antes se algum arquivo de origem mudou."""
    if velho(slug):
        indexar(slug)
    con = sqlite3.connect(db_path(slug))
    con.row_factory = sqlite3.Row
    return con


def _vazio(texto):
    t = (texto or "").strip()
    return not t or (t.startswith("_") and t.endswith("_"))


# ---------- consultas ----------
def _fts_consulta(texto):
    """Termos viram tokens entre aspas com prefixo (kit acha kits), sem operadores do FTS5 vindos do usuário, unidos
    por OR; o bm25 põe primeiro o trecho que casa mais termos."""
    termos = re.findall(r"[\w.@:/-]+", texto or "", flags=re.U)
    return " OR ".join('"' + t.replace('"', "") + '"*' for t in termos if len(t) > 1)


def buscar(slug, texto, limite=15):
    q = _fts_consulta(texto)
    if not q:
        return []
    with conectar(slug) as con:
        rows = con.execute("SELECT caso, ref, tipo, snippet(docs, 0, '«', '»', ' … ', 18) AS trecho, "
                           "bm25(docs) AS score FROM docs WHERE docs MATCH ? ORDER BY score LIMIT ?",
                           (q, limite)).fetchall()
    return [dict(r) for r in rows]


def grafo(slug, entidade=None, saltos=1, limite=200):
    """Vizinhança de uma entidade (ou o grafo todo, limitado). Devolve {nos: [...], arestas: [...]}."""
    with conectar(slug) as con:
        if entidade:
            par = _par(entidade) or tuple(entidade.split(":", 1))
            raiz = con.execute("SELECT id FROM nos WHERE tipo = ? AND valor = ?", par).fetchone()
            if not raiz:
                return {"nos": [], "arestas": [], "raiz": None}
            ids = [r[0] for r in con.execute(
                """WITH RECURSIVE viz(id, d) AS (
                     SELECT ?, 0
                     UNION
                     SELECT CASE WHEN a.de = viz.id THEN a.para ELSE a.de END, viz.d + 1
                     FROM arestas a JOIN viz ON a.de = viz.id OR a.para = viz.id
                     WHERE viz.d < ?)
                   SELECT id FROM viz GROUP BY id ORDER BY min(d) LIMIT ?""",
                (raiz[0], max(0, int(saltos)), limite))]
        else:
            ids = [r[0] for r in con.execute(
                "SELECT n.id FROM nos n LEFT JOIN arestas a ON a.de = n.id OR a.para = n.id "
                "GROUP BY n.id ORDER BY count(a.rowid) DESC LIMIT ?", (limite,))]
            raiz = None
        marca = ",".join("?" * len(ids)) or "NULL"
        nos = [dict(r) for r in con.execute(f"SELECT * FROM nos WHERE id IN ({marca})", ids)]
        arestas = [dict(r) for r in con.execute(
            f"SELECT de, para, rel, group_concat(DISTINCT caso) AS casos, group_concat(DISTINCT registro) AS registros, "
            f"max(confianca) AS confianca, count(*) AS peso FROM arestas WHERE de IN ({marca}) AND para IN ({marca}) "
            f"GROUP BY de, para, rel", ids + ids)]
    return {"nos": nos, "arestas": arestas, "raiz": raiz[0] if raiz else None}


def entidades_chave(slug, limite=15):
    """Entidades que aparecem em mais casos (as recorrentes primeiro), sem os nós de caso."""
    with conectar(slug) as con:
        rows = con.execute(
            "SELECT n.tipo, n.valor, n.papel, n.primeiro, n.ultimo, count(DISTINCT a.caso) AS casos, "
            "group_concat(DISTINCT a.avaliacao) AS avaliacoes, group_concat(DISTINCT a.caso) AS lista "
            "FROM nos n JOIN arestas a ON a.de = n.id AND a.rel = 'aparece-em' "
            "WHERE n.tipo NOT IN ('caso') GROUP BY n.id ORDER BY casos DESC, n.ultimo DESC LIMIT ?",
            (limite,)).fetchall()
    return [dict(r) for r in rows]


def conflitos(slug):
    """Entidade avaliada como maliciosa/suspeita num caso e benigna em outro: precisa de reconciliação."""
    ruins, boas = {"maliciosa", "maliciosa-confirmada", "suspeita"}, {"benigna", "benigna-confirmada", "falso-positivo"}
    out = []
    with conectar(slug) as con:
        for r in con.execute("SELECT n.tipo, n.valor, a.caso, a.registro, a.avaliacao FROM nos n JOIN arestas a "
                             "ON a.de = n.id WHERE a.rel = 'aparece-em' AND a.avaliacao IS NOT NULL"):
            out.append(dict(r))
    por = defaultdict(list)
    for r in out:
        por[(r["tipo"], r["valor"])].append(r)
    res = []
    for (t, v), rs in sorted(por.items()):
        avs = {forma_estado(r["avaliacao"])[0] for r in rs}
        if avs & ruins and avs & boas:
            res.append({"entidade": f"{t}:{v}", "ocorrencias": [f"{r['caso']}/{r['registro']} {r['avaliacao']}"
                                                                for r in rs]})
    return res


# ---------- memória destilada ----------
ESCREVER_MEMORIA = {
    "contexto": ("## Contexto do projeto", "_Por que o projeto existe, o que já se concluiu e o que ainda está em "
                 "aberto, em prosa, citando caso/ID. Reescreva a cada sessão que mudar o entendimento._"),
    "licoes": ("## Lições e armadilhas", "_O que funcionou, o que não funcionou e o que evitar na próxima análise "
               "(fonte que falhou, falso positivo recorrente, pivô improdutivo)._"),
}


def _bloco_casos(slug):
    linhas = ["## Casos do projeto", "", "| Caso | Status | TLP | Atualizado | Próximo passo |", "|---|---|---|---|---|"]
    for c in casos(slug):
        m, corpo = ler_md(c / "case.md")
        prox = secao(corpo, "Próximo passo").splitlines()
        prox = prox[0] if prox and not placeholder(prox[0]) else "—"
        linhas.append(f"| {c.name} | {m.get('status', '')} | {m.get('tlp', '').upper()} | {m.get('atualizado', '')} | "
                      f"{prox.replace('|', '/')} |")
    if len(linhas) == 4:
        linhas.append("| _nenhum caso ainda_ | | | | |")
    return "\n".join(linhas)


def _bloco_entidades(slug):
    ents = entidades_chave(slug)
    if not ents:
        return "## Entidades-chave\n\n_Nenhuma entidade indexada ainda._"
    linhas = ["## Entidades-chave", "", "Recorrentes primeiro; `casos` é em quantos casos do projeto a entidade aparece.",
              "", "| Entidade | Papel | Casos | Avaliações | Visto |", "|---|---|---|---|---|"]
    for e in ents:
        visto = e["primeiro"] if e["primeiro"] == e["ultimo"] else f"{e['primeiro']} → {e['ultimo']}"
        linhas.append(f"| `{e['tipo']}:{e['valor']}` | {e['papel'] or '—'} | {e['casos']} | {e['avaliacoes'] or '—'} | "
                      f"{visto or '—'} |")
    return "\n".join(linhas)


def _bloco_fatos(slug):
    fs = fatos_vigentes(slug)
    if not fs:
        return ("## Fatos e decisões\n\n_Nenhum fato registrado. Grave com `cases.py projeto lembrar <projeto> "
                "--texto ...`._")
    rot = {"confirmado": "Confirmado", "provavel": "Provável", "nao-verificado": "Não verificado"}
    linhas = ["## Fatos e decisões", ""]
    for f in fs:
        extra = f" — origem {f['origem']}" if f.get("origem") else ""
        exp = " ⚠ expirado" if f.get("expirado") else ""
        linhas.append(f"- **{f['id']}** [{f['tipo']}; {rot.get(f.get('confianca'), f.get('confianca'))}]{exp} "
                      f"{f['texto']}{extra}")
    return "\n".join(linhas)


def _bloco_abertos(slug):
    linhas = ["## Hipóteses e lacunas em aberto", ""]
    for c in casos(slug):
        led = Ledger(c)
        if not led.existe():
            continue
        for r in led.estado(led.ler()).values():
            if r["tipo"] == "hipotese" and forma_estado(r.get("status", "aberta"))[0] in ("aberta", "em-teste"):
                linhas.append(f"- {c.name}/{r['id']} hipótese: {r.get('texto', '')}")
            elif r["tipo"] == "lacuna" and not r.get("fechada"):
                linhas.append(f"- {c.name}/{r['id']} lacuna {r.get('classe', '')}: {r.get('texto', '')}")
    for k in conflitos(slug):
        linhas.append(f"- ⚠ conflito de avaliação em `{k['entidade']}`: {'; '.join(k['ocorrencias'])}")
    if len(linhas) == 2:
        linhas.append("_Nada em aberto nos ledgers do projeto._")
    return "\n".join(linhas)


def consolidar(slug):
    """Reindexa e regenera os blocos `gerado:` de memoria.md, preservando os blocos `escrever:`."""
    from .relatorio import bloco_escrever, bloco_gerado, blocos_escritos
    base = exigir(slug)
    n = indexar(slug)
    m = meta(slug)
    tlps = [m.get("tlp")] + [ler_md(c / "case.md")[0].get("tlp") for c in casos(slug)]
    tlp = tlp_max(*tlps)
    mem = base / "memoria.md"
    escritos = blocos_escritos(mem.read_text(encoding="utf-8")) if mem.exists() else {}
    head = f"{n['casos']}c-{n['nos']}n-{n['arestas']}a"
    partes = [f"# Memória do projeto — {m.get('titulo', slug)}", "",
              f"**Projeto:** `{slug}` · **TLP:{tlp.upper()}** · **Consolidado em:** {date.today().isoformat()} · "
              f"**Índice:** {n['casos']} casos, {n['nos']} entidades, {n['arestas']} relações, {n['docs']} trechos",
              "", "Leia antes de qualquer análise do projeto. Os blocos `gerado:` vêm de `cases.py projeto "
              "consolidar`; os blocos `escrever:` são do analista e da IA e nunca são sobrescritos.", ""]
    for nome in ("contexto",):
        titulo, guia = ESCREVER_MEMORIA[nome]
        partes += [titulo, "", bloco_escrever(nome, escritos.get(nome, guia)), ""]
    for nome, fn in (("casos", _bloco_casos), ("entidades", _bloco_entidades), ("fatos", _bloco_fatos),
                     ("abertos", _bloco_abertos)):
        partes += [bloco_gerado(nome, fn(slug), head), ""]
    titulo, guia = ESCREVER_MEMORIA["licoes"]
    partes += [titulo, "", bloco_escrever("licoes", escritos.get("licoes", guia)), ""]
    mem.write_text("\n".join(partes).rstrip() + "\n", encoding="utf-8")
    os.utime(db_path(slug))  # os blocos escrever (os únicos indexados de memoria.md) não mudaram: o índice segue atual
    return n


def contexto(slug, max_fatos=30):
    """Texto que a IA lê antes de analisar no projeto: projeto.md (estado), memoria.md e alertas."""
    base = exigir(slug)
    if velho(slug) or not (base / "memoria.md").exists():
        consolidar(slug)
    m, corpo = ler_md(base / "projeto.md")
    out = [f"# Projeto {slug}: {m.get('titulo', '')}",
           f"TLP:{m.get('tlp', '').upper()} · status {m.get('status', '')} · base de autorização: "
           f"{m.get('base_autorizacao', '')}", ""]
    for t in ("Objetivo", "Escopo", "Estado atual", "Próximo passo", "Bloqueios e lacunas"):
        s = secao(corpo, t)
        if s and not placeholder(s):
            out += [f"## {t}", s, ""]
    mem = re.sub(r"<!--.*?-->\n?", "", (base / "memoria.md").read_text(encoding="utf-8"), flags=re.S)
    out.append(mem.split("\n", 1)[1] if mem.startswith("# ") else mem)
    out += ["", "Antes de enriquecer um indicador: `cases.py projeto buscar " + slug + " \"<valor>\"` e "
            "`cases.py projeto grafo " + slug + " --entidade tipo:valor`. Ao concluir algo que vale para o projeto: "
            "`cases.py projeto lembrar " + slug + " --texto ... --origem <caso>/<ID>`."]
    return "\n".join(out).rstrip() + "\n"


def status_linhas():
    linhas = []
    for slug in listar():
        m, corpo = ler_md(caminho(slug) / "projeto.md")
        if m.get("status") not in ABERTOS:
            continue
        prox = secao(corpo, "Próximo passo").splitlines()
        prox = prox[0] if prox and not placeholder(prox[0]) else "(sem próximo passo)"
        linhas.append(f"- projeto {slug} [{len(casos(slug))} casos] → {prox}")
    return linhas


def mermaid(g, max_nos=60):
    ids = {n["id"]: f"n{n['id']}" for n in g["nos"][:max_nos]}
    out = ["graph LR"]
    for n in g["nos"][:max_nos]:
        rot = f"{n['tipo']}: {n['valor']}".replace('"', "'")
        forma = ('(["', '"])') if n["tipo"] == "caso" else ('["', '"]')
        out.append(f"  {ids[n['id']]}{forma[0]}{rot[:60]}{forma[1]}")
    for a in g["arestas"]:
        if a["de"] in ids and a["para"] in ids:
            out.append(f"  {ids[a['de']]} -- {a['rel']} --> {ids[a['para']]}")
    return "\n".join(out)


def resumo_casos_por_status(slug):
    return Counter(ler_md(c / "case.md")[0].get("status", "?") for c in casos(slug))
