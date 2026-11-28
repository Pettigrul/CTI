"""Catálogo de chaves de correlação (`knowledge/curado/chaves.yaml`): carga, validação e extração de valores."""
import itertools
from pathlib import Path

from .. import curado, miniyaml, vocab
from ..evento import CAMPOS, SENTINELAS, TIPOS_ENTIDADE, caminho
from .base import TIPOS_HOST, basename, host_de, id_no, limpar, valor_no

ESTADOS = ("ativa", "candidata")
ESCOPOS = ("host", "global")
VALIDADES = ("de_antes_de_para", "janela", "janela_simetrica", "mesmo_registro")
TIPOS_NODO = set(TIPOS_ENTIDADE) | {"evento"}
OBRIGATORIOS = ("id", "estado", "rel", "base", "escopo", "validade", "de", "para")


def carregar(arquivo=None):
    """Lista de chaves. Sem `arquivo`, o catálogo curado do harness."""
    dados = miniyaml.load(str(arquivo)) if arquivo else curado("chaves.yaml")
    return list((dados or {}).get("chaves") or [])


def _token_ok(t):
    return isinstance(t, str) and (t.startswith("nativo:") or t in CAMPOS)


def validar(chaves):
    """Erros de forma do catálogo (lista vazia = válido)."""
    erros, ids = [], set()
    rels = set(vocab("ledger.relacoes_causais") or []) | set(vocab("ledger.relacoes_nao_causais") or [])
    bases = set(vocab("eixos.base") or [])
    causais = set(vocab("ledger.relacoes_causais") or [])
    for c in chaves:
        cid = c.get("id", "?")
        for campo in OBRIGATORIOS:
            if c.get(campo) in (None, "", {}):
                erros.append(f"{cid}: falta {campo}")
        if cid in ids:
            erros.append(f"{cid}: id duplicado")
        ids.add(cid)
        if c.get("estado") not in ESTADOS:
            erros.append(f"{cid}: estado {c.get('estado')!r} fora de {ESTADOS}")
        if c.get("rel") not in rels:
            erros.append(f"{cid}: rel {c.get('rel')!r} fora do vocabulário")
        if c.get("base") not in bases:
            erros.append(f"{cid}: base {c.get('base')!r} fora do vocabulário")
        if c.get("estado") == "ativa" and c.get("rel") in causais and c.get("base") != "relacao-comprovada":
            erros.append(f"{cid}: rel causal {c['rel']} ativa exige base relacao-comprovada (R-G1)")
        if c.get("escopo") not in ESCOPOS:
            erros.append(f"{cid}: escopo {c.get('escopo')!r} fora de {ESCOPOS}")
        if c.get("validade") not in VALIDADES:
            erros.append(f"{cid}: validade {c.get('validade')!r} fora de {VALIDADES}")
        if c.get("validade") in ("janela", "janela_simetrica") and not isinstance(c.get("janela_s"), (int, float)):
            erros.append(f"{cid}: validade {c['validade']} exige janela_s")
        for lado in ("de", "para"):
            s = c.get(lado) or {}
            if not isinstance(s.get("filtro"), dict):
                erros.append(f"{cid}.{lado}: falta filtro")
            toks = s.get("campo") or []
            if not toks or not all(_token_ok(t) for t in toks):
                erros.append(f"{cid}.{lado}.campo: tokens fora de CAMPOS ou sem 'nativo:' ({toks})")
            nodo = s.get("nodo") or {}
            if nodo.get("tipo") not in TIPOS_NODO:
                erros.append(f"{cid}.{lado}.nodo: tipo {nodo.get('tipo')!r} fora de {sorted(TIPOS_NODO)}")
            if nodo.get("tipo") != "evento" and nodo.get("tipo") != "host" and not _token_ok(nodo.get("campo")):
                erros.append(f"{cid}.{lado}.nodo.campo: {nodo.get('campo')!r}")
    return erros


def ler_token(ev, token):
    """Valor bruto de um token (campo normalizado ou `nativo:a|b`); pode ser lista."""
    if token.startswith("nativo:"):
        for path in token[len("nativo:"):].split("|"):
            v = caminho(ev.get("nativo") or {}, path)
            if v not in (None, "", [], {}):
                return v
        return None
    return (ev.get("campos") or {}).get(token)


def _norm(v, numerico):
    s = str(v).strip()
    if numerico:
        try:
            return str(int(s, 16) if s.lower().startswith("0x") else int(s))
        except ValueError:
            return None
    s = s.lower()
    return None if s in SENTINELAS else s


def valores(ev, lado):
    """Tuplas de valor da chave no evento (produto cartesiano dos tokens multivalorados); [] se faltar parte."""
    numericos = set(lado.get("numerico") or [])
    partes = []
    for tok in lado.get("campo") or []:
        bruto = ler_token(ev, tok)
        if bruto in (None, "", [], {}):
            return []
        lista = bruto if isinstance(bruto, list) else [bruto]
        norm = [_norm(x, tok in numericos) for x in lista]
        norm = [x for x in norm if x not in (None, "")]
        if not norm:
            return [None]  # presente, mas só sentinela
        partes.append(sorted(set(norm)))
    return [tuple(p) for p in itertools.product(*partes)] if partes else []


def sentinela(valor, chave):
    sent = {str(s).lower() for s in (chave.get("sentinelas") or [])}
    return any(str(x).lower() in sent for x in valor)


def nodo(ev, spec):
    """Nó do lado da chave: dict com id, tipo, valor, host, rotulo, ou None se faltar o campo."""
    tipo = spec.get("tipo")
    host = host_de(ev)
    if tipo == "evento":
        c = ev.get("campos") or {}
        rot = ev.get("acao") or ev.get("classe")
        extra = c.get("alerta.nome") or c.get("url") or c.get("usuario.alvo") or c.get("processo.nome")
        return {"id": f"evento:{ev['ev_ref']}", "tipo": "evento", "valor": ev["ev_ref"], "host": host,
                "rotulo": limpar(f"{rot} {extra}" if extra else rot, 60), "classe_evento": ev.get("classe"),
                "acao": ev.get("acao")}
    bruto = host if tipo == "host" else ler_token(ev, spec.get("campo") or "")
    if isinstance(bruto, list):
        bruto = bruto[0] if bruto else None
    val = valor_no(tipo, bruto)
    if val is None:
        return None
    rotulo = None
    if spec.get("rotulo"):
        rotulo = basename(ler_token(ev, spec["rotulo"]))
    elif tipo == "processo":
        rotulo = (ev.get("campos") or {}).get("processo.nome")
    elif tipo == "arquivo":
        rotulo = basename(bruto)
    return {"id": id_no(tipo, val, host), "tipo": tipo, "valor": val,
            "host": val if tipo == "host" else host if tipo in TIPOS_HOST else None,
            "rotulo": limpar(rotulo or val, 60)}


def caminho_catalogo():
    from .. import knowledge_dir
    return Path(knowledge_dir()) / "curado" / "chaves.yaml"
