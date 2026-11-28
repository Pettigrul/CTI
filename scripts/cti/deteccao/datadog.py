"""Tradução para a busca de logs do Datadog e para o payload de regra de detecção (sempre `isEnabled: false`), com
lint estrutural offline (parte do gate G4).

O lint é VERIFICAÇÃO ESTRUTURAL PRÓPRIA (balanceamento, operadores, termos `atributo:valor`, escape de valores,
campos obrigatórios do payload e valores permitidos de janela), não a validação da API do Datadog, que exige
`security_monitoring_rules_write` e por isso nunca é chamada (ADR 0004).
"""
import json
import re

from .campos import DD_RX
from .regra import CHAVES_TOPO

NATUREZA = "estrutural-offline: lint próprio do detctl, não a API de validação do Datadog"
ESPECIAIS = set('+-=&|><!(){}[]^"~*?:\\/ ')
JANELAS = (0, 60, 300, 600, 900, 1800, 3600, 7200)
KEEP_ALIVE = (0, 60, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400)
STATUS_CASO = {"informativo": "info", "baixo": "low", "medio": "medium", "alto": "high", "critico": "critical"}
OPS_CASO = {">=": ">=", "<=": "<=", "==": "==", ">": ">", "<": "<"}


class ErroTraducao(ValueError):
    pass


def escapar(valor):
    return "".join("\\" + c if c in ESPECIAIS else c for c in str(valor))


def _junta(termos, op):
    termos = [t for t in termos if t]
    if not termos:
        return ""
    if len(termos) == 1:
        return termos[0]
    return "(" + f" {op} ".join(termos) + ")"


def _restricao(restr):
    termos = []
    for attr, valor in restr.items():
        vals = valor if isinstance(valor, list) else [valor]
        termos.append(_junta([f"{attr}:{escapar(v)}" for v in vals], "OR"))
    return termos


def _termo(tr, campo, op, todos, valores):
    if campo in CHAVES_TOPO:
        alts = []
        for v in valores:
            r = tr.restricoes(campo, v, "datadog")
            if r is None:
                raise ErroTraducao(f"{campo}={v!r}: sem tradução para Datadog")
            alts.append(_junta(_restricao(r), "AND"))
        return _junta(alts, "OR")
    d = tr.datadog(campo)
    if not d:
        raise ErroTraducao(f"{campo}: sem atributo Datadog")
    a = d["atributo"]
    base = d.get("transforma") == "basename"
    numero = tr.tipo(campo) == "numero"

    def um(x):
        if op == "exists":
            return f"{a}:*" if x else f"-{a}:*"
        if op in ("gte", "lte"):
            return f"{a}:{'>=' if op == 'gte' else '<='}{x}"
        if op == "re":
            raise ErroTraducao(f"{campo}|re: a busca de logs do Datadog não tem regex; use contains/startswith/"
                               "endswith ou restrinja `alvos` a [yaral]")
        v = escapar(x)
        if op == "eq":
            if numero and not isinstance(x, str):
                return f"{a}:{x}"
            return f"({a}:{v} OR {a}:*\\\\{v} OR {a}:*\\/{v})" if base else f"{a}:{v}"
        if op == "contains":
            return f"{a}:*{v}*"
        if op == "startswith":
            return f"{a}:*\\\\{v}*" if base else f"{a}:{v}*"
        if op == "endswith":
            return f"{a}:*{v}"
        raise ErroTraducao(f"operador {op}")

    return _junta([um(x) for x in valores], "AND" if todos else "OR")


def _selecao(tr, alternativas):
    return _junta([_junta([_termo(tr, *pr) for pr in alt], "AND") for alt in alternativas], "OR")


def _expr(ast, sels):
    t = ast[0]
    if t == "sel":
        return sels[ast[1]]
    if t == "not":
        dentro = _expr(ast[1], sels)
        return f"-{dentro}" if dentro.startswith("(") else f"-({dentro})"
    return _junta([_expr(f, sels) for f in ast[1]], t.upper())


def janela_datadog(segundos):
    for j in JANELAS:
        if j >= segundos:
            return j
    return None


def traduzir(regra, compilada, tr, logica_sha):
    """Devolve (consulta, payload_regra)."""
    partes = []
    ls = regra.get("logsource") or {}
    if ls.get("fonte"):
        r = tr.restricoes("fonte", ls["fonte"], "datadog")
        if r:
            partes += _restricao(r)
    if ls.get("acao"):
        r = tr.restricoes("acao", ls["acao"], "datadog")
        if r is None:
            raise ErroTraducao(f"logsource.acao={ls['acao']!r} sem tradução para Datadog")
        partes += _restricao(r)
    elif ls.get("classe"):
        r = tr.restricoes("classe", ls["classe"], "datadog")
        if r:
            partes += _restricao(r)
    sels = {n: _selecao(tr, alts) for n, alts in compilada["selecoes"].items()}
    ast = compilada["ast"]
    partes += [_expr(f, sels) for f in ast[1]] if ast[0] == "and" else [_expr(ast, sels)]
    consulta = " AND ".join(p for p in partes if p)
    agg = compilada.get("agregacao")
    q = {"name": "a", "query": consulta, "aggregation": "count", "groupByFields": [], "distinctFields": []}
    cond = "a > 0"
    janela = 0
    if agg:
        for c in agg["por"]:
            d = tr.datadog(c)
            if not d:
                raise ErroTraducao(f"{c}: sem atributo Datadog para agrupar")
            q["groupByFields"].append(d["atributo"])
        if agg["campo"]:
            d = tr.datadog(agg["campo"])
            if not d:
                raise ErroTraducao(f"{agg['campo']}: sem atributo Datadog")
            q["aggregation"] = "cardinality"
            q["distinctFields"] = [d["atributo"]]
        cond = f"a {OPS_CASO[agg['operador']]} {agg['limiar']}"
        janela = janela_datadog(agg["janela_s"])
        if janela is None:
            raise ErroTraducao(f"janela de {agg['janela']} acima do máximo do Datadog (7200 s)")
    attack = regra.get("attack") or {}
    taticas = attack.get("tatica") if isinstance(attack.get("tatica"), list) else [attack.get("tatica")]
    origem = regra.get("origem") or {}
    refs = [r for k in ("afirmacoes", "evidencias") for r in (origem.get(k) or [])]
    payload = {
        "name": f"[{regra.get('id')}] {regra.get('titulo')}",
        "type": "log_detection",
        "isEnabled": False,
        "message": (f"{regra.get('titulo')}\n\nGerado pelo detctl a partir de {regra.get('id')} "
                    f"(caso {origem.get('caso') or '-'}; origem {', '.join(refs) or '-'}; autor {regra.get('autor')}; "
                    f"lógica {logica_sha[:16]}). Forma desabilitada: o harness nunca publica."),
        "tags": sorted({f"det:{regra.get('id')}", "source:detctl", f"severity:{regra.get('nivel')}"}
                       | {f"technique:{t}" for t in attack.get("tecnicas") or []}
                       | {f"tactic:{t}" for t in taticas if t}),
        "queries": [q],
        "cases": [{"name": regra.get("titulo"), "status": STATUS_CASO.get(regra.get("nivel"), "medium"),
                   "condition": cond, "notifications": []}],
        "options": {"evaluationWindow": janela, "keepAlive": 3600, "maxSignalDuration": 86400,
                    "detectionMethod": "threshold"},
    }
    return consulta, payload


# ---------------------------------------------------------------- lint
def _tokens(consulta):
    """Separa a consulta em tokens respeitando o escape com barra invertida."""
    toks, atual, i, prof = [], "", 0, 0
    erros = []
    while i < len(consulta):
        c = consulta[i]
        if c == "\\":
            if i + 1 >= len(consulta):
                erros.append("barra invertida no fim da consulta")
                break
            atual += consulta[i:i + 2]
            i += 2
            continue
        if c == '"':
            j = i + 1
            while j < len(consulta) and consulta[j] != '"':
                j += 2 if consulta[j] == "\\" else 1
            if j >= len(consulta):
                erros.append("aspas sem fechar")
                break
            atual += consulta[i:j + 1]
            i = j + 1
            continue
        if c in "()":
            if atual:
                toks.append(atual)
                atual = ""
            if c == "(" and toks and toks[-1] == "-":
                toks[-1] = "-("
            else:
                toks.append(c)
            prof += 1 if c == "(" else -1
            if prof < 0:
                erros.append("')' sem abertura")
                prof = 0
            i += 1
            continue
        if c == " ":
            if atual:
                toks.append(atual)
                atual = ""
            i += 1
            continue
        atual += c
        i += 1
    if atual:
        toks.append(atual)
    if prof > 0:
        erros.append("'(' sem fechar")
    return toks, erros


def lint_consulta(consulta):
    erros = []
    if not consulta.strip():
        return ["consulta vazia"]
    toks, erros = _tokens(consulta)
    anterior = None
    for t in toks:
        if t in ("AND", "OR"):
            if anterior in (None, "AND", "OR", "(", "-("):
                erros.append(f"operador {t} sem termo antes")
        elif t == ")":
            if anterior in ("AND", "OR", "(", "-("):
                erros.append("grupo vazio ou operador antes de ')'")
        elif t in ("(", "-("):
            pass
        else:
            termo = t[1:] if t.startswith("-") else t
            m = re.match(r"^((?:[^:\\]|\\.)+):(.+)$", termo)
            if not m:
                erros.append(f"termo sem 'atributo:valor': {t}")
            else:
                attr, valor = m.groups()
                if not DD_RX.match(attr):
                    erros.append(f"atributo malformado: {attr}")
                if re.search(r"(?<!\\)[\s:()\"]", re.sub(r"^[<>]=?", "", valor)):
                    erros.append(f"valor com caractere especial sem escape: {t}")
        anterior = t
    if anterior in ("AND", "OR", "(", "-("):
        erros.append(f"consulta termina em '{anterior}'")
    return erros


def lint(consulta, payload):
    """Devolve (erros, avisos)."""
    erros = [f"consulta: {e}" for e in lint_consulta(consulta)]
    avisos = []
    if not isinstance(payload, dict):
        return erros + ["payload da regra ausente"], avisos
    if payload.get("isEnabled") is not False:
        erros.append("N0: payload da regra deve ter isEnabled: false")
    if payload.get("type") != "log_detection":
        erros.append("payload.type deve ser log_detection")
    for k in ("name", "message", "queries", "cases", "options"):
        if not payload.get(k):
            erros.append(f"payload sem '{k}'")
    nomes = set()
    for q in payload.get("queries") or []:
        nomes.add(q.get("name"))
        if q.get("query") != consulta:
            erros.append("payload.queries[].query difere de nativo/datadog.txt")
        if q.get("aggregation") not in ("count", "cardinality"):
            erros.append(f"aggregation fora de count/cardinality: {q.get('aggregation')}")
        if q.get("aggregation") == "cardinality" and not q.get("distinctFields"):
            erros.append("cardinality exige distinctFields")
        for f in (q.get("groupByFields") or []) + (q.get("distinctFields") or []):
            if not DD_RX.match(f):
                erros.append(f"campo de agrupamento malformado: {f}")
    for c in payload.get("cases") or []:
        m = re.match(r"^([a-z])\s*(>=|<=|==|>|<)\s*\d+$", str(c.get("condition", "")))
        if not m or m.group(1) not in nomes:
            erros.append(f"case.condition malformada ou cita query inexistente: {c.get('condition')!r}")
        if c.get("status") not in STATUS_CASO.values():
            erros.append(f"case.status fora de {sorted(STATUS_CASO.values())}")
    op = payload.get("options") or {}
    if op.get("evaluationWindow") not in JANELAS:
        erros.append(f"evaluationWindow fora de {JANELAS}")
    if op.get("keepAlive") not in KEEP_ALIVE:
        erros.append(f"keepAlive fora de {KEEP_ALIVE}")
    if op.get("maxSignalDuration") not in KEEP_ALIVE:
        erros.append(f"maxSignalDuration fora de {KEEP_ALIVE}")
    return erros, avisos


def payload_json(payload):
    return json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
