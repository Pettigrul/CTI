"""Tradução para YARA-L 2.0 (regra do Google SecOps) e lint estrutural offline (parte do gate G4).

O lint é VERIFICAÇÃO ESTRUTURAL PRÓPRIA, não o compilador do SecOps (não há executor aberto de YARA-L): confere
balanceamento, seções meta/events/match/outcome/condition em ordem, variáveis declaradas e usadas, regex
compilável e sem construções que o RE2 recusa, nome sanitizado e config com enabled/alerting falsos.
A forma gerada é sempre desabilitada (N0) e nunca é enviada a lugar nenhum.
"""
import re

from .regra import CHAVES_TOPO

NATUREZA = "estrutural-offline: lint próprio do detctl, não o compilador do Google SecOps"
NOME_RX = re.compile(r"^[a-z][a-z0-9_]{0,254}$")
SEVERIDADE = {"informativo": "INFORMATIONAL", "baixo": "LOW", "medio": "MEDIUM", "alto": "HIGH", "critico": "CRITICAL"}
SECOES = ("meta", "events", "match", "outcome", "condition")
RE2_PROIBIDO = re.compile(r"\(\?[=!<]|\\[1-9]|\(\?P=")


class ErroTraducao(ValueError):
    pass


def nome_regra(det_dir_nome):
    n = re.sub(r"[^a-z0-9]+", "_", det_dir_nome.lower()).strip("_")
    return n if n[0].isalpha() else "r_" + n


def _esc_str(s):
    return str(s).replace("\\", "\\\\").replace('"', '\\"')


def _esc_re(s):
    out = re.sub(r"([\\.^$|?*+()\[\]{}])", r"\\\1", str(s))
    if "`" in out:
        raise ErroTraducao(f"valor com crase não cabe em regex YARA-L: {s!r}")
    return out


def _lit(x):
    if isinstance(x, bool):
        return "true" if x else "false"
    if isinstance(x, (int, float)):
        return str(x)
    return f'"{_esc_str(x)}"'


def _junta(termos, op):
    termos = [t for t in termos if t]
    if not termos:
        return ""
    if len(termos) == 1:
        return termos[0]
    return "(" + f" {op} ".join(termos) + ")"


def _restricao(restr):
    """{caminho: valor | [valores]} -> termos de igualdade exata (enums UDM)."""
    termos = []
    for caminho, valor in restr.items():
        vals = valor if isinstance(valor, list) else [valor]
        termos.append(_junta([f"$e.{caminho} = {_lit(v)}" for v in vals], "or"))
    return termos


def _termo(tr, campo, op, todos, valores):
    if campo in CHAVES_TOPO:
        if op != "eq":
            raise ErroTraducao(f"{campo}: só igualdade")
        alts = []
        for v in valores:
            r = tr.restricoes(campo, v, "yaral")
            if r is None:
                raise ErroTraducao(f"{campo}={v!r}: sem tradução para UDM")
            alts.append(_junta(_restricao(r), "and"))
        return _junta(alts, "or")
    u = tr.udm(campo)
    if not u:
        raise ErroTraducao(f"{campo}: sem caminho UDM")
    p = f"$e.{u['caminho']}"
    base = u.get("transforma") == "basename"
    numero = tr.tipo(campo) == "numero"
    sep = r"[\\/]"
    nsep = r"[^\\/]*"

    def um(x):
        if op == "exists":
            vazio = "0" if numero else '""'
            return f"{p} != {vazio}" if x else f"{p} = {vazio}"
        if op in ("gte", "lte"):
            return f"{p} {'>=' if op == 'gte' else '<='} {x}"
        if op == "eq":
            if numero and not isinstance(x, str):
                return f"{p} = {x}"
            if base:
                return f"re.regex({p}, `(^|{sep}){_esc_re(x)}$`) nocase"
            return f"{p} = {_lit(str(x))} nocase"
        if op == "contains":
            padrao = f"(^|{sep}){nsep}{_esc_re(x)}{nsep}$" if base else _esc_re(x)
            return f"re.regex({p}, `{padrao}`) nocase"
        if op == "startswith":
            padrao = f"(^|{sep}){_esc_re(x)}{nsep}$" if base else f"^{_esc_re(x)}"
            return f"re.regex({p}, `{padrao}`) nocase"
        if op == "endswith":
            return f"re.regex({p}, `{_esc_re(x)}$`) nocase"
        if op == "re":
            if base:
                raise ErroTraducao(f"{campo}|re: regex sobre basename não é traduzível")
            if "`" in str(x):
                raise ErroTraducao(f"{campo}|re: regex com crase")
            return f"re.regex({p}, `{x}`)"
        raise ErroTraducao(f"operador {op}")

    return _junta([um(x) for x in valores], "and" if todos else "or")


def _selecao(tr, alternativas):
    return _junta([_junta([_termo(tr, *pr) for pr in alt], "and") for alt in alternativas], "or")


def _expr(ast, sels):
    t = ast[0]
    if t == "sel":
        return sels[ast[1]]
    if t == "not":
        dentro = _expr(ast[1], sels)
        return f"not {dentro}" if dentro.startswith("(") else f"not ({dentro})"
    return _junta([_expr(f, sels) for f in ast[1]], t)


def traduzir(regra, compilada, tr, det_dir_nome, logica_sha):
    """Devolve (texto_yaral, config)."""
    attack = regra.get("attack") or {}
    taticas = attack.get("tatica") if isinstance(attack.get("tatica"), list) else [attack.get("tatica")]
    origem = regra.get("origem") or {}
    refs = [r for k in ("afirmacoes", "evidencias") for r in (origem.get(k) or [])]
    meta = [
        ("author", regra.get("autor")),
        ("description", regra.get("titulo")),
        ("det_id", regra.get("id")),
        ("caso", origem.get("caso") or ""),
        ("origem", ", ".join(refs)),
        ("mitre_attack_tactic", ", ".join(str(t) for t in taticas if t)),
        ("mitre_attack_technique", ", ".join(map(str, attack.get("tecnicas") or []))),
        ("severity", SEVERIDADE.get(regra.get("nivel"), "MEDIUM")),
        ("logica_sha256", logica_sha[:16]),
        ("gerado_por", "detctl (forma nativa desabilitada; o harness nunca publica)"),
    ]
    eventos = []
    ls = regra.get("logsource") or {}
    if ls.get("fonte"):
        r = tr.restricoes("fonte", ls["fonte"], "yaral")
        if r:
            eventos += _restricao(r)
    if ls.get("acao"):
        r = tr.restricoes("acao", ls["acao"], "yaral")
        if r is None:
            raise ErroTraducao(f"logsource.acao={ls['acao']!r} sem tradução para UDM")
        eventos += _restricao(r)
    elif ls.get("classe"):
        r = tr.restricoes("classe", ls["classe"], "yaral")
        if r:
            eventos += _restricao(r)
    sels = {n: _selecao(tr, alts) for n, alts in compilada["selecoes"].items()}
    ast = compilada["ast"]
    # cada linha de events entra em AND com as outras; grupos com `or` ficam entre parênteses
    eventos += [_expr(f, sels) for f in ast[1]] if ast[0] == "and" else [_expr(ast, sels)]
    agg = compilada.get("agregacao")
    match, condicao = [], "$e"
    if agg:
        vars_ = []
        for c in agg["por"] + ([agg["campo"]] if agg["campo"] else []):
            u = tr.udm(c)
            if not u:
                raise ErroTraducao(f"{c}: sem caminho UDM para agrupar")
            if u.get("transforma"):
                raise ErroTraducao(f"{c}: agrupar por campo com transformação ({u['transforma']}) não é traduzível")
            v = "$" + re.sub(r"[^a-z0-9_]", "_", c.lower())
            eventos.append(f"$e.{u['caminho']} = {v}")
            vars_.append(v)
        grupo = vars_[:len(agg["por"])]
        op = "=" if agg["operador"] == "==" else agg["operador"]
        match = [f"{', '.join(grupo)} over {agg['janela']}"]
        alvo = f"#{vars_[-1][1:]}" if agg["campo"] else "#e"
        condicao = f"{alvo} {op} {agg['limiar']}"
    linhas = [f"rule {nome_regra(det_dir_nome)} {{", "  meta:"]
    linhas += [f'    {k} = "{_esc_str(v)}"' for k, v in meta]
    linhas += ["", "  events:"] + [f"    {e}" for e in eventos]
    if match:
        linhas += ["", "  match:"] + [f"    {m}" for m in match]
    linhas += ["", "  condition:", f"    {condicao}", "}"]
    return "\n".join(linhas) + "\n", {"enabled": False, "alerting": False, "run_frequency": "LIVE"}


# ---------------------------------------------------------------- lint
def _varre(texto):
    """Confere aspas, crases e balanceamento. Devolve (erros, regexes, texto_sem_literais)."""
    erros, regexes, pilha, limpo = [], [], [], []
    pares = {")": "(", "]": "[", "}": "{"}
    i, n, linha = 0, len(texto), 1
    while i < n:
        c = texto[i]
        if c == "\n":
            linha += 1
        if c == '"':
            j = i + 1
            while j < n and texto[j] != '"':
                if texto[j] == "\\":
                    j += 1
                if j < n and texto[j] == "\n":
                    break
                j += 1
            if j >= n or texto[j] != '"':
                erros.append(f"linha {linha}: string sem fechar")
                return erros, regexes, "".join(limpo)
            limpo.append('""')
            i = j + 1
            continue
        if c == "`":
            j = texto.find("`", i + 1)
            if j < 0:
                erros.append(f"linha {linha}: regex com crase sem fechar")
                return erros, regexes, "".join(limpo)
            regexes.append((linha, texto[i + 1:j]))
            limpo.append("``")
            i = j + 1
            continue
        if c == "/" and texto[i:i + 2] == "//":
            j = texto.find("\n", i)
            i = n if j < 0 else j
            continue
        if c in "([{":
            pilha.append((c, linha))
        elif c in ")]}":
            if not pilha or pilha[-1][0] != pares[c]:
                erros.append(f"linha {linha}: '{c}' sem abertura correspondente")
            else:
                pilha.pop()
        limpo.append(c)
        i += 1
    for c, ln in pilha:
        erros.append(f"linha {ln}: '{c}' sem fechar")
    return erros, regexes, "".join(limpo)


def lint(texto, config=None):
    """Devolve (erros, avisos)."""
    erros, avisos = [], []
    e, regexes, limpo = _varre(texto)
    erros += e
    for ln, rx in regexes:
        if RE2_PROIBIDO.search(rx):
            erros.append(f"linha {ln}: regex usa construção que o RE2 não aceita (lookaround/backreference): {rx}")
        try:
            re.compile(rx)
        except re.error as ex:
            erros.append(f"linha {ln}: regex não compila: {rx} ({ex})")
    linhas = [l.rstrip() for l in limpo.splitlines()]
    cabecalho = next((l for l in linhas if l.strip()), "")
    m = re.match(r"^rule\s+(\S+)\s*\{$", cabecalho.strip())
    if not m:
        erros.append("cabeçalho deve ser 'rule <nome> {'")
    elif not NOME_RX.match(m.group(1)):
        erros.append(f"nome de regra fora de [a-z][a-z0-9_]*: {m.group(1)}")
    if not linhas or linhas[-1].strip() != "}":
        erros.append("a regra deve terminar com '}'")
    secoes, atual, corpo = [], None, {}
    for l in linhas[1:-1]:
        s = l.strip()
        mm = re.match(r"^([a-z]+):$", s)
        if mm and mm.group(1) in SECOES:
            atual = mm.group(1)
            secoes.append(atual)
            corpo[atual] = []
        elif mm:
            erros.append(f"seção desconhecida: {mm.group(1)}")
        elif s and atual is None:
            erros.append(f"conteúdo fora de seção: {s[:40]}")
        elif s:
            corpo[atual].append(s)
    for obrig in ("meta", "events", "condition"):
        if obrig not in secoes:
            erros.append(f"seção obrigatória ausente: {obrig}")
    if len(set(secoes)) != len(secoes):
        erros.append("seção repetida")
    ordem = [SECOES.index(s) for s in secoes]
    if ordem != sorted(ordem):
        erros.append(f"seções fora da ordem meta/events/match/outcome/condition: {secoes}")
    for l in corpo.get("meta", []):
        if not re.match(r'^[a-z_][a-z0-9_]*\s*=\s*""$', l):
            erros.append(f"meta malformado: {l[:60]}")
    ev = corpo.get("events", [])
    if "events" in corpo and not ev:
        erros.append("events vazio")
    corpo_ev = " ".join(ev)
    var_eventos = set(re.findall(r"\$([a-z_][a-z0-9_]*)\.", corpo_ev))
    placeholders = (set(re.findall(r"=\s*\$([a-z_][a-z0-9_]*)\b(?!\.)", corpo_ev))
                    | set(re.findall(r"\$([a-z_][a-z0-9_]*)\s*=(?!=)", corpo_ev))) - var_eventos
    if not var_eventos:
        erros.append("events não referencia nenhuma variável de evento ($e.)")
    for l in corpo.get("match", []):
        mm = re.match(r"^(\$[a-z_][a-z0-9_]*(\s*,\s*\$[a-z_][a-z0-9_]*)*)\s+over\s+\d+[smhd]$", l)
        if not mm:
            erros.append(f"match malformado: {l}")
            continue
        for v in re.findall(r"\$([a-z_][a-z0-9_]*)", mm.group(1)):
            if v not in placeholders:
                erros.append(f"match usa ${v}, que não é placeholder definido em events")
    cond = " ".join(corpo.get("condition", []))
    if "condition" in corpo and not cond:
        erros.append("condition vazio")
    for v in re.findall(r"[$#]([a-z_][a-z0-9_]*)", cond):
        if v not in var_eventos | placeholders:
            erros.append(f"condition usa {v}, não definido em events")
    if "match" in corpo and not re.search(r"#", cond):
        avisos.append("match sem contagem (#) na condição: dispara por grupo com qualquer evento")
    for termo in re.findall(r"\b(and|or)\s+(and|or)\b", corpo_ev + " " + cond):
        erros.append(f"operadores booleanos seguidos: {' '.join(termo)}")
    if config is None:
        erros.append("config da regra ausente (enabled/alerting)")
    else:
        if config.get("enabled") is not False or config.get("alerting") is not False:
            erros.append("N0: config da forma nativa deve ter enabled: false e alerting: false")
    return erros, avisos
