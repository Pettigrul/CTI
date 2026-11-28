"""Regra de detecção: leitura, gate G1 (forma) e a gramática da condição.

Formato de `regra.yaml` (lógica de referência estilo Sigma sobre campos normalizados):

    id: DET-001
    titulo: PowerShell com -enc filho de Office
    tipo: regra                       # regra | consulta-hunt
    status: candidato                 # calculado pelo detctl; nunca escolhido à mão
    nivel: alto                       # informativo | baixo | medio | alto | critico
    autor: agente:investigador
    origem: {caso: 2026-01-01-x, afirmacoes: [A-0003], evidencias: [E-0007]}
    attack: {tatica: execution, tecnicas: [T1059.001]}
    logsource: {classe: processo, acao: process_start, fonte: sysmon}   # acao e fonte opcionais
    alvos: [yaral, datadog]           # opcional (padrão: os dois)
    deteccao:
      selecoes:
        sel_pai: {processo.pai_nome|in: [winword.exe, excel.exe]}
        sel_enc: {processo.linha_comando|contains: [" -enc ", " -e "]}
        filtro_x: {processo.linha_comando|contains: 'C:\\Corp\\'}
      condicao: sel_pai and sel_enc and not filtro_x
    agregacao: "count(usuario) by src_ip >= 10 within 10m"   # opcional; count() conta eventos
    falsos_positivos: [...]
    nativo: {yaral: {enabled: false}, datadog: {enabled: false}}   # opcional; true é recusado (N0)

Seleção: chaves em AND; valor em lista = qualquer um (com `|all`, todos). Modificadores: contains, startswith,
endswith, re, in, gte, lte, exists, all. Comparação de texto sem caixa (como `evento.casa_filtro`), exceto `re`,
que segue o padrão escrito (use `(?i)`). Chaves de topo do evento: classe, acao, resultado, fonte.
Condição: nomes de seleção, and, or, not, parênteses, `1 of <padrão*>`, `all of <padrão*>`, `them`.
"""
import fnmatch
import re
from pathlib import Path

from .. import miniyaml
from ..evento import CLASSES
from ..ledger import Recusado, normalizar_autor
from . import ALVOS, DET_RX, NIVEIS, STATUS, TIPOS, sha256_json

MODIFICADORES = ("contains", "startswith", "endswith", "re", "in", "gte", "lte", "exists")
CHAVES_TOPO = ("classe", "acao", "resultado", "fonte")
OBRIGATORIAS = ("id", "titulo", "status", "nivel", "autor", "origem", "attack", "logsource", "deteccao",
                "falsos_positivos")
OPCIONAIS = ("tipo", "agregacao", "alvos", "descricao", "nativo", "pendente_online", "referencias")
NOME_RX = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
JANELA_RX = re.compile(r"^(\d+)([smhd])$")
AGG_RX = re.compile(r"^count\(\s*([\w.]*)\s*\)\s+by\s+([\w.,\s]+?)\s*(>=|<=|==|>|<)\s*(\d+)\s+within\s+(\d+[smhd])$")
UNIDADE = {"s": 1, "m": 60, "h": 3600, "d": 86400}
OPS = (">=", "<=", "==", ">", "<")


class ErroRegra(ValueError):
    pass


# ---------------------------------------------------------------- leitura
def chaves_duplicadas(texto):
    """Detecta chave repetida num mesmo mapa em bloco (defeito 1 do D07: o YAML comum fica com a última)."""
    dup = []
    pilha = []  # [(indentacao, set_de_chaves)]
    for n, bruta in enumerate(texto.replace("\t", "    ").splitlines(), 1):
        linha = miniyaml._sem_comentario(bruta)
        if not linha.strip() or linha.strip() == "---":
            continue
        ind = len(linha) - len(linha.lstrip())
        txt = linha.strip()
        if txt.startswith("- "):
            # item de lista: o mapa do item começa depois do "- "
            while pilha and pilha[-1][0] >= ind:
                pilha.pop()
            resto = txt[2:].lstrip()
            ind = ind + (len(txt) - len(resto))
            txt = resto
            pilha.append((ind, set()))
        kv = miniyaml._chave_valor(txt) if txt and txt[0] not in "[{" else None
        if kv is None:
            continue
        while pilha and pilha[-1][0] > ind:
            pilha.pop()
        if not pilha or pilha[-1][0] < ind:
            pilha.append((ind, set()))
        chave = kv[0]
        if chave in pilha[-1][1]:
            dup.append(f"linha {n}: chave repetida '{chave}'")
        pilha[-1][1].add(chave)
        # mapa em fluxo na mesma linha
        resto = kv[1].strip()
        if resto.startswith("{"):
            dup += [f"linha {n}: chave repetida '{k}' no mapa em fluxo" for k in _dup_fluxo(resto)]
    return dup


def _dup_fluxo(s):
    """Chaves repetidas num mapa em fluxo, respeitando aninhamento e aspas."""
    dup, pilha, i = [], [], 0
    while i < len(s):
        c = s[i]
        topo = pilha[-1] if pilha else None
        if topo is not None and topo["espera"] and c not in " ,}":
            j = i
            if c in "\"'":
                j = i + 1
                while j < len(s) and s[j] != c:
                    j += 2 if (s[j] == "\\" and c == '"') else 1
                chave = s[i + 1:j]
                j += 1
            else:
                while j < len(s) and s[j] not in ":,}" :
                    j += 1
                chave = s[i:j].strip()
            if chave in topo["chaves"]:
                dup.append(chave)
            topo["chaves"].add(chave)
            topo["espera"] = False
            i = j
            continue
        if c in "\"'":
            j = i + 1
            while j < len(s) and s[j] != c:
                j += 2 if (s[j] == "\\" and c == '"') else 1
            i = j + 1
            continue
        if c == "{":
            pilha.append({"chaves": set(), "espera": True})
        elif c == "[":
            pilha.append({"chaves": set(), "espera": False, "lista": True})
        elif c in "}]":
            if pilha:
                pilha.pop()
        elif c == "," and topo is not None and not topo.get("lista"):
            topo["espera"] = True
        i += 1
    return dup


def carregar(det_dir):
    """Devolve (regra_dict, texto). Levanta ErroRegra com a lista de problemas de parse."""
    p = Path(det_dir) / "regra.yaml"
    if not p.exists():
        raise ErroRegra(f"{p} não existe")
    texto = p.read_text(encoding="utf-8")
    dup = chaves_duplicadas(texto)
    if dup:
        raise ErroRegra("; ".join(dup))
    try:
        regra = miniyaml.loads(texto)
    except miniyaml.ErroYaml as e:
        raise ErroRegra(f"YAML inválido: {e}") from e
    if not isinstance(regra, dict):
        raise ErroRegra("regra.yaml deve ser um mapa")
    return regra, texto


def logica_sha256(regra):
    """Hash da lógica: o documento inteiro menos o `status` (que o próprio detctl reescreve)."""
    return sha256_json({k: v for k, v in regra.items() if k != "status"})


def gravar_status(det_dir, status):
    """Reescreve só a linha `status:` de regra.yaml, preservando o resto do texto."""
    p = Path(det_dir) / "regra.yaml"
    texto = p.read_text(encoding="utf-8")
    novo, n = re.subn(r"(?m)^status:.*$", f"status: {status}", texto, count=1)
    if n == 0:
        novo = texto.rstrip("\n") + f"\nstatus: {status}\n"
    if novo != texto:
        p.write_text(novo, encoding="utf-8")


# ---------------------------------------------------------------- seleções
def parse_chave(chave):
    """`processo.nome|endswith|all` -> (campo, operador, todos)."""
    partes = chave.split("|")
    campo, mods = partes[0], partes[1:]
    todos = "all" in mods
    ops = [m for m in mods if m != "all"]
    desconhecidos = [m for m in ops if m not in MODIFICADORES]
    if desconhecidos:
        raise ErroRegra(f"modificador desconhecido em '{chave}': {desconhecidos}")
    if len(ops) > 1:
        raise ErroRegra(f"mais de um operador em '{chave}': {ops}")
    op = ops[0] if ops else "eq"
    if op == "in":
        op = "eq"
    return campo, op, todos


def predicados(corpo):
    """Seleção -> lista de alternativas (OR); cada alternativa é lista de (campo, op, todos, valores)."""
    alternativas = corpo if isinstance(corpo, list) else [corpo]
    out = []
    for alt in alternativas:
        if not isinstance(alt, dict) or not alt:
            raise ErroRegra("cada seleção é um mapa não vazio (ou lista de mapas)")
        preds = []
        for chave, valor in alt.items():
            campo, op, todos = parse_chave(chave)
            valores = valor if isinstance(valor, list) else [valor]
            if not valores:
                raise ErroRegra(f"'{chave}': lista vazia")
            preds.append((campo, op, todos, valores))
        out.append(preds)
    return out


# ---------------------------------------------------------------- condição
TOKEN_RX = re.compile(r"\s*(\(|\)|[A-Za-z_][A-Za-z0-9_*]*|\d+)")


def _tokens(texto):
    out, i = [], 0
    texto = texto.strip()
    while i < len(texto):
        m = TOKEN_RX.match(texto, i)
        if not m or m.end() == i:
            raise ErroRegra(f"condição: símbolo inesperado em '{texto[i:]}'")
        out.append(m.group(1))
        i = m.end()
        while i < len(texto) and texto[i].isspace():
            i += 1
    return out


def parse_condicao(texto, nomes):
    """Devolve a AST: ('sel', n) | ('not', x) | ('and', [..]) | ('or', [..]) | ('const', bool)."""
    toks = _tokens(str(texto))
    pos = [0]

    def ver():
        return toks[pos[0]] if pos[0] < len(toks) else None

    def tomar(esperado=None):
        t = ver()
        if t is None or (esperado and t.lower() != esperado):
            raise ErroRegra(f"condição: esperava {esperado or 'termo'} e achou {t!r}")
        pos[0] += 1
        return t

    def expr_or():
        termos = [expr_and()]
        while ver() and ver().lower() == "or":
            tomar()
            termos.append(expr_and())
        return termos[0] if len(termos) == 1 else ("or", termos)

    def expr_and():
        termos = [expr_not()]
        while ver() and ver().lower() == "and":
            tomar()
            termos.append(expr_not())
        return termos[0] if len(termos) == 1 else ("and", termos)

    def expr_not():
        if ver() and ver().lower() == "not":
            tomar()
            return ("not", expr_not())
        return atomo()

    def atomo():
        t = ver()
        if t is None:
            raise ErroRegra("condição termina cedo")
        if t == "(":
            tomar()
            e = expr_or()
            tomar(")")
            return e
        if t.isdigit() or t.lower() == "all":
            quant = tomar().lower()
            if quant not in ("1", "all"):
                raise ErroRegra(f"condição: só '1 of' e 'all of' são aceitos, não '{quant} of'")
            tomar("of")
            padrao = tomar()
            alvo = sorted(nomes) if padrao.lower() == "them" else sorted(n for n in nomes if fnmatch.fnmatchcase(n, padrao))
            if not alvo:
                raise ErroRegra(f"condição: '{quant} of {padrao}' não casa nenhuma seleção")
            filhos = [("sel", n) for n in alvo]
            if len(filhos) == 1:
                return filhos[0]
            return ("or" if quant == "1" else "and", filhos)
        if t.lower() in ("and", "or", ")"):
            raise ErroRegra(f"condição: '{t}' fora de lugar")
        tomar()
        if "*" in t:
            raise ErroRegra(f"condição: curinga '{t}' só depois de '1 of' ou 'all of'")
        if t not in nomes:
            raise ErroRegra(f"condição cita seleção inexistente: {t}")
        return ("sel", t)

    ast = expr_or()
    if pos[0] != len(toks):
        raise ErroRegra(f"condição: sobra depois da expressão: {' '.join(toks[pos[0]:])}")
    return ast


def selecoes_usadas(ast, out=None):
    out = set() if out is None else out
    if ast[0] == "sel":
        out.add(ast[1])
    elif ast[0] == "not":
        selecoes_usadas(ast[1], out)
    elif ast[0] in ("and", "or"):
        for f in ast[1]:
            selecoes_usadas(f, out)
    return out


def filtros(ast, negado=False, out=None):
    """Seleções que aparecem sob negação ímpar: os filtros de exclusão (G5 efetividade)."""
    out = [] if out is None else out
    if ast[0] == "sel" and negado and ast[1] not in out:
        out.append(ast[1])
    elif ast[0] == "not":
        filtros(ast[1], not negado, out)
    elif ast[0] in ("and", "or"):
        for f in ast[1]:
            filtros(f, negado, out)
    return out


def avaliar_ast(ast, valores, forcar=None):
    """`valores`: nome -> bool. `forcar`: nome -> bool que substitui o valor (para tirar um filtro)."""
    t = ast[0]
    if t == "sel":
        if forcar and ast[1] in forcar:
            return forcar[ast[1]]
        return valores[ast[1]]
    if t == "not":
        return not avaliar_ast(ast[1], valores, forcar)
    if t == "and":
        return all(avaliar_ast(f, valores, forcar) for f in ast[1])
    if t == "or":
        return any(avaliar_ast(f, valores, forcar) for f in ast[1])
    if t == "const":
        return ast[1]
    raise ValueError(t)


# ---------------------------------------------------------------- agregação
def parse_janela(valor):
    m = JANELA_RX.match(str(valor).strip())
    if not m:
        raise ErroRegra(f"janela inválida: {valor!r} (use 30s, 10m, 1h, 1d)")
    return int(m.group(1)) * UNIDADE[m.group(2)]


def parse_agregacao(valor):
    """Aceita a forma texto `count(campo) by a, b >= N within 10m` ou o mapa equivalente."""
    if valor in (None, "", {}):
        return None
    if isinstance(valor, str):
        m = AGG_RX.match(valor.strip())
        if not m:
            raise ErroRegra(f"agregacao inválida: {valor!r} (forma: count(campo) by grupo >= N within 10m)")
        campo, por, op, limiar, janela = m.groups()
        d = {"campo": campo or None, "por": [p.strip() for p in por.split(",") if p.strip()], "operador": op,
             "limiar": int(limiar), "janela": janela}
    elif isinstance(valor, dict):
        por = valor.get("por") or []
        d = {"campo": valor.get("campo"), "por": por if isinstance(por, list) else [por],
             "operador": str(valor.get("operador", ">=")), "limiar": valor.get("limiar"), "janela": valor.get("janela")}
    else:
        raise ErroRegra("agregacao deve ser texto ou mapa")
    if d["operador"] not in OPS:
        raise ErroRegra(f"agregacao.operador fora de {OPS}")
    if not isinstance(d["limiar"], int) or d["limiar"] < 0:
        raise ErroRegra("agregacao.limiar deve ser inteiro >= 0")
    if not d["por"]:
        raise ErroRegra("agregacao.por: informe ao menos um campo de agrupamento")
    d["janela_s"] = parse_janela(d["janela"])
    d["funcao"] = "count_distinct" if d["campo"] else "count"
    return d


def compara(valor, op, limiar):
    return {">=": valor >= limiar, "<=": valor <= limiar, "==": valor == limiar, ">": valor > limiar,
            "<": valor < limiar}[op]


# ---------------------------------------------------------------- G1
def _placeholders(obj, caminho=""):
    if isinstance(obj, str):
        return [caminho] if obj.strip().lower().startswith("escrever:") else []
    if isinstance(obj, dict):
        return [p for k, v in obj.items() for p in _placeholders(v, f"{caminho}.{k}" if caminho else k)]
    if isinstance(obj, list):
        return [p for i, v in enumerate(obj) for p in _placeholders(v, f"{caminho}[{i}]")]
    return []


def compilar(regra):
    """Estrutura executável: seleções em predicados, AST, agregação. Levanta ErroRegra."""
    det = regra.get("deteccao") or {}
    sels = det.get("selecoes")
    if not isinstance(sels, dict) or not sels:
        raise ErroRegra("deteccao.selecoes deve ser um mapa não vazio")
    preds = {}
    for nome, corpo in sels.items():
        if not NOME_RX.match(str(nome)):
            raise ErroRegra(f"nome de seleção inválido: {nome!r}")
        preds[nome] = predicados(corpo)
    if not det.get("condicao"):
        raise ErroRegra("deteccao.condicao ausente")
    ast = parse_condicao(det["condicao"], list(sels))
    return {"selecoes": preds, "ast": ast, "agregacao": parse_agregacao(regra.get("agregacao")),
            "filtros": filtros(ast), "usadas": selecoes_usadas(ast)}


def g1(regra, det_dir, ledger_ids=None):
    """Gate G1: forma. Devolve (resultado, detalhes, avisos, compilada|None)."""
    erros, avisos = [], []
    falta = [k for k in OBRIGATORIAS if regra.get(k) in (None, "", [], {}) and k != "falsos_positivos"]
    if "falsos_positivos" not in regra:
        falta.append("falsos_positivos")
    if falta:
        erros.append(f"faltam chaves obrigatórias: {falta}")
    extras = [k for k in regra if k not in OBRIGATORIAS + OPCIONAIS]
    if extras:
        avisos.append(f"chaves desconhecidas (ignoradas): {extras}")
    ph = _placeholders(regra)
    if ph:
        erros.append(f"campos ainda com 'escrever:': {ph}")
    nome_dir = Path(det_dir).name
    if regra.get("id") and (not DET_RX.match(str(regra["id"])) or not nome_dir.startswith(str(regra["id"]) + "-")):
        erros.append(f"id {regra.get('id')!r} não corresponde ao diretório {nome_dir}")
    if regra.get("status") not in STATUS:
        erros.append(f"status fora de {STATUS}")
    if regra.get("nivel") and regra["nivel"] not in NIVEIS:
        erros.append(f"nivel fora de {NIVEIS}")
    if regra.get("tipo", "regra") not in TIPOS:
        erros.append(f"tipo fora de {TIPOS}")
    elif regra.get("tipo") == "consulta-hunt" and not regra.get("agregacao"):
        avisos.append("consulta-hunt sem agregacao: o hunt deve levantar população (agregação ou projeção)")
    if regra.get("autor"):
        try:
            normalizar_autor(regra["autor"])
        except Recusado as e:
            erros.append(str(e))
    alvos = regra.get("alvos", list(ALVOS))
    if not isinstance(alvos, list) or not alvos or any(a not in ALVOS for a in alvos):
        erros.append(f"alvos deve ser lista não vazia de {ALVOS}")
    ls = regra.get("logsource") or {}
    if not isinstance(ls, dict) or ls.get("classe") not in CLASSES:
        erros.append(f"logsource.classe fora de {CLASSES}")
    if not isinstance(regra.get("falsos_positivos", []), list):
        erros.append("falsos_positivos deve ser lista")
    elif not regra.get("falsos_positivos"):
        avisos.append("falsos_positivos vazio: declare os esperados ou 'nenhum conhecido'")
    origem = regra.get("origem") or {}
    if not isinstance(origem, dict):
        erros.append("origem deve ser mapa {caso, afirmacoes[], evidencias[]}")
    else:
        refs = [r for k in ("afirmacoes", "evidencias", "linha", "hipotese") for r in
                (origem.get(k) if isinstance(origem.get(k), list) else [origem.get(k)]) if r]
        if not refs and not origem.get("caso"):
            erros.append("origem sem caso nem A-/E-ids que motivaram a detecção")
        if refs and ledger_ids is not None:
            inexistentes = [r for r in refs if r not in ledger_ids]
            if inexistentes:
                erros.append(f"origem cita registros que não existem no ledger do caso: {inexistentes}")
        elif refs:
            avisos.append("caso sem ledger: as referências de origem não foram conferidas")
    nativo = regra.get("nativo") or {}
    if not isinstance(nativo, dict):
        erros.append("nativo deve ser mapa {yaral: {enabled: false}, datadog: {enabled: false}}")
    compilada = None
    try:
        compilada = compilar(regra)
        sobras = set((regra.get("deteccao") or {}).get("selecoes", {})) - compilada["usadas"]
        if sobras:
            avisos.append(f"seleções definidas e não usadas na condição: {sorted(sobras)}")
        for nome, alts in compilada["selecoes"].items():
            for alt in alts:
                for campo, op, todos, valores in alt:
                    if op == "re":
                        for v in valores:
                            try:
                                re.compile(str(v))
                            except re.error as e:
                                erros.append(f"{nome}.{campo}|re: regex inválida {v!r}: {e}")
                    if op in ("gte", "lte") and not all(isinstance(v, (int, float)) and not isinstance(v, bool)
                                                         for v in valores):
                        erros.append(f"{nome}.{campo}|{op}: valor deve ser número")
                    if op == "exists" and not all(isinstance(v, bool) for v in valores):
                        erros.append(f"{nome}.{campo}|exists: valor deve ser true ou false")
    except ErroRegra as e:
        erros.append(str(e))
    resultado = "reprovado" if erros else "aprovado"
    return resultado, erros or ["schema, chaves únicas, seleções e condição válidos"], avisos, (
        None if erros else compilada)
