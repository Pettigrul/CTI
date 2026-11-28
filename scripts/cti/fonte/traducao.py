"""Forma comum de consulta -> consulta nativa do SIEM (ADR 0003; ROADMAP H-13; contratos.md §6).

A forma comum é o filtro de `cti.evento.casa_filtro` (`classe, acao, fonte, resultado, ts_de, ts_ate, entidade,
campos`). O mapa de dados diz como o registro nativo vira evento normalizado (`aplicar_mapa`); a tradução é o
inverso, com a mesma semântica do mapa:

  classe/acao/resultado  a **primeira** regra de `classificacao` que casa decide (regras anteriores que poderiam
                         casar entram negadas); `resultado` sem regra vem de `mapa.resultado`
  campos                 o **primeiro caminho não vazio** decide; `campos` de uma regra têm precedência sobre os do
                         mapa (inclusive `null`); comparação sem distinção de maiúsculas; `~` é regex; `*` presença
  entidade               valor normalizado (`cti.evento.normalizar_valor`): host sem domínio, usuário sem domínio AD
                         nem `@`, domínio/hash/e-mail em minúsculas; qualquer papel
  fonte                  constante do mapa: satisfeita ou nunca casa (erro)
  ts_de/ts_ate           viram a janela (interseção com `--janela`)

O resultado é uma árvore de predicados sobre caminhos nativos (avaliável por `avaliar`, que os testes comparam
com `casa_filtro(aplicar_mapa(...))`), emitida como UDM Search (`udm`) ou busca do Datadog Logs (`datadog`).

Nada é descartado em silêncio: condição sem tradução exata levanta `NaoTraduzivel` com o motivo; tradução com
semântica mais larga ou mais estreita (campo repetido no UDM, maiúsculas no Datadog) vai em `ressalvas`.
"""
import json
import re

from .. import knowledge_dir, miniyaml
from ..evento import CHAVES_FILTRO, CLASSES, FiltroInvalido, caminho, normalizar_valor, validar_filtro

T, F = ("T",), ("F",)
CHAVES_PLANO = {"forma", "filtro", "janela", "max_linhas"}
CHAVES_PLANO_DD = CHAVES_PLANO | {"dialeto", "corpo"}
UDM_CAMPOS_MAX = 100
EXPANSAO_MAX = 64


class NaoTraduzivel(ValueError):
    """Condição do filtro comum sem tradução exata para a plataforma (nunca vira condição descartada)."""


# ------------------------------------------------------------------ construtores (com simplificação)

def E(*xs):
    out = []
    for x in xs:
        if x == T:
            continue
        if x == F:
            return F
        for y in (x[1] if x[0] == "and" else (x,)):
            if y not in out:
                out.append(y)
    # NOT(a) torna NOT(a AND b) redundante: fica só o mais forte
    negados = [y[1] for y in out if y[0] == "not"]

    def _redundante(y):
        if y[0] != "not" or y[1][0] != "and":
            return False
        conj = set(y[1][1])
        return any(n != y[1] and (n in conj or (n[0] == "and" and set(n[1]) < conj)) for n in negados)
    out = [y for y in out if not _redundante(y)]
    if not out:
        return T
    return out[0] if len(out) == 1 else ("and", tuple(out))


def OU(*xs):
    out = []
    for x in xs:
        if x == F:
            continue
        if x == T:
            return T
        for y in (x[1] if x[0] == "or" else (x,)):
            if y not in out:
                out.append(y)
    out = _fundir(out)
    if T in out:
        return T
    if not out:
        return F
    return out[0] if len(out) == 1 else ("or", tuple(out))


def _conj(n):
    return list(n[1]) if n[0] == "and" else [n]


def _fundir(out):
    """(S and x) or (S and not x) -> S, até não mudar (deixa a consulta curta sem mudar a semântica)."""
    mudou = True
    while mudou:
        mudou = False
        for i in range(len(out)):
            for j in range(i + 1, len(out)):
                a, b = _conj(out[i]), _conj(out[j])
                da, db = [x for x in a if x not in b], [x for x in b if x not in a]
                if len(da) == 1 and len(db) == 1 and NAO(da[0]) == db[0]:
                    out[i] = E(*[x for x in a if x in b])
                    del out[j]
                    mudou = True
                    break
            if mudou:
                break
    return out


def NAO(x):
    if x == T:
        return F
    if x == F:
        return T
    if x[0] == "not":
        return x[1]
    return ("not", x)


def _implica_presenca(n):
    if n[0] in ("eq", "re", "ex", "base", "ent"):
        return True
    if n[0] == "and":
        return any(_implica_presenca(x) for x in n[1])
    if n[0] == "or":
        return all(_implica_presenca(x) for x in n[1])
    return False


# ------------------------------------------------------------------ do filtro comum à árvore

def _lista(v):
    return v if isinstance(v, list) else [v]


class Tradutor:
    def __init__(self, mapa):
        self.mapa = mapa
        self.regras = list(mapa.get("classificacao") or [])
        self.notas = []

    # ---- classificação: primeira regra que casa
    @staticmethod
    def _cond(path, esp):
        if esp == "*":
            return ("ex", path)
        if isinstance(esp, list):
            return OU(*[("eq", path, x, False) for x in esp])
        if isinstance(esp, str) and esp.startswith("~"):
            return ("re", path, esp[1:], True)
        return ("eq", path, esp, False)

    @staticmethod
    def _disjuntas(qa, qb):
        for k in set(qa) & set(qb):
            a, b = qa[k], qb[k]
            if a == "*" or b == "*" or any(isinstance(x, str) and x.startswith("~") for x in _lista(a) + _lista(b)):
                continue
            if not {str(x) for x in _lista(a)} & {str(x) for x in _lista(b)}:
                return True
        return False

    def primeira(self, i):
        """Predicado: a regra i é a primeira que casa o registro."""
        qi = self.regras[i].get("quando") or {}
        restos = []
        for j in range(i):
            qj = self.regras[j].get("quando") or {}
            if self._disjuntas(qi, qj):
                continue
            resto = {k: v for k, v in qj.items() if qi.get(k, object()) != v}
            if not resto:
                return F  # a regra j casa sempre que a i casa: a i nunca é a primeira
            restos.append(resto)
        restos = [r for r in restos if not any(o is not r and o.items() < r.items() for o in restos)]
        return E(*[self._cond(k, v) for k, v in qi.items()],
                 *[NAO(E(*[self._cond(k, v) for k, v in r.items()])) for r in restos])

    def qualquer_regra(self, indices):
        return OU(*[self.primeira(i) for i in indices])

    # ---- valor de um campo normalizado
    @staticmethod
    def _specs(specs, folha, campo):
        ramos, vazios = [], []
        for spec in _lista(specs):
            if isinstance(spec, dict):
                if spec.get("regex") or spec.get("constante") is not None:
                    raise NaoTraduzivel(f"campo {campo} é derivado por regex/constante no mapa: sem caminho nativo "
                                        "para comparar")
                path = spec["caminho"]
            else:
                path = spec
            n = folha(path, spec if isinstance(spec, dict) else {})
            ramos.append(E(*vazios, n if _implica_presenca(n) else E(("ex", path), n)))
            vazios.append(NAO(("ex", path)))
        return OU(*ramos)

    def campo(self, campo, folha):
        if any(campo in (r.get("campos_fixos") or {}) for r in self.regras):
            raise NaoTraduzivel(f"campo {campo} tem valor fixo por regra (campos_fixos): tradução não implementada")
        sobre = [i for i, r in enumerate(self.regras) if campo in (r.get("campos") or {})]
        padrao = (self.mapa.get("campos") or {}).get(campo)
        if not sobre and padrao is None:
            raise NaoTraduzivel(f"campo {campo} não é produzido pelo mapa {self.mapa.get('fonte')}: a condição nunca "
                                "casaria (zero falso)")
        ramos = []
        for i in sobre:
            specs = self.regras[i]["campos"][campo]
            if specs is not None:
                ramos.append(E(self.primeira(i), self._specs(specs, folha, campo)))
        if padrao is not None:
            ramos.append(E(NAO(self.qualquer_regra(sobre)), self._specs(padrao, folha, campo)))
        return OU(*ramos)

    # ---- partes do filtro
    def classificacao(self, filtro):
        classes = _lista(filtro["classe"]) if filtro.get("classe") is not None else None
        acoes = _lista(filtro["acao"]) if filtro.get("acao") is not None else None
        resultados = _lista(filtro["resultado"]) if filtro.get("resultado") is not None else None
        for cl in classes or []:
            if cl not in CLASSES:
                raise NaoTraduzivel(f"classe desconhecida: {cl}")
        if classes is None and acoes is None:
            return self.resultado(resultados) if resultados is not None else T
        sel = [i for i, r in enumerate(self.regras) if (classes is None or r.get("classe", "outro") in classes)
               and (acoes is None or r.get("acao") in acoes)]
        if (classes is None or "outro" in classes) and (acoes is None or None in acoes):
            raise NaoTraduzivel("classe `outro` sem `acao` inclui registros que nenhuma regra do mapa classifica; "
                                "a negação de todas as regras não é traduzida: especifique `acao` ou use a forma nativa")
        if not sel:
            raise NaoTraduzivel(f"nenhuma regra do mapa {self.mapa.get('fonte')} produz classe={classes} acao={acoes}: "
                                "a consulta nunca casaria (zero falso)")
        ramos = []
        for i in sel:
            r = self.regras[i]
            if resultados is None:
                res = T
            elif "resultado" in r:
                res = T if r["resultado"] in resultados else F
            else:
                res = self._resultado_campo(resultados)
            ramos.append(E(self.primeira(i), res))
        out = OU(*ramos)
        if out == F:
            raise NaoTraduzivel(f"classe/acao/resultado sem combinação possível no mapa {self.mapa.get('fonte')}")
        return out

    def _resultado_campo(self, resultados):
        spec = self.mapa.get("resultado") or {}
        paths = [p for p in _lista(spec.get("campo") or []) if p]
        sucesso = list(spec.get("sucesso") or [])
        ramos = []
        for r in resultados:
            if r is None:
                ramos.append(E(*[NAO(("ex", p)) for p in paths]))
            elif not paths:
                continue
            elif r == "sucesso":
                ramos.append(self._specs(paths, lambda p, s: OU(*[("eq", p, x, True) for x in sucesso]), "resultado"))
            elif r == "falha":
                ramos.append(self._specs(paths, lambda p, s: E(("ex", p), NAO(OU(*[("eq", p, x, True)
                                                                                    for x in sucesso]))), "resultado"))
        return OU(*ramos)

    def resultado(self, resultados):
        com = [i for i, r in enumerate(self.regras) if "resultado" in r]
        por_regra = OU(*[self.primeira(i) for i in com if self.regras[i]["resultado"] in resultados])
        out = OU(por_regra, E(NAO(self.qualquer_regra(com)), self._resultado_campo(resultados)))
        if out == F:
            raise NaoTraduzivel(f"resultado={resultados} nunca ocorre no mapa {self.mapa.get('fonte')}")
        return out

    def entidade(self, alvos):
        ramos = []
        for a in _lista(alvos):
            tipo, _, valor = str(a).partition(":")
            specs = [e for e in (self.mapa.get("entidades") or []) if e.get("tipo") == tipo]
            if not specs:
                raise NaoTraduzivel(f"o mapa {self.mapa.get('fonte')} não extrai entidade do tipo {tipo!r}")
            if valor == "*":
                self.notas.append(f"entidade {tipo}:* traduzida como presença do campo; valores-sentinela "
                                  "('-', '0.0.0.0'…) não são excluídos")
                folha = lambda p, s: ("ex", p)  # noqa: E731
            else:
                nv = normalizar_valor(tipo, valor)
                if nv != valor:
                    raise NaoTraduzivel(f"entidade {a} nunca casa: valores de entidade são normalizados "
                                        f"({tipo}:{nv})" if nv else f"entidade {a} nunca casa: valor-sentinela")
                folha = lambda p, s, t=tipo, v=valor: (  # noqa: E731
                    ("base", p, v) if s.get("basename") else ("ent", p, t, v))
            for e in specs:
                ramos.append(self.campo(e["campo"], folha))
        return OU(*ramos)

    def campos(self, campos):
        partes = []
        for nome, esp in campos.items():
            partes.append(self.campo(nome, lambda p, s, esp=esp, nome=nome: self._folha_valor(p, s, esp, nome)))
        return E(*partes)

    @staticmethod
    def _folha_valor(path, spec, esp, nome):
        base = bool(spec.get("basename"))
        if esp is None or isinstance(esp, (dict,)):
            raise NaoTraduzivel(f"valor de campo {nome} deve ser texto, número, lista, '~regex' ou '*'")
        if esp == "*":
            return ("ex", path)
        if isinstance(esp, list):
            return OU(*[("base", path, str(x).lower()) if base else ("eq", path, x, True) for x in esp])
        if isinstance(esp, str) and esp.startswith("~"):
            if base:
                raise NaoTraduzivel(f"regex sobre {nome}, que o mapa deriva por basename de {path}: sem tradução "
                                    "exata; use o campo do caminho completo (ex.: processo.caminho) ou valor exato/lista")
            try:
                re.compile(esp[1:])
            except re.error as e:
                raise NaoTraduzivel(f"regex inválida em {nome}: {e}") from None
            return ("re", path, esp[1:], True)
        return ("base", path, str(esp).lower()) if base else ("eq", path, esp, True)

    def arvore(self, filtro):
        try:
            validar_filtro(filtro)
        except FiltroInvalido as e:
            raise NaoTraduzivel(str(e)) from None
        partes = []
        if filtro.get("fonte") is not None:
            if self.mapa.get("fonte") in _lista(filtro["fonte"]):
                self.notas.append(f"fonte={self.mapa.get('fonte')} é constante nesta fonte: condição satisfeita")
            else:
                raise NaoTraduzivel(f"fonte={filtro['fonte']} nunca casa aqui: os eventos desta fonte têm "
                                    f"fonte={self.mapa.get('fonte')}")
        partes.append(self.classificacao(filtro))
        if filtro.get("entidade"):
            partes.append(self.entidade(filtro["entidade"]))
        if filtro.get("campos"):
            partes.append(self.campos(filtro["campos"]))
        out = E(*partes)
        if out == F:
            raise NaoTraduzivel("o filtro nunca casa nesta fonte")
        return out


def arvore(filtro, mapa):
    t = Tradutor(mapa)
    return t.arvore(filtro), t.notas


# ------------------------------------------------------------------ avaliação local (semântica de referência)

def avaliar(n, reg):
    """Avalia a árvore sobre o registro nativo (semântica do mapa; os testes comparam com casa_filtro)."""
    k = n[0]
    if k == "T":
        return True
    if k == "F":
        return False
    if k == "and":
        return all(avaliar(x, reg) for x in n[1])
    if k == "or":
        return any(avaliar(x, reg) for x in n[1])
    if k == "not":
        return not avaliar(n[1], reg)
    v = caminho(reg, n[1])
    if k == "ex":
        return v not in (None, "", [], {})
    if v in (None, ""):
        return False
    if k == "eq":
        return str(v).lower() == str(n[2]).lower() if n[3] else (v == n[2] or str(v) == str(n[2]))
    if k == "re":
        return re.search(n[2], str(v), re.I if n[3] else 0) is not None
    if k == "base":
        return re.split(r"[\\/]", str(v))[-1].lower() == n[2]
    if k == "ent":
        return normalizar_valor(n[2], v) == n[3]
    raise ValueError(f"nó desconhecido: {k}")


def caminhos(n, out=None):
    out = set() if out is None else out
    if n[0] in ("and", "or"):
        for x in n[1]:
            caminhos(x, out)
    elif n[0] == "not":
        caminhos(n[1], out)
    elif n[0] not in ("T", "F"):
        out.add(n[1])
    return out


# ------------------------------------------------------------------ emissão: UDM Search

_RX_META = set("\\.^$|?*+()[]{}/")


def _rx_lit(s):
    return "".join("\\" + c if c in _RX_META else c for c in str(s))


def _udm_str(s):
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _udm_rx(rx):
    if re.search(r"\(\?<?[=!]|\\[1-9]", rx):
        raise NaoTraduzivel(f"regex com lookaround ou referência retroativa não existe no RE2 do SecOps: {rx}")
    out, i = [], 0
    while i < len(rx):  # `/` delimita o literal de regex da UDM: escapa toda barra não escapada
        if rx[i] == "\\" and i + 1 < len(rx):
            out.append(rx[i:i + 2])
            i += 2
            continue
        out.append("\\/" if rx[i] == "/" else rx[i])
        i += 1
    return "/" + "".join(out) + "/"


class EmissorUDM:
    def __init__(self, mapa):
        tr = mapa.get("traducao") or {}
        self.numericos = set(tr.get("numericos") or [])
        self.enumerados = dict(tr.get("enumerados") or {})
        self.ressalvas = []

    def _p(self, path):
        partes = path.split(".")
        if any(p.isdigit() for p in partes):
            limpo = ".".join(p for p in partes if not p.isdigit())
            msg = (f"{path}: campo repetido; a UDM Search compara qualquer elemento de {limpo}, o mapa lê só o "
                   "índice 0 (pode devolver a mais)")
            if msg not in self.ressalvas:
                self.ressalvas.append(msg)
            return limpo
        return path

    def _tipo(self, path):
        limpo = ".".join(p for p in path.split(".") if not p.isdigit())
        return "num" if limpo in self.numericos else ("enum" if limpo in self.enumerados else "str"), limpo

    def emitir(self, n, topo=True):
        k = n[0]
        if k in ("T", "F"):
            raise NaoTraduzivel("filtro vazio ou constante: a UDM Search exige ao menos um predicado")
        if k in ("and", "or"):
            s = f" {k} ".join(self.emitir(x, False) for x in n[1])
            return s if topo else f"({s})"
        if k == "not":
            if n[1][0] == "ex":
                tipo, limpo = self._tipo(n[1][1])
                vazio = "0" if tipo == "num" else _udm_str(self.enumerados[limpo] if tipo == "enum" else "")
                return f"{self._p(n[1][1])} = {vazio}"
            alvo = self.emitir(n[1], False)
            return "not " + (alvo if n[1][0] in ("and", "or") else "(" + alvo + ")")
        tipo, limpo = self._tipo(n[1])
        p = self._p(n[1])
        if k == "ex":
            if tipo == "num":
                return f"{p} != 0"
            if tipo == "enum":
                nulo = self.enumerados[limpo]
                msg = f"presença de {limpo} (enum) lida como {limpo} != {nulo}"
                if msg not in self.ressalvas:
                    self.ressalvas.append(msg)
                return f"{p} != {_udm_str(nulo)}"
            return f'{p} != ""'
        if k == "eq":
            v, nocase = n[2], n[3]
            if tipo == "num":
                if not re.fullmatch(r"-?\d+(\.\d+)?", str(v).strip()):
                    raise NaoTraduzivel(f"{limpo} é numérico no UDM e o valor {v!r} não é número: nunca casaria")
                return f"{p} = {str(v).strip()}"
            if tipo == "enum":
                return f"{p} = {_udm_str(str(v).upper() if nocase else v)}"
            return f"{p} = {_udm_str(v)}" + (" nocase" if nocase else "")
        if tipo != "str":
            raise NaoTraduzivel(f"{limpo} é {'numérico' if tipo == 'num' else 'enum'} no UDM: comparação por regex, "
                                "basename ou entidade normalizada não se aplica")
        if k == "re":
            return p + " = " + _udm_rx(n[2]) + (" nocase" if n[3] else "")
        if k == "base":
            return p + " = " + _udm_rx(r"(^|[\\/])" + _rx_lit(n[2]) + "$") + " nocase"
        if k == "ent":
            t, v = n[2], n[3]
            lit = _rx_lit(v)
            if t == "ip" or (t == "host" and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", v)):
                return p + " = " + _udm_str(v)
            if t == "host":
                return p + " = " + _udm_rx("^" + lit + r"(\..*)?$") + " nocase"
            if t in ("dominio", "email"):
                return p + " = " + _udm_rx("^" + lit + r"\.*$") + " nocase"
            if t == "hash":
                return p + " = " + _udm_str(v) + " nocase"
            if t == "usuario":
                return p + " = " + _udm_rx(r"^([^\\]*\\)?" + lit + "(@.*)?$") + " nocase"
            return p + " = " + _udm_str(v)
        raise ValueError(k)


def udm(arv, mapa):
    em = EmissorUDM(mapa)
    texto = em.emitir(arv)
    n = len({".".join(x for x in p.split(".") if not x.isdigit()) for p in caminhos(arv)})
    if n > UDM_CAMPOS_MAX:
        raise NaoTraduzivel(f"a tradução usa {n} campos UDM, acima do limite de {UDM_CAMPOS_MAX} por consulta")
    return texto, em.ressalvas


# ------------------------------------------------------------------ emissão: Datadog Logs

_DD_ESPECIAIS = set('+-=&|><!(){}[]^"“”~*?:\\/ \t')


def _dd_lit(s):
    return "".join("\\" + c if c in _DD_ESPECIAIS else c for c in str(s))


def _dd_valor(s):
    s = str(s)
    if s and not any(c in _DD_ESPECIAIS for c in s):
        return s
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _rx_para_curinga(rx):
    """Regex simples -> lista de padrões com curinga do Datadog (`*`, `?`), literais escapados. Suporta literais,
    escapes de pontuação, `.`, `.?`, `.*`, `.+`, `?` após átomo, grupos com alternância e âncoras ^/$ nas pontas."""
    s = rx
    ini = s.startswith("^")
    fim = s.endswith("$") and not s.endswith("\\$")
    s = s[1 if ini else 0: len(s) - (1 if fim else 0)]
    pos = [0]

    def alternancia():
        opcoes = [sequencia()]
        while pos[0] < len(s) and s[pos[0]] == "|":
            pos[0] += 1
            opcoes.append(sequencia())
        return [x for o in opcoes for x in o]

    def sequencia():
        atual = [""]
        while pos[0] < len(s) and s[pos[0]] not in "|)":
            at = atomo()
            if pos[0] < len(s) and s[pos[0]] in "?*+":
                q = s[pos[0]]
                pos[0] += 1
                if at == ["?"] and q == "*":
                    at = ["*"]
                elif at == ["?"] and q == "+":
                    at = ["?*"]
                elif q == "?":
                    at = at + [""]
                else:
                    raise NaoTraduzivel(f"quantificador {q} sobre literal não tem curinga equivalente no Datadog: {rx}")
            atual = [a + b for a in atual for b in at]
            if len(atual) > EXPANSAO_MAX:
                raise NaoTraduzivel(f"regex expande para mais de {EXPANSAO_MAX} padrões no Datadog: {rx}")
        return atual

    def atomo():
        c = s[pos[0]]
        if c == "(":
            pos[0] += 1
            if s.startswith("?:", pos[0]):
                pos[0] += 2
            elif s.startswith("?", pos[0]):
                raise NaoTraduzivel(f"grupo especial (?…) sem equivalente no Datadog: {rx}")
            op = alternancia()
            if pos[0] >= len(s) or s[pos[0]] != ")":
                raise NaoTraduzivel(f"regex com parênteses desbalanceados: {rx}")
            pos[0] += 1
            return op
        if c == "\\":
            if pos[0] + 1 >= len(s) or s[pos[0] + 1].isalnum():
                raise NaoTraduzivel(f"classe de caractere ({s[pos[0]:pos[0] + 2]}) sem curinga equivalente no Datadog: {rx}")
            pos[0] += 2
            return [_dd_lit(s[pos[0] - 1])]
        if c == ".":
            pos[0] += 1
            return ["?"]
        if c in "[]{}^$*+?":
            raise NaoTraduzivel(f"construção de regex ({c}) sem curinga equivalente no Datadog: {rx}")
        pos[0] += 1
        return [_dd_lit(c)]

    out = alternancia()
    if pos[0] != len(s):
        raise NaoTraduzivel(f"regex com parênteses desbalanceados: {rx}")
    return [("" if ini else "*") + o + ("" if fim else "*") for o in out]


class EmissorDatadog:
    def __init__(self, mapa):
        tr = mapa.get("traducao") or {}
        self.reservados = set(tr.get("reservados") or _reservados_dd())
        self.ressalvas = []

    def _r(self, msg):
        if msg not in self.ressalvas:
            self.ressalvas.append(msg)

    def _p(self, path):
        partes = path.split(".")
        if any(p.isdigit() for p in partes):
            raise NaoTraduzivel(f"{path}: índice de lista sem equivalente na busca do Datadog")
        if path.startswith("attributes."):
            return "@" + path[len("attributes."):]
        if path in self.reservados:
            return path
        raise NaoTraduzivel(f"{path}: caminho fora de `attributes.` e dos atributos reservados do Datadog")

    def _caixa(self, a):
        self._r(f"{a}: o Datadog compara valor de atributo com distinção de maiúsculas e a forma comum não; a "
                "consulta pode devolver a menos se a grafia variar (confira por `fonte amostrar`)")

    def termos(self, n):
        """Folha -> (atributo, [valores já formatados]) para agrupar `@a:(x OR y)`."""
        k = n[0]
        a = self._p(n[1])
        if k == "ex":
            return a, ["*"]
        if k == "eq":
            if n[3] and isinstance(n[2], str) and re.search(r"[A-Za-z]", n[2]):
                self._caixa(a)
            return a, [_dd_valor(n[2])]
        if k == "re":
            if n[3] and re.search(r"[A-Za-z]", n[2]):
                self._caixa(a)
            return a, _rx_para_curinga(n[2])
        if k == "base":
            self._caixa(a)
            v = _dd_lit(n[2])
            return a, [v, "*\\\\" + v, "*\\/" + v]
        if k == "ent":
            t, v = n[2], n[3]
            lit = _dd_lit(v)
            if t == "ip" or (t == "host" and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", v)):
                return a, [lit]
            if t in ("host", "dominio", "email", "hash", "usuario"):
                self._caixa(a)
            if t == "host":
                return a, [lit, lit + ".*"]
            if t in ("dominio", "email"):
                return a, [lit, lit + "."]
            if t == "usuario":
                return a, [lit, "*\\\\" + lit, lit + "@*", "*\\\\" + lit + "@*"]
            return a, [lit]
        raise ValueError(k)

    def emitir(self, n, topo=True):
        k = n[0]
        if k == "T":
            return "*"
        if k == "F":
            raise NaoTraduzivel("filtro que nunca casa")
        if k == "not":
            return f"NOT {self.emitir(n[1], False)}"
        if k in ("and", "or"):
            filhos = list(n[1])
            if k == "or" and all(f[0] in ("eq", "re", "ex", "base", "ent") for f in filhos):
                ts = [self.termos(f) for f in filhos]
                if len({a for a, _ in ts}) == 1:
                    vals = [v for _, vs in ts for v in vs]
                    vals = list(dict.fromkeys(vals))
                    return f"{ts[0][0]}:" + (vals[0] if len(vals) == 1 else "(" + " OR ".join(vals) + ")")
            s = f" {k.upper()} ".join(self.emitir(x, False) for x in filhos)
            return s if topo else f"({s})"
        a, vals = self.termos(n)
        vals = list(dict.fromkeys(vals))
        return f"{a}:" + (vals[0] if len(vals) == 1 else "(" + " OR ".join(vals) + ")")


def _reservados_dd():
    try:
        b = miniyaml.load(knowledge_dir() / "curado" / "datadog" / "busca.yaml")
        return (b.get("atributos_padrao") or {}).get("reservados") or []
    except (OSError, ValueError):
        return ["host", "service", "source", "status", "message", "trace_id"]


def datadog(arv, mapa):
    em = EmissorDatadog(mapa)
    return em.emitir(arv), em.ressalvas


# ------------------------------------------------------------------ plano completo

def traduzir(c, mapa, plataforma):
    """Plano na forma comum (já normalizado por `normalizar_consulta`) -> {texto, janela, ressalvas, notas, filtro}.

    `c["janela"]` é a janela pedida (ou None); `ts_de`/`ts_ate` do filtro a estreitam (interseção)."""
    from .base import normalizar_janela
    permitidas = CHAVES_PLANO_DD if plataforma == "datadog" else CHAVES_PLANO
    extras = set(c) - permitidas
    if extras:
        raise NaoTraduzivel(f"chaves do plano sem tradução para {plataforma}: {sorted(extras)} (agregação, ordem e "
                            "projeção na forma comum não são traduzidas: use a forma nativa)")
    filtro = c.get("filtro")
    if not isinstance(filtro, dict):
        raise NaoTraduzivel("filtro deve ser objeto")
    extra_f = set(filtro) - CHAVES_FILTRO
    if extra_f:
        raise NaoTraduzivel(f"chaves desconhecidas no filtro: {sorted(extra_f)}; válidas: {sorted(CHAVES_FILTRO)}")
    janela = c.get("janela")
    notas = []
    tde, tate = filtro.get("ts_de"), filtro.get("ts_ate")
    if tde or tate:
        de, ate = tde or (janela or {}).get("de"), tate or (janela or {}).get("ate")
        if not (de and ate):
            raise NaoTraduzivel("ts_de/ts_ate parcial sem janela: o SIEM exige janela absoluta (de e ate)")
        j = normalizar_janela({"de": de, "ate": ate})
        if janela:
            j.update({"de": max(j["de"], janela["de"]), "ate": min(j["ate"], janela["ate"])})
            notas.append(f"ts_de/ts_ate do filtro intersectados com a janela: {j['de']}/{j['ate']}")
        else:
            notas.append(f"janela tirada de ts_de/ts_ate do filtro: {j['de']}/{j['ate']}")
        janela = j
    arv, n2 = arvore({k: v for k, v in filtro.items() if k not in ("ts_de", "ts_ate")}, mapa)
    notas += n2
    if plataforma == "secops":
        texto, ressalvas = udm(arv, mapa)
    elif plataforma == "datadog":
        texto, ressalvas = datadog(arv, mapa)
    else:
        raise ValueError(f"plataforma sem emissor: {plataforma}")
    return {"texto": texto, "janela": janela, "ressalvas": ressalvas, "notas": notas, "arvore": arv,
            "filtro": json.loads(json.dumps(filtro, default=str)), "mapa": mapa.get("fonte")}


__all__ = ["NaoTraduzivel", "arvore", "avaliar", "datadog", "traduzir", "udm"]
