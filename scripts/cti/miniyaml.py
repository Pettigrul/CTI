"""Leitor de um subconjunto de YAML, só com stdlib (NF-02).

Cobre o que os arquivos de conhecimento do harness usam: mapas e listas em bloco, listas de mapas,
coleções em fluxo (`[a, b]`, `{a: 1}`), escalares com e sem aspas, números, booleanos, nulo,
comentários e blocos literais (`|`) ou dobrados (`>`). Datas ficam como texto. Âncoras, tags e
documentos múltiplos não são aceitos: o leitor recusa em vez de adivinhar.
"""
import json
import re

_INT = re.compile(r"^[-+]?\d+$")
_FLOAT = re.compile(r"^[-+]?(\d+\.\d*|\.\d+|\d+(\.\d*)?[eE][-+]?\d+)$")


class ErroYaml(ValueError):
    pass


def _sem_comentario(texto):
    """Remove ` # comentário` fora de aspas."""
    aspas = None
    for i, c in enumerate(texto):
        if aspas:
            if c == aspas:
                aspas = None
        elif c in "\"'" and (i == 0 or texto[i - 1] in " [{,:-"):
            aspas = c
        elif c == "#" and (i == 0 or texto[i - 1] in " \t"):
            return texto[:i].rstrip()
    return texto.rstrip()


def _escalar(s):
    s = s.strip()
    if s in ("", "~", "null", "Null", "NULL"):
        return None
    if s in ("true", "True", "TRUE"):
        return True
    if s in ("false", "False", "FALSE"):
        return False
    if s[0] == '"':
        return json.loads(s)
    if s[0] == "'":
        if not s.endswith("'") or len(s) < 2:
            raise ErroYaml(f"aspas simples sem fechar: {s}")
        return s[1:-1].replace("''", "'")
    if _INT.match(s):
        return int(s)
    if _FLOAT.match(s):
        return float(s)
    if s[0] in "&*!|>%@`":
        raise ErroYaml(f"construção YAML não suportada: {s[:20]}")
    return s


class _Fluxo:
    def __init__(self, s):
        self.s, self.i = s, 0

    def ws(self):
        while self.i < len(self.s) and self.s[self.i] in " \t":
            self.i += 1

    def valor(self):
        self.ws()
        c = self.s[self.i] if self.i < len(self.s) else ""
        if c == "[":
            self.i += 1
            out = []
            self.ws()
            if self.s[self.i] == "]":
                self.i += 1
                return out
            while True:
                out.append(self.valor())
                self.ws()
                c = self.s[self.i]
                self.i += 1
                if c == "]":
                    return out
                if c != ",":
                    raise ErroYaml(f"esperava , ou ] em {self.s}")
        if c == "{":
            self.i += 1
            out = {}
            self.ws()
            if self.s[self.i] == "}":
                self.i += 1
                return out
            while True:
                k = self.atomo(":")
                self.ws()
                if self.s[self.i] != ":":
                    raise ErroYaml(f"esperava : em {self.s}")
                self.i += 1
                out[k] = self.valor()
                self.ws()
                c = self.s[self.i]
                self.i += 1
                if c == "}":
                    return out
                if c != ",":
                    raise ErroYaml(f"esperava , ou }} em {self.s}")
        return self.atomo(",]}")

    def atomo(self, fim):
        self.ws()
        c = self.s[self.i]
        if c in "\"'":
            j = self.i + 1
            while j < len(self.s):
                if self.s[j] == "\\" and c == '"':
                    j += 2
                    continue
                if self.s[j] == c:
                    if c == "'" and j + 1 < len(self.s) and self.s[j + 1] == "'":
                        j += 2
                        continue
                    break
                j += 1
            bruto = self.s[self.i:j + 1]
            self.i = j + 1
            return _escalar(bruto)
        j = self.i
        while j < len(self.s) and self.s[j] not in fim:
            if self.s[j] == ":" and ":" not in fim and j + 1 < len(self.s) and self.s[j + 1] == " ":
                break
            j += 1
        bruto = self.s[self.i:j]
        self.i = j
        return _escalar(bruto)


def _valor_inline(s):
    s = s.strip()
    if s and s[0] in "[{":
        f = _Fluxo(s)
        v = f.valor()
        f.ws()
        if f.i != len(s):
            raise ErroYaml(f"sobra depois da coleção: {s}")
        return v
    return _escalar(s)


def _chave_valor(texto):
    """Divide `chave: valor` no primeiro `:` seguido de espaço ou fim, fora de aspas."""
    if texto[0] in "\"'":
        f = _Fluxo(texto)
        k = f.atomo(":")
        resto = texto[f.i:]
        if not resto.startswith(":"):
            return None
        return str(k), resto[1:]
    m = re.match(r"^([^:#\[\]{},][^:]*?):(\s|$)", texto)
    if not m:
        return None
    return m.group(1).strip(), texto[m.end(1) + 1:]


class _Leitor:
    def __init__(self, texto):
        self.brutas = texto.replace("\t", "    ").splitlines()
        self.linhas = []  # (indentação, texto, índice bruto)
        for n, b in enumerate(self.brutas):
            t = _sem_comentario(b)
            if t.strip() and t.strip() != "---":
                self.linhas.append([len(t) - len(t.lstrip()), t.strip(), n])

    def bloco(self, i, ind):
        if i >= len(self.linhas):
            return None, i
        if self.linhas[i][1].startswith("- ") or self.linhas[i][1] == "-":
            return self.lista(i, ind)
        if _chave_valor(self.linhas[i][1]) is None:
            return _valor_inline(self.linhas[i][1]), i + 1
        return self.mapa(i, ind)

    def literal(self, i, ind, estilo):
        n0 = self.linhas[i][2]
        partes, j = [], n0 + 1
        recuo = None
        while j < len(self.brutas):
            b = self.brutas[j]
            if b.strip():
                r = len(b) - len(b.lstrip())
                if r <= ind:
                    break
                recuo = r if recuo is None else min(recuo, r)
            partes.append(b)
            j += 1
        while partes and not partes[-1].strip():
            partes.pop()
        texto = [p[recuo:] if recuo else p.strip() for p in partes]
        if estilo.startswith(">"):
            out = " ".join(t for t in texto if t.strip())
        else:
            out = "\n".join(texto)
        if not estilo.endswith("-"):
            out += "\n"
        k = i + 1
        while k < len(self.linhas) and self.linhas[k][2] < j:
            k += 1
        return out, k

    def valor_de(self, i, ind, resto):
        resto = resto.strip()
        if resto in ("|", "|-", "|+", ">", ">-", ">+"):
            return self.literal(i, ind, resto)
        if resto:
            return _valor_inline(resto), i + 1
        j = i + 1
        if j < len(self.linhas):
            ind2, txt, _ = self.linhas[j]
            if ind2 > ind or (ind2 == ind and (txt.startswith("- ") or txt == "-")):
                return self.bloco(j, ind2)
        return None, j

    def mapa(self, i, ind):
        out = {}
        while i < len(self.linhas) and self.linhas[i][0] == ind:
            txt = self.linhas[i][1]
            if txt.startswith("- "):
                break
            kv = _chave_valor(txt)
            if kv is None:
                raise ErroYaml(f"linha {self.linhas[i][2] + 1}: esperava 'chave: valor': {txt}")
            k, resto = kv
            out[k], i = self.valor_de(i, ind, resto)
        if i < len(self.linhas) and self.linhas[i][0] > ind:
            raise ErroYaml(f"linha {self.linhas[i][2] + 1}: indentação inesperada")
        return out, i

    def lista(self, i, ind):
        out = []
        while i < len(self.linhas) and self.linhas[i][0] == ind and (
                self.linhas[i][1].startswith("- ") or self.linhas[i][1] == "-"):
            txt = self.linhas[i][1]
            resto = txt[1:].lstrip()
            if not resto:
                v, i = self.valor_de(i, ind, "")
                out.append(v)
                continue
            desloc = ind + (len(txt) - len(resto))
            if resto[0] not in "[{\"'" and _chave_valor(resto) is not None:
                self.linhas[i] = [desloc, resto, self.linhas[i][2]]
                v, i = self.mapa(i, desloc)
                out.append(v)
            elif resto[0] in "\"'" and _chave_valor(resto) is not None:
                self.linhas[i] = [desloc, resto, self.linhas[i][2]]
                v, i = self.mapa(i, desloc)
                out.append(v)
            else:
                v, i = self.valor_de(i, ind, resto)
                out.append(v)
        return out, i


def loads(texto):
    leitor = _Leitor(texto)
    if not leitor.linhas:
        return None
    v, i = leitor.bloco(0, leitor.linhas[0][0])
    if i != len(leitor.linhas):
        raise ErroYaml(f"linha {leitor.linhas[i][2] + 1}: conteúdo fora da estrutura")
    return v


def load(caminho):
    with open(caminho, encoding="utf-8") as f:
        return loads(f.read())
