"""Leitores de formato e detecção por assinatura barata (ADR 0013 §4). Só stdlib.

Cada leitor produz `(pos, registro, erro, h_bruto)`:
  pos      posição estável no bruto (linha física, ou índice 1-based num JSON array)
  registro dict nativo parseado (None se rejeitado)
  erro     classe do erro de parse (None se ok); o conteúdo rejeitado nunca vai ao contexto
  h_bruto  sha256 dos bytes da linha (ou do elemento canônico), para `rejeitados`

Formatos: jsonl, json (array, ou objeto com lista: `Records`, `value`...), csv/tsv (texto, sem inferir tipo),
zeek (TSV com `#fields`), syslog (RFC 5424, RFC 3164 e a variante ISO do rsyslog), kv (linhas `chave=valor`).
O gzip é aberto pelo magic. Formato ambíguo ou desconhecido não é escolhido em silêncio: `ErroFormato` com
`candidatos`, para virar pergunta ao especialista (`--formato`).
"""
import csv
import gzip
import hashlib
import io
import json
import re

VERSAO_PARSER = "1.0"
FORMATOS = ("jsonl", "json", "csv", "tsv", "zeek", "syslog", "squid", "kv")
CHAVES_LISTA = ("Records", "records", "value", "events", "data", "logs", "items", "results", "hits")
MESES = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                                     "Dec"), 1)}

RX_5424 = re.compile(r"^<(\d{1,3})>(\d{1,2}) (\S+) (\S+) (\S+) (\S+) (\S+) ((?:\[(?:[^\]\\]|\\.)*\])+|-)(?: (.*))?$")
RX_3164 = re.compile(r"^(?:<(\d{1,3})>)?([A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}) (\S+) ([^:\[\s]+)(?:\[(\d+)\])?: ?(.*)$")
RX_ISO = re.compile(r"^(?:<(\d{1,3})>)?(\d{4}-\d{2}-\d{2}T\S+) (\S+) ([^:\[\s]+)(?:\[(\d+)\])?: ?(.*)$")
# access.log nativo do Squid: %ts.%03tu %6tr %>a %Ss/%03>Hs %<st %rm %ru %[un %Sh/%<a %mt
RX_SQUID = re.compile(r"^(\d{9,11}\.\d{1,6})\s+(\d+)\s+(\S+)\s+([A-Z_]+/\d{3})\s+(\d+)\s+([A-Z]+|-|NONE)\s+(\S+)"
                      r"(?:\s+(\S+))?(?:\s+(\S+))?(?:\s+(\S+))?\s*$")
CAMPOS_SQUID = ("time", "elapsed", "client", "code_status", "bytes", "method", "url", "user", "hierarchy",
                "content_type")
RX_TS_PREFIXO = re.compile(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)")
RX_KV = re.compile(r'([A-Za-z_@][\w.\-@]*)=("(?:[^"\\]|\\.)*"|\'[^\']*\'|[^\s,;]*)')


class ErroFormato(ValueError):
    def __init__(self, msg, motivo="formato-ambiguo", candidatos=()):
        super().__init__(msg)
        self.motivo, self.candidatos = motivo, list(candidatos)


def _h(b):
    return hashlib.sha256(b).hexdigest()


def abrir(dados):
    """Bytes do bruto -> bytes legíveis (gzip aberto pelo magic). zstd fica para o executor DuckDB."""
    if dados[:2] == b"\x1f\x8b":
        return gzip.decompress(dados), "gzip"
    if dados[:4] == b"\x28\xb5\x2f\xfd":
        raise ErroFormato("zstd exige o executor DuckDB", motivo="indisponivel(dependencia: zstd)")
    if dados[:7] == b"ElfFile":
        raise ErroFormato("EVTX exige python-evtx ou evtx_dump", motivo="indisponivel(dependencia: python-evtx)")
    return dados, None


def _linhas(dados):
    """(pos, bytes) por linha física, sem o \\r final; linhas em branco puladas (a posição se mantém)."""
    for pos, b in enumerate(dados.split(b"\n"), 1):
        b = b.rstrip(b"\r")
        if pos == 1 and b.startswith(b"\xef\xbb\xbf"):
            b = b[3:]
        if b.strip():
            yield pos, b


def _texto(dados):
    return dados.decode("utf-8-sig", errors="replace")


# ------------------------------------------------------------------ detecção


def detectar(dados, nome=""):
    """Devolve (formato, opcoes). Ambíguo ou desconhecido: ErroFormato com candidatos."""
    texto = _texto(dados[:262144])
    inicio = texto.lstrip()
    if not inicio:
        raise ErroFormato("arquivo vazio", motivo="vazio")
    ext = nome.lower().rsplit(".", 2)
    ext = [e for e in ext[1:] if e != "gz"]
    ext = ext[-1] if ext else ""
    if inicio[0] in "[{":
        try:
            todo = json.loads(_texto(dados))
        except ValueError:
            if inicio[0] == "{":
                return "jsonl", {}
            raise ErroFormato("JSON array inválido", motivo="falhou(json-invalido)") from None
        if isinstance(todo, list):
            return "json", {}
        return "json", {"lista": _chave_lista(todo)}
    primeiras = [ln for ln in texto.splitlines() if ln.strip()][:20]
    if primeiras and primeiras[0].startswith(("#separator", "#fields")):
        return "zeek", {}
    amostra = [ln for ln in primeiras if not ln.startswith("#")]
    n = max(1, len(amostra))
    if sum(bool(RX_5424.match(ln) or RX_3164.match(ln) or RX_ISO.match(ln)) for ln in amostra) / n >= 0.6:
        return "syslog", {}
    if sum(bool(RX_SQUID.match(ln)) for ln in amostra) / n >= 0.6:
        return "squid", {}
    candidatos = []
    delim = _csv_delim(amostra)
    if delim:
        candidatos.append(("tsv" if delim == "\t" else "csv", {"delimitador": delim}))
    if sum(len(RX_KV.findall(ln)) >= 2 for ln in amostra) / n >= 0.6:
        candidatos.append(("kv", {}))
    if len(candidatos) == 1:
        return candidatos[0]
    if len(candidatos) > 1:
        por_ext = [c for c in candidatos if c[0] == ext or (ext == "log" and c[0] == "kv")]
        if len(por_ext) == 1:
            return por_ext[0]
        raise ErroFormato("formato ambíguo", candidatos=[c[0] for c in candidatos])
    raise ErroFormato("formato desconhecido", motivo="formato-desconhecido", candidatos=list(FORMATOS))


def _csv_delim(amostra):
    if len(amostra) < 2:
        return None
    for d in (",", "\t", ";", "|"):
        try:
            linhas = list(csv.reader(amostra, delimiter=d))
        except csv.Error:
            continue
        cab = linhas[0]
        # Maioria das linhas com o número de colunas do cabeçalho: a linha malformada vira rejeitado, não
        # desqualifica o formato.
        iguais = sum(len(x) == len(cab) for x in linhas[1:]) / max(1, len(linhas) - 1)
        if len(cab) >= 2 and iguais >= 0.6 and all(c.strip() and not re.fullmatch(r"[-\d.:\s]+", c) for c in cab):
            return d
    return None


def _chave_lista(obj):
    for k in CHAVES_LISTA:
        if isinstance(obj.get(k), list):
            return k
    listas = [k for k, v in obj.items() if isinstance(v, list) and v and all(isinstance(x, dict) for x in v)]
    if len(listas) == 1:
        return listas[0]
    if len(listas) > 1:
        raise ErroFormato("objeto JSON com várias listas", candidatos=sorted(listas))
    return None  # o objeto é um registro só


# ------------------------------------------------------------------ leitores


def ler(dados, formato, opcoes=None):
    opcoes = opcoes or {}
    leitor = {"jsonl": _jsonl, "json": _json, "csv": _csv, "tsv": _csv, "zeek": _zeek, "syslog": _syslog,
              "squid": _squid, "kv": _kv}.get(formato)
    if leitor is None:
        raise ErroFormato(f"formato não suportado: {formato}", motivo="formato-desconhecido", candidatos=FORMATOS)
    if formato == "tsv":
        opcoes = {**opcoes, "delimitador": "\t"}
    return leitor(dados, opcoes)


def _jsonl(dados, _op):
    for pos, b in _linhas(dados):
        try:
            reg = json.loads(b.decode("utf-8"))
        except UnicodeDecodeError:
            yield pos, None, "utf8", _h(b)
            continue
        except ValueError:
            yield pos, None, "json-invalido", _h(b)
            continue
        if not isinstance(reg, dict):
            yield pos, None, "nao-objeto", _h(b)
            continue
        yield pos, reg, None, _h(b)


def _json(dados, op):
    try:
        todo = json.loads(_texto(dados))
    except ValueError as e:
        raise ErroFormato(f"JSON inválido: {type(e).__name__}", motivo="falhou(json-invalido)") from None
    if isinstance(todo, dict):
        chave = op.get("lista", _chave_lista(todo))
        regs = todo[chave] if chave else [todo]
    else:
        regs = todo
    for i, reg in enumerate(regs, 1):
        b = json.dumps(reg, sort_keys=True, ensure_ascii=False).encode("utf-8")
        if not isinstance(reg, dict):
            yield i, None, "nao-objeto", _h(b)
            continue
        yield i, reg, None, _h(b)


def _csv(dados, op):
    texto = _texto(dados)
    delim = op.get("delimitador") or _csv_delim([ln for ln in texto.splitlines() if ln.strip()][:20]) or ","
    leitor = csv.reader(io.StringIO(texto, newline=""), delimiter=delim)
    cab = None
    linhas_fisicas = texto.split("\n")
    anterior = 0
    while True:
        try:
            linha = next(leitor)
        except StopIteration:
            break
        except csv.Error:
            pos = leitor.line_num
            yield pos, None, "csv-invalido", _h(linhas_fisicas[pos - 1].encode() if pos <= len(linhas_fisicas)
                                                 else b"")
            anterior = pos
            continue
        pos = leitor.line_num
        bruto = "\n".join(linhas_fisicas[anterior:pos]).encode("utf-8")
        anterior = pos
        if not any(c.strip() for c in linha):
            continue
        if cab is None:
            cab = [c.strip() for c in linha]
            continue
        if len(linha) != len(cab):
            yield pos, None, "colunas", _h(bruto)
            continue
        yield pos, dict(zip(cab, linha)), None, _h(bruto)


def _zeek(dados, _op):
    sep, campos, vazio, unset = "\t", None, "(empty)", "-"
    for pos, b in _linhas(dados):
        try:
            ln = b.decode("utf-8")
        except UnicodeDecodeError:
            yield pos, None, "utf8", _h(b)
            continue
        if ln.startswith("#"):
            partes = ln.split(sep if not ln.startswith("#separator") else " ", 1)
            chave, resto = partes[0], partes[1] if len(partes) > 1 else ""
            if chave == "#separator":
                sep = resto.encode().decode("unicode_escape")
            elif chave == "#fields":
                campos = resto.split(sep)
            elif chave == "#empty_field":
                vazio = resto
            elif chave == "#unset_field":
                unset = resto
            continue
        if campos is None:
            yield pos, None, "zeek-sem-fields", _h(b)
            continue
        valores = ln.split(sep)
        if len(valores) != len(campos):
            yield pos, None, "colunas", _h(b)
            continue
        reg = {}
        for k, v in zip(campos, valores):
            if v == unset:
                continue
            reg[k] = "" if v == vazio else v
        yield pos, reg, None, _h(b)


def _pri(reg, pri):
    if pri is not None:
        p = int(pri)
        reg.update({"pri": p, "facility": p // 8, "severity": p % 8})


def _syslog(dados, op):
    ano = int(op.get("ano") or 1970)
    for pos, b in _linhas(dados):
        try:
            ln = b.decode("utf-8")
        except UnicodeDecodeError:
            yield pos, None, "utf8", _h(b)
            continue
        reg = {}
        m = RX_5424.match(ln)
        if m:
            _pri(reg, m.group(1))
            reg["versao"] = int(m.group(2))
            for k, v in zip(("timestamp", "host", "app", "pid", "msgid"), m.groups()[2:7]):
                if v != "-":
                    reg[k] = v
            if m.group(8) != "-":
                reg["sd"] = _sd(m.group(8))
            if m.group(9) is not None:
                reg["msg"] = m.group(9).lstrip("﻿")
            reg["formato_syslog"] = "rfc5424"
        else:
            m = RX_3164.match(ln) or RX_ISO.match(ln)
            if not m:
                yield pos, None, "syslog-invalido", _h(b)
                continue
            _pri(reg, m.group(1))
            ts = m.group(2)
            if ts[0].isalpha():
                mes, dia, hora = ts[:3], int(ts[4:6]), ts[7:]
                reg["timestamp"] = f"{ano:04d}-{MESES.get(mes, 1):02d}-{dia:02d}T{hora}"
                reg["formato_syslog"] = "rfc3164"
            else:
                reg["timestamp"] = ts
                reg["formato_syslog"] = "iso"
            reg["host"], reg["app"] = m.group(3), m.group(4)
            if m.group(5):
                reg["pid"] = m.group(5)
            reg["msg"] = m.group(6)
        kv = _pares(reg.get("msg") or "")
        if kv:
            reg["kv"] = kv
        yield pos, reg, None, _h(b)


def _sd(texto):
    out = {}
    for bloco in re.findall(r"\[((?:[^\]\\]|\\.)*)\]", texto):
        partes = bloco.split(" ", 1)
        out[partes[0]] = _pares(partes[1] if len(partes) > 1 else "")
    return out


def _pares(texto):
    out = {}
    for k, v in RX_KV.findall(texto):
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1].replace('\\"', '"')
        out.setdefault(k, v)
    return out


def _kv(dados, _op):
    for pos, b in _linhas(dados):
        try:
            ln = b.decode("utf-8")
        except UnicodeDecodeError:
            yield pos, None, "utf8", _h(b)
            continue
        pares = _pares(ln)
        if not pares:
            yield pos, None, "kv-sem-pares", _h(b)
            continue
        m = RX_KV.search(ln)
        prefixo = ln[:m.start()].strip() if m else ""
        if prefixo:
            pares["_prefixo"] = prefixo
            m_ts = RX_TS_PREFIXO.match(prefixo)
            if m_ts and "timestamp" not in pares:
                pares["timestamp"] = m_ts.group(1)
        yield pos, pares, None, _h(b)


def _squid(dados, _op):
    for pos, b in _linhas(dados):
        try:
            ln = b.decode("utf-8")
        except UnicodeDecodeError:
            yield pos, None, "utf8", _h(b)
            continue
        m = RX_SQUID.match(ln)
        if not m:
            yield pos, None, "squid-invalido", _h(b)
            continue
        reg = {k: v for k, v in zip(CAMPOS_SQUID, m.groups()) if v not in (None, "-")}
        yield pos, reg, None, _h(b)
