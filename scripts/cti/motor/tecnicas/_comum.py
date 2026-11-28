"""Núcleo comum das técnicas analíticas stdlib (ADR 0011; spec §7). Não é técnica: não tem `ID`.

Convenções que toda técnica deste diretório segue:
- `executar(eventos, params, ctx)` recebe a lista já filtrada e devolve o dicionário de `saida()`.
- Campo de evento (`spec`): nome normalizado em `campos` (`usuario`, `dst_ip`), atributo do topo (`fonte`,
  `classe`, `acao`, `resultado`), ou entidade (`ent:<tipo>` ou `ent:<tipo>:<papel>`). Lista = chave composta
  (`a|b`), nula se alguma parte faltar.
- Ordem determinística (NF-04): itens por (-escore, chave); floats arredondados a 6 casas.
- Entrada `parcial(truncado)` é sinalizada pelo runner em `ctx["truncado"]` ou `ctx["execucao_entrada"]`;
  contagem, prevalência, first seen, baseline e ausência saem `insuficiente(entrada-truncada)` (R-T2).
- Chaves extras da saída, além do contrato: `insuficiente` (motivo ou None), `avisos` (p.ex.
  `pre_requisito_ausente(<id>)`, ADR 0006) e `detalhe` (agregados próprios da técnica).
"""
import math
from datetime import datetime, timezone

TOPO = ("fonte", "classe", "acao", "resultado", "ev_ref", "ts")
ESCALA_MAD = 1.4826  # MAD -> desvio-padrão sob normalidade; declarada no aprendizado
MAX_EV_REFS = 20


class ErroParametro(ValueError):
    pass


# --- tempo ---------------------------------------------------------------------------------------------------

def epoch(ts):
    if ts in (None, ""):
        return None
    return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


# --- acesso a campos -----------------------------------------------------------------------------------------

def valor(ev, spec):
    """Valor de `spec` no evento (texto) ou None. Lista = chave composta."""
    if spec is None:
        return "*"
    if isinstance(spec, (list, tuple)):
        partes = [valor(ev, s) for s in spec]
        return None if any(p is None for p in partes) else "|".join(partes)
    if spec in TOPO:
        v = ev.get(spec)
    elif spec.startswith("ent:"):
        _, _, resto = spec.partition(":")
        tipo, _, papel = resto.partition(":")
        v = None
        for e in ev.get("entidades") or []:
            if e.get("tipo") == tipo and (not papel or e.get("papel") == papel):
                v = e.get("valor")
                break
    else:
        v = (ev.get("campos") or {}).get(spec)
    if v in (None, ""):
        return None
    return str(v)


def numero(ev, spec):
    v = valor(ev, spec)
    try:
        return float(v) if v is not None else None
    except ValueError:
        return None


# --- estatística ---------------------------------------------------------------------------------------------

def r6(x):
    if x is None or (isinstance(x, float) and (math.isnan(x) or math.isinf(x))):
        return None
    return round(float(x), 6)


def mediana(xs):
    s = sorted(xs)
    n = len(s)
    if not n:
        return None
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2.0


def quantil(xs, q):
    """Quantil com interpolação linear (tipo 7, o padrão do R e do numpy)."""
    s = sorted(xs)
    if not s:
        return None
    h = (len(s) - 1) * q
    lo = math.floor(h)
    hi = min(lo + 1, len(s) - 1)
    return s[lo] + (h - lo) * (s[hi] - s[lo])


def mad(xs, m=None):
    """MAD bruto (sem escala), como o `mad` do DuckDB; a escala é aplicada e declarada por quem usa."""
    if not xs:
        return None
    m = mediana(xs) if m is None else m
    return mediana([abs(x - m) for x in xs])


def media(xs):
    return sum(xs) / len(xs) if xs else None


def desvio(xs):
    if len(xs) < 2:
        return 0.0
    m = media(xs)
    return math.sqrt(sum((x - m) ** 2 for x in xs) / (len(xs) - 1))


# --- parâmetros ----------------------------------------------------------------------------------------------

def validar(params, espec):
    """Aplica padrões e valida faixas declaradas (as mesmas do `tecnicas.yaml`). Parâmetro desconhecido é erro."""
    params = dict(params or {})
    params.pop("filtro", None)  # aplicado pelo runner antes da técnica
    out = {}
    desconhecidos = sorted(set(params) - set(espec))
    if desconhecidos:
        raise ErroParametro(f"parâmetro desconhecido: {', '.join(desconhecidos)}")
    for nome, e in espec.items():
        v = params.get(nome, e.get("padrao"))
        if v is None:
            if e.get("obrigatorio"):
                raise ErroParametro(f"parâmetro obrigatório ausente: {nome}")
            out[nome] = None
            continue
        tipo = e.get("tipo")
        if tipo in ("inteiro", "numero"):
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ErroParametro(f"{nome}: esperava número, veio {v!r}")
            if tipo == "inteiro" and int(v) != v:
                raise ErroParametro(f"{nome}: esperava inteiro, veio {v!r}")
            lo, hi = (e.get("faixa") or [None, None])
            if (lo is not None and v < lo) or (hi is not None and v > hi):
                raise ErroParametro(f"{nome}={v} fora da faixa [{lo}, {hi}]")
        elif tipo == "enum" and v not in e["valores"]:
            raise ErroParametro(f"{nome}={v!r} fora de {e['valores']}")
        elif tipo == "booleano" and not isinstance(v, bool):
            raise ErroParametro(f"{nome}: esperava booleano")
        elif tipo == "lista" and not isinstance(v, list):
            raise ErroParametro(f"{nome}: esperava lista")
        elif tipo == "mapa" and not isinstance(v, dict):
            raise ErroParametro(f"{nome}: esperava mapa")
        elif tipo == "campo" and not isinstance(v, (str, list)):
            raise ErroParametro(f"{nome}: esperava campo ou lista de campos")
        elif tipo == "texto" and not isinstance(v, str):
            raise ErroParametro(f"{nome}: esperava texto")
        out[nome] = v
    return out


def truncado(ctx):
    ctx = ctx or {}
    return bool(ctx.get("truncado")) or str(ctx.get("execucao_entrada") or "").startswith("parcial(truncado")


# --- saída ---------------------------------------------------------------------------------------------------

def refs(evs, maximo=MAX_EV_REFS):
    return sorted({e["ev_ref"] for e in evs if e.get("ev_ref")})[:maximo]


def ordenar(itens):
    return sorted(itens, key=lambda i: (-(i.get("escore") if i.get("escore") is not None else -1e18),
                                        str(i.get("chave"))))


def saida(itens, n_total, denominador=None, aprendizado=None, corte=None, podados=None, notas=None,
          insuficiente=None, avisos=None, detalhe=None, observacao=None):
    if observacao is None:
        observacao = "observado" if itens and not insuficiente else "nao-observado"
    return {"itens": itens, "n_total": n_total, "denominador": denominador, "aprendizado": aprendizado,
            "corte": corte, "podados": dict(sorted((podados or {}).items())), "observacao": observacao,
            "notas": list(notas or []), "insuficiente": insuficiente, "avisos": sorted(set(avisos or [])),
            "detalhe": detalhe or {}}


def vazio_insuficiente(motivo, denominador=None, aprendizado=None, notas=None, avisos=None, detalhe=None):
    return saida([], 0, denominador=denominador, aprendizado=aprendizado, notas=notas,
                 insuficiente=motivo, avisos=avisos, detalhe=detalhe, observacao="nao-observado")


# --- janelas -------------------------------------------------------------------------------------------------

def janelas(params, eventos, padrao_avaliacao_s):
    """(apr_de, apr_ate, aval_de, aval_ate, derivado) em epoch.

    `aprendizado: {de, ate}` declarado vence. Sem ele, a avaliação é o último `padrao_avaliacao_s` da entrada e o
    aprendizado é tudo antes, marcado `derivado` (o especialista vê que não foi declarado)."""
    ts = [epoch(e.get("ts")) for e in eventos if e.get("ts")]
    if not ts:
        return None, None, None, None, True
    t_min, t_max = min(ts), max(ts)
    apr = params.get("aprendizado") or {}
    if apr.get("de") or apr.get("ate"):
        de = epoch(apr.get("de")) if apr.get("de") else t_min
        ate = epoch(apr.get("ate")) if apr.get("ate") else t_max
        aval = params.get("avaliacao") or {}
        a_de = epoch(aval.get("de")) if aval.get("de") else ate
        a_ate = epoch(aval.get("ate")) if aval.get("ate") else t_max + 1e-3
        return de, ate, a_de, a_ate, False
    ate = t_max - padrao_avaliacao_s
    return t_min, ate, ate, t_max + 1e-3, True


# --- série regular (op.serie simplificada) -------------------------------------------------------------------

def metrica_de(metrica):
    """`contagem` | `soma:<campo>` | `distintos:<campo>`."""
    if metrica == "contagem":
        return "contagem", None
    tipo, _, campo = str(metrica).partition(":")
    if tipo in ("soma", "distintos") and campo:
        return tipo, campo
    raise ErroParametro(f"métrica inválida: {metrica!r} (use contagem, soma:<campo> ou distintos:<campo>)")


def serie(eventos, entidade, metrica, bucket_s):
    """Agrega por (entidade, bucket). Devolve (valores{(ent, b): x}, cobertos{b}, evs{(ent, b): [ev]}).

    `cobertos` são os buckets com pelo menos um evento na entrada, de qualquer entidade: é o proxy de cobertura
    usado quando o caso não declara a cobertura por bucket. Bucket fora dele é buraco, não zero."""
    tipo, campo = metrica_de(metrica)
    acum, evs, cobertos = {}, {}, set()
    for ev in eventos:
        t = epoch(ev.get("ts"))
        if t is None:
            continue
        b = int(t // bucket_s) * bucket_s
        cobertos.add(b)
        ent = valor(ev, entidade)
        if ent is None:
            continue
        k = (ent, b)
        if tipo == "contagem":
            acum[k] = acum.get(k, 0) + 1
        elif tipo == "soma":
            x = numero(ev, campo)
            if x is None:
                continue
            acum[k] = acum.get(k, 0) + x
        else:
            v = valor(ev, campo)
            if v is None:
                continue
            acum.setdefault(k, set()).add(v)
        evs.setdefault(k, []).append(ev)
    valores = {k: (len(v) if isinstance(v, set) else v) for k, v in acum.items()}
    return valores, cobertos, evs


def grade(inicio, fim, bucket_s):
    """Buckets regulares [inicio, fim)."""
    b0 = int(inicio // bucket_s) * bucket_s
    out, b = [], b0
    while b < fim:
        out.append(b)
        b += bucket_s
    return out


# --- ordem entre eventos (R-T3) ------------------------------------------------------------------------------

DESCONHECIDA = "desconhecida"


def tolerancia(fa, fb, tolerancias, mesma_fonte_s=0.0):
    """Tolerância de relógio entre duas fontes (mapa `a|b` de `temporal.relogio`); sem medida, `desconhecida`."""
    if fa == fb:
        return float(mesma_fonte_s)
    v = (tolerancias or {}).get("|".join(sorted([str(fa), str(fb)])))
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return DESCONHECIDA
    return float(v)


def relacao_temporal(ta, fa, tb, fb, tolerancias, mesma_fonte_s=0.0):
    """('precede' | 'sucede' | 'indeterminada', Δt, tolerância). Nunca causal: base `correlacao-temporal`."""
    tol = tolerancia(fa, fb, tolerancias, mesma_fonte_s)
    dt = tb - ta
    if tol == DESCONHECIDA or abs(dt) <= tol:
        return "indeterminada", dt, tol
    return ("precede" if dt > 0 else "sucede"), dt, tol


def extremos(eventos):
    """[ts mais antigo, ts mais recente] da entrada (por instante, não por texto), ou None."""
    evs = [e for e in eventos if e.get("ts")]
    if not evs:
        return None
    return [min(evs, key=lambda e: epoch(e["ts"]))["ts"], max(evs, key=lambda e: epoch(e["ts"]))["ts"]]
