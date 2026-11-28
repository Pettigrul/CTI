"""Catálogo `knowledge/curado/tecnicas.yaml`: schema, IDs, dependências, módulos, estratégias e receitas."""
import importlib
import json
import pkgutil
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CURADO = ROOT / "knowledge" / "curado"

from cti import miniyaml  # noqa: E402
from cti.motor import receitas  # noqa: E402
from cti.motor.tecnicas import _comum as C  # noqa: E402

CAT = miniyaml.load(CURADO / "tecnicas.yaml")
SCHEMA = json.loads((CURADO / "tecnicas.schema.json").read_text(encoding="utf-8"))
IDS = {t["id"] for t in CAT["tecnicas"]}
POR_ID = {t["id"]: t for t in CAT["tecnicas"]}

# Técnicas que este bloco implementa em stdlib (as demais são de outras frentes do motor).
STDLIB_DESTE_BLOCO = {
    "estatistica.baseline-robusto", "estatistica.anomalia-sazonal", "estatistica.anomalia-multivariada",
    "raridade.first-seen", "raridade.prevalencia", "raridade.poda-hubs", "temporal.periodicidade",
    "temporal.perfil-horario", "temporal.mudanca-regime", "temporal.relogio", "temporal.timeline",
    "sequencia.ausencia", "correlacao.indicadores", "correlacao.tolerante"}
ESTRATEGIAS = {"afunilar", "expandir-por-pivo", "varrer", "comparar-com-baseline", "comparar-com-par",
               "reconstruir-em-timeline", "reaplicar-ao-passado", "revisitar", "rastrear-para-tras",
               "rastrear-para-frente"}
RECEITAS = {"password-spray", "brute-force", "mfa-fatigue", "impossible-travel", "dga", "tunelamento-dns",
            "beaconing-c2", "fan-out-lateral", "privilegio-cloud", "exfil-volume", "lolbin-rara",
            "parent-child-rara", "kerberoasting", "conta-nova-privilegiada"}
ONDA_1 = {"estatistica.stacking", "raridade.prevalencia", "raridade.first-seen", "estatistica.baseline-robusto",
          "temporal.relogio", "temporal.timeline", "sequencia.ordenada", "sequencia.ausencia",
          "correlacao.mecanismo", "correlacao.tolerante", "correlacao.indicadores", "grafo.ego",
          "grafo.rastreio-tras", "grafo.rastreio-frente", "raridade.prioridade-aresta", "raridade.poda-hubs",
          "grafo.requer-prove", "cobertura.sonda"}


# --- validador mínimo de JSON Schema (o subconjunto que tecnicas.schema.json usa; sem dependência) ------------

_TIPOS = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}


def _tipo_ok(v, t):
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "number":
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    return isinstance(v, _TIPOS[t])


def validar_schema(v, s, raiz=None, caminho="$"):
    raiz = raiz or s
    erros = []
    if "$ref" in s:
        alvo = raiz
        for parte in s["$ref"].lstrip("#/").split("/"):
            alvo = alvo[parte]
        return validar_schema(v, alvo, raiz, caminho)
    if "type" in s:
        tipos = s["type"] if isinstance(s["type"], list) else [s["type"]]
        if not any(_tipo_ok(v, t) for t in tipos):
            return [f"{caminho}: tipo {type(v).__name__} fora de {tipos}"]
    if "enum" in s and v not in s["enum"]:
        erros.append(f"{caminho}: {v!r} fora de {s['enum']}")
    if isinstance(v, str):
        if "pattern" in s and not re.search(s["pattern"], v):
            erros.append(f"{caminho}: {v!r} não casa {s['pattern']}")
        if len(v) < s.get("minLength", 0):
            erros.append(f"{caminho}: curto demais")
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        if "minimum" in s and v < s["minimum"]:
            erros.append(f"{caminho}: {v} < {s['minimum']}")
        if "maximum" in s and v > s["maximum"]:
            erros.append(f"{caminho}: {v} > {s['maximum']}")
    if isinstance(v, list):
        if len(v) < s.get("minItems", 0) or len(v) > s.get("maxItems", 10 ** 9):
            erros.append(f"{caminho}: {len(v)} itens fora de [{s.get('minItems')}, {s.get('maxItems')}]")
        if "items" in s:
            for i, x in enumerate(v):
                erros += validar_schema(x, s["items"], raiz, f"{caminho}[{i}]")
    if isinstance(v, dict):
        for k in s.get("required", []):
            if k not in v:
                erros.append(f"{caminho}: falta {k}")
        props = s.get("properties", {})
        for k, x in v.items():
            if k in props:
                erros += validar_schema(x, props[k], raiz, f"{caminho}.{k}")
            elif s.get("additionalProperties") is False:
                erros.append(f"{caminho}: chave não prevista {k}")
            elif isinstance(s.get("additionalProperties"), dict):
                erros += validar_schema(x, s["additionalProperties"], raiz, f"{caminho}.{k}")
    return erros


def test_validador_de_schema_recusa_entrada_invalida():
    ruim = json.loads(json.dumps(CAT))
    ruim["tecnicas"][0]["id"] = "comportamental.x"
    del ruim["tecnicas"][1]["serve_a"]
    ruim["tecnicas"][2]["onda"] = 9
    erros = validar_schema(ruim, SCHEMA)
    assert any("comportamental.x" in e for e in erros) and any("falta serve_a" in e for e in erros)
    assert any("9 > 3" in e for e in erros)


def test_catalogo_valido_pelo_schema():
    assert validar_schema(CAT, SCHEMA) == []


def test_miniyaml_igual_a_pyyaml():
    yaml = pytest.importorskip("yaml")
    texto = (CURADO / "tecnicas.yaml").read_text(encoding="utf-8")
    assert miniyaml.loads(texto) == yaml.safe_load(texto)


# --- conteúdo -------------------------------------------------------------------------------------------------

def test_31_tecnicas_ids_unicos_e_familias():
    ids = [t["id"] for t in CAT["tecnicas"]]
    assert len(ids) == 31 and len(set(ids)) == 31
    assert {i.split(".")[0] for i in ids} == set(CAT["familias"])
    assert {t["id"] for t in CAT["tecnicas"] if t["onda"] == 1} == ONDA_1


def test_depende_de_cita_so_catalogo_ou_operacao():
    ops = {o["id"] for o in CAT["operacoes"]}
    for t in CAT["tecnicas"]:
        fora = set(t["depende_de"]) - IDS - ops
        assert not fora, (t["id"], fora)
        assert t["id"] not in t["depende_de"]


def test_depende_de_sem_ciclo():
    visitando, feitos = set(), set()

    def visita(i):
        assert i not in visitando, f"ciclo em {i}"
        if i in feitos or i not in POR_ID:
            return
        visitando.add(i)
        for d in POR_ID[i]["depende_de"]:
            visita(d)
        visitando.discard(i)
        feitos.add(i)

    for i in IDS:
        visita(i)


def test_serve_a_so_capacidades_do_catalogo():
    caps = {c["id"] for c in miniyaml.load(CURADO / "capacidades.yaml")["capacidades"]}
    for t in CAT["tecnicas"]:
        assert set(t["serve_a"]) <= caps, t["id"]


def test_controle_teste_aponta_arquivo_existente():
    for t in CAT["tecnicas"]:
        if t["controle"].get("teste"):
            assert (ROOT / t["controle"]["teste"]).exists(), t["id"]


# --- módulos implementados ------------------------------------------------------------------------------------

def _modulos():
    pacote = importlib.import_module("cti.motor.tecnicas")
    out = {}
    for info in pkgutil.iter_modules(pacote.__path__):
        if info.name.startswith("_"):
            continue
        m = importlib.import_module(f"cti.motor.tecnicas.{info.name}")
        if isinstance(getattr(m, "ID", None), str):
            out[m.ID] = m
    return out


def test_todo_modulo_tem_id_do_catalogo_e_mesma_versao():
    for tid, m in _modulos().items():
        assert tid in IDS, f"{m.__name__}: ID fora do catálogo"
        assert m.VERSAO == POR_ID[tid]["versao"], tid
        tipos = {e["tipo"] for e in POR_ID[tid]["executores"]}
        runtimes = {e.get("runtime") for e in POR_ID[tid]["executores"]}
        assert "stdlib" not in m.EXECUTORES or "stdlib" in runtimes or "LLM+V" in tipos, tid


def test_tecnicas_deste_bloco_implementadas():
    mods = _modulos()
    assert STDLIB_DESTE_BLOCO <= set(mods)
    for tid in STDLIB_DESTE_BLOCO:
        assert mods[tid].EXECUTORES == ("stdlib",)
        assert POR_ID[tid]["controle"].get("teste"), tid


def test_parametros_do_modulo_espelham_o_catalogo():
    for tid, m in _modulos().items():
        if not hasattr(m, "PARAMETROS"):
            continue
        cat = POR_ID[tid]["parametros"]
        assert set(cat) == set(m.PARAMETROS), (tid, set(cat) ^ set(m.PARAMETROS))
        for nome, e in m.PARAMETROS.items():
            for campo in ("tipo", "padrao", "faixa", "valores", "obrigatorio"):
                if campo in e:
                    assert cat[nome].get(campo) == (list(e[campo]) if isinstance(e[campo], tuple) else e[campo]), \
                        (tid, nome, campo)


# --- estratégias e receitas -----------------------------------------------------------------------------------

def test_estrategias():
    assert {e["id"] for e in CAT["estrategias"]} == ESTRATEGIAS
    for e in CAT["estrategias"]:
        assert set(e["tecnicas_tipicas"]) <= IDS, e["id"]


def test_receitas_citam_tecnica_e_parametros_validos():
    assert {r["id"] for r in CAT["receitas"]} == RECEITAS
    mods = _modulos()
    for r in CAT["receitas"]:
        assert r["tecnica"] in IDS, r["id"]
        params = dict(r["parametros"])
        params.pop("filtro", None)
        assert set(params) <= set(POR_ID[r["tecnica"]]["parametros"]), (r["id"], set(params))
        m = mods.get(r["tecnica"])
        if m is not None and m.__name__.split(".")[-1] in {x.replace(".", "_").replace("-", "_")
                                                             for x in STDLIB_DESTE_BLOCO}:
            C.validar(r["parametros"], m.PARAMETROS)  # faixas e nomes que o código aceita


def test_resolver_receita():
    tid, p = receitas.resolver("password-spray")
    assert tid == "estatistica.stacking" and p["contar_distintos"] == "usuario" and p["chave"] == ["src_ip"]
    tid, p = receitas.resolver("beaconing-c2", sobrepor={"limiar": 0.9})
    assert tid == "temporal.periodicidade" and p["limiar"] == 0.9 and p["min_conexoes"] == 20
    p["filtro"]["classe"].append("x")  # cópia: não contamina o catálogo em cache
    assert receitas.resolver("beaconing-c2")[1]["filtro"]["classe"] == ["rede", "http"]
    assert [r[0] for r in receitas.listar()][0] == "password-spray"
    with pytest.raises(receitas.ReceitaDesconhecida):
        receitas.resolver("inexistente")


def test_receita_roda_ponta_a_ponta_na_tecnica():
    sys.path.insert(0, str(Path(__file__).parent / "fixtures" / "tecnicas"))
    import sinteticos as S
    from cti.evento import casa_filtro

    g, evs = S.Gerador(), []
    t = S.T0
    while t < S.T0 + S.D:
        evs.append(g.ev(t, fonte="proxy", classe="rede", src_ip="192.0.2.10", dst_ip="203.0.113.5", bytes_out=512))
        t += 300
    for k in range(30):
        evs.append(g.ev(S.T0 + k * 977, fonte="proxy", classe="rede", src_ip=f"192.0.2.{20 + k}",
                        dst_ip="198.51.100.1", bytes_out=100 + k))
    tid, p = receitas.resolver("beaconing-c2")
    mod = _modulos()[tid]
    filtrados = [e for e in evs if casa_filtro(e, p["filtro"])]
    out = mod.executar(filtrados, p, {})
    assert [i["chave"] for i in out["itens"]] == ["192.0.2.10->203.0.113.5"]
