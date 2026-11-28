"""Disponibilidade calculada e medida (ADR 0022; spec §10 "Disponibilidade"; contratos §6.5, §6.13).

Duas camadas:
- **runtime/instalação**: `.cti/disponibilidade/<runtime>.json` (de `CTI_ESTADO`, fora do git), gravado por `medir()`
  (chamado pelo `doctor`); sem o arquivo, as capacidades de runtime ficam `nao-verificada`. Dependências (`duckdb`) e
  ferramentas (`motorctl`, `detctl`, `fonte`, `kbctl`, `dorkctl`) são conferidas na hora.
- **caso**: dados ingeridos (`raw/telemetria/`, `work/`, evidências de telemetria), fontes, base de autorização.

Os pré-requisitos vêm do dado que já existe: `requer` de `capacidades.yaml`, `executores` de `tecnicas.yaml`
(`depende_de` é ordem, não disponibilidade: vira `pre_requisito_ausente` no resultado, ADR 0011) e `requer` das fichas
`skill.yaml`. Estados: disponivel | fallback(<classe>: <valor>) | degradada(...) | indisponivel(...) | nao-verificada.
`indisponivel(runtime: …)` só para `deny` e restrições permanentes; o resto da falta de camada é `degradada`.
Nada aqui bloqueia (ADR 0006): o resultado avisa e sugere alternativa.
"""
import importlib.util
import json
import os
import re
import shutil
from pathlib import Path

from . import ROOT, agora, estado_dir, forma_estado, knowledge_dir

RUNTIMES = ("claude", "codex", "pi", "agy")
BINARIOS = {"claude": "claude", "codex": "codex", "pi": "pi", "agy": "agy"}
CAP_RUNTIME = ("hook-pre-tool", "deny-nativo", "subagente-restrito", "revisao-isolada", "executor-de-lote",
               "mcp-env-isolado", "web-interceptada")
SEV = {"disponivel": 0, "fallback": 1, "nao-verificada": 2, "degradada": 3, "indisponivel": 4}
FERRAMENTAS = {"motorctl": "scripts/motorctl", "detctl": "scripts/detctl", "fonte": "scripts/fonte",
               "kbctl": "scripts/kbctl", "dorkctl": ".agents/skills/google-dorking/scripts/dorkctl.py"}
MCP_TI = ("gti", "virustotal", "shodan", "censys", "urlscan", "cti-extra", "darknet", "whoisxml")
CAP_RX = re.compile(r"^C\d{1,2}$")


def forma(estado, classe=None, valor=None):
    return estado if not classe else f"{estado}({classe}: {valor})"


def item(estado, classe=None, valor=None):
    return {"estado": forma(estado, classe, valor), "motivos": [forma(estado, classe, valor)] if classe else []}


def pior(itens):
    itens = [i for i in itens if i]
    if not itens:
        return item("disponivel")
    m = max(itens, key=lambda i: SEV[forma_estado(i["estado"])[0]])
    motivos = [x for i in itens for x in i["motivos"] if forma_estado(x)[0] != "disponivel"]
    return {"estado": m["estado"], "motivos": list(dict.fromkeys(motivos))}


def melhor(itens):
    itens = [i for i in itens if i]
    return min(itens, key=lambda i: SEV[forma_estado(i["estado"])[0]]) if itens else None


# ---------- instalação ----------
def _modulo_disponivel(nome):
    """Módulo importável no Python atual ou no venv do motor (scripts/motor/.venv), sem importar nada."""
    try:
        if importlib.util.find_spec(nome) is not None:
            return True
    except (ImportError, ValueError):
        pass
    alvo = nome.replace("-", "_").lower()
    for sp in (ROOT / "scripts" / "motor" / ".venv").glob("lib/python*/site-packages"):
        if (sp / alvo).exists() or any(sp.glob(f"{alvo}-*.dist-info")):
            return True
    return False


def dependencias():
    return {"duckdb": _modulo_disponivel("duckdb")}


def ferramentas():
    return {n: (ROOT / p).exists() for n, p in FERRAMENTAS.items()}


def _mcp_ti():
    p = ROOT / ".mcp.json"
    if not p.exists():
        return []
    try:
        servidores = json.loads(p.read_text(encoding="utf-8")).get("mcpServers", {})
    except json.JSONDecodeError:
        return []
    return sorted(s for s in servidores if any(k in s.lower() for k in MCP_TI))


# ---------- camada de runtime ----------
def runtime_atual():
    if os.environ.get("CTI_RUNTIME"):
        return os.environ["CTI_RUNTIME"]
    if os.environ.get("CLAUDECODE") or os.environ.get("CLAUDE_PROJECT_DIR"):
        return "claude"
    if any(k.startswith("CODEX_") for k in os.environ):
        return "codex"
    return "claude"


def _arquivo_runtime(runtime):
    return estado_dir() / "disponibilidade" / f"{runtime}.json"


def ler_runtime(runtime):
    p = _arquivo_runtime(runtime)
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None


def capacidades_runtime(runtime):
    medido = ler_runtime(runtime) or {}
    caps = medido.get("capacidades") or {}
    out = {}
    for c in CAP_RUNTIME:
        e = caps.get(c)
        if e:
            out[c] = {"estado": e.get("estado", "nao-verificada"), "motivos": [e["motivo"]] if e.get("motivo") else [],
                      "em": e.get("em"), "verificacao": e.get("verificacao")}
        else:
            out[c] = {"estado": "nao-verificada", "motivos": [f"runtime: não medido; rode `doctor.sh --smoke {runtime}`"],
                      "em": None, "verificacao": None}
    return out


# ---------- pré-requisitos ----------
def _base_caso(caso_dir):
    p = Path(caso_dir) / "case.md"
    m = re.search(r"^base_autorizacao:\s*(.*)$", p.read_text(encoding="utf-8"), re.M) if p.exists() else None
    return (m.group(1).strip() if m else "")


def _telemetria_no_caso(caso_dir):
    caso_dir = Path(caso_dir)
    for sub in ("raw/telemetria", "work"):
        d = caso_dir / sub
        if d.exists() and any(f.is_file() and f.suffix not in (".lock",) for f in d.rglob("*")
                              if "revisao" not in f.parts and f.name != "journal.jsonl"):
            return True
    led = caso_dir / "ledger.jsonl"
    if led.exists():
        for x in led.read_text(encoding="utf-8").splitlines():
            if '"evidencia"' in x and ('"telemetria"' in x or '"n_ok"' in x):
                r = json.loads(x)
                if r.get("tipo") == "evidencia" and (r.get("classe") == "telemetria" or (r.get("n_ok") or 0) > 0):
                    return True
    return False


def _motor(deps, ferr):
    if not ferr.get("motorctl"):
        return item("indisponivel", "ferramenta", "motorctl")
    if not deps.get("duckdb"):
        return item("fallback", "dependencia", "duckdb")
    return item("disponivel")


def requisito(req, ctx):
    """Resolve um pré-requisito `classe:valor`. `ctx`: deps, ferr, runtime_caps, caso_dir. None = camada não avaliada."""
    classe, _, valor = str(req).partition(":")
    deps, ferr, caso = ctx["deps"], ctx["ferr"], ctx.get("caso_dir")
    if classe == "ferramenta":
        if valor == "motor":
            return _motor(deps, ferr)
        if valor == "fonte-ou-motor":
            return item("disponivel") if ferr.get("fonte") else _motor(deps, ferr)
        if valor in ("mcp-ti", "dorkctl-ou-mcp-ti"):
            if valor.startswith("dorkctl") and ferr.get("dorkctl"):
                return item("disponivel")
            mcp = _mcp_ti()
            if not mcp:
                return item("indisponivel", "ferramenta", "mcp-ti sem servidor em .mcp.json")
            return item("nao-verificada", "runtime", "mcp-ti configurado; chaves e conexão sem teste de fumaça")
        if valor in FERRAMENTAS:
            return item("disponivel") if ferr.get(valor) else item("indisponivel", "ferramenta", valor)
        return item("nao-verificada", "ferramenta", f"{valor} sem verificador")
    if classe == "dependencia":
        return item("disponivel") if _modulo_disponivel(valor) else item("indisponivel", "dependencia", valor)
    if classe == "conhecimento":
        from .kb import fontes_da_classe, registros
        if (knowledge_dir() / "curado" / f"{valor}.yaml").exists() or any(registros(f) for f in fontes_da_classe(valor)):
            return item("disponivel")
        return item("indisponivel", "conhecimento", valor)
    if classe == "runtime":
        c = ctx["runtime_caps"].get(valor)
        return {"estado": c["estado"], "motivos": c["motivos"]} if c else item("nao-verificada", "runtime", valor)
    if classe == "dado":
        if caso is None:
            return None
        if valor == "telemetria-no-caso":
            return item("disponivel") if _telemetria_no_caso(caso) else \
                item("indisponivel", "dado", "telemetria não ingerida no caso (motorctl ingerir)")
        return item("nao-verificada", "dado", valor)
    if classe == "autorizacao":
        if caso is None:
            return None
        base = _base_caso(caso)
        if not base or base.lower() in ("a definir", "_a definir_"):
            return item("indisponivel", "autorizacao", "base do caso não definida")
        if valor == "ativo-proprio":
            from .comandos.entre_casos import inventario, proprios_da_base
            if not (inventario() or proprios_da_base(base)):
                return item("nao-verificada", "autorizacao", "base sem ativo próprio identificável nem inventário")
        return item("disponivel")
    if classe == "permissao":
        return item("nao-verificada", "permissao", valor)
    return item("nao-verificada", classe or "desconhecida", valor or req)


def tecnica(t, ctx):
    """Estado de uma técnica analítica pelos executores (o melhor executor vale)."""
    deps, ferr = ctx["deps"], ctx["ferr"]
    execs = t.get("executores") or []
    opcoes = []
    ld = [e for e in execs if (e.get("tipo") if isinstance(e, dict) else e) == "L-D"]
    if ld:
        rts = {e.get("runtime") for e in ld if isinstance(e, dict) and e.get("runtime")} or {"duckdb"}
        if not ferr.get("motorctl"):
            opcoes.append(item("indisponivel", "ferramenta", "motorctl"))
        elif deps.get("duckdb") or rts == {"stdlib"}:
            opcoes.append(item("disponivel"))
        elif "stdlib" in rts:
            opcoes.append(item("fallback", "dependencia", "duckdb"))
        else:
            opcoes.append(item("indisponivel", "dependencia", "duckdb"))
    for e in execs:
        tipo = e.get("tipo") if isinstance(e, dict) else e
        if tipo == "L-F":
            dep = (e.get("dependencia") if isinstance(e, dict) else None) or "?"
            opcoes.append(item("disponivel") if dep != "?" and _modulo_disponivel(dep)
                          else item("indisponivel", "dependencia", dep))
        elif tipo in ("N:S", "N:D"):
            plat = {"N:S": "secops", "N:D": "datadog"}[tipo]
            opcoes.append(item("nao-verificada", "ferramenta", f"adaptador {plat} sem cassete/smoke") if ferr.get("fonte")
                          else item("indisponivel", "ferramenta", "fonte"))
        elif tipo == "LLM+V":
            opcoes.append(item("disponivel"))
    if not opcoes:
        return item("nao-verificada", "conhecimento", "técnica sem executor declarado")
    m = melhor(opcoes)
    return {"estado": m["estado"], "motivos": m["motivos"]}


# ---------- cálculo ----------
def _contexto(caso_dir=None, runtime=None):
    runtime = runtime or runtime_atual()
    return {"deps": dependencias(), "ferr": ferramentas(), "runtime": runtime,
            "runtime_caps": capacidades_runtime(runtime), "caso_dir": Path(caso_dir) if caso_dir else None}


def _capacidade(c, ctx, tecs, skills):
    reqs = [(r, requisito(r, ctx)) for r in c.get("requer") or []]
    est = pior([i for _, i in reqs if i is not None])
    pend = [r for r, i in reqs if i is None]
    ts = [{"id": t["id"], **tecnica(t, ctx)} for t in tecs if c["id"] in (t.get("serve_a") or [])]
    sk = []
    for nome, f in skills.items():
        for s in f.get("serve") or []:
            if (s.get("capacidade") if isinstance(s, dict) else s) == c["id"]:
                ri = [requisito(r, ctx) for r in f.get("requer") or []]
                sk.append({"skill": nome, "maturidade": s.get("maturidade") if isinstance(s, dict) else None,
                           **pior([i for i in ri if i is not None])})
    out = {"id": c["id"], "nome": c.get("nome"), **est, "requer": [{"req": r, **(i or {"estado": "camada-caso-nao-avaliada",
                                                                                            "motivos": []})}
                                                                    for r, i in reqs],
           "tecnicas": ts, "skills": sk}
    if pend:
        out["pendente_caso"] = pend
    if forma_estado(est["estado"])[0] in ("indisponivel", "degradada"):
        alt = [t["id"] for t in ts if forma_estado(t["estado"])[0] in ("disponivel", "fallback")]
        out["alternativa"] = (f"técnicas que ainda servem: {', '.join(alt)}" if alt else
                              "registre a pergunta como `lacuna` com o pré-requisito como motivo")
    return out


def calcular(caso_dir=None, capacidade=None, linha=None, runtime=None):
    """Disponibilidade por capacidade (e técnicas e skills que a servem) num runtime e, se houver, num caso."""
    from .kb import capacidades, skills, tecnicas_analiticas
    ctx = _contexto(caso_dir, runtime)
    caps = capacidades()
    linha_reg = None
    if linha:
        if not caso_dir:
            raise ValueError("--linha exige o caso")
        from .ledger import Ledger
        linha_reg = Ledger(caso_dir).estado().get(linha)
        if not linha_reg or linha_reg["tipo"] != "linha":
            raise ValueError(f"{linha}: linha inexistente no caso")
        capacidade = linha_reg["capacidade"]
    if capacidade:
        caps = [c for c in caps if c["id"] == capacidade]
        if not caps:
            raise ValueError(f"{capacidade}: capacidade inexistente")
    tecs, sks = tecnicas_analiticas(), skills()
    out = {"runtime": ctx["runtime"], "em": agora(), "caso": Path(caso_dir).name if caso_dir else None,
           "medido_em": (ler_runtime(ctx["runtime"]) or {}).get("medido_em"), "dependencias": ctx["deps"],
           "ferramentas": ctx["ferr"], "runtime_capacidades": ctx["runtime_caps"],
           "capacidades": [_capacidade(c, ctx, tecs, sks) for c in caps]}
    if linha_reg is not None:
        fontes = (linha_reg.get("escopo") or {}).get("fontes") or []
        extra = [_fonte_no_caso(f, caso_dir) for f in fontes]
        if extra:
            cap = out["capacidades"][0]
            novo = pior([{"estado": cap["estado"], "motivos": cap["motivos"]}] + extra)
            cap.update(novo)
        out["linha"] = linha
    return out


def _fonte_no_caso(fonte, caso_dir):
    led = Path(caso_dir) / "ledger.jsonl"
    if led.exists():
        for x in led.read_text(encoding="utf-8").splitlines():
            r = json.loads(x) if x.strip() else {}
            if r.get("tipo") == "evidencia" and r.get("fonte") == fonte:
                if r.get("execucao") == "sem-permissao" or "sem-permissao" in str(r.get("cobertura", "")):
                    return item("indisponivel", "permissao", f"fonte {fonte} sem-permissao")
                return item("disponivel")
    man = knowledge_dir() / "ambiente" / "fontes.yaml"
    if man.exists() and re.search(rf"\b{re.escape(fonte)}\b", man.read_text(encoding="utf-8")):
        return item("nao-verificada", "dado", f"fonte {fonte} no manifesto do ambiente, sem coleta no caso")
    return item("indisponivel", "dado", f"fonte {fonte} sem manifesto nem ingestão no caso")


def estado_capacidade(caso_dir=None, capacidade=None, runtime=None):
    """Para o ciclo: {estado, motivos} de uma capacidade `Cn` ou de runtime (`runtime:<nome>` ou só `<nome>`)."""
    if str(capacidade or "").startswith("runtime:"):
        capacidade = capacidade.split(":", 1)[1]
        if capacidade not in CAP_RUNTIME:
            return {"estado": "nao-verificada", "motivos": [f"runtime: {capacidade} sem verificador"]}
    if capacidade in CAP_RUNTIME:
        c = capacidades_runtime(runtime or runtime_atual())[capacidade]
        return {"estado": c["estado"], "motivos": c["motivos"]}
    r = calcular(caso_dir, capacidade, runtime=runtime)["capacidades"][0]
    return {"estado": r["estado"], "motivos": r["motivos"]}


def retrato(caso_dir, capacidade, runtime=None):
    """`disponibilidade{estado, motivos, runtime, em}` para gravar na `linha` (contratos §2)."""
    r = calcular(caso_dir, capacidade, runtime=runtime)
    c = r["capacidades"][0]
    return {"estado": c["estado"], "motivos": c["motivos"], "runtime": r["runtime"], "em": r["em"]}


def resumo(runtime):
    """Uma linha por runtime para o `cases.py status`."""
    r = calcular(runtime=runtime)
    cont = {}
    for c in r["capacidades"]:
        k = forma_estado(c["estado"])[0]
        cont[k] = cont.get(k, 0) + 1
    nomes = {"disponivel": "disponíveis", "fallback": "fallback", "nao-verificada": "não verificadas",
             "degradada": "degradadas", "indisponivel": "indisponíveis"}
    caps = ", ".join(f"{cont[k]} {nomes[k]}" for k in SEV if cont.get(k))
    rc = r["runtime_capacidades"]
    nv = sum(1 for v in rc.values() if forma_estado(v["estado"])[0] == "nao-verificada")
    medida = f"medido {r['medido_em'][:10]}" if r["medido_em"] else "não medido"
    return (f"Disponibilidade {runtime} ({medida}): C1–C15 {caps}; hook-pre-tool: {rc['hook-pre-tool']['estado']}; "
            f"{nv}/{len(CAP_RUNTIME)} capacidades de runtime não verificadas (`cases.py disponivel`)")


# ---------- medição (doctor, sem LLM) ----------
def _hook_configurado(runtime):
    alvos = {"claude": [ROOT / ".claude" / "settings.json"], "codex": [ROOT / ".codex" / "hooks.json"],
             "pi": sorted((ROOT / ".pi" / "extensions").glob("*")) if (ROOT / ".pi" / "extensions").exists() else [],
             "agy": [ROOT / ".agents" / "plugins" / "cti" / "hooks.json"]}[runtime]
    for p in alvos:
        if p.exists() and "guard.py" in p.read_text(encoding="utf-8", errors="ignore") and (
                "PreToolUse" in p.read_text(encoding="utf-8", errors="ignore") or runtime == "pi"):
            return str(p.relative_to(ROOT))
    return None


def _politica_nega():
    try:
        return any(json.loads((ROOT / "scripts" / "policy.json").read_text(encoding="utf-8")).get("deny", {}).values())
    except (OSError, json.JSONDecodeError):
        return True


def _deny_configurado(runtime):
    if runtime == "claude":
        p = ROOT / ".claude" / "settings.json"
        if p.exists():
            try:
                return bool(json.loads(p.read_text(encoding="utf-8")).get("permissions", {}).get("deny"))
            except json.JSONDecodeError:
                return False
    if runtime == "codex":
        for p in (ROOT / ".codex" / "config.toml", ROOT / ".codex" / "config.example.toml"):
            if p.exists() and "disabled_tools" in p.read_text(encoding="utf-8", errors="ignore"):
                return True
    return False


def medir(runtime):
    """Testes de fumaça baratos, sem LLM: dependências, ferramentas e hooks/deny presentes na config.
    O que exige sessão do runtime fica `nao-verificada`. Resultados com `verificacao` `smoke` ou `humana` já
    gravados são mantidos. Grava `.cti/disponibilidade/<runtime>.json`."""
    if runtime not in RUNTIMES:
        raise ValueError(f"runtime ∈ {RUNTIMES}")
    em = agora()
    anterior = (ler_runtime(runtime) or {}).get("capacidades") or {}
    caps = {}
    hook = _hook_configurado(runtime)
    caps["hook-pre-tool"] = ({"estado": "nao-verificada", "motivo": f"runtime: hook com guard.py em {hook}; disparo "
                              "pelo runtime não exercitado (exige `doctor --smoke`)", "verificacao": "config"} if hook else
                             {"estado": "degradada(runtime: hook-pre-tool ausente na config)",
                              "motivo": "runtime: nenhuma config de PreToolUse com guard.py", "verificacao": "config"})
    deny = _deny_configurado(runtime)
    if not _politica_nega():
        caps["deny-nativo"] = {"estado": "disponivel", "motivo": "runtime: scripts/policy.json não nega nenhuma tool "
                               "MCP; não há deny a garantir", "verificacao": "config"}
    elif deny:
        caps["deny-nativo"] = {"estado": "nao-verificada", "motivo": "runtime: deny configurado; recusa não exercitada",
                               "verificacao": "config"}
    elif hook:
        caps["deny-nativo"] = {"estado": "degradada(runtime: sem deny nativo; o deny depende do hook)",
                               "motivo": "runtime: sem deny nativo na config", "verificacao": "config"}
    else:
        caps["deny-nativo"] = {"estado": "indisponivel(runtime: deny sem camada nativa nem hook)",
                               "motivo": "runtime: nenhuma camada garante o deny explícito", "verificacao": "config"}
    for c in CAP_RUNTIME:
        caps.setdefault(c, {"estado": "nao-verificada", "motivo": f"runtime: exige `doctor --smoke {runtime}` com "
                            "sessão do runtime (ou checklist do especialista, verificacao: humana)", "verificacao": None})
    for c, v in anterior.items():
        if v.get("verificacao") in ("smoke", "humana"):
            caps[c] = v
    for v in caps.values():
        v.setdefault("em", em)
    dado = {"runtime": runtime, "medido_em": em, "binario": shutil.which(BINARIOS[runtime]), "versao": None,
            "verificacao": "doctor sem LLM", "dependencias": dependencias(), "ferramentas": ferramentas(),
            "capacidades": caps}
    p = _arquivo_runtime(runtime)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(dado, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return dado


__all__ = ["calcular", "estado_capacidade", "retrato", "resumo", "medir", "RUNTIMES", "CAP_RUNTIME", "CAP_RX"]
