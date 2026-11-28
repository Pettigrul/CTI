"""Manifesto de fontes do caso: `cases/<id>/fontes.yaml` (ADR 0003, 0010; spec §8 "Onde mora").

Declara quais fontes o caso usa e o que a sonda precisa saber delas. Nunca guarda credencial: chave, token e
segredo vêm do ambiente (`AGENTS.md`, Segredos), e a validação recusa qualquer chave com nome de segredo.

    fontes:
      - nome: sysmon-wks              # rótulo da fonte no caso (vira `evidencia.fonte`)
        adaptador: arquivo            # arquivo | mock | secops | datadog
        config: {caminho: raw/export/sysmon.jsonl, mapa: secops-udm}   # parâmetros não secretos do adaptador
        fronteira: interna            # interna | canal-cliente | externa
        principal: leitor-siem        # rótulo de papel, nunca o usuário
        retencao_dias: 30
        latencia_horas: 3
        intervalo_tipico_min: 30      # intervalo típico entre eventos por entidade (continuidade)
        populacao_esperada:           # denominador da sonda
          entidade: host
          denominador: inventario     # inventario | declarado
          ref: inventario.yaml#estacoes   # em knowledge/ambiente/ (fora do git)
          # valores: [wks-001, ...]   # alternativa a ref; com denominador: declarado, cite a decisao (D-…)
        campos: [host, processo.linha_comando]   # campos normalizados que a fonte registra
        nao_registra: [processo.hash]            # sem-campo (R-V4) só quando declarado aqui ou no cartão
        campo_sequencial: nativo.winlog.record_id   # opcional: salto de RecordID = adulterada (P-17.5)
        sem_permissao: [wks-099]      # opcional: entidades que o principal não lê ("*" = todas) → sem-permissao
"""
import csv
import json
import re
from pathlib import Path

from .. import knowledge_dir, miniyaml

ADAPTADORES = ("arquivo", "mock", "secops", "datadog")
CHAVES = {"nome", "adaptador", "config", "fronteira", "principal", "retencao_dias", "latencia_horas",
          "intervalo_tipico_min", "populacao_esperada", "campos", "nao_registra", "campo_sequencial",
          "marcadores_adulteracao", "parsing", "descricao", "mapa", "sem_permissao"}
FRONTEIRAS = ("interna", "canal-cliente", "externa")
DENOMINADORES = ("inventario", "declarado", "proxy-baseline")
SEGREDO_RX = re.compile(r"(token|secret|segredo|senha|password|passwd|api[_-]?key|app[_-]?key|application[_-]?key|"
                        r"credencia|bearer|private[_-]?key)", re.I)


def caminho(caso_dir):
    return Path(caso_dir) / "fontes.yaml"


def ler(caso_dir):
    p = caminho(caso_dir)
    if not p.exists():
        return {"fontes": []}
    return miniyaml.load(p) or {"fontes": []}


def _segredos(obj, onde=""):
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if SEGREDO_RX.search(str(k)):
                out.append(f"{onde}{k}")
            out += _segredos(v, f"{onde}{k}.")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out += _segredos(v, f"{onde}{i}.")
    elif isinstance(obj, str) and re.match(r"^(Bearer\s|ya29\.|[A-Za-z0-9]{32,}$)", obj):
        out.append(onde.rstrip(".") or "valor")
    return out


def validar(dados):
    """Lista de erros (vazia = válido)."""
    erros = []
    if not isinstance(dados, dict) or not isinstance(dados.get("fontes"), list):
        return ["fontes.yaml deve ter a chave `fontes:` com uma lista"]
    nomes = set()
    for i, f in enumerate(dados["fontes"]):
        onde = f"fontes[{i}]"
        if not isinstance(f, dict):
            erros.append(f"{onde}: deve ser objeto")
            continue
        for s in _segredos(f):
            erros.append(f"{onde}.{s}: credencial não entra em cases/ (vem do ambiente)")
        if not f.get("nome"):
            erros.append(f"{onde}: falta `nome`")
        elif f["nome"] in nomes:
            erros.append(f"{onde}: nome repetido {f['nome']}")
        nomes.add(f.get("nome"))
        if f.get("adaptador") not in ADAPTADORES:
            erros.append(f"{onde}: adaptador {f.get('adaptador')!r} fora de {list(ADAPTADORES)}")
        extras = set(f) - CHAVES
        if extras:
            erros.append(f"{onde}: chaves desconhecidas {sorted(extras)}")
        if f.get("fronteira") and f["fronteira"] not in FRONTEIRAS:
            erros.append(f"{onde}: fronteira fora de {list(FRONTEIRAS)}")
        for k in ("retencao_dias", "latencia_horas", "intervalo_tipico_min"):
            if f.get(k) is not None and not isinstance(f[k], (int, float)):
                erros.append(f"{onde}.{k}: deve ser número")
        for k in ("campos", "nao_registra"):
            if f.get(k) is not None and not isinstance(f[k], list):
                erros.append(f"{onde}.{k}: deve ser lista")
        if f.get("sem_permissao") is not None and f["sem_permissao"] != "*" and not isinstance(f["sem_permissao"], list):
            erros.append(f"{onde}.sem_permissao: deve ser lista de entidades ou \"*\"")
        pop = f.get("populacao_esperada")
        if pop is not None:
            if not isinstance(pop, dict) or not pop.get("entidade"):
                erros.append(f"{onde}.populacao_esperada: precisa de `entidade`")
            else:
                if pop.get("denominador") not in DENOMINADORES:
                    erros.append(f"{onde}.populacao_esperada.denominador fora de {list(DENOMINADORES)}")
                if not pop.get("ref") and not pop.get("valores"):
                    erros.append(f"{onde}.populacao_esperada: precisa de `ref` (inventário) ou `valores`")
                if pop.get("denominador") == "declarado" and not pop.get("decisao"):
                    erros.append(f"{onde}.populacao_esperada: denominador declarado cita a `decisao` (D-…)")
        if f.get("config") is not None and not isinstance(f["config"], dict):
            erros.append(f"{onde}.config: deve ser objeto")
    return erros


def fonte(caso_dir, nome):
    dados = ler(caso_dir)
    erros = validar(dados)
    if erros:
        raise ValueError("fontes.yaml inválido: " + "; ".join(erros))
    for f in dados["fontes"]:
        if f["nome"] == nome:
            return f
    return None


def instanciar(entrada, caso_dir=None, **extra):
    """Entrada do fontes.yaml -> adaptador configurado (sem credencial: ela vem do ambiente)."""
    from . import obter
    cfg = dict(entrada.get("config") or {})
    if entrada.get("mapa"):
        cfg.setdefault("mapa", entrada["mapa"])
    if caso_dir and cfg.get("caminho") and not Path(cfg["caminho"]).is_absolute():
        cfg["caminho"] = str(Path(caso_dir) / cfg["caminho"])
    return obter(entrada["adaptador"], rotulo=entrada["nome"], fronteira=entrada.get("fronteira", "interna"),
                 principal=entrada.get("principal"), caso_dir=caso_dir, **cfg, **extra)


def carregar_inventario(ref, entidade=None):
    """`inventario.yaml#chave` em knowledge/ambiente/ -> lista de valores. Aceita YAML/JSON (lista ou mapa de
    listas), CSV (coluna = chave ou `entidade`) e texto (um por linha)."""
    arq, _, chave = str(ref).partition("#")
    p = Path(arq)
    if not p.is_absolute():
        p = knowledge_dir() / "ambiente" / arq
    if not p.exists():
        raise FileNotFoundError(f"inventário inexistente: {arq} (knowledge/ambiente/, fora do git)")
    suf = p.suffix.lower()
    if suf in (".yaml", ".yml", ".json"):
        dados = json.loads(p.read_text()) if suf == ".json" else miniyaml.load(p)
        if isinstance(dados, dict):
            dados = dados.get(chave or entidade) if (chave or entidade) in dados else None
        if not isinstance(dados, list):
            raise ValueError(f"inventário {ref}: esperava lista em {chave or entidade!r}")
        return [str(x.get("valor", x.get(entidade, ""))) if isinstance(x, dict) else str(x) for x in dados]
    if suf == ".csv":
        with open(p, newline="", encoding="utf-8") as fh:
            linhas = list(csv.DictReader(fh))
        col = chave or entidade or (list(linhas[0])[0] if linhas else None)
        return [ln[col] for ln in linhas if ln.get(col)]
    return [ln.strip() for ln in p.read_text().splitlines() if ln.strip() and not ln.startswith("#")]


def populacao(entrada):
    """{entidade, denominador, valores, ref, decisao} ou None (sem denominador real → proxy)."""
    pop = (entrada or {}).get("populacao_esperada")
    if not pop:
        return None
    valores = pop.get("valores")
    if valores is None and pop.get("ref"):
        valores = carregar_inventario(pop["ref"], pop.get("entidade"))
    return {"entidade": pop["entidade"], "denominador": pop.get("denominador", "inventario"),
            "valores": [str(v) for v in valores or []], "ref": pop.get("ref"), "decisao": pop.get("decisao")}
