"""Entre casos (ADR 0019; spec §10 "Entre casos"; contratos §1.3, §6.13).

- `cases.py index` → `ao_indexar`: gera `cases/.indice/entidades.jsonl` (fora do git), só metadados estruturados,
  sem texto livre. Do ledger quando o caso tem registros próprios; dos arquivos do legado (extração conservadora de
  IOCs) quando não tem ledger ou só tem registros importados (`gravado_por: legado`).
- `cases.py relacionados <caso> [--entidade tipo:valor] [--incluir-restritos]`: correspondências com outros casos,
  com `ativo-proprio` separado. Caso RED/AMBER+STRICT de outro caso aparece só como existência, sem IDs.
- `cases.py promover <caso>/<id> --destino <arquivo em knowledge/curado/>`: grava `decisao{tipo_decisao: promocao}`
  no caso e o item, com `origem: caso:<id>`, `fontes` e `verificacao`, no arquivo curado.
- `checar` (R-X1): afirmação que cita `<outro-caso>/<id>`. A recusa N2 de R-X1 é na gravação (`cases.py add`), mas o
  ledger não chama os plugins; aqui ela vira **aviso** no `check` (documentado em `kbctl regras R-X1`).
"""
import csv
import json
import re
import sys
from datetime import date
from pathlib import Path

from .. import caso_path, casos_dir, forma_estado, knowledge_dir, miniyaml
from ..evento import normalizar_valor
from ..ledger import Ledger, Recusado

TLP_ORDEM = ["clear", "green", "amber", "amber+strict", "red"]
TLP_RESTRITOS = {"red", "amber+strict"}
ABERTOS = {"aberto", "em-andamento", "aguardando"}
CITACAO_RX = re.compile(r"^([\w.-]+)/([LHPXEAGTDCR]-\d{4})$")
FRONT_RX = re.compile(r"^---\n(.*?)\n---\n", re.S)
DATA_RX = re.compile(r"^\d{4}-\d{2}-\d{2}")

# Tipos aceitos no índice e seus apelidos (MISP, STIX, iocs.csv legado).
APELIDOS = {"ip": "ip", "ipv4": "ip", "ipv6": "ip", "ip-dst": "ip", "ip-src": "ip", "ipv4-addr": "ip",
            "dominio": "dominio", "domain": "dominio", "hostname": "dominio", "fqdn": "dominio", "domain-name": "dominio",
            "hash": "hash", "sha256": "hash", "sha1": "hash", "md5": "hash", "url": "url", "uri": "url",
            "email": "email", "e-mail": "email", "email-src": "email", "email-addr": "email", "host": "host",
            "usuario": "usuario", "user": "usuario", "conta-cloud": "conta-cloud", "processo": None, "sessao": None}
VALIDO = {"ip": re.compile(r"^[0-9a-f:.]+$"), "dominio": re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$"),
          "hash": re.compile(r"^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$"), "url": re.compile(r"^https?://\S{3,500}$"),
          "email": re.compile(r"^[^@\s]{1,64}@([a-z0-9-]+\.)+[a-z]{2,63}$"), "host": re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$"),
          "usuario": re.compile(r"^[\w.@$-]{1,64}$"), "conta-cloud": re.compile(r"^[\w:/.@-]{1,200}$")}

# Extração conservadora do texto legado (protótipo `prototipos/entre_casos/indice.py`).
IPV4_RX = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
DOM_RX = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|br|io|xyz|top|online|site|app|info|"
                    r"shop|live|club|cc|ru|cn|me|co|dev)\b", re.I)
SHA256_RX = re.compile(r"\b[a-f0-9]{64}\b")
IGNORAR = {"github.com", "google.com", "virustotal.com", "urlscan.io", "shodan.io", "censys.io", "gov.br", "com.br",
           "attack.mitre.org", "mitre.org", "crt.sh", "otx.alienvault.com", "abuse.ch", "threatfox.abuse.ch"}


# ---------- utilitários ----------
def _hoje():
    return date.today().isoformat()


def meta_caso(caso_dir):
    p = Path(caso_dir) / "case.md"
    if not p.exists():
        return {}
    m = FRONT_RX.match(p.read_text(encoding="utf-8"))
    out = {}
    for linha in (m.group(1).splitlines() if m else []):
        if ":" in linha:
            k, v = linha.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def tlp_de(meta):
    t = (meta.get("tlp") or "amber").lower()
    return t if t in TLP_ORDEM else "amber"


def mais_restrito(*tlps):
    return max((t for t in tlps if t in TLP_ORDEM), key=TLP_ORDEM.index, default="amber")


def normalizar(tipo, valor):
    """(tipo, valor) canônicos ou None. Recusa o que não tem forma de entidade (nunca texto livre no índice)."""
    t = APELIDOS.get(str(tipo or "").strip().lower())
    if not t or valor in (None, ""):
        return None
    v = str(valor).strip()
    if t == "url":
        v = v[:500]
    else:
        v = normalizar_valor(t, v.replace("[.]", ".").replace("hxxp", "http"))
    if not v or not VALIDO[t].match(v if t != "url" else v):
        return None
    return t, v


def entidade_de(x):
    """Aceita `tipo:valor` ou {tipo, valor}."""
    if isinstance(x, dict):
        return normalizar(x.get("tipo"), x.get("valor") or x.get("value"))
    if isinstance(x, str) and ":" in x:
        t, _, v = x.partition(":")
        return normalizar(t, v)
    return None


def janela_fim(janela):
    if isinstance(janela, dict):
        return str(janela.get("fim") or janela.get("ate") or "")[:10] or None
    if isinstance(janela, str) and "/" in janela:
        return janela.split("/", 1)[1][:10] or None
    return None


# ---------- inventário (ativo próprio) ----------
def inventario():
    """Ativos próprios da sobreposição de ambiente (fora do git). Formatos aceitos:
    `ativos: [{tipo, valor}]` ou listas `dominios`, `ips`, `hosts`, `emails` (YAML ou JSON)."""
    base = knowledge_dir() / "ambiente"
    out = set()
    for nome in ("inventario.yaml", "inventario.yml", "inventario.json"):
        p = base / nome
        if not p.exists():
            continue
        d = json.loads(p.read_text(encoding="utf-8")) if p.suffix == ".json" else miniyaml.load(p)
        d = d or {}
        for a in d.get("ativos", []) or []:
            e = entidade_de(a)
            if e:
                out.add(e)
        for chave, tipo in (("dominios", "dominio"), ("ips", "ip"), ("hosts", "host"), ("emails", "email")):
            for v in d.get(chave, []) or []:
                e = normalizar(tipo, v)
                if e:
                    out.add(e)
    return out


def proprios_da_base(base):
    """Domínios citados na base de autorização (ex.: 'domínio próprio banco.com.br'). IPs não: a base costuma
    citar o IOC do alerta, que não é ativo próprio."""
    out = set()
    for d in DOM_RX.findall(base or ""):
        e = normalizar("dominio", d)
        if e and e[1] not in IGNORAR:
            out.add(e)
    return out


def e_proprio(ent, proprios):
    if ent in proprios:
        return True
    tipo, valor = ent
    if tipo in ("dominio", "email", "url"):
        host = valor.split("@")[-1] if tipo == "email" else re.sub(r"^https?://([^/:]+).*$", r"\1", valor)
        return any(t == "dominio" and (host == v or host.endswith("." + v)) for t, v in proprios)
    return False


# ---------- índice ----------
def _papel(avaliacao, explicito, ent, proprios):
    if e_proprio(ent, proprios):
        return "ativo-proprio"
    if explicito in ("adversaria", "vitima", "terceiro", "ativo-proprio", "desconhecido"):
        return explicito
    mapa = (vocab_papeis() or {}).get("avaliacao_para_papel") or {}
    return mapa.get(forma_estado(avaliacao)[0] if avaliacao else None, "desconhecido")


def vocab_papeis():
    p = knowledge_dir() / "curado" / "papeis.yaml"
    return (miniyaml.load(p) or {}).get("entidade") if p.exists() else None


def _so_legado(regs):
    return not regs or all(r.get("gravado_por") == "legado" for r in regs)


def _entradas_ledger(led, base_entrada, proprios):
    regs = led.ler()
    vig = led.estado(regs)
    out = []

    def add(ent, reg, **extra):
        if not ent:
            return
        avaliacao = extra.pop("avaliacao", None)
        explicito = extra.pop("papel_explicito", None)
        out.append({**base_entrada, "tipo": ent[0], "valor_normalizado": ent[1], "registro": reg["id"],
                    "data": str(reg.get("ts", ""))[:10] or None, "avaliacao": avaliacao,
                    "papel_entidade": _papel(avaliacao, explicito, ent, proprios), "origem": "ledger", **extra})

    linhas_ent = {}
    for r in vig.values():
        if r["tipo"] == "linha":
            ents = [entidade_de(x) for x in (r.get("escopo") or {}).get("entidades", []) or []]
            linhas_ent[r["id"]] = [e for e in ents if e]
            for e in linhas_ent[r["id"]]:
                add(e, r)
    for r in vig.values():
        if r["tipo"] == "afirmacao" and "revisa" not in r:
            ents = [entidade_de(r.get("no"))]
            rel = r.get("relacao") or {}
            ents += [entidade_de(rel.get("de")), entidade_de(rel.get("para"))]
            ents += [entidade_de(x) for x in r.get("entidades", []) or []]
            for e in {x for x in ents if x}:
                add(e, r, avaliacao=r.get("avaliacao"), base=forma_estado(r.get("base"))[0],
                    confianca=r.get("confianca"), papel_explicito=r.get("papel_entidade"),
                    provisoria=base_entrada["status_caso"] in ABERTOS or None)
        elif r["tipo"] == "evidencia":
            for x in r.get("entidades", []) or []:
                add(entidade_de(x), r)
        elif r["tipo"] == "hipotese" and forma_estado(r.get("status", "aberta"))[0] == "refutada":
            for e in linhas_ent.get(r.get("linha"), []):
                add(e, r, status_hipotese="refutada")
    for r in regs:  # transições não são vigentes por si: leia todas
        if r["tipo"] != "transicao":
            continue
        alvo = vig.get(r["alvo"], {})
        veredito = forma_estado((r.get("desfecho") or {}).get("veredito"))[0]
        if alvo.get("tipo") == "linha" and veredito == "nao-observado-no-escopo":
            d = r.get("desfecho") or {}
            janela = d.get("janela") or (r.get("escopo") or {}).get("janela") or (alvo.get("escopo") or {}).get("janela")
            rq = r.get("revisar_quando") or d.get("revisar_quando")
            valido = str(rq)[:10] if rq and DATA_RX.match(str(rq)) else janela_fim(janela)
            for e in linhas_ent.get(alvo["id"], []):
                add(e, r, hunt_negativo=True, subescopo=d.get("subescopo") or r.get("subescopo"),
                    janela=janela if isinstance(janela, str) else json.dumps(janela, sort_keys=True), valido_ate=valido,
                    linha=alvo["id"])
    return out


def _entradas_legado(caso_dir, base_entrada, proprios):
    achou = {}
    caso_dir = Path(caso_dir)
    iocs = caso_dir / "iocs.csv"
    if iocs.exists():
        with iocs.open(encoding="utf-8", errors="ignore") as fh:
            for row in csv.DictReader(fh):
                e = normalizar(row.get("type"), row.get("indicator"))
                if e:
                    achou.setdefault(e, set()).add("iocs.csv")
    for f in [caso_dir / "case.md"] + sorted(caso_dir.glob("relatorio*.md")):
        if not f.exists():
            continue
        t = f.read_text(encoding="utf-8", errors="ignore")
        for ip in IPV4_RX.findall(t):
            if not ip.startswith(("10.", "192.168.", "127.", "0.", "172.16.", "255.")):
                e = normalizar("ip", ip)
                if e:
                    achou.setdefault(e, set()).add(f.name)
        for d in DOM_RX.findall(t):
            d = d.lower().strip(".")
            if d not in IGNORAR and not d.endswith((".md", ".json", ".csv", ".py")):
                e = normalizar("dominio", d)
                if e:
                    achou.setdefault(e, set()).add(f.name)
        if f.name.startswith("relatorio"):
            for h in SHA256_RX.findall(t):
                achou.setdefault(("hash", h), set()).add(f.name)
    return [{**base_entrada, "tipo": t, "valor_normalizado": v, "registro": ",".join(sorted(arqs)), "data": None,
             "avaliacao": None, "papel_entidade": _papel(None, None, (t, v), proprios), "origem": "texto-legado"}
            for (t, v), arqs in sorted(achou.items())]


def entradas_caso(caso_dir, inv=None):
    caso_dir = Path(caso_dir)
    meta = meta_caso(caso_dir)
    proprios = (inventario() if inv is None else inv) | proprios_da_base(meta.get("base_autorizacao"))
    base_entrada = {"caso": caso_dir.name, "tlp": tlp_de(meta), "status_caso": meta.get("status")}
    led = Ledger(caso_dir)
    regs = led.ler()
    if led.existe() and not _so_legado(regs):
        out = _entradas_ledger(led, base_entrada, proprios)
    elif led.existe() and regs:
        out = _entradas_ledger(led, base_entrada, proprios) + _entradas_legado(caso_dir, base_entrada, proprios)
    elif led.existe():
        out = []  # caso novo: o índice vem só do ledger
    else:
        out = _entradas_legado(caso_dir, base_entrada, proprios)
    return [{k: v for k, v in e.items() if v is not None} for e in out]


def indice_path():
    return casos_dir() / ".indice" / "entidades.jsonl"


def construir(case_dirs):
    inv = inventario()
    todas = []
    for d in case_dirs:
        if (Path(d) / "case.md").exists():
            todas += entradas_caso(d, inv)
    todas.sort(key=lambda e: (e["tipo"], e["valor_normalizado"], e["caso"], e["registro"]))
    return todas


def ao_indexar(case_dirs):
    todas = construir(case_dirs)
    p = indice_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.parent.chmod(0o700)
    p.write_text("".join(json.dumps(e, sort_keys=True, ensure_ascii=False) + "\n" for e in todas), encoding="utf-8")
    print(f"cases/.indice/entidades.jsonl: {len(todas)} entradas, "
          f"{len({(e['tipo'], e['valor_normalizado']) for e in todas})} entidades")


def ler_indice():
    p = indice_path()
    if not p.exists():
        return None
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]


# ---------- relacionados ----------
def relacionados(caso_dir, entidade=None, incluir_restritos=False, hoje=None):
    """Devolve linhas de texto (só IDs, tipos, valores e estados; nenhum texto livre de outro caso)."""
    caso_dir = Path(caso_dir)
    hoje = hoje or _hoje()
    indice = ler_indice()
    aviso_indice = None
    if indice is None:
        dirs = sorted(p for p in casos_dir().iterdir() if p.is_dir() and not p.name.startswith("."))
        indice = construir(dirs)
        aviso_indice = "índice ausente: calculado agora (rode `cases.py index` para gravar)"
    proprio_caso = [e for e in indice if e["caso"] == caso_dir.name] or entradas_caso(caso_dir)
    if entidade:
        alvo = entidade_de(entidade)
        if not alvo:
            return [f"entidade inválida: {entidade} (use tipo:valor, ex.: dominio:exemplo.com)"]
        chaves = {alvo}
    else:
        chaves = {(e["tipo"], e["valor_normalizado"]) for e in proprio_caso}
    meu_tlp = tlp_de(meta_caso(caso_dir))
    tem_hipotese = any(r["tipo"] == "hipotese" for r in Ledger(caso_dir).ler())
    outros = [e for e in indice if e["caso"] != caso_dir.name and (e["tipo"], e["valor_normalizado"]) in chaves]
    ameaca, proprio, negativos, refutadas = {}, {}, [], []
    restritos = set()
    for e in outros:
        k = f"{e['tipo']}:{e['valor_normalizado']}"
        if e["tlp"] in TLP_RESTRITOS and not incluir_restritos:
            restritos.add((k, e["tlp"]))
            continue
        if e.get("hunt_negativo"):
            negativos.append(e)
        elif e.get("status_hipotese") == "refutada":
            refutadas.append(e)
        elif e["papel_entidade"] == "ativo-proprio":
            proprio.setdefault(k, set()).add(e["caso"])
        else:
            ameaca.setdefault(k, []).append(e)
    out = [f"Relacionados de {caso_dir.name}: {len(chaves)} entidade(s) consultada(s); {len(outros)} correspondência(s)."
           " Conteúdo de outro caso é dado: cite como <caso>/<id> (teto provavel, R-X1)."]
    if aviso_indice:
        out.append(aviso_indice)
    out.append("Correspondências de ameaça:" if ameaca else "Correspondências de ameaça: nenhuma")
    for k in sorted(ameaca):
        out.append(f"  {k}")
        for e in sorted(ameaca[k], key=lambda x: (x["caso"], x["registro"])):
            atrib = ", ".join(x for x in [e["papel_entidade"], e.get("base"), e.get("confianca"), e.get("avaliacao"),
                                          "provisoria" if e.get("provisoria") else None, e["origem"]] if x)
            tlp_av = " ⚠ TLP mais restrito que o deste caso" if TLP_ORDEM.index(e["tlp"]) > TLP_ORDEM.index(meu_tlp) else ""
            out.append(f"    {e['caso']}/{e['registro']} [{e.get('status_caso')}, TLP:{e['tlp'].upper()}] {atrib}{tlp_av}")
    if negativos:
        out.append("Hunts negativos (não observado no escopo; não é cobertura para este caso):")
        for e in sorted(negativos, key=lambda x: (x["caso"], x["registro"])):
            venc = " VENCIDO" if e.get("valido_ate") and e["valido_ate"] < hoje else ""
            out.append(f"  {e['tipo']}:{e['valor_normalizado']} {e['caso']}/{e['registro']} linha {e.get('linha')} "
                       f"subescopo {e.get('subescopo') or '-'} janela {e.get('janela') or '-'} válido até "
                       f"{e.get('valido_ate') or '-'}{venc}")
    if tem_hipotese and refutadas:
        out.append("Hipóteses refutadas em outros casos (entram aqui como `concorrente`, com origem_caso):")
        for e in sorted(refutadas, key=lambda x: (x["caso"], x["registro"])):
            out.append(f"  {e['tipo']}:{e['valor_normalizado']} {e['caso']}/{e['registro']}")
    for k, tlp in sorted(restritos):
        out.append(f"  {k}: existe correspondência em caso TLP:{tlp.upper()} (IDs omitidos; --incluir-restritos "
                   "com justificativa)")
    out.append("Ativo próprio (separado; não é correspondência de ameaça):" if proprio else "Ativo próprio: nenhum")
    for k in sorted(proprio):
        out.append(f"  {k} em {len(proprio[k])} outro(s) caso(s)")
    return out


def cmd_relacionados(args):
    caso = caso_path(args.caso)
    if not (caso / "case.md").exists():
        raise SystemExit(f"caso não encontrado: {args.caso}")
    if args.incluir_restritos:
        print("AVISO: incluindo casos TLP:RED/AMBER+STRICT; não copie o conteúdo para relatório de TLP mais aberto",
              file=sys.stderr)
    print("\n".join(relacionados(caso, args.entidade, args.incluir_restritos)))
    return 0


# ---------- promover ----------
ENVELOPE = {"id", "tipo", "ts", "autor", "gravado_por", "prev"}


def _destino(destino):
    raiz = (knowledge_dir() / "curado").resolve()
    p = Path(destino)
    if not p.is_absolute():
        p = (raiz / p) if not str(destino).startswith("knowledge/") else (knowledge_dir().parent / p)
    p = p.resolve()
    if not p.is_relative_to(raiz) or p.suffix not in (".yaml", ".yml"):
        raise SystemExit(f"--destino precisa ser um .yaml dentro de knowledge/curado/: {destino}")
    if p.name in ("vocabulario.yaml", "capacidades.yaml"):
        raise SystemExit(f"{p.name} muda só por commit revisado (fonte única), não por promoção")
    return p


def _anexar(p, item):
    """Acrescenta `item` à lista `promovidos` do YAML, sem reescrever o resto. Desfaz se o resultado não parsear."""
    from ..kb import yaml_dump
    original = p.read_text(encoding="utf-8") if p.exists() else None
    texto = original or "# Itens promovidos de casos (cases.py promover; ADR 0019).\n"
    if original is not None:
        dado = miniyaml.loads(original)
        if dado is not None and not isinstance(dado, dict):
            raise SystemExit(f"{p.name}: o topo não é um mapa; promova para outro arquivo")
        linhas = [ln for ln in original.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
        topo = [ln for ln in linhas if not ln[0].isspace()]
        if dado and "promovidos" in dado and topo and not topo[-1].startswith("promovidos:"):
            raise SystemExit(f"{p.name}: `promovidos` não é a última chave; promova para outro arquivo")
        if not dado or "promovidos" not in dado:
            texto = texto.rstrip("\n") + "\npromovidos:\n"
        elif dado.get("promovidos") in ([], None):
            texto = re.sub(r"^promovidos:.*$", "promovidos:", texto, flags=re.M)
    else:
        texto += "promovidos:\n"
    novo = texto.rstrip("\n") + "\n" + yaml_dump([item], 2) + "\n"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(novo, encoding="utf-8")
    try:
        miniyaml.loads(novo)
    except miniyaml.ErroYaml as e:
        if original is None:
            p.unlink()
        else:
            p.write_text(original, encoding="utf-8")
        raise SystemExit(f"promoção desfeita: YAML resultante inválido ({e})")


def promover(alvo, destino, verificacao="nao-verificado", autor=None, override=None):
    m = CITACAO_RX.match(alvo)
    if not m:
        raise SystemExit("use <caso>/<id>, ex.: 2026-01-01-teste/A-0001")
    caso = casos_dir() / m.group(1)
    if not (caso / "case.md").exists():
        raise SystemExit(f"caso não encontrado: {m.group(1)}")
    if verificacao not in ("nao-verificado", "doc", "fixture", "humana"):
        raise SystemExit("--verificacao ∈ {nao-verificado, doc, fixture, humana}")
    led = Ledger(caso)
    reg = led.estado().get(m.group(2))
    if not reg:
        raise SystemExit(f"{alvo}: registro inexistente")
    meta = meta_caso(caso)
    tlp = tlp_de(meta)
    if tlp in TLP_RESTRITOS and not override:
        raise SystemExit(f"caso TLP:{tlp.upper()}: knowledge/curado/ é versionado; para promover mesmo assim use "
                         "--override \"<justificativa>\" (fica na decisao)")
    p = _destino(destino)
    conteudo = {k: v for k, v in reg.items() if k not in ENVELOPE and not k.startswith("_")}
    item = {"origem": f"caso:{caso.name}", "registro": reg["id"], "tipo": reg["tipo"], "promovido_em": _hoje(),
            "verificacao": verificacao, "tlp_origem": tlp,
            "fontes": [{"url": f"caso:{caso.name}/{reg['id']}", "lido_em": _hoje()}], "conteudo": conteudo}
    corpo = {"tipo_decisao": "promocao", "texto": f"promoção de {reg['id']} para {p.relative_to(knowledge_dir().parent)}",
             "alvo": reg["id"], "destino": str(p.relative_to(knowledge_dir().parent)), "verificacao": verificacao}
    if override:
        corpo["justificativa"] = override
        corpo["regras"] = [f"TLP:{tlp.upper()} promovido a conhecimento versionado"]
    d = led.acrescentar("decisao", corpo, autor=autor)
    item["decisao"] = d["id"]
    _anexar(p, item)
    return d, p


def cmd_promover(args):
    try:
        d, p = promover(args.alvo, args.destino, args.verificacao, args.autor, args.override)
    except Recusado as e:
        print(f"RECUSADO ({e.nivel}): {e}", file=sys.stderr)
        return 2
    print(f"{d['id']} → {p}")
    return 0


# ---------- check: R-X1 ----------
def _validade(reg):
    v = reg.get("validade") or {}
    for c in (reg.get("valido_ate"), v.get("valido_ate") if isinstance(v, dict) else None,
              janela_fim(v.get("janela")) if isinstance(v, dict) else None):
        if c and DATA_RX.match(str(c)):
            return str(c)[:10]
    return None


def checar(caso_dir, meta, led, concluir):
    avisos = []
    caso_dir = Path(caso_dir)
    meu_tlp = tlp_de(meta)
    vig = led.estado()
    hoje = _hoje()
    cache = {}
    for a in vig.values():
        if a["tipo"] != "afirmacao" or "revisa" in a:
            continue
        overrides = set()
        if a.get("override") and a["override"] in vig:
            overrides = {r.split(":")[0] for r in vig[a["override"]].get("regras", [])}
        for ref in a.get("sustentada_por") or []:
            m = CITACAO_RX.match(str(ref))
            if not m or m.group(1) == caso_dir.name:
                continue
            origem = casos_dir() / m.group(1)
            pre = f"R-X1: {a['id']} cita {ref}"
            if not (origem / "case.md").exists():
                avisos.append(f"{pre}: caso de origem inexistente")
                continue
            if m.group(1) not in cache:
                cache[m.group(1)] = (meta_caso(origem), Ledger(origem).estado())
            mo, vo = cache[m.group(1)]
            citado = vo.get(m.group(2))
            if not citado:
                avisos.append(f"{pre}: registro inexistente no caso de origem (G-2)")
                continue
            if citado.get("_corrigido_por"):
                avisos.append(f"{pre}: registro substituído por {citado['_corrigido_por']} na origem (G-2)")
            if a.get("confianca") == "confirmado" and "R-X1" not in overrides:
                avisos.append(f"{pre}: confiança confirmado sobre o caso atual; o teto de base de outro caso é provavel "
                              "(N2 com override)")
            if mo.get("status") in ABERTOS and not a.get("provisoria"):
                avisos.append(f"{pre}: caso de origem aberto; marque a afirmação `provisoria`")
            valido = _validade(citado)
            if valido and valido < hoje:
                avisos.append(f"{pre}: resultado reaproveitado fora da validade (até {valido})")
            if TLP_ORDEM.index(tlp_de(mo)) > TLP_ORDEM.index(meu_tlp):
                avisos.append(f"{pre}: origem TLP:{tlp_de(mo).upper()} mais restrita que TLP:{meu_tlp.upper()} deste caso")
    return [], avisos


# ---------- registro no cases.py ----------
def registrar(sub):
    p = sub.add_parser("relacionados", help="correspondências deste caso com outros (índice entre casos)")
    p.add_argument("caso")
    p.add_argument("--entidade", help="tipo:valor (ex.: dominio:exemplo.com)")
    p.add_argument("--incluir-restritos", action="store_true", help="mostra IDs de casos TLP:RED/AMBER+STRICT")
    p.set_defaults(func=cmd_relacionados)
    p = sub.add_parser("promover", help="promove um registro de caso para knowledge/curado/ (grava decisao)")
    p.add_argument("alvo", help="<caso>/<id>")
    p.add_argument("--destino", required=True, help="arquivo .yaml em knowledge/curado/")
    p.add_argument("--verificacao", default="nao-verificado")
    p.add_argument("--autor", default="agente:investigador")
    p.add_argument("--override", help="justificativa para promover de caso TLP:RED/AMBER+STRICT")
    p.set_defaults(func=cmd_promover)
