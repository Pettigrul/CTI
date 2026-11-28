"""Evento normalizado e mapa de dados: o contrato comum de fonte, motor, reconstrução e detecção (ADR 0003, 0013).

Evento normalizado (camada fina; o registro nativo é preservado intacto em `nativo`):

    {"ev_ref": "<fonte>:<sha256-8 do bruto>:<n>",   # ponteiro estável para o registro bruto
     "ts": "2026-01-01T10:00:00Z",                    # UTC; `ts_assumido` true se o fuso foi assumido
     "fonte": "winlogbeat",
     "classe": "processo",                            # CLASSES abaixo
     "acao": "process_start",                         # verbo normalizado (ACOES sugeridas abaixo)
     "resultado": "sucesso" | "falha" | None,
     "campos": {"host": "WS01", "usuario": "corp\\\\ana", "processo.nome": "powershell.exe", ...},  # CAMPOS
     "entidades": [{"tipo": "host", "papel": "observador", "valor": "ws01"}, ...],
     "nativo": {...}}

Mapa de dados (`knowledge/curado/mapas/<fonte>.yaml` ou `cases/<id>/mapas/<fonte>.yaml`):

    fonte: winlogbeat
    versao: "1.0"
    relogio: {campos: ["@timestamp"], tz_padrao: UTC}
    classificacao:                 # primeira regra que casa define classe/acao/resultado
      - quando: {winlog.event_id: 1}          # igualdade; lista = qualquer um; "*" = presente
        classe: processo
        acao: process_start
        campos: {processo.pai_nome: [...]}    # opcional: precedência sobre `campos` do mapa; null = vazio
    campos:                        # campo normalizado -> caminhos nativos (o primeiro não vazio vence)
      host: [winlog.computer_name, host.name]
      processo.nome: [{caminho: winlog.event_data.Image, basename: true}]
    entidades:                     # tipo/papel/campo normalizado
      - {tipo: host, papel: observador, campo: host}

Valores de entidade são normalizados (minúsculas para host, domínio, usuário e hash; IP sem zero à esquerda) para
que a correlação entre fontes não dependa de grafia.
"""
import hashlib
import ipaddress
import re
from datetime import datetime, timedelta, timezone

CLASSES = ("processo", "autenticacao", "rede", "dns", "http", "arquivo", "registro", "cloud", "app", "email",
           "alerta", "identidade", "outro")
ACOES = {
    "processo": ["process_start", "process_end", "image_load", "remote_thread", "process_access", "servico_instalado"],
    "autenticacao": ["logon", "logon_falha", "logoff", "logon_explicito", "tgt", "tgs", "mfa_push", "mfa_negado",
                     "senha_alterada"],
    "rede": ["conexao", "conexao_negada", "fluxo"],
    "dns": ["consulta"],
    "http": ["requisicao"],
    "arquivo": ["criado", "modificado", "apagado", "lido"],
    "registro": ["valor_definido", "chave_criada"],
    "cloud": ["api_call", "console_login", "papel_assumido", "chave_criada"],
    "identidade": ["usuario_criado", "grupo_alterado", "privilegio_concedido", "app_consentido"],
    "app": ["acesso", "transacao", "erro"],
    "email": ["recebido", "clique", "anexo_aberto"],
    "alerta": ["disparado"],
    "outro": ["log_limpo"],
}
CAMPOS = ("host", "usuario", "usuario.alvo", "dominio_ad", "sessao", "logon_tipo", "processo.nome",
          "processo.caminho", "processo.linha_comando", "processo.pid", "processo.guid", "processo.pai_nome",
          "processo.pai_linha_comando", "processo.pai_guid", "processo.pai_pid", "processo.hash", "processo.alvo_nome",
          "processo.alvo_caminho", "src_ip",
          "src_porta", "dst_ip", "dst_porta", "protocolo", "bytes_out", "bytes_in", "dominio", "url", "http.metodo",
          "http.status", "user_agent", "arquivo.caminho", "arquivo.hash", "registro.chave", "registro.valor",
          "cloud.servico", "cloud.operacao", "cloud.conta", "cloud.regiao", "geo.pais", "app.nome", "email.de",
          "email.assunto", "alerta.nome", "tecnica_attack", "status_codigo", "motivo_falha")
TIPOS_ENTIDADE = ("host", "usuario", "processo", "ip", "dominio", "url", "arquivo", "hash", "sessao", "conta-cloud",
                  "app", "email", "chave-registro")
PAPEIS = ("principal", "alvo", "observador", "origem", "destino", "pai")
SENTINELAS = {"", "-", "null", "none", "n/a", "0.0.0.0", "::", "{00000000-0000-0000-0000-000000000000}", "0x0"}


def caminho(reg, path):
    """Lê `a.b.c` de um dict aninhado; aceita também a chave literal com pontos."""
    if path in reg:
        return reg[path]
    atual = reg
    for parte in path.split("."):
        if isinstance(atual, dict) and parte in atual:
            atual = atual[parte]
        elif isinstance(atual, list) and parte.isdigit() and int(parte) < len(atual):
            atual = atual[int(parte)]
        else:
            return None
    return atual


def _casa(reg, quando):
    for k, esperado in quando.items():
        v = caminho(reg, k)
        if esperado == "*":
            if v in (None, ""):
                return False
        elif isinstance(esperado, list):
            if v not in esperado and str(v) not in map(str, esperado):
                return False
        elif isinstance(esperado, str) and esperado.startswith("~"):
            if v is None or not re.search(esperado[1:], str(v), re.I):
                return False
        elif v != esperado and str(v) != str(esperado):
            return False
    return True


def _valor_campo(reg, specs):
    for spec in specs if isinstance(specs, list) else [specs]:
        if isinstance(spec, dict):
            v = caminho(reg, spec["caminho"])
            if v in (None, ""):
                continue
            if spec.get("basename"):
                v = re.split(r"[\\/]", str(v))[-1]
            if spec.get("regex"):
                m = re.search(spec["regex"], str(v))
                v = m.group(1) if m else None
            if spec.get("constante") is not None:
                v = spec["constante"]
        else:
            v = caminho(reg, spec)
        if v not in (None, "", [], {}):
            return v
    return None


def normalizar_valor(tipo, valor):
    s = str(valor).strip()
    if s.lower() in SENTINELAS:
        return None
    if tipo == "ip":
        try:
            return str(ipaddress.ip_address(s.split("%")[0].strip("[]")))
        except ValueError:
            return None
    if tipo in ("host", "dominio", "hash", "email"):
        s = s.lower().rstrip(".")
        if tipo == "host":
            s = s.split(".")[0] if not re.match(r"^\d+\.\d+\.\d+\.\d+$", s) else s
        return s
    if tipo == "usuario":
        s = s.lower()
        if "\\" in s:
            s = s.split("\\", 1)[1]
        if "@" in s and not s.startswith("@"):
            s = s.split("@", 1)[0]
        return s
    return s


def parse_ts(valor, tz_padrao="UTC"):
    """Devolve (iso_utc, assumido). Aceita ISO 8601, epoch s/ms/ns e 'YYYY-MM-DD HH:MM:SS'."""
    if valor in (None, ""):
        return None, False
    if isinstance(valor, (int, float)) or re.fullmatch(r"\d{10,19}(\.\d+)?", str(valor)):
        x = float(valor)
        while x > 1e11:
            x /= 1000.0
        return datetime.fromtimestamp(x, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z", False
    s = str(valor).strip().replace(" ", "T", 1)
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    assumido = False
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None, False
    if d.tzinfo is None:
        assumido = True
        offset = 0
        m = re.fullmatch(r"(?:UTC)?([+-]\d{2}):?(\d{2})", str(tz_padrao)) if tz_padrao not in ("UTC", "Z") else None
        if m:
            offset = int(m.group(1)) * 60 + (int(m.group(2)) if m.group(1)[0] != "-" else -int(m.group(2)))
        d = d.replace(tzinfo=timezone(timedelta(minutes=offset)))
    d = d.astimezone(timezone.utc)
    return d.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z", assumido


def aplicar_mapa(reg, mapa, ev_ref):
    """Registro nativo + mapa -> evento normalizado. Nunca descarta o nativo."""
    rel = mapa.get("relogio") or {}
    bruto_ts = None
    for c in rel.get("campos") or [rel.get("campo", "@timestamp")]:
        bruto_ts = caminho(reg, c)
        if bruto_ts not in (None, ""):
            break
    ts, assumido = parse_ts(bruto_ts, rel.get("tz_padrao", "UTC"))
    ev = {"ev_ref": ev_ref, "ts": ts, "fonte": mapa["fonte"], "classe": "outro", "acao": None, "resultado": None,
          "campos": {}, "entidades": [], "nativo": reg}
    if assumido:
        ev["ts_assumido"] = True
    campos_regra = {}
    for regra in mapa.get("classificacao") or []:
        if _casa(reg, regra.get("quando") or {}):
            campos_regra = regra.get("campos") or {}
            ev["classe"] = regra.get("classe", "outro")
            ev["acao"] = regra.get("acao")
            if "resultado" in regra:
                ev["resultado"] = regra["resultado"]
            if regra.get("campos_fixos"):
                ev["campos"].update(regra["campos_fixos"])
            break
    for nome, specs in campos_regra.items():
        v = _valor_campo(reg, specs) if specs is not None else None
        if v is not None:
            ev["campos"].setdefault(nome, v)
    for nome, specs in (mapa.get("campos") or {}).items():
        if nome in campos_regra:
            continue  # a regra decide este campo, inclusive para deixá-lo vazio (`campo: null`)
        v = _valor_campo(reg, specs)
        if v is not None:
            ev["campos"].setdefault(nome, v)
    if ev["resultado"] is None and mapa.get("resultado"):
        v = _valor_campo(reg, mapa["resultado"].get("campo"))
        if v is not None:
            ev["resultado"] = "sucesso" if str(v).lower() in map(str.lower, map(str, mapa["resultado"].get(
                "sucesso", []))) else "falha"
    vistos = set()
    for ent in mapa.get("entidades") or []:
        v = ev["campos"].get(ent["campo"])
        if v is None:
            continue
        nv = normalizar_valor(ent["tipo"], v)
        if nv and (ent["tipo"], ent["papel"], nv) not in vistos:
            vistos.add((ent["tipo"], ent["papel"], nv))
            ev["entidades"].append({"tipo": ent["tipo"], "papel": ent["papel"], "valor": nv})
    return ev


def ev_ref(fonte, conteudo_bruto_sha, n):
    return f"{fonte}:{conteudo_bruto_sha[:8]}:{n}"


def chave_entidade(tipo, valor):
    return f"{tipo}:{valor}"


def entidades(ev, tipo=None, papel=None):
    return [e for e in ev.get("entidades", []) if (tipo is None or e["tipo"] == tipo)
            and (papel is None or e["papel"] == papel)]


def sha8(texto):
    return hashlib.sha256(str(texto).encode()).hexdigest()[:8]


CHAVES_FILTRO = frozenset({"classe", "acao", "fonte", "resultado", "ts_de", "ts_ate", "entidade", "campos"})


class FiltroInvalido(ValueError):
    pass


def validar_filtro(filtro):
    """Chave desconhecida no filtro é erro: ignorá-la faria a consulta contar o store inteiro em silêncio."""
    if not isinstance(filtro, dict):
        raise FiltroInvalido(f"filtro deve ser objeto, não {type(filtro).__name__}")
    extra = set(filtro) - CHAVES_FILTRO
    if extra:
        dica = " (campo normalizado vai em \"campos\": {...})" if any("." in k or k in CAMPOS for k in extra) else ""
        raise FiltroInvalido(f"chaves desconhecidas no filtro: {sorted(extra)}; válidas: {sorted(CHAVES_FILTRO)}{dica}")
    if "campos" in filtro and not isinstance(filtro["campos"], dict):
        raise FiltroInvalido("filtro.campos deve ser objeto {campo: valor}")
    return filtro


def casa_filtro(ev, filtro):
    """Filtro comum de eventos (motor, reconstrução, detecção, sonda).

    filtro = {"classe": "processo" | [..], "acao": .., "fonte": .., "resultado": ..,
              "ts_de": iso, "ts_ate": iso (exclusivo),
              "entidade": "tipo:valor" | [..]   (qualquer papel; "tipo:*" = tem a entidade),
              "campos": {"processo.nome": "x" | ["x", "y"] | "~regex" | "*"}}
    Comparações de texto são sem distinção de maiúsculas.
    """
    if not filtro:
        return True
    validar_filtro(filtro)
    for k in ("classe", "acao", "fonte", "resultado"):
        if k in filtro and filtro[k] is not None:
            alvo = filtro[k] if isinstance(filtro[k], list) else [filtro[k]]
            if ev.get(k) not in alvo:
                return False
    ts = ev.get("ts") or ""
    if filtro.get("ts_de") and ts < filtro["ts_de"]:
        return False
    if filtro.get("ts_ate") and ts >= filtro["ts_ate"]:
        return False
    if filtro.get("entidade"):
        alvos = filtro["entidade"] if isinstance(filtro["entidade"], list) else [filtro["entidade"]]
        chaves = {f"{e['tipo']}:{e['valor']}" for e in ev.get("entidades", [])}
        tipos = {e["tipo"] for e in ev.get("entidades", [])}
        if not any(a in chaves or (a.endswith(":*") and a[:-2] in tipos) for a in alvos):
            return False
    for campo, esperado in (filtro.get("campos") or {}).items():
        v = ev.get("campos", {}).get(campo)
        if esperado == "*":
            if v in (None, ""):
                return False
            continue
        if v is None:
            return False
        sv = str(v).lower()
        if isinstance(esperado, list):
            if sv not in {str(x).lower() for x in esperado}:
                return False
        elif isinstance(esperado, str) and esperado.startswith("~"):
            if not re.search(esperado[1:], str(v), re.I):
                return False
        elif sv != str(esperado).lower():
            return False
    return True
