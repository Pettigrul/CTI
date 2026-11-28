"""Adaptador `mock`: SIEM simulado com perfis de ambiente (RF-10; ROADMAP H-12; ADR 0003; spec §6).

Gera telemetria sintética e determinística em UDM (normalizada pelo mapa `secops-udm`) e simula o que o ambiente
faz com ela: latência de ingestão, retenção, buraco temporal, truncamento por teto, campo não registrado, população
parcial, adulteração, restrição de leitura, cota, timeout e credencial ausente ou recusada. Os perfis ficam em
`knowledge/curado/fonte/mock-perfis.yaml` (cada um com `espera`); `--config` sobrepõe qualquer parâmetro.

    fonte executar mock --perfil buraco --caso C --passo P --consulta '{"filtro": {"classe": "processo"}}'
    fonte sonda --fonte mock --perfil buraco --caso C --passo P --escopo '{"entidade": "host", "janela": "…", …}'

Os cinco caminhos do protótipo (`prototipos/fonte_telemetria_mock.py`): `completo`; `parcial(truncado)` (perfil
`truncado`); lacuna (perfis de falha e de cobertura, pela sonda); campo fora do schema (perfil `sem-campo`, filtro
no campo não registrado → `nao-executado(validacao)`); validação que exigiria escrita (regra YARA-L ou dialeto de
regra → `nao-executado(validacao)`). O `sem-permissao` de catálogo é o perfil `catalogo-sem-permissao`.

Forma de consulta: a comum (`{"filtro": …}`, avaliada por `cti.evento.casa_filtro`), como no adaptador `arquivo`.
`caminho` troca o dado gerado por um arquivo de registros nativos (JSONL, lista JSON ou `{"events": [{"udm"…}]}`),
com o `mapa` correspondente; os perfis de ambiente continuam valendo. O mock não lê o ambiente nem a rede.
"""
import hashlib
import json
import random
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .. import knowledge_dir, miniyaml
from ..evento import CAMPOS, CLASSES, FiltroInvalido, aplicar_mapa, casa_filtro, normalizar_valor, validar_filtro
from .base import Fonte, _coleta, carregar_mapa

PERFIS = Path("curado") / "fonte" / "mock-perfis.yaml"
CHAVES_PLANO = {"forma", "filtro", "janela", "max_linhas"}
RX_REGRA = re.compile(r"(^\s*rule\s+[\w-]+\s*\{)|(^\s*(meta|events|condition)\s*:)", re.M)
RX_ROTULO = re.compile(r"(gabarito|r[oó]tulo|label|veredito|verdict|malicios|is_malicious|ground.?truth)", re.I)
FALHAS = {"cota": ("cota", "429 RESOURCE_EXHAUSTED simulado: cota de consultas esgotada"),
          "timeout": ("timeout", "consulta simulada estourou o tempo"),
          "auth-recusada": ("sem-credencial", "401 simulado: credencial recusada"),
          "erro": ("erro", "500 simulado: erro interno da fonte")}
IMAGENS = ["chrome.exe", "outlook.exe", "svchost.exe", "rundll32.exe", "powershell.exe", "teams.exe"]


class FalhaLeitura(RuntimeError):
    """A fonte não pôde ser lida (cota, timeout, credencial): vira lacuna, nunca leitura vazia."""

    def __init__(self, estado, detalhe):
        super().__init__(f"{estado}: {detalhe}")
        self.estado, self.detalhe = estado, detalhe


def perfis():
    return miniyaml.load(knowledge_dir() / PERFIS)


def resolver(perfil=None, **sobre):
    dados = perfis()
    nome = perfil or "completo"
    if nome not in dados["perfis"]:
        raise ValueError(f"perfil do mock inexistente: {nome} (perfis: {', '.join(sorted(dados['perfis']))})")
    p = {**dados["base"], **{k: v for k, v in dados["perfis"][nome].items() if k not in ("descricao", "espera")}}
    p.update({k: v for k, v in sobre.items() if v is not None})
    p["perfil"] = nome
    return p


def _t(iso):
    return datetime.fromisoformat(str(iso).replace("Z", "+00:00"))


def _iso(d):
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _apagar(reg, path):
    partes = path.split(".")
    atual = reg
    for parte in partes[:-1]:
        if isinstance(atual, dict):
            atual = atual.get(parte)
        elif isinstance(atual, list) and parte.isdigit() and int(parte) < len(atual):
            atual = atual[int(parte)]
        else:
            return
    if isinstance(atual, dict):
        atual.pop(partes[-1], None)


def gerar(p):
    """Registros UDM nativos do perfil (ordenados por tempo). A mesma semente gera os mesmos bytes."""
    rnd = random.Random(p["semente"])
    ini = _t(p["inicio"])
    fim = ini + timedelta(hours=float(p["horas"]))
    lo, hi = (p.get("intervalo_min") or [10, 40])[:2]
    dom = p.get("dominio", "corp.example")
    regs = []
    for idx, h in enumerate(p["hosts"]):
        t = ini + timedelta(minutes=rnd.randint(0, 9))
        ip = f"192.0.2.{10 + idx}"
        usuario = f"usr-{idx + 1:02d}"
        while t < fim:
            img = rnd.choice(IMAGENS)
            cmd = (f"{img} C:\\Windows\\System32\\shell32.dll,Control_RunDLL" if img == "rundll32.exe" else
                   f"{img} -NoProfile -Command Get-Date" if img == "powershell.exe" else img)
            pid = rnd.randint(100, 9000)
            regs.append({"metadata": {"event_timestamp": _iso(t), "event_type": "PROCESS_LAUNCH",
                                      "log_type": "WINDOWS_SYSMON", "product_name": "Sysmon (sintético)"},
                         "principal": {"hostname": f"{h}.{dom}", "ip": [ip], "user": {"userid": usuario},
                                       "process": {"pid": str(rnd.randint(100, 9000)),
                                                   "file": {"full_path": "C:\\Windows\\explorer.exe"}}},
                         "target": {"process": {"pid": str(pid), "command_line": cmd,
                                                "file": {"full_path": f"C:\\Windows\\System32\\{img}",
                                                         "sha256": hashlib.sha256(img.encode()).hexdigest()},
                                                "product_specific_process_id": f"MOCK:{h}:{pid}"}}})
            sorteio = rnd.random()
            if sorteio < 0.25:
                regs.append({"metadata": {"event_timestamp": _iso(t + timedelta(seconds=4)),
                                          "event_type": "NETWORK_CONNECTION", "log_type": "WINDOWS_SYSMON"},
                             "principal": {"hostname": f"{h}.{dom}", "ip": [ip], "port": rnd.randint(49152, 65535),
                                           "process": {"pid": str(pid),
                                                       "file": {"full_path": f"C:\\Windows\\System32\\{img}"}}},
                             "target": {"ip": [f"198.51.100.{rnd.randint(1, 254)}"], "port": 443,
                                        "hostname": rnd.choice(["updates.example", "cdn.example", "mail.example"])},
                             "network": {"ip_protocol": "TCP"}})
            elif sorteio < 0.32:
                bloqueado = rnd.random() < 0.2
                regs.append({"metadata": {"event_timestamp": _iso(t + timedelta(seconds=2)), "event_type": "USER_LOGIN",
                                          "log_type": "WINDOWS_SECURITY"},
                             "principal": {"hostname": f"{h}.{dom}", "ip": [f"203.0.113.{rnd.randint(1, 254)}"]},
                             "target": {"user": {"userid": usuario}},
                             "security_result": [{"action": "BLOCK" if bloqueado else "ALLOW",
                                                  **({"description": "senha incorreta"} if bloqueado else {})}]})
            t += timedelta(minutes=rnd.randint(int(lo), int(hi)))
    for i, r in enumerate(sorted(regs, key=lambda r: r["metadata"]["event_timestamp"])):
        r["metadata"]["id"] = f"mock-{i:05d}"
    return _ambiente(sorted(regs, key=lambda r: r["metadata"]["event_timestamp"]), p, ini, fim)


def _host(reg):
    return normalizar_valor("host", ((reg.get("principal") or {}).get("hostname")) or "")


def _ambiente(regs, p, ini, fim):
    """O que o ambiente fez com o dado: buraco, sem fonte, latência, retenção, campo ausente, adulteração."""
    sem_fonte = set(p.get("sem_fonte") or [])
    buracos = [(b["host"], ini + timedelta(hours=float(b["de_h"])), ini + timedelta(hours=float(b["ate_h"])))
               for b in p.get("buracos") or []]
    corte_fim = fim - timedelta(hours=float(p["latencia_horas"])) if p.get("latencia_horas") else fim
    corte_ini = ini + timedelta(hours=float(p["retido_desde_horas"])) if p.get("retido_desde_horas") else ini
    out = []
    for r in regs:
        h, ts = _host(r), _t(r["metadata"]["event_timestamp"])
        if h in sem_fonte or not (corte_ini <= ts < corte_fim):
            continue
        if any(h == bh and de <= ts < ate for bh, de, ate in buracos):
            continue
        out.append(r)
    mapa = carregar_mapa(p.get("mapa") or "secops-udm")
    caminhos = lambda campo: [s["caminho"] if isinstance(s, dict) else s  # noqa: E731
                              for s in (mapa.get("campos") or {}).get(campo) or []]
    for campo in p.get("nao_registra") or []:
        for r in out:
            for c in caminhos(campo):
                _apagar(r, c)
    rnd = random.Random(int(p["semente"]) + 1)
    for n in p.get("nulos") or []:
        for r in out:
            if _host(r) == n["host"] and r["metadata"]["event_type"] == "PROCESS_LAUNCH" and \
                    rnd.random() < float(n["fracao"]):
                for c in caminhos(n["campo"]):
                    _apagar(r, c)
    for a in p.get("adulterar") or []:
        out.append({"metadata": {"id": f"mock-wipe-{a['host']}",
                                 "event_timestamp": _iso(ini + timedelta(hours=float(a["h"]))),
                                 "event_type": "SYSTEM_AUDIT_LOG_WIPE", "log_type": "WINDOWS_SECURITY"},
                    "principal": {"hostname": f"{a['host']}.{p.get('dominio', 'corp.example')}"}})
    return sorted(out, key=lambda r: r["metadata"]["event_timestamp"])


def _ler_registros(caminho):
    texto = Path(caminho).read_text(encoding="utf-8")
    if texto.lstrip().startswith(("[", "{")):
        try:
            dados = json.loads(texto)
        except ValueError:
            dados = None
        if dados is not None:
            itens = (dados.get("events") or dados.get("data") or []) if isinstance(dados, dict) else dados
            return [_desembrulhar(x) for x in itens]
    return [_desembrulhar(json.loads(ln)) for ln in texto.splitlines() if ln.strip()]


def _desembrulhar(x):
    if isinstance(x, dict) and isinstance(x.get("udm"), dict):
        return x["udm"]
    if isinstance(x, dict) and x.get("type") == "log" and isinstance(x.get("attributes"), dict):
        return x["attributes"]
    return x


class FonteMock(Fonte):
    nome = "mock"
    plataforma = "mock"
    REFERENCIAS = ("knowledge/curado/fonte/mock-perfis.yaml", "docs/adr/0003-contrato-de-fonte-de-telemetria.md")

    def __init__(self, perfil=None, caminho=None, mapa=None, **kw):
        sobre = {k: kw.pop(k) for k in list(kw) if k in perfis()["base"] or k in (
            "max_linhas", "latencia_horas", "retido_desde_horas", "buracos", "sem_fonte", "nao_registra", "nulos",
            "adulterar", "sem_permissao", "falha", "credencial", "catalogo")}
        self.p = resolver(perfil, **sobre)
        super().__init__(mapa=mapa or self.p.get("mapa"), **kw)
        self.caminho = Path(caminho) if caminho else None
        self.plataforma = f"mock:{self.p.get('plataforma_simulada', 'generica')}"
        self.SUPERFICIES = ({"id": "busca", "dialetos": ["comum"], "max_linhas": int(self.p["max_linhas"]),
                             "janela_max_dias": None, "paginacao": False, "validacao": "local", "assincrono": False,
                             "cota": "simulada (perfil cota)" if self.p.get("falha") == "cota" else None,
                             "estado": "disponivel", "origem": {"tipo": "operador", "perfil": self.p["perfil"]}},
                            {"id": "regras", "dialetos": ["yl2-regra"], "max_linhas": 0, "janela_max_dias": 0,
                             "paginacao": False, "validacao": "nao-suportado-somente-leitura", "assincrono": False,
                             "cota": None, "estado": "nao-suportado",
                             "origem": {"tipo": "operador", "perfil": self.p["perfil"]}})
        self._cache = None
        self._ultima = {"estado": "ok", "registros": [], "detalhe": ""}

    # ------------------------------------------------------------ dado e ambiente
    @property
    def perfil(self):
        return self.p["perfil"]

    def _par(self):
        """[(nativo, normalizado)] de tudo o que a fonte guardou (antes da restrição de leitura)."""
        if self._cache is None:
            regs = _ler_registros(self.caminho) if self.caminho else gerar(self.p)
            mapa = self._mapa()
            self._cache = [(r, aplicar_mapa(r, mapa, f"{self.rotulo}:pre:{i}")) for i, r in enumerate(regs)]
        return self._cache

    def _ocultos(self):
        sp = self.p.get("sem_permissao")
        if not sp or sp == "*":
            return set()
        return {normalizar_valor("host", h) for h in sp}

    def _visiveis(self, janela=None, filtro=None):
        f = dict(filtro or {})
        if janela:
            f.update({"ts_de": janela["de"], "ts_ate": janela["ate"]})
        ocultos = self._ocultos()
        out, n_ocultos = [], 0
        for nat, ev in self._par():
            if not casa_filtro(ev, f):
                continue
            if ocultos and {e["valor"] for e in ev["entidades"] if e["tipo"] == "host"} & ocultos:
                n_ocultos += 1
                continue
            out.append(nat)
        return out, n_ocultos

    def _janela_dados(self):
        ini = _t(self.p["inicio"])
        return {"de": _iso(ini).replace("Z", ".000Z"),
                "ate": _iso(ini + timedelta(hours=float(self.p["horas"]))).replace("Z", ".000Z"), "tz": "UTC"}

    def manifesto_sonda(self):
        """O que a sonda precisa saber da fonte simulada (como a entrada de `fontes.yaml`)."""
        m = {"populacao_esperada": {"entidade": "host", "denominador": "inventario", "ref": f"mock:{self.perfil}",
                                    "valores": list(self.p["hosts"])},
             "nao_registra": list(self.p.get("nao_registra") or [])}
        if self.p.get("sem_permissao"):
            m["sem_permissao"] = self.p["sem_permissao"]
        return m

    def eventos(self, janela=None, filtro=None):
        """Eventos normalizados visíveis ao principal (para a sonda). Falha simulada levanta `FalhaLeitura`."""
        falha = self._falha()
        if falha:
            self._ultima = {"estado": falha[0], "registros": [], "detalhe": falha[1], "operacao": "sonda"}
            raise FalhaLeitura(*falha)
        regs = [] if self.p.get("sem_permissao") == "*" else self._visiveis(janela, filtro)[0]
        self._ultima = {"estado": "ok", "registros": regs, "detalhe": "", "operacao": "sonda", "janela": janela}
        bruto, _ = self._bruto({}, {})
        sha = hashlib.sha256(bruto).hexdigest()
        return self._normalizar(regs, sha, {})

    # ------------------------------------------------------------ contrato
    def _falha(self):
        if self.p.get("credencial") == "ausente":
            return ("sem-credencial", self._credencial())
        if self.p.get("falha"):
            if self.p["falha"] not in FALHAS:
                raise ValueError(f"falha do mock fora de {sorted(FALHAS)}: {self.p['falha']}")
            return FALHAS[self.p["falha"]]
        return None

    def _credencial(self):
        if self.p.get("credencial") == "ausente":
            return f"sem credencial no ambiente (simulado pelo perfil {self.perfil} do mock)"
        return None

    def _fecharia(self, estado):
        if estado == "sem-credencial":
            return f"credencial válida (perfil simulado {self.perfil}: use outro perfil ou a fonte real)"
        return super()._fecharia(estado)

    def descrever(self, api=False):
        m = super().descrever(api=api)
        m["perfil"] = {"nome": self.perfil, "parametros": {k: v for k, v in self.p.items() if k != "perfil"}}
        m["perfis"] = sorted(perfis()["perfis"])
        return m

    def camadas_estaticas(self):
        cam = super().camadas_estaticas()
        org = {"tipo": "operador", "metodo": f"mock:{self.perfil}"}
        par = self._par()
        ts = sorted(ev["ts"] for _, ev in par if ev["ts"])
        cam["catalogo"] = ({"estado": "sem-permissao", "origem": org, "detalhe": "403 simulado: logTypes.list fora do papel",
                            "valor": None} if self.p.get("catalogo") == "sem-permissao" else
                           {"estado": "disponivel", "origem": org,
                            "valor": sorted({(n.get("metadata") or {}).get("log_type") for n, _ in par} - {None})})
        cam["presenca"] = {"estado": "disponivel" if ts else "parcial", "origem": org,
                           "valor": {"ts_min": ts[0] if ts else None, "ts_max": ts[-1] if ts else None, "n": len(par)}}
        cam["schema"] = {"estado": "disponivel", "origem": org, "mapa": self.mapa_nome,
                         "valor": sorted({k for _, ev in par for k in ev["campos"]}),
                         "nao_registra": list(self.p.get("nao_registra") or [])}
        cam["restricao"] = {"estado": "sem-permissao" if self.p.get("sem_permissao") == "*" else
                            ("parcial" if self.p.get("sem_permissao") else "disponivel"), "origem": org,
                            "valor": {"sem_permissao": self.p.get("sem_permissao")}}
        cam["extensoes"] = {"estado": "nao-suportado", "origem": org, "valor": "só forma comum"}
        return cam

    def _validar(self, c, v):
        v["superficie"], v["dialeto"] = "busca", "comum"
        if c.get("forma") != "comum":
            texto = c.get("texto") or ""
            if RX_REGRA.search(texto) or "regra" in str(c.get("dialeto") or "") or "rule" in str(c.get("dialeto") or ""):
                v["superficie"], v["dialeto"] = "regras", c.get("dialeto") or "yl2-regra"
                v["erros"].append("validar regra exigiria escrita na plataforma (N0): o mock, como os SIEMs do "
                                  "harness, só lê; use a forma comum de busca")
            else:
                v["erros"].append("o mock aceita só a forma comum {filtro} (consulta nativa: secops ou datadog)")
            v["consulta_efetiva"] = json.dumps(c, ensure_ascii=False, sort_keys=True, default=str)[:2000]
            return
        extras = set(c) - CHAVES_PLANO
        if extras:
            v["erros"].append(f"chaves do plano não suportadas pelo mock: {sorted(extras)}")
        filtro = c.get("filtro") or {}
        try:
            validar_filtro(filtro)
        except FiltroInvalido as e:
            v["erros"].append(str(e))
            filtro = {}
        for cl in ([filtro["classe"]] if isinstance(filtro.get("classe"), str) else filtro.get("classe") or []):
            if cl not in CLASSES:
                v["erros"].append(f"classe desconhecida: {cl}")
        nao_reg = set(self.p.get("nao_registra") or [])
        for campo in (filtro.get("campos") or {}):
            if RX_ROTULO.search(campo):
                v["erros"].append(f"campo de rótulo recusado ({campo}): o mock não expõe gabarito (isolamento, ADR 0021)")
            elif campo in nao_reg:
                v["erros"].append(f"campo fora do schema da fonte: {campo} não é registrado (perfil {self.perfil}); "
                                  "o zero seria falso")
            elif campo not in CAMPOS:
                v["avisos"].append(f"campo fora do vocabulário normalizado: {campo}")
        for ent in ([filtro["entidade"]] if isinstance(filtro.get("entidade"), str) else filtro.get("entidade") or []):
            if RX_ROTULO.search(str(ent)):
                v["erros"].append(f"entidade de rótulo recusada ({ent})")
        janela = c.get("janela")
        if not janela:
            janela = self._janela_dados()
            c["janela"] = janela
            v["avisos"].append("sem janela: usada a janela dos dados do mock, declarada na consulta efetiva")
        v["consulta_efetiva"] = json.dumps({"filtro": filtro, "janela": janela, "perfil": self.perfil,
                                            "mapa": self.mapa_nome,
                                            **({"arquivo": self.caminho.name} if self.caminho else {})},
                                           ensure_ascii=False, sort_keys=True)

    def _contar(self, c, v):
        falha = self._falha()
        if falha:
            self._ultima = {"estado": falha[0], "registros": [], "detalhe": falha[1]}
            return _coleta(estado=falha[0], detalhe=falha[1], cota=self._cota(falha[0]))
        if self.p.get("sem_permissao") == "*":
            self._ultima = {"estado": "sem-permissao", "registros": [], "detalhe": "403 simulado"}
            return _coleta(estado="sem-permissao", detalhe="403 simulado: principal sem leitura sobre a fonte")
        regs, ocultos = self._visiveis(c.get("janela"), c.get("filtro"))
        self._ultima = {"estado": "ok", "registros": [], "detalhe": "", "contagem": len(regs)}
        if ocultos:  # a restrição de leitura torna a contagem inexata: nada de atalho pelo zero
            return _coleta(n=None, exato=False)
        return _coleta(n=len(regs), exato=True)

    def _cota(self, estado):
        return {"simulada": True, "x-ratelimit-remaining": "0", "retry-after": "60"} if estado == "cota" else None

    def _buscar(self, c, v, teto):
        falha = self._falha()
        if falha:
            self._ultima = {"estado": falha[0], "registros": [], "detalhe": falha[1]}
            return _coleta(estado=falha[0], detalhe=falha[1], cota=self._cota(falha[0]))
        if self.p.get("sem_permissao") == "*":
            self._ultima = {"estado": "sem-permissao", "registros": [], "detalhe": "403 simulado"}
            return _coleta(estado="sem-permissao", detalhe="403 simulado: principal sem leitura sobre a fonte")
        regs, ocultos = self._visiveis(c.get("janela"), c.get("filtro"))
        dev = regs[:teto]
        trunc = len(regs) > teto
        av = [f"teto de {teto} linha(s) da superfície atingido (perfil {self.perfil})"] if trunc else []
        if ocultos:
            det = (f"restrição de leitura simulada ocultou {ocultos} evento(s) de "
                   f"{len(self._ocultos())} host(s)")
            self._ultima = {"estado": "sem-permissao", "registros": dev, "detalhe": det}
            return _coleta(estado="sem-permissao", detalhe=det, registros=dev, truncado=trunc, avisos=av)
        self._ultima = {"estado": "ok", "registros": dev, "detalhe": ""}
        return _coleta(registros=dev, truncado=trunc, n=len(regs), exato=True, avisos=av)

    def _bruto(self, c, v):
        """Bruto da simulação: perfil, consulta efetiva e os registros nativos devolvidos (ordem = ev_ref)."""
        u = self._ultima
        doc = {"adaptador": self.nome, "versao": self.versao, "plataforma": self.plataforma, "perfil": self.perfil,
               "operacao": u.get("operacao", "executar"), "consulta_efetiva": (v or {}).get("consulta_efetiva"),
               "janela": (c or {}).get("janela") or u.get("janela"),
               "simulacao": {"estado": u["estado"], "detalhe": u.get("detalhe", "")},
               "registros": u["registros"]}
        return json.dumps(doc, ensure_ascii=False, sort_keys=True).encode("utf-8"), "json"


__all__ = ["FalhaLeitura", "FonteMock", "gerar", "perfis", "resolver"]
