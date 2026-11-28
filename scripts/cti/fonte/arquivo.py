"""Adaptador `arquivo`: logs locais já exportados (ADR 0003; spec §6).

Não reimplementa ingestão: o parse delega aos leitores do motor (`cti.motor.formatos`: JSONL, JSON, CSV, Zeek,
syslog, kv, com detecção por assinatura) quando o pacote existe, e cai para leitura JSONL simples quando não.
A normalização é `cti.evento.aplicar_mapa` com o mapa de `knowledge/curado/mapas/` (ou `cases/<id>/mapas/`).

Forma de consulta: só a comum, `{"filtro": <filtro de cti.evento.casa_filtro>}` mais a janela. A janela é
opcional aqui (logs fornecidos podem ser o escopo inteiro); sem ela, a consulta efetiva declara a janela do arquivo.
O bruto da evidência é o próprio arquivo (sha256 dos bytes originais); `ev_ref` aponta a posição no arquivo.
"""
import hashlib
import json
from pathlib import Path

from .. import vocab
from ..evento import CAMPOS, CLASSES, aplicar_mapa, casa_filtro, ev_ref
from .base import ConsultaInvalida, Fonte, _coleta, carregar_mapa

CHAVES_FILTRO = {"classe", "acao", "fonte", "resultado", "entidade", "campos"}


def _ler_registros(dados, nome):
    """[(pos, registro|None, erro|None)] pelos leitores do motor; JSONL simples se o motor não estiver presente."""
    try:
        from ..motor import formatos  # noqa: PLC0415 (dependência opcional, do agente do motor)
    except ImportError:
        formatos = None
    if formatos is not None:
        dados_abertos, _ = formatos.abrir(dados)
        fmt, op = formatos.detectar(dados_abertos, nome)
        return [(pos, reg, erro) for pos, reg, erro, _h in formatos.ler(dados_abertos, fmt, op)], fmt
    out = []
    for pos, linha in enumerate(dados.decode("utf-8", "replace").splitlines(), 1):
        if not linha.strip():
            continue
        try:
            reg = json.loads(linha)
            out.append((pos, reg, None) if isinstance(reg, dict) else (pos, None, "nao-objeto"))
        except ValueError:
            out.append((pos, None, "json-invalido"))
    return out, "jsonl"


class FonteArquivo(Fonte):
    nome = "arquivo"
    plataforma = "arquivo-local"
    SUPERFICIES = ({"id": "arquivo", "dialetos": ["comum"], "max_linhas": None, "janela_max_dias": None,
                    "paginacao": False, "validacao": "local", "assincrono": False, "cota": None},)
    REFERENCIAS = ("docs/adr/0003-contrato-de-fonte-de-telemetria.md",)

    def __init__(self, caminho=None, **kw):
        super().__init__(**kw)
        if not caminho:
            raise ValueError("adaptador arquivo exige `caminho`")
        self.caminho = Path(caminho)
        self._cache = None
        teto = (vocab("motor.tetos") or {}).get("eventos_stdlib", 200000)
        self.SUPERFICIES = ({**self.SUPERFICIES[0], "max_linhas": int(teto)},)

    # ------------------------------------------------------------ leitura
    def _arquivos(self):
        if self.caminho.is_dir():
            return sorted(p for p in self.caminho.iterdir() if p.is_file() and not p.name.startswith("."))
        return [self.caminho]

    def _dados(self):
        """Bytes originais (um arquivo, ou a concatenação ordenada de um diretório) e os eventos normalizados."""
        if self._cache is None:
            arqs = self._arquivos()
            dados = b"".join(p.read_bytes() if len(arqs) == 1 else p.read_bytes().rstrip(b"\n") + b"\n" for p in arqs)
            sha = hashlib.sha256(dados).hexdigest()
            regs, fmt = _ler_registros(dados, arqs[0].name if arqs else "")
            mapa = carregar_mapa(self.mapa_nome, self.caso_dir)
            eventos, rejeitados = [], 0
            for pos, reg, erro in regs:
                if reg is None:
                    rejeitados += 1
                    continue
                eventos.append(aplicar_mapa(reg, mapa, ev_ref(self.rotulo, sha, pos)))
            sem_ts = sum(1 for e in eventos if not e["ts"])
            self._cache = {"dados": dados, "sha": sha, "formato": fmt, "eventos": eventos,
                           "n_lidos": len(regs), "n_rejeitados": rejeitados, "n_sem_ts": sem_ts,
                           "arquivos": [p.name for p in arqs]}
        return self._cache

    def eventos(self, janela=None, filtro=None):
        """Eventos normalizados do arquivo (para a sonda). `janela` = {de, ate} já normalizada."""
        d = self._dados()
        f = dict(filtro or {})
        if janela:
            f.update({"ts_de": janela["de"], "ts_ate": janela["ate"]})
        return [e for e in d["eventos"] if casa_filtro(e, f)]

    # ------------------------------------------------------------ contrato
    def _credencial(self):
        if not self.caminho.exists():
            return f"arquivo inexistente: {self.caminho.name}"
        return None

    def camadas_estaticas(self):
        cam = super().camadas_estaticas()
        if not self.caminho.exists():
            return cam
        d = self._dados()
        ts = sorted(e["ts"] for e in d["eventos"] if e["ts"])
        campos = sorted({k for e in d["eventos"] for k in e["campos"]})
        medido = {"tipo": "api", "metodo": "leitura do arquivo"}
        cam["catalogo"] = {"estado": "disponivel", "origem": medido, "valor": sorted({e["fonte"] for e in d["eventos"]})}
        cam["presenca"] = {"estado": "disponivel" if ts else "parcial", "origem": medido,
                           "valor": {"ts_min": ts[0] if ts else None, "ts_max": ts[-1] if ts else None,
                                     "n_lidos": d["n_lidos"], "n_rejeitados": d["n_rejeitados"],
                                     "n_sem_ts": d["n_sem_ts"], "formato": d["formato"]}}
        cam["schema"] = {"estado": "disponivel", "origem": medido, "valor": campos, "mapa": self.mapa_nome}
        cam["restricao"] = {"estado": "nao-suportado", "origem": medido, "valor": None}
        cam["extensoes"] = {"estado": "nao-suportado", "origem": medido,
                            "valor": "dialeto duckdb-sql fica no motor (motorctl consulta)"}
        return cam

    def _validar(self, c, v):
        v["superficie"] = "arquivo"
        v["dialeto"] = "comum"
        if c.get("forma") != "comum":
            v["erros"].append("o adaptador arquivo só aceita a forma comum {filtro}; SQL nativo é do motor "
                              "(motorctl consulta)")
            v["consulta_efetiva"] = json.dumps(c, ensure_ascii=False, sort_keys=True, default=str)[:2000]
            return
        filtro = c.get("filtro") or {}
        if not isinstance(filtro, dict):
            v["erros"].append("filtro deve ser objeto")
            filtro = {}
        extras = set(filtro) - CHAVES_FILTRO
        if extras:
            v["erros"].append(f"chaves de filtro não suportadas: {sorted(extras)} (a janela vai em `janela`)")
        for cl in ([filtro["classe"]] if isinstance(filtro.get("classe"), str) else filtro.get("classe") or []):
            if cl not in CLASSES:
                v["erros"].append(f"classe desconhecida: {cl}")
        for campo in (filtro.get("campos") or {}):
            if campo not in CAMPOS:
                v["avisos"].append(f"campo fora do vocabulário normalizado: {campo}")
        try:
            carregar_mapa(self.mapa_nome, self.caso_dir) if self.mapa_nome else None
        except FileNotFoundError as e:
            v["erros"].append(str(e))
        if not self.mapa_nome:
            v["erros"].append("adaptador arquivo exige `mapa` (knowledge/curado/mapas/<mapa>.yaml)")
        janela = c.get("janela")
        if not janela and self.caminho.exists() and not v["erros"]:
            ts = sorted(e["ts"] for e in self._dados()["eventos"] if e["ts"])
            if ts:
                janela = {"de": ts[0], "ate": _depois(ts[-1]), "tz": "UTC"}
                c["janela"] = janela
                v["avisos"].append("sem janela: usada a janela do arquivo, declarada na consulta efetiva")
        v["consulta_efetiva"] = json.dumps({"filtro": filtro, "janela": janela, "arquivo": self.caminho.name,
                                            "mapa": self.mapa_nome}, ensure_ascii=False, sort_keys=True)

    def _filtrados(self, c):
        return self.eventos(c.get("janela"), c.get("filtro"))

    def _contar(self, c, v):
        return _coleta(n=len(self._filtrados(c)), exato=True)

    def _buscar(self, c, v, teto):
        evs = self._filtrados(c)
        d = self._dados()
        av = []
        if d["n_rejeitados"]:
            av.append(f"{d['n_rejeitados']} registro(s) rejeitado(s) no parse do arquivo")
        if d["n_sem_ts"]:
            av.append(f"{d['n_sem_ts']} evento(s) sem timestamp legível (fora de qualquer janela)")
        return _coleta(registros=evs[:teto], truncado=len(evs) > teto, n=len(evs), exato=True, avisos=av)

    def _normalizar(self, registros, sha, v):
        return registros  # já normalizados na leitura, com ev_ref na posição do arquivo

    def _bruto(self, c, v):
        d = self._dados()
        return d["dados"], (d["formato"] if d["formato"] in ("jsonl", "json", "csv", "tsv") else "log")


def _depois(ts):
    """Fim exclusivo logo depois do último evento (ms)."""
    from datetime import datetime, timedelta
    d = datetime.fromisoformat(ts.replace("Z", "+00:00")) + timedelta(milliseconds=1)
    return d.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


__all__ = ["FonteArquivo", "ConsultaInvalida"]
