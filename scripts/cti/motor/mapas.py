"""Mapas de dados: carga, detecção por assinatura e aplicação (ADR 0013 §5; formato em `cti/evento.py`).

Procura `cases/<id>/mapas/<nome>.yaml` (mapa do caso, proposto com `decisao`) e depois
`knowledge/curado/mapas/<nome>.yaml`. Qualquer mapa no formato de `cti/evento.py` é aceito por nome.

Extensões opcionais do formato, todas ignoradas por `evento.aplicar_mapa` (o mapa continua válido lá):
  deteccao:   assinatura para a detecção automática; um mapa ou lista de alternativas
              `{requer: [caminhos não vazios], quando: {...como em classificacao}}`.
  compoe:     [mapa, ...]  mapa composto: cada registro usa o primeiro componente cuja `deteccao` casa
              (ex.: `winlogbeat` = sysmon + windows-security no mesmo export); o resto usa o `generico`.
  classificacao[].campos: campos que valem só para os registros daquela regra (substituem os globais);
              resolve, por exemplo, o principal do 4624 (Target) e o do 4688 (Subject) no mesmo mapa.
"""
import copy
import os

from .. import evento, knowledge_dir, miniyaml
from . import sha256

GENERICO = "generico"
# Assinaturas para mapas que não declaram `deteccao` (escritos por outras frentes).
ASSINATURAS_PADRAO = {
    "secops-udm": [{"requer": ["metadata.event_type"]}, {"requer": ["udm.metadata.event_type"]}],
    "datadog-logs": [{"requer": ["attributes"], "quando": {"type": "log"}}, {"requer": ["content.attributes"]},
                     {"requer": ["attributes.service", "attributes.timestamp"]}],
}
LIMIAR_DETECCAO = 0.9
LIMIAR_PARCIAL = 0.5
AMOSTRA = 200


class ErroMapa(ValueError):
    def __init__(self, msg, motivo="mapa-desconhecido", candidatos=()):
        super().__init__(msg)
        self.motivo, self.candidatos = motivo, list(candidatos)


def _dirs(caso_dir=None):
    out = []
    if caso_dir:
        out.append(("caso", os.path.join(str(caso_dir), "mapas")))
    out.append(("curado", str(knowledge_dir() / "curado" / "mapas")))
    return out


def listar(caso_dir=None):
    nomes = {}
    for origem, d in _dirs(caso_dir):
        if os.path.isdir(d):
            for f in sorted(os.listdir(d)):
                if f.endswith(".yaml"):
                    nomes.setdefault(f[:-5], origem)
    return dict(sorted(nomes.items()))


_cache = {}


def carregar(nome, caso_dir=None):
    for origem, d in _dirs(caso_dir):
        p = os.path.join(d, f"{nome}.yaml")
        if os.path.exists(p):
            with open(p, "rb") as f:
                bruto = f.read()
            chave = (p, sha256(bruto))
            if chave not in _cache:
                try:
                    m = miniyaml.loads(bruto.decode("utf-8"))
                except miniyaml.ErroYaml as e:
                    raise ErroMapa(f"mapa {nome} ilegível: {e}", motivo="mapa-invalido") from None
                if not isinstance(m, dict) or not m.get("fonte"):
                    raise ErroMapa(f"mapa {nome} sem `fonte`", motivo="mapa-invalido")
                m["_nome"], m["_origem"], m["_sha256"] = nome, origem, chave[1]
                _cache[chave] = m
            return _cache[chave]
    raise ErroMapa(f"mapa desconhecido: {nome}", candidatos=list(listar(caso_dir)))


def assinaturas(mapa):
    det = mapa.get("deteccao") or ASSINATURAS_PADRAO.get(mapa.get("_nome")) or []
    return det if isinstance(det, list) else [det]


def casa_assinatura(reg, alternativas):
    for alt in alternativas:
        if all(evento.caminho(reg, c) not in (None, "", [], {}) for c in alt.get("requer") or []) \
                and evento._casa(reg, alt.get("quando") or {}):
            return True
    return False


def _especificidade(alternativas):
    return max([len(a.get("requer") or []) + len(a.get("quando") or {}) for a in alternativas] or [0])


def detectar(registros, caso_dir=None):
    """Escolhe o mapa pela assinatura dos registros. Devolve (nome, info{fracao, avisos, candidatos}).

    ≥ 0,9 dos registros casando: escolhido; empate de fração e especificidade: ErroMapa(mapa-ambiguo).
    Entre 0,5 e 0,9: escolhido com aviso `deteccao_parcial`. Abaixo: `generico` com aviso `mapa_generico`.
    """
    amostra = registros[:AMOSTRA]
    if not amostra:
        return GENERICO, {"fracao": 0.0, "avisos": ["mapa_generico(sem-registros)"]}
    placar = []
    for nome in listar(caso_dir):
        if nome == GENERICO:
            continue
        try:
            m = carregar(nome, caso_dir)
        except ErroMapa:
            continue
        alts = assinaturas(m)
        if not alts:
            continue
        fr = sum(casa_assinatura(r, alts) for r in amostra) / len(amostra)
        if fr > 0:
            placar.append((round(fr, 4), _especificidade(alts), nome))
    placar.sort(key=lambda x: (-x[0], -x[1], x[2]))
    candidatos = [{"mapa": n, "fracao": f} for f, _, n in placar[:5]]
    if not placar or placar[0][0] < LIMIAR_PARCIAL:
        return GENERICO, {"fracao": placar[0][0] if placar else 0.0, "candidatos": candidatos,
                          "avisos": ["mapa_generico(nenhum mapa reconhecido; use --mapa)"]}
    topo = placar[0]
    empatados = [p for p in placar if p[0] == topo[0] and p[1] == topo[1]]
    if len(empatados) > 1:
        raise ErroMapa("mais de um mapa casa com a mesma força", motivo="mapa-ambiguo",
                       candidatos=[p[2] for p in empatados])
    avisos = [] if topo[0] >= LIMIAR_DETECCAO else [f"deteccao_parcial({topo[2]}: {topo[0]})"]
    return topo[2], {"fracao": topo[0], "candidatos": candidatos, "avisos": avisos}


def caminhos_referenciados(mapa):
    """Caminhos nativos que o mapa lê (para o `sem_mapa` do perfil)."""
    out = set()
    rel = mapa.get("relogio") or {}
    out.update(rel.get("campos") or [rel.get("campo", "@timestamp")])

    def specs(s):
        for x in s if isinstance(s, list) else [s]:
            if isinstance(x, dict):
                out.add(x.get("caminho"))
            elif x:
                out.add(x)
    for s in (mapa.get("campos") or {}).values():
        specs(s)
    for regra in mapa.get("classificacao") or []:
        out.update((regra.get("quando") or {}).keys())
        for s in (regra.get("campos") or {}).values():
            specs(s)
    if mapa.get("resultado"):
        specs(mapa["resultado"].get("campo"))
    for alt in assinaturas(mapa):
        out.update(alt.get("requer") or [])
    out.discard(None)
    return out


class Aplicador:
    """Aplica um mapa (simples ou composto) com fuso declarado e rótulo de fonte opcionais."""

    def __init__(self, mapa, caso_dir=None, tz=None, fonte=None):
        self.mapa, self.tz, self.fonte = mapa, tz, fonte
        self.nome = mapa["_nome"]
        self.componentes = []
        if mapa.get("compoe"):
            for n in mapa["compoe"]:
                c = carregar(n, caso_dir)
                self.componentes.append((assinaturas(c), _Simples(c, tz)))
            self.reserva = _Simples({**carregar(GENERICO, caso_dir), "fonte": mapa["fonte"]}, tz)
        else:
            self.simples = _Simples(mapa, tz)
        partes = [f"{self.nome}@{mapa.get('versao', '?')}"]
        for _, s in self.componentes:
            partes.append(f"{s.mapa['_nome']}@{s.mapa.get('versao', '?')}")
        self.versao = "+".join(partes)
        self.sha256 = sha256("".join([mapa["_sha256"]] + [s.mapa.get("_sha256", "") for _, s in self.componentes]))

    def referenciados(self):
        if not self.componentes:
            return caminhos_referenciados(self.mapa)
        out = set()
        for _, s in self.componentes:
            out |= caminhos_referenciados(s.mapa)
        return out

    def aplicar(self, reg, ref):
        if self.componentes:
            alvo = self.reserva
            for alts, s in self.componentes:
                if casa_assinatura(reg, alts):
                    alvo = s
                    break
        else:
            alvo = self.simples
        ev = alvo.aplicar(reg, ref)
        if self.fonte:
            ev["fonte"] = self.fonte
        return ev


class _Simples:
    def __init__(self, mapa, tz):
        m = dict(mapa)
        if tz:
            m["relogio"] = {**(m.get("relogio") or {}), "tz_padrao": tz}
        self.mapa, self.tz = m, tz
        rel = m.get("relogio") or {}
        self.relogio = rel.get("campos") or [rel.get("campo", "@timestamp")]
        regras = m.get("classificacao") or []
        self.por_regra = None
        if any(r.get("campos") for r in regras):
            self.por_regra = []
            for r in regras:
                if r.get("campos"):
                    mi = copy.copy(m)
                    mi["campos"] = {**(m.get("campos") or {}), **r["campos"]}
                    self.por_regra.append((r, mi))
                else:
                    self.por_regra.append((r, m))

    def _efetivo(self, reg):
        if self.por_regra is None:
            return self.mapa
        for regra, mi in self.por_regra:
            if evento._casa(reg, regra.get("quando") or {}):
                return mi
        return self.mapa

    def aplicar(self, reg, ref):
        ev = evento.aplicar_mapa(reg, self._efetivo(reg), ref)
        bruto = None
        for c in self.relogio:
            bruto = evento.caminho(reg, c)
            if bruto not in (None, ""):
                break
        ev["ts_bruto"] = None if bruto in (None, "") else str(bruto)
        if ev.get("ts_assumido") and self.tz:
            ev.pop("ts_assumido")
            ev["tz_origem"] = "declarada"
        elif ev.get("ts_assumido"):
            ev["tz_origem"] = "assumida"
        elif ev.get("ts"):
            ev["tz_origem"] = "explicita"
        else:
            ev["tz_origem"] = None
        return ev
