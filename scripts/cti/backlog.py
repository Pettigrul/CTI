"""Backlog de abstracts CTI → hunt: `cases/backlog.jsonl` (ADR 0020; spec §11; contratos §1.3, §6.12).

Mesma mecânica do ledger (`cti.ledger.Ledger`): append-only, IDs sob `flock`, cadeia `prev`, transições como registro.
Registros: `abstract` (AB-NNNN) e `transicao` (T-NNNN, alvo AB-…).

Abstract:
  gatilho{tipo_objeto, ref}            tipo_objeto de knowledge/curado/cti-para-hunt.yaml (ator, malware, campanha, ioc…)
  hipotese_abstrata{comportamento, local, evidencia, ator?}   ABLE (ator, comportamento, local, evidência)
  fronteira ∈ {interna, canal-cliente, externa}               obrigatória (fronteira de observação)
  prioridade{fatores{<fator>: {valor 1–5, justificativa}}, escore}   escore calculado com `backlog.pesos`;
                                                             5 = mais prioritário (para `custo`, 5 = barato)
  requisitos[]                          PIR/SIR que motivam (knowledge/ambiente/requisitos.yaml, fora do git)
  revisar_em                            data AAAA-MM-DD
Estados: novo → selecionado | adiado | descartado(motivo); adiado → novo | selecionado | descartado(motivo).
A priorização não altera base epistêmica nenhuma; reordenar é `decisao{tipo_decisao: reordena-backlog}` no caso.
"""
import re
from datetime import date

from . import agora, casos_dir, curado, forma_estado, vocab
from .ledger import Ledger, Recusado, _hash, papel_de

FRONTEIRAS = ("interna", "canal-cliente", "externa")
ESTADOS = ("novo", "selecionado", "adiado", "descartado")
TRANSICOES = {"novo": {"selecionado", "adiado", "descartado"}, "adiado": {"novo", "selecionado", "descartado"},
              "selecionado": {"descartado", "adiado"}, "descartado": set()}
DATA_RX = re.compile(r"^\d{4}-\d{2}-\d{2}$")
AB_RX = re.compile(r"^AB-\d{4}$")


def tipos_objeto():
    return [o["tipo_objeto"] for o in (curado("cti-para-hunt.yaml") or {}).get("objetos", [])]


def escore(fatores):
    """Média ponderada pelos pesos do vocabulário (`backlog.pesos`), 0–5, duas casas."""
    pesos = vocab("backlog.pesos") or {}
    soma = sum(pesos.get(f, 0) for f in fatores)
    if not soma:
        return None
    return round(sum(pesos.get(f, 0) * float(v["valor"]) for f, v in fatores.items()) / soma, 2)


class Backlog(Ledger):
    """Ledger com tipos próprios. Reaproveita lock, cadeia, leitura e `estado()` da biblioteca do ledger."""

    def __init__(self, caminho=None):
        super().__init__(casos_dir())
        self.path = caminho or (casos_dir() / "backlog.jsonl")
        self.dir = self.path.parent

    def _validar_forma(self, tipo, corpo, autor, por):
        if tipo not in ("abstract", "transicao"):
            raise Recusado(f"backlog grava só abstract e transicao, não {tipo}")
        reservados = {"id", "tipo", "ts", "autor", "gravado_por", "prev"} & set(corpo)
        if reservados:
            raise Recusado(f"campos reservados no corpo: {sorted(reservados)}")
        if papel_de(autor) == "revisor" or papel_de(autor) == "executor":
            raise Recusado(f"R-A5: {autor} não grava no backlog")
        if tipo == "abstract":
            self._validar_abstract(corpo)
        else:
            falta = [c for c in ("alvo", "de", "para", "motivo") if not corpo.get(c)]
            if falta:
                raise Recusado(f"transicao: faltam campos obrigatórios {falta}")
            para = forma_estado(corpo["para"])
            if para[0] not in ESTADOS:
                raise Recusado(f"transicao.para: {corpo['para']!r} fora de {list(ESTADOS)}")
            if para[0] == "descartado" and not para[1]:
                raise Recusado("descartado exige motivo: descartado(<motivo>)")

    def _validar_abstract(self, c):
        falta = [k for k in ("gatilho", "hipotese_abstrata", "fronteira", "prioridade", "revisar_em") if c.get(k) in
                 (None, "", [], {})]
        if falta:
            raise Recusado(f"abstract: faltam campos obrigatórios {falta}")
        g = c["gatilho"]
        if not isinstance(g, dict) or not g.get("tipo_objeto") or not g.get("ref"):
            raise Recusado("abstract.gatilho deve ser {tipo_objeto, ref}")
        tipos = tipos_objeto()
        if tipos and g["tipo_objeto"] not in tipos:
            raise Recusado(f"abstract.gatilho.tipo_objeto {g['tipo_objeto']!r} fora de {tipos} (cti-para-hunt.yaml)")
        h = c["hipotese_abstrata"]
        falta = [k for k in ("comportamento", "local", "evidencia") if not (isinstance(h, dict) and h.get(k))]
        if falta:
            raise Recusado(f"abstract.hipotese_abstrata (ABLE) sem {falta}")
        if c["fronteira"] not in FRONTEIRAS:
            raise Recusado(f"abstract.fronteira {c['fronteira']!r} fora de {list(FRONTEIRAS)} (contratos §6.12)")
        if "superficie" in c:
            raise Recusado("abstract usa `fronteira`, não `superficie` (contratos §6.12)")
        fatores = (c["prioridade"] or {}).get("fatores") if isinstance(c["prioridade"], dict) else None
        if not fatores:
            raise Recusado("abstract.prioridade.fatores obrigatório: {fator: {valor 1–5, justificativa}}")
        pesos = vocab("backlog.pesos") or {}
        for f, v in fatores.items():
            if pesos and f not in pesos:
                raise Recusado(f"fator {f!r} fora de backlog.pesos {sorted(pesos)}")
            if not isinstance(v, dict) or not v.get("justificativa") or not isinstance(v.get("valor"), (int, float)) \
                    or not 1 <= v["valor"] <= 5:
                raise Recusado(f"fator {f}: use {{valor: 1–5, justificativa}}")
        c["prioridade"] = {**c["prioridade"], "escore": escore(fatores)}
        if not DATA_RX.match(str(c["revisar_em"])):
            raise Recusado("abstract.revisar_em deve ser data AAAA-MM-DD")
        if not isinstance(c.get("requisitos", []), list):
            raise Recusado("abstract.requisitos deve ser lista (PIR/SIR)")

    def _validar_refs(self, tipo, corpo, ids):
        if tipo == "transicao" and corpo["alvo"] not in ids:
            raise Recusado(f"transicao.alvo: referência inexistente {corpo['alvo']}")

    def _regras_n2(self, tipo, corpo, vig):
        if tipo == "transicao":
            alvo = vig.get(corpo["alvo"], {})
            atual = forma_estado(alvo.get("status", "novo"))[0]
            if forma_estado(corpo["de"])[0] != atual:
                raise Recusado(f"transicao.de {corpo['de']!r} difere do estado atual {atual!r} de {corpo['alvo']}")
            if forma_estado(corpo["para"])[0] not in TRANSICOES.get(atual, set()):
                raise Recusado(f"{atual} → {corpo['para']} não é transição prevista no backlog")
        return []  # o backlog não tem regra N2: priorizar não é julgamento epistêmico

    def _novo(self, regs, tipo, corpo, autor, por):
        pre = {"abstract": "AB", "transicao": "T"}[tipo]
        n = 1 + max([int(x["id"].split("-")[1]) for x in regs if x["id"].startswith(pre + "-")] or [0])
        r = {"id": f"{pre}-{n:04d}", "tipo": tipo, "ts": agora(), "autor": autor, "gravado_por": por, **corpo}
        r["prev"] = _hash(regs[-1]) if regs else None
        return r

    # ---------- consultas ----------
    def abstracts(self):
        out = []
        for r in self.estado().values():
            if r["tipo"] == "abstract":
                r = {**r, "status": r.get("status", "novo")}
                out.append(r)
        return out

    def ordem(self, incluir_fechados=False):
        abss = [a for a in self.abstracts() if incluir_fechados or forma_estado(a["status"])[0] in ("novo", "adiado")]
        return sorted(abss, key=lambda a: (-(a["prioridade"].get("escore") or 0), a["revisar_em"], a["id"]))

    def vencidos(self, hoje=None):
        hoje = hoje or date.today().isoformat()
        return [a for a in self.ordem() if a["revisar_em"] <= hoje]

    def transicionar(self, ab, para, motivo, autor=None):
        a = self.estado().get(ab)
        if not a or a["tipo"] != "abstract":
            raise Recusado(f"{ab}: abstract inexistente")
        if para == "descartado":
            para = f"descartado({motivo})"
        return self.acrescentar("transicao", {"alvo": ab, "de": a.get("status", "novo"), "para": para, "motivo": motivo},
                                autor=autor)


# ---------- derivação (cti-para-hunt.yaml) ----------
def regra_de(tipo_objeto):
    for o in (curado("cti-para-hunt.yaml") or {}).get("objetos", []):
        if o["tipo_objeto"] == tipo_objeto:
            return o
    return None


def ttps_de(abstract):
    """TTPs do abstract: explícitas, senão do perfil curado (`kbctl ameaca`), senão do `usa` do ATT&CK."""
    g, h = abstract["gatilho"], abstract["hipotese_abstrata"]
    explicitas = g.get("ttps") or h.get("ttps")
    if explicitas:
        return list(explicitas)
    from .kb import ameacas
    from .kb.consulta import _indice_attack
    ref = str(g.get("ref", "")).lower()
    for aid, a in ameacas().items():
        if ref in [aid.lower(), str(a.get("nome", "")).lower()] + [x.lower() for x in a.get("aliases") or []] + \
                [x.lower() for x in a.get("attack_ids") or []]:
            return list(a.get("ttps") or [])
    idx = _indice_attack()
    r = idx.get(ref.upper()) or next((x for x in idx.values() if x.get("tipo") in ("grupo", "software", "campanha")
                                      and ref in [x["nome"].lower()] + [y.lower() for y in x.get("aliases") or []]), None)
    return list((r or {}).get("usa") or [])


def derivar(abstract):
    """Pacote de hipóteses do abstract pela forma do tipo de objeto. Ator/malware/campanha: uma hipótese por TTP
    (a prioridade só ordena, não descarta). IOC: uma varredura (C5)."""
    from .kb.consulta import _indice_attack
    regra = regra_de(abstract["gatilho"]["tipo_objeto"])
    if not regra:
        raise Recusado(f"sem regra de derivação para {abstract['gatilho']['tipo_objeto']} em cti-para-hunt.yaml")
    h = abstract["hipotese_abstrata"]
    idx = _indice_attack()
    base = {"ator": h.get("ator") or abstract["gatilho"].get("ref"), "local": h["local"],
            "janela": abstract.get("janela") or "a definir", "indicador": abstract["gatilho"].get("ref"),
            "cve": abstract["gatilho"].get("ref"), "divulgacao": abstract.get("divulgacao") or "a divulgação"}

    def fmt(t, **kw):
        v = {**base, **kw}
        return re.sub(r"\{(\w+)\}", lambda m: str(v.get(m.group(1), m.group(0))), t)

    out = []
    if regra.get("por_ttp"):
        ttps = ttps_de(abstract)
        for t in ttps:
            r = idx.get(t, {})
            if r.get("revogada") and len(r.get("revogada_por") or []) == 1:
                t, r = r["revogada_por"][0], idx.get(r["revogada_por"][0], {})
            fd = ", ".join(c["nome"] for c in r.get("fontes_dados", [])[:4]) or "telemetria a definir"
            kw = {"ttp": t, "ttp_nome": r.get("nome", t), "fontes_dados": fd}
            out.append({"texto": fmt(regra["hipotese"], **kw), "prediz": [fmt(x, **kw) for x in regra["prediz"]],
                        "refuta_se": [fmt(x, **kw) for x in regra["refuta_se"]], "papel": "principal", "ttp": t,
                        "requisito_telemetria": {"fontes_dados": fd, "disponibilidade": "nao-verificada"}})
    if not out:
        kw = {"ttp": "-", "ttp_nome": h["comportamento"], "fontes_dados": "telemetria a definir"}
        out.append({"texto": fmt(regra["hipotese"], **kw), "prediz": [fmt(x, **kw) for x in regra["prediz"]],
                    "refuta_se": [fmt(x, **kw) for x in regra["refuta_se"]], "papel": "principal",
                    "requisito_telemetria": {"fontes_dados": kw["fontes_dados"], "disponibilidade": "nao-verificada"}})
    return regra, out

