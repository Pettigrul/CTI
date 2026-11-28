"""Ciclo de vida de uma DET: `detctl estado` (onde está e o que falta) e `detctl descartado` (estado terminal).

Maturidade (spec §13): candidato → testado-offline (G1–G5, calculado) → validado-operacionalmente (atestação humana);
de qualquer um deles, descartado(motivo). O descarte é decisão de quem investiga (`agente:investigador`) ou do
especialista, nunca da ferramenta: grava uma `transicao` do autor sobre o último `artefato` da DET (contratos §2:
`transicao.alvo` R), um `descarte.json` no diretório e um `artefato` novo da ferramenta com o status
`descartado(<motivo>)`. Nada é apagado: regra, fixtures, gates, formas e o histórico do ledger ficam, e o número da
DET nunca é reaproveitado.
"""
import json
import re
from pathlib import Path

from .. import agora
from ..ledger import Ledger
from . import FERRAMENTA, GATES
from . import gates as G
from .regra import ErroRegra, carregar, gravar_status

AUTOR_DESCARTE_RX = re.compile(r"^(agente:investigador|especialista:[\w.@-]+)$")
PROXIMO = {"candidato": "testado-offline", "testado-offline": "validado-operacionalmente"}


class ErroCiclo(Exception):
    pass


def _regra(det_dir):
    try:
        return carregar(det_dir)[0]
    except ErroRegra:
        return None


def registros_da_det(regs, det):
    """Registros que tratam da DET, na ordem do ledger: artefatos dela, decisões sobre ela e transições sobre os
    artefatos dela."""
    regs = list(regs)
    arts = {r["id"] for r in regs if r.get("tipo") == "artefato" and r.get("det") == det}
    return [r for r in regs if r["id"] in arts or (r.get("tipo") == "decisao" and r.get("alvo") == det) or (
        r.get("tipo") == "transicao" and r.get("alvo") in arts)]


def handovers_da_det(vig, det):
    """Artefatos de handover da DET com o estado vigente (as transições do `cases.py handover` aplicadas)."""
    return [r for r in vig.values() if r.get("tipo") == "artefato" and r.get("tipo_artefato") == "handover"
            and r.get("det") == det]


def _resumo(r):
    if r["tipo"] == "artefato":
        if r.get("tipo_artefato") == "handover":
            return f"handover {r.get('destino')} {r.get('estado')} ({r.get('caminho')})"
        return f"artefato {r.get('tipo_artefato')}: {r.get('status')}"
    if r["tipo"] == "transicao":
        return f"{r.get('alvo')}: {r.get('de')} → {r.get('para')}"
    return f"decisão {r.get('tipo_decisao') or ''}: {r.get('texto')}".strip()


def estado(caso_dir, det_dir):
    """Status calculado, gates, se a validação está atual, o que falta para o próximo status e o histórico."""
    caso_dir, det_dir = Path(caso_dir), Path(det_dir)
    det = det_dir.name[:7]
    regra = _regra(det_dir)
    status, motivo = G.status_calculado(det_dir, regra)
    g = G._ler_json(det_dir / G.ARQ_GATES) or {}
    atual = G.hashes(det_dir, regra)
    mudou = [k for k in ("logica_sha256", "formas_sha256", "fixtures_sha256") if g and g.get(k) != atual[k]]
    gates = {k: (g.get("gates") or {}).get(k, {}).get("resultado") for k in GATES} if g else None
    led = Ledger(caso_dir)
    regs = led.ler() if led.existe() else []
    hist = registros_da_det(regs, det)
    handovers = [{"id": r["id"], "estado": r.get("status") or r.get("estado"), "caminho": r.get("caminho"),
                  "atual": r.get("logica_sha256") == atual["logica_sha256"]}
                 for r in handovers_da_det(led.estado(regs), det)]
    falta = []
    if status == "descartado":
        falta.append("terminal: uma DET descartada não volta; para retomar a ideia, crie outra com `detctl novo`")
    elif status == "candidato":
        if regra is None:
            falta.append("regra.yaml ilegível: rode `detctl lint` e corrija a forma")
        if not g:
            falta.append("sem gates.json: rode `detctl lint` (barato) e depois `detctl validar`")
        elif mudou:
            falta.append(f"editado depois da validação ({', '.join(mudou)}): rode `detctl validar` de novo")
        else:
            for k in GATES[:5]:
                gk = (g.get("gates") or {}).get(k, {})
                if gk.get("resultado") != "aprovado":
                    det_txt = "; ".join(gk.get("detalhes") or [])[:240]
                    falta.append(f"{k} {gk.get('resultado')}: {det_txt}")
    elif status == "testado-offline":
        falta.append("G6 pendente_online: paridade da forma nativa exige a plataforma (contratos §6.14)")
        if not any(h["atual"] for h in handovers):
            falta.append("pacote de handover da lógica atual: `detctl pacote` (um humano leva à plataforma)")
        falta.append("atestação humana com referência externa: `detctl registrar-validacao --referencia <ticket> "
                     "--autor especialista:<id> --fp \"<FP com janela e denominador>\"`")
    return {"det": det, "dir": det_dir.name, "titulo": (regra or {}).get("titulo"), "status": status,
            "motivo": motivo, "declarado": (regra or {}).get("status"), "gates": gates,
            "gates_em": g.get("gerado_em") if g else None, "validacao_atual": bool(g) and not mudou,
            "mudou": mudou, "proximo": PROXIMO.get(status), "falta": falta,
            "pendente_online": g.get("pendente_online") if g and status != "candidato" else [],
            "handovers": handovers,
            "historico": [{"id": r["id"], "tipo": r["tipo"], "ts": r.get("ts"), "autor": r.get("autor"),
                           "resumo": _resumo(r)} for r in hist]}


def descartar(caso_dir, det_dir, motivo, autor):
    """Transição para `descartado(<motivo>)`. Devolve {de, transicao, artefato}. Levanta ErroCiclo ou Recusado."""
    caso_dir, det_dir = Path(caso_dir), Path(det_dir)
    det = det_dir.name[:7]
    motivo = (motivo or "").strip()
    if len(motivo) < 3:
        raise ErroCiclo("--motivo é obrigatório: descartar sem motivo apaga o porquê do histórico")
    if not AUTOR_DESCARTE_RX.match(autor or ""):
        raise ErroCiclo("--autor deve ser agente:investigador ou especialista:<id>: descartar é decisão de quem "
                        "investiga, não da ferramenta nem do revisor (R-A5)")
    if G.descarte(det_dir):
        raise ErroCiclo(f"{det} já está descartado ({G.descarte(det_dir)['transicao']}); o estado é terminal")
    regra = _regra(det_dir)
    de, _ = G.status_calculado(det_dir, regra)
    led = Ledger(caso_dir)
    arts = [r for r in (led.estado().values() if led.existe() else [])
            if r.get("tipo") == "artefato" and r.get("tipo_artefato") == "deteccao" and r.get("det") == det]
    doc = G._ler_json(det_dir / G.ARQ_GATES) or {"gates": {}, "pendente_online": [], **G.hashes(det_dir, regra)}
    alvo = arts[-1]["id"] if arts else G.registrar_artefato(caso_dir, det_dir, de, doc)["id"]
    t = led.acrescentar("transicao", {"alvo": alvo, "de": de, "para": f"descartado({motivo})", "motivo": motivo,
                                      "det": det}, autor=autor, por="cli")
    reg = {"det": det, "motivo": motivo, "autor": autor, "data": agora(), "de": de, "transicao": t["id"],
           "alvo": alvo, "ferramenta": FERRAMENTA, **G.hashes(det_dir, regra)}
    (det_dir / G.ARQ_DESCARTE).write_text(json.dumps(reg, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                                          encoding="utf-8")
    if (det_dir / "regra.yaml").exists():
        gravar_status(det_dir, "descartado")
    status, motivo_status = G.status_calculado(det_dir, regra)
    G.escrever_readme(det_dir, regra, doc, status, motivo_status)
    r = G.registrar_artefato(caso_dir, det_dir, "descartado", doc, transicao=t["id"])
    abertos = [h["id"] for h in handovers_da_det(led.estado(), det)
               if (h.get("status") or h.get("estado")) in ("proposto", "entregue")]
    return {"de": de, "transicao": t["id"], "artefato": r["id"], "alvo": alvo, "handovers_abertos": abertos}
