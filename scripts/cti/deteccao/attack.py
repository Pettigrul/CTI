"""Gate G2: taxonomia ATT&CK.

Sem rede. Fontes, em ordem: o catálogo compilado `knowledge/catalogo/attack/enterprise.jsonl` (do `kb build`,
ADR 0009) ou um bundle STIX enterprise-attack local (`knowledge/catalogo/**/enterprise-attack*.json`,
`knowledge/cache/**/enterprise-attack*.json`). Com eles, confere existência, revogação (com o redirecionamento
`revogada_por`), obsolescência e tática da técnica. Sem nenhum, valida o formato do ID e a tática contra as 14 táticas enterprise embutidas, e marca a existência da
técnica como `nao-verificado(sem-catalogo-attack)` (P-26.8: o catálogo compilado é de outra entrega).
"""
import functools
import json
import re

from .. import knowledge_dir

TECNICA_RX = re.compile(r"^T\d{4}(\.\d{3})?$")
TATICAS = {
    "TA0043": "reconnaissance", "TA0042": "resource-development", "TA0001": "initial-access",
    "TA0002": "execution", "TA0003": "persistence", "TA0004": "privilege-escalation",
    "TA0005": "defense-evasion", "TA0006": "credential-access", "TA0007": "discovery",
    "TA0008": "lateral-movement", "TA0009": "collection", "TA0011": "command-and-control",
    "TA0010": "exfiltration", "TA0040": "impact",
}
NOMES = {v: k for k, v in TATICAS.items()}


def normalizar_tatica(t):
    s = str(t).strip()
    if s.upper() in TATICAS:
        return TATICAS[s.upper()]
    s = s.lower().replace(" ", "-").replace("_", "-")
    return s if s in NOMES else None


def bundle_local():
    base = knowledge_dir()
    compilado = base / "catalogo" / "attack" / "enterprise.jsonl"
    if compilado.is_file():
        return compilado
    for padrao in ("catalogo/**/enterprise-attack*.json", "cache/**/enterprise-attack*.json"):
        achados = sorted(base.glob(padrao))
        if achados:
            return achados[-1]
    return None


def _versao(caminho):
    if caminho.suffix != ".jsonl":
        return caminho.name
    try:
        man = json.loads((caminho.parent.parent / "manifest.json").read_text(encoding="utf-8"))
        return f"attack-enterprise@{man['fontes']['attack-enterprise']['versao']}"
    except (OSError, ValueError, KeyError):
        return caminho.name


@functools.lru_cache(maxsize=4)
def _indice(caminho):
    idx = {}
    if caminho.endswith(".jsonl"):
        for linha in open(caminho, encoding="utf-8"):
            r = json.loads(linha) if linha.strip() else {}
            if r.get("tipo") == "tecnica" and r.get("id"):
                idx[r["id"]] = {"revogada": bool(r.get("revogada")), "obsoleta": bool(r.get("obsoleta")),
                                "taticas": sorted(r.get("taticas") or []), "revogada_por": r.get("revogada_por") or []}
        return idx
    dados = json.loads(open(caminho, encoding="utf-8").read())
    for o in dados.get("objects", []):
        if o.get("type") != "attack-pattern":
            continue
        ext = next((r.get("external_id") for r in o.get("external_references", [])
                    if r.get("source_name") == "mitre-attack"), None)
        if ext:
            idx[ext] = {"revogada": bool(o.get("revoked")), "obsoleta": bool(o.get("x_mitre_deprecated")),
                        "taticas": sorted(p["phase_name"] for p in o.get("kill_chain_phases", [])
                                          if p.get("kill_chain_name") == "mitre-attack")}
    return idx


def g2(regra):
    """Devolve (resultado, detalhes, avisos, existencia)."""
    erros, avisos, detalhes = [], [], []
    attack = regra.get("attack") or {}
    taticas = attack.get("tatica")
    taticas = taticas if isinstance(taticas, list) else [taticas] if taticas else []
    tecnicas = attack.get("tecnicas") or []
    if not isinstance(tecnicas, list):
        tecnicas = [tecnicas]
    if not taticas:
        erros.append("attack.tatica ausente")
    norm = []
    for t in taticas:
        n = normalizar_tatica(t)
        if n is None:
            erros.append(f"tática fora das 14 táticas enterprise: {t!r}")
        else:
            norm.append(n)
    if not tecnicas:
        erros.append("attack.tecnicas vazio")
    for t in tecnicas:
        if not TECNICA_RX.match(str(t)):
            erros.append(f"ID de técnica inválido: {t!r} (forma T1234 ou T1234.001)")
    bundle = bundle_local()
    if bundle is None:
        existencia = "nao-verificado(sem-catalogo-attack)"
        avisos.append("existência das técnicas não verificada: não há bundle STIX enterprise-attack local")
    else:
        idx = _indice(str(bundle))
        versao = _versao(bundle)
        existencia = f"verificado({versao})"
        for t in tecnicas:
            if not TECNICA_RX.match(str(t)):
                continue
            info = idx.get(t)
            if info is None:
                erros.append(f"técnica {t} não existe em {versao}")
            elif info["revogada"] or info["obsoleta"]:
                destino = info.get("revogada_por") or []
                erros.append(f"técnica {t} está {'revogada' if info['revogada'] else 'obsoleta'} em {versao}"
                             + (f"; use {', '.join(destino)}" if destino else ""))
            elif norm and not set(norm) & set(info["taticas"]):
                avisos.append(f"técnica {t} não pertence às táticas {norm} (no catálogo: {info['taticas']})")
    if not erros:
        detalhes.append(f"táticas {norm}, técnicas {list(tecnicas)}; existência: {existencia}")
    return ("reprovado" if erros else "aprovado"), erros or detalhes, avisos, existencia
