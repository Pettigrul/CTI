"""Orquestração dos gates G1–G6, maturidade calculada, `gates.json`, README e registro no ledger.

Maturidade (ADR 0004 item 6; contratos §6.14):
  - `testado-offline` exige G1–G5 `aprovado` com os hashes atuais da lógica, das formas e das fixtures;
  - qualquer edição na lógica, numa forma ou numa fixture devolve o artefato a `candidato`;
  - G6 (paridade) é sempre `pendente_online`;
  - `validado-operacionalmente` só existe com `validacao.json` (atestação humana com referência externa) para a
    mesma lógica, e nunca é inferido;
  - `descartado(motivo)` só existe com `descarte.json` gravado por `detctl descartado` (com a `transicao` no
    ledger) e é terminal: vale para qualquer versão da lógica, e a DET não volta a outro status.
"""
import json
from pathlib import Path

from .. import agora
from ..ledger import Ledger
from . import (FERRAMENTA, GATES, PENDENTE_ONLINE, VERSAO, datadog, sha256_arvore, sha256_bytes, yaral)
from .attack import g2
from .avaliador import g5
from .campos import Tradutor, carregar_catalogo, g3
from .regra import ErroRegra, carregar, g1, gravar_status, logica_sha256

ARQ_GATES = "gates.json"
ARQ_VALIDACAO = "validacao.json"
ARQ_DESCARTE = "descarte.json"
NATIVOS = {"yaral": ("nativo/yaral.txt", "nativo/yaral-config.json"),
           "datadog": ("nativo/datadog.txt", "nativo/datadog-regra.json")}


def _gate(resultado, detalhes=(), avisos=(), execucao="completo", **extra):
    return {"resultado": resultado, "execucao": execucao, "em": agora(), "ferramenta": FERRAMENTA,
            "versao": VERSAO, "detalhes": list(detalhes), "avisos": list(avisos), **extra}


def _nao_executado(motivo):
    return _gate(f"nao-verificado({motivo})", [motivo], execucao="nao-executado")


def hashes(det_dir, regra=None):
    det_dir = Path(det_dir)
    if regra is None:
        try:
            regra, _ = carregar(det_dir)
        except ErroRegra:
            regra = None
    p = det_dir / "regra.yaml"
    return {"logica_sha256": logica_sha256(regra) if regra is not None else (
        sha256_bytes(p.read_bytes()) if p.exists() else None),
            "formas_sha256": sha256_arvore(det_dir / "nativo"),
            "fixtures_sha256": sha256_arvore(det_dir / "testes")}


def _ler_json(p):
    try:
        return json.loads(Path(p).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def descarte(det_dir):
    """`descarte.json` válido (motivo, autor e transicao do ledger) ou None."""
    d = _ler_json(Path(det_dir) / ARQ_DESCARTE)
    if isinstance(d, dict) and str(d.get("motivo") or "").strip() and d.get("autor") and d.get("transicao"):
        return d
    return None


def status_calculado(det_dir, regra=None):
    """Devolve (status, motivo). Recalcula a partir de gates.json, validacao.json e dos hashes atuais."""
    det_dir = Path(det_dir)
    d = descarte(det_dir)
    if d:
        return "descartado", f"descartado por {d['autor']} ({d['transicao']}): {d['motivo']}"
    g = _ler_json(det_dir / ARQ_GATES)
    if not g:
        return "candidato", "sem gates.json (rode detctl validar)"
    atual = hashes(det_dir, regra)
    mudou = [k for k in ("logica_sha256", "formas_sha256", "fixtures_sha256") if g.get(k) != atual[k]]
    if mudou:
        return "candidato", f"editado depois da validação ({', '.join(mudou)})"
    reprov = [k for k in GATES[:5] if (g.get("gates") or {}).get(k, {}).get("resultado") != "aprovado"]
    if reprov:
        return "candidato", f"gates não aprovados: {reprov}"
    v = _ler_json(det_dir / ARQ_VALIDACAO)
    if v and v.get("logica_sha256") == atual["logica_sha256"] and v.get("referencia") and str(
            v.get("autor", "")).startswith("especialista:"):
        return "validado-operacionalmente", f"atestado por {v['autor']} ({v['referencia']})"
    if v:
        return "testado-offline", "validação operacional registrada para outra versão da lógica (não vale mais)"
    return "testado-offline", "G1–G5 aprovados; G6 pendente_online"


def _gravar_nativos(det_dir, alvo, textos):
    for rel, conteudo in zip(NATIVOS[alvo], textos):
        p = Path(det_dir) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(conteudo, encoding="utf-8")


def traduzir(regra, compilada, det_dir, alvo, gravar=True):
    """Gera a forma nativa do alvo. Devolve (texto_principal, extra). Levanta ErroTraducao."""
    tr = Tradutor(regra)
    lsha = logica_sha256(regra)
    if alvo == "yaral":
        texto, config = yaral.traduzir(regra, compilada, tr, Path(det_dir).name, lsha)
        extra = json.dumps(config, indent=2, sort_keys=True) + "\n"
    elif alvo == "datadog":
        texto, payload = datadog.traduzir(regra, compilada, tr, lsha)
        texto += "\n"
        extra = datadog.payload_json(payload)
    else:
        raise ValueError(f"alvo desconhecido: {alvo}")
    if gravar:
        _gravar_nativos(det_dir, alvo, (texto, extra))
    return texto, extra


def _habilitadas(regra, det_dir):
    """N0: qualquer forma declarada ou deixada habilitada."""
    achados = []
    for alvo, cfg in ((regra or {}).get("nativo") or {}).items():
        if isinstance(cfg, dict) and (cfg.get("enabled") is True or cfg.get("alerting") is True):
            achados.append(f"regra.yaml: nativo.{alvo} habilitado")
    nat = Path(det_dir) / "nativo"
    if nat.is_dir():
        for p in sorted(nat.glob("*.json")):
            d = _ler_json(p)
            if isinstance(d, dict) and (d.get("enabled") is True or d.get("isEnabled") is True
                                        or d.get("alerting") is True):
                achados.append(f"{p.relative_to(det_dir)}: forma habilitada")
    return achados


def g4(regra, compilada, det_dir):
    alvos = regra.get("alvos") or ["yaral", "datadog"]
    erros, avisos, detalhes = [], [], []
    n0 = _habilitadas(regra, det_dir)
    if n0:
        return _gate("reprovado", [f"N0 (nenhuma forma habilitada): {a}" for a in n0], natureza="N0")
    for alvo in ("yaral", "datadog"):
        if alvo not in alvos:
            for rel in NATIVOS[alvo]:
                (Path(det_dir) / rel).unlink(missing_ok=True)
            continue
        try:
            texto, extra = traduzir(regra, compilada, det_dir, alvo)
        except (yaral.ErroTraducao, datadog.ErroTraducao) as e:
            erros.append(f"{alvo}: tradução impossível: {e}")
            continue
        if alvo == "yaral":
            e, a = yaral.lint(texto, json.loads(extra))
        else:
            e, a = datadog.lint(texto.strip(), json.loads(extra))
        erros += [f"{alvo}: {x}" for x in e]
        avisos += [f"{alvo}: {x}" for x in a]
        if not e:
            detalhes.append(f"{alvo}: {NATIVOS[alvo][0]} estruturalmente válido e desabilitado")
    if compilada.get("agregacao") and "datadog" in alvos:
        j = compilada["agregacao"]["janela_s"]
        dj = datadog.janela_datadog(j)
        if dj is not None and dj != j:
            avisos.append(f"datadog: janela de {j}s arredondada para evaluationWindow {dj}s")
    return _gate("reprovado" if erros else "aprovado", erros or detalhes, avisos,
                 natureza={"yaral": yaral.NATUREZA, "datadog": datadog.NATUREZA})


def validar(caso_dir, det_dir, registrar=True):
    """Roda G1–G6, grava gates.json, status e README, e registra o artefato no ledger. Devolve o relatório."""
    caso_dir, det_dir = Path(caso_dir), Path(det_dir)
    led = Ledger(caso_dir)
    ids = set(led.por_id()) if led.existe() else None
    gates = {}
    regra = compilada = None
    try:
        regra, _texto = carregar(det_dir)
    except ErroRegra as e:
        gates["G1"] = _gate("reprovado", [str(e)])
    if regra is not None:
        r, det, av, compilada = g1(regra, det_dir, ids)
        gates["G1"] = _gate(r, det, av)
        r, det, av, existencia = g2(regra)
        gates["G2"] = _gate(r, det, av, existencia_tecnica=existencia)
    else:
        gates["G2"] = _nao_executado("G1 reprovado")
    tabela = {}
    if compilada is not None:
        r, det, av, tabela = g3(regra, compilada)
        gates["G3"] = _gate(r, det, av, traducao=tabela)
        if gates["G3"]["resultado"] == "aprovado":
            gates["G4"] = g4(regra, compilada, det_dir)
        else:
            gates["G4"] = _nao_executado("G3 reprovado")
        catalogo = carregar_catalogo() or {}
        r, det, av, resumo = g5(regra, compilada, det_dir, list((catalogo.get("extensoes") or {})))
        gates["G5"] = _gate(r, det, av, resumo=resumo)
    else:
        for k in ("G3", "G4", "G5"):
            gates[k] = _nao_executado("G1 reprovado")
    gates["G6"] = _gate("pendente_online", ["paridade da forma nativa com a lógica de referência exige a plataforma"
                                            " (contratos §6.14); YARA-L sem executor aberto"],
                        execucao="nao-executado")
    h = hashes(det_dir, regra)
    offline = all(gates[k]["resultado"] == "aprovado" for k in GATES[:5])
    doc = {"det": (regra or {}).get("id") or det_dir.name[:7], "ferramenta": FERRAMENTA, "versao": VERSAO,
           "gerado_em": agora(), **h, "gates": gates,
           "status_offline": "testado-offline" if offline else "candidato",
           "pendente_online": PENDENTE_ONLINE + list((regra or {}).get("pendente_online") or []),
           "rede": "nenhuma (NF-03): nada foi publicado, habilitado ou enviado a SIEM"}
    (det_dir / ARQ_GATES).write_text(json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                                     encoding="utf-8")
    status, motivo = status_calculado(det_dir, regra)
    if regra is not None:
        gravar_status(det_dir, status)
        # a linha de status não entra no hash da lógica, então gates.json continua válido
    escrever_readme(det_dir, regra, doc, status, motivo)
    doc["status"], doc["motivo_status"] = status, motivo
    if registrar:
        doc["registro"] = registrar_artefato(caso_dir, det_dir, status, doc)["id"]
    return doc


def registrar_artefato(caso_dir, det_dir, status, doc=None, **extra):
    caso_dir, det_dir = Path(caso_dir), Path(det_dir)
    doc = doc or _ler_json(det_dir / ARQ_GATES) or {}
    if status == "descartado" and descarte(det_dir):
        status = f"descartado({descarte(det_dir)['motivo']})"
    corpo = {"tipo_artefato": "deteccao", "caminho": det_dir.relative_to(caso_dir).as_posix(),
             "sha256": sha256_arvore(det_dir), "det": det_dir.name[:7], "status": status,
             "gates": {k: (doc.get("gates") or {}).get(k, {}).get("resultado") for k in GATES},
             "logica_sha256": doc.get("logica_sha256"), "formas_sha256": doc.get("formas_sha256"),
             "fixtures_sha256": doc.get("fixtures_sha256"), **extra}
    return Ledger(caso_dir).acrescentar("artefato", corpo, autor=FERRAMENTA, por="ferramenta")


def escrever_readme(det_dir, regra, doc, status, motivo):
    det_dir = Path(det_dir)
    r = regra or {}
    attack = r.get("attack") or {}
    origem = r.get("origem") or {}
    linhas = [f"# {r.get('id', det_dir.name)} — {r.get('titulo', '(regra ilegível)')}", "",
              "> Gerado por `detctl validar`. Não edite: edite `regra.yaml` e as fixtures e rode de novo.", "",
              f"- **Status:** `{status}` — {motivo}",
              f"- **Tipo / nível:** {r.get('tipo', 'regra')} / {r.get('nivel', '-')}",
              f"- **ATT&CK:** tática {attack.get('tatica', '-')}, técnicas {', '.join(map(str, attack.get('tecnicas') or [])) or '-'}",
              f"- **Origem:** caso {origem.get('caso', '-')}; "
              f"{', '.join(map(str, (origem.get('afirmacoes') or []) + (origem.get('evidencias') or []))) or 'sem A/E-ids'}",
              f"- **Autor:** {r.get('autor', '-')}",
              f"- **Logsource:** {r.get('logsource', {})}", "",
              "## Gates", "", "| Gate | Resultado | Detalhe |", "|---|---|---|"]
    nomes = {"G1": "forma", "G2": "taxonomia ATT&CK", "G3": "campos x catálogo", "G4": "sintaxe nativa (estrutural)",
             "G5": "fixtures", "G6": "paridade"}
    for k in GATES:
        g = doc["gates"].get(k, {})
        det = "; ".join(g.get("detalhes") or [])[:300].replace("|", "\\|")
        linhas.append(f"| {k} {nomes[k]} | `{g.get('resultado')}` | {det} |")
    avisos = [f"{k}: {a}" for k in GATES for a in doc["gates"].get(k, {}).get("avisos") or []]
    if avisos:
        linhas += ["", "## Avisos", ""] + [f"- {a}" for a in avisos]
    linhas += ["", "## Falsos positivos esperados", ""] + [f"- {f}" for f in r.get("falsos_positivos") or ["-"]]
    linhas += ["", "## Pendente online (não validado offline)", ""] + [f"- [ ] {p}" for p in doc["pendente_online"]]
    linhas += ["", "## Formas nativas", "",
               "Todas desabilitadas (`enabled: false`, `alerting: false`, `isEnabled: false`). O harness não publica,"
               " não habilita e não chama API de escrita: o handover é um pacote que um humano leva.", ""]
    for alvo, (principal, extra) in NATIVOS.items():
        if (det_dir / principal).exists():
            linhas.append(f"- {alvo}: `{principal}`, `{extra}`")
    linhas += ["", "## Hashes", "", f"- lógica: `{doc['logica_sha256']}`", f"- formas: `{doc['formas_sha256']}`",
               f"- fixtures: `{doc['fixtures_sha256']}`", ""]
    (det_dir / "README.md").write_text("\n".join(linhas), encoding="utf-8")
