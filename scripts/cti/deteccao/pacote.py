"""`detctl pacote`: pacote de handover de uma DET para revisão humana (ADR 0004: "o handover é um pacote que um humano
leva"). Nunca publica, nunca habilita e não abre socket.

Destino: `cases/<id>/handover/<DET>-<logica8>/`, um por versão da lógica:

    regra.yaml, nativo/ (formas sempre desabilitadas), testes/, gates.json, README.md, validacao.json (se houver)
    origem.json      afirmações, evidências e registros de origem citados pela regra, copiados do ledger
    manifesto.json   status, gates, pendente_online, FP estimado, hashes da lógica, das formas, das fixtures e de
                     cada arquivo do pacote, TLP do caso, destino e dono
    HANDOVER.md      o que é, o que falta validar na plataforma e como a validação volta ao caso

Registro: `artefato tipo_artefato: handover` (destino `de`, nível `regra`, estado `proposto`) gravado por
`ferramenta:detctl`; o estado muda depois por `cases.py handover --alvo R-… --para entregue|aceito|recusado`.
O pacote é determinístico: rodar de novo com a mesma DET dá o mesmo hash e não grava registro novo.
Recusa: forma habilitada (N0, sem override), DET descartada e DET candidata (esta aceita `--override`, que grava
`decisao{tipo_decisao: override}` do autor e fica exposta no manifesto).
"""
import json
import re
import shutil
from pathlib import Path

from ..ledger import Ledger
from . import FERRAMENTA, GATES, sha256_arvore, sha256_bytes
from . import gates as G
from .avaliador import ErroFixture, executar, ler_eventos
from .regra import ErroRegra, carregar, compilar

DATA_RX = re.compile(r"^\d{4}-\d{2}-\d{2}$")
AUTOR_OVERRIDE_RX = re.compile(r"^(agente:investigador|especialista:[\w.@-]+)$")
ID_LOCAL_RX = re.compile(r"^[LHPXEAGTDCR]-\d{4}$")
COPIAR = ("regra.yaml", "gates.json", "README.md", "validacao.json")
DIRS = ("nativo", "testes")


class ErroPacote(Exception):
    pass


def _tlp(caso_dir):
    p = Path(caso_dir) / "case.md"
    m = re.match(r"^---\n(.*?)\n---\n", p.read_text(encoding="utf-8"), re.S) if p.exists() else None
    for linha in (m.group(1).splitlines() if m else []):
        if linha.strip().lower().startswith("tlp:"):
            return linha.split(":", 1)[1].strip().lower() or "amber"
    return "amber"


def _lista(v):
    return v if isinstance(v, list) else [v] if v else []


def origem_registros(regra, vig):
    """Registros de origem citados pela regra e, um nível abaixo, o que sustenta cada afirmação citada."""
    origem = regra.get("origem") if isinstance(regra.get("origem"), dict) else {}
    ids = [r for k in ("afirmacoes", "evidencias", "linha", "hipotese") for r in _lista(origem.get(k))]
    for rid in list(ids):
        for s in _lista((vig.get(rid) or {}).get("sustentada_por")):
            if ID_LOCAL_RX.match(str(s)) and s not in ids:
                ids.append(s)
    regs, externas = [], []
    for rid in ids:
        r = vig.get(rid)
        if r is None:
            externas.append(rid)
        else:
            regs.append({k: v for k, v in r.items() if k != "prev"})
    for rid in ids:
        for s in _lista((vig.get(rid) or {}).get("sustentada_por")):
            if not ID_LOCAL_RX.match(str(s)) and s not in externas:
                externas.append(s)
    return {"caso": origem.get("caso"), "registros": regs, "referencias_externas": externas}


def _estimativa_corpus(regra, eventos, det_dir):
    try:
        evs, _meta = ler_eventos(Path(eventos), det_dir)
        comp = compilar(regra)
    except (ErroFixture, ErroRegra, OSError) as e:
        raise ErroPacote(f"--eventos: {e}") from e
    disparos = executar(regra, comp, evs)
    return {"arquivo": Path(eventos).name, "sha256": sha256_bytes(Path(eventos).read_bytes()), "eventos": len(evs),
            "disparos": len(disparos),
            "nota": "estimativa de volume no corpus informado; não é FP medido na população real"}


def _handover_md(m):
    linhas = [f"# Handover {m['det']} — {m['titulo']}", "",
              "> Gerado por `detctl pacote`. O harness não publica, não habilita e não chama API de escrita: este "
              "pacote é levado por um humano à plataforma.", "",
              f"- **Caso:** `{m['caso']}` (TLP:{m['tlp'].upper()})",
              f"- **Status no harness:** `{m['status']}` — {m['motivo_status']}",
              f"- **Destino / nível:** {m['destino']} / {m['nivel']}; dono: {m['dono'] or 'a definir'}; "
              f"prazo: {m['prazo'] or 'a definir'}",
              f"- **ATT&CK:** tática {(m['attack'] or {}).get('tatica', '-')}; técnicas "
              f"{', '.join(map(str, (m['attack'] or {}).get('tecnicas') or [])) or '-'}",
              f"- **Alvos:** {', '.join(m['alvos'])}, formas em `nativo/`, todas desabilitadas", ""]
    if m.get("override"):
        linhas += [f"> **Atenção:** pacote de DET `candidato`, gerado com override: {m['override']}", ""]
    linhas += ["## Gates", ""] + [f"- {k}: `{v}`" for k, v in m["gates"].items()]
    linhas += ["", "## Falso positivo", "", "Declarados na regra:"]
    linhas += [f"- {f}" for f in m["fp"]["declarados"] or ["-"]]
    if m["fp"]["fixtures"]:
        linhas += ["", f"Fixtures (G5): `{json.dumps(m['fp']['fixtures'], ensure_ascii=False, sort_keys=True)}`"]
    if m["fp"]["corpus"]:
        c = m["fp"]["corpus"]
        linhas += ["", f"Corpus `{c['arquivo']}`: {c['disparos']} disparo(s) em {c['eventos']} evento(s) — {c['nota']}."]
    linhas += ["", f"Medido na plataforma: {m['fp']['medido'] or 'pendente (só por validação humana)'}", "",
               "## Pendente online (validar na plataforma antes de habilitar)", ""]
    linhas += [f"- [ ] {p}" for p in m["pendente_online"]]
    linhas += ["", "## Origem", ""]
    linhas += [f"- {r}" for r in m["origem"]] or ["- (sem registros de origem)"]
    linhas += ["", "## Como a validação volta ao caso", "",
               f"1. Entregue: `python3 scripts/cases.py handover {m['caso']} --alvo <R-do-pacote> --para entregue "
               "--motivo \"…\"`.",
               f"2. Validada na plataforma: `scripts/detctl registrar-validacao {m['caso']} {m['det']} --referencia "
               "<ticket ou ID da regra> --autor especialista:<id> --fp \"<FP com janela e denominador>\"`.",
               "3. Qualquer edição na lógica gera outra versão e outro pacote; a validação vale só para a lógica "
               f"`{m['hashes']['logica_sha256'][:12]}…`.", "",
               "## Integridade", "", "Hashes de cada arquivo em `manifesto.json` (`arquivos`).", ""]
    return "\n".join(linhas)


def montar(caso_dir, det_dir, dono=None, prazo=None, eventos=None, override=None, autor="agente:investigador"):
    """Monta e registra o pacote. Devolve {caminho, sha256, artefato, ja_registrado, status, decisao}."""
    caso_dir, det_dir = Path(caso_dir), Path(det_dir)
    det = det_dir.name[:7]
    try:
        regra, _ = carregar(det_dir)
    except ErroRegra as e:
        raise ErroPacote(f"regra ilegível (rode detctl lint): {e}") from e
    n0 = G._habilitadas(regra, det_dir)
    if n0:
        raise ErroPacote(f"N0: forma nativa habilitada não sai em pacote ({'; '.join(n0)}); sem override")
    status, motivo = G.status_calculado(det_dir, regra)
    if status == "descartado":
        raise ErroPacote(f"{det} está descartado ({motivo}): não há handover de detecção descartada")
    if status == "candidato" and not (override or "").strip():
        raise ErroPacote(f"{det} está candidato ({motivo}); leve ao humano só o que está testado-offline. Para "
                         "seguir assim: --override \"<justificativa>\"")
    if override and status != "candidato":
        override = None  # nada a sobrepor
    if override and not AUTOR_OVERRIDE_RX.match(autor or ""):
        raise ErroPacote("--autor do override deve ser agente:investigador ou especialista:<id>")
    if prazo and not DATA_RX.match(prazo):
        raise ErroPacote(f"--prazo deve ser AAAA-MM-DD: {prazo!r}")
    corpus = _estimativa_corpus(regra, eventos, det_dir) if eventos else None

    led = Ledger(caso_dir)
    vig = led.estado() if led.existe() else {}
    h = G.hashes(det_dir, regra)
    g = G._ler_json(det_dir / G.ARQ_GATES) or {}
    val = G._ler_json(det_dir / G.ARQ_VALIDACAO) or {}
    rel = f"handover/{det}-{h['logica_sha256'][:8]}"
    dest = caso_dir / rel
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    for nome in COPIAR:
        if (det_dir / nome).exists():
            shutil.copy2(det_dir / nome, dest / nome)
    for nome in DIRS:
        if (det_dir / nome).is_dir():
            shutil.copytree(det_dir / nome, dest / nome, ignore=shutil.ignore_patterns("__pycache__"))
    if G._habilitadas(regra, dest):  # defesa em profundidade: o que foi copiado também é conferido
        shutil.rmtree(dest)
        raise ErroPacote("N0: forma habilitada encontrada na cópia; pacote removido")

    org = origem_registros(regra, vig)
    (dest / "origem.json").write_text(json.dumps(org, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                                      encoding="utf-8")
    arquivos = {p.relative_to(dest).as_posix(): sha256_bytes(p.read_bytes())
                for p in sorted(dest.rglob("*")) if p.is_file()}
    m = {"det": det, "titulo": regra.get("titulo"), "tipo": regra.get("tipo", "regra"), "nivel_regra": regra.get("nivel"),
         "caso": caso_dir.name, "tlp": _tlp(caso_dir), "status": status, "motivo_status": motivo,
         "attack": regra.get("attack"), "logsource": regra.get("logsource"),
         "alvos": regra.get("alvos") or ["yaral", "datadog"],
         "formas_nativas": {a: {"enabled": False, "alerting": False} for a in regra.get("alvos") or ["yaral", "datadog"]},
         "gates": {k: (g.get("gates") or {}).get(k, {}).get("resultado") for k in GATES},
         "gates_em": g.get("gerado_em"), "pendente_online": g.get("pendente_online") or list(G.PENDENTE_ONLINE),
         "fp": {"declarados": regra.get("falsos_positivos") or [],
                "fixtures": ((g.get("gates") or {}).get("G5") or {}).get("resumo"),
                "corpus": corpus, "medido": val.get("fp_medido"),
                "nota": "o FP na população real é pendente_online e só entra por detctl registrar-validacao"},
         "origem": [f"{r['id']} ({r['tipo']}): {r.get('texto') or r.get('consulta') or r.get('titulo') or ''}"[:200]
                    for r in org["registros"]] + org["referencias_externas"],
         "validacao": {k: val.get(k) for k in ("referencia", "autor", "plataforma", "decisao")} if val else None,
         "hashes": h, "arquivos": arquivos, "destino": "de", "nivel": "regra", "dono": dono, "prazo": prazo,
         "override": (override or "").strip() or None, "ferramenta": FERRAMENTA,
         "publicacao": "nunca: o harness não publica, não habilita e não chama API de escrita (N0, NF-03)"}
    (dest / "manifesto.json").write_text(json.dumps(m, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                                         encoding="utf-8")
    (dest / "HANDOVER.md").write_text(_handover_md(m), encoding="utf-8")
    sha = sha256_arvore(dest)

    for r in vig.values():
        if r.get("tipo") == "artefato" and r.get("tipo_artefato") == "handover" and r.get("caminho") == rel \
                and r.get("sha256") == sha:
            return {"caminho": rel, "sha256": sha, "artefato": r["id"], "ja_registrado": True, "status": status,
                    "decisao": r.get("override")}
    dec = None
    if m["override"]:
        dec = led.acrescentar("decisao", {"tipo_decisao": "override", "regras": ["pacote-de-candidato"],
                                          "justificativa": m["override"], "alvo": det,
                                          "texto": f"pacote de handover de {det} candidato: {m['override']}"},
                              autor=autor, por="cli")["id"]
    afs = [r["id"] for r in org["registros"] if r["tipo"] == "afirmacao"]
    origem_det = [r["id"] for r in vig.values() if r.get("tipo") == "artefato"
                  and r.get("tipo_artefato") == "deteccao" and r.get("det") == det]
    corpo = {"tipo_artefato": "handover", "caminho": rel, "sha256": sha, "det": det, "destino": "de",
             "nivel": "regra", "estado": "proposto", "dono": dono, "prazo": prazo, "conteudo": afs,
             "motivo": f"handover de {det} ({status}) para a engenharia de detecção", "status_det": status,
             "logica_sha256": h["logica_sha256"], "tlp": m["tlp"]}
    if origem_det:
        corpo["derivado_de"] = origem_det[-1]
    if dec:
        corpo["override"] = dec
    r = led.acrescentar("artefato", {k: v for k, v in corpo.items() if v not in (None, "")}, autor=FERRAMENTA,
                        por="ferramenta")
    return {"caminho": rel, "sha256": sha, "artefato": r["id"], "ja_registrado": False, "status": status,
            "decisao": dec}
