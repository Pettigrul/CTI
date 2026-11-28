"""Vistas geradas do ledger (ADR 0008): evidence-log.md, linhas.md e iocs.csv. Nunca edite à mão."""
import csv
import io
import json
from pathlib import Path

from . import forma_estado
from .ledger import Ledger

EVIDENCE_HEADER = "| ID | Timestamp (UTC) | Fonte | Consulta | Resumo | SHA-256 | Artefato |"
TIPOS_IOC = {"ip", "dominio", "domain", "url", "hash", "sha256", "md5", "sha1", "email", "arquivo-hash"}


def _cel(v):
    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")


def marca(led):
    return f"<!-- gerado: cases.py render | ledger={led.head()} sha={(led.head_hash() or '')[:8]} -->"


def evidence_log(led):
    linhas = [EVIDENCE_HEADER, "|---|---|---|---|---|---|---|"]
    for r in led.ler():
        if r["tipo"] == "evidencia":
            linhas.append(f"| {r['id']} | {_cel(r['coletado_em'])} | {_cel(r['fonte'])} | `{_cel(r['consulta'])}` | "
                          f"{_cel(r.get('resumo'))} | `{r['raw_sha256']}` | `{_cel(r.get('raw_ref'))}` |")
    return "\n".join(linhas) + "\n\n" + marca(led) + "\n"


def linhas_md(led):
    vig = led.estado()
    regs = list(vig.values())
    out = ["# Linhas de investigação", "", marca(led), ""]
    for linha in (r for r in regs if r["tipo"] == "linha"):
        out.append(f"## {linha['id']} {linha['titulo']} — {linha['capacidade']} — {linha.get('status', 'aberta')}")
        if linha.get("deriva_de"):
            out.append(f"Deriva de: {', '.join(linha['deriva_de'])}")
        disp = linha.get("disponibilidade")
        if disp:
            out.append(f"Disponibilidade ao abrir: {disp.get('estado')} {'; '.join(disp.get('motivos') or [])}")
        out.append(f"Finalidade: {linha['finalidade']}. Escopo: {json.dumps(linha['escopo'], ensure_ascii=False)}")
        out.append("")
        for h in (r for r in regs if r["tipo"] == "hipotese" and r["linha"] == linha["id"]):
            out.append(f"- {h['id']} hipótese [{h.get('papel', 'principal')}; {h.get('status', 'aberta')}]: "
                       f"{h['texto']} | prediz: {'; '.join(map(str, h['prediz']))} | refuta se: "
                       f"{'; '.join(map(str, h['refuta_se']))}")
        for p in (r for r in regs if r["tipo"] == "passo" and r["linha"] == linha["id"]):
            res = [r for r in regs if r["tipo"] == "resultado" and r["passo"] == p["id"]]
            eixo = "; ".join(f"{x['id']} {x['execucao']}/{x['observacao']}/{x['cobertura']}"
                             + (f" → {', '.join(x.get('evidencias', []))}" if x.get("evidencias") else "")
                             for x in res) or "sem resultado"
            extra = f" (pivô de {p['pai']})" if p.get("pai") else ""
            tec = f" [{p['tecnica']}]" if p.get("tecnica") else ""
            out.append(f"- {p['id']} passo{extra}{tec}: {p['proposito']} — {eixo}")
        for a in (r for r in regs if r["tipo"] == "afirmacao" and r.get("linha") == linha["id"]):
            if a.get("revisa"):
                out.append(f"- {a['id']} revisão de {a['revisa']}: {a['parecer']} ({a['autor']})")
                continue
            ov = f" ⚠ override {a['override']}" if a.get("override") else ""
            cor = f" (corrigida por {a['_corrigido_por']}: {a['_motivo']})" if a.get("_corrigido_por") else ""
            out.append(f"- {a['id']} [{a['confianca']}; {a['base']}] {a['texto']} "
                       f"({', '.join(a['sustentada_por'])}){ov}{cor}")
        for g in (r for r in regs if r["tipo"] == "lacuna" and r.get("linha") == linha["id"]):
            out.append(f"- {g['id']} lacuna {g['classe']}: {g['texto']} — fecharia com: {g['dados_que_fechariam']}")
        out.append("")
    soltas = [r for r in regs if r["tipo"] == "lacuna" and not r.get("linha")]
    if soltas:
        out += ["## Lacunas do caso", ""] + [f"- {g['id']} {g['classe']}: {g['texto']}" for g in soltas] + [""]
    return "\n".join(out)


def iocs_csv(led):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["indicator", "type", "avaliacao", "confianca", "fonte", "refs"])
    vistos = set()
    for a in led.estado().values():
        if a["tipo"] != "afirmacao" or a.get("revisa") or not a.get("no"):
            continue
        no = a["no"]
        tipo, valor = (no.get("tipo"), no.get("valor")) if isinstance(no, dict) else (str(no).split(":", 1) + [""])[:2]
        if tipo in TIPOS_IOC and forma_estado(a.get("avaliacao"))[0] in ("maliciosa", "suspeita") \
                and (tipo, valor) not in vistos:
            vistos.add((tipo, valor))
            w.writerow([valor, tipo, a.get("avaliacao"), a["confianca"], a["id"], " ".join(a["sustentada_por"])])
    return buf.getvalue()


def render(caso_dir):
    """Regenera as vistas. Devolve a lista de arquivos escritos."""
    caso_dir = Path(caso_dir)
    led = Ledger(caso_dir)
    if not led.existe():
        return []
    escritos = []
    for nome, conteudo in (("evidence-log.md", evidence_log(led)), ("linhas.md", linhas_md(led)),
                           ("iocs.csv", iocs_csv(led))):
        (caso_dir / nome).write_text(conteudo, encoding="utf-8")
        escritos.append(nome)
    from . import plugins
    for mod in plugins.modulos():
        if hasattr(mod, "render"):
            escritos += mod.render(caso_dir) or []
    return escritos
