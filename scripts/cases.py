#!/usr/bin/env python3
"""Ciclo de vida dos casos em cases/<id>/ (somente stdlib).

  new <slug>     cria cases/AAAA-MM-DD-<slug>/ a partir de templates/case/
  status         lista casos não encerrados com o próximo passo (rotina de início)
  check [id...]  valida estrutura e estado; sai com 1 se houver erro
  index          regenera cases/INDEX.md
"""
import argparse
import csv
import json
import datetime as dt
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "cases"
TEMPLATES = ROOT / "templates" / "case"

STATUS = {"aberto", "em-andamento", "aguardando", "concluido", "arquivado", "legado"}
OPEN = {"aberto", "em-andamento", "aguardando"}
TIPOS = {"incidente", "hunt", "exposicao", "enriquecimento", "osint"}
TLPS = {"clear", "green", "amber", "amber+strict", "red"}
REQUIRED = ("id", "titulo", "tipo", "status", "tlp", "aberto", "atualizado", "base_autorizacao")
EVIDENCE_HEADER = "| ID | Timestamp (UTC) | Fonte | Consulta | Resumo | SHA-256 | Artefato |"
# Prefixos de credencial que nunca são conteúdo público legítimo.
SECRET_RX = re.compile(r"(censys_[A-Za-z0-9]{20,}|gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,})")
TEXT_SUFFIXES = {".md", ".json", ".jsonl", ".csv", ".txt", ".html"}


def own_secrets():
    """Valores das chaves do .env local: a checagem mais precisa de vazamento."""
    env, found = ROOT / ".env", []
    if env.exists():
        for line in env.read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            if re.search(r"KEY|TOKEN|SECRET|PASS", key) and len(value.strip()) >= 16:
                found.append((key.strip(), value.strip()))
    return found


def today():
    return dt.date.today().isoformat()


def read_case(path):
    text = (path / "case.md").read_text(encoding="utf-8")
    meta, body = {}, text
    m = re.match(r"^---\n(.*?)\n---\n(.*)$", text, re.S)
    if m:
        for line in m.group(1).splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                meta[key.strip()] = value.strip()
        body = m.group(2)
    return meta, body


def section(body, title):
    m = re.search(rf"^## {re.escape(title)}\s*\n(.*?)(?=^## |\Z)", body, re.M | re.S)
    if not m:
        return ""
    lines = [ln for ln in m.group(1).strip().splitlines() if not ln.startswith("<!--")]
    return "\n".join(lines).strip()


def is_placeholder(text):
    return not text or (text.startswith("_") and text.endswith("_"))


def case_dirs(ids=None):
    if ids:
        return [CASES / i for i in ids]
    return sorted(p for p in CASES.iterdir() if p.is_dir()) if CASES.exists() else []


def cmd_new(args):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", args.slug):
        sys.exit("slug: use minúsculas, números e hífen (ex.: phishing-marca-x)")
    if args.tipo not in TIPOS or args.tlp not in TLPS:
        sys.exit(f"tipo ∈ {sorted(TIPOS)}; tlp ∈ {sorted(TLPS)}")
    case_id = f"{args.date or today()}-{args.slug}"
    dest = CASES / case_id
    if dest.exists():
        sys.exit(f"{dest} já existe; não sobrescrevo.")
    dest.mkdir(parents=True)
    dest.chmod(0o700)
    values = {"{{ID}}": case_id, "{{TITULO}}": args.titulo or args.slug, "{{TIPO}}": args.tipo,
              "{{TLP}}": args.tlp, "{{DATA}}": args.date or today(), "{{BASE}}": args.base}
    for tpl in sorted(TEMPLATES.iterdir()):
        text = tpl.read_text(encoding="utf-8")
        for key, value in values.items():
            text = text.replace(key, value)
        (dest / tpl.name).write_text(text, encoding="utf-8")
    print(dest.relative_to(ROOT))


def cmd_status(_args):
    rows = []
    for path in case_dirs():
        if not (path / "case.md").exists():
            continue
        meta, body = read_case(path)
        if meta.get("status") in OPEN:
            nxt = section(body, "Próximo passo").splitlines()
            rows.append(f"- {path.name} [{meta.get('status')}] → {nxt[0] if nxt else '(sem próximo passo)'}")
    text = "\n".join(["Casos abertos:" if rows else "Nenhum caso aberto. Novo caso: python3 scripts/cases.py new <slug>"] + rows)
    if getattr(_args, "format", "text") == "agy":
        print(json.dumps({"injectSteps": [{"systemMessage": {"systemMessage": text}}]}, ensure_ascii=False))
    else:
        print(text)


def check_case(path, secrets=()):
    errors, warnings = [], []
    if not (path / "case.md").exists():
        return [f"{path.name}: falta case.md"], warnings
    meta, body = read_case(path)
    missing = [k for k in REQUIRED if not meta.get(k)]
    if missing:
        errors.append(f"campos ausentes no frontmatter: {', '.join(missing)}")
    if meta.get("id") and meta["id"] != path.name:
        errors.append(f"id '{meta['id']}' difere do diretório")
    status = meta.get("status")
    if status not in STATUS:
        errors.append(f"status '{status}' fora de {sorted(STATUS)}")
    if meta.get("tipo") not in TIPOS:
        errors.append(f"tipo '{meta.get('tipo')}' fora de {sorted(TIPOS)}")
    if meta.get("tlp", "").lower() not in TLPS:
        errors.append(f"tlp '{meta.get('tlp')}' fora de {sorted(TLPS)}")
    legacy = status == "legado"
    report = path / "relatorio.md"
    reports = [report] if report.exists() else sorted(path.glob("relatorio*.md"))
    if status in OPEN and is_placeholder(section(body, "Próximo passo")):
        errors.append("caso aberto sem 'Próximo passo'")
    if status == "concluido":
        if not reports or "_2–4 frases" in reports[0].read_text(encoding="utf-8"):
            errors.append("concluído sem relatório preenchido")
        if is_placeholder(section(body, "Estado atual")):
            errors.append("concluído sem 'Estado atual' com evidências")
    log = path / "evidence-log.md"
    if log.exists():
        if not log.read_text(encoding="utf-8").startswith(EVIDENCE_HEADER):
            (warnings if legacy else errors).append("evidence-log.md fora do formato padrão")
    elif not legacy:
        errors.append("falta evidence-log.md")
    iocs = path / "iocs.csv"
    if iocs.exists():
        with iocs.open(encoding="utf-8") as fh:
            header = next(csv.reader(fh), [])
        if not {"indicator", "type"} <= set(header):
            (warnings if legacy else errors).append("iocs.csv sem colunas indicator,type")
    for f in path.rglob("*"):
        if f.is_file() and f.suffix in TEXT_SUFFIXES and f.stat().st_size < 5_000_000:
            text = f.read_text(encoding="utf-8", errors="ignore")
            leaked = [k for k, v in secrets if v in text]
            if leaked or SECRET_RX.search(text):
                errors.append(f"credencial em {f.relative_to(path)}: {', '.join(leaked) or 'prefixo conhecido'}")
    if legacy:
        warnings.append("status 'legado': revise e mude para concluido/arquivado")
    return [f"{path.name}: {e}" for e in errors], [f"{path.name}: {w}" for w in warnings]


def cmd_check(args):
    errors, warnings, secrets = [], [], own_secrets()
    for path in case_dirs(args.ids):
        e, w = check_case(path, secrets)
        errors += e
        warnings += w
    for w in warnings:
        print(f"WARN {w}")
    for e in errors:
        print(f"FAIL {e}")
    print(f"{len(case_dirs(args.ids))} casos, {len(errors)} erros, {len(warnings)} avisos")
    return 1 if errors else 0


def cmd_index(_args):
    lines = ["# Índice de casos", "", "Gerado por `python3 scripts/cases.py index`. Não edite à mão.", "",
             "| Caso | Tipo | Status | TLP | Atualizado | Título |", "|---|---|---|---|---|---|"]
    for path in case_dirs():
        if (path / "case.md").exists():
            m, _ = read_case(path)
            lines.append(f"| [{path.name}]({path.name}/case.md) | {m.get('tipo', '')} | {m.get('status', '')} | "
                         f"{m.get('tlp', '').upper()} | {m.get('atualizado', '')} | {m.get('titulo', '')} |")
    (CASES / "INDEX.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("cases/INDEX.md atualizado")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(required=True)
    p = sub.add_parser("new")
    p.add_argument("slug")
    p.add_argument("--tipo", default="enriquecimento", help=", ".join(sorted(TIPOS)))
    p.add_argument("--tlp", default="amber", help=", ".join(sorted(TLPS)))
    p.add_argument("--titulo")
    p.add_argument("--base", default="a definir", help="base de autorização (ticket, alerta, ativo próprio)")
    p.add_argument("--date", help="AAAA-MM-DD (padrão: hoje)")
    p.set_defaults(func=cmd_new)
    p = sub.add_parser("status")
    p.add_argument("--format", choices=["text", "agy"], default="text")
    p.set_defaults(func=cmd_status)
    p = sub.add_parser("check")
    p.add_argument("ids", nargs="*")
    p.set_defaults(func=cmd_check)
    sub.add_parser("index").set_defaults(func=cmd_index)
    args = ap.parse_args()
    sys.exit(args.func(args) or 0)


if __name__ == "__main__":
    main()
