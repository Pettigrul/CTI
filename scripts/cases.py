#!/usr/bin/env python3
"""Ciclo de vida dos casos em cases/<id>/ (somente stdlib).

  new <slug> [--projeto p]   cria cases/AAAA-MM-DD-<slug>/ (ou projetos/<p>/casos/...) a partir de templates/case/
  status                     casos não encerrados com o próximo passo (rotina de início)
  check [id...]              estrutura, ledger e regras epistêmicas; sai com 1 se houver erro
  index                      regenera cases/INDEX.md (e o índice entre casos)
  add <caso> <tipo> ...      grava um registro no ledger (agente ou especialista); aceita --override
  evidencia <caso> ...       autocaptura universal: grava o bruto e o registro `evidencia`
  importar-legado <caso>     importa o evidence-log.md manual para o ledger
  render <caso>              regenera as vistas (evidence-log.md, linhas.md, iocs.csv, grafo...)
  ledger <caso>              mostra registros do ledger (filtros --tipo, --id)
Os demais subcomandos (proximo, relatorio, disponivel, pacote, revisar, relacionados, backlog...) vêm de
scripts/cti/comandos/.
"""
import argparse
import csv
import json
import os
import datetime as dt
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import cti  # noqa: E402
from cti import plugins, vistas  # noqa: E402
from cti.ledger import Ledger, Recusado, importar_legado, registrar_evidencia  # noqa: E402

CASES = cti.casos_dir()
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
        return [cti.caso_path(i) for i in ids]
    return cti.todos_casos()


def cmd_new(args):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", args.slug):
        sys.exit("slug: use minúsculas, números e hífen (ex.: phishing-marca-x)")
    if args.tipo not in TIPOS or args.tlp not in TLPS:
        sys.exit(f"tipo ∈ {sorted(TIPOS)}; tlp ∈ {sorted(TLPS)}")
    case_id = f"{args.date or today()}-{args.slug}"
    base_dir = CASES
    if args.projeto:
        proj = cti.projetos_dir() / args.projeto
        if not (proj / "projeto.md").exists():
            sys.exit(f"projeto não encontrado: {args.projeto}. Crie com: python3 scripts/cases.py projeto novo "
                     f"{args.projeto} --titulo \"...\" --base \"...\"")
        base_dir = proj / "casos"
    dest = base_dir / case_id
    if dest.exists() or cti.caso_path(case_id).exists():
        sys.exit(f"{case_id} já existe; não sobrescrevo.")
    dest.mkdir(parents=True)
    dest.chmod(0o700)
    values = {"{{ID}}": case_id, "{{TITULO}}": args.titulo or args.slug, "{{TIPO}}": args.tipo,
              "{{TLP}}": args.tlp, "{{DATA}}": args.date or today(), "{{BASE}}": args.base}
    for tpl in sorted(TEMPLATES.iterdir()):
        text = tpl.read_text(encoding="utf-8")
        for key, value in values.items():
            text = text.replace(key, value)
        if tpl.name == "case.md" and args.projeto:
            text = text.replace("\nbase_autorizacao:", f"\nprojeto: {args.projeto}\nbase_autorizacao:", 1)
        (dest / tpl.name).write_text(text, encoding="utf-8")
    led = Ledger(dest)
    led.path.touch()
    vistas.render(dest)
    for mod in plugins.modulos():
        if hasattr(mod, "ao_criar"):
            mod.ao_criar(dest, args)
    print(dest.relative_to(ROOT) if dest.is_relative_to(ROOT) else dest)


def cmd_status(_args):
    rows = []
    for path in case_dirs():
        if not (path / "case.md").exists():
            continue
        meta, body = read_case(path)
        if meta.get("status") in OPEN:
            nxt = section(body, "Próximo passo").splitlines()
            proj = f" (projeto {meta['projeto']})" if meta.get("projeto") else ""
            rows.append(f"- {path.name}{proj} [{meta.get('status')}] → {nxt[0] if nxt else '(sem próximo passo)'}")
    for mod in plugins.modulos():
        if hasattr(mod, "status_linhas"):
            rows += mod.status_linhas()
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
    led = Ledger(path)
    if led.existe():
        ok, msg = led.verificar_cadeia()
        if not ok:
            errors.append(f"ledger: {msg}")
        for mod in plugins.modulos():
            if hasattr(mod, "checar"):
                e, w = mod.checar(path, meta, led, status == "concluido")
                errors += e
                warnings += w
    elif reports:
        from cti import grounding
        warnings += grounding.checar_legado(path)[1]
    if status in OPEN and is_placeholder(section(body, "Próximo passo")):
        errors.append("caso aberto sem 'Próximo passo'")
    if status == "concluido":
        if not reports or "_2–4 frases" in reports[0].read_text(encoding="utf-8"):
            errors.append("concluído sem relatório preenchido")
        if is_placeholder(section(body, "Estado atual")):
            errors.append("concluído sem 'Estado atual' com evidências")
    log = path / "evidence-log.md"
    if led.existe():
        if log.exists() and f"ledger={led.head()} " not in log.read_text(encoding="utf-8"):
            warnings.append("vistas desatualizadas: rode `cases.py render`")
    elif log.exists():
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
    if args.override:
        from cti import grounding
        for p in case_dirs(args.ids):
            if Ledger(p).existe():
                grounding.registrar_override(p, args.override)
    errors, warnings, secrets = [], [], own_secrets()
    for path in case_dirs(args.ids):
        e, w = check_case(path, secrets)
        errors += e
        warnings += w
    if not args.ids:  # arquivos do próprio projeto (fora de casos/): mesma varredura de credencial
        for proj in sorted(p for p in cti.projetos_dir().glob("*") if (p / "projeto.md").exists()):
            for f in [proj / "projeto.md", proj / "memoria.md", proj / "fatos.jsonl", *proj.glob("relatorios/*")]:
                if f.is_file() and f.suffix in TEXT_SUFFIXES:
                    text = f.read_text(encoding="utf-8", errors="ignore")
                    leaked = [k for k, v in secrets if v in text]
                    if leaked or SECRET_RX.search(text):
                        errors.append(f"projeto {proj.name}: credencial em {f.name}: "
                                      f"{', '.join(leaked) or 'prefixo conhecido'}")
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
            rel = Path(os.path.relpath(path / "case.md", CASES)).as_posix()
            lines.append(f"| [{path.name}]({rel}) | {m.get('tipo', '')} | {m.get('status', '')} | "
                         f"{m.get('tlp', '').upper()} | {m.get('atualizado', '')} | {m.get('titulo', '')} |")
    (CASES / "INDEX.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("cases/INDEX.md atualizado")
    for mod in plugins.modulos():
        if hasattr(mod, "ao_indexar"):
            mod.ao_indexar(case_dirs())


def _caso(caso):
    path = cti.caso_path(caso)
    if not (path / "case.md").exists():
        raise SystemExit(f"caso não encontrado: {caso} (em {CASES})")
    return path


def _corpo(args):
    corpo = json.loads(args.json) if args.json else {}
    for kv in args.campo or []:
        k, _, v = kv.partition("=")
        try:
            corpo[k] = json.loads(v)
        except json.JSONDecodeError:
            corpo[k] = v
    return corpo


def cmd_add(args):
    path = _caso(args.caso)
    try:
        r = Ledger(path).acrescentar(args.tipo, _corpo(args), autor=args.autor, override=args.override)
    except Recusado as e:
        print(f"RECUSADO ({e.nivel}): {e}", file=sys.stderr)
        return 2
    print(json.dumps(r, ensure_ascii=False) if args.verbose else r["id"])
    return 0


def cmd_evidencia(args):
    path = _caso(args.caso)
    extra = json.loads(args.json) if args.json else {}
    r = registrar_evidencia(path, args.fonte, args.consulta, arquivo=args.arquivo, classe=args.classe,
                            resumo=args.resumo or "", ferramenta=args.autor, **extra)
    print(r["id"])


def cmd_importar_legado(args):
    path = _caso(args.caso)
    print(f"{importar_legado(path)} evidências importadas do evidence-log.md")


def cmd_render(args):
    path = _caso(args.caso)
    print("gerados: " + ", ".join(vistas.render(path)))


def cmd_ledger(args):
    led = Ledger(_caso(args.caso))
    for r in led.estado().values() if args.vigente else led.ler():
        if (not args.tipo or r["tipo"] == args.tipo) and (not args.id or r["id"] in args.id):
            print(json.dumps(r, ensure_ascii=False))


def _registrar_nucleo(sub):
    p = sub.add_parser("add", help="grava um registro no ledger")
    p.add_argument("caso")
    p.add_argument("tipo")
    p.add_argument("--json", help="corpo do registro em JSON")
    p.add_argument("--campo", action="append", help="chave=valor (valor JSON ou texto); repetível")
    p.add_argument("--autor", default="agente:investigador")
    p.add_argument("--override", help="justificativa para gravar apesar de regra N2 (fica exposta)")
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(func=cmd_add)
    p = sub.add_parser("evidencia", help="autocaptura: grava bruto + evidencia")
    p.add_argument("caso")
    p.add_argument("--fonte", required=True)
    p.add_argument("--consulta", required=True)
    p.add_argument("--arquivo", required=True)
    p.add_argument("--classe", choices=["externo", "interno", "telemetria"], default="externo")
    p.add_argument("--resumo")
    p.add_argument("--json", help="campos extras do envelope (ADR 0003)")
    p.add_argument("--autor", default="ferramenta:cases")
    p.set_defaults(func=cmd_evidencia)
    p = sub.add_parser("importar-legado", help="importa evidence-log.md manual")
    p.add_argument("caso")
    p.set_defaults(func=cmd_importar_legado)
    p = sub.add_parser("render", help="regenera vistas")
    p.add_argument("caso")
    p.set_defaults(func=cmd_render)
    p = sub.add_parser("ledger", help="mostra registros")
    p.add_argument("caso")
    p.add_argument("--tipo")
    p.add_argument("--id", nargs="*")
    p.add_argument("--vigente", action="store_true", help="aplica correções e transições")
    p.set_defaults(func=cmd_ledger)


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
    p.add_argument("--de-abstract", dest="de_abstract", help="AB-xxxx do backlog que origina o caso (ADR 0020)")
    p.add_argument("--projeto", help="slug do projeto: o caso nasce em projetos/<projeto>/casos/ (cases.py projeto novo)")
    p.set_defaults(func=cmd_new)
    p = sub.add_parser("status")
    p.add_argument("--format", choices=["text", "agy"], default="text")
    p.set_defaults(func=cmd_status)
    p = sub.add_parser("check")
    p.add_argument("ids", nargs="*")
    p.add_argument("--override", help="justificativa: grava decisao de override das violações N3 atuais")
    p.set_defaults(func=cmd_check)
    sub.add_parser("index").set_defaults(func=cmd_index)
    _registrar_nucleo(sub)
    for mod in plugins.modulos():
        if hasattr(mod, "registrar"):
            mod.registrar(sub)
    args = ap.parse_args()
    sys.exit(args.func(args) or 0)


if __name__ == "__main__":
    main()
