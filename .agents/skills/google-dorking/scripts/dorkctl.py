#!/usr/bin/env python3
"""dorkctl: scoped Google dork planning, linting, execution and triage.

Commands: stats | search | packs | lint | url | calibrate | plan | run | ingest | triage
Run `dorkctl.py <command> -h` for options. Standard library only.

Scope policy (enforced in code, not only in the skill text):
  * `plan` requires a scope note and refuses TLD-wide or public-suffix targets.
  * Catalog dorks are only emitted anchored to `site:<authorized domain>`.
  * Curated packs always carry an analyst-supplied anchor (domain, brand, IOC, actor).
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = SKILL_DIR / "data"
PROJECT_ROOT = Path(__file__).resolve().parents[4]
DEFAULT_CASES = Path(os.environ.get("CTI_CASES") or PROJECT_ROOT / "cases")  # CTI_CASES: como o resto do harness

SEVERITIES = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
VALUE_OPS = r"allintitle|allinurl|allintext|allinanchor|intitle|inurl|intext|inanchor|site|filetype|ext"
DEAD_OPS = {"cache": "use Wayback (wayback_cdx)", "related": "removido", "link": "removido",
            "info": "reduzido a redirecionar", "phonebook": "removido", "daterange": "use before:/after:",
            "numrange": "use o intervalo 100..200", "inanchor": "inconsistente", "allinanchor": "inconsistente"}
# Registry-style suffixes where a "domain" would really be a mass target.
PUBLIC_SUFFIXES = {
    "com", "net", "org", "edu", "gov", "mil", "int", "io", "co", "info", "biz", "app", "dev", "br", "uk", "us", "ru",
    "cn", "de", "fr", "es", "it", "in", "jp", "dk", "pt", "ar", "mx", "com.br", "net.br", "org.br", "gov.br", "edu.br",
    "mil.br", "jus.br", "leg.br", "mp.br", "co.uk", "ac.uk", "gov.uk", "org.uk", "com.ar", "com.mx", "com.au", "gov.au",
    "co.jp", "co.in", "gov.in", "github.io", "amazonaws.com", "s3.amazonaws.com", "web.app", "vercel.app", "netlify.app",
    "pages.dev", "herokuapp.com", "cloudfront.net", "blob.core.windows.net", "storage.googleapis.com",
}
DEFAULT_AUDIT_PACKS = ["footprint", "secrets", "config-backups", "listings", "logs-errors", "documents",
                       "personal-data-br", "api-devops", "admin-surface", "compromise", "third-party-exposure"]
DEFAULT_HUNT_PACKS = ["brand-impersonation", "phishing-kit", "br-banking-fraud", "fake-apps", "credential-chatter"]
PLACEHOLDER = re.compile(r"\{(domain|brand|ioc|actor|malware|since)\}")
CATALOG_SEVERITY = {"secrets-credentials": "high", "database-dumps": "critical", "backup-files": "high",
                    "config-files": "high", "devops-cloud": "high", "logs": "medium", "directory-listing": "medium",
                    "error-disclosure": "medium", "sensitive-documents": "medium", "pii": "high",
                    "compromise-indicators": "high", "admin-login": "low", "network-devices": "medium",
                    "iot-ot-camera": "medium", "cms-fingerprint": "info", "injection-params": "info", "other": "info"}
REDACTIONS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S), "[PRIVATE-KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[AWS-KEY]"),
    (re.compile(r"\beyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]+"), "[JWT]"),
    (re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|xox[bpars]-[\w-]{10,})\b"), "[TOKEN]"),
    (re.compile(r"(?i)([\w-]*(?:pass(?:word|wd)?|senha|pwd|secret|api[_-]?key|token)[\w-]*)(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|\S+)"), r"\1\2[REDACTED]"),
    (re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"), "[CPF]"),
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "[CARD-OR-LONG-NUMBER]"),
]
RISKY_EXT = re.compile(r"\.(env|sql|dump|bak|old|swp|log|pem|key|ppk|pfx|p12|tfstate|mdb|sqlite|db|conf|cfg|ini|yml|yaml|csv|xlsx?|zip|tar|gz|7z|rar|apk)$", re.I)
NOISE_HOST = re.compile(r"(^|\.)(stackoverflow\.com|exploit-db\.com|medium\.com|youtube\.com|reddit\.com|wikipedia\.org|"
                        r"owasp\.org|hackerone\.com|geeksforgeeks\.org|w3schools\.com|quora\.com)$", re.I)
BACKENDS = {
    "serper": {"url": "https://google.serper.dev/search", "env": "SERPER_API_KEY", "results": "organic"},
    "serpapi": {"url": "https://serpapi.com/search.json", "env": "SERPAPI_API_KEY", "results": "organic_results"},
}
FATAL_STATUS = {401, 402, 403, 429}
ZERO_RETRIES = 2
REPEAT_STOP = 3
CALIBRATION = [
    ("site:", "site:python.org intitle:documentation", "todos os resultados em python.org"),
    ("-site:", "\"python\" -site:python.org", "nenhum resultado em python.org"),
    ("filetype:", "site:python.org filetype:pdf", "somente PDFs"),
    ("ext:", "site:python.org ext:pdf", "em 2026-11-07 não trouxe PDFs; compare com filetype:pdf"),
    ("intitle:", "site:wikipedia.org intitle:\"phishing\"", "phishing no título"),
    ("inurl:", "site:github.com inurl:security", "security na URL"),
    ("intext:", "site:python.org intext:\"global interpreter lock\"", "frase no corpo"),
    ("OR e parênteses", "site:python.org (filetype:pdf OR filetype:txt)", "mistura dos dois tipos"),
    ("after:/before:", "\"phishing\" after:2025-01-01 before:2025-02-01", "datas dentro do intervalo, aproximadas"),
    ("AROUND(n)", "\"phishing\" AROUND(3) \"bank\"", "termos próximos; instável fora do Scholar e Books"),
    ("curinga em site:", "site:*.python.org -inurl:www", "subdomínios; cobertura parcial"),
]


class ScopeError(ValueError):
    """The requested target is outside what this tool will plan against."""


def load_catalog():
    with (DATA_DIR / "catalog.jsonl").open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle]


def load_packs():
    return json.loads((DATA_DIR / "packs.json").read_text(encoding="utf-8"))


def now_utc():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def mask_quotes(query):
    return re.sub(r'"[^"]*"', lambda m: '"' + "_" * (len(m.group(0)) - 2) + '"', query)


def validate_domain(value):
    domain = value.strip().lower().rstrip(".")
    if not re.fullmatch(r"(?!-)[a-z0-9-]+(\.[a-z0-9-]+)+", domain):
        raise ScopeError(f"Domínio inválido ou amplo demais: {value!r}. Use um domínio registrado, ex.: empresa.com.br")
    if domain in PUBLIC_SUFFIXES:
        raise ScopeError(f"{domain!r} é um sufixo público. Varredura em massa não é suportada; informe um domínio específico.")
    return domain


def validate_term(value, label):
    term = value.strip()
    if not term or re.search(r'["\n\r]', term):
        raise ScopeError(f"{label} inválido: {value!r}")
    if label != "ioc" and len(term) < 3:
        raise ScopeError(f"{label} curto demais para ser uma âncora útil: {value!r}")
    return term


def lint(query):
    """Return findings as (level, code, message). Levels: error, warn, info."""
    findings = []
    if re.search(r"[“”‘’]", query):
        findings.append(("error", "smart-quotes", "Aspas tipográficas não funcionam; use aspas retas"))
    if query.count('"') % 2:
        findings.append(("error", "unbalanced-quote", "Aspas desbalanceadas"))
    masked = mask_quotes(query)
    if masked.count("(") != masked.count(")"):
        findings.append(("error", "unbalanced-paren", "Parênteses desbalanceados"))
    for match in re.finditer(r"(?<![\w-])-?(cache|related|link|info|phonebook|daterange|numrange|inanchor|allinanchor):", masked, re.I):
        name = match.group(1).lower()
        findings.append(("error", "dead-operator", f"{name}: não é confiável ({DEAD_OPS[name]})"))
    if re.search(rf"(?<![\w-])({VALUE_OPS})(\s+:|:\s)", masked, re.I):
        findings.append(("error", "space-after-colon", "Espaço depois de ':' desfaz o operador"))
    if re.search(r"(^|\s)\+[\w\"]", masked) or re.search(r"\s[&+]\s", masked):
        findings.append(("warn", "noop-symbol", "'+' e '&' não têm efeito; aspas forçam o termo"))
    if re.search(r"\s(or|and)\s", masked):
        findings.append(("warn", "lowercase-boolean", "'or' minúsculo é tratado como palavra; use OR"))
    allin = re.findall(r"(?<![\w-])(allintitle|allinurl|allintext):", masked, re.I)
    if allin and len(re.findall(rf"(?<![\w-])({VALUE_OPS}):", masked, re.I)) > len(allin):
        findings.append(("warn", "allin-mixed", "allin* absorve o resto da consulta; prefira intitle:/inurl:/intext: repetidos"))
    if re.search(r"(?<![\w-])-?ext:", masked, re.I):
        findings.append(("warn", "ext-unreliable", "ext: não filtrou por tipo no teste real; use filetype:"))
    if len(query.split()) > 32:
        findings.append(("error", "too-long", "Acima do limite de 32 palavras; divida a consulta"))
    if re.search(r"(?<![\w-])site:\"?\*?\.?(com|net|org|edu|gov|mil|br|com\.br|gov\.br|uk|\*)\b\"?(\s|$)", masked, re.I):
        findings.append(("warn", "tld-wide", "site: em um TLD inteiro não é escopo de investigação"))
    if not re.search(r"(?<![\w-])site:", masked, re.I) and '"' not in query:
        findings.append(("warn", "unanchored", "Sem site: nem frase exata; tende a retornar ruído"))
    return findings


def autofix(query):
    fixed = query.translate(str.maketrans({"“": '"', "”": '"', "‘": "'", "’": "'"}))
    fixed = re.sub(rf"(?<![\w-])({VALUE_OPS})\s*:\s+", r"\1:", fixed, flags=re.I)
    fixed = re.sub(r"(^|\s)\+(?=[\w\"])", r"\1", fixed)
    fixed = re.sub(r"\s[&+]\s", " ", fixed)
    return re.sub(r"\s+", " ", fixed).strip()


def google_url(query):
    return "https://www.google.com/search?" + urllib.parse.urlencode({"q": query, "filter": "0"})


def _expand_allin(query):
    def repl(match):
        op = {"allintitle": "intitle", "allinurl": "inurl", "allintext": "intext"}[match.group(1).lower()]
        terms = re.findall(r'"[^"]*"|[^\s|]+', match.group(2))
        return " ".join(f"{op}:{term}" for term in terms)
    return re.sub(r"(?<![\w-])(allintitle|allinurl|allintext):(.*)$", repl, query, flags=re.I)


def anchor_to_site(query, domain):
    """Re-scope a catalog dork to one authorized domain, replacing any site: it carried."""
    q = re.sub(r'"[^"]*"|(?<![\w-])(-?)ext:',
               lambda m: m.group(0) if m.group(0).startswith('"') else f"{m.group(1)}filetype:",
               _expand_allin(query), flags=re.I)

    def replace_site(match):
        value = match.group(1).strip('"')
        path = value.split("/", 1)[1] if "/" in value else ""
        path = path.strip("*/ ")
        return f'inurl:"{path}"' if path else ""

    q = re.sub(r'(?<![\w-])site:("[^"]*"|\S+)', replace_site, q, flags=re.I)
    q = re.sub(r'(?<![\w-])-site:("[^"]*"|\S+)', "", q, flags=re.I)
    if not re.search(rf'(?<![\w-])({VALUE_OPS}):|"', q, re.I) and re.search(r"[/?=.]", q):
        q = f'inurl:"{q.strip()}"'
    q = re.sub(r"(\s*\|\s*)+$|^(\s*\|\s*)+", "", q.strip())
    q = re.sub(r"\|\s*\|", "|", q)
    return re.sub(r"\s+", " ", f"site:{domain} {q}").strip()


def _chunks(items, size):
    return [items[i:i + size] for i in range(0, len(items), size)]


def param_surface_queries(domain):
    """Compress ~13k param-shaped dorks into a few queries on the parameter names they share."""
    stats = json.loads((DATA_DIR / "stats.json").read_text(encoding="utf-8"))
    why = {"file-inclusion": "Parâmetros que recebem caminho ou arquivo (revisar inclusão de arquivo)",
           "open-redirect": "Parâmetros que recebem URL (revisar redirecionamento aberto e SSRF)",
           "object-id": "Parâmetros de identificador (revisar IDOR e SQLi em teste autorizado)"}
    rows = []
    for role, params in sorted(stats["param_roles"].items()):
        for chunk in _chunks(params[:24], 8):
            terms = " OR ".join(f"inurl:{p}=" for p in chunk)
            rows.append({"q": f"site:{domain} ({terms})", "sev": "info", "why": why[role],
                         "fp": "Superfície a inventariar; não é vulnerabilidade", "pack": "param-surface"})
    return rows


def expand_pack(name, pack, values):
    rows, skipped = [], 0
    for item in pack["queries"]:
        needed = set(PLACEHOLDER.findall(item["q"]))
        if any(not values.get(key) for key in needed):
            skipped += 1
            continue
        combos = [{}]
        for key in sorted(needed):
            combos = [{**combo, key: value} for combo in combos for value in values[key]]
        for combo in combos:
            query = PLACEHOLDER.sub(lambda m: combo[m.group(1)], item["q"])
            rows.append({"q": query, "sev": item["sev"], "why": item["why"], "fp": item.get("fp", ""), "pack": name})
    return rows, skipped


def build_plan(args):
    if not args.scope_note or len(args.scope_note.strip()) < 10:
        raise ScopeError("--scope-note é obrigatório: registre a base da autorização (ativo próprio, ticket, caso).")
    domains = [validate_domain(d) for d in args.domain or []]
    values = {
        "domain": domains,
        "brand": [validate_term(b, "brand") for b in args.brand or []],
        "ioc": [validate_term(i, "ioc") for i in args.ioc or []],
        "actor": [validate_term(a, "actor") for a in args.actor or []],
        "malware": [validate_term(m, "malware") for m in args.malware or []],
        "since": [args.since] if args.since else [(dt.date.today() - dt.timedelta(days=365)).isoformat()],
    }
    if not any(values[k] for k in ("domain", "brand", "ioc", "actor", "malware")):
        raise ScopeError("Informe ao menos uma âncora: --domain, --brand, --ioc, --actor ou --malware.")
    packs = load_packs()
    if args.packs:
        selected = args.packs.split(",")
    else:
        selected = {"audit": DEFAULT_AUDIT_PACKS, "hunt": DEFAULT_HUNT_PACKS}[args.mode]
        if values["ioc"]:
            selected = selected + ["ioc-pivot"]
        if values["actor"] or values["malware"]:
            selected = selected + ["actor-reporting", "adversary-opendir"]
    unknown = [p for p in selected if p not in packs and p != "param-surface"]
    if unknown:
        raise ScopeError(f"Pacote desconhecido: {', '.join(unknown)}. Veja `dorkctl.py packs`.")

    rows, skipped = [], 0
    for name in selected:
        if name == "param-surface":
            continue
        new, miss = expand_pack(name, packs[name], values)
        rows += new
        skipped += miss
    if "param-surface" in selected or args.param_surface:
        for domain in domains:
            rows += param_surface_queries(domain)
    if args.catalog_cats:
        if not domains:
            raise ScopeError("Dorks do catálogo exigem --domain: nunca rodam sem site: autorizado.")
        catalog = load_catalog()
        for category in args.catalog_cats.split(","):
            top = [e for e in catalog if e["cat"] == category and not e["broken"]]
            if not top:
                raise ScopeError(f"Categoria desconhecida ou vazia: {category}")
            top = sorted(top, key=lambda e: (-e["score"], e["q"].lower()))[:args.catalog_per_cat]
            for entry in top:
                for domain in domains:
                    rows.append({"q": anchor_to_site(entry["q"], domain), "sev": CATALOG_SEVERITY.get(category, "info"),
                                 "why": f"Catálogo Dorks/{category}", "fp": "Revisar: dork herdado de lista pública",
                                 "pack": f"catalog:{category}"})

    seen, unique, rejected = set(), [], []
    for row in sorted(rows, key=lambda r: -SEVERITIES[r["sev"]]):
        key = row["q"].lower()
        if key in seen:
            continue
        seen.add(key)
        findings = lint(row["q"])
        if any(level == "error" for level, _, _ in findings):
            rejected.append({"q": row["q"], "findings": findings})
            continue
        row["lint"] = [code for _, code, _ in findings]
        unique.append(row)
    truncated = max(0, len(unique) - args.max)
    unique = unique[:args.max]
    for index, row in enumerate(unique, 1):
        row["id"] = f"Q{index:03d}"
        row["url"] = google_url(row["q"])
    return {
        "case": args.case, "mode": args.mode, "created": now_utc(), "scope_note": args.scope_note.strip(),
        "anchors": {k: v for k, v in values.items() if v and k != "since"}, "since": values["since"][0],
        "packs": selected, "skipped_missing_anchor": skipped, "truncated_by_max": truncated,
        "rejected_by_lint": rejected, "queries": unique,
    }


def case_dir(args):
    if not re.fullmatch(r"[\w.-]+", args.case):
        raise ScopeError("--case aceita apenas letras, números, ponto, hífen e sublinhado")
    path = Path(args.out) if args.out else DEFAULT_CASES / args.case
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def write_private(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)


def append_private(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as handle:
        handle.write(text)


def md_cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def plan_markdown(plan):
    lines = [f"# Plano de dorking: {plan['case']}", "",
             f"- Modo: {plan['mode']}", f"- Criado (UTC): {plan['created']}",
             f"- Base de autorização: {plan['scope_note']}", f"- Âncoras: `{json.dumps(plan['anchors'], ensure_ascii=False)}`",
             f"- Consultas: {len(plan['queries'])} (cortadas por --max: {plan['truncated_by_max']}; "
             f"sem âncora: {plan['skipped_missing_anchor']}; rejeitadas no lint: {len(plan['rejected_by_lint'])})", "",
             "| ID | Sev. | Pacote | Consulta | Objetivo | Falso positivo comum |", "|---|---|---|---|---|---|"]
    for row in plan["queries"]:
        lines.append(f"| [{row['id']}]({row['url']}) | {row['sev']} | {row['pack']} | `{md_cell(row['q'])}` | {md_cell(row['why'])} | {md_cell(row['fp'])} |")
    return "\n".join(lines) + "\n"


def redact(text):
    out = text or ""
    for pattern, replacement in REDACTIONS:
        out = pattern.sub(replacement, out)
    return out


def call_backend(name, query, num, key):
    backend = BACKENDS[name]
    if name == "serper":
        request = urllib.request.Request(backend["url"], data=json.dumps({"q": query, "num": num}).encode(),
                                         headers={"X-API-KEY": key, "Content-Type": "application/json"}, method="POST")
    else:
        params = urllib.parse.urlencode({"engine": "google", "q": query, "num": num, "api_key": key})
        request = urllib.request.Request(f"{backend['url']}?{params}")
    with urllib.request.urlopen(request, timeout=45) as response:
        return response.read()


def parse_results(name, raw):
    data = json.loads(raw)
    error = data.get("error")
    if error and "hasn't returned any results" not in str(error):
        raise RuntimeError(f"erro do backend: {error}")
    return [{"rank": i, "url": item.get("link", ""), "title": item.get("title", ""), "snippet": item.get("snippet", "")}
            for i, item in enumerate(data.get(BACKENDS[name]["results"]) or [], 1) if item.get("link")]


def ledger_lib():
    """cti.ledger e cti.vistas do harness (ADR 0008), ou None fora do repositório."""
    root = Path(__file__).resolve().parents[4] / "scripts"
    if str(root) not in sys.path and (root / "cti" / "ledger.py").exists():
        sys.path.insert(0, str(root))
    try:
        from cti import ledger, vistas
    except ImportError:
        return None
    return ledger, vistas


def evidence_row(case, qid, backend, query, count, digest, artifact):
    lib = ledger_lib() if (case / "ledger.jsonl").exists() else None
    if lib:  # caso com ledger: a evidência vai pelo ledger e evidence-log.md vira vista gerada
        ledger, vistas = lib
        ledger.Ledger(case).acrescentar(
            "evidencia", {"fonte": f"google/{backend}", "consulta": query, "coletado_em": now_utc(),
                          "raw_sha256": digest, "raw_ref": artifact, "resumo": f"{qid}: {count} resultados"},
            autor="ferramenta:dorkctl", por="ferramenta")
        vistas.render(case)
        return
    log = case / "evidence-log.md"
    if not log.exists():
        write_private(log, "| ID | Timestamp (UTC) | Fonte | Consulta | Resumo | SHA-256 | Artefato |\n|---|---|---|---|---|---|---|\n")
    used = sum(1 for line in log.read_text(encoding="utf-8").splitlines() if line.startswith("| E-"))
    append_private(log, f"| E-{used + 1:04d} | {now_utc()} | {backend} | `{md_cell(query)}` | {qid}: {count} resultados | `{digest}` | `{artifact}` |\n")


def append_results(case, qid, query, backend, results):
    for item in results:
        row = {"qid": qid, "q": query, "backend": backend, "ts": now_utc(), "rank": item["rank"], "url": item["url"],
               "title": redact(item["title"]), "snippet": redact(item.get("snippet", ""))}
        append_private(case / "results.jsonl", json.dumps(row, ensure_ascii=False) + "\n")


def done_qids(case):
    state = case / "completed.txt"
    return set(state.read_text(encoding="utf-8").split()) if state.exists() else set()


def drop_intext(query):
    """Serper free accounts reject intext:. Weaker, but keeps the term in the query."""
    masked = mask_quotes(query)
    spans = [m.span() for m in re.finditer(r"(?<![\w-])(all)?intext:", masked, re.I)]
    for start, end in reversed(spans):
        query = query[:start] + query[end:]
    return query


def http_error_detail(exc, key):
    try:
        body = exc.read(300).decode("utf-8", errors="replace")
    except OSError:
        body = ""
    exc.close()
    return f"HTTP {exc.code} {body}".strip().replace(key, "[KEY]")


def run_plan(case, backend, max_queries, delay, num, min_severity, strip_intext=False):
    plan = json.loads((case / "plan.json").read_text(encoding="utf-8"))
    key = os.environ.get(BACKENDS[backend]["env"], "")
    if not key:
        raise ScopeError(f"Falta {BACKENDS[backend]['env']} no ambiente. Sem chave, use as URLs de plan.md e `ingest`.")
    floor = SEVERITIES[min_severity]
    done = done_qids(case)
    todo = [q for q in plan["queries"] if q["id"] not in done and SEVERITIES[q["sev"]] >= floor][:max_queries]
    raw_dir = case / "raw"
    raw_dir.mkdir(exist_ok=True)
    os.chmod(raw_dir, 0o700)
    summary = {"executed": 0, "results": 0, "failed": [], "zero_results_inconclusive": [], "stopped": None, "remaining": 0}
    for position, query in enumerate(todo):
        if position:
            time.sleep(delay)
        executed = drop_intext(query["q"]) if strip_intext else query["q"]
        try:
            raw = call_backend(backend, executed, num, key)
            results = parse_results(backend, raw)
            for _ in range(ZERO_RETRIES):  # the same query was seen returning 10 and then 0
                if results:
                    break
                time.sleep(delay)
                raw = call_backend(backend, executed, num, key)
                results = parse_results(backend, raw)
        except urllib.error.HTTPError as exc:
            summary["failed"].append({"id": query["id"], "error": http_error_detail(exc, key)})
            recent = [item["error"] for item in summary["failed"][-REPEAT_STOP:]]
            if len(recent) == REPEAT_STOP and len(set(recent)) == 1 and summary["executed"] == 0:
                summary["stopped"] = f"{REPEAT_STOP} erros idênticos sem nenhum sucesso: provável problema de parâmetro ou de conta"
                break
            if exc.code in FATAL_STATUS:
                summary["stopped"] = f"HTTP {exc.code}: execução interrompida"
                break
            continue
        except (urllib.error.URLError, TimeoutError, ValueError, RuntimeError) as exc:
            summary["failed"].append({"id": query["id"], "error": str(exc).replace(key, "[KEY]")})
            continue
        clean = raw.replace(key.encode(), b"[KEY]")
        artifact = raw_dir / f"{query['id']}.json"
        fd = os.open(artifact, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(clean)
        evidence_row(case, query["id"], backend, executed, len(results), hashlib.sha256(clean).hexdigest(), f"raw/{query['id']}.json")
        append_results(case, query["id"], executed, backend, results)
        if not results:
            summary["zero_results_inconclusive"].append(query["id"])
        append_private(case / "completed.txt", query["id"] + "\n")
        summary["executed"] += 1
        summary["results"] += len(results)
    done = done_qids(case)
    summary["remaining"] = sum(1 for q in plan["queries"] if q["id"] not in done)
    return summary


def ingest_manual(case, qid, source):
    plan = json.loads((case / "plan.json").read_text(encoding="utf-8"))
    query = next((q for q in plan["queries"] if q["id"] == qid), None)
    if query is None:
        raise ScopeError(f"{qid} não existe em plan.json")
    text = Path(source).read_text(encoding="utf-8")
    results = []
    for line in text.splitlines():
        parts = line.strip().split("\t")
        if parts[0].startswith(("http://", "https://")):
            results.append({"rank": len(results) + 1, "url": parts[0], "title": parts[1] if len(parts) > 1 else "",
                            "snippet": parts[2] if len(parts) > 2 else ""})
    digest = hashlib.sha256(text.encode()).hexdigest()
    evidence_row(case, qid, "manual", query["q"], len(results), digest, str(source))
    append_results(case, qid, query["q"], "manual", results)
    append_private(case / "completed.txt", qid + "\n")
    return len(results)


def in_scope(host, domains):
    return any(host == d or host.endswith("." + d) for d in domains)


def triage_case(case):
    plan = json.loads((case / "plan.json").read_text(encoding="utf-8"))
    domains = plan["anchors"].get("domain", [])
    severity = {q["id"]: q["sev"] for q in plan["queries"]}
    results_path = case / "results.jsonl"
    if not results_path.exists():
        raise ScopeError("Sem results.jsonl. Execute `run` ou `ingest` antes.")
    merged = {}
    with results_path.open(encoding="utf-8") as handle:
        for line in handle:
            row = json.loads(line)
            parts = urllib.parse.urlsplit(row["url"])
            key = f"{parts.netloc.lower()}{parts.path.rstrip('/')}?{parts.query}"
            hit = merged.setdefault(key, {"url": row["url"], "host": parts.hostname or "", "path": parts.path,
                                          "qids": [], "title": row["title"], "snippet": row["snippet"]})
            if row["qid"] not in hit["qids"]:
                hit["qids"].append(row["qid"])
    rows = []
    for hit in merged.values():
        best = max(SEVERITIES.get(severity.get(q, "info"), 0) for q in hit["qids"])
        value = best * 20 + min(len(hit["qids"]) - 1, 3) * 5
        reasons = []
        if RISKY_EXT.search(hit["path"].rstrip("/")):
            value += 20
            reasons.append("extensão sensível")
        if "index of" in hit["title"].lower():
            value += 10
            reasons.append("listagem de diretório")
        scope = "in-scope" if in_scope(hit["host"], domains) else ("third-party" if domains else "external")
        if NOISE_HOST.search(hit["host"]):
            value -= 40
            reasons.append("fonte educacional ou de discussão")
        noisy = bool(NOISE_HOST.search(hit["host"]))
        hit.update(score=max(0, value), scope=scope, reasons=reasons, status="likely-noise" if noisy else "needs-review")
        rows.append(hit)
    rows.sort(key=lambda r: (-r["score"], r["url"]))
    write_private(case / "triage.jsonl", "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows))
    lines = [f"# Triagem: {plan['case']}", "", f"{len(rows)} URLs únicas. Tudo aqui é candidato até validação humana.", "",
             "| Score | Status | Escopo | URL | Consultas | Motivos | Título |", "|---|---|---|---|---|---|---|"]
    for row in rows:
        lines.append(f"| {row['score']} | {row['status']} | {row['scope']} | {md_cell(row['url'])} | {','.join(row['qids'])} | {md_cell('; '.join(row['reasons']))} | {md_cell(row['title'][:80])} |")
    write_private(case / "triage.md", "\n".join(lines) + "\n")
    return {"unique_urls": len(rows), "needs_review": sum(r["status"] == "needs-review" for r in rows),
            "in_scope": sum(r["scope"] == "in-scope" for r in rows), "report": str(case / "triage.md")}


def cmd_stats(_args):
    print((DATA_DIR / "stats.json").read_text(encoding="utf-8"))


def cmd_search(args):
    rx = re.compile(args.text, re.I) if args.text else None
    hits = [e for e in load_catalog() if (args.include_broken or not e["broken"]) and e["score"] >= args.min_score
            and (not args.cat or e["cat"] == args.cat) and (not rx or rx.search(e["q"]))]
    hits.sort(key=lambda e: (-e["score"], e["q"].lower()))
    print(f"# {len(hits)} correspondências; mostrando {min(args.limit, len(hits))}. Para usar, passe por `plan` com --domain.", file=sys.stderr)
    for entry in hits[:args.limit]:
        print(json.dumps(entry, ensure_ascii=False) if args.json else f"{entry['score']:>3} {entry['cat']:<22} {entry['q']}")


def cmd_packs(args):
    for name, pack in load_packs().items():
        if args.name and name != args.name:
            continue
        needed = sorted({key for item in pack["queries"] for key in PLACEHOLDER.findall(item["q"])})
        print(f"{name} [{pack['mode']}] {len(pack['queries'])} consultas; âncoras: {', '.join(needed)}\n  {pack['description']}")
        if args.name:
            for item in pack["queries"]:
                print(f"  - ({item['sev']}) {item['q']}\n      objetivo: {item['why']}\n      FP: {item.get('fp', '')}")
    if not args.name:
        print("param-surface [audit] gerado de Dorks/; âncoras: domain\n  Nomes de parâmetro mais comuns, agrupados por função.")


def cmd_lint(args):
    query = autofix(args.query) if args.fix else args.query
    findings = lint(query)
    print(json.dumps({"query": query, "findings": [dict(zip(("level", "code", "message"), f)) for f in findings],
                      "url": google_url(query)}, ensure_ascii=False, indent=1))
    return 1 if any(level == "error" for level, _, _ in findings) else 0


def cmd_url(args):
    print(google_url(args.query))


def cmd_calibrate(_args):
    print("Rode no navegador e compare. Registre a data; o comportamento do Google muda sem aviso.\n")
    for name, query, expected in CALIBRATION:
        print(f"{name}\n  consulta: {query}\n  esperado: {expected}\n  {google_url(query)}\n")


def cmd_plan(args):
    plan = build_plan(args)
    case = case_dir(args)
    write_private(case / "plan.json", json.dumps(plan, ensure_ascii=False, indent=1) + "\n")
    write_private(case / "plan.md", plan_markdown(plan))
    print(json.dumps({"case_dir": str(case), "queries": len(plan["queries"]), "truncated_by_max": plan["truncated_by_max"],
                      "skipped_missing_anchor": plan["skipped_missing_anchor"], "rejected_by_lint": len(plan["rejected_by_lint"]),
                      "packs": plan["packs"]}, ensure_ascii=False, indent=1))


def cmd_run(args):
    summary = run_plan(Path(args.case_dir), args.backend, args.max_queries, args.delay, args.num, args.min_severity, args.drop_intext)
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    return 1 if summary["failed"] or summary["stopped"] else 0


def cmd_ingest(args):
    print(json.dumps({"ingested": ingest_manual(Path(args.case_dir), args.qid, args.file)}))


def cmd_triage(args):
    print(json.dumps(triage_case(Path(args.case_dir)), ensure_ascii=False, indent=1))


def parser():
    root = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = root.add_subparsers(dest="command", required=True)
    sub.add_parser("stats", help="Contagens do catálogo").set_defaults(func=cmd_stats)
    p = sub.add_parser("search", help="Busca no catálogo")
    p.add_argument("--text"), p.add_argument("--cat"), p.add_argument("--min-score", type=int, default=1)
    p.add_argument("--limit", type=int, default=20), p.add_argument("--json", action="store_true")
    p.add_argument("--include-broken", action="store_true"), p.set_defaults(func=cmd_search)
    p = sub.add_parser("packs", help="Lista pacotes curados")
    p.add_argument("--name"), p.set_defaults(func=cmd_packs)
    p = sub.add_parser("lint", help="Valida uma consulta")
    p.add_argument("query"), p.add_argument("--fix", action="store_true"), p.set_defaults(func=cmd_lint)
    p = sub.add_parser("url", help="Gera a URL do Google")
    p.add_argument("query"), p.set_defaults(func=cmd_url)
    sub.add_parser("calibrate", help="Consultas de controle dos operadores").set_defaults(func=cmd_calibrate)
    p = sub.add_parser("plan", help="Monta uma campanha com escopo")
    p.add_argument("--case", required=True), p.add_argument("--mode", choices=("audit", "hunt"), required=True)
    p.add_argument("--scope-note", required=True, help="Base da autorização: ativo próprio, ticket ou caso")
    for flag in ("domain", "brand", "ioc", "actor", "malware"):
        p.add_argument(f"--{flag}", action="append")
    p.add_argument("--since", help="AAAA-MM-DD para consultas after: (padrão: 365 dias atrás)")
    p.add_argument("--packs", help="Lista separada por vírgula; padrão depende do modo")
    p.add_argument("--param-surface", action="store_true", help="Inclui consultas de parâmetros (exige --domain)")
    p.add_argument("--catalog-cats", help="Categorias do catálogo a incluir, sempre com site: autorizado")
    p.add_argument("--catalog-per-cat", type=int, default=5), p.add_argument("--max", type=int, default=60)
    p.add_argument("--out"), p.set_defaults(func=cmd_plan)
    p = sub.add_parser("run", help="Executa o plano em um backend SERP")
    p.add_argument("case_dir"), p.add_argument("--backend", choices=sorted(BACKENDS), default="serper")
    p.add_argument("--max-queries", type=int, default=25), p.add_argument("--delay", type=float, default=1.5)
    p.add_argument("--num", type=int, default=10)
    p.add_argument("--drop-intext", action="store_true", help="Remove intext: antes de enviar; a consulta executada vai para a evidência")
    p.add_argument("--min-severity", choices=sorted(SEVERITIES), default="info"), p.set_defaults(func=cmd_run)
    p = sub.add_parser("ingest", help="Importa URLs de busca manual (url<TAB>título<TAB>trecho)")
    p.add_argument("case_dir"), p.add_argument("qid"), p.add_argument("file"), p.set_defaults(func=cmd_ingest)
    p = sub.add_parser("triage", help="Deduplica, pontua e separa escopo")
    p.add_argument("case_dir"), p.set_defaults(func=cmd_triage)
    return root


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        return args.func(args) or 0
    except ScopeError as exc:
        print(f"recusado: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
