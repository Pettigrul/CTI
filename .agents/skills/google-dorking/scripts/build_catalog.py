#!/usr/bin/env python3
"""Compile the raw knowledge/dorks-corpus/ lists into a clean, classified, scored catalog.

Usage: build_catalog.py [--src knowledge/dorks-corpus] [--out <skill>/data]
Output: catalog.jsonl (one dork per line) and stats.json (counts, top URL params).
Deterministic: same input gives byte-identical output. Standard library only.
"""
import argparse
import collections
import json
import re
from pathlib import Path

SOURCES = ("list.md", "list2.md", "list3.md", "cheatsheet.md")
TRANSLATE = str.maketrans({
    "“": '"', "”": '"', "„": '"', "″": '"', "‘": "'", "’": "'",
    "–": "-", "—": "-", " ": " ",
})
OPERATOR = (r"allintitle|allinurl|allintext|allinanchor|intitle|inurl|intext|"
            r"inanchor|site|filetype|ext|cache|link|related|info|numrange|daterange")
OP_RE = re.compile(rf"(?<![\w-])-?({OPERATOR}):", re.I)
TYPO_OP = re.compile(r"(?<![\w-])(inurl|intitle|intext)(?=[A-Za-z])(?!s\b)", re.I)
MOJIBAKE = re.compile(r"ãƒ|â©|â€|Â©|Ã.|…\.")
BANNER = re.compile(
    r"^(#+|-{3,}|\*\*|💡|A collection of|Hi there|Get the full|.*[▄▀█▌]|"
    r"##? ?[\d,]+ Dorks|Google Dork List)", re.I)
PREFIX = re.compile(r"^(\d+\.\s*)?((keyword|key word)\s*:\s*|google\s*=\s*)?", re.I)
SHELL_NAMES = r"c99|r57|wso\s?\d|b374k|webshell|web shell|cgi-telnet|phpshell|php shell|filesman"

# Order matters: the first match is the primary category; all matches become tags.
CATEGORIES = [
    ("compromise-indicators", rf"{SHELL_NAMES}|hacked by|defaced|backdoor|botnet|phish"),
    ("secrets-credentials", r"passw|pwd\b|passwd|shadow|credential|secret|api[_-]?key|apikey|private key|"
                            r"id_rsa|id_dsa|\.pem\b|\.ppk\b|authorized_keys|htpasswd|access[_-]?token|"
                            r"aws_access|client_secret|wallet\.dat|\.pgpass|\.netrc|\.npmrc"),
    ("database-dumps", r"\.sql\b|(?<![a-z])(filetype|ext):\"?sql\b|mysql.?dump|dumping data|insert into|identified by|"
                       r"\.mdb\b|(?<![a-z])(filetype|ext):\"?mdb\b|\.sqlite|\.db\b|phpmyadmin|adminer"),
    ("devops-cloud", r"s3\.amazonaws|blob\.core|storage\.googleapis|jenkins|gitlab|kubernetes|kubeconfig|docker|"
                     r"grafana|kibana|elasticsearch|prometheus|swagger|openapi|\.git\b|\.svn\b|\.env\b|"
                     r"terraform|\.tfstate|travis|circleci|sonarqube|nexus|rabbitmq|\bredis\b|\bsolr\b|\bconsul\b"),
    ("iot-ot-camera", r"camera|webcam|axis|yawcam|webcamxp|view/index\.shtml|liveapplet|dvr\b|nvr\b|printer|"
                      r"scada|hmi\b|\bplc\b|modbus|dump1090|hp laserjet|ups status|thermostat"),
    ("network-devices", r"\brouter\b|cisco|mikrotik|fortinet|sonicwall|pfsense|juniper|netgear|vpn|openvpn|"
                        r"firewall|cyclades|snmp|switch status|smb\.conf|nagios|cacti|zabbix"),
    ("config-files", r"\.conf\b|\.config\b|\.ini\b|\.cfg\b|\.yml\b|\.yaml\b|web\.config|web\.xml|config\.php|"
                     r"wp-config|\.htaccess|(?<![a-z])(filetype|ext):\"?(conf|ini|cfg|config|yml|yaml|inc|reg)\b"),
    ("backup-files", r"\.bak\b|\.old\b|\.backup|\.swp\b|\.tar\b|\.tgz\b|backup|(?<![a-z])(filetype|ext):\"?(bak|old|zip|rar|tgz)\b"),
    ("logs", r"\.log\b|(?<![a-z])(filetype|ext):\"?log\b|access_log|error_log|log files?|server-status|server-info|"
             r"\bcalamaris\b|awstats|webalizer"),
    ("error-disclosure", r"phpinfo|php version|stack trace|exception|warning:|fatal error|syntax error|"
                         r"incorrect syntax|sql server driver|ora-\d+|access denied for user|debug|"
                         r"failed to open stream|on line"),
    ("directory-listing", r"index of|parent directory|_vti_|directory listing"),
    ("sensitive-documents", r"confidential|internal use|not for distribution|restricted|sensitive|salary|"
                            r"budget|(?<![a-z])(filetype|ext):\"?(doc|docx|xls|xlsx|ppt|pptx|pdf|csv)\b"),
    ("pii", r"\bssn\b|social security|\bcpf\b|passport|curriculum|resume|cvv|credit card|cardholder"),
    ("admin-login", r"admin|login|logon|signin|sign in|cpanel|webmail|owa\b|portal|manager|dashboard"),
    ("cms-fingerprint", r"powered by|copyright|all rights reserved|created by|wordpress|wp-content|joomla|drupal|"
                        r"phpbb|vbulletin|version \d"),
]
COMPILED = [(name, re.compile(rx, re.I)) for name, rx in CATEGORIES]
PARAM_SHAPE = re.compile(r"[\w/.-]*\.(php\d?|asp|aspx|cfm|jsp|pl|cgi|html?)\?([\w\[\]-]+)=", re.I)
BARE_PARAM = re.compile(r"\?([\w\[\]-]+)=")
MODERN = re.compile(r"s3\.amazonaws|jenkins|gitlab|kubernetes|grafana|kibana|swagger|\.env\b|docker|"
                    r"\.git\b|terraform|wp-config|api[_-]?key|id_rsa|phpinfo", re.I)
VERSIONED = re.compile(r"\b(v(er(sion)?)?\.?\s?)?\d+\.\d+(\.\d+)?\b", re.I)
OLD_YEAR = re.compile(r"\b(199\d|200\d|201[0-5])\b")
VALUABLE = {"secrets-credentials", "database-dumps", "devops-cloud", "config-files", "backup-files"}
PARAM_ROLES = {
    "file-inclusion": re.compile(r"^(file|path|page|inc|include|dir|doc|document|folder|template|tpl|load|"
                                 r"view|show|site|lang|module|mod|content|cont|base_path|root_path)", re.I),
    "open-redirect": re.compile(r"^(url|uri|redirect|redir|next|return|returnurl|goto|dest|destination|target|link)$", re.I),
    "object-id": re.compile(r"(^id$|id$|^cat|^item|^prod|^num$|^pid|^uid|^article|^news|^story)", re.I),
}


def normalize(line):
    s = line.translate(TRANSLATE).replace('\\"', '"').replace("\\_", "_").replace("\\*", "*").strip()
    s = PREFIX.sub("", s).strip()
    s = re.sub(rf"\b({OPERATOR})\s+:\s*", r"\1:", s, flags=re.I)  # "filetype :mail" -> "filetype:mail"
    s = re.sub(rf"\b({OPERATOR}):\s+(?=\S)", r"\1:", s, flags=re.I)  # "intitle: x" -> "intitle:x"
    s = re.sub(r"\s[&+]\s", " ", s)  # "&" and standalone "+" do nothing in Google
    s = re.sub(r"(^|\s)\+(?=[\w\"])", r"\1", s)  # the "+" operator was retired in 2011
    return re.sub(r"\s+", " ", s)


def is_noise(s):
    if len(s) < 4 or BANNER.match(s):
        return True
    if s.startswith(("* ", "{%", "[", "http://", "https://")) and not OP_RE.search(s):
        return True
    words = s.split()
    has_shape = any(c in s for c in '"/?=.:')
    return not has_shape and len(words) > 3  # prose, not a query


def is_broken(s):
    return (s.count('"') % 2 == 1 or bool(MOJIBAKE.search(s)) or s.count("(") != s.count(")")
            or bool(TYPO_OP.search(s)) or ".." in re.sub(r"\d\.\.\$?\d", "", s).split("site:")[-1][:40] and "site:" in s
            or len(s.split()) > 32)


def positive(s):
    """Drop negated terms so `-gitlab` or `-filetype:pdf` cannot drive classification."""
    return re.sub(r'(^|\s)-("[^"]*"|\S+)', " ", s)


def classify(s):
    pos = positive(s)
    tags = [name for name, rx in COMPILED if rx.search(pos)]
    is_param = bool(PARAM_SHAPE.search(pos) or BARE_PARAM.search(pos))
    if is_param and (not tags or tags[0] in {"cms-fingerprint", "admin-login"} or not OP_RE.search(pos)):
        tags.insert(0, "injection-params")
    return tags or ["other"]


def score(s, tags, broken):
    if broken:
        return 0
    ops = {m.group(1).lower() for m in OP_RE.finditer(s)}
    value = 40 + min(len(ops), 3) * 8
    value += 12 if '"' in s else 0
    value += 15 if MODERN.search(s) else 0
    value += 12 if tags[0] in VALUABLE else 0
    value -= 15 if VERSIONED.search(s) else 0
    value -= 15 if OLD_YEAR.search(s) else 0
    value -= 15 if not ops and '"' not in s else 0
    value -= 10 if tags[0] == "injection-params" else 0
    value -= 10 if len(s) < 12 else 0
    return max(1, min(100, value))


def read_lines(path):
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.name != "cheatsheet.md":
        yield from text.splitlines()
        return
    for line in text.splitlines():  # the cheatsheet only holds dorks inside inline code
        if line.lstrip().startswith(("* `", "- `")):
            yield from re.findall(r"`([^`]+)`", line)


def build(src):
    entries = {}
    dropped = collections.Counter()
    raw_total = 0
    for name in SOURCES:
        path = src / name
        if not path.exists():
            continue
        for raw in read_lines(path):
            if not raw.strip():
                continue
            raw_total += 1
            s = normalize(raw)
            if is_noise(s):
                dropped["noise"] += 1
                continue
            key = s.lower()
            if key in entries:
                dropped["duplicate"] += 1
                if name not in entries[key]["sources"]:
                    entries[key]["sources"].append(name)
                continue
            broken = is_broken(s)
            tags = classify(s)
            entries[key] = {"q": s, "cat": tags[0], "tags": tags[1:], "score": score(s, tags, broken),
                            "broken": broken, "sources": [name]}
    return sorted(entries.values(), key=lambda e: (e["cat"], -e["score"], e["q"].lower())), dropped, raw_total


def param_stats(catalog):
    counts = collections.Counter()
    for entry in catalog:
        if entry["broken"]:
            continue
        for param in BARE_PARAM.findall(entry["q"]):
            counts[param.lower()] += 1
    roles = {}
    for role, rx in PARAM_ROLES.items():
        roles[role] = [p for p, _ in counts.most_common() if rx.search(p)][:40]
    return counts, roles


def main():
    root = Path(__file__).resolve().parents[4]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--src", type=Path, default=root / "knowledge" / "dorks-corpus")
    parser.add_argument("--out", type=Path, default=Path(__file__).resolve().parents[1] / "data")
    args = parser.parse_args()
    catalog, dropped, raw_total = build(args.src)
    args.out.mkdir(parents=True, exist_ok=True)
    with (args.out / "catalog.jsonl").open("w", encoding="utf-8") as handle:
        for entry in catalog:
            handle.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
    counts, roles = param_stats(catalog)
    stats = {
        "raw_lines": raw_total,
        "unique": len(catalog),
        "dropped": dict(sorted(dropped.items())),
        "broken": sum(e["broken"] for e in catalog),
        "by_category": dict(collections.Counter(e["cat"] for e in catalog).most_common()),
        "top_params": dict(counts.most_common(60)),
        "param_roles": roles,
    }
    (args.out / "stats.json").write_text(json.dumps(stats, indent=1, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({k: stats[k] for k in ("raw_lines", "unique", "dropped", "broken", "by_category")}, indent=1))


if __name__ == "__main__":
    main()
