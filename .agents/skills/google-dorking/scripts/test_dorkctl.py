#!/usr/bin/env python3
"""Tests for dorkctl. Run: python3 test_dorkctl.py (offline; uses a local stub SERP)."""
import argparse
import http.server
import json
import os
import re
import stat
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import build_catalog as bc  # noqa: E402
import dorkctl as d  # noqa: E402


def plan_args(**overrides):
    base = dict(case="t", mode="audit", scope_note="Ativo próprio, ticket CTI-1", domain=["empresa.com.br"], brand=["Empresa"],
                ioc=None, actor=None, malware=None, since="2026-01-01", packs=None, param_surface=False,
                catalog_cats=None, catalog_per_cat=3, max=500, out=None)
    base.update(overrides)
    return argparse.Namespace(**base)


class CatalogBuild(unittest.TestCase):
    def test_normalize_cleans_source_artifacts(self):
        self.assertEqual(bc.normalize("  intitle:“index of”  "), 'intitle:"index of"')
        self.assertEqual(bc.normalize('intitle:\\"x\\"'), 'intitle:"x"')
        self.assertEqual(bc.normalize("11. keyword : /phorum/login.php"), "/phorum/login.php")
        self.assertEqual(bc.normalize("allintitle: restricted filetype :mail"), "allintitle:restricted filetype:mail")
        self.assertEqual(bc.normalize("ext:php + inurl:x +windows"), "ext:php inurl:x windows")

    def test_classifier_regressions(self):
        self.assertNotEqual(bc.classify('filetype:xlsx intext:"confidential"')[0], "config-files")
        self.assertNotEqual(bc.classify('intitle:osCommerce intext:"redistributable under the GNU"')[0], "devops-cloud")
        self.assertNotEqual(bc.classify('inurl:"cmd=auth?" -github -gitlab')[0], "devops-cloud")
        self.assertEqual(bc.classify("about.php?cartID=")[0], "injection-params")
        self.assertEqual(bc.classify('filetype:env "DB_PASSWORD"')[0], "secrets-credentials")

    def test_broken_detection(self):
        for query in ['intitle:"unbalanced', "inurlUgallery x", "(a b", "x " * 40]:
            self.assertTrue(bc.is_broken(query), query)
        self.assertFalse(bc.is_broken('intitle:"index of" inurl:admin'))

    def test_catalog_on_disk_is_clean(self):
        catalog = d.load_catalog()
        queries = [e["q"].lower() for e in catalog]
        self.assertEqual(len(queries), len(set(queries)))
        self.assertGreater(len(catalog), 15000)
        self.assertFalse([q for q in queries if "▄" in q or "hackingpassion" in q])
        self.assertFalse([e for e in catalog if not e["broken"] and ("“" in e["q"] or "”" in e["q"])])

    def test_build_is_deterministic(self):
        src = Path(__file__).resolve().parents[4] / "Dorks"
        if src.exists():
            self.assertEqual(bc.build(src)[0], bc.build(src)[0])


class Lint(unittest.TestCase):
    def codes(self, query):
        return {code for _, code, _ in d.lint(query)}

    def test_errors(self):
        self.assertIn("smart-quotes", self.codes('intitle:“x”'))
        self.assertIn("unbalanced-quote", self.codes('"x'))
        self.assertIn("unbalanced-paren", self.codes("(a OR b"))
        self.assertIn("dead-operator", self.codes("cache:example.com"))
        self.assertIn("space-after-colon", self.codes("site: example.com"))
        self.assertIn("space-after-colon", self.codes("filetype : sql"))
        self.assertIn("too-long", self.codes("a " * 33))

    def test_warnings(self):
        self.assertIn("noop-symbol", self.codes("+foo site:a.com"))
        self.assertIn("lowercase-boolean", self.codes("site:a.com x or y"))
        self.assertIn("tld-wide", self.codes('site:gov "x"'))
        self.assertIn("unanchored", self.codes("foo bar"))

    def test_operators_inside_quotes_are_ignored(self):
        self.assertFalse(self.codes('site:a.com "cache: and link: text"'))

    def test_good_query_is_clean(self):
        self.assertEqual(self.codes('site:a.com (filetype:pdf OR filetype:docx) "uso interno"'), set())

    def test_autofix(self):
        self.assertEqual(d.autofix('site: a.com + intitle:“x”'), 'site:a.com intitle:"x"')


class Anchoring(unittest.TestCase):
    def test_replaces_foreign_site_and_keeps_filters(self):
        self.assertEqual(d.anchor_to_site('filetype:sql site:gov "insert into"', "a.com"), 'site:a.com filetype:sql "insert into"')

    def test_wrapped_path_site_becomes_inurl(self):
        self.assertEqual(d.anchor_to_site('site:*/phpinfo.php intitle:"phpinfo()"', "a.com"), 'site:a.com inurl:"phpinfo.php" intitle:"phpinfo()"')

    def test_bare_shape_becomes_inurl(self):
        self.assertEqual(d.anchor_to_site("about.php?cartID=", "a.com"), 'site:a.com inurl:"about.php?cartID="')

    def test_allin_is_expanded(self):
        self.assertEqual(d.anchor_to_site("allinurl:admin mdb", "a.com"), "site:a.com inurl:admin inurl:mdb")

    def test_ext_becomes_filetype(self):
        self.assertEqual(d.anchor_to_site('ext:sql -ext:txt "ext:x"', "a.com"), 'site:a.com filetype:sql -filetype:txt "ext:x"')

    def test_never_leaves_other_site(self):
        for entry in d.load_catalog()[::37]:
            if entry["broken"]:
                continue
            query = d.anchor_to_site(entry["q"], "a.com")
            masked = d.mask_quotes(query)
            self.assertTrue(query.startswith("site:a.com "), query)
            self.assertEqual(len(re.findall(r"(?<![\w-])site:", masked)), 1, query)


class Scope(unittest.TestCase):
    def test_mass_targets_refused(self):
        for value in ("gov", ".br", "com.br", "gov.br", "*.edu", "github.io", "amazonaws.com", "a b.com", "site:x.com"):
            with self.assertRaises(d.ScopeError, msg=value):
                d.validate_domain(value)

    def test_real_domain_accepted(self):
        self.assertEqual(d.validate_domain("Empresa.COM.br."), "empresa.com.br")

    def test_scope_note_required(self):
        with self.assertRaises(d.ScopeError):
            d.build_plan(plan_args(scope_note="x"))

    def test_anchor_required(self):
        with self.assertRaises(d.ScopeError):
            d.build_plan(plan_args(domain=None, brand=None))

    def test_catalog_requires_domain(self):
        with self.assertRaises(d.ScopeError):
            d.build_plan(plan_args(domain=None, packs="brand-impersonation", catalog_cats="iot-ot-camera"))

    def test_every_pack_query_is_anchored_and_valid(self):
        for name, pack in d.load_packs().items():
            for item in pack["queries"]:
                needed = set(d.PLACEHOLDER.findall(item["q"]))
                self.assertTrue(needed & {"domain", "brand", "ioc", "actor", "malware"}, f"{name}: {item['q']}")
                self.assertIn(item["sev"], d.SEVERITIES)
                self.assertTrue(item["why"] and item["fp"], item["q"])
                filled = d.PLACEHOLDER.sub("exemplo", item["q"]).replace("exemplo", "exemplo.com", 1)
                self.assertFalse([f for f in d.lint(filled) if f[0] == "error"], f"{name}: {item['q']}")


class Planning(unittest.TestCase):
    def test_all_catalog_rows_stay_in_scope(self):
        plan = d.build_plan(plan_args(packs="footprint", catalog_cats="iot-ot-camera,injection-params,secrets-credentials"))
        catalog_rows = [q for q in plan["queries"] if q["pack"].startswith("catalog:")]
        self.assertTrue(catalog_rows)
        for row in catalog_rows:
            self.assertTrue(row["q"].startswith("site:empresa.com.br "), row["q"])

    def test_sorted_by_severity_with_cap(self):
        plan = d.build_plan(plan_args(max=5))
        self.assertEqual(len(plan["queries"]), 5)
        self.assertGreater(plan["truncated_by_max"], 0)
        self.assertEqual(plan["queries"][0]["sev"], "critical")

    def test_missing_anchor_is_reported_not_dropped_silently(self):
        plan = d.build_plan(plan_args(brand=None, packs="third-party-exposure"))
        self.assertGreater(plan["skipped_missing_anchor"], 0)

    def test_param_surface_compacts_catalog(self):
        rows = d.param_surface_queries("a.com")
        self.assertLess(len(rows), 15)
        self.assertTrue(all(r["q"].startswith("site:a.com (") and not [f for f in d.lint(r["q"]) if f[0] == "error"] for r in rows))

    def test_hunt_adds_ioc_pack(self):
        plan = d.build_plan(plan_args(mode="hunt", ioc=["185.0.0.1"], brand=None))
        self.assertIn("ioc-pivot", plan["packs"])
        self.assertTrue(any('"185.0.0.1"' in q["q"] for q in plan["queries"]))


class Redaction(unittest.TestCase):
    def test_masks_secrets_and_pii(self):
        text = 'password=hunter2 DB_PASSWORD=s3nh4 x-api-key: k1 senha: "abc" AKIAABCDEFGHIJKLMNOP 123.456.789-09 4111 1111 1111 1111'
        out = d.redact(text)
        for leaked in ("hunter2", "s3nh4", "k1", '"abc"', "AKIAABCDEFGHIJKLMNOP", "123.456.789-09", "4111"):
            self.assertNotIn(leaked, out)

    def test_masks_private_key(self):
        self.assertEqual(d.redact("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"), "[PRIVATE-KEY]")


class Stub(http.server.BaseHTTPRequestHandler):
    statuses = []
    seen = []
    empty = 0

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Stub.seen.append((body["q"], self.headers.get("X-API-KEY")))
        status = Stub.statuses.pop(0) if Stub.statuses else 200
        self.send_response(status)
        self.end_headers()
        if status == 400:
            self.wfile.write(b'{"message":"Query pattern not allowed for free accounts.","statusCode":400}')
        elif Stub.empty:
            Stub.empty -= 1
            self.wfile.write(b'{"organic":[]}')
        elif status == 200:
            self.wfile.write(json.dumps({"organic": [
                {"link": "https://dev.empresa.com.br/.env", "title": "Index of /", "snippet": "DB_PASSWORD=supersecret"},
                {"link": "https://stackoverflow.com/q/1", "title": "How to", "snippet": "x"},
                {"title": "sem link"},
            ], "echo": "stub-key"}).encode())

    def log_message(self, *args):
        pass


class Execution(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Stub)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.original = d.BACKENDS["serper"]["url"]
        d.BACKENDS["serper"]["url"] = f"http://127.0.0.1:{cls.server.server_port}/search"

    @classmethod
    def tearDownClass(cls):
        d.BACKENDS["serper"]["url"] = cls.original
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        Stub.statuses, Stub.seen, Stub.empty = [], [], 0
        self.tmp = tempfile.TemporaryDirectory()
        self.case = Path(self.tmp.name)
        plan = d.build_plan(plan_args(packs="secrets"))
        (self.case / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
        os.environ["SERPER_API_KEY"] = "stub-key"

    def tearDown(self):
        os.environ.pop("SERPER_API_KEY", None)
        self.tmp.cleanup()

    def test_missing_key_refused(self):
        del os.environ["SERPER_API_KEY"]
        with self.assertRaises(d.ScopeError):
            d.run_plan(self.case, "serper", 2, 0, 10, "info")

    def test_run_evidence_redaction_resume(self):
        summary = d.run_plan(self.case, "serper", 2, 0, 10, "info")
        self.assertEqual((summary["executed"], summary["results"], summary["failed"]), (2, 4, []))
        results = (self.case / "results.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("supersecret", results)
        raw = (self.case / "raw" / "Q001.json").read_bytes()
        self.assertNotIn(b"stub-key", raw)
        self.assertTrue(stat.S_IMODE((self.case / "raw" / "Q001.json").stat().st_mode) == 0o600)
        log = (self.case / "evidence-log.md").read_text(encoding="utf-8")
        self.assertIn("| E-0002 |", log)
        d.run_plan(self.case, "serper", 2, 0, 10, "info")
        first_run_queries = [q for q, _ in Stub.seen[:2]]
        self.assertFalse(set(first_run_queries) & {q for q, _ in Stub.seen[2:]}, "resume re-ran queries")

    def test_rate_limit_stops_and_reports(self):
        Stub.statuses = [429]
        summary = d.run_plan(self.case, "serper", 5, 0, 10, "info")
        self.assertEqual(summary["executed"], 0)
        self.assertIn("429", summary["stopped"])
        self.assertEqual(len(Stub.seen), 1)
        self.assertFalse((self.case / "results.jsonl").exists())

    def test_backend_rejection_keeps_reason_and_continues(self):
        Stub.statuses = [400]
        summary = d.run_plan(self.case, "serper", 2, 0, 10, "info")
        self.assertIn("not allowed for free accounts", summary["failed"][0]["error"])
        self.assertEqual((summary["executed"], summary["stopped"]), (1, None))
        self.assertEqual(len(d.done_qids(self.case)), 1)

    def test_identical_failures_stop_the_run(self):
        Stub.statuses = [400] * 6
        summary = d.run_plan(self.case, "serper", 6, 0, 10, "info")
        self.assertEqual(len(Stub.seen), 3)
        self.assertIn("erros idênticos", summary["stopped"])

    def test_zero_results_retried_and_reported_inconclusive(self):
        Stub.empty = 3
        summary = d.run_plan(self.case, "serper", 1, 0, 10, "info")
        self.assertEqual(len(Stub.seen), 3)
        self.assertEqual(summary["zero_results_inconclusive"], ["Q001"])

    def test_zero_then_results_recovers(self):
        Stub.empty = 2
        summary = d.run_plan(self.case, "serper", 1, 0, 10, "info")
        self.assertEqual((summary["zero_results_inconclusive"], summary["results"]), ([], 2))

    def test_drop_intext_is_what_gets_sent_and_logged(self):
        plan = json.loads((self.case / "plan.json").read_text(encoding="utf-8"))
        plan["queries"][0]["q"] = 'site:a.com intext:"x y" "intext:literal"'
        (self.case / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
        d.run_plan(self.case, "serper", 1, 0, 10, "info", strip_intext=True)
        self.assertEqual(Stub.seen[0][0], 'site:a.com "x y" "intext:literal"')
        self.assertIn('site:a.com "x y"', (self.case / "evidence-log.md").read_text(encoding="utf-8"))

    def test_triage_scopes_and_ranks(self):
        d.run_plan(self.case, "serper", 2, 0, 10, "info")
        report = d.triage_case(self.case)
        self.assertEqual(report["unique_urls"], 2)
        rows = [json.loads(x) for x in (self.case / "triage.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertEqual(rows[0]["scope"], "in-scope")
        self.assertIn("extensão sensível", rows[0]["reasons"])
        self.assertEqual(rows[1]["status"], "likely-noise")

    def test_low_severity_hit_is_not_called_noise(self):
        plan = json.loads((self.case / "plan.json").read_text(encoding="utf-8"))
        for query in plan["queries"]:
            query["sev"] = "info"
        (self.case / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
        source = self.case / "urls.txt"
        source.write_text("https://hml.empresa.com.br/\tHomolog\n", encoding="utf-8")
        d.ingest_manual(self.case, "Q001", source)
        d.triage_case(self.case)
        row = json.loads((self.case / "triage.jsonl").read_text(encoding="utf-8").splitlines()[0])
        self.assertEqual((row["status"], row["scope"]), ("needs-review", "in-scope"))

    def test_manual_ingest(self):
        source = self.case / "urls.txt"
        source.write_text("https://a.empresa.com.br/x.sql\tTitulo\tpassword=abc\nlixo\n", encoding="utf-8")
        self.assertEqual(d.ingest_manual(self.case, "Q001", source), 1)
        self.assertNotIn("password=abc", (self.case / "results.jsonl").read_text(encoding="utf-8"))
        self.assertIn("manual", (self.case / "evidence-log.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
