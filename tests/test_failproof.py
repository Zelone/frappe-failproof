"""Tests for frappe-failproof. Run: python -m unittest discover -s tests -v   (standard library only)."""
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills" / "frappe-failproof"
DEMO = ROOT / "examples" / "demo-app"

spec = importlib.util.spec_from_file_location("failproof", SKILL / "failproof.py")
fp = importlib.util.module_from_spec(spec)
sys.modules["failproof"] = fp
spec.loader.exec_module(fp)


class TestParsing(unittest.TestCase):
    def test_python_314_except_without_parentheses(self):
        self.assertIsNotNone(fp.safe_parse("try:\n    pass\nexcept OSError, KeyError:\n    pass\n"))

    def test_pep695_generics_and_type_alias(self):
        src = "type Conf = dict[str, int]\n\ndef f[F: Callable[..., int]](h: F) -> F:\n    return h\n"
        self.assertIsNotNone(fp.safe_parse(src))

    def test_version_ok(self):
        self.assertTrue(fp.version_ok(">=16.0.0,<18.0.0", (16, 62, 0)))
        self.assertFalse(fp.version_ok(">=17.0.0-dev,<18.0.0", (16, 62, 0)))
        self.assertTrue(fp.version_ok(">=15.0.0,<=17.0.0-dev", (16, 62, 0)))
        self.assertIsNone(fp.version_ok(None))


class TestScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fp.TARGET_FRAPPE = (16, 62, 0)
        cls.app = fp.scan_app("demo-app", DEMO)

    def count(self, rule):
        return self.app["findings"].get(rule, {}).get("count", 0)

    def test_rules_fire_on_the_flawed_demo(self):
        for rule in ("R01", "R02", "R03", "R04", "R06", "R07", "R08", "R09", "R17", "R18", "R25", "D01", "D02", "D04", "H01", "H02", "H03"):
            self.assertGreaterEqual(self.count(rule), 1, rule)

    def test_document_hook_commit_is_resolved_through_hooks_py(self):
        sample = self.app["findings"]["R02"]["samples"][0]
        self.assertTrue(sample[0].endswith("events.py"))
        self.assertIn("on_task_update", sample[2])

    def test_v16_only_rules_are_skipped_for_older_targets(self):
        fp.TARGET_FRAPPE = (15, 50, 0)
        try:
            older = fp.scan_app("demo-app", DEMO)
        finally:
            fp.TARGET_FRAPPE = (16, 62, 0)
        self.assertEqual(older["findings"].get("R02", {}).get("count", 0), 0)
        self.assertGreaterEqual(older["findings"]["R03"]["count"], 1)

    def test_structure_checks(self):
        s = self.app["structure"]
        self.assertTrue(s["ST01"]["ok"])
        self.assertTrue(s["ST03"]["ok"])
        self.assertFalse(s["ST05"]["ok"])
        self.assertFalse(s["ST08"]["ok"])
        self.assertFalse(s["ST15"]["ok"])

    def test_inner_package_folder_is_still_analysed(self):
        inner = fp.scan_app("inner", DEMO / "demo_app")
        self.assertGreaterEqual(inner["stats"].get("hooks_files", 0), 1)
        self.assertGreaterEqual(inner["findings"].get("R02", {}).get("count", 0), 1)


class TestSetupChecks(unittest.TestCase):
    def test_compose_findings(self):
        rules = fp.load_json("rules.json")
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "compose.yaml"
            f.write_text("services:\n  db:\n    image: mariadb:11.8\n    environment:\n      MARIADB_ROOT_PASSWORD: admin\n"
                         "  web:\n    image: example/web:latest\n", encoding="utf-8")
            found = fp.scan_infra_file(f, "compose.yaml", rules)
        for rule in ("I01", "I02", "I03", "I04", "I05", "I06", "I07", "I08"):
            self.assertIn(rule, found, rule)
        self.assertNotIn("admin", json.dumps({k: [list(x) for x in v] for k, v in found.items()}))   # secret values are hidden

    def test_dockerfile_stage_names_are_not_images(self):
        rules = fp.load_json("rules.json")
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "Dockerfile"
            f.write_text("FROM python:3.14 AS builder\nRUN true\nFROM builder\n", encoding="utf-8")
            self.assertNotIn("I01", fp.scan_infra_file(f, "Dockerfile", rules))


class TestRegisterAndReports(unittest.TestCase):
    def test_data_is_consistent(self):
        reg = fp.load_json("register.json")
        ids = [f["id"] for f in reg["failure_points"]]
        self.assertEqual(len(ids), len(set(ids)))
        rules, standards = fp.load_json("rules.json"), fp.load_json("standards.json")["standards"]
        every_rule = {**rules["code_rules"], **rules["doctype_rules"], **rules["hook_rules"], **rules["infra_rules"]}
        for rid, info in every_rule.items():
            for fid in info["fp"]:
                self.assertIn(fid, ids, f"{rid} points at unknown failure point {fid}")
        for s in standards:
            for fid in s["fp"]:
                self.assertIn(fid, ids, f"{s['id']} points at unknown failure point {fid}")
            for c in [x.strip() for x in s["check"].split(",")]:
                self.assertTrue(c == "manual" or c in every_rule or c in fp.ST_TITLES, f"{s['id']} uses unknown check {c}")

    def test_update_writes_all_reports(self):
        with tempfile.TemporaryDirectory() as d:
            scan = Path(d) / "findings.json"
            app = fp.scan_app("demo-app", DEMO)
            scan.write_text(json.dumps({"date": "2026-01-01", "seconds": 0, "target_frappe": "16.62.0", "apps": [app], "collisions": {}}), encoding="utf-8")
            out_dir = Path(d) / "out"
            fp.cmd_update(type("A", (), {"out_dir": str(out_dir), "scan": str(scan)})())
            names = {p.name for p in out_dir.iterdir()}
            self.assertEqual(names, {"failure-points-register.md", "failure-points.jsonld", "frappe-standards.md", "ecosystem-scan.md", "ecosystem-scan.json"})
            graph = json.loads((out_dir / "failure-points.jsonld").read_text(encoding="utf-8"))
            self.assertGreater(len(graph["@graph"]), 51)

    def test_new_setup_checklist_lists_standards_for_apps(self):
        md = fp.checklist_md("demo", "app", ["Application", "Database"], None)
        self.assertIn("## Frappe engineering standards", md)
        self.assertIn("| S11 |", md)


if __name__ == "__main__":
    unittest.main()
