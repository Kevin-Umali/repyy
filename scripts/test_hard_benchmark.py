import contextlib
import importlib.util
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("hard_benchmark", Path(__file__).with_name("hard_benchmark") / "run.py")
benchmark = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(benchmark)


class PinnedCheckoutTests(unittest.TestCase):
    def test_reuse_only_clean_matching_checkout(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            dest = work / "pinned" / "sample"
            dest.mkdir(parents=True)
            (dest / ".git").mkdir()
            tree = "b" * 40
            repo = {"name": "sample", "commit": tree}
            head = subprocess.CompletedProcess([], 0, stdout=tree)
            clean = subprocess.CompletedProcess([], 0, stdout=b"")
            dirty = subprocess.CompletedProcess([], 0, stdout=b"?? local.txt")
            with patch.object(benchmark.subprocess, "run", side_effect=[head, clean, head, dirty, head]):
                self.assertEqual(benchmark.fetch_pinned(work, repo), dest)
                note = dest / "local.txt"
                note.write_text("keep")
                for revision in (tree, "a" * 40):
                    with self.assertRaises(RuntimeError):
                        benchmark.fetch_pinned(work, dict(repo, commit=revision))
                    self.assertEqual(note.read_text(), "keep")


class FixtureRunnerTests(unittest.TestCase):
    def test_one_scan_per_pass_isolates_targets_cache_and_seed(self):
        cases = [("sample", "inert", {"README.md": "sample", "payload.py": "raise RuntimeError('never execute fixtures')\n"}, ["RULE-"])]
        controls = [(name, {"README.md": name}) for name in ("control-a", "control-b")]
        expected = {"sample": [["RULE-001", "high", "payload.py", 0]], "control-a": [], "control-b": []}
        orders, caches = [], []

        def scan(arguments, **kwargs):
            self.assertEqual(arguments[:2], ["/binary", "scan"])
            paths = [Path(target) for target in arguments[2:arguments.index("--format")]]
            labels = [(path / "README.md").read_text() for path in paths]
            self.assertEqual(set(labels), set(expected))
            cache = Path(kwargs["env"]["REPYY_CACHE_DIR"])
            self.assertFalse(cache.exists())
            self.assertNotEqual(cache, old_cache)
            caches.append(cache)
            orders.append(labels)
            report = {"schema_version": "1", "tool_version": "test", "intelligence": {"source": "embedded"}, "results": []}
            for path in reversed(paths):
                findings = [{"rule_id": "RULE-001", "severity": "high", "path": "payload.py"}] if (path / "payload.py").is_file() else []
                report["results"].append({"target": str(path), "findings": findings,
                                          "coverage": {"complete": True, "files_scanned": 2}})
            return subprocess.CompletedProcess(arguments, 1, json.dumps(report), "")

        with tempfile.TemporaryDirectory() as temp:
            baseline = Path(temp) / "expected.json"
            baseline.write_text(json.dumps(expected))
            old_cache = Path(temp) / "old-cache"
            old_cache.mkdir()
            with patch.object(benchmark, "CASES", cases), patch.object(benchmark, "CONTROLS", controls), \
                    patch.object(benchmark, "EXPECTED", baseline), patch.object(benchmark.subprocess, "run", side_effect=scan) as process:
                for seed in (7, 7, 8):
                    rows, benign, summary = benchmark.fixtures("/binary", {"REPYY_CACHE_DIR": str(old_cache)}, seed)
                    self.assertTrue(rows[0]["detected_high"])
                    self.assertTrue(all(not row["high"] for row in benign))
                    self.assertEqual(summary["findings"], expected)
                    self.assertEqual((summary["errors"], summary["drift"]), ([], {}))
                self.assertEqual(process.call_count, 3)
        self.assertEqual(orders[0], orders[1])
        self.assertNotEqual(orders[0], orders[2])
        self.assertEqual(len(set(caches)), 3)
        self.assertTrue(all(not cache.parent.exists() for cache in caches))

    def test_combined_scan_saves_all_config_evidence_despite_partial_fixture(self):
        cases = [("partial", "partial case", {"input.txt": "inert"}, ["RULE"])]
        config_id = "config:sample/positive"
        config_case = {"split": "positive", "rule": "CFG", "path": "settings.ini", "body": "example", "line": 1}

        def scan(arguments, **kwargs):
            paths = [Path(target) for target in arguments[2:arguments.index("--format")]]
            self.assertEqual(len(paths), 2)
            results = []
            for path in reversed(paths):
                config = (path / "settings.ini").exists()
                finding = {"rule_id": "CFG", "severity": "high", "path": "settings.ini", "line": 1}
                results.append({"target": str(path), "coverage": {"complete": config, "files_scanned": 3},
                                "findings": [finding, finding] if config else []})
            report = {"schema_version": "1", "intelligence": {"source": "embedded"}, "results": results}
            return subprocess.CompletedProcess(arguments, 2, json.dumps(report), "")

        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "separate" / "combined.json"
            expected = Path(temp) / "expected.json"
            expected.write_text(json.dumps({"partial": []}))
            arguments = ["run.py", "--binary", "/binary", "--work", temp, "fixtures", "config", "--check",
                         "--seed", "17", "--output", str(output)]
            with patch.object(benchmark, "CASES", cases), patch.object(benchmark, "CONTROLS", []), \
                    patch.object(benchmark, "EXPECTED", expected), \
                    patch.object(benchmark, "load_config_cases", return_value={config_id: config_case}), \
                    patch.object(benchmark.subprocess, "run", side_effect=scan) as process, \
                    patch.object(benchmark.sys, "argv", arguments), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as exit_status:
                    benchmark.main()
                self.assertEqual(exit_status.exception.code, 1)
                process.assert_called_once()
            saved = json.loads(output.read_text())
            self.assertEqual(saved["fixture_scan"]["findings"], {"partial": []})
            self.assertTrue(any("partial: incomplete coverage" in error for error in saved["fixture_scan"]["errors"]))
            config = saved["config"]
            self.assertTrue(config["coverage"][config_id]["complete"])
            self.assertEqual(len(config["findings"][config_id]), 2)
            self.assertEqual(len(config["errors"]), 1)
            self.assertIn("unexpected CFG locations", config["errors"][0])
            self.assertEqual(config["seed"], 17)
            self.assertCountEqual(config["target_order"], ["partial", config_id])

    def test_config_checks_preserve_locations_duplicates_benign_highs_and_baseline(self):
        positive = {"config:positive": {"split": "positive", "path": ".npmrc", "rule": "PKG-012", "line": 2}}
        control = {"config:control": {"split": "control", "path": ".npmrc", "rule": "PKG-012", "line": 2}}
        correct = ["PKG-012", "medium", ".npmrc", 2]
        self.assertFalse(benchmark.check_config_cases(positive, {"config:positive": [correct]})[1])
        for findings in ([correct, correct], [["PKG-012", "medium", ".npmrc", 1]],
                         [["PKG-012", "medium", "other", 2]]):
            with self.subTest(findings=findings):
                self.assertTrue(benchmark.check_config_cases(positive, {"config:positive": findings})[1])
        for finding in (correct, ["OTHER", "high", "README.md", 1], ["OTHER", "critical", "README.md", 1]):
            self.assertTrue(benchmark.check_config_cases(control, {"config:control": [finding]})[1])
        self.assertFalse(benchmark.check_config_cases(control, {"config:control": [["OTHER", "low", "README.md", 1]]})[1])
        self.assertFalse(benchmark.check_config_cases(positive, {"config:positive": []}, baseline=True)[1])
        self.assertTrue(benchmark.check_config_cases(positive, {"config:positive": [["OTHER", "low", ".npmrc", 1]]}, baseline=True)[1])

    def test_report_rejects_wrong_targets_incomplete_scans_and_malformed_evidence(self):
        targets = {"sample": Path("/fixtures/sample"), "control": Path("/fixtures/control")}
        result = {"target": str(targets["sample"]), "findings": [], "error": "read failed",
                  "coverage": {"complete": False, "skipped": ["payload.py"]}}
        report = {"schema_version": "1", "intelligence": None,
                  "results": [result, result, {"target": "/other/sample"}]}
        _, _, errors = benchmark.fixture_results(report, targets)
        messages = "\n".join(message for _, message in errors)
        for message in ("embedded intelligence", "duplicate target sample", "unexpected target", "missing target control", "read failed", "payload.py"):
            self.assertIn(message, messages)
        report["intelligence"] = {"source": "embedded"}
        report["results"] = [{"target": str(targets["sample"]), "coverage": {"complete": True, "files_scanned": 1}}]
        for findings in ({}, "", 0, False):
            with self.subTest(findings=findings):
                report["results"][0]["findings"] = findings
                self.assertIn(("sample", "sample: findings must be an array"), benchmark.fixture_results(report, targets)[2])

    def test_failure_replaces_stale_results_and_retains_exact_drift(self):
        cases = [("sample", "inert", {}, ["ABSENT-"])]
        before = ["RULE-001", "high", "payload.py", 0]
        after = ["RULE-001", "critical", "payload.py", 1]
        summary = {"seed": 4, "tool_version": "test", "findings": {"sample": [after]},
                   "drift": {"sample": {"removed": [before], "added": [after]}},
                   "errors": ["sample: incomplete coverage: payload.py"]}
        rows = [{"id": "sample", "found": ["RULE-001"], "detected": False}]
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            results = work / "results.json"
            baseline = work / "expected.json"
            baseline.write_text(json.dumps({"sample": [before, before]}))
            with patch.object(benchmark, "EXPECTED", baseline):
                drift = benchmark.fixture_drift({"sample": [before, after]}, ["sample"])
                self.assertEqual(drift, summary["drift"])
            results.write_text("corrupted stale success")
            arguments = ["run.py", "--binary", "/binary", "--work", temp, "fixtures", "--check", "--seed", "4"]
            with patch.object(benchmark, "CASES", cases), patch.object(benchmark, "fixtures", return_value=(rows, [], summary)), \
                    patch.object(benchmark.sys, "argv", arguments), patch.object(benchmark.subprocess, "check_output") as version, \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                with self.assertRaises(SystemExit) as exit_status:
                    benchmark.main()
                self.assertEqual(exit_status.exception.code, 1)
                version.assert_not_called()
            saved = json.loads(results.read_text())
            self.assertEqual(saved["fixture_scan"]["findings"], {"sample": [after]})
            self.assertEqual(saved["fixture_scan"]["drift"], summary["drift"])
            self.assertIn("below required minimum 1", output.getvalue())
            self.assertFalse(list(work.glob(".results-*")))


class RecallTests(unittest.TestCase):
    def test_bounded_scans_preserve_sample_identity_and_misses(self):
        expected = {f"sample-{i:02}": ["HIGH"] if i % 2 else [] for i in range(17)}

        def scan(arguments, **kwargs):
            paths = arguments[2:arguments.index("--format")]
            results = []
            for target in reversed(paths):
                findings = [{"rule_id": "HIGH", "severity": "high"}] * 2 if (Path(target) / "marker").exists() else None
                results.append({"target": target, "findings": findings})
            return subprocess.CompletedProcess(arguments, 0, json.dumps({"results": results}), "")

        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            manifest = work / "manifest.json"
            manifest.write_text(json.dumps({"repositories": [], "max_high": 0}))
            (work / ".git").mkdir()
            for name, high in expected.items():
                (work / name).mkdir()
                if high:
                    (work / name / "marker").write_text("inert")
            with patch.object(benchmark, "MANIFEST", manifest), \
                    patch.object(benchmark.subprocess, "run", side_effect=scan) as process, \
                    contextlib.redirect_stdout(io.StringIO()):
                result = benchmark.noise("/binary", {}, work, work)
        self.assertEqual(result["malware_recall"], {"detected": 8, "samples": 17, "high_rules": expected})
        self.assertEqual(process.call_count, 2)


if __name__ == "__main__":
    unittest.main()
