import contextlib
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "paired_benchmark", Path(__file__).with_name("benchmark.py")
)
benchmark = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(benchmark)


class PairedBenchmarkTests(unittest.TestCase):
    def test_one_scan_preserves_pair_order_and_individual_exit_codes(self):
        cases = [
            {
                "id": name,
                "expected_rules": [name],
                "known_missing": [],
                "risky": {"marker": name},
                "control": {"marker": "clean"},
            }
            for name in ("high", "partial")
        ]
        scans = []

        def simulate(args, **kwargs):
            if args[1] == "report":
                return subprocess.CompletedProcess(args, 0)
            paths = args[2 : args.index("--format")]
            scans.append(paths)
            results, codes = [], []
            for target in reversed(paths):
                marker = (Path(target) / "marker").read_text()
                codes.append({"high": 1, "clean": 0, "partial": 2}[marker])
                results.append(
                    {
                        "target": target,
                        "coverage": {"complete": marker != "partial"},
                        "findings": None
                        if marker == "clean"
                        else [{"rule_id": marker, "severity": "high"}],
                    }
                )
            report = {"tool_version": "test", "results": results}
            return subprocess.CompletedProcess(args, max(codes), json.dumps(report), "")

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "demo").mkdir()
            (root / "demo/cases.json").write_text(
                json.dumps({"benchmark_version": "test", "cases": cases})
            )
            args = ["benchmark.py", "--binary", "repyy", "--output", temp, "--check"]
            with (
                patch.object(benchmark, "ROOT", root),
                patch.object(sys, "argv", args),
                patch.object(benchmark.subprocess, "run", side_effect=simulate),
                patch.object(benchmark.subprocess, "check_output", return_value="test"),
                contextlib.redirect_stdout(io.StringIO()),
                self.assertRaisesRegex(SystemExit, "Benchmark regression"),
            ):
                benchmark.main()
            summary = json.loads((root / "results.json").read_text())
            sample = json.loads((root / "sample.json").read_text())
        self.assertEqual(summary["incomplete_scans"], 1)
        self.assertEqual(summary["controls_high_flagged"], 0)
        self.assertEqual(
            [
                (r["risky"]["exit_code"], r["control"]["exit_code"])
                for r in summary["cases"]
            ],
            [(1, 0), (2, 0)],
        )
        self.assertEqual(
            [r["target"] for r in sample["results"]],
            [
                "demo/high/risky",
                "demo/high/control",
                "demo/partial/risky",
                "demo/partial/control",
            ],
        )
        self.assertEqual(len(scans), 1)
        self.assertEqual(len(set(scans[0])), 4)


if __name__ == "__main__":
    unittest.main()
