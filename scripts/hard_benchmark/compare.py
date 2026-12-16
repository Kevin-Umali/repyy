"""Compare full CLI scans on the clean, pinned checkouts populated by make bench-noise."""

import argparse
import hashlib
import json
import math
import os
import platform
import statistics
import subprocess
import tempfile
import time
from collections import Counter
from pathlib import Path

from run import MANIFEST

CACHE_HOME = Path(os.getenv("XDG_CACHE_HOME") or Path.home() / ".cache")
DEFAULT_PINNED = Path(os.getenv("BENCH_DIR") or CACHE_HOME / "repyy/bench") / "pinned"
FLAGS = ["--format", "json", "--detail", "all", "--progress", "quiet", "--fail-on", "critical", "--timeout", "60m"]


def check_checkout(path, revision):
    git = ["git", "--no-optional-locks", "-C", str(path)]
    head = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    changes = subprocess.check_output([*git, "status", "--porcelain", "--ignored", "--untracked-files=all"])
    if head != revision or changes:
        raise SystemExit(f"{path} must be clean and pinned to {revision}")


def timed_scan(binary, path):
    with tempfile.TemporaryDirectory(prefix="repyy-comparison-") as cache:
        env = {**os.environ, "REPYY_CACHE_DIR": cache}
        start = time.perf_counter()
        proc = subprocess.run([binary, "scan", path, *FLAGS], env=env, capture_output=True, timeout=3610)
        elapsed = time.perf_counter() - start
    if proc.returncode not in (0, 1, 2):
        raise RuntimeError(proc.stderr.decode(errors="replace"))
    report = json.loads(proc.stdout)
    result, = report["results"]
    if result.get("error") or not result["coverage"]["files_scanned"]:
        raise RuntimeError(f"{path}: unexpected scan result {result.get('error')}")
    if report["intelligence"]["source"] != "embedded":
        raise RuntimeError(f"{path}: expected embedded intelligence")
    return elapsed, proc.returncode, report


def differences(old, new):
    # Multisets keep distinct findings even if they share a fingerprint.
    def serialized(findings):
        return Counter(json.dumps(f, sort_keys=True) for f in findings or [])

    old, new = serialized(old), serialized(new)
    return {
        side: [json.loads(raw) for raw in sorted(delta.elements())]
        for side, delta in [("before", old - new), ("after", new - old)]
    }


def percentiles(samples):
    return {
        label: sorted(values)[math.ceil(0.95 * len(values)) - 1]
        for label, values in samples.items()
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--floor", type=Path, help="optional experimental build that bypasses scanContent")
    parser.add_argument("--pinned", type=Path, default=DEFAULT_PINNED)
    parser.add_argument("--runs", type=int, default=7)
    parser.add_argument("--equivalent", action="store_true",
                        help="require identical complete reports apart from timestamps and elapsed times")
    parser.add_argument("--output", type=Path, required=True, help="new directory for measurements and full report diffs")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    binaries = {"baseline": args.baseline.resolve(), "candidate": args.candidate.resolve()}
    if args.floor:
        binaries["floor"] = args.floor.resolve()
    repos = json.loads(MANIFEST.read_text())["repositories"]
    for repo in repos:
        check_checkout(args.pinned / repo["name"], repo["commit"])
    args.output.mkdir(parents=True, exist_ok=False)
    measurements = {
        "platform": platform.platform(), "flags": FLAGS, "runs_per_binary": args.runs,
        "sha256": {name: hashlib.sha256(binary.read_bytes()).hexdigest() for name, binary in binaries.items()},
        "repos": {},
    }
    errors = []
    for index, repo in enumerate(repos):
        name = repo["name"]
        path = (args.pinned / name).resolve()
        seconds = {label: [] for label in binaries}
        reports = {}
        codes = {}
        variants = {label: [] for label in binaries}
        envelopes = {}
        for n in range(args.runs):
            order = ["baseline", "candidate"] if (n + index) % 2 == 0 else ["candidate", "baseline"]
            if args.floor:
                order.append("floor")
            for label in order:
                wall, code, report = timed_scan(binaries[label], path)
                seconds[label].append(round(wall, 6))
                result, = report["results"]
                result.pop("duration_ns")
                envelope = {k: v for k, v in report.items() if k != "generated_at"}
                digest = hashlib.sha256(json.dumps([code, envelope], sort_keys=True).encode()).hexdigest()[:16]
                envelopes.setdefault(label, envelope)
                if digest not in variants[label]:
                    dest = args.output / f"{name}-{label}-{digest}.json"
                    dest.write_text(json.dumps(report) + "\n")
                variants[label].append(digest)
                reports.setdefault(label, result)
                codes.setdefault(label, code)
                intel = measurements.setdefault("intelligence", report["intelligence"])
                if intel != report["intelligence"]:
                    raise RuntimeError(f"{name}/{label}: intelligence changed")
        for label, samples in variants.items():
            if len(set(samples)) != 1:
                errors.append(f"{name}/{label}: non-repeatable report; all observed versions saved")
        old, new = reports["baseline"], reports["candidate"]
        coverage = old["coverage"]
        if coverage != new["coverage"]:
            errors.append(f"{name}: coverage changed")
        if args.equivalent and (envelopes["baseline"] != envelopes["candidate"] or codes["baseline"] != codes["candidate"]):
            errors.append(f"{name}: normalized reports or exit codes differ")
        if args.floor and any(coverage[k] != reports["floor"]["coverage"][k] for k in ("files_scanned", "bytes_scanned")):
            errors.append(f"{name}: read-only comparison reached different input")
        diff = differences(old["findings"], new["findings"])
        (args.output / f"{name}-diff.json").write_text(json.dumps(diff, indent=2) + "\n")
        median = {label: statistics.median(values) for label, values in seconds.items()}
        measurements["repos"][name] = {
            "commit": repo["commit"], "seconds": seconds, "median_seconds": median,
            "p95_seconds": percentiles(seconds),
            "coverage": coverage, "exit_codes": codes,
            "stable_reports": {label: len(set(samples)) == 1 for label, samples in variants.items()},
            "verdicts": {label: result["verdict"] for label, result in reports.items()},
            "high_or_critical": {label: sum(f["severity"] in ("high", "critical") for f in result["findings"] or [])
                                 for label, result in reports.items() if label != "floor"},
            "changed_findings": {side: len(items) for side, items in diff.items()},
        }
        for label, samples in variants.items():
            if len(set(samples)) != 1:
                measurements["repos"][name].setdefault("report_variants_by_run", {})[label] = samples
        measurements["verification_errors"] = errors
        (args.output / "measurements.json").write_text(json.dumps(measurements, indent=2) + "\n")
        print(name, median, flush=True)
    totals = {
        label: [round(sum(repo["seconds"][label][n] for repo in measurements["repos"].values()), 6)
                for n in range(args.runs)] for label in binaries
    }
    measurements["sum_by_repetition"] = {
        "seconds": totals,
        "median_seconds": {label: statistics.median(samples) for label, samples in totals.items()},
        "p95_seconds": percentiles(totals),
    }
    (args.output / "measurements.json").write_text(json.dumps(measurements, indent=2) + "\n")
    if errors:
        raise SystemExit("\n".join(errors))


if __name__ == "__main__":
    main()
