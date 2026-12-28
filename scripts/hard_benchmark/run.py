#!/usr/bin/env python3
"""Hard benchmark: evasion fixtures, benign controls, and timing/noise on real repositories.

Fixtures are inert text written to a temporary directory. `real` reads repositories from
WORK/corpus/<name> (clones you make yourself). `noise` fetches the commits pinned in
corpus.json into WORK/pinned/<name> and counts high and critical findings on them; with
--check it fails when the total exceeds the manifest's max_high. --malware DIR adds
per-sample recall over a local directory of samples, which is never fetched for you.
Nothing is executed except git and repyy.

  run.py --binary BIN --work DIR fixtures
  run.py --binary BIN --work DIR real --repos express django --runs 3
  run.py --binary BIN --work DIR fixtures noise --check --min-detected 50
  run.py --binary BIN --work DIR noise --malware ~/samples/malicious-repositories
"""

import argparse
import json
import os
import random
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cases import CASES, CONTROLS  # noqa: E402
from config_cases import check_config_cases, load_config_cases  # noqa: E402

HIGH = ("high", "critical")
# With four default workers, 16 ten-minute scans fit the one-hour process timeout.
RECALL_BATCH_SIZE = 16
MANIFEST = Path(__file__).resolve().parent / "corpus.json"
EXPECTED = Path(__file__).resolve().parent / "expected.json"


def scan_report(binary, env, paths, extra=()):
    start = time.perf_counter()
    proc = subprocess.run(
        [binary, "scan", *map(str, paths), "--format", "json", "--progress", "quiet", "--detail", "all", *extra],
        capture_output=True,
        text=True,
        env=env,
        timeout=3600,
    )
    wall = time.perf_counter() - start
    if proc.returncode not in (0, 1, 2):
        raise RuntimeError(f"repyy scan exited {proc.returncode}: {proc.stderr.strip() or proc.stdout[:300] or 'no output'}")
    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"repyy scan returned invalid JSON: {exc}; stderr: {proc.stderr.strip() or '(empty)'}") from exc
    if not isinstance(report, dict) or not isinstance(report.get("results"), list):
        raise RuntimeError("repyy scan report must contain a results array")
    return report, wall


def scan(binary, env, path, extra=()):
    report, wall = scan_report(binary, env, [path], extra)
    result = report["results"][0]
    result["findings"] = result.get("findings") or []
    return result, wall


def materialize(root, files):
    for name, body in {"README.md": "# x\n", "LICENSE": "MIT\n", **files}.items():
        if Path(name).is_absolute() or ".." in Path(name).parts:
            raise ValueError(f"fixture path escapes root: {name}")
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")


def normalize_findings(findings):
    """Stable comparison rows retain duplicate findings and omit presentation fields."""
    if not isinstance(findings, list):
        raise ValueError("findings must be an array")
    rows = []
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("finding must be an object")
        rule, severity, path, line = (finding.get("rule_id"), finding.get("severity"),
                                      finding.get("path"), finding.get("line", 0))
        if not isinstance(rule, str) or not rule or severity not in ("low", "medium", *HIGH):
            raise ValueError(f"invalid rule_id or severity: {rule!r}, {severity!r}")
        if not isinstance(path, str) or not path or Path(path).is_absolute() or ".." in Path(path).parts:
            raise ValueError(f"finding path must be relative to its target: {path!r}")
        if type(line) is not int or line < 0:
            raise ValueError(f"invalid finding line: {line!r}")
        rows.append([rule, severity, Path(path).as_posix(), line])
    return sorted(rows)


def fixture_results(report, targets):
    """Validate target identity before associating scan evidence with fixture IDs."""
    by_path = {str(path): cid for cid, path in targets.items()}
    actual, coverage, issues = {}, {}, []
    if report.get("schema_version") != "1":
        issues.append((None, f"unsupported report schema {report.get('schema_version')!r}"))
    intelligence = report.get("intelligence")
    if not isinstance(intelligence, dict) or intelligence.get("source") != "embedded":
        issues.append((None, "fixture scan did not use embedded intelligence"))
    for index, result in enumerate(report["results"]):
        if not isinstance(result, dict):
            issues.append((None, f"result {index} is not an object"))
            continue
        target = result.get("target")
        cid = by_path.get(target) if isinstance(target, str) else None
        if cid is None:
            issues.append((None, f"unexpected target {target!r}"))
            continue
        if cid in actual:
            issues.append((cid, f"duplicate target {cid}"))
            continue
        actual[cid] = []
        coverage[cid] = result.get("coverage")
        if result.get("error"):
            issues.append((cid, f"{cid}: scan error: {result['error']}"))
        cov = coverage[cid]
        if not isinstance(cov, dict) or cov.get("complete") is not True or result.get("verdict") == "SCAN INCOMPLETE":
            reasons = (cov.get("skipped") or cov.get("warnings")) if isinstance(cov, dict) else None
            issues.append((cid, f"{cid}: incomplete coverage: {', '.join(map(str, reasons)) if isinstance(reasons, list) else cov!s}"))
        elif type(cov.get("files_scanned")) is not int or cov["files_scanned"] <= 0:
            issues.append((cid, f"{cid}: scan covered no files: {cov!r}"))
        try:
            findings = result.get("findings")
            actual[cid] = normalize_findings([] if findings is None else findings)
        except ValueError as exc:
            issues.append((cid, f"{cid}: {exc}"))
    for cid in targets:
        if cid not in actual:
            issues.append((cid, f"missing target {cid}"))
    return actual, coverage, issues


def fixture_drift(actual, ids):
    def unique_keys(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise ValueError(f"duplicate expected fixture ID {key!r}")
            out[key] = value
        return out

    expected = json.loads(EXPECTED.read_text(), object_pairs_hook=unique_keys)
    if not isinstance(expected, dict) or set(expected) != set(ids):
        missing = sorted(set(ids) - set(expected)) if isinstance(expected, dict) else sorted(ids)
        extra = sorted(set(expected) - set(ids)) if isinstance(expected, dict) else []
        raise ValueError(f"expected fixture IDs differ; missing={missing}, extra={extra}")
    drift = {}
    for cid in ids:
        rows = expected[cid]
        if not isinstance(rows, list) or any(not isinstance(row, list) or len(row) != 4 for row in rows):
            raise ValueError(f"{EXPECTED}: {cid} must contain [rule_id, severity, path, line] rows")
        normalized = normalize_findings([dict(zip(("rule_id", "severity", "path", "line"), row)) for row in rows])
        if normalized != rows:
            raise ValueError(f"{EXPECTED}: {cid} findings must be normalized and sorted")
        before, after = Counter(map(tuple, rows)), Counter(map(tuple, actual.get(cid, [])))
        removed, added = before - after, after - before
        if removed or added:
            drift[cid] = {"removed": [list(row) for row in sorted(removed.elements())],
                          "added": [list(row) for row in sorted(added.elements())]}
    return drift


def fixtures(binary, env, seed=None, include_config=False, include_fixtures=True):
    started = time.perf_counter()
    specs = list(CASES) + [(cid, None, files, None) for cid, files in CONTROLS]
    if not include_fixtures:
        specs = []
    config_cases = load_config_cases() if include_config else {}
    ids = [spec[0] for spec in specs]
    if len(set(ids)) != len(ids):
        raise ValueError("fixture and control IDs must be unique")
    rows, controls = [], []
    with tempfile.TemporaryDirectory(prefix="repyy-hard-") as temp:
        root = Path(temp).resolve()
        targets = {}
        for index, (cid, _, files, _) in enumerate(specs):
            if not cid or Path(cid).name != cid or cid in (".", ".."):
                raise ValueError(f"invalid fixture ID {cid!r}")
            targets[cid] = root / "targets" / str(index)
            materialize(targets[cid], files)
        for index, (label, case) in enumerate(config_cases.items()):
            if label in targets:
                raise ValueError(f"duplicate target ID {label!r}")
            targets[label] = root / "config" / str(index)
            materialize(targets[label], {case["path"]: case["body"]})
        order = list(targets)
        if seed is not None:
            random.Random(seed).shuffle(order)
        fixture_env = {**env, "REPYY_CACHE_DIR": str(root / "intel-cache")}
        report, wall = scan_report(binary, fixture_env, [targets[cid] for cid in order])
        actual, coverage, issues = fixture_results(report, targets)
        errors = [message for cid, message in issues if cid not in config_cases]
        config_summary = None
        if include_config:
            config_actual = {cid: actual[cid] for cid in config_cases if cid in actual}
            counts, config_errors = check_config_cases(config_cases, config_actual)
            config_errors = [message for cid, message in issues if cid in config_cases] + config_errors
            config_summary = {"seed": seed, "target_order": order, "counts": counts,
                              "findings": config_actual,
                              "coverage": {cid: coverage[cid] for cid in config_cases if cid in coverage},
                              "errors": config_errors}
        actual = {cid: actual[cid] for cid in ids if cid in actual}
        coverage = {cid: coverage[cid] for cid in ids if cid in coverage}
        try:
            drift = fixture_drift(actual, ids) if include_fixtures else {}
        except (OSError, ValueError) as exc:
            drift = {}
            errors.append(f"cannot compare {EXPECTED}: {exc}")
        for cid, title, _, expect in specs:
            found = sorted({f[0] for f in actual.get(cid, [])})
            high = sorted({f[0] for f in actual.get(cid, []) if f[1] in HIGH})
            row = {"id": cid, "found": found, "high": high}
            if expect is None:
                controls.append(row)
            else:
                hits = [rule for rule in found if any(rule.startswith(e) for e in expect)]
                row.update(title=title, expect=expect, detected=bool(hits), detected_high=any(h in high for h in hits))
                rows.append(row)
    summary = {"seed": seed, "target_order": order, "scan_seconds": round(wall, 6),
               "fixture_seconds": round(time.perf_counter() - started, 6),
               "tool_version": report.get("tool_version"), "tool_commit": report.get("tool_commit"),
               "rules_version": report.get("rules_version"), "intelligence": report.get("intelligence"),
               "findings": actual, "coverage": coverage, "drift": drift, "errors": errors}
    if config_summary is not None:
        summary["config"] = config_summary
    return rows, controls, summary


def real(binary, env, work, repos, runs):
    out = []
    for name in repos:
        path = work / "corpus" / name
        walls = []
        for _ in range(runs):
            result, wall = scan(binary, env, path, ("--fail-on", "critical", "--timeout", "60m"))
            walls.append(wall)
        coverage = result["coverage"]
        megabytes = (coverage.get("bytes_scanned") or 0) / 1e6
        high = [f for f in result["findings"] if f["severity"] in HIGH]
        median = statistics.median(walls)
        row = {
            "repo": name,
            "files": coverage.get("files_scanned"),
            "mb": round(megabytes, 1),
            "wall_s_median": round(median, 2),
            "walls": [round(w, 2) for w in walls],
            "mb_per_s": round(megabytes / median, 2) if median else None,
            "complete": coverage.get("complete"),
            "findings": len(result["findings"]),
            "high": len(high),
            "high_per_mb": round(len(high) / megabytes, 2) if megabytes else None,
            "by_severity": dict(Counter(f["severity"] for f in result["findings"])),
            "top_high_rules": Counter(f["rule_id"] for f in high).most_common(12),
        }
        out.append(row)
        print(f"{name}: {row['files']} files {row['mb']} MB {median:.2f}s high={row['high']}", file=sys.stderr)
    return out


def fetch_pinned(work, repo):
    """Check out repo["commit"] at depth 1 into WORK/pinned/<name>, reusing a matching checkout."""
    dest = work / "pinned" / repo["name"]
    git = ["git", "-C", str(dest), "-c", "core.hooksPath=/dev/null"]
    env = {**os.environ, "GIT_LFS_SKIP_SMUDGE": "1", "GIT_TERMINAL_PROMPT": "0"}
    if dest.is_symlink() or (dest / ".git").is_symlink():
        raise RuntimeError(f"Refusing linked benchmark checkout at {dest}")
    if dest.exists():
        if (dest / ".git").is_dir():
            head = subprocess.run([*git, "rev-parse", "HEAD"], capture_output=True, text=True, env=env, check=True)
            if head.stdout.strip() == repo["commit"]:
                status = subprocess.run(
                    [*git, "status", "--porcelain", "--ignored", "--untracked-files=all"],
                    capture_output=True, env=env, check=True,
                )
                if not status.stdout:
                    return dest
        raise RuntimeError(f"Checkout at {dest} differs from the pinned input. Preserve it and select a fresh --work directory.")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
        checkout = Path(temp) / "checkout"
        checkout.mkdir()
        git = ["git", "-C", str(checkout), "-c", "core.hooksPath=/dev/null"]
        subprocess.run([*git, "init", "-q"], check=True, env=env)
        subprocess.run([*git, "fetch", "-q", "--depth", "1", "--no-tags", repo["url"], repo["commit"]], check=True, env=env)
        subprocess.run([*git, "checkout", "-q", "--detach", "FETCH_HEAD"], check=True, env=env)
        checkout.rename(dest)
    return dest


def noise(binary, env, work, malware):
    manifest = json.loads(MANIFEST.read_text())
    repos, rules = [], Counter()
    for repo in manifest["repositories"]:
        result, wall = scan(binary, env, fetch_pinned(work, repo), ("--fail-on", "critical", "--timeout", "60m"))
        coverage = result["coverage"]
        if result.get("error") or not coverage.get("files_scanned"):
            raise RuntimeError(f"{repo['name']}: failed to scan pinned checkout: {result.get('error') or coverage}")
        high = Counter(f["rule_id"] for f in result["findings"] if f["severity"] in HIGH)
        rules.update(high)
        count = sum(high.values())
        repos.append({"repo": repo["name"], "commit": repo["commit"], "high": count, "baseline": repo["high"],
                      "complete": coverage["complete"], "files": coverage["files_scanned"], "bytes": coverage["bytes_scanned"],
                      "seconds": round(wall, 2), "rules": dict(high.most_common())})
        print(f"noise {repo['name']:10} high={count:4} (baseline {repo['high']:3}) {wall:6.2f}s")
    total = sum(r["high"] for r in repos)
    out = {"total_high": total, "max_high": manifest["max_high"], "repos": repos, "top_rules": rules.most_common(15)}
    print(f"noise TOTAL high={total} (max {manifest['max_high']}); top rules {rules.most_common(8)}")
    if malware:
        samples = sorted(p for p in Path(malware).expanduser().iterdir() if p.is_dir() and p.name != ".git")
        recall = {}
        # Batch the untimed samples while keeping individual timings for pinned repositories.
        for start in range(0, len(samples), RECALL_BATCH_SIZE):
            batch = samples[start:start + RECALL_BATCH_SIZE]
            report, _ = scan_report(binary, env, batch, ("--fail-on", "critical"))
            results = {row["target"]: row for row in report["results"]}
            if len(report["results"]) != len(batch) or set(results) != set(map(str, batch)):
                raise RuntimeError("scan report does not match the requested recall samples")
            for sample in batch:
                findings = results[str(sample)].get("findings") or []
                recall[sample.name] = sorted({f["rule_id"] for f in findings if f["severity"] in HIGH})
                if not recall[sample.name]:
                    print(f"  MISS {sample.name}")
        out["malware_recall"] = {"detected": sum(bool(v) for v in recall.values()), "samples": len(samples), "high_rules": recall}
        print(f"malware recall {out['malware_recall']['detected']}/{len(samples)} samples with a high finding")
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--output", type=Path, help="results file (default: WORK/results.json)")
    parser.add_argument("--repos", nargs="*", default=["express", "django"])
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--check", action="store_true", help="fail on fixture drift, high control findings, detections below --min-detected, or noise above max_high")
    parser.add_argument("--seed", type=int, help="shuffle the combined fixture/control target order reproducibly for one pass")
    parser.add_argument("--min-detected", type=int, help="minimum fixture detections under --check (default: all cases)")
    parser.add_argument("--malware", help="local directory of malicious-repository samples for noise recall")
    parser.add_argument("which", nargs="*", default=["fixtures"])
    args = parser.parse_args()
    work = Path(args.work).resolve()
    work.mkdir(parents=True, exist_ok=True)
    binary = str(Path(args.binary).resolve())
    env = {**os.environ, "REPYY_CACHE_DIR": str(work / "intel-cache")}

    results_path = args.output or work / "results.json"
    results_path.parent.mkdir(parents=True, exist_ok=True)
    results = {}
    failed = False
    scan_cases = "fixtures" in args.which or "config" in args.which
    if not scan_cases:
        results["build"] = subprocess.check_output([binary, "version"], text=True).splitlines()[0]
    if scan_cases:
        results["fixtures"], results["controls"] = [], []
        if "config" in args.which:
            results["config"] = {"seed": args.seed, "counts": {}, "findings": {}, "coverage": {}, "errors": []}
        results["fixture_scan"] = {"seed": args.seed, "findings": {}, "drift": {}, "errors": []}
        try:
            results["fixtures"], results["controls"], results["fixture_scan"] = fixtures(
                binary, env, args.seed, include_config="config" in args.which, include_fixtures="fixtures" in args.which,
            )
            if "config" in args.which:
                results["config"] = results["fixture_scan"].pop("config")
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            results["fixture_scan"]["errors"].append(str(exc))
            if "config" in args.which:
                results["config"]["errors"].append(str(exc))
        fixture_scan = results["fixture_scan"]
        if fixture_scan.get("tool_version"):
            results["build"] = f"repyy {fixture_scan['tool_version']}"
        detected = sum(r["detected"] for r in results["fixtures"])
        flagged = [c["id"] for c in results["controls"] if c["high"]]
        print(f"detected {detected}/{len(results['fixtures'])}; controls with high findings {len(flagged)}/{len(results['controls'])}; "
              f"drift {len(fixture_scan['drift'])}; seed={args.seed}; fixtures={fixture_scan.get('fixture_seconds', 0):.3f}s")
        for row in results["fixtures"]:
            if not row["detected"]:
                print(f"  MISS {row['id']}: found {row['found']}")
        for control in results["controls"]:
            if control["high"]:
                print(f"  FP   {control['id']}: {control['high']}")
        for cid, change in fixture_scan["drift"].items():
            print(f"  DRIFT {cid}")
            for sign, key in (("-", "removed"), ("+", "added")):
                for rule, severity, path, line in change[key]:
                    print(f"    {sign} {rule} {severity} {path}:{line}")
        for error in fixture_scan["errors"]:
            print(f"  ERROR {error}")
        failed |= bool(fixture_scan["errors"])
        if "config" in args.which:
            config = results["config"]
            print(f"configuration cases {config['counts']}; errors {len(config['errors'])}")
            for error in config["errors"]:
                print(f"  ERROR {error}")
            failed |= bool(config["errors"])
        if args.check and "fixtures" in args.which:
            minimum = len(CASES) if args.min_detected is None else args.min_detected
            failed |= bool(flagged) or detected < minimum or bool(fixture_scan["drift"])
            if detected < minimum:
                print(f"  ERROR detected {detected}, below required minimum {minimum}")
    if "real" in args.which:
        results["real"] = real(binary, env, work, args.repos, args.runs)
    if "noise" in args.which:
        results["noise"] = noise(binary, env, work, args.malware)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=results_path.parent, prefix=".results-", suffix=".json", delete=False) as output:
        try:
            json.dump(results, output, indent=1)
            output.write("\n")
            output.close()
            os.replace(output.name, results_path)
        finally:
            Path(output.name).unlink(missing_ok=True)
    if args.check and "noise" in args.which:
        failed |= results["noise"]["total_high"] > results["noise"]["max_high"]
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
