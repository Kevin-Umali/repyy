"""Measure cumulative CLI stages with temporary Go overlays of a frozen checkout."""

import argparse
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import tempfile
import time

from compare import DEFAULT_PINNED, FLAGS, MANIFEST, check_checkout, percentiles


def insert_at(text, anchor, fragment, *, after=False):
    if text.count(anchor) != 1:
        raise ValueError(f"expected a single source anchor {anchor!r}")
    offset = text.index(anchor) + (len(anchor) if after else 0)
    return text[:offset] + fragment + text[offset:]


def build(source, work, stage):
    changed = {}
    app = source / "internal/app/scan.go"
    text = insert_at(app.read_text(), "\t\tif err := writeReportOutput(", "\t\tserializeStart := time.Now()\n")
    text = insert_at(text, '\n\t}\n\tthreshold, _ := parseSeverity',
                     '\n\t\tfmt.Fprintf(stderr, "serialize_ns=%d\\n", time.Since(serializeStart).Nanoseconds())')
    changed[app] = text
    walk = source / "internal/scan/walk.go"
    if stage == "discover":
        changed[walk] = insert_at(walk.read_text(), "\tfile, err := openConfinedNonblocking(confined, rel)", "\treturn\n")
    elif stage == "open":
        changed[walk] = insert_at(walk.read_text(), "\tdata, err := io.ReadAll", "\tfile.Close()\n\treturn\n")
    elif stage == "read":
        changed[walk] = insert_at(walk.read_text(), "\tstep.coverage.BytesScanned += int64(len(data))\n", "\treturn\n", after=True)
    elif stage == "archive":
        scanner = source / "internal/scan/scanner.go"
        text = scanner.read_text()
        offset = text.index("{\n", text.index("func (s *Scanner) scanContent(")) + 2
        changed[scanner] = text[:offset] + "\treturn nil\n" + text[offset:]
    overlays = {}
    for file, contents in changed.items():
        replacement = work / f"{stage}-{file.name}"
        replacement.write_text(contents)
        overlays[str(file)] = str(replacement)
    spec = work / f"{stage}.json"
    spec.write_text(json.dumps({"Replace": overlays}))
    binary = work / stage
    subprocess.run(["go", "build", "-C", source, "-buildvcs=false", "-trimpath", "-ldflags",
                    "-s -w -X main.version=0.8.0", "-overlay", spec, "-o", binary, "./cmd/repyy"], check=True)
    return binary


def sample(binary, target, cache):
    start = time.perf_counter()
    p = subprocess.run([binary, "scan", target, *FLAGS], capture_output=True, timeout=3610,
                       env={**os.environ, "REPYY_CACHE_DIR": str(cache)})
    wall = time.perf_counter() - start
    if p.returncode not in (0, 1, 2):
        raise RuntimeError(p.stderr.decode(errors="replace"))
    report = json.loads(p.stdout)
    result, = report["results"]
    if result.get("error") or report["intelligence"]["source"] != "embedded":
        raise ValueError(f"unexpected report for {target}")
    timing = re.fullmatch(rb"serialize_ns=(\d+)\s*", p.stderr)
    if not timing:
        raise RuntimeError(p.stderr.decode(errors="replace"))
    return {"wall_s": round(wall, 6), "json_write_s": int(timing[1]) / 1e9,
            "report_bytes": len(p.stdout), "files": result["coverage"]["files_scanned"],
            "bytes": result["coverage"]["bytes_scanned"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--pinned", type=Path, default=DEFAULT_PINNED)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--runs", type=int, default=5)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    source, pinned = args.source.resolve(), args.pinned.resolve()
    repos = json.loads(MANIFEST.read_text())["repositories"]
    for repo in repos:
        check_checkout(pinned / repo["name"], repo["commit"])
    with tempfile.TemporaryDirectory(prefix="repyy-stages-") as tmp:
        work = Path(tmp).resolve()
        stages = ["discover", "open", "read", "archive", "full"]
        binaries = {name: build(source, work, name) for name in stages}
        empty, cache = work / "empty", work / "intel"
        empty.mkdir()
        cache.mkdir()
        startup = [sample(binaries["full"], empty, cache) for _ in range(20)]
        data = {"runs": args.runs, "empty_repository": startup, "repos": {}}
        for i, repo in enumerate(repos):
            name = repo["name"]
            samples = {stage: [] for stage in stages}
            for n in range(args.runs):
                for j in range(len(stages)):
                    stage = stages[(n + i + j) % len(stages)]
                    samples[stage].append(sample(binaries[stage], pinned / name, cache))
            full = samples["full"][0]
            for stage, values in samples.items():
                for value in values:
                    if value["files"] != full["files"] or (stage in ("full", "archive", "read") and value["bytes"] != full["bytes"]):
                        raise RuntimeError(f"{name}/{stage}: missing input")
            times = {k: [v["wall_s"] for v in values] for k, values in samples.items()}
            data["repos"][name] = {"samples": samples, "p95_s": percentiles(times),
                                   "median_s": {k: statistics.median(v) for k, v in times.items()}}
            args.output.write_text(json.dumps(data, indent=2) + "\n")
            print(name, data["repos"][name]["median_s"], flush=True)


if __name__ == "__main__":
    main()
