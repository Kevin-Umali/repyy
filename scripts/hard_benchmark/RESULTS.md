# Full-scan comparison

Repyy scanned the eight pinned repositories **2.09× faster** on an Apple M2 using Go 1.27.4 and the embedded intelligence snapshot 2026-10-27.1. Every repository improved. Each table cell is the median of seven fresh CLI invocations for that repository and binary. The score divides the sum of baseline medians by the sum of candidate medians. [Raw timings and coverage](measurements.json)

| Repository | Baseline | Candidate | Speedup | Traversal control | High or critical |
|---|---:|---:|---:|---:|---:|
| express | 0.502 s | 0.305 s | 1.65× | 0.029 s | 1 → 1 |
| flask | 0.849 s | 0.455 s | 1.87× | 0.030 s | 1 → 1 |
| requests | 0.933 s | 0.583 s | 1.60× | 0.027 s | 5 → 5 |
| axios | 2.601 s | 1.321 s | 1.97× | 0.041 s | 7 → 3 |
| ripgrep | 1.507 s | 0.705 s | 2.14× | 0.030 s | 0 → 0 |
| vite | 5.173 s | 2.586 s | 2.00× | 0.150 s | 5 → 3 |
| fastapi | 11.304 s | 5.898 s | 1.92× | 0.147 s | 0 → 0 |
| django | 14.466 s | 6.038 s | 2.40× | 0.342 s | 7 → 4 |
| **Sum of medians** | **37.336 s** | **17.890 s** | **2.09×** | **0.796 s** | **26 → 17** |

A 100× result would require **0.373 seconds** across this corpus. The existing CLI, confined traversal, reads and archive handling took **0.796 seconds** with per-file content analysis bypassed. Making that analysis free would give about **46.9×** under this implementation on this machine. The full candidate is **17.09 seconds** above the control. The control estimates what this implementation costs and cannot establish a hardware limit for a different traversal design.

## Findings and coverage

- The two CLIs inspected **14,663 files and 114,299,003 bytes** per pass. Every repeated report was stable within its build after removing timing metadata. File counts, byte counts, skipped paths, warnings, completion flags and exit codes matched across builds. Axios, Vite, FastAPI and Django reported incomplete coverage in both.
- Of the 26 baseline high or critical findings, source review identified 11 false or overstated alerts, 14 supported findings and one unresolved dependency advisory. Seven overstated findings moved to medium with their evidence intact. Two warnings on GitHub-assigned PR numbers or commit SHAs disappeared. The reduction was **9/11 (82%)** against a 90% target. A synthetic credential in an Axios test and a file-level correlation in Vite's CSS plugin still require review. Across all 25 findings associated with benign repository intent, 9 dropped below high. [Finding-level review](precision_triage.json)
- Vite's verdict changed from `DO NOT RUN` to `SCAN INCOMPLETE` when the two static data-URL imports of a string literal stopped blocking. Its coverage and exit code stayed the same. All reported finding changes belong to the nine reviewed alerts.
- The baseline and candidate caught all **58 existing fixtures**. All **33 existing controls** were free of high and critical findings. The old CLI produced no configuration finding for the ten new cases. The candidate matched the exact rule, file and line on **10/10 positives and 10/10 held-out variants**. All ten new benign near-matches passed. The fixtures exercise npm, Yarn, Python package tools, Cargo, Bundler and Composer. [Frozen configurations](../../internal/scan/supplychain/testdata/security_config.json)
- `make test`, `make bench` and `go vet ./...` passed. The final 15-second differential fuzz run exercised 51,349 inputs to check that the regex filter admits matches accepted by the original matcher.

## Implementation

The scanner checks inexpensive required literals before running individual branches of a whole-file regex. It compiles each branch filter on first use and uses the original regex to produce the reported locations. Compiled built-in rules are shared across scans, while each caller gets an editable copy of its rule settings. Generated files skip inapplicable entropy work.

Configuration checks read declarative values and report the setting's location. The TOML parser dependency is pinned to v2.4.3, which includes the upstream nesting-depth fix. [Upstream security advisory](https://github.com/pelletier/go-toml/security/advisories/GHSA-frc4-6h9q-39fq)

## Reproduce

Start at the repository root with Go and Python 3. The historical source is commit
`51ec5a255d481ac55b223f9528ad0ee4493f617c`. These commands build both CLIs
with the same flags and use the repository revisions in `corpus.json`.

```sh
make bench-noise BENCH_DIR=.bench
work=$(mktemp -d)
mkdir "$work/base"
git archive 51ec5a2 | tar -x -C "$work/base"
export GOFLAGS=-buildvcs=false
go build -C "$work/base" -trimpath -ldflags '-s -w -X main.version=0.8.0' -o "$work/baseline" ./cmd/repyy
go build -trimpath -ldflags '-s -w -X main.version=0.8.0' -o "$work/candidate" ./cmd/repyy
python3 scripts/hard_benchmark/verify_security_config.py "$work/baseline" --baseline
```

To measure the cost of the existing traversal and CLI, the following Go overlay
bypasses per-file content detection in the temporary baseline build. It keeps the
directory walk, confined opens, file reads, archive expansion, repository
metadata and CLI startup. Its output serves only as a timing control.

```sh
python3 - "$work" <<'PY'
from pathlib import Path
import json, sys
work = Path(sys.argv[1]).resolve()
original = work / "base/internal/scan/scanner.go"
source = original.read_text()
body = source.index("{\n", source.index("func (s *Scanner) scanContent(")) + 2
overlay = work / "floor.go"
overlay.write_text(source[:body] + "\treturn nil // timing control\n" + source[body:])
(work / "overlay.json").write_text(json.dumps({"Replace": {str(original): str(overlay)}}))
PY
go build -C "$work/base" -overlay "$work/overlay.json" -trimpath -ldflags '-s -w -X main.version=0.8.0' -o "$work/floor" ./cmd/repyy
python3 scripts/hard_benchmark/compare.py --baseline "$work/baseline" --candidate "$work/candidate" \
  --floor "$work/floor" --pinned .bench/pinned --output "$work/results" --runs 7
```

The harness checks the repository revisions and working trees. Each timed sample
starts a fresh CLI process with an empty intelligence cache and captures the
complete JSON report through process exit. Python decodes and compares the report
after stopping the timer. The two scanners alternate order within each repository.
Filesystem pages can stay warm between samples. Both commands omit `--cache-dir`, so each scan
runs the file detectors again. The harness saves raw timings, finding-level diffs, exit codes
and each distinct report. It verifies repeatability and compares complete coverage
records, including skip reasons and warnings.

## Offline fixture benchmark

The combined runner took **184 ms** at the median for all 121 targets, a **17.3×**
speedup over the earlier single-target runner's **3.18 s**. Both used the same prebuilt
scanner, embedded intelligence, and fresh temporary directories on macOS arm64. Ten paired
runs alternated order with network access blocked. Timing included Python startup, file
creation, scanning, validation, cleanup, and saving the report. P95 fell from 3.33 s to
214 ms. The earlier runner launched one scan per target. The combined runner launched one.

Across seeds 0 through 99, each pass scanned 370 files and matched the single-target reference
for all 155 normalized findings and all coverage records. All 58 expected detections fired.
The 33 benign controls had zero high or critical findings. All 30 package-configuration cases
met their expected detection or benign-control checks. All 121 reported complete coverage.
The scanner established the literal table rotation in `obfuscator-io` without running JavaScript.
The strict check continues to reject partial coverage.

Repeat a pass with the built CLI and a recorded seed.

```sh
python3 scripts/hard_benchmark/run.py --binary bin/repyy --work .bench fixtures config --check --seed 42
```

On the eight pinned repositories, five alternating scans of each build gave a median corpus
time of **13.81 s** with the imported scanner and **13.57 s** after the decoder change.
Both produced the same findings, coverage, and 17 high or critical findings in this run.
An earlier comparison had exposed a timing-dependent skip in Vite. Avoiding expression and
string-table searches when their inputs are absent preserved all 520 Vite findings and the
existing 50 ms decoder limit.
