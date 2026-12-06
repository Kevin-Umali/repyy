# Contributing to repyy

Thank you for helping developers inspect unfamiliar repositories more safely. Contributions that
reduce false positives are as valuable as new detections.

## Before you start

- Use a supported Go version from `go.mod`.
- Read the [README](README.md) and the [coverage guide](https://repyy.dev/coverage/).
- Update the Astro guides in [`site/src/pages/`](site/src/pages/) when user-visible behavior changes.
- Search existing issues before proposing a large change.
- Open an issue before changing output compatibility, verdict behavior, remote access, or ruleset
  distribution.

Never submit live malware, working credentials, private source, personal data, or exploit-ready
archives. Use the smallest inert synthetic fixture that proves the behavior.

## Development workflow

```sh
git clone https://github.com/Kevin-Umali/repyy.git
cd repyy
make check
make security
make build
```

Install the Git hooks once per clone with [hk](https://hk.jdx.dev) (`brew install hk` or
`mise use -g hk`), then run `hk install`. pre-commit formats and lints the staged files;
pre-push runs the CI checks for the areas your push changes. `hk check --all` runs the
formatters and linters on the whole tree.

Keep changes focused and use `gofmt`. The CLI entry point stays tiny; put logic in the package that
owns the responsibility. Avoid generic `utils` packages, unnecessary interfaces, hidden global
state, and exported APIs used by only one internal package.

### Test layout

- Unit tests are colocated as `*_test.go` beside the package under test.
- Reusable inert files belong under that package's `testdata/` directory.
- Cross-package or built-binary checks belong in `test/integration/`.
- Every detection needs a positive test and a realistic benign negative test.
- Test observable scanner behavior with fixed, inert inputs and expected findings, locations,
  context, or coverage. Do not generate expected matches from a rule's own regex.
- Add a regression test for a bug only when existing behavioral tests miss the violated property;
  expand an existing case when it already owns that behavior.
- Avoid tests that copy a production ID list or assert that a constant exists. They detect edits,
  not broken behavior. Combine small cases when they protect the same contract.

Do not move all tests into one isolated folder: that fights Go's package test model and makes
ownership less clear.

## Adding or changing a detection

A rule or structured detector must include:

1. A stable, documented ID and category.
2. Separate severity and confidence justified by behavior, not a campaign name.
3. Relevant file/path scope and context handling.
4. A clear message and actionable remediation.
5. A reliable public source for campaign IOCs or malicious-package names, including the review date
   and affected versions when known.
6. Inert positive tests, benign negative tests, and a false-positive analysis.

Prefer structured parsing and correlated behaviors over broad token regexes. Documentation, tests,
security tools, and signature definitions legitimately contain dangerous-looking strings. Do not
silence those matches globally; classify and downgrade their context. Never use comment language or
contributor nationality as a malicious signal.

### Run the benchmark

Run `make bench` for the offline fixture check. It writes the 91 cases from
`scripts/hard_benchmark/cases.py` and the 30 frozen package-configuration cases to separate
temporary directories. One Repyy process scans all 121 using its embedded intelligence.
Building the CLI for the first time requires the Go modules in `go.mod`.

The terminal shows a summary and any failures. Inspect `.bench/results.json` for each case's
findings and coverage. The check requires complete coverage even when the expected rule fires.
At baseline `51ec5a2`, `obfuscator-io` detects the expected behavior and reports a skipped dynamic
string-table rotation. This case fails the coverage check.

When changing a rule, review the individual additions and removals before
updating `scripts/hard_benchmark/expected.json`. Each entry records the rule, severity, relative
path, and line. Add a detection fixture and a benign control with each new detection.

To reproduce a shuffled scan, use the recorded seed with the built CLI. For example,

```sh
python3 scripts/hard_benchmark/run.py --binary bin/repyy --work .bench fixtures config --check --seed 42
```

Run `make bench-noise` to scan the eight clean repositories pinned in
`scripts/hard_benchmark/corpus.json`. This command fetches missing checkouts, enforces the
`max_high` budget, and writes scan times and counts to `.bench/noise/results.json`.
The Benchmark workflow runs both checks on pull requests that touch detection code.

### Update the web rule catalog

The Go catalog defines the built-in rules. After changing it, regenerate the Astro data and check the rendered site.

```sh
go run ./cmd/repyy rules catalog --format json > site/src/data/rule-catalog.json
cd site
npm exec -- prettier --write src/data/rule-catalog.json
npm run build
python3 check_docs.py
```

### Intelligence changes

Every package or file-hash indicator needs a stable advisory identifier, affected versions when
published, a description, dates, and an HTTPS primary source. Run `make intel` only when
intentionally refreshing the curated GitHub advisory metadata; it performs network requests through
the authenticated `gh` CLI. The command rewrites generated metadata, so review the diff and run the
full checks afterward.

For bounded GitHub malware-advisory and OpenSSF OSV feed ingestion, follow
the [intelligence maintenance guide](https://repyy.dev/intelligence/#maintenance).
Review the unsigned candidate and corrections ledger before signing a release snapshot.

Never add an intelligence signing private key to a commit, fixture, issue, or pull request. Releases
sign the exported snapshot in GitHub Actions; the public verification key is intentionally committed
under `keys/`.

## Pull requests

`CONTRIBUTING.md` is guidance; it does not fill in a pull request automatically. GitHub uses
`.github/pull_request_template.md` for the automatic PR body.

In the pull request:

- explain behavior and tradeoffs rather than only listing files;
- include exact verification commands and results;
- call out changes to privacy, network access, execution, coverage, schema, severity/confidence, or
  compatibility;
- update documentation and examples with user-visible behavior;
- keep generated scan reports and binaries out of the commit; and
- resolve review comments rather than hiding them in follow-up commits.

Maintainers may ask for a narrower rule or more negative tests when a detection would create noisy
accusations. Security-sensitive reports belong in GitHub's private vulnerability reporting flow
described in `SECURITY.md`.

## Release retries

Run the Release workflow from `main` after its CI passes. If a build failed before it saved the
release bundle, run Release with `tag` set to the existing version. For a later failure, rerun the
failed job. To retry with updated workflow code, supply `tag` and the original build run's ID as
`resume_run_id`. Build checkpoints are retained for 90 days.

Homebrew and Scoop publish in separate jobs. They skip identical manifests and refuse to replace
newer versions or conflicting manifests.

## Formatting

Run `make format` before submitting changes and `make format-check` to verify formatting. These
commands need Go, Node.js/npm, and [uv](https://docs.astral.sh/uv/); formatter versions are pinned
in the Makefile. The site package pins its own Prettier version. The project uses a 160-character
print width and default Markdown wrapping (preserve). Go uses gofmt, web/docs/configuration files use Prettier, Python uses Ruff, and
shell scripts use shfmt. Generated HTML reports are deliberately excluded: their inline CSS and
JavaScript are protected by hashes in the report's Content Security Policy. Regenerate sample
reports with the [benchmark runner](demo/README.md), then run `python3 site/check_docs.py` to check
their integrity. Inert parser fixtures also retain their exact source bytes.
