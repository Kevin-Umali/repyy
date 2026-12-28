# Contributing to repyy

Thank you for helping developers inspect unfamiliar repositories more safely. Contributions that
reduce false positives are as valuable as new detections.

## Before you start

- Install Git, GNU Make and the Go toolchain listed in [go.mod](go.mod). Put its `go` and `gofmt` on `PATH`.
- Use a platform that supports Go's race detector for `make check` and `make test`.
  Outside macOS, these checks require cgo and a C compiler.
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
make build
./bin/repyy version
make check
make security
```

The first build downloads missing Go modules. `make security` also needs network access
to fetch the pinned `govulncheck` tool and check the Go vulnerability database.

Install the [site dependencies](site/README.md#local-development) before running `hk check --all`
or working on the site. The site hooks use the project's Prettier and Astro executables.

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

Local runs store results and pinned checkouts in `${XDG_CACHE_HOME:-$HOME/.cache}/repyy/bench`
so scanning this repository does not include benchmark inputs. Set `BENCH_DIR` to override this location.
Use `make bench-noise BENCH_DIR=.bench` to reuse an existing checkout. Existing `.bench`
directories remain in scope for scans. CI uses `benchmark-results` for both checks and artifact upload.

The terminal shows a summary and any failures. Inspect `results.json` in the benchmark directory for each case's
findings and coverage. The check requires complete coverage even when the expected rule fires.
At baseline `51ec5a2`, `obfuscator-io` detected the expected behavior but failed the coverage check
because it skipped a dynamic string-table rotation. The current scanner resolves this fixture.

When changing a rule, review the individual additions and removals before
updating `scripts/hard_benchmark/expected.json`. Each entry records the rule, severity, relative
path, and line. Add a detection fixture and a benign control with each new detection.

To reproduce a shuffled scan, use the recorded seed with the built CLI. For example,

```sh
python3 scripts/hard_benchmark/run.py --binary bin/repyy --work "${XDG_CACHE_HOME:-$HOME/.cache}/repyy/bench" fixtures config --check --seed 42
```

Run `make bench-noise` to scan the eight clean repositories pinned in
`scripts/hard_benchmark/corpus.json`. This command fetches missing checkouts, enforces the
`max_high` budget, and writes scan times and counts to `noise/results.json` in the benchmark directory.
The Benchmark workflow runs both checks on pull requests that touch detection code.

### Update the web rule catalog

After changing the built-in Go rules, regenerate the Astro catalog and check the rendered site.
This step uses the [site's local tools](site/README.md#local-development).

```sh
go run ./cmd/repyy rules catalog --format json > site/src/data/rule-catalog.json
cd site
./node_modules/.bin/prettier --write src/data/rule-catalog.json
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

## Release recovery

Open **Actions → Prepare release → Run workflow** on `main`. Start with **diagnose**.
Read the run summary before retrying.

| Action | When to use it |
| --- | --- |
| `diagnose` | Find the pending PR, release status and saved build without changing GitHub. |
| `resume` | Continue a merged release after CI, signing, upload or verification failed. |
| `packages` | Retry failed Homebrew or Scoop jobs after verified publication. |
| `proposal` | Refresh the release PR when no merged release is pending. |

The workflow finds the merged PR even after later pushes to `main`. It checks the original
commit and selects the newest retained build for that version from the main Release workflow.
If the first build stopped before saving files, **resume** starts the build.
The daily cleanup removes a checkpoint once both publication and the successful
Release run are at least seven days old. Failed runs keep their checkpoints for up
to 90 days from upload. Retry package failures while the checkpoint is available.
Open **Actions → Release artifact retention** and leave `dry_run` checked to preview
cleanup. CI reports and Docker build records expire after seven days. Published
downloads are separate and stay available.

Recovery refuses to rebuild published releases or
nonempty drafts without a checkpoint. Inspect conflicting drafts or hashes before retrying.
Keep the pending label until publication succeeds.

For a known checkpoint, run **Release** on `main` with the existing `tag` and original
`resume_run_id`. Use **Re-run failed jobs** on the original run to repeat only failed stages
with the original workflow. The package jobs refuse conflicting manifests and older versions.

Run **Actions → CI → Run workflow** for a full check on demand. Release authorization
still requires successful push CI on the exact source. Rerun that push if it failed.

## Formatting

Run `make format` before submitting changes and `make format-check` to verify formatting. These
commands need Go, Node.js/npm, and [uv](https://docs.astral.sh/uv/); formatter versions are pinned
in the Makefile. The site package pins its own Prettier version. The project uses a 160-character
print width and default Markdown wrapping (preserve). Go uses gofmt, web/docs/configuration files use Prettier, Python uses Ruff, and
shell scripts use shfmt. Generated HTML reports are deliberately excluded: their inline CSS and
JavaScript are protected by hashes in the report's Content Security Policy. Use the
[benchmark runner](demo/README.md) for fresh reports in a separate output directory. The public demo
is an archived run. To verify the published sample locally, run `make site-build` and then
`python3 site/check_docs.py` against the built site. Inert parser fixtures also retain their exact source bytes.

### Release automation

Squash feature and fix PRs with conventional titles (`feat:`, `fix:`, or
`feat!:` for a breaking change). Release Please maintains one release PR on
`release-please--branches--main`, updating `Makefile`, `site/CHANGELOG.md`,
`cmd/repyy/main.go` (preserving the local `-dev` suffix), and
`.release-please-manifest.json`. The site reads the first numbered release in
`site/CHANGELOG.md` so Dokploy can build from `site/` alone. Review and merge
that PR through protected main.
The action only proposes PRs; the existing Release workflow creates tags and
publishes signed, attested, verified artifacts and package manifests.

On that release PR, CI checks the version bump in all three version files, validates the
new changelog section, and builds and checks the Astro site. Release Please owns the
changelog's Markdown formatting. Changing scanner code or any extra file fails the release
metadata check. Ordinary PRs keep their path-based checks, and pushes to main run the full
CI suite before tagging.

Before enabling the workflow, configure `REPYY_RELEASE_PR_TOKEN` as a dedicated
fine-grained token limited to this repository, with Contents and Pull requests
read/write access (and metadata read). A credential whose identity can open PRs
and trigger their CI is necessary. With the default `GITHUB_TOKEN`,
`opened`, `synchronize`, and `reopened` PR CI requires human approval; this
repository currently disables bot-created PRs through that token. Do not reuse the downstream package publisher
credential.

After successful push CI on the merged release PR, Prepare release dispatches
Release with that exact source SHA, even if main has advanced. Ordinary merges
do not publish. A main workflow controller must also have passed CI before a
release runs. After verified publication, Release clears the pending label and
runs Release Please again to include changes merged during publication.
See [Release recovery](#release-recovery) for manual retries.

Branch protection requires `CI passed` alongside the individual checks.
Merging the release PR authorizes publication.

The release proof uses an in-memory GitHub transport. The setup commands can still
download Go modules and the pinned action's `release-please@17.3.0` dependency.

```sh
python3 -m unittest discover -s scripts -p 'test_*.py'
go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12
validation_dir="$(mktemp -d)"
npm install --prefix "$validation_dir" release-please@17.3.0 --ignore-scripts --no-audit --no-fund
NODE_PATH="$validation_dir/node_modules" node scripts/prove-release-please.cjs
```

The offline proof uses the real strategy and updaters for successive feature and
fix commits: it exercises the real `createPullRequests` create/update logic against an
in-memory GitHub transport and verifies one PR number, combined notes, and
matching Makefile/changelog and CLI development versions. Live GitHub API behavior, credential permissions,
protected-branch review, and a full signed publication remain live integration
checks; this change does not publish a release to test them.
