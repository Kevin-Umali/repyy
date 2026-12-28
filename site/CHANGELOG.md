# Changelog

All notable changes are documented here. The project follows Semantic Versioning after the first published release.

<!-- prettier-ignore-start -->

## [0.10.2](https://github.com/Kevin-Umali/repyy/compare/v0.10.1...v0.10.2) (2026-12-28)


### Bug Fixes

* preserve scan coverage, protect credentials and report failures accurately ([#66](https://github.com/Kevin-Umali/repyy/issues/66)) ([ccb773d](https://github.com/Kevin-Umali/repyy/commit/ccb773d31e3defdce32296998f7af4572e9a1e98))

## [0.10.1](https://github.com/Kevin-Umali/repyy/compare/v0.10.0...v0.10.1) (2026-12-16)


### Bug Fixes

* speed up scans, stabilize findings, and correct report filters ([#63](https://github.com/Kevin-Umali/repyy/issues/63)) ([6986e97](https://github.com/Kevin-Umali/repyy/commit/6986e9733ffcff69065b421e9531a3986682fd98))

## [0.10.0](https://github.com/Kevin-Umali/repyy/compare/v0.9.0...v0.10.0) (2026-12-15)


### Features

* redesign the TUI, HTML report and site ([#58](https://github.com/Kevin-Umali/repyy/issues/58)) ([3a3e260](https://github.com/Kevin-Umali/repyy/commit/3a3e260f4a5d7b2eea65d33aa61840d6ac7b2913))


### Bug Fixes

* **site:** build from the site directory in Dokploy ([#59](https://github.com/Kevin-Umali/repyy/issues/59)) ([ce44475](https://github.com/Kevin-Umali/repyy/commit/ce444752f8d97e770bfaa414a29cf4a00764a9e2))

## [0.9.0](https://github.com/Kevin-Umali/repyy/compare/v0.8.0...v0.9.0) (2026-12-06)


### Features

* **scan:** add an opt-in private cache for repeat host scans ([e56ba15](https://github.com/Kevin-Umali/repyy/commit/e56ba150e83661fd64a00045a2c2a7b429a83f40))
* **scan:** detect disabled verification in package-manager configuration ([e56ba15](https://github.com/Kevin-Umali/repyy/commit/e56ba150e83661fd64a00045a2c2a7b429a83f40))


### Bug Fixes

* **scan:** resolve bounded literal JavaScript string-table rotations during static analysis ([e56ba15](https://github.com/Kevin-Umali/repyy/commit/e56ba150e83661fd64a00045a2c2a7b429a83f40))


### Performance Improvements

* **bench:** run 121 offline cases in one scanner invocation ([e56ba15](https://github.com/Kevin-Umali/repyy/commit/e56ba150e83661fd64a00045a2c2a7b429a83f40))
* **scan:** speed up full repository scans and reduce high-severity noise ([e56ba15](https://github.com/Kevin-Umali/repyy/commit/e56ba150e83661fd64a00045a2c2a7b429a83f40))
* **site:** skip redundant visibility updates while filtering rules ([e56ba15](https://github.com/Kevin-Umali/repyy/commit/e56ba150e83661fd64a00045a2c2a7b429a83f40))

<!-- prettier-ignore-end -->

## [Unreleased]

## [0.8.0] - 2026-11-26

### Added

- Add `repyy guard`, a pre-command hook for any agent harness. It scans the
  repository a `git clone`, package install, editor open, or `docker compose up`
  would touch, and exits `2` to block the command. It fails closed: an incomplete
  scan, unreadable hook input, or a misconfigured hook also blocks. The agent
  skill page shows hook settings for Claude Code, Codex, and Gemini CLI, with
  timeouts longer than the guard's own scan limit.
- Add `repyy mcp`, a stdio MCP server with `scan_repository` and `explain_rule`
  tools. It runs tool calls concurrently, and a client can cancel them.
- Add opt-in `repyy scan --registry-check`, which looks up declared npm and PyPI
  packages on their public registries. `PKG-010` reports newly published or rarely
  used packages. `PKG-011` reports packages that are missing, unpublished, or
  replaced by npm's security placeholder. Scans stay offline without the flag.
- Add `EXEC-007` for a `Function` constructor handed `require`, the loader used by
  fake job-interview repositories, and `OBFS-010` for obfuscator.io output.
- Detect Python `exec` of decoded payloads, variation-selector and tag-character
  payloads, `data:` imports, literal-concatenated `require`, constructor-chain access
  to `Function`, agent instructions that pipe the environment to the network or hide
  actions from the user, `direnv` remote sources, PHP superglobal execution, and
  editor tool paths redirected into the repository.
- Show a real findings queue in the README and docs overview. The CLI reference
  also shows the Home workspace chooser and an opened finding.
- Suppress a reviewed finding by `rule` and `path` as well as by `fingerprint`.
  A path is a file, a glob, or `dir/**`, so the suppression survives line edits.
  Every suppression still needs a `reason` and may set `expires`.
- Add `repyy scan --profile balanced|comprehensive`. `balanced`, the default,
  tiers capabilities against threats. `comprehensive` keeps every capability at
  its rule severity for audits. Docker scans pass the profile to the worker.
- Add `make bench` and a Benchmark workflow. They fail when a benign control
  raises a high finding, fixture recall falls, or high findings on eight clean
  repositories pinned by commit exceed a budget of 30. The 0.8.0 baseline is 26.
- Add a sticky release banner to the landing page and docs.

### Changed

- Report capabilities separately from threats. Process launch, dynamic code and
  imports, deserialization, network and cookie access, decoding, and host lookups
  alone report at medium. They stay high beside a threat signal in the same file,
  such as obfuscation, staged execution, or a known indicator, and in files that run
  automatically, such as `setup.py`, `build.rs`, and tool configuration. Decoding
  keeps code execution in the same file high. On eight popular open-source
  repositories, high findings fall from 1,165 to 26 with the same malware recall.
- Report GitHub Actions pinned to a tag or branch (`CICD-003`) at medium. They are
  hardening advice for the repository owner and no longer block `repyy guard`.
- Report MCP servers that a package runner starts from a pinned version, devcontainer
  commands that run inside the container without a download, and launches of `git`,
  compilers, and formatters by literal name at medium.
- Report `file:`, `link:`, and Cargo `path` dependencies that stay inside the
  repository at low. Their code is part of the scan.
- Apply path context to every finding. Manifest and archive findings in tests,
  examples, and documentation now downgrade like content findings. Threats that run
  code keep their severity in test files.
- Scan files in parallel within a fixed memory budget, and skip rules whose required
  literals a file or line lacks. Reports are unchanged, and scans of large
  repositories run up to 13 times faster.
- Update built-in rules to `2026.11.26`.
- Use the embedded intelligence snapshot without a warning when the local cache is
  older than it. Every scan after an upgrade previously reported a stale cache.
- Make the website the primary documentation. Correct command examples, describe
  scan limits, and update release verification guidance.
- Lead the docs overview with installation and a first scan, with direct links
  for common follow-up tasks. Rank search results by relevance.
- Separate guide navigation, article content, and the section outline in the docs layout.
- Link the Repyy skill and future release notes directly to the website.
- Move rule catalog updates and release retry instructions to `CONTRIBUTING.md`.
- Move the independent review brief and intelligence maintenance instructions into their Astro guides.
- Generate a Content Security Policy for the Astro pages and document the Dokploy setup.

### Removed

- Remove the old Markdown guides from `docs/`.

### Fixed

- Stop reporting ordinary JavaScript `function(` and method calls named `exec` as
  dynamic execution (`EXEC-001`).
- Stop reporting Python parenthesized `from` imports as runtime imports (`IMPORT-001`).
- Stop reporting invisible characters in translation catalogs and a byte-order
  mark at the start of a file as hidden code (`UNICODE-001`).
- Stop matching provider key formats in any letter case (`SECRET-002`), emulator
  and CI names inside other words (`EVADE-001`), `FormData` handling as credential
  theft (`EXFIL-002`), and package manifests or CI workflows as agent configuration
  (`AGENT-001`).
- Keep lines aligned when a string continues across a line break, so code rules
  report the right line.
- Build the changelog when Dokploy receives only the `site/` directory.

## [0.7.3] - 2026-11-20

### Added

- Open the interactive terminal interface by default, with workspaces for users,
  developers, and agents. Prompt for a repository or saved report when needed.
- Review findings with search, severity filters, evidence locations, and coverage.
  Export the full report to HTML, JSON, or SARIF from the same session.

### Changed

- Preserve explicit output formats and noninteractive behavior for scripts and CI.
- Build the CLI and sandbox with Go 1.27.4.

### Fixed

- Verify release attestations with the exact workflow identity and source ref
  using compatible GitHub CLI flags.

## [0.7.2] - 2026-11-11

### Added

- Add `AGENT-003` for English instruction patterns hidden in HTML and SVG,
  including explicit near-matching colors. Bound parsing, retain source ranges,
  and downgrade findings in examples and fixtures.
- Teach agent skills to treat visible or hidden text in viewed images and
  screenshots as untrusted data, including PNG, JPEG, WebP, GIF, and SVG.
  Raster pixel analysis and OCR remain outside the scanner.

### Changed

- Run CI checks in parallel, reuse the Linux smoke binary for benchmarks, and gate
  releases on fuzzing and CodeQL. Give fuzz targets fixed execution budgets and
  preserve their logs and corpus cache.
- Save release builds before publication so failed signing, verification, or
  package updates can resume the same version without moving tags or replacing
  published files. Start release preparation after successful main CI.
- Require Go 1.27.3 and update the digest-pinned sandbox builder to use the
  [v2-backed `encoding/json` implementation](https://go.dev/blog/jsonv2)
  while preserving existing JSON behavior.

### Fixed

- Update Brotli to 1.2.7 to fix [GO-2026-6888](https://pkg.go.dev/vuln/GO-2026-6888),
  which can cause excessive allocations during decompression.

## [0.7.1] - 2026-10-27

### Fixed

- Write a Sigstore bundle when signing release checksums with Cosign 3, and
  verify the bundle before checking downloaded artifacts. Retain verification
  support for older releases with detached signatures and certificates.
- Render the website changelog and its version navigation from this file so
  release additions and fixes stay in sync with the documentation design.
- Publish the scanner and skill improvements prepared as v0.7.0 under v0.7.1;
  the v0.7.0 tag failed checksum signing before publishing a GitHub release or
  downloadable release assets. Its sandbox container was already pushed and signed.

## [0.7.0] - 2026-10-27

### Added

- Detect executable Python `.pth` startup lines and startup customization modules,
  including entries in locally available wheels, with contextual review findings.
- Add exact-version indicators for the October `@subql/common`, LiteLLM, and
  Tensorlake compromises, including Tensorlake's native packages.
- Add `repyy-explain` to explain saved reports and verify selected findings against
  matching source, `repyy-review` for a manual second opinion on scan gaps, and
  `repyy-intel` for exact package/version and file-hash indicator checks.
- Improve the main `repyy` skill with built-in questions for missing targets/goals,
  helper recommendations and a manual fallback when the CLI or a helper is absent.
- Treat standalone `SKILL.md` files as agent instructions during scans.
- Add bounded Python remote-response review through simple aliases and response
  reads into dynamic execution or compilation, with source and sink locations.

### Changed

- Revise behavioral rules to `2026.10.27` and embedded intelligence to `2026-10-27.1`.
- Remove unverified Windows Sandbox, UTM, and QEMU recipes and future VM-backend
  claims; describe Docker controls and test evidence without implying proven isolation.

### Fixed

- Reject oversized ZIP64 size declarations before signed conversion and check
  remaining expansion budget before adding archive entry sizes.
- Preserve Python response-flow tracking across equality expressions, and mark
  undecodable `.pyw` files as incomplete coverage.
- Detect `.pth` startup imports after a UTF-8 BOM and across Python-supported line
  endings, while preserving raw bytes for other checks and file hashes.
- Stage individual approved artifacts in a narrow directory before scanning,
  instead of passing unsupported file targets directly to the CLI.
- Pin the website build to Node 24.22.1 for the
  [Brotli decoder security fix](https://nodejs.org/en/blog/vulnerability/october-2026-security-releases).
- Require Go 1.26.10 and update the digest-pinned Docker builder for the
  [compromised-intermediate-certificate fix](https://pkg.go.dev/vuln/GO-2026-6809).
- Update Vite to 8.3.5 for the
  [Windows editor-command check fix](https://github.com/vitejs/launch-editor/security/advisories/GHSA-587h-7wmj-h5pm).
- Update Astro to 7.4.2 and resolve npm audit findings with fast-uri 3.1.9,
  Undici 8.12.3 and Zod 4.6.7.

## [0.6.0] - 2026-09-26

### Added

- Add sourced package indicators for `process-log`, `cdn-icon-fetch`, and
  `vite-tsconsole-log`, preserving exact affected Axios versions.
- Add bounded, data-only JavaScript literal recovery and conservative
  same-function Axios response-to-execution correlation with source and sink
  locations. Unsupported decoding remains visible as incomplete coverage.
- Publish a versioned behavioral rule catalog and a rules reference for the
  existing documentation site.
- Add a bounded maintainer ingestion path for paginated GitHub malware
  advisories and pinned OpenSSF OSV reports, including alias deduplication,
  withdrawal/correction audit output, provenance, exact versions, and a hard
  candidate-size check against the 16 MiB updater limit.

### Changed

- Refresh the public demo with eleven inert paired cases scanned by the 0.6.0 preview code. Keep pinned real-corpus observations as context and label current-version corpus measurements as pending.
- Bound Git diagnostics, TAR expansion, and text line indexing; read nested npm v1 lockfile dependencies and index manifest locations in one pass.
- Consolidate scanner tests by behavior, replace self-referential rule and catalog checks with observable scan expectations, and keep edge-case and benign-control coverage in the relevant suites.
- Clarify the security boundary and release evidence in the guides and website, with clearer starting paths for first-time reviewers, CLI users, and security reviewers.
- Reduce weak findings in generated vendor bundles while retaining secrets,
  confirmed indicators, and correlated behavior.

### Fixed

- Sanitize progress targets and withhold authenticated Git diagnostics; encode Docker bind mounts correctly for paths containing commas or quotes.
- Preserve executable context in ordinary files named like rule or signature sources, and handle top-level module Axios flows and aliased table mutation conservatively.
- Correct documentation navigation links and labels, and serve the site favicon.
- Keep safe exact lockfile versions outside a narrowly affected advisory from
  being described as confirmed compromise; label eligible unlocked ranges as
  potential exposure.

## [0.5.3] - 2026-09-19

### Fixed

- Build the Astro documentation site before the release workflow validates its
  generated routes and artifacts, and refresh the npm lockfile for clean installs.
- Require successful main-branch CI for the exact release commit before the prepare
  workflow creates a tag or dispatches publication.
- Publish the scanner and documentation changes prepared as v0.5.2 under v0.5.3;
  the protected v0.5.2 tag failed its pre-publication gate and produced no release
  or downloadable assets.

## [0.5.2] - 2026-09-19

### Added

- Detect VS Code workspace commands, JSONC extension recommendations, automatic
  devcontainer or command-line extension installation, packaged VSIX files,
  devcontainer features, editor trust overrides, and multiline agent/MCP hooks.
- Detect additional devcontainer lifecycle commands, direnv and Nix shell hooks,
  host package/global-tool installers, scripted font installation, opaque or
  malformed binary fonts (including bounded WOFF/WOFF2 decompression), executable
  TrueType instruction tables, active SVG glyph content, repository-managed
  pre-commit hooks, and expanded
  operating-system startup persistence surfaces.
- Detect encoded PowerShell, Windows proxy-execution utilities, staged downloads,
  CMake/Meson/Bazel/Make command hooks, service and daemon persistence, PDF active
  actions, Office macros/external relationships/DDE fields, and executable VSIX
  activation capabilities or installation scripts.

### Changed

- Scope release workflow write permissions to the publishing jobs and pin sandbox base images by digest, following the first OpenSSF Scorecard assessment.
- Link directly to private vulnerability reporting from the security policy.
- Publish v0.5.1 verification evidence and standalone demo links; refresh public samples with the verified release binary and pin fixture evidence links to the release tag.
- Make benchmark subprocess exit-code handling explicit and organize its imports.
- Migrate the complete landing page and documentation site from hand-authored HTML to a static Astro and TypeScript build while preserving public routes, content, metadata, accessibility, interactions, and the existing visual design.
- Generate cross-guide search data during the Astro build, preserve sample-report bytes and CSP hashes as public assets, and update validation, CI, Make targets, and repository links for the generated static site.
- Bump the embedded rules revision to `2026.09.19` for the expanded installation
  and automatic-execution coverage.

### Fixed

- Scan extensionless executable and shebang scripts for staged downloads; preserve
  quoted paths containing spaces, ignore quoted/commented downloader examples,
  correlate nested execution wrappers, recognize default curl/wget filenames, and
  retain executable modes for scripts nested in ZIP or tar archives.
- Reject malformed, overlapping, duplicate, over-expanding, or invalidly compressed
  SFNT, TTC, WOFF, and WOFF2 font tables; accept bounded WOFF2 collection
  directories; apply structural table checks after WOFF/WOFF2 decompression; and
  validate conservative decoded-size lower bounds while keeping font and every
  embedded-SVG document's decompression bounded.
- Parse PDF names, comments, strings, and stream delimiters without treating passive
  content as actions; correlate document-open and additional actions independently
  of indirect-object order; reconstruct split/encoded Office DDE fields without
  joining unrelated fields; and identify renamed macro projects from package metadata.
- Parse escaped VSIX capability keys and executable `main`/`browser` entry points
  while limiting activation and lifecycle checks to the extension's canonical
  manifest, so bundled dependency manifests do not produce extension-level findings.
- Preserve test, example, and evidence context from outer archive paths when
  classifying findings inside Office, VSIX, font, and other nested packages.
- Run the required platform build checks for documentation-only pull requests so branch protection can resolve every required check.

## [0.5.1] - 2026-09-15

### Added

- Build identity with scanner commit, builder, source, Go version, build date, and rules revision.
- Trust, verification, security-testing, and project-story guides, plus an independent-review brief.
- Eight bounded fuzz targets, including valid and malformed archives, nested archives, traversal paths, and resource-limit cases.
- An inert paired benchmark with generated terminal, JSON, and offline HTML reports and direct fixture, rule, and regression links.
- Release provenance, platform-specific container SBOM attestations, draft-download verification, and Scorecard configuration.
- CodeQL security analysis for GitHub Actions workflows alongside the existing Go analysis.
- Repository formatting commands matching the maintainer's VS Code Prettier settings and generated-report CSP integrity checks.

### Changed

- Reorganize the landing page around reviewing unfamiliar assignments while preserving the original coverage-limit design.
- Use conservative human decision labels while retaining schema-1 machine verdicts and exit-code behavior.
- Record host/Docker scan mode per repository; show unavailable local commits and unknown legacy metadata explicitly in HTML reports.
- Publish Homebrew and Scoop manifests only after release verification succeeds; validate both manifest versions before either update.
- Version the benchmark as 1.1.0: replace the misleading quoted startup expectation with a harmless local dynamic import, preserving the original marker.
- Bump the rules revision to `2026.09.15` for the folder-open detection correction.

### Fixed

- Keep documentation navigation aligned with the section being read during scrolling, anchor navigation, and viewport changes.
- Keep the active documentation link visible within the desktop sidebar without moving the document.
- Recognize the quoted JSON `runOn` property in automatic folder-open tasks without flagging the paired manual-task control.
- Surface temporary checkout, authentication-file, and forced-container cleanup failures; preserve findings when checkout cleanup makes a scan incomplete.
- Prevent horizontal overflow from the offline report's mobile controls.

Release provenance, SBOM attestations, and Scorecard configuration require successful GitHub workflow runs before being presented as verified public evidence.

## [0.5.0] - 2026-09-13

### Added

- Added opt-in Docker isolation with separate networked HTTPS fetch and
  network-disabled scan stages, digest-pinned release images, and host-rendered
  reports. VM workflows remain documented manual options.
- Added detailed web and Markdown guides for installation, CLI usage,
  configuration, detection coverage, intelligence, Docker, Windows Sandbox,
  macOS/Linux VM workflows, and the optional AI agent skill.
- Added a manually dispatched release workflow that validates the version in
  `Makefile` and the changelog before creating a tag and publishing assets.
- Added inert adversarial fixtures and static SVG active-content checks for
  scripts, event handlers, and JavaScript links; no fixture payload is run.
- Added supply-chain review for npm aliases, overrides, and additional dependency scopes,
  pip/uv indexes, Bundler mirrors, Go workspace replacements, Cargo build
  scripts and source overrides, Composer repositories/plugins, JVM wrapper
  distributions, NuGet feeds, and MSBuild commands.
- Added GitHub workflow review for upstream artifacts in privileged jobs,
  low-trust cache writes, and pull requests on self-hosted runners.

### Changed

- Aligned generated offline HTML reports with the site design, keyboard view
  controls, per-repository counts, source links, and a readable no-JavaScript
  fallback.
- Write report files through a private temporary file and atomic rename with
  restrictive permissions.
- Made Docker isolation fail closed when Docker or the matching signed image is
  unavailable. Docker accepts local paths and HTTPS remotes, and rejects SSH
  remotes and `--keep-workdir`.
- Reorganized the documentation site around a concise hub, focused guides,
  visible back navigation, and bundled cross-guide search that works offline.
- Run relevant CI jobs after changed-file detection, cancel superseded pull
  request runs, cache sandbox image layers, lint workflows, and smoke-test CLI
  builds on Linux, macOS, and Windows.
- Parse centrally managed NuGet versions in `Directory.Packages.props` and
  inspect project-local `.bundle/config` instead of skipping that directory.
- Organize supply-chain, CI workflow, and SVG detectors in focused scan
  subpackages with their tests, and separate archive and repository inspection
  from the core scan loop. Cargo build-script inventory stays local to each scan.
- Serve the static site through directory-index routes such as `/docs/` and
  `/coverage/`, and use those clean URLs in navigation and search.

### Fixed

- Preserve successful targets when another target is incomplete, return exit
  code `2` for incomplete coverage, and keep each target's original name,
  order, remote URL, and revision.
- Preserve partial Docker findings when coverage is incomplete and reject saved
  reports whose verdict conflicts with their findings or coverage.
- Filter findings across all recorded file locations and show a redacted
  backend failure reason in incomplete reports.
- Ignore inherited Git environment overrides and restrict clone transports to
  the requested HTTPS or SSH protocol; document Git's untrusted `.git`
  boundary.
- Resolve symlinked repository roots; bound and confine Git metadata reads;
  reject spoofed trusted-registry hosts and archive-link traversal; report
  undecodable source as incomplete; and redact source-derived report fields.
- Match rule paths without case sensitivity and treat common mixed-case and
  alternate-format agent instruction files as active instructions.
- Inspect decoded multiline workflow commands for untrusted event interpolation
  and secret egress, and report unreadable supply-chain configuration as
  incomplete coverage.

## [0.4.0] - 2026-09-12

### Added

- Added self-contained offline HTML scan reports with a semantic, accessible
  light review layout, focused review queue, filtering, file views, coverage
  details, redacted matched lines, exact remote source links, and print styling.
- Added `repyy report` for rendering existing JSON scans and `repyy rules
explain` for offline rule guidance.
- Added complete, bounded occurrence locations and review dispositions while
  retaining the version 1 report schema and legacy finding fields.
- Added terminal detail, grouping, display-filter, progress, and color controls.

### Changed

- Prioritize actionable terminal findings, print remediation, summarize hidden
  contextual results, and update interactive progress in place.
- Apply centralized file-role and rule-scope policy across executable,
  manifest, CI, generated, dependency, test, documentation, evidence, and
  archive content.
- Distinguish process API imports from actual invocation, use structured GitHub
  Actions inspection, and require nearby execution for entropy findings.
- Preserve verdict, `--fail-on`, exit-code, offline, and privacy behavior.

### Fixed

- Avoid identifier-substring matches such as `runConvexFunction`, quoted-token
  matches such as `"process.env"`, and weak generated-file noise while retaining
  strong indicators.

## [0.3.2] - 2026-09-12

### Added

- Show immediate and periodic file, byte, and elapsed-time progress during
  terminal scans, while keeping JSON and SARIF output clean.

### Changed

- Skip common generated and cache directories by default, including Convex,
  Expo, Next.js, Turbo, CocoaPods, and Xcode build output.
- Avoid repeatedly rescanning whole files during long-line entropy checks,
  substantially improving scans of large repositories.
- Publish Homebrew installs as a Cask and document the explicit `--cask`
  command.
- Skip GoReleaser snapshot validation for documentation-only changes.

## [0.3.1] - 2026-09-12

- Publish a Homebrew Formula for the CLI instead of an unsigned Cask, avoiding
  macOS quarantine failures without bypassing Gatekeeper.

## [0.3.0] - 2026-09-12

### Added

- Added explicit signed intelligence lifecycle commands: `intel status`,
  `intel update`, and `intel rollback`.
- Added signature verification, strict snapshot validation, downgrade
  protection, a content-addressed last-known-good cache, and embedded fallback.
- Added Homebrew and Scoop publishing plus native `.deb`, `.rpm`, and `.apk`
  release packages, so installing a release does not require Go.
- Added release-time snapshot signing and binary smoke checks.
- Added ruleset and intelligence-snapshot identity to scan reports.

### Privacy

- Normal scans and status checks remain offline. Intelligence updates download
  two public release assets and never upload source, paths, findings, hashes, or
  telemetry.

## [0.2.2] - 2026-09-12

- Recognize inline scanner signature tables as detection definitions instead of
  executable malware.
- Apply context and confidence handling to long-line and entropy findings.

## [0.2.1] - 2026-09-12

- First public release of the local, read-only multi-repository scanner.
- Added terminal, JSON, and SARIF reports, configurable rules, expiring
  suppressions, bounded archive inspection, and safe temporary remote clones.
- Added offline package and SHA-256 intelligence with source, description,
  affected-version, and snapshot details.
- Added coverage for install hooks, supply-chain behavior, obfuscation,
  backdoors, reverse shells, credential theft, exfiltration, miners, CI/editor
  configuration, containers, Git metadata, and social engineering.
- Closed sub-pattern gaps in Git hooks, CI/CD, editor configuration, JavaScript
  obfuscation, reverse shells, containers, sensitive reads, and package bins.
- Reduced false positives for private IPs, generated files, and SHA-pinned actions.
- Added idiomatic Go documentation for exported production declarations.
- Added the optional repyy AI skill and documented installation with the
  `skills` CLI.

[0.5.3]: https://github.com/Kevin-Umali/repyy/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/Kevin-Umali/repyy/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/Kevin-Umali/repyy/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/Kevin-Umali/repyy/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/Kevin-Umali/repyy/compare/v0.3.2...v0.4.0
[0.3.2]: https://github.com/Kevin-Umali/repyy/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/Kevin-Umali/repyy/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/Kevin-Umali/repyy/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/Kevin-Umali/repyy/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/Kevin-Umali/repyy/releases/tag/v0.2.1
