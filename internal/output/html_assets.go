package output

const htmlScript = `(() => {
  document.documentElement.classList.add('js');
  const cards = [...document.querySelectorAll('[data-finding]')];
  const controls = [...document.querySelectorAll('[data-filter]')];
	const empty = document.querySelector('[data-empty]');
  const apply = () => {
    const values = Object.fromEntries(controls.map((el) => [el.dataset.filter, el.dataset.filter === 'search' ? el.value.toLowerCase() : el.value]));
    let visible = 0;
    for (const card of cards) {
      const matches = (!values.search || card.dataset.search.includes(values.search)) &&
        (!values.severity || card.dataset.severity === values.severity) &&
		(!values.confidence || card.dataset.confidence === values.confidence) &&
		(!values.disposition || (values.disposition === 'actionable' ? card.dataset.disposition !== 'informational' : card.dataset.disposition === values.disposition)) &&
		(!values.category || card.dataset.category === values.category) &&
		(!values.rule || card.dataset.rule === values.rule) &&
        (!values.file || card.dataset.file.split('\n').includes(values.file));
      card.hidden = !matches;
      if (matches) visible++;
    }
    for (const repo of document.querySelectorAll('.repo')) {
      const repoCards = [...repo.querySelectorAll('[data-finding]:not([hidden])')];
      const repoFiles = new Set(repoCards.flatMap((card) => card.dataset.file.split('\n').filter(Boolean)));
      for (const row of repo.querySelectorAll('[data-file-row]')) row.hidden = !repoFiles.has(row.dataset.file);
      const count = repo.querySelector('[data-repo-visible-count]');
      if (count) count.textContent = String(repoCards.length);
    }
    document.querySelector('[data-visible-count]').textContent = String(visible);
	empty.hidden = visible !== 0;
  };
  for (const control of controls) control.addEventListener(control.tagName === 'INPUT' ? 'input' : 'change', apply);
	document.querySelector('[data-reset]').addEventListener('click', () => {
		for (const control of controls) control.value = control.dataset.filter === 'disposition' ? 'actionable' : '';
		apply();
	});
  const setView = (selected) => {
    for (const section of document.querySelectorAll('[data-view-panel]')) section.hidden = section.dataset.viewPanel !== selected;
    for (const candidate of document.querySelectorAll('[data-view]')) {
      const active = candidate.dataset.view === selected;
      candidate.setAttribute('aria-pressed', String(active));
    }
  };
  const viewButtons = [...document.querySelectorAll('[data-view]')];
  for (const button of viewButtons) {
    button.addEventListener('click', () => setView(button.dataset.view));
    button.addEventListener('keydown', (event) => {
      if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
      event.preventDefault();
      const next = viewButtons[(viewButtons.indexOf(button) + (event.key === 'ArrowRight' ? 1 : -1) + viewButtons.length) % viewButtons.length];
      next.focus();
      setView(next.dataset.view);
    });
  }
  setView('findings');
  apply();
})();`

const htmlStyle = `:root {
  color-scheme: light dark;
  --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  --mono: ui-monospace, "SF Mono", SFMono-Regular, Menlo, Consolas, monospace;
  --bg: #fbfaf7;
  --pane: #f2f1ec;
  --field: #fff;
  --text: #1d1d1f;
  --dim: #5c5b63;
  --faint: #6f6e75;
  --rule: #e2e0da;
  --rule-strong: #c4c2bb;
  --accent: #b0522c;
  --critical: #c62828;
  --high: #b0522c;
  --medium: #8a6a00;
  --low: #2f5f8f;
  --ok: #2e7d32;
  font: 100%/1.55 var(--sans);
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #08080a;
    --pane: #0f0f11;
    --field: #131315;
    --text: #eeece6;
    --dim: #9a9892;
    --faint: #85848b;
    --rule: #232326;
    --rule-strong: #38383d;
    --accent: #f1b199;
    --critical: #ff7b72;
    --high: #f1b199;
    --medium: #e6c56b;
    --low: #93b7dc;
    --ok: #8fd19e;
  }
}
* { box-sizing: border-box }
html { background: var(--bg); -webkit-font-smoothing: antialiased; -moz-osx-font-smoothing: grayscale }
body { margin: 0; background: var(--bg); color: var(--text) }
main { width: min(100% - 2rem, 1040px); margin: 0 auto; border-inline: 1px solid var(--rule) }
.skip-link { position: fixed; top: .75rem; left: .75rem; z-index: 100; padding: .55rem .8rem; border-radius: 6px; background: var(--text); color: var(--bg); font: .875rem var(--mono); transform: translateY(-200%) }
.skip-link:focus { transform: translateY(0) }
h1, h2, h3, h4, p { margin-top: 0 }
h1 { margin-bottom: 1.25rem; font-size: clamp(2rem, 5vw, 3.25rem); font-weight: 400; line-height: 1.08; letter-spacing: -.025em; text-wrap: balance }
h2 { margin-bottom: .5rem; font-size: 1.5rem; font-weight: 400; line-height: 1.25; letter-spacing: -.015em }
h3 { margin-bottom: .45rem; font-size: 1.0625rem; font-weight: 500; line-height: 1.4; text-wrap: pretty }
h4 { margin: 1.25rem 0 .4rem; font: 500 .75rem/1.4 var(--mono); letter-spacing: .06em; text-transform: uppercase; color: var(--dim) }
a { color: var(--accent); text-underline-offset: .2em; text-decoration-thickness: from-font }
code, pre, .mono { font-family: var(--mono) }
.band { position: relative; padding: 2.5rem clamp(1rem, 4vw, 2.75rem); border-top: 1px solid transparent; border-image: conic-gradient(var(--rule) 0 0) 1 / 1px 0 0 / 0 100vw }
.band::before, .band::after { position: absolute; top: -5px; width: 9px; height: 9px; background: linear-gradient(var(--rule-strong) 0 0) center / 1px 100% no-repeat, linear-gradient(var(--rule-strong) 0 0) center / 100% 1px no-repeat; content: "" }
.band::before { left: -5px }
.band::after { right: -5px }
.eyebrow { display: flex; align-items: center; gap: .6rem; margin-bottom: .85rem; color: var(--dim); font: 500 .75rem/1.4 var(--mono); letter-spacing: .06em; text-transform: uppercase }
.eyebrow::before { flex: none; width: 7px; height: 7px; background: var(--accent); content: "" }
.brand { display: flex; align-items: baseline; gap: .75rem; margin-bottom: 3rem; font: 500 1rem/1 var(--mono) }
.brand span { color: var(--accent) }
.brand small { color: var(--faint); font-size: .8125rem; font-weight: 400 }
.lede { max-width: 62ch; margin-bottom: 2rem; color: var(--dim) }
.cells { display: grid; gap: 1px; margin: 0; padding: 1px }
.cells > div { min-width: 0; padding: .85rem 1rem; outline: 1px solid var(--rule) }
.cells dt { color: var(--faint); font: 500 .6875rem/1.4 var(--mono); letter-spacing: .06em; text-transform: uppercase }
.cells dd { margin: .3rem 0 0; overflow-wrap: anywhere }
.meta { grid-template-columns: repeat(auto-fit, minmax(10.5rem, 1fr)); font: .8125rem/1.5 var(--mono) }
.meta .wide { grid-column: 1 / -1 }
.review-controls { display: none; position: sticky; top: 0; z-index: 10; padding: .9rem clamp(1rem, 4vw, 2.75rem); background: color-mix(in srgb, var(--bg) 90%, transparent); border-bottom: 1px solid var(--rule); backdrop-filter: blur(16px) saturate(140%) }
.js .review-controls { display: block }
.controls-row { display: flex; flex-wrap: wrap; align-items: center; gap: .75rem 1rem; margin-bottom: .75rem }
.view-switch { display: inline-flex; border: 1px solid var(--rule-strong); border-radius: 6px; overflow: hidden }
.view-switch button { min-height: 2.25rem; padding: .3rem .9rem; border: 0; border-radius: 0; background: transparent; color: var(--dim); font: .875rem var(--mono) }
.view-switch button + button { border-left: 1px solid var(--rule-strong) }
.view-switch button[aria-pressed=true] { background: var(--pane); color: var(--text); box-shadow: inset 0 -2px 0 var(--accent) }
.count { color: var(--dim); font: .8125rem var(--mono); font-variant-numeric: tabular-nums }
.filters { display: grid; grid-template-columns: minmax(14rem, 1fr) auto auto; gap: .5rem }
.filters input, .filters select { min-width: 0; min-height: 2.5rem; padding: .45rem .7rem; border: 1px solid var(--rule-strong); border-radius: 6px; background: var(--field); color: var(--text); font: 1rem var(--sans) }
.more-filters { grid-column: 1 / -1 }
.more-filters-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: .5rem; margin-top: .65rem }
summary { width: fit-content; color: var(--accent); cursor: pointer; font: .8125rem/1.6 var(--mono); list-style: none }
summary::-webkit-details-marker { display: none }
summary::before { display: inline-block; width: 1.25em; content: "+" }
details[open] > summary::before { content: "\2212" }
button { cursor: pointer; font: inherit }
.reset { margin-top: .65rem; padding: .2rem 0; border: 0; background: transparent; color: var(--accent); font: .8125rem var(--mono) }
@media (hover: hover) and (pointer: fine) {
  .view-switch button:hover { color: var(--text) }
  summary:hover, .reset:hover { text-decoration: underline; text-underline-offset: .2em }
}
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px }
.repo-head { display: flex; justify-content: space-between; align-items: start; gap: 1.5rem 2rem }
.repo-head h2 { font-family: var(--mono); font-size: 1.375rem; letter-spacing: 0; overflow-wrap: anywhere }
.verdict { display: inline-flex; flex: none; align-items: center; gap: .55rem; padding: .35rem .7rem; border: 1px solid currentColor; border-radius: 6px; color: var(--dim); font: .8125rem/1.4 var(--mono) }
.verdict::before { width: 7px; height: 7px; background: currentColor; content: "" }
.findings-detected { color: var(--critical) }
.review-required { color: var(--accent) }
.no-relevant-findings-detected { color: var(--ok) }
.scan-incomplete { color: var(--medium) }
.facts { display: flex; flex-wrap: wrap; gap: .2rem 1.25rem; margin-bottom: .75rem; color: var(--dim); font: .8125rem/1.6 var(--mono) }
.facts code { overflow-wrap: anywhere }
.reason { max-width: 65ch; margin-bottom: 1.75rem; text-wrap: pretty }
.summary { grid-template-columns: repeat(4, minmax(0, 1fr)) }
.summary dd { font: 400 2.25rem/1.05 var(--sans); letter-spacing: -.02em; font-variant-numeric: tabular-nums }
.breakdown { display: flex; flex-wrap: wrap; gap: .25rem 1rem; margin: 1rem 0 0; color: var(--dim); font: .8125rem/1.6 var(--mono); font-variant-numeric: tabular-nums }
.sev-critical { color: var(--critical) }
.sev-high { color: var(--high) }
.sev-medium { color: var(--medium) }
.sev-low { color: var(--low) }
.coverage-state { display: flex; flex-wrap: wrap; align-items: center; gap: .4rem 1rem; margin-bottom: 1rem; font: .875rem/1.5 var(--mono) }
.coverage-state strong { display: inline-flex; align-items: center; gap: .5rem; font-weight: 400 }
.coverage-state strong::before { width: 7px; height: 7px; background: currentColor; content: "" }
.complete { color: var(--ok) }
.partial { color: var(--medium) }
.ticks { display: flex; gap: 3px; align-items: stretch; height: 2rem; margin: 0 0 .75rem; --hit: var(--accent) }
.ticks i { flex: 0 1 3px; min-width: 1px; background: var(--rule-strong) }
.ticks .hit { background: var(--hit) }
.ticks .skip { background: repeating-linear-gradient(var(--faint) 0 3px, transparent 3px 6px) }
.ticks[data-hit=critical] { --hit: var(--critical) }
.ticks[data-hit=high] { --hit: var(--high) }
.ticks[data-hit=medium] { --hit: var(--medium) }
.ticks[data-hit=low] { --hit: var(--low) }
.legend { display: flex; flex-wrap: wrap; gap: .25rem 1.5rem; margin: 0; color: var(--dim); font: .8125rem/1.6 var(--mono); font-variant-numeric: tabular-nums }
.legend span { display: inline-flex; align-items: center; gap: .5rem }
.legend span::before { width: 3px; height: .9rem; background: var(--rule-strong); content: "" }
.legend .hit::before { background: var(--hit, var(--accent)) }
.legend .skip::before { background: repeating-linear-gradient(var(--faint) 0 3px, transparent 3px 6px) }
.coverage ul { margin: 0; padding-left: 1.1rem; font: .8125rem/1.6 var(--mono); overflow-wrap: anywhere }
.isolation { margin: 1rem 0 0; color: var(--dim); font: .8125rem var(--mono) }
.empty-state { margin: 0; padding: 1.25rem; border: 1px dashed var(--rule-strong); color: var(--dim); font: .875rem var(--mono); text-align: center }
.finding { --sev: var(--low); display: grid; grid-template-columns: 7.5rem minmax(0, 1fr); gap: 1.25rem; padding: 1.6rem 0; border-top: 1px solid var(--rule) }
.finding:first-of-type { border-top: 0; padding-top: .5rem }
.finding[data-severity=critical] { --sev: var(--critical) }
.finding[data-severity=high] { --sev: var(--high) }
.finding[data-severity=medium] { --sev: var(--medium) }
.severity { display: flex; align-items: center; gap: .5rem; height: 1.5rem; color: var(--sev); font: .75rem/1 var(--mono); letter-spacing: .06em; text-transform: uppercase }
.severity::before { width: 7px; height: 7px; background: currentColor; content: "" }
.tags { display: flex; flex-wrap: wrap; gap: .15rem 0; margin-bottom: 1rem; color: var(--dim); font: .75rem/1.6 var(--mono) }
.tags span + span::before { margin: 0 .55rem; color: var(--faint); content: "·" }
.tags .rule { color: var(--text) }
.location { margin-top: .9rem }
.location > a, .location > span { font: .8125rem/1.5 var(--mono); overflow-wrap: anywhere }
.location > span { color: var(--text) }
pre { margin: .45rem 0 0; padding: .7rem .9rem; overflow-wrap: anywhere; border-left: 2px solid var(--sev, var(--rule-strong)); background: var(--pane); color: var(--text); white-space: pre-wrap; font: .8125rem/1.55 var(--mono) }
.finding details { margin-top: 1.1rem }
.guidance { grid-template-columns: repeat(3, minmax(0, 1fr)); margin-top: .75rem; font-size: .875rem }
.guidance dd { color: var(--dim) }
.guidance dd p { margin: 0 0 .5rem }
.guidance dd p:last-child { margin-bottom: 0 }
.note { color: var(--dim); font: .8125rem/1.6 var(--mono) }
.file-list { margin: 0; padding: 0; list-style: none }
.file-row { --sev: var(--low); display: flex; justify-content: space-between; gap: 1rem; padding: .8rem 0; border-top: 1px solid var(--rule); font: .8125rem/1.5 var(--mono) }
.file-row:first-child { border-top: 0 }
.file-row[data-severity=critical] { --sev: var(--critical) }
.file-row[data-severity=high] { --sev: var(--high) }
.file-row[data-severity=medium] { --sev: var(--medium) }
.file-row span:first-child { overflow-wrap: anywhere }
.file-row span:last-child { display: inline-flex; flex: none; align-items: center; gap: .5rem; color: var(--dim) }
.file-row span:last-child::before { width: 7px; height: 7px; background: var(--sev); content: "" }
.report-footer { color: var(--dim); font-size: .875rem }
.report-footer p { max-width: 70ch; margin-bottom: 1rem }
.report-footer .brand { margin: 1.5rem 0 0 }
[hidden] { display: none !important }
@media (max-width: 760px) {
  main { width: 100%; border-inline: 0 }
  .band::before, .band::after { display: none }
  .filters { grid-template-columns: 1fr 1fr }
  .filters input { grid-column: 1 / -1 }
  .more-filters-grid { grid-template-columns: 1fr 1fr }
  .repo-head { flex-direction: column }
  .summary { grid-template-columns: 1fr 1fr }
  .meta .wide-narrow { grid-column: 1 / -1 }
  .finding { grid-template-columns: 1fr; gap: .4rem }
  .guidance { grid-template-columns: 1fr }
}
@media (max-width: 460px) {
  .filters, .more-filters-grid { grid-template-columns: 1fr }
  .file-row { display: block }
  .file-row span:last-child { margin-top: .25rem }
}
@media (prefers-reduced-transparency: reduce) { .review-controls { background: var(--bg); backdrop-filter: none } }
@media (prefers-contrast: more) { :root { --rule: currentColor; --rule-strong: currentColor; --faint: var(--dim) } }
@media (prefers-reduced-motion: reduce) { *, *::before, *::after { scroll-behavior: auto !important; transition: none !important } }
@media print {
  :root { color-scheme: light; --bg: #fff; --pane: #f4f4f2; --text: #000; --dim: #444; --faint: #555; --rule: #bbb; --rule-strong: #888; --accent: #8f3f1f; --critical: #a01c1c; --high: #8f3f1f; --medium: #6b5200; --low: #234a70; --ok: #1f5e23 }
  main { width: 100%; border: 0 }
  .band { padding-inline: 0 }
  * { -webkit-print-color-adjust: exact; print-color-adjust: exact }
  .band::before, .band::after, .review-controls, .js .review-controls, .skip-link { display: none }
  .finding, .coverage, .file-row, .cells { break-inside: avoid }
  details > summary { display: none }
  details > * { display: block !important }
}`

const htmlTemplate = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'sha256-{{.StyleHash}}'; script-src 'sha256-{{.ScriptHash}}'; img-src data:; base-uri 'none'; form-action 'none'; connect-src 'none'; object-src 'none'">
<title>repyy security review</title>
<style>` + htmlStyle + `</style>
</head>
<body>
<a class="skip-link" href="#report-content">Skip to report</a>
<main id="report-content">
<header class="band masthead" aria-labelledby="report-title">
<div class="brand" aria-label="repyy report"><span aria-hidden="true">r/</span> repyy <small>report</small></div>
<p class="eyebrow">Read-only repository preflight</p>
<h1 id="report-title">repyy security review</h1>
<p class="lede">Repyy read these repositories as data. Nothing in them was installed or run. Each finding below shows the file and line that raised it.</p>
<dl class="cells meta" aria-label="Report metadata">
<div><dt>Repyy</dt><dd>{{.ToolVersion}}</dd></div>
<div><dt>Commit</dt><dd>{{if .ToolCommit}}{{.ToolCommit}}{{else}}unknown{{end}}</dd></div>
<div><dt>Rules</dt><dd>{{.RulesVersion}}</dd></div>
<div><dt>Intelligence</dt><dd>{{.Intelligence.Version}}</dd></div>
<div class="wide-narrow"><dt>Generated</dt><dd><time datetime="{{.GeneratedAt}}">{{.GeneratedAt}}</time></dd></div>
<div class="wide"><dt>Report</dt><dd><code>{{.ReportID}}</code></dd></div>
</dl>
</header>
<section class="review-controls" aria-label="Review controls">
<div class="controls-row">
<div class="view-switch" role="group" aria-label="Report view">
<button data-view="findings" aria-pressed="true" type="button">Findings</button>
<button data-view="files" aria-pressed="false" type="button">Files</button>
</div>
<span class="count"><output data-visible-count aria-live="polite">0</output> results</span>
</div>
<section class="filters" aria-label="Finding filters">
<input data-filter="search" type="search" placeholder="Search findings" aria-label="Search findings">
<select data-filter="severity" aria-label="Severity">
<option value="">All severities</option>{{range .Severities}}<option>{{.}}</option>{{end}}</select>
<select data-filter="disposition" aria-label="Disposition">
<option value="actionable" selected>Review queue</option>
<option value="">All dispositions</option>{{range .Dispositions}}<option>{{.}}</option>{{end}}</select>
<details class="more-filters">
<summary>More filters</summary>
<div class="more-filters-grid">
<select data-filter="confidence" aria-label="Confidence">
<option value="">All confidence</option>{{range .Confidences}}<option>{{.}}</option>{{end}}</select>
<select data-filter="category" aria-label="Category">
<option value="">All categories</option>{{range .Categories}}<option>{{.}}</option>{{end}}</select>
<select data-filter="rule" aria-label="Rule">
<option value="">All rules</option>{{range .Rules}}<option>{{.}}</option>{{end}}</select>
<select data-filter="file" aria-label="File">
<option value="">All files</option>{{range .Files}}<option>{{.}}</option>{{end}}</select>
</div>
<button class="reset" data-reset type="button">Reset filters</button>
</details>
</section>
</section>
<p class="band empty-state-band" data-empty role="status" aria-live="polite" hidden><span class="empty-state">No findings match the current filters.</span></p>
{{range .Repositories}}<article class="repo" aria-label="Repository review for {{.Target}}">
<section class="band">
<p class="eyebrow">Repository</p>
<header class="repo-head">
<h2>{{.Target}}</h2>
<strong class="verdict {{.VerdictClass}}" role="status">{{.Verdict}}</strong>
</header>
<p class="facts">
<span><output data-repo-visible-count aria-live="polite">{{.FindingCount}}</output> visible findings</span>
<span>Scan mode: {{.ScanMode}}</span>
{{if .RepositoryURL}}<span>Source <a href="{{.RepositoryURL}}" rel="noreferrer">{{.RepositoryURL}}</a> at <code>{{.Revision}}</code></span>{{else}}<span>Scanned commit: unavailable (not recorded)</span>{{end}}
</p>
<p class="reason">{{.Reason}}</p>
<dl class="cells summary" aria-label="Review summary">
<div><dt>Needs attention</dt><dd>{{.ActionableCount}}</dd></div>
<div><dt>Critical priority</dt><dd>{{index .ActionableCounts "critical"}}</dd></div>
<div><dt>High priority</dt><dd>{{index .ActionableCounts "high"}}</dd></div>
<div><dt>Files scanned</dt><dd>{{.FilesScanned}}</dd></div>
</dl>
<p class="breakdown">
<span>{{.FindingCount}} total findings</span>
<span class="sev-critical">critical {{index .Counts "critical"}}</span>
<span class="sev-high">high {{index .Counts "high"}}</span>
<span class="sev-medium">medium {{index .Counts "medium"}}</span>
<span class="sev-low">low {{index .Counts "low"}}</span>
<span>{{index .DispositionCounts "block"}} block · {{index .DispositionCounts "review"}} review · {{index .DispositionCounts "harden"}} harden · {{index .DispositionCounts "informational"}} informational</span>
</p>
</section>
<section class="band coverage" aria-label="Scan coverage">
<p class="eyebrow">Coverage</p>
<p class="coverage-state">{{if .Coverage.Complete}}<strong class="complete">Complete</strong>{{else}}<strong class="partial">Incomplete</strong>{{end}}<span class="note">{{.Coverage.FilesScanned}} files · {{.BytesScanned}} · {{.Duration}}</span></p>
{{if .Ticks}}<div class="ticks" data-hit="{{.HitSeverity}}" role="img" aria-label="{{.FilesScanned}} files read, {{.Flagged}} with findings, {{.Skipped}} skipped">{{range .Ticks}}<i class="{{.}}"></i>{{end}}</div>
<p class="legend ticks-legend" data-hit="{{.HitSeverity}}"><span>{{.FilesScanned}} read</span><span class="hit">{{.Flagged}} with findings</span><span class="skip">{{.Skipped}} skipped</span></p>{{end}}
{{if .Coverage.Warnings}}<h4>Warnings</h4>
<ul>{{range .Coverage.Warnings}}<li>{{.}}</li>{{end}}</ul>{{end}}{{if .Coverage.Skipped}}<h4>Skipped areas</h4>
<ul>{{range .Coverage.Skipped}}<li>{{.}}</li>{{end}}</ul>{{end}}
{{if .Isolation}}<p class="isolation">Isolation: {{.Isolation.Backend}} · scan network {{.Isolation.ScanNetwork}}{{if .Isolation.ImageDigest}} · image {{.Isolation.ImageDigest}}{{end}}</p>{{end}}
</section>
<section data-view-panel="findings" class="band" aria-label="Findings for {{.Target}}">
<h2 class="eyebrow">Findings</h2>{{if not .Findings}}<p>No enabled rule matched. This is not a guarantee that the repository is safe.</p>{{end}}{{range .Findings}}<article class="finding" data-finding data-search="{{.SearchText}}" data-severity="{{.Severity}}" data-confidence="{{.Confidence}}" data-disposition="{{.Disposition}}" data-category="{{.Category}}" data-rule="{{.RuleID}}" data-file="{{.Path}}">
<p class="severity">{{.Severity}}</p>
<div>
<h3>{{.Message}}</h3>
<p class="tags">
<span class="rule">{{.RuleID}}</span>
<span>{{.Confidence}} confidence</span>
<span>{{.Disposition}}</span>
<span>{{.Context}}</span>
<span>{{.Category}}</span>
<span>{{.Occurrences}} occurrence{{if ne .Occurrences 1}}s{{end}}</span>
</p>{{range .Locations}}<div class="location">{{if .Link}}<a href="{{.Link}}" rel="noreferrer">{{.Label}}</a>{{else}}<span>{{.Label}}</span>{{end}}{{if .Evidence}}<pre aria-label="Redacted evidence">
<code>{{.Evidence}}</code>
</pre>{{end}}</div>{{end}}{{if .LocationsOmitted}}<p class="note">{{.LocationsOmitted}} additional locations omitted by report limits.</p>{{end}}{{if .ContributingRuleIDs}}<p class="note">Contributing rules: {{join .ContributingRuleIDs ", "}}</p>{{end}}<details>
<summary>Why this was flagged and what to do</summary>
<dl class="cells guidance">
<div><dt>Why it matters</dt><dd><p>{{.Rule.Rationale}}</p>{{if .Rule.ApplicablePaths}}<p>Applies to: {{join .Rule.ApplicablePaths ", "}}</p>{{end}}</dd></div>
<div><dt>Common legitimate use</dt><dd><p>{{.Rule.LegitimateUse}}</p></dd></div>
<div><dt>Recommended action</dt><dd><p>{{.Remediation}}</p></dd></div>
</dl>
</details>
</div>
</article>{{end}}</section>
<section data-view-panel="files" class="band" aria-label="Files with findings for {{.Target}}">
<h2 class="eyebrow">Files</h2>
<ul class="file-list">{{range .Files}}<li class="file-row" data-file-row data-severity="{{.Severity}}" data-file="{{.Path}}">
<span>{{.Path}}</span>
<span>{{.Count}} findings · highest {{.Severity}}</span>
</li>{{end}}</ul>
</section>
</article>{{end}}
<footer class="band report-footer">
<p>Findings are repository evidence, not proof that code executed or a host was compromised. Runtime behavior, host processes and credential stores, remote CI logs, and network traffic are not inspected. Repyy performs static analysis. A result with no relevant findings does not prove that the repository is safe.</p>
<div class="brand" aria-hidden="true"><span>r/</span> repyy <small>read before you run</small></div>
</footer>
</main>
<script>` + htmlScript + `</script>
</body>
</html>`
