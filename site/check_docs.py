"""Validate the built Astro site, documentation links, search data, and samples."""

import base64
from collections import Counter
import hashlib
from html import unescape
from html.parser import HTMLParser
import json
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit


SITE = Path(__file__).resolve().parent
DIST = SITE / "dist"
REPOSITORY = SITE.parent
GUIDE_ROUTES = {
    "/about/",
    "/agent-skill/",
    "/changelog/",
    "/cli/",
    "/configuration/",
    "/coverage/",
    "/demo/",
    "/docs/",
    "/installation/",
    "/intelligence/",
    "/isolation/",
    "/rules/",
    "/security-testing/",
    "/trust/",
    "/verification/",
}
EXPECTED_ROUTES = {"/", *GUIDE_ROUTES}
EXPECTED_ARTIFACTS = {
    "/demo/sample/sample.html",
    "/demo/sample/sample.json",
    "/demo/sample/sample.txt",
    "/demo/sample/results.json",
    "/demo/sample/results.md",
    "/search-index.json",
}


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.searchable = set()
        self.references = []
        self.csp = {}
        self.scan_flags = set()
        self.in_scan_flags = False
        self.json_examples = []
        self.example = None

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if (
            tag == "meta"
            and attributes.get("http-equiv", "").lower() == "content-security-policy"
        ):
            for directive in attributes.get("content", "").split(";"):
                parts = directive.split()
                if parts:
                    self.csp[parts[0]] = parts[1:]
        ident = attributes.get("id")
        if tag == "section" and ident == "scan-flags":
            self.in_scan_flags = True
        if tag == "pre" and attributes.get("data-format") == "json":
            label = attributes.get("aria-label", "JSON example")
            self.example = []
            self.json_examples.append((label, self.example))
        if ident:
            self.ids.append(ident)
            if "docs-searchable" in attributes.get("class", "").split():
                self.searchable.add(ident)
        for key in ("href", "src"):
            if attributes.get(key):
                self.references.append(attributes[key])

    def handle_data(self, data):
        if self.in_scan_flags:
            self.scan_flags.update(re.findall(r"--[a-z][a-z0-9-]*", data))
        if self.example is not None:
            self.example.append(data)

    def handle_endtag(self, tag):
        if tag == "section":
            self.in_scan_flags = False
        if tag == "pre":
            self.example = None


def route_file(route):
    return (
        DIST / route.lstrip("/") / "index.html" if route != "/" else DIST / "index.html"
    )


def main():
    if not DIST.is_dir():
        raise SystemExit("site/dist is missing; run `npm run build` in site first")

    pages = {}
    errors = []
    try:
        node = (SITE / ".nvmrc").read_text().strip()
        package = json.loads((SITE / "package.json").read_text())
        locked = json.loads((SITE / "package-lock.json").read_text())["packages"][""]
        if (
            not re.fullmatch(r"\d+\.\d+\.\d+", node)
            or (SITE / ".node-version").read_text().strip() != node
            or package["engines"]["node"] != node
            or locked["engines"]["node"] != node
        ):
            errors.append(
                f"Match .node-version and package.json engines.node to .nvmrc ({node}) "
                "and refresh package-lock.json"
            )
    except (OSError, KeyError, TypeError, json.JSONDecodeError) as error:
        errors.append(f"Node version files: {error}")
    for path in DIST.rglob("*.html"):
        page = Page()
        page.feed(path.read_text(encoding="utf-8"))
        pages[path.resolve()] = page
        for label, parts in page.json_examples:
            try:
                json.loads("".join(parts))
            except json.JSONDecodeError as error:
                errors.append(f"{path.relative_to(DIST)}: {label}: {error}")
        for ident, count in Counter(page.ids).items():
            if count > 1:
                errors.append(f"{path.relative_to(DIST)}: duplicate id #{ident}")

    for route in EXPECTED_ROUTES:
        page = pages.get(route_file(route).resolve())
        if page is None:
            errors.append(f"missing route {route}")
            continue
        scripts = page.csp.get("script-src", [])
        if "'self'" not in scripts or any(
            source != "'self'" and not source.startswith("'sha256-")
            for source in scripts
        ):
            errors.append(f"{route}: expected a same-origin, hash-based script policy")
        for directive in ("object-src", "base-uri", "form-action"):
            if page.csp.get(directive) != ["'none'"]:
                errors.append(f"{route}: expected {directive} 'none'")
    for artifact in EXPECTED_ARTIFACTS:
        if not (DIST / artifact.lstrip("/")).is_file():
            errors.append(f"missing artifact {artifact}")

    for path, page in pages.items():
        for reference in page.references:
            url = urlsplit(reference)
            if url.scheme or url.netloc or reference.startswith(("mailto:", "data:")):
                continue
            if url.path.startswith("/"):
                destination = (DIST / unquote(url.path).lstrip("/")).resolve()
            elif url.path:
                destination = (path.parent / unquote(url.path)).resolve()
            else:
                destination = path
            if destination.is_dir():
                destination = destination / "index.html"
            if not destination.exists():
                errors.append(f"{path.relative_to(DIST)}: missing {reference}")
            elif url.fragment:
                target = pages.get(destination.resolve())
                if target is None or unquote(url.fragment) not in target.ids:
                    errors.append(
                        f"{path.relative_to(DIST)}: missing anchor {reference}"
                    )

    sample = DIST / "demo/sample/sample.html"
    if sample.is_file():
        report = sample.read_text(encoding="utf-8")
        for tag in ("style", "script"):
            for body in re.findall(rf"<{tag}[^>]*>(.*?)</{tag}>", report, re.S):
                digest = base64.b64encode(
                    hashlib.sha256(body.encode()).digest()
                ).decode()
                if f"sha256-{digest}" not in unescape(report):
                    errors.append(
                        f"sample.html: {tag} content does not match its CSP hash"
                    )

    try:
        entries = json.loads((DIST / "search-index.json").read_text(encoding="utf-8"))
        if not isinstance(entries, list):
            raise ValueError("expected an array")
    except (ValueError, OSError) as error:
        errors.append(f"search index: {error}")
        entries = []
    indexed = set()
    required = {"route", "pageTitle", "id", "title", "keywords", "text"}
    for position, entry in enumerate(entries):
        if (
            not isinstance(entry, dict)
            or set(entry) != required
            or not all(isinstance(value, str) for value in entry.values())
        ):
            errors.append(f"search index: malformed entry at index {position}")
            continue
        key = (entry["route"], entry["id"])
        if key in indexed:
            errors.append(f"search index: duplicate {entry['route']}#{entry['id']}")
        indexed.add(key)
        target = pages.get(route_file(entry["route"]).resolve())
        if key == ("/cli/", "scan-flags") and target:
            searchable = f"{entry['keywords']} {entry['text']}"
            for flag in sorted(target.scan_flags):
                if flag not in searchable:
                    errors.append(f"search index: {flag} missing from /cli/#scan-flags")
        if (
            entry["route"] not in GUIDE_ROUTES
            or target is None
            or entry["id"] not in target.ids
        ):
            errors.append(f"search index: missing {entry['route']}#{entry['id']}")
    for route in GUIDE_ROUTES:
        page = pages.get(route_file(route).resolve())
        if page:
            for ident in page.searchable:
                if (route, ident) not in indexed:
                    errors.append(f"search index: unindexed {route}#{ident}")

    try:
        catalog = json.loads(
            (SITE / "src/data/rule-catalog.json").read_text(encoding="utf-8")
        )
        rule_ids = [rule["id"] for rule in catalog["rules"]]
        if catalog["schema_version"] != "1" or len(rule_ids) != len(set(rule_ids)):
            errors.append("rule catalog: invalid schema or duplicate IDs")
        source = (REPOSITORY / "internal/scan/builtin.go").read_text(encoding="utf-8")
        version = re.search(r'BuiltinRulesVersion = "([^"]+)"', source)
        if not version or version.group(1) != catalog["rules_version"]:
            errors.append("rule catalog: ruleset version differs from scanner")
        rules_html = route_file("/rules/").read_text(encoding="utf-8")
        coverage_html = route_file("/coverage/").read_text(encoding="utf-8")
        rendered = re.findall(
            r'<section class="[^"]*rule-entry" id="rule-([A-Za-z0-9*_-]+)"', rules_html
        )
        linked = re.findall(r'href="/rules/#rule-([A-Za-z0-9*_-]+)"', coverage_html)
        if Counter(rendered) != Counter(rule_ids):
            errors.append("rule reference: rendered IDs do not match catalog exactly")
        if Counter(linked) != Counter(rule_ids):
            errors.append("coverage map: linked IDs do not match catalog exactly")
        if (
            catalog["rules_version"] not in rules_html
            or catalog["rules_version"] not in coverage_html
        ):
            errors.append("rule reference: rendered ruleset version missing")
        if {
            ident
            for route, ident in indexed
            if route == "/rules/" and ident.startswith("rule-")
        } != {"rule-" + ident for ident in rule_ids}:
            errors.append("rule reference: catalog entries missing from search")
    except (OSError, KeyError, TypeError, json.JSONDecodeError) as error:
        errors.append(f"rule catalog: {error}")

    if errors:
        raise SystemExit("\n".join(errors))
    print(
        f"Checked {len(EXPECTED_ROUTES)} routes, {len(entries)} search destinations, and {len(EXPECTED_ARTIFACTS)} artifacts"
    )


if __name__ == "__main__":
    main()
