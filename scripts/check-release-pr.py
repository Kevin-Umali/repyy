"""Validate release metadata from Git objects without running candidate code."""

import datetime
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "release_notes", Path(__file__).with_name("release-notes.py")
)
notes = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(notes)
FILES = {
    "Makefile",
    "cmd/repyy/main.go",
    ".release-please-manifest.json",
    "site/CHANGELOG.md",
}


def git(*args):
    return subprocess.check_output(["git", *args])


def version_tuple(value):
    # The publisher accepts stable vMAJOR.MINOR.PATCH tags.
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", value):
        raise ValueError("Expected a stable MAJOR.MINOR.PATCH release version")
    return tuple(map(int, value.split(".")))


def manifest(text):
    def unique(pairs):
        if len(pairs) != 1 or pairs[0][0] != "." or not isinstance(pairs[0][1], str):
            raise ValueError("Manifest must contain only the root version")
        return dict(pairs)

    value = json.loads(text, object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise TypeError("Manifest must contain only the root version")
    return value["."]


def without_markers(text):
    return re.sub(
        r"^<!-- prettier-ignore-(?:start|end) -->\n(?:\n)?",
        "",
        text,
        flags=re.MULTILINE,
    )


def validate(base, head):
    base = (
        git("rev-parse", "--verify", "--end-of-options", base + "^{commit}")
        .decode()
        .strip()
    )
    head = (
        git("rev-parse", "--verify", "--end-of-options", head + "^{commit}")
        .decode()
        .strip()
    )
    changes = git("diff", "--raw", "--no-renames", "-z", base, head).split(b"\0")
    paths = set()
    for i in range(0, len(changes) - 1, 2):
        metadata, path = changes[i], changes[i + 1].decode()
        old_mode, new_mode, _, _, status = metadata.lstrip(b":").split()
        if (
            status != b"M"
            or old_mode != new_mode
            or new_mode not in (b"100644", b"100755")
        ):
            raise ValueError(
                "Release PR must only modify regular files without mode changes"
            )
        paths.add(path)
    if paths != FILES:
        raise ValueError("Unexpected release PR files")
    before = {path: git("show", f"{base}:{path}").decode() for path in FILES}
    after = {path: git("show", f"{head}:{path}").decode() for path in FILES}
    old, new = (
        manifest(before[".release-please-manifest.json"]),
        manifest(after[".release-please-manifest.json"]),
    )
    if version_tuple(new) <= version_tuple(old):
        raise ValueError("Release version must increase")
    for path, literal in (
        ("Makefile", "VERSION ?= {}"),
        (
            "cmd/repyy/main.go",
            'const developmentVersion = "{}" // x-release-please-version',
        ),
    ):
        previous = literal.format(old)
        expected, count = re.subn(
            r"^" + re.escape(previous) + r"$",
            literal.format(new),
            before[path],
            flags=re.MULTILINE,
        )
        if count != 1 or expected != after[path]:
            raise ValueError(f"Unexpected edits or inconsistent version in {path}")
    changelog = without_markers(after["site/CHANGELOG.md"])
    section = notes.extract(changelog, new)
    heading, _, body = section.partition("\n")
    date_match = re.search(r"(?: - | \()(\d{4}-\d{2}-\d{2})\)?$", heading)
    if not date_match:
        raise ValueError("New changelog entry must have a date")
    datetime.date.fromisoformat(date_match[1])
    if not re.search(r"^\s*[-*] \S", body, re.MULTILINE):
        raise ValueError("New changelog entry must contain release notes")
    # The first entry is the current release in the generated changelog.
    first = re.search(r"^## \[", changelog, re.MULTILINE)
    if first is None or not changelog.startswith(heading + "\n", first.start()):
        raise ValueError("New changelog entry must precede prior releases")
    # Removing the new release must recover all existing content, including history.
    start = first.start()
    remainder = changelog[:start] + changelog[start + len(section.rstrip()) :].lstrip(
        "\n"
    )
    if remainder != without_markers(before["site/CHANGELOG.md"]):
        raise ValueError("Existing changelog content must be preserved")
    return new


if __name__ == "__main__":
    try:
        if len(sys.argv) != 3:
            raise ValueError("Usage: python3 scripts/check-release-pr.py BASE HEAD")
        print("Validated release metadata for " + validate(*sys.argv[1:]))
    except (ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
