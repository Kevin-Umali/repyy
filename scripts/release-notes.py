#!/usr/bin/env python3
"""Extract one release from legacy or Release Please changelog headings."""
import re
import sys


def extract(changelog, version):
    headings = list(re.finditer(
        r"^## \[([^\]]+)\](?:\([^\r\n]*\))?(?: - \d{4}-\d{2}-\d{2}| \(\d{4}-\d{2}-\d{2}\))?\s*$",
        changelog, re.M,
    ))
    matches = [(i, heading) for i, heading in enumerate(headings) if heading[1] == version]
    if len(matches) != 1:
        raise ValueError(f"Expected exactly one changelog section for {version}")
    i, heading = matches[0]
    return changelog[heading.start():headings[i + 1].start() if i + 1 < len(headings) else None].strip() + "\n"


if __name__ == "__main__":
    print(extract(sys.stdin.read(), sys.argv[1]), end="")
