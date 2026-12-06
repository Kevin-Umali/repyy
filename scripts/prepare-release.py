#!/usr/bin/env python3
"""Dispatch only a merged Release Please PR after its immutable source passes CI."""
import json
import os
import re
import subprocess
import sys


def api(path):
    return json.loads(subprocess.check_output(["gh", "api", path], text=True))


def release_pr(pr, sha, repo):
    return (
        pr.get("merged_at") is not None
        and pr.get("merge_commit_sha") == sha
        and pr["base"]["ref"] == "main"
        and pr["head"]["ref"] == "release-please--branches--main"
        and pr["head"]["repo"]["full_name"] == repo
        and any(label["name"] == "autorelease: pending" for label in pr["labels"])
    )


def main():
    repo = os.environ["GITHUB_REPOSITORY"]
    sha = os.environ["VALIDATED_SHA"]
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("Expected immutable source SHA")
    if subprocess.check_output(["python3", "scripts/release.py", "ci", sha], text=True).strip() != "true":
        raise ValueError("Source main CI has not passed")
    prs = api(f"repos/{repo}/commits/{sha}/pulls")
    candidates = [pr for pr in prs if release_pr(pr, sha, repo)]
    if len(candidates) != 1:
        if "--check" in sys.argv:
            raise ValueError("Source must be a merged Release Please PR")
        print("No merged Release Please PR for this source; no release dispatched.")
        return
    number = candidates[0]["number"]
    files = api(f"repos/{repo}/pulls/{number}/files?per_page=100")
    if {item["filename"] for item in files} != {"Makefile", "site/CHANGELOG.md", ".release-please-manifest.json", "cmd/repyy/main.go"}:
        raise ValueError("Unexpected release PR files")
    if "--check" in sys.argv:
        return
    subprocess.run(["gh", "workflow", "run", "release.yml", "--ref", "main", "-f", f"source_sha={sha}"], check=True)
    print(f"Dispatched immutable release source {sha} from PR #{number}.")


if __name__ == "__main__":
    main()
