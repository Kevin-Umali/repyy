"""Remove only saved builds for releases that finished successfully a week ago."""

import argparse
import re
import subprocess
from datetime import datetime, timedelta, timezone

from release import REPO, api


def eligible(cutoff):
    root = f"repos/{REPO}"
    published = {
        item["tag_name"]
        for page in api(f"{root}/releases", "per_page=100")
        for item in page
        if not item["draft"]
        and not item["prerelease"]
        and item["published_at"]
        and item["published_at"] <= cutoff
    }
    for page in api(f"{root}/actions/artifacts", "per_page=100"):
        for item in page["artifacts"]:
            match = re.fullmatch(r"release-(v[0-9]+\.[0-9]+\.[0-9]+)", item["name"])
            source = item.get("workflow_run")
            if (
                not match
                or match[1] not in published
                or item["expired"]
                or item["created_at"] > cutoff
                or not source
                or source["head_branch"] != "main"
            ):
                continue
            run = api(f"{root}/actions/runs/{source['id']}")[0]
            if (
                run["path"] == ".github/workflows/release.yml"
                and run["event"] == "workflow_dispatch"
                and run["head_branch"] == "main"
                and run["head_repository"]["full_name"] == REPO
                and run["status"] == "completed"
                and run["conclusion"] == "success"
                and run["updated_at"] <= cutoff
            ):
                yield item


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    cutoff = datetime.now(timezone.utc) - timedelta(days=7)
    items = list(eligible(cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")))
    print(
        f"{len(items)} eligible release checkpoints. "
        + ("Deleting." if args.apply else "Preview only.")
    )
    for item in items:
        print(
            f"- {item['name']} · artifact {item['id']} · {item['size_in_bytes']:,} bytes"
        )
        if args.apply:
            subprocess.run(
                [
                    "gh",
                    "api",
                    "--method",
                    "DELETE",
                    f"repos/{REPO}/actions/artifacts/{item['id']}",
                ],
                check=True,
            )


if __name__ == "__main__":
    main()
