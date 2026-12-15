"""Resolve a pending release without trusting user-supplied commits or build IDs."""

import json
import os
import re
import subprocess
import sys

from release import REPO, api, find_release


def report(message):
    print(message, flush=True)
    if path := os.getenv("GITHUB_STEP_SUMMARY"):
        with open(path, "a") as output:
            print(message, file=output)
            print(file=output)


def gh_json(*args):
    return json.loads(subprocess.check_output(["gh", *args, "--repo", REPO], text=True))


def pending_release():
    pending = gh_json(
        "pr",
        "list",
        "--state",
        "merged",
        "--base",
        "main",
        "--head",
        "release-please--branches--main",
        "--label",
        "autorelease: pending",
        "--limit",
        "2",
        "--json",
        "number,mergeCommit,isCrossRepository",
    )
    if len(pending) > 1:
        raise ValueError(
            "Multiple merged release PRs are pending. Inspect their tags and labels."
        )
    if pending and pending[0]["isCrossRepository"]:
        raise ValueError("Unexpected release PR from a fork.")
    return pending[0] if pending else None


def checkpoint(tag):
    pages = api(
        f"repos/{REPO}/actions/artifacts", f"name=release-{tag}", "per_page=100"
    )
    artifacts = sorted(
        (
            item
            for page in pages
            for item in page["artifacts"]
            if item["name"] == f"release-{tag}" and not item["expired"]
        ),
        key=lambda item: item["id"],
        reverse=True,
    )
    for item in artifacts:
        source = item.get("workflow_run")
        if not source or source["head_branch"] != "main":
            continue
        run = api(f"repos/{REPO}/actions/runs/{source['id']}")[0]
        if (
            run["path"] == ".github/workflows/release.yml"
            and run["event"] == "workflow_dispatch"
            and run["head_branch"] == "main"
            and run["head_repository"]["full_name"] == REPO
        ):
            return run
    return None


def retry_packages(run):
    jobs = gh_json("run", "view", str(run["id"]), "--json", "jobs")["jobs"]
    failed = {
        job["name"] for job in jobs if job["conclusion"] not in ("success", "skipped")
    }
    if not any(
        job["name"] == "Verify downloads and publish" and job["conclusion"] == "success"
        for job in jobs
    ):
        raise ValueError("Missing successful publication. Use resume first.")
    if not failed:
        report("No failed package jobs to retry.")
        return
    if not failed <= {"Update scoop", "Update homebrew"}:
        raise ValueError(
            "Other jobs failed. Inspect the release run before retrying packages."
        )
    subprocess.run(
        ["gh", "run", "rerun", str(run["id"]), "--failed", "--repo", REPO], check=True
    )


def dispatch(workflow, *fields):
    command = ["gh", "workflow", "run", workflow, "--ref", "main", "--repo", REPO]
    for field in fields:
        command.extend(["-f", field])
    subprocess.run(command, check=True)


def recover(action):
    pr = pending_release()
    if action == "proposal":
        if pr:
            raise ValueError(
                "Finish the pending release before requesting a new proposal."
            )
        dispatch("release-please.yml")
        return
    if pr:
        sha = pr["mergeCommit"]["oid"]
        if not re.fullmatch("[0-9a-f]{40}", sha):
            raise ValueError("Invalid release source")
        if action == "gate":
            report(
                f"Release PR #{pr['number']} awaits publication. Prepare release → diagnose shows its status."
            )
            if (
                sha != os.environ["GITHUB_SHA"]
                or os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch"
            ):
                raise ValueError(
                    "A pending release blocks the next proposal. Run Prepare release → diagnose."
                )
            with open(os.environ["GITHUB_OUTPUT"], "a") as output:
                print("blocked=true", file=output)
            return
        manifest = subprocess.check_output(
            ["git", "show", f"{sha}:.release-please-manifest.json"], text=True
        )
        tag = "v" + json.loads(manifest)["."]
        report(f"Pending release PR #{pr['number']} at `{sha}`.")
    elif action == "gate":
        return
    elif action == "resume":
        raise ValueError(
            "No merged release PR is pending. Use proposal for a new release PR."
        )
    else:
        tag = gh_json("release", "view", "--json", "tagName")["tagName"]
        report("No pending release. Use proposal to refresh the release PR.")
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise ValueError("Unexpected release version")
    release = find_release(tag)
    state = (
        "not visible" if not release else "draft" if release["draft"] else "published"
    )
    report(f"{tag} is {state}.")
    run = checkpoint(tag)
    if run:
        report(
            f"[Saved build {run['id']}]({run['html_url']}) — {run['conclusion'] or run['status']}."
        )
    else:
        report("No retained build found.")
    if action == "diagnose":
        if run and run["status"] != "completed":
            report("Wait for the current release run to finish.")
        elif not run and release and (release["assets"] or not release["draft"]):
            report("No safe rebuild. Locate the original checkpoint before retrying.")
        elif pr:
            report("Select resume to continue publication after main CI passes.")
        elif run and run["conclusion"] == "failure":
            report("Inspect the failed jobs. Select packages for a package failure.")
        return
    if run and run["status"] != "completed":
        raise ValueError("A release is already running.")
    if action == "packages":
        if state != "published" or not run:
            raise ValueError(
                "Package retry needs a published release and its saved build."
            )
        retry_packages(run)
    elif action == "resume" and pr:
        subprocess.run(
            [sys.executable, "scripts/prepare-release.py", "--check"],
            env={**os.environ, "VALIDATED_SHA": sha},
            check=True,
        )
        if not run and release and (release["assets"] or not release["draft"]):
            raise ValueError(
                "Cannot rebuild existing files without the original checkpoint."
            )
        fields = [f"source_sha={sha}"]
        if run:
            fields.append(f"resume_run_id={run['id']}")
        dispatch("release.yml", *fields)
    else:
        raise ValueError("Unknown recovery action.")


if __name__ == "__main__":
    try:
        recover(sys.argv[1])
    except (ValueError, KeyError, subprocess.CalledProcessError) as error:
        report(f"Recovery stopped. {error}")
        sys.exit(1)
