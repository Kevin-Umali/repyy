"""Verify which GitHub Actions files the scheduled cleanup may remove."""

import unittest
from unittest.mock import patch

import expire_checkpoints as cleanup


class RetentionTests(unittest.TestCase):
    def test_only_old_successful_published_release_checkpoints_expire(self):
        cutoff = "2026-12-08T00:00:00Z"
        recent = "2026-12-08T00:00:01Z"
        release = {
            "tag_name": "v1.0.0",
            "draft": False,
            "prerelease": False,
            "published_at": cutoff,
        }
        releases = [
            [
                dict(release, tag_name="v1.1.0", draft=True),
                dict(release, tag_name="v1.2.0", published_at=recent),
            ],
            [release],
        ]
        run = {
            "path": ".github/workflows/release.yml",
            "head_branch": "main",
            "head_repository": {"full_name": cleanup.REPO},
            "event": "workflow_dispatch",
            "status": "completed",
            "conclusion": "success",
            "updated_at": cutoff,
        }
        runs = {
            1: run,
            2: dict(run, conclusion="failure"),
            3: dict(run, updated_at=recent),
            4: dict(run, path=".github/workflows/ci.yml"),
            5: dict(run, status="in_progress", conclusion=None),
            6: dict(run, head_repository={"full_name": "fork/repyy"}),
        }

        def artifact(number, name="release-v1.0.0"):
            return {
                "id": number,
                "name": name,
                "created_at": cutoff,
                "expired": False,
                "workflow_run": {"head_branch": "main", "id": number},
            }

        def github(path, *_):
            if path.endswith("/releases"):
                return releases
            if path.endswith("/artifacts"):
                return [
                    {
                        "artifacts": [
                            artifact(7, "release-v1.1.0"),
                            artifact(8, "release-v1.2.0"),
                            artifact(9, "benchmark-results"),
                            artifact(10, "release-v1.0.0-copy"),
                            dict(artifact(11), expired=True),
                            dict(artifact(12), created_at=recent),
                        ]
                    },
                    {"artifacts": [artifact(number) for number in runs]},
                ]
            return [runs[int(path.split("/")[-1])]]

        with patch.object(cleanup, "api", side_effect=github):
            self.assertEqual([a["id"] for a in cleanup.eligible(cutoff)], [1])

    def test_preview_does_not_delete_and_apply_targets_only_the_artifact(self):
        target = {"id": 123, "name": "release-v1.0.0", "size_in_bytes": 42}
        with (
            patch.object(cleanup, "eligible", return_value=[target]),
            patch.object(cleanup.subprocess, "run") as command,
        ):
            with patch("sys.argv", ["expire_checkpoints.py"]):
                cleanup.main()
            command.assert_not_called()
            with patch("sys.argv", ["expire_checkpoints.py", "--apply"]):
                cleanup.main()
            command.assert_called_once_with(
                [
                    "gh",
                    "api",
                    "--method",
                    "DELETE",
                    "repos/Kevin-Umali/repyy/actions/artifacts/123",
                ],
                check=True,
            )
