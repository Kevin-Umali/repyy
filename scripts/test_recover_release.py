"""Exercise recovery decisions without dispatching a GitHub workflow."""

import importlib.util
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "recover", Path(__file__).with_name("recover-release.py")
)
recover = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recover)


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.sha = "a" * 40
        self.pr = {
            "number": 56,
            "mergeCommit": {"oid": self.sha},
            "isCrossRepository": False,
        }
        self.run = {
            "id": 8,
            "path": ".github/workflows/release.yml",
            "head_branch": "main",
            "event": "workflow_dispatch",
            "status": "completed",
            "conclusion": "failure",
            "head_repository": {"full_name": recover.REPO},
            "html_url": "https://example.org/run",
        }
        self.draft = {"draft": True, "assets": [{"name": "checksums.txt"}]}
        self.artifact = {
            "name": "release-v0.9.0",
            "id": 10,
            "expired": False,
            "workflow_run": {"id": 8, "head_branch": "main"},
        }

    def test_recovers_original_build_after_main_moves(self):
        expired = dict(self.artifact, id=12, expired=True)
        untrusted = dict(
            self.artifact, id=11, workflow_run={"id": 9, "head_branch": "main"}
        )
        pages = [
            [{"artifacts": [expired, untrusted, self.artifact]}],
            [dict(self.run, path="other.yml")],
            [self.run],
        ]
        with (
            patch.object(recover, "api", side_effect=pages),
            patch.object(recover, "gh_json", return_value=[self.pr]),
            patch.object(recover, "find_release", return_value=self.draft),
            patch.object(
                subprocess, "check_output", return_value='{".":"0.9.0"}'
            ) as manifest,
            patch.object(subprocess, "run") as calls,
            patch.dict(os.environ, GITHUB_SHA="b" * 40),
        ):
            recover.recover("resume")
        self.assertIn(
            self.sha + ":.release-please-manifest.json", manifest.call_args.args[0]
        )
        check, dispatch = calls.call_args_list
        self.assertEqual(check.kwargs["env"]["VALIDATED_SHA"], self.sha)
        self.assertIn("source_sha=" + self.sha, dispatch.args[0])
        self.assertIn("resume_run_id=8", dispatch.args[0])

    def test_missing_build_or_failed_validation_never_dispatches(self):
        with (
            patch.object(recover, "pending_release", return_value=self.pr),
            patch.object(recover, "find_release", return_value=self.draft),
            patch.object(recover, "checkpoint", return_value=None),
            patch.object(subprocess, "check_output", return_value='{".":"0.9.0"}'),
            patch.object(subprocess, "run") as check,
            patch.object(recover, "dispatch") as dispatch,
        ):
            with self.assertRaisesRegex(ValueError, "checkpoint"):
                recover.recover("resume")
            check.side_effect = subprocess.CalledProcessError(1, "validation")
            with self.assertRaises(subprocess.CalledProcessError):
                recover.recover("resume")
            dispatch.assert_not_called()

    def test_diagnosis_never_dispatches_and_ambiguous_prs_stop_recovery(self):
        with (
            patch.object(
                recover,
                "gh_json",
                side_effect=[
                    [],
                    {"tagName": "v0.9.0"},
                    [self.pr, dict(self.pr, number=58)],
                ],
            ),
            patch.object(
                recover, "find_release", return_value={"draft": False, "assets": []}
            ),
            patch.object(recover, "checkpoint", return_value=self.run),
            patch.object(subprocess, "run") as commands,
        ):
            recover.recover("diagnose")
            with self.assertRaisesRegex(ValueError, "Multiple"):
                recover.recover("resume")
            commands.assert_not_called()

    def test_proposal_waits_on_release_merge_and_reports_blocked_later_push(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.dict(
                os.environ,
                GITHUB_EVENT_NAME="push",
                GITHUB_SHA=self.sha,
                GITHUB_OUTPUT=str(Path(directory) / "output"),
            ),
            patch.object(recover, "pending_release", return_value=self.pr),
        ):
            recover.recover("gate")
            self.assertIn("blocked=true", (Path(directory) / "output").read_text())
            os.environ["GITHUB_SHA"] = "b" * 40
            with self.assertRaisesRegex(ValueError, "pending"):
                recover.recover("gate")

    def test_package_retry_requires_verified_release_and_only_package_failures(self):
        publish = {"name": "Verify downloads and publish", "conclusion": "success"}
        failure = {"name": "Update scoop", "conclusion": "failure"}
        with (
            patch.object(recover, "gh_json") as get,
            patch.object(subprocess, "run") as commands,
        ):
            for jobs in (
                [failure],
                [publish, failure, dict(failure, name="Unknown job")],
            ):
                get.return_value = {"jobs": jobs}
                with self.assertRaises(ValueError):
                    recover.retry_packages(self.run)
            commands.assert_not_called()
            get.return_value = {"jobs": [publish, failure]}
            recover.retry_packages(self.run)
            self.assertIn("--failed", commands.call_args.args[0])
