import importlib.util
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


prepare = load("prepare-release")
notes = load("release-notes")


class AutomationTests(unittest.TestCase):
    def setUp(self):
        self.sha = "a" * 40
        self.pr = dict(number=7, merged_at="2026-12-01", merge_commit_sha=self.sha,
                       base={"ref": "main"}, head={"ref": "release-please--branches--main", "repo": {"full_name": "owner/repo"}},
                       labels=[{"name": "autorelease: pending"}])

    def run_prepare(self, prs, ci="true", omit_cli=False):
        config = Path(__file__).resolve().parents[1] / "release-please-config.json"
        package = json.loads(config.read_text())["packages"]["."]
        paths = (
            ".release-please-manifest.json",
            package["changelog-path"],
            *package["extra-files"],
        )
        files = [{"filename": name} for name in paths]
        if omit_cli:
            files = [item for item in files if item["filename"] != "cmd/repyy/main.go"]
        with patch.dict(os.environ, GITHUB_REPOSITORY="owner/repo", VALIDATED_SHA=self.sha), patch.object(prepare, "api", side_effect=[prs, files]), patch.object(prepare.subprocess, "check_output", return_value=ci), patch.object(prepare.subprocess, "run") as dispatch:
            prepare.main()
            return dispatch

    def test_ordinary_merge_does_not_dispatch(self):
        self.pr["head"]["ref"] = "feat/example"
        self.run_prepare([self.pr]).assert_not_called()

    def test_failed_ci_refuses_dispatch(self):
        with self.assertRaisesRegex(ValueError, "CI"):
            self.run_prepare([self.pr], "false")

    def test_dispatch_keeps_validated_sha_even_if_main_advances(self):
        dispatch = self.run_prepare([self.pr])
        self.assertIn("source_sha=" + self.sha, dispatch.call_args.args[0])

    def test_wrong_merge_sha_refused(self):
        self.pr["merge_commit_sha"] = "b" * 40
        self.run_prepare([self.pr]).assert_not_called()

    def test_legacy_and_generated_notes_stop_at_next_release(self):
        for heading in ("## [0.9.0] - 2026-12-01", "## [0.9.0](https://example.test/compare) (2026-12-01)"):
            extracted = notes.extract(heading + "\n\n### Features\n\n- New\n\n## [0.8.0] - 2026-11-01\nOld\n", "0.9.0")
            self.assertIn("New", extracted)
            self.assertNotIn("Old", extracted)

    def test_manual_new_tag_rejects_ordinary_merge(self):
        self.pr["head"]["ref"] = "feat/example"
        with patch("sys.argv", ["prepare-release.py", "--check"]), self.assertRaisesRegex(ValueError, "Release Please"):
            self.run_prepare([self.pr])

    def test_manual_new_tag_check_does_not_dispatch(self):
        with patch("sys.argv", ["prepare-release.py", "--check"]):
            self.run_prepare([self.pr]).assert_not_called()

    def test_release_pr_requires_synchronized_cli_version_file(self):
        with self.assertRaisesRegex(ValueError, "Unexpected release PR files"):
            self.run_prepare([self.pr], omit_cli=True)
