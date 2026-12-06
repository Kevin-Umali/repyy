"""Behavior checks against actual Git trees; candidate scripts never execute."""

import importlib.util
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "check_release_pr", Path(__file__).with_name("check-release-pr.py")
)
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class ReleaseMetadataTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.original = Path.cwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, self.original)
        self.git("init", "-q")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        self.files = {
            "Makefile": "VERSION ?= 0.8.0\nbuild:\n\tgo build ./cmd/repyy\n",
            "cmd/repyy/main.go": 'package main\nconst developmentVersion = "0.8.0" // x-release-please-version\n',
            ".release-please-manifest.json": '{".": "0.8.0"}\n',
            "site/CHANGELOG.md": "# Changelog\n\n## [Unreleased]\n\n## [0.8.0] - 2026-11-26\n\n- Historical notes\n",
        }
        self.base = self.commit()
        self.files = {
            path: content.replace("0.8.0", "0.9.0")
            if path != "site/CHANGELOG.md"
            else content
            for path, content in self.files.items()
        }
        self.files["site/CHANGELOG.md"] = self.files["site/CHANGELOG.md"].replace(
            "## [Unreleased]",
            "<!-- prettier-ignore-start -->\n\n## [0.9.0](https://example.invalid/compare) (2026-12-06)\n\n### Features\n\n* New feature\n\n<!-- prettier-ignore-end -->\n\n## [Unreleased]",
        )

    def git(self, *args):
        return (
            subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL)
            .decode()
            .strip()
        )

    def commit(self, executable=None):
        for name, content in self.files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
            if executable == name:
                path.chmod(0o755)
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")

    def test_generated_release_and_marker_migration(self):
        self.assertEqual(check.validate(self.base, self.commit()), "0.9.0")

    def test_legacy_heading(self):
        self.files["site/CHANGELOG.md"] = self.files["site/CHANGELOG.md"].replace(
            "[0.9.0](https://example.invalid/compare) (2026-12-06)",
            "[0.9.0] - 2026-12-06",
        )
        self.assertEqual(check.validate(self.base, self.commit()), "0.9.0")

    def test_extra_file_and_mode_changes(self):
        self.files["extra.txt"] = "unexpected"
        with self.assertRaisesRegex(ValueError, "files"):
            check.validate(self.base, self.commit())
        del self.files["extra.txt"]
        (self.root / "extra.txt").unlink()
        with self.assertRaisesRegex(ValueError, "mode"):
            check.validate(self.base, self.commit(executable="Makefile"))

    def test_code_edit_and_mismatched_version(self):
        for replacement in ("package injected", "package main\n// extra code edit"):
            with self.subTest(replacement=replacement):
                self.files["cmd/repyy/main.go"] = (
                    replacement
                    + '\nconst developmentVersion = "0.9.0" // x-release-please-version\n'
                )
                with self.assertRaisesRegex(ValueError, "Unexpected edits"):
                    check.validate(self.base, self.commit())
        self.files["cmd/repyy/main.go"] = (
            'package main\nconst developmentVersion = "0.10.0" // x-release-please-version\n'
        )
        with self.assertRaisesRegex(ValueError, "inconsistent version"):
            check.validate(self.base, self.commit())

    def test_historical_notes_cannot_be_edited_or_removed(self):
        original = self.files["site/CHANGELOG.md"]
        for replacement in ("Tampered notes", ""):
            self.files["site/CHANGELOG.md"] = original.replace(
                "Historical notes", replacement
            )
            with self.assertRaisesRegex(ValueError, "preserved"):
                check.validate(self.base, self.commit())

    def test_requires_dated_notes(self):
        original = self.files["site/CHANGELOG.md"]
        for old, new in (
            ("2026-12-06", "2026-02-30"),
            (" (2026-12-06)", ""),
            ("* New feature", ""),
        ):
            self.files["site/CHANGELOG.md"] = original.replace(old, new)
            with self.assertRaises(ValueError):
                check.validate(self.base, self.commit())

    def test_manifest_rejects_non_increase_extra_keys_and_duplicate_keys(self):
        for value in (
            '{".": "0.8.0"}',
            '{".": "0.7.0"}',
            '{".": "0.9.0", "extra": "0.9.0"}',
            '{".": "0.9.0", ".": "0.9.0"}',
        ):
            self.files[".release-please-manifest.json"] = value
            with self.assertRaises(ValueError):
                check.validate(self.base, self.commit())

    def test_ordinary_commit_is_rejected(self):
        self.files = {"README.md": "ordinary edit"}
        with self.assertRaisesRegex(ValueError, "files"):
            check.validate(self.base, self.commit())

    def test_release_version_matches_publisher(self):
        self.assertLess(check.version_tuple("0.9.0"), check.version_tuple("0.10.0"))
        for invalid in ("01.0.0", "1.0", "1.0.0-rc.1", "1.0.0+build"):
            with self.assertRaises(ValueError):
                check.version_tuple(invalid)


if __name__ == "__main__":
    unittest.main()
