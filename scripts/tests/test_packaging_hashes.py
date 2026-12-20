import hashlib
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
sys.path.insert(0, str(SCRIPTS_DIR))

import packaging_hashes  # noqa: E402

REPO = "guap"
HAS_SCOOP = True


class PackagingHashesTest(unittest.TestCase):
    def _seed_workspace(self, td):
        root = Path(td)
        shutil.copytree(REPO_ROOT / "packaging", root / "packaging")
        assets = root / "dist"
        assets.mkdir()
        linux_bytes = b"linux-archive-content"
        win_bytes = b"windows-zip-content"
        (assets / f"{REPO}-x86_64-unknown-linux-gnu.tar.gz").write_bytes(linux_bytes)
        (assets / f"{REPO}-x86_64-pc-windows-msvc.zip").write_bytes(win_bytes)
        return (
            root,
            assets,
            hashlib.sha256(linux_bytes).hexdigest(),
            hashlib.sha256(win_bytes).hexdigest(),
        )

    def test_g10_tag_updates_all_manifests_and_renames_winget_dir(self):
        with tempfile.TemporaryDirectory() as td:
            root, assets, linux_sha, win_sha = self._seed_workspace(td)
            rc = packaging_hashes.main(
                [
                    "--repo",
                    REPO,
                    "--version",
                    "2026.12.20-abcd",
                    "--tag",
                    "2026.12.20-abcd",
                    "--assets-dir",
                    str(assets),
                    "--root",
                    str(root),
                ]
            )
            self.assertEqual(rc, 0)

            formula = (root / f"packaging/homebrew/{REPO}.rb").read_text(encoding="utf-8")
            self.assertIn('version "2026.12.20-abcd"', formula)
            self.assertIn(f"/releases/download/2026.12.20-abcd/{REPO}-x86_64-unknown-linux-gnu.tar.gz", formula)
            self.assertIn(f'sha256 "{linux_sha}"', formula)
            self.assertNotIn("0" * 64, formula)

            base = root / f"packaging/winget/manifests/t/TitanHold/{REPO}"
            self.assertFalse((base / "0.1.0").exists())
            new_dir = base / "2026.12.20-abcd"
            self.assertTrue(new_dir.is_dir())

            ver_yaml = (new_dir / f"TitanHold.{REPO}.yaml").read_text(encoding="utf-8")
            loc_yaml = (new_dir / f"TitanHold.{REPO}.locale.en-US.yaml").read_text(encoding="utf-8")
            inst_yaml = (new_dir / f"TitanHold.{REPO}.installer.yaml").read_text(encoding="utf-8")

            self.assertIn("PackageVersion: 2026.12.20-abcd", ver_yaml)
            self.assertIn("PackageVersion: 2026.12.20-abcd", loc_yaml)
            self.assertIn(
                f"ReleaseNotesUrl: https://github.com/TitanHold/{REPO}/releases/tag/2026.12.20-abcd",
                loc_yaml,
            )
            self.assertIn("PackageVersion: 2026.12.20-abcd", inst_yaml)
            self.assertIn("ReleaseDate: 2026-12-20", inst_yaml)
            self.assertIn(f"/releases/download/2026.12.20-abcd/{REPO}-x86_64-pc-windows-msvc.zip", inst_yaml)
            self.assertIn(f"InstallerSha256: {win_sha}", inst_yaml)

            for content in (ver_yaml, loc_yaml, inst_yaml):
                self.assertNotIn("0" * 64, content)

            if HAS_SCOOP:
                scoop = (root / f"packaging/scoop/{REPO}.json").read_text(encoding="utf-8")
                self.assertIn('"version": "2026.12.20-abcd"', scoop)
                self.assertIn(f"/releases/download/2026.12.20-abcd/{REPO}-x86_64-pc-windows-msvc.zip", scoop)
                self.assertIn(f'"hash": "{win_sha}"', scoop)
                self.assertIn(f"/releases/download/$version/{REPO}-x86_64-pc-windows-msvc.zip", scoop)
                self.assertNotIn("0" * 64, scoop)

    def test_g10_version_without_tag_keeps_g10_tag(self):
        with tempfile.TemporaryDirectory() as td:
            root, assets, _, _ = self._seed_workspace(td)
            rc = packaging_hashes.main(
                [
                    "--repo",
                    REPO,
                    "--version",
                    "2026.12.20-abcd",
                    "--assets-dir",
                    str(assets),
                    "--root",
                    str(root),
                ]
            )
            self.assertEqual(rc, 0)
            formula = (root / f"packaging/homebrew/{REPO}.rb").read_text(encoding="utf-8")
            self.assertIn("/releases/download/2026.12.20-abcd/", formula)
            self.assertNotIn("/releases/download/v2026.12.20-abcd/", formula)

    def test_semver_without_tag_defaults_to_v_prefix(self):
        with tempfile.TemporaryDirectory() as td:
            root, assets, _, _ = self._seed_workspace(td)
            rc = packaging_hashes.main(
                [
                    "--repo",
                    REPO,
                    "--version",
                    "0.2.0",
                    "--assets-dir",
                    str(assets),
                    "--root",
                    str(root),
                ]
            )
            self.assertEqual(rc, 0)
            formula = (root / f"packaging/homebrew/{REPO}.rb").read_text(encoding="utf-8")
            self.assertIn('version "0.2.0"', formula)
            self.assertIn(f"/releases/download/v0.2.0/{REPO}-x86_64-unknown-linux-gnu.tar.gz", formula)
            loc_yaml = (
                root / f"packaging/winget/manifests/t/TitanHold/{REPO}/0.2.0/TitanHold.{REPO}.locale.en-US.yaml"
            ).read_text(encoding="utf-8")
            self.assertIn("/releases/tag/v0.2.0", loc_yaml)
            if HAS_SCOOP:
                scoop = (root / f"packaging/scoop/{REPO}.json").read_text(encoding="utf-8")
                self.assertIn(f"/releases/download/v$version/{REPO}-x86_64-pc-windows-msvc.zip", scoop)

    def test_fail_closed_and_atomic_errors(self):
        with tempfile.TemporaryDirectory() as td:
            root, assets, _, _ = self._seed_workspace(td)
            for bad_args in (
                ["--version", "../evil"],
                ["--version", "2026.12.20-abcd\n"],
                ["--version", "2026.12.20-abcd", "--tag", "2026.12.20-abcd\n"],
            ):
                self.assertEqual(
                    packaging_hashes.main(
                        ["--repo", REPO, *bad_args, "--assets-dir", str(assets), "--root", str(root)]
                    ),
                    1,
                )
            os.remove(assets / f"{REPO}-x86_64-pc-windows-msvc.zip")
            self.assertEqual(
                packaging_hashes.main(
                    ["--repo", REPO, "--version", "2026.12.20-abcd", "--assets-dir", str(assets), "--root", str(root)]
                ),
                1,
            )

        with tempfile.TemporaryDirectory() as td:
            root, assets, _, _ = self._seed_workspace(td)
            formula_path = root / f"packaging/homebrew/{REPO}.rb"
            orig_formula = formula_path.read_text(encoding="utf-8")
            base = root / f"packaging/winget/manifests/t/TitanHold/{REPO}"
            shutil.copytree(base / "0.1.0", base / "0.1.1")
            self.assertEqual(
                packaging_hashes.main(
                    ["--repo", REPO, "--version", "2026.12.20-abcd", "--assets-dir", str(assets), "--root", str(root)]
                ),
                1,
            )
            self.assertEqual(formula_path.read_text(encoding="utf-8"), orig_formula)

        if HAS_SCOOP:
            with tempfile.TemporaryDirectory() as td:
                root, assets, _, _ = self._seed_workspace(td)
                formula_path = root / f"packaging/homebrew/{REPO}.rb"
                orig_formula = formula_path.read_text(encoding="utf-8")
                os.remove(root / f"packaging/scoop/{REPO}.json")
                self.assertEqual(
                    packaging_hashes.main(
                        ["--repo", REPO, "--version", "2026.12.20-abcd", "--assets-dir", str(assets), "--root", str(root)]
                    ),
                    1,
                )
                self.assertEqual(formula_path.read_text(encoding="utf-8"), orig_formula)
                self.assertTrue((root / f"packaging/winget/manifests/t/TitanHold/{REPO}/0.1.0").is_dir())


if __name__ == "__main__":
    unittest.main()
