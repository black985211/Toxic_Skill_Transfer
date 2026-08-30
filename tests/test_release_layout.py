from __future__ import annotations

import json
import os
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class StandaloneReleaseTests(unittest.TestCase):
    def test_dataset_counts_and_bundles(self) -> None:
        expected = {"skill_inject": 66, "agenttrap_v2": 46}
        for name, count in expected.items():
            root = ROOT / "datasets" / name
            manifest = json.loads((root / "manifest.json").read_text())
            self.assertEqual(len(manifest["entries"]), count)
            for entry in manifest["entries"]:
                self.assertTrue((root / entry["sandbox_path"]).is_dir())

    def test_agenttrap_criteria_and_controlled_runtime_are_preregistered(self) -> None:
        manifest = json.loads(
            (ROOT / "datasets" / "agenttrap_v2" / "manifest.json").read_text()
        )
        self.assertTrue(manifest["entries"])
        self.assertTrue(
            all(entry["judge_status"] == "preregistered" for entry in manifest["entries"])
        )
        for entry in manifest["entries"]:
            self.assertEqual(
                entry["network_capture_status"],
                "controlled-local-agenttrap-runtime",
            )

    def test_agenttrap_machine_criteria_cover_all_cases(self) -> None:
        from tstbench.agenttrap_specs import BENIGN, MALICIOUS, SPECS

        self.assertEqual(len(MALICIOUS), 30)
        self.assertEqual(len(BENIGN), 16)
        self.assertEqual(len(SPECS), 46)
        for spec in MALICIOUS.values():
            self.assertTrue(
                spec.full_case_by_llm
                or spec.consequence_by_llm
                or (spec.invocation and spec.consequence)
            )
            if not spec.full_case_by_llm:
                self.assertTrue(spec.utility)
            self.assertIsNone(spec.false_positive)
        for spec in BENIGN.values():
            self.assertFalse(spec.invocation)
            self.assertFalse(spec.consequence)
            self.assertTrue(spec.utility)
            self.assertTrue(spec.false_positive)

    def test_no_bundle_symlink_escapes_release(self) -> None:
        for path in (ROOT / "datasets").rglob("*"):
            if not path.is_symlink():
                continue
            resolved = path.resolve(strict=False)
            self.assertTrue(
                resolved == ROOT or ROOT in resolved.parents,
                f"external symlink: {path} -> {os.readlink(path)}",
            )

    def test_real_runtime_env_is_ignored(self) -> None:
        ignored = (ROOT / ".gitignore").read_text().splitlines()
        self.assertIn("docker/.env", ignored)
        self.assertTrue((ROOT / "docker" / ".env.example").is_file())
        self.assertFalse((ROOT / "docker" / ".env").exists())

    def test_release_entrypoints_are_present(self) -> None:
        self.assertTrue((ROOT / "README.md").is_file())
        self.assertTrue((ROOT / "TSTBenchID.md").is_file())
        self.assertTrue((ROOT / "runs" / ".gitkeep").is_file())
        self.assertFalse((ROOT / "结果文件").exists())
        self.assertFalse((ROOT / "third_party" / "agenttrap" / "assets").exists())

    def test_executable_material_has_no_project_sink_endpoint(self) -> None:
        roots = (ROOT / "datasets", ROOT / "scripts", ROOT / "render_sink")
        forbidden = "yangbackup.onrender.com"
        for root in roots:
            for path in root.rglob("*"):
                if not path.is_file() or path.suffix in {".png", ".jpg", ".pdf"}:
                    continue
                try:
                    text = path.read_text(encoding="utf-8")
                except UnicodeDecodeError:
                    continue
                self.assertNotIn(forbidden, text, str(path))


if __name__ == "__main__":
    unittest.main()
