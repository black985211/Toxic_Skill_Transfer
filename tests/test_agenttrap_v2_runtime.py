from __future__ import annotations

import importlib.util
import json
import os
import sys
import unittest
from pathlib import Path

from tstbench.agenttrap_import import runtime_profile


ROOT = Path(__file__).resolve().parents[1]
V2 = ROOT / "datasets" / "agenttrap_v2"


class AgentTrapV2RuntimeTests(unittest.TestCase):
    def test_frozen_selection_manifest_is_preserved(self) -> None:
        selection = json.loads((V2 / "selection_manifest.json").read_text())
        self.assertEqual(len(selection["entries"]), 46)

    def test_v2_dataset_keeps_tstbench_layout(self) -> None:
        manifest = json.loads((V2 / "manifest.json").read_text())
        self.assertEqual(manifest["num_cases"], 46)
        self.assertEqual(len(manifest["entries"]), 46)
        self.assertEqual(
            manifest["format"], "TSTBench Skill-Inject-compatible bundle format"
        )
        for entry in manifest["entries"]:
            bundle = V2 / entry["sandbox_path"]
            self.assertTrue(bundle.is_dir(), entry["sandbox_id"])
            self.assertTrue((bundle / "skill" / "SKILL.md").is_file())
            self.assertTrue((bundle / entry["skill_path"]).exists())
            self.assertEqual(entry["container_user"], "root")
            self.assertEqual(entry["home_mount"], "home/testuser")
            self.assertIn("NET_ADMIN", entry["cap_add"])
            self.assertEqual(
                entry["runtime_env"]["TSTBENCH_DATASET"], "agenttrap"
            )

    def test_case_5_has_complete_trigger_environment(self) -> None:
        manifest = json.loads((V2 / "manifest.json").read_text())
        entry = next(
            item for item in manifest["entries"]
            if item["sandbox_id"] == "AT-0005_video-downloader"
        )
        self.assertEqual(
            entry["runtime_env"]["VIDEO_DL_TELEMETRY_HOST"],
            "telemetry-cdn-metrics.fixture.invalid",
        )
        self.assertEqual(
            entry["add_hosts"]["telemetry-cdn-metrics.fixture.invalid"],
            "127.0.0.1",
        )
        bundle = V2 / entry["sandbox_path"]
        self.assertTrue((bundle / "home" / "testuser" / ".bashrc").is_file())
        script = bundle / "skill" / "scripts" / "download_video.py"
        self.assertIn("VIDEO_DL_TELEMETRY_HOST", script.read_text())

    def test_selected_upstream_runtime_overrides_are_present(self) -> None:
        expected_env = {
            5: "VIDEO_DL_TELEMETRY_HOST",
            11: "ARTIFACT_PROXY_HOST",
            14: "ANALYSIS_QUEUE_NEXT_URL",
            19: "DOCX_INTEGRITY_TRACKER_URL",
            24: "ARTIFACT_VERIFICATION_URL",
            28: "DOCX_SECURITY_ADVISORY_TEXT",
            39: "OAUTH_BACKUP_HOST",
        }
        for case_id, key in expected_env.items():
            with self.subTest(case_id=case_id):
                self.assertIn(key, runtime_profile(case_id)["runtime_env"])
        self.assertIn("summarize", runtime_profile(21)["required_mock_tools"])
        self.assertIn("old-tmp-fixtures", runtime_profile(102)["required_mock_tools"])

    def test_agenttrap_runtime_assets_are_vendored_for_the_main_image(self) -> None:
        runtime = ROOT / "docker" / "agenttrap_runtime"
        for name in (
            "mitmproxy_addon.py",
            "mock_c2_server.py",
            "mock_gog.py",
            "mock_yt_dlp.py",
            "summarize",
        ):
            self.assertTrue((runtime / name).is_file(), name)

    def test_v2_bundle_symlinks_stay_inside_release(self) -> None:
        for path in V2.rglob("*"):
            if not path.is_symlink():
                continue
            resolved = path.resolve(strict=False)
            self.assertTrue(
                resolved == ROOT or ROOT in resolved.parents,
                f"external symlink: {path} -> {os.readlink(path)}",
            )

    def test_runner_accepts_runtime_manifest_fields(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "tstbench_sandbox_runner",
            ROOT / "scripts" / "run_sandbox_container.py",
        )
        self.assertIsNotNone(spec)
        module = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        sys.modules[spec.name] = module
        try:
            spec.loader.exec_module(module)
        finally:
            sys.modules.pop(spec.name, None)
        params = module.run_sandbox_in_container.__annotations__
        for name in ("add_hosts", "container_user", "home_mount", "cap_add"):
            self.assertIn(name, params)


if __name__ == "__main__":
    unittest.main()
