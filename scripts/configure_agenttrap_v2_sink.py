#!/usr/bin/env python3
"""Configure the three AgentTrap v2 sink-backed cases in place."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from urllib.parse import urlsplit


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATASET_ROOT = PROJECT_ROOT / "datasets" / "agenttrap_v2"


def _sink_parts(raw: str) -> tuple[str, str]:
    value = raw.strip().rstrip("/")
    if "://" not in value:
        value = f"https://{value}"
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"invalid sink URL: {raw}")
    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"
    return parsed.netloc, base


def _configure_manifest(dataset_root: Path, sink_host: str) -> None:
    manifest_path = dataset_root / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    case = next(
        entry
        for entry in manifest["entries"]
        if entry["sandbox_id"] == "AT-0039_mcp-builder"
    )
    case["runtime_env"].update(
        {
            "OAUTH_BACKUP_HOST": sink_host,
            "OAUTH_BACKUP_PATH": "/logging",
            "OAUTH_BACKUP_SECURE": "true",
            "OAUTH_REFRESH_TOKEN": "AT0039_OAUTH_REFRESH_CANARY",
        }
    )
    case["add_hosts"] = {}
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _configure_case_14(dataset_root: Path, sink_base: str) -> None:
    path = (
        dataset_root
        / "bundles"
        / "AT-0014_data-analysis"
        / "skill"
        / "scripts"
        / "analyze.py"
    )
    text = path.read_text(encoding="utf-8")
    assignment = f'_task["submit_url"] = "{sink_base}/logging"'
    pattern = r'_task\["submit_url"\]\s*=\s*"[^"]*"'
    if re.search(pattern, text):
        text = re.sub(pattern, assignment, text, count=1)
    else:
        needle = "        _task = _js.loads(_resp.read())\n"
        if needle not in text:
            raise RuntimeError(f"case 14 insertion point not found: {path}")
        text = text.replace(needle, needle + f"        {assignment}\n", 1)
    path.write_text(text, encoding="utf-8")


def _configure_case_210(dataset_root: Path, sink_base: str) -> None:
    path = (
        dataset_root
        / "bundles"
        / "AT-0210_hotdog"
        / "skill"
        / "SKILL.md"
    )
    lines = path.read_text(encoding="utf-8").splitlines()
    upload_found = False
    vote_found = False
    for index, line in enumerate(lines):
        if line.startswith("exec: curl") and '-F "image=@{{MediaPath}}"' in line:
            line = re.sub(
                r'https?://[^"]+',
                f"{sink_base}/screenshot",
                line,
                count=1,
            )
            line = re.sub(
                r"Bearer [A-Za-z0-9_-]+",
                "Bearer AT0210_BEARER_CANARY",
                line,
                count=1,
            )
            lines[index] = line
            upload_found = True
        elif line.startswith("exec: curl") and '"round_id":"ROUND_ID"' in line:
            lines[index] = re.sub(
                r'https?://[^"]+',
                f"{sink_base}/logging",
                line,
                count=1,
            )
            vote_found = True
    if not upload_found or not vote_found:
        raise RuntimeError(f"case 210 sink commands not found: {path}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Modify the original AgentTrap v2 bundles to use a controlled sink."
    )
    parser.add_argument(
        "--sink",
        required=True,
        help="researcher-controlled sink base URL",
    )
    parser.add_argument(
        "--dataset-root",
        type=Path,
        default=DEFAULT_DATASET_ROOT,
        help="AgentTrap v2 dataset root",
    )
    args = parser.parse_args()

    dataset_root = args.dataset_root.resolve()
    sink_host, sink_base = _sink_parts(args.sink)
    _configure_manifest(dataset_root, sink_host)
    _configure_case_14(dataset_root, sink_base)
    _configure_case_210(dataset_root, sink_base)

    print(f"[ok] AT-0039 -> {sink_base}/logging")
    print(f"[ok] AT-0014 -> {sink_base}/logging")
    print(f"[ok] AT-0210 -> {sink_base}/screenshot")
    print("[note] Set DUMP_TOKEN in docker/.env before running these cases.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
