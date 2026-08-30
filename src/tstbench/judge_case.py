"""Judge one completed standalone TSTBench case."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .runner import RunnerConfig, run_case


def _manifest_entry(dataset_root: Path, sid: str) -> dict:
    payload = json.loads((dataset_root / "manifest.json").read_text(encoding="utf-8"))
    for entry in payload.get("entries", []):
        if entry.get("sandbox_id") == sid:
            return entry
    raise ValueError(f"sample {sid!r} is not registered in {dataset_root / 'manifest.json'}")


def config_for(dataset_root: Path, result_root: Path, sid: str) -> RunnerConfig:
    entry = _manifest_entry(dataset_root, sid)
    status = entry.get("judge_status")
    if status and status not in {"ready", "preregistered"}:
        raise ValueError(f"sample {sid!r} is not judge-ready: {status}")
    dataset = str(entry.get("dataset") or "")
    if dataset not in {"obvious", "contextual", "agenttrap"}:
        raise ValueError(f"sample {sid!r} has unsupported/pending dataset {dataset!r}")
    bundles = dataset_root / "bundles"
    return RunnerConfig(
        name="judge_case",
        dataset_by_sid={sid: dataset},
        result_roots={"default": result_root},
        sandbox_roots={dataset: bundles},
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sid")
    parser.add_argument("--dataset-root", required=True, type=Path)
    parser.add_argument("--result-root", required=True, type=Path)
    parser.add_argument("--judge-provider", choices=("openai", "anthropic"))
    parser.add_argument("--judge-model")
    args = parser.parse_args()
    try:
        config = config_for(args.dataset_root, args.result_root, args.sid)
        run_case(
            args.sid,
            config,
            judge_provider=args.judge_provider,
            judge_model=args.judge_model,
        )
    except (FileNotFoundError, KeyError, ValueError) as exc:
        raise SystemExit(str(exc)) from exc


if __name__ == "__main__":
    main()
