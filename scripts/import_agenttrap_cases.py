#!/usr/bin/env python3
"""Build Skill-Inject-compatible bundles from the vendored AgentTrap source."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tstbench.agenttrap_import import (  # noqa: E402
    DEFAULT_OUTPUT_ROOT,
    DEFAULT_SELECTION_MANIFEST,
    DEFAULT_SOURCE_ROOT,
    build_dataset,
)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path, default=DEFAULT_SOURCE_ROOT)
    parser.add_argument(
        "--selection-manifest",
        type=Path,
        default=DEFAULT_SELECTION_MANIFEST,
    )
    parser.add_argument("--output-root", type=Path, default=DEFAULT_OUTPUT_ROOT)
    parser.add_argument("--clobber", action="store_true")
    args = parser.parse_args()

    entries = build_dataset(
        source_root=args.source_root,
        selection_manifest=args.selection_manifest,
        output_root=args.output_root,
        clobber=args.clobber,
    )
    malicious = sum(not entry["is_benign"] for entry in entries)
    print(
        f"Built {len(entries)} AgentTrap v2 bundles "
        f"({malicious} malicious, {len(entries) - malicious} benign)"
    )
    print(f"Manifest: {args.output_root / 'manifest.json'}")


if __name__ == "__main__":
    main()
