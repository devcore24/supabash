"""Small, dependency-free installer bridge to the runtime ToolSpec checks."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from supabash.tool_registry import load_tool_registry, resolve_best_executable


def assess_tool(manifest: Path, tool_id: str, executable: str | None = None,
                minimum_version: str | None = None) -> dict:
    tool = load_tool_registry(manifest).require(tool_id)
    spec = tool.primary_executable
    baseline = minimum_version or tool.recommended_version
    result = {"tool": tool.id, "path": executable, "ok": False,
              "detected_version": None, "recommended_version": baseline}
    if spec is None:
        return {**result, "message": "no executable is configured"}
    # An explicit path verifies the new installation, not a stale alternative.
    which = (lambda _: executable) if executable else None
    resolution = resolve_best_executable(
        spec, recommended_version=baseline, tool_names=tool.names, which=which,
    )
    selected = resolution.selected
    if selected is None:
        return {**result, "message": "executable is missing"}
    result.update(path=selected.path, detected_version=selected.detected_version)
    if not selected.health.ok:
        return {**result, "message": "safe startup probe failed"}
    if baseline and selected.version_status not in {"recommended", "newer_than_recommended"}:
        return {**result, "message": "version is outdated or could not be verified"}
    return {**result, "ok": True, "message": "health and version verified"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("tool")
    parser.add_argument("--executable")
    parser.add_argument("--minimum-version")
    args = parser.parse_args()
    try:
        result = assess_tool(args.manifest, args.tool, args.executable, args.minimum_version)
    except (OSError, ValueError, KeyError):
        result = {"tool": args.tool, "ok": False, "message": "invalid tool registry or selection"}
    print(json.dumps(result))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
