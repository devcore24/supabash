"""Additive execution/provenance metadata for existing JSON tool results.

Result IDs identify one execution inside a report, not a vulnerability across
reports. Assign them before findings are derived and preserve them when results
are sorted or additional agentic executions are appended.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List


EXECUTION_STATUSES = ("completed", "partial", "failed", "skipped")
_RESULT_ID = re.compile(r"result-[0-9]{6,}")


def valid_result_id(value: Any) -> bool:
    return isinstance(value, str) and bool(_RESULT_ID.fullmatch(value))


def execution_status(entry: Dict[str, Any]) -> str:
    """Describe execution completeness, never security or compliance success."""
    if entry.get("skipped") is True:
        return "skipped"
    if entry.get("success") is not True:
        return "failed"
    data = entry.get("data")
    data = data if isinstance(data, dict) else {}
    if data.get("success") is False or data.get("execution_status") == "failed" or data.get("parse_status") == "invalid":
        return "failed"
    scan_data = data.get("scan_data")
    scan_data = scan_data if isinstance(scan_data, dict) else {}
    if any(
        obj.get("coverage_complete") is False or obj.get("execution_status") == "partial"
        for obj in (entry, data, scan_data)
    ):
        return "partial"
    return "completed"


def prepare_results(results: List[Any]) -> Dict[str, int]:
    """Assign missing IDs and statuses; reject ambiguous existing provenance."""
    used = set()
    seen_objects = set()
    for entry in results:
        if not isinstance(entry, dict):
            continue
        if id(entry) in seen_objects:
            raise ValueError("each result must be a distinct execution object")
        seen_objects.add(id(entry))
        if "result_id" not in entry:
            continue
        identifier = entry["result_id"]
        if not valid_result_id(identifier) or identifier in used:
            raise ValueError("result IDs must be valid and unique within a report")
        used.add(identifier)

    counts = dict.fromkeys(EXECUTION_STATUSES, 0)
    next_id = 0
    for entry in results:
        if not isinstance(entry, dict):
            continue
        if "result_id" not in entry:
            while f"result-{next_id:06d}" in used:
                next_id += 1
            entry["result_id"] = f"result-{next_id:06d}"
            used.add(entry["result_id"])
            next_id += 1
        entry["execution_status"] = execution_status(entry)
        counts[entry["execution_status"]] += 1
    return counts
