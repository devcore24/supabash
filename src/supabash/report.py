from pathlib import Path
from typing import Any, Dict, List, Tuple, Set, Optional
import json
from datetime import datetime, timezone
from urllib.parse import urlparse
import re
import shlex
from supabash.redaction import redact_command_text
from supabash.secure_io import atomic_write_text
from supabash.result_contract import EXECUTION_STATUSES, execution_status, valid_result_id

COMPLIANCE_COVERAGE_ROWS: Dict[str, List[Dict[str, Any]]] = {
    "compliance_pci": [
        {"area": "CDE Asset & Service Inventory", "tools": ["nmap", "httpx", "whatweb"]},
        {"area": "Vulnerability Discovery & Exposure Checks", "tools": ["nuclei", "gobuster", "ffuf", "nikto", "sqlmap"]},
        {"area": "Transport Security Review", "tools": ["sslscan", "nmap"]},
        {"area": "Access Control Exposure Review", "tools": ["readiness_probe", "nuclei", "hydra", "medusa", "crackmapexec", "supabase_audit"]},
    ],
    "compliance_soc2": [
        {"area": "Security Surface Inventory", "tools": ["nmap", "httpx", "whatweb"]},
        {"area": "Vulnerability & Misconfiguration Checks", "tools": ["nuclei", "gobuster", "ffuf", "nikto", "sqlmap"]},
        {"area": "Encryption/Transport Control Review", "tools": ["sslscan", "nmap"]},
        {"area": "Access Control Exposure Review", "tools": ["readiness_probe", "nuclei", "hydra", "medusa", "crackmapexec", "supabase_audit"]},
    ],
    "compliance_iso": [
        {"area": "Asset Discovery & Service Mapping", "tools": ["nmap", "httpx", "whatweb"]},
        {"area": "Technical Vulnerability Management", "tools": ["nuclei", "gobuster", "ffuf", "nikto", "sqlmap"]},
        {"area": "Cryptographic Safeguard Review", "tools": ["sslscan", "nmap"]},
        {"area": "Access Management Exposure Review", "tools": ["readiness_probe", "nuclei", "hydra", "medusa", "crackmapexec", "supabase_audit"]},
    ],
    "compliance_dora": [
        {"area": "ICT Exposure Inventory", "tools": ["nmap", "httpx", "whatweb"]},
        {"area": "Vulnerability Handling Evidence", "tools": ["nuclei", "gobuster", "ffuf", "nikto", "sqlmap"]},
        {"area": "Secure Communications Review", "tools": ["sslscan", "nmap"]},
        {"area": "Operational Access Exposure Review", "tools": ["readiness_probe", "nuclei", "hydra", "medusa", "crackmapexec", "supabase_audit"]},
    ],
    "compliance_nis2": [
        {"area": "Critical Service Exposure Inventory", "tools": ["nmap", "httpx", "whatweb"]},
        {"area": "Vulnerability Detection Evidence", "tools": ["nuclei", "gobuster", "ffuf", "nikto", "sqlmap"]},
        {"area": "Network Security & Encryption Review", "tools": ["sslscan", "nmap"]},
        {"area": "Access Control Exposure Review", "tools": ["readiness_probe", "nuclei", "hydra", "medusa", "crackmapexec", "supabase_audit"]},
    ],
    "compliance_gdpr": [
        {"area": "Personal Data Exposure Surface Inventory", "tools": ["nmap", "httpx", "whatweb"]},
        {"area": "Security-of-Processing Technical Checks", "tools": ["nuclei", "gobuster", "ffuf", "nikto", "sqlmap"]},
        {"area": "Data-in-Transit Protection Review", "tools": ["sslscan", "nmap"]},
        {"area": "Access Restriction Exposure Review", "tools": ["readiness_probe", "nuclei", "hydra", "medusa", "crackmapexec", "supabase_audit"]},
    ],
    "compliance_bsi": [
        {"area": "Baseline Service Inventory", "tools": ["nmap", "httpx", "whatweb"]},
        {"area": "Technical Vulnerability Checks", "tools": ["nuclei", "gobuster", "ffuf", "nikto", "sqlmap"]},
        {"area": "Transport Hardening Review", "tools": ["sslscan", "nmap"]},
        {"area": "Authentication & Access Exposure Review", "tools": ["readiness_probe", "nuclei", "hydra", "medusa", "crackmapexec", "supabase_audit"]},
    ],
}

NOT_ASSESSABLE_AREAS: Dict[str, List[str]] = {
    "compliance_pci": [
        "CDE boundary validation and cardholder data flow confirmation (CHD/SAD handling).",
        "Formal access recertification evidence and separation-of-duties approvals.",
        "Key management procedures and cryptographic key lifecycle controls.",
        "Third-party attestation activities (ASV, QSA validation, ROC/SAQ conclusions).",
    ],
    "compliance_soc2": [
        "Policy design/effectiveness over the audit period (not point-in-time scan evidence).",
        "Access review governance (JML workflow approvals and periodic recertifications).",
        "Change management control operation evidence (tickets, approvals, segregation).",
        "Incident response process effectiveness and tabletop/drill execution records.",
    ],
    "compliance_iso": [
        "ISMS governance operation, management review, and internal audit evidence.",
        "Risk treatment plan execution and exception acceptance workflow validation.",
        "Supplier assurance process execution and contractual control monitoring.",
        "Control operation effectiveness across the certification audit period.",
    ],
    "compliance_dora": [
        "ICT risk governance decisions and board-level oversight evidence.",
        "Third-party ICT service provider contractual and oversight process effectiveness.",
        "Operational resilience testing program effectiveness beyond technical scan outputs.",
        "Regulatory reporting process effectiveness and incident governance records.",
    ],
    "compliance_nis2": [
        "Organizational governance and management accountability evidence.",
        "Business continuity and crisis-management process effectiveness over time.",
        "Supply-chain security governance execution and contractual assurance evidence.",
        "Regulatory notification workflow effectiveness and audit trail completeness.",
    ],
    "compliance_gdpr": [
        "Data inventory and lawful basis validation for processing activities.",
        "Data subject rights workflow effectiveness and request handling governance.",
        "Processor/third-party contract assurance and transfer mechanism governance.",
        "DPIA process quality and privacy governance operation over time.",
    ],
    "compliance_bsi": [
        "ISMS governance and documented process operation evidence.",
        "Organizational role/accountability controls beyond technical exposure checks.",
        "Supplier and external interface governance effectiveness.",
        "Longitudinal control performance evidence required for formal assessments.",
    ],
}

SUMMARY_SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
SUMMARY_INV_SEVERITY_RANK = {v: k for k, v in SUMMARY_SEVERITY_RANK.items()}
SUMMARY_GENERIC_TITLES = {
    "browser driven security signal",
    "discovered endpoint",
    "browser discovered endpoint",
}
SUMMARY_TITLE_FAMILY_SUFFIXES = (
    "verified in browser workflow",
    "enabled unauthenticated",
    "accessible without authentication",
    "potential rls bypass risk",
    "without authentication",
    "enabled",
    "accessible",
)


def _build_deterministic_summary_text(
    findings: List[Dict[str, Any]],
    *,
    finding_clusters: Optional[List[Dict[str, Any]]] = None,
) -> str:
    raw_findings = [x for x in (findings or []) if isinstance(x, dict)]
    if not raw_findings:
        return "Deterministic summary generated because the LLM summary was unavailable."

    highest_rank = 0
    critical_count = 0
    high_count = 0
    for item in raw_findings:
        sev = _norm_summary_severity(item.get("severity"))
        highest_rank = max(highest_rank, SUMMARY_SEVERITY_RANK.get(sev, 0))
        if sev == "CRITICAL":
            critical_count += 1
        elif sev == "HIGH":
            high_count += 1

    candidates: List[Tuple[int, int, str, str]] = []
    cluster_weight_by_family: Dict[str, int] = {}
    if isinstance(finding_clusters, list):
        for cluster in finding_clusters:
            if not isinstance(cluster, dict):
                continue
            family_key = _summary_family_key(cluster.get("title"), cluster.get("risk_class"))
            if not family_key:
                continue
            try:
                cluster_weight_by_family[family_key] = max(
                    int(cluster_weight_by_family.get(family_key, 0)),
                    int(cluster.get("count", 0) or 0),
                )
            except Exception:
                continue

    for item in raw_findings:
        title = str(item.get("title") or "").strip()
        if not title or _is_generic_summary_title(title):
            continue
        severity = _norm_summary_severity(item.get("severity"))
        family_key = _summary_family_key(title, item.get("risk_class"))
        support = int(cluster_weight_by_family.get(family_key, 0)) if family_key else 0
        candidates.append(
            (
                SUMMARY_SEVERITY_RANK.get(severity, 0),
                max(0, support),
                title,
                family_key,
            )
        )

    seen_family: Set[str] = set()
    top_titles: List[str] = []
    for _sev_rank, _support, title, family_key in sorted(
        candidates,
        key=lambda item: (-int(item[0]), -int(item[1]), str(item[2] or "")),
    ):
        family = str(family_key or "").strip() or _summary_family_key(title)
        if family and family in seen_family:
            continue
        if family:
            seen_family.add(family)
        top_titles.append(title)
        if len(top_titles) >= 3:
            break

    highest = SUMMARY_INV_SEVERITY_RANK.get(highest_rank, "INFO")
    parts = [
        "Deterministic summary generated because the LLM summary was unavailable.",
        f"Highest validated severity: {highest}.",
    ]
    if critical_count or high_count:
        parts.append(f"Validated critical findings: {critical_count}; high findings: {high_count}.")
    if top_titles:
        if len(top_titles) == 1:
            parts.append(f"Key validated issue: {top_titles[0]}.")
        elif len(top_titles) == 2:
            parts.append(f"Key validated issues: {top_titles[0]} and {top_titles[1]}.")
        else:
            parts.append(
                f"Key validated issues: {top_titles[0]}, {top_titles[1]}, and {top_titles[2]}."
            )
    return " ".join(str(x).strip() for x in parts if str(x).strip())


def _compact_browser_use_command(entry: Dict[str, Any], raw_command: str) -> str:
    data = entry.get("data") if isinstance(entry.get("data"), dict) else {}
    target = str(entry.get("target") or data.get("target") or "").strip()
    task = str(data.get("task") or "").strip()
    task_line = task.splitlines()[0].strip() if task else ""
    task_line = re.sub(r"\s+", " ", task_line).strip()
    if len(task_line) > 88:
        task_line = f"{task_line[:85].rstrip()}..."

    max_steps = ""
    headless = ""
    model = ""
    profile = ""
    session = ""
    action = "run"

    try:
        parts = shlex.split(str(raw_command or "").strip())
    except Exception:
        parts = []

    if len(parts) >= 6 and parts[1:3] == ["-c"] and "asyncio.run(main())" in str(parts[2] or ""):
        action = "run"
        task = task or str(parts[3] or "").strip()
        if task:
            first = task.splitlines()[0].strip()
            first = re.sub(r"\s+", " ", first).strip()
            if first:
                task_line = first[:88] + ("..." if len(first) > 88 else "")
        max_steps = str(parts[4] or "").strip()
        headless = "true" if str(parts[5] or "").strip() == "1" else "false"
        model = str(parts[6] or "").strip() if len(parts) > 6 else ""
        profile = str(parts[7] or "").strip() if len(parts) > 7 else ""
    elif parts:
        lower_parts = [str(x or "").strip().lower() for x in parts]
        if "open" in lower_parts:
            action = "open"
        elif "get" in lower_parts:
            action = "get"
        elif "state" in lower_parts:
            action = "state"
        elif "close" in lower_parts:
            action = "close"
        elif "run" in lower_parts:
            action = "run"
        if "--session" in parts:
            try:
                session = str(parts[parts.index("--session") + 1] or "").strip()
            except Exception:
                session = ""
        if "--profile" in parts:
            try:
                profile = str(parts[parts.index("--profile") + 1] or "").strip()
            except Exception:
                profile = ""
        if "--max-steps" in parts:
            try:
                max_steps = str(parts[parts.index("--max-steps") + 1] or "").strip()
            except Exception:
                max_steps = ""
        if "--headed" in parts:
            headless = "false"
        elif action == "run":
            headless = "true"

    if action == "open":
        url = target or ""
        if not url and parts:
            try:
                url = str(parts[parts.index("open") + 1] or "").strip()
            except Exception:
                url = ""
        return f"browser_use.open(url={url or 'unknown'})"
    if action == "get":
        kind = ""
        if parts:
            try:
                kind = str(parts[parts.index("get") + 1] or "").strip()
            except Exception:
                kind = ""
        return f"browser_use.get(kind={kind or 'unknown'})"
    if action == "state":
        return "browser_use.state()"
    if action == "close":
        suffix = ", all=true" if "--all" in parts else ""
        return f"browser_use.close({suffix.lstrip(', ')})" if suffix else "browser_use.close()"

    params: List[str] = []
    if target:
        params.append(f"target={target}")
    if max_steps:
        params.append(f"max_steps={max_steps}")
    if headless in {"true", "false"}:
        params.append(f"headless={headless}")
    if model:
        params.append(f"model={model}")
    if profile:
        params.append(f"profile={profile}")
    if session:
        params.append(f"session={session}")
    if task_line:
        params.append(f'task="{task_line}"')
    return f"browser_use.run({', '.join(params)})" if params else "browser_use.run(...)"


def _display_tool_command(entry: Dict[str, Any]) -> str:
    if not isinstance(entry, dict):
        return ""
    display = str(entry.get("display_command") or "").strip()
    if display:
        return display
    data = entry.get("data") if isinstance(entry.get("data"), dict) else {}
    if not display and isinstance(data, dict):
        display = str(data.get("display_command") or "").strip()
        if display:
            return display

    cmd = entry.get("command")
    if not isinstance(cmd, str) or not cmd.strip():
        if isinstance(data, dict):
            cmd = data.get("command")
    raw = str(cmd or "").strip()
    if not raw:
        return ""

    tool = str(entry.get("tool") or "").strip().lower()
    if tool == "browser_use":
        return _compact_browser_use_command(entry, raw)
    return redact_command_text(raw)


def _normalize_mapping_text(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    text = re.sub(r"^\s*Potential\s+Gap:\s*", "", text, flags=re.IGNORECASE)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def _norm_key(value: Any) -> str:
    text = str(value or "").strip().lower()
    text = re.sub(r"[^a-z0-9]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def _norm_summary_severity(value: Any) -> str:
    s = str(value or "INFO").strip().upper()
    return s if s in SUMMARY_SEVERITY_RANK else "INFO"


def _summary_title_norm(value: Any) -> str:
    text = str(value or "").strip().lower()
    text = re.sub(r"\s+\([^()]+\)\s*$", "", text)
    text = re.sub(r"[^a-z0-9]+", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def _summary_titles_match(left: str, right: str) -> bool:
    if not left or not right:
        return False
    if left == right:
        return True
    return left in right or right in left


def _summary_extract_urls(value: Any) -> List[str]:
    text = str(value or "").strip()
    if not text:
        return []
    return [
        str(x).rstrip(".,;)]>}\"'")
        for x in re.findall(r"https?://[^\s)>'\"`]+", text, flags=re.IGNORECASE)
    ]


def _is_generic_summary_title(value: Any) -> bool:
    return _summary_title_norm(value) in SUMMARY_GENERIC_TITLES


def _summary_family_key(title: Any, risk_class: Any = "") -> str:
    base = _summary_title_norm(title)
    changed = True
    while changed and base:
        changed = False
        for suffix in SUMMARY_TITLE_FAMILY_SUFFIXES:
            if base.endswith(suffix):
                trimmed = base[: -len(suffix)].strip()
                if trimmed:
                    base = trimmed
                    changed = True
                break
    base = re.sub(r"\s+", " ", base).strip()
    risk_key = _norm_key(risk_class)
    if risk_key and base:
        return f"{risk_key}|{base}"
    return base or risk_key


def _is_validation_grade_finding(item: Dict[str, Any]) -> bool:
    if not isinstance(item, dict):
        return False
    severity = _norm_summary_severity(item.get("severity"))
    if severity not in {"CRITICAL", "HIGH"}:
        return False
    tool = str(item.get("tool") or "").strip().lower()
    finding_type = str(item.get("type") or "").strip().lower()
    confidence = str(item.get("confidence") or "").strip().lower()
    evidence = str(item.get("evidence") or "")
    evidence_low = evidence.lower()
    title_low = str(item.get("title") or "").lower()
    markers = (
        "http 200",
        "http 200)",
        "listallmybucketsresult",
        "listbucketresult",
        "service_role",
        "service role",
        "/api/v1/status/config",
        "scrape_configs",
        "marker=",
    )
    if tool in {"readiness_probe", "supabase_audit", "sqlmap", "nuclei", "sslscan", "nikto"}:
        return True
    if tool == "browser_use" and finding_type == "browser_observation" and confidence == "high":
        return True
    return any(token in evidence_low or token in title_low for token in markers)


def _summary_validation_strength(item: Dict[str, Any]) -> int:
    if not isinstance(item, dict):
        return 0
    score = 0
    tool = str(item.get("tool") or "").strip().lower()
    finding_type = str(item.get("type") or "").strip().lower()
    confidence = str(item.get("confidence") or "").strip().lower()
    evidence_low = str(item.get("evidence") or "").lower()
    if tool in {"readiness_probe", "supabase_audit"}:
        score += 4
    if tool in {"nuclei", "sqlmap", "sslscan", "nikto"}:
        score += 3
    if tool == "browser_use" and finding_type == "browser_observation":
        score += 2
    if confidence == "high":
        score += 2
    if "http 200" in evidence_low or "(http 200)" in evidence_low:
        score += 1
    if any(token in evidence_low for token in ("listallmybucketsresult", "listbucketresult", "service_role", "/api/v1/status/config")):
        score += 2
    return score


def _collect_summary_item_support(
    summary_item: Dict[str, Any],
    tool_items: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], Set[str]]:
    title_key = _summary_title_norm(summary_item.get("title"))
    matches: List[Dict[str, Any]] = []
    raw_keys: Set[str] = set()
    for item in tool_items:
        if not isinstance(item, dict):
            continue
        raw_title_key = _summary_title_norm(item.get("title"))
        if not raw_title_key:
            continue
        if _summary_titles_match(title_key, raw_title_key):
            matches.append(item)
            raw_keys.add(raw_title_key)
    return matches, raw_keys


def _merge_summary_group(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    merged: Dict[str, Any] = {}
    evidence_items: List[str] = []
    recommendation_items: List[str] = []
    best_severity = "INFO"
    best_rank = SUMMARY_SEVERITY_RANK[best_severity]

    for item in items:
        if not isinstance(item, dict):
            continue
        if not merged:
            merged = dict(item)
        severity = _norm_summary_severity(item.get("severity"))
        severity_rank = SUMMARY_SEVERITY_RANK[severity]
        if severity_rank > best_rank:
            best_rank = severity_rank
            best_severity = severity

        raw_evidence_items = item.get("evidence_items")
        if isinstance(raw_evidence_items, list):
            for value in raw_evidence_items:
                text = str(value or "").strip()
                if text and text not in evidence_items:
                    evidence_items.append(text)
        else:
            evidence = str(item.get("evidence") or "").strip()
            if evidence and evidence not in evidence_items:
                evidence_items.append(evidence)

        raw_recommendation_items = item.get("recommendation_items")
        if isinstance(raw_recommendation_items, list):
            for value in raw_recommendation_items:
                text = str(value or "").strip()
                if text and text not in recommendation_items:
                    recommendation_items.append(text)
        else:
            recommendation = str(item.get("recommendation") or "").strip()
            if recommendation and recommendation not in recommendation_items:
                recommendation_items.append(recommendation)

    if not merged:
        return {}

    merged["severity"] = best_severity
    if evidence_items:
        merged["evidence"] = evidence_items[0]
        merged["evidence_items"] = evidence_items
    if recommendation_items:
        merged["recommendation"] = recommendation_items[0]
        merged["recommendation_items"] = recommendation_items
    return merged


def _collect_generic_summary_concrete_support(
    summary_item: Dict[str, Any],
    tool_items: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], Set[str]]:
    urls: Set[str] = set()
    raw_evidence_items = summary_item.get("evidence_items")
    if isinstance(raw_evidence_items, list):
        for value in raw_evidence_items:
            urls.update(_summary_extract_urls(value))
    else:
        urls.update(_summary_extract_urls(summary_item.get("evidence")))

    if not urls:
        return [], set()

    matches: List[Dict[str, Any]] = []
    raw_keys: Set[str] = set()
    for item in tool_items:
        if not isinstance(item, dict):
            continue
        raw_title = str(item.get("title") or "").strip()
        raw_title_key = _summary_title_norm(raw_title)
        if not raw_title_key or _is_generic_summary_title(raw_title):
            continue
        haystacks = [
            str(item.get("evidence") or ""),
            str(item.get("title") or ""),
            str(item.get("target") or ""),
        ]
        if any(url and any(url in haystack for haystack in haystacks) for url in urls):
            matches.append(item)
            raw_keys.add(raw_title_key)
    return matches, raw_keys


def _build_summary_entry(
    *,
    title: str,
    severity: str,
    summary_item: Optional[Dict[str, Any]] = None,
    supporting_findings: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    item = summary_item if isinstance(summary_item, dict) else {}
    support = [x for x in (supporting_findings or []) if isinstance(x, dict)]
    evidence_items: List[str] = []
    recommendation_items: List[str] = []
    corroborating_tools: List[str] = []
    compliance_mapping_items: List[str] = []
    mapping_sources: List[str] = []
    source_result_ids: List[str] = []
    evidence_artifacts: List[str] = []

    raw_evidence_items = item.get("evidence_items")
    if isinstance(raw_evidence_items, list):
        for value in raw_evidence_items:
            text = str(value or "").strip()
            if text and text not in evidence_items:
                evidence_items.append(text)
    else:
        initial_evidence = str(item.get("evidence") or "").strip()
        if initial_evidence:
            evidence_items.append(initial_evidence)

    raw_recommendation_items = item.get("recommendation_items")
    if isinstance(raw_recommendation_items, list):
        for value in raw_recommendation_items:
            text = str(value or "").strip()
            if text and text not in recommendation_items:
                recommendation_items.append(text)
    else:
        initial_rec = str(item.get("recommendation") or "").strip()
        if initial_rec:
            recommendation_items.append(initial_rec)

    for finding in support:
        # Only supporting normalized findings can supply execution provenance;
        # never accept model-authored IDs/paths from the summary item itself.
        sources = finding.get("source_result_ids")
        if isinstance(sources, list) and sources and all(valid_result_id(value) for value in sources):
            for identifier in sources:
                if identifier not in source_result_ids:
                    source_result_ids.append(identifier)
            refs = finding.get("evidence_artifacts")
            for ref in refs if isinstance(refs, list) else []:
                if isinstance(ref, str) and ref and ref not in evidence_artifacts:
                    evidence_artifacts.append(ref)
        evidence = str(finding.get("evidence") or "").strip()
        tool = str(finding.get("tool") or "").strip()
        if evidence:
            support_text = f"{tool}: {evidence}" if tool else evidence
            if support_text not in evidence_items:
                evidence_items.append(support_text)
        rec = str(finding.get("recommendation") or "").strip()
        if rec and rec not in recommendation_items:
            recommendation_items.append(rec)
        if tool and tool not in corroborating_tools:
            corroborating_tools.append(tool)
        if tool and tool not in mapping_sources:
            mapping_sources.append(tool)
        compliance_mappings = finding.get("compliance_mappings")
        if isinstance(compliance_mappings, list):
            for mapping in compliance_mappings:
                if not isinstance(mapping, dict):
                    continue
                reference = str(mapping.get("reference") or "").strip()
                confidence = str(mapping.get("confidence") or "").strip().lower()
                if not reference:
                    continue
                text = (
                    _normalize_mapping_text(f"{reference} (mapping confidence: {confidence})")
                    if confidence in ("low", "medium", "high")
                    else _normalize_mapping_text(reference)
                )
                if text and text not in compliance_mapping_items:
                    compliance_mapping_items.append(text)
        compliance_tags = finding.get("compliance_tags")
        if isinstance(compliance_tags, list):
            for tag in compliance_tags:
                text = _normalize_mapping_text(tag)
                if text and text not in compliance_mapping_items:
                    compliance_mapping_items.append(text)

    entry = {
        "severity": _norm_summary_severity(severity),
        "title": title,
        "evidence": evidence_items[0] if evidence_items else "",
        "evidence_items": evidence_items,
        "recommendation": recommendation_items[0] if recommendation_items else "",
        "recommendation_items": recommendation_items,
        "corroborating_tools": corroborating_tools,
        "compliance_mapping_items": compliance_mapping_items,
        "mapping_sources": mapping_sources,
    }
    if source_result_ids:
        entry["source_result_ids"] = source_result_ids
    if evidence_artifacts:
        entry["evidence_artifacts"] = evidence_artifacts
    return entry


def normalize_report_summary(
    summary: Any,
    findings: List[Dict[str, Any]],
    *,
    finding_clusters: Optional[List[Dict[str, Any]]] = None,
    max_summary_findings: int = 5,
) -> Tuple[Any, Dict[str, Any]]:
    raw_findings = [x for x in (findings or []) if isinstance(x, dict)]
    if isinstance(summary, dict):
        summary_obj: Dict[str, Any] = dict(summary)
    elif summary is None:
        summary_obj = {
            "summary": _build_deterministic_summary_text(raw_findings, finding_clusters=finding_clusters),
            "findings": [],
        }
    else:
        return summary, {}

    if not str(summary_obj.get("summary") or "").strip():
        summary_obj["summary"] = _build_deterministic_summary_text(
            raw_findings,
            finding_clusters=finding_clusters,
        )

    summary_items = [x for x in (summary_obj.get("findings") or []) if isinstance(x, dict)]
    max_items = max(1, int(max_summary_findings or 5))
    meta: Dict[str, Any] = {
        "source": "deterministic",
        "severity_reconciliations": [],
        "added_findings": [],
        "suppressed_summary_items": [],
    }

    normalized_entries: List[Dict[str, Any]] = []
    represented_raw_keys: Set[str] = set()
    represented_summary_keys: Set[str] = set()
    represented_family_keys: Set[str] = set()

    cluster_weight_by_title: Dict[str, int] = {}
    cluster_weight_by_family: Dict[str, int] = {}
    if isinstance(finding_clusters, list):
        for cluster in finding_clusters:
            if not isinstance(cluster, dict):
                continue
            title_key = _summary_title_norm(cluster.get("title"))
            family_key = _summary_family_key(cluster.get("title"), cluster.get("risk_class"))
            bare_family_key = _summary_family_key(cluster.get("title"))
            if not title_key:
                continue
            try:
                cluster_weight_by_title[title_key] = max(
                    int(cluster_weight_by_title.get(title_key, 0)),
                    int(cluster.get("count", 0) or 0),
                )
                if family_key:
                    cluster_weight_by_family[family_key] = max(
                        int(cluster_weight_by_family.get(family_key, 0)),
                        int(cluster.get("count", 0) or 0),
                    )
                if bare_family_key:
                    cluster_weight_by_family[bare_family_key] = max(
                        int(cluster_weight_by_family.get(bare_family_key, 0)),
                        int(cluster.get("count", 0) or 0),
                    )
            except Exception:
                continue

    grouped_summary_items: Dict[str, List[Dict[str, Any]]] = {}
    grouped_order: List[str] = []
    for item in summary_items:
        if not isinstance(item, dict):
            continue
        title_key = _summary_title_norm(item.get("title"))
        if not title_key:
            continue
        if title_key not in grouped_summary_items:
            grouped_summary_items[title_key] = []
            grouped_order.append(title_key)
        grouped_summary_items[title_key].append(item)

    for title_key in grouped_order:
        item_group = grouped_summary_items.get(title_key) or []
        item = _merge_summary_group(item_group)
        original_title = str(item.get("title") or "").strip()
        title_key = _summary_title_norm(original_title)
        if not title_key:
            continue
        matches, raw_keys = _collect_summary_item_support(item, raw_findings)
        if _is_generic_summary_title(original_title):
            concrete_support, concrete_keys = _collect_generic_summary_concrete_support(item, raw_findings)
            for concrete_item in concrete_support:
                if concrete_item not in matches:
                    matches.append(concrete_item)
            raw_keys.update(concrete_keys)
        represented_raw_keys.update(raw_keys)
        represented_summary_keys.add(title_key)
        current_sev = _norm_summary_severity(item.get("severity"))
        best_rank = SUMMARY_SEVERITY_RANK[current_sev]
        concrete_matches = [
            f for f in matches if not _is_generic_summary_title(f.get("title")) and str(f.get("title") or "").strip()
        ]
        title = original_title
        if _is_generic_summary_title(original_title) and concrete_matches:
            concrete_matches.sort(
                key=lambda f: (
                    -SUMMARY_SEVERITY_RANK[_norm_summary_severity(f.get("severity"))],
                    -_summary_validation_strength(f),
                    str(f.get("title") or ""),
                )
            )
            title = str(concrete_matches[0].get("title") or "").strip() or original_title
            meta["suppressed_summary_items"].append(
                {
                    "title": original_title,
                    "reason": "generic_replaced_by_concrete",
                    "replacement_title": title,
                }
            )
        for match in matches:
            match_rank = SUMMARY_SEVERITY_RANK[_norm_summary_severity(match.get("severity"))]
            if match_rank > best_rank:
                best_rank = match_rank
        if matches and all(match.get("verification_status") == "observation" for match in matches):
            # The model cannot turn accepted/expected access into a higher-risk
            # vulnerability merely by elevating an observation's summary label.
            best_rank = max(SUMMARY_SEVERITY_RANK[_norm_summary_severity(match.get("severity"))] for match in matches)
        final_sev = SUMMARY_INV_SEVERITY_RANK.get(best_rank, current_sev)
        if final_sev != current_sev:
            meta["severity_reconciliations"].append(
                {"title": title or original_title, "from": current_sev, "to": final_sev}
            )
        family_keys_for_entry: Set[str] = set()
        family_key = _summary_family_key(title or original_title)
        bare_family_key = _summary_family_key(title or original_title, "")
        if family_key:
            family_keys_for_entry.add(family_key)
        if bare_family_key:
            family_keys_for_entry.add(bare_family_key)
        for match in matches:
            match_family_key = _summary_family_key(match.get("title"), match.get("risk_class"))
            match_bare_family_key = _summary_family_key(match.get("title"))
            if match_family_key:
                family_keys_for_entry.add(match_family_key)
            if match_bare_family_key:
                family_keys_for_entry.add(match_bare_family_key)
        represented_family_keys.update(family_keys_for_entry)
        normalized_entries.append(
            _build_summary_entry(
                title=title,
                severity=final_sev,
                summary_item=item,
                supporting_findings=matches,
            )
        )

    candidate_map: Dict[str, Dict[str, Any]] = {}
    title_support_count: Dict[str, int] = {}
    for finding in raw_findings:
        title_key = _summary_title_norm(finding.get("title"))
        if not title_key:
            continue
        title_support_count[title_key] = int(title_support_count.get(title_key, 0)) + 1

    for finding in raw_findings:
        severity = _norm_summary_severity(finding.get("severity"))
        if severity not in {"CRITICAL", "HIGH"}:
            continue
        if _is_generic_summary_title(finding.get("title")):
            continue
        title_key = _summary_title_norm(finding.get("title"))
        family_key = _summary_family_key(finding.get("title"), finding.get("risk_class"))
        bare_family_key = _summary_family_key(finding.get("title"))
        if (
            not title_key
            or title_key in represented_raw_keys
            or title_key in represented_summary_keys
            or (family_key and family_key in represented_family_keys)
            or (bare_family_key and bare_family_key in represented_family_keys)
        ):
            continue
        if not _is_validation_grade_finding(finding):
            continue
        matches = [
            f
            for f in raw_findings
            if _summary_titles_match(title_key, _summary_title_norm(f.get("title")))
        ]
        support_count = max(
            int(title_support_count.get(title_key, 0)),
            int(cluster_weight_by_title.get(title_key, 0)),
            int(cluster_weight_by_family.get(family_key, 0)) if family_key else 0,
            int(cluster_weight_by_family.get(bare_family_key, 0)) if bare_family_key else 0,
        )
        candidate = {
            "family_key": family_key,
            "bare_family_key": bare_family_key,
            "title": str(finding.get("title") or "").strip(),
            "severity": severity,
            "support_count": support_count,
            "validation_strength": _summary_validation_strength(finding),
            "entry": _build_summary_entry(
                title=str(finding.get("title") or "").strip(),
                severity=severity,
                summary_item=None,
                supporting_findings=matches,
            ),
        }
        candidate_key = bare_family_key or family_key or title_key
        existing = candidate_map.get(candidate_key)
        if not existing or (
            SUMMARY_SEVERITY_RANK[candidate["severity"]] > SUMMARY_SEVERITY_RANK[existing["severity"]]
            or (
                candidate["support_count"],
                candidate["validation_strength"],
                candidate["title"],
            )
            > (
                existing["support_count"],
                existing["validation_strength"],
                existing["title"],
            )
        ):
            candidate_map[candidate_key] = candidate

    backfill_candidates = sorted(
        candidate_map.values(),
        key=lambda item: (
            -SUMMARY_SEVERITY_RANK[_norm_summary_severity(item.get("severity"))],
            -int(item.get("support_count", 0)),
            -int(item.get("validation_strength", 0)),
            str(item.get("title") or ""),
        ),
    )

    for candidate in backfill_candidates:
        if len(normalized_entries) >= max_items:
            break
        entry = candidate.get("entry") if isinstance(candidate.get("entry"), dict) else None
        if not isinstance(entry, dict):
            continue
        normalized_entries.append(entry)
        represented_summary_keys.add(_summary_title_norm(entry.get("title")))
        family_keys_to_add = {
            str(candidate.get("family_key") or "").strip(),
            str(candidate.get("bare_family_key") or "").strip(),
        }
        represented_family_keys.update({x for x in family_keys_to_add if x})
        meta["added_findings"].append(
            {
                "title": str(entry.get("title") or "").strip(),
                "severity": str(entry.get("severity") or "").strip().upper(),
                "reason": "high_signal_backfill",
            }
        )

    if len(normalized_entries) > max_items:
        for item in normalized_entries[max_items:]:
            if not isinstance(item, dict):
                continue
            meta["suppressed_summary_items"].append(
                {
                    "title": str(item.get("title") or "").strip(),
                    "severity": str(item.get("severity") or "").strip().upper(),
                    "reason": "max_summary_findings_cap",
                }
            )
        normalized_entries = normalized_entries[:max_items]

    normalized_summary = dict(summary_obj)
    normalized_summary["findings"] = normalized_entries

    if not any(meta.get(key) for key in ("severity_reconciliations", "added_findings", "suppressed_summary_items")):
        return normalized_summary, {}
    return normalized_summary, meta


def _has_payload(data: Any) -> bool:
    if data is None:
        return False
    if isinstance(data, str):
        return bool(data.strip())
    if isinstance(data, (list, dict, tuple, set)):
        return len(data) > 0
    return True


def _entry_has_effective_signal(tool: str, data: Any) -> bool:
    t = str(tool or "").strip().lower()
    if t == "supabase_audit" and isinstance(data, dict):
        # Avoid overstating access-control coverage when supabase_audit ran
        # successfully but found no meaningful exposure signal.
        for key in ("exposures", "keys", "exposed_urls", "rpc_candidates", "supabase_urls"):
            value = data.get(key)
            if isinstance(value, str) and value.strip():
                return True
            if isinstance(value, (list, dict, tuple, set)) and len(value) > 0:
                return True
        return False
    if t == "readiness_probe" and isinstance(data, dict):
        findings = data.get("findings")
        if isinstance(findings, list) and findings:
            return True
        checks = data.get("checks")
        if isinstance(checks, list) and checks:
            return True
        return False
    return _has_payload(data)


def _build_tool_status_index(results: Any) -> Dict[str, Dict[str, Any]]:
    index: Dict[str, Dict[str, Any]] = {}
    if not isinstance(results, list):
        return index
    for entry in results:
        if not isinstance(entry, dict):
            continue
        tool = str(entry.get("tool") or "").strip().lower()
        if not tool:
            continue
        slot = index.setdefault(
            tool,
            {
                "success": 0,
                "partial": 0,
                "failed": 0,
                "skipped": 0,
                "failed_reasons": [],
                "skipped_reasons": [],
            },
        )
        status = execution_status(entry)
        if status == "skipped":
            slot["skipped"] += 1
            reason = str(entry.get("reason") or "").strip()
            if reason:
                reasons = slot.get("skipped_reasons")
                if isinstance(reasons, list) and reason not in reasons:
                    reasons.append(reason)
        elif status == "partial":
            slot["partial"] += 1
        elif status == "completed":
            slot["success"] += 1
        else:
            slot["failed"] += 1
            reason = str(entry.get("error") or entry.get("reason") or "").strip()
            if reason:
                reasons = slot.get("failed_reasons")
                if isinstance(reasons, list) and reason not in reasons:
                    reasons.append(reason)
    return index


def _build_tool_signal_index(results: Any, findings: Any) -> Dict[str, Dict[str, Any]]:
    signal: Dict[str, Dict[str, Any]] = {}
    if isinstance(results, list):
        for entry in results:
            if not isinstance(entry, dict):
                continue
            tool = str(entry.get("tool") or "").strip().lower()
            if not tool:
                continue
            slot = signal.setdefault(tool, {"has_payload": False, "finding_count": 0})
            if execution_status(entry) in {"completed", "partial"}:
                data = entry.get("data")
                if _entry_has_effective_signal(tool, data):
                    slot["has_payload"] = True
    if isinstance(findings, list):
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            tool = str(finding.get("tool") or "").strip().lower()
            if not tool:
                continue
            slot = signal.setdefault(tool, {"has_payload": False, "finding_count": 0})
            slot["finding_count"] = int(slot.get("finding_count", 0)) + 1
    return signal


def _artifact_path_text(value: str) -> str:
    return value.replace("`", "").replace("\n", " ").replace("\r", " ").replace("<", "&lt;").replace(">", "&gt;")


def _sanitize_note_text(value: Any, max_len: int = 72) -> str:
    text = str(value or "").strip().replace("\n", " ").replace("\r", " ").replace("|", "/")
    text = re.sub(r"\s+", " ", text)
    if len(text) > max_len:
        return text[: max_len - 3].rstrip() + "..."
    return text


def _format_tool_reasons(
    tools: List[str],
    idx: Dict[str, Dict[str, Any]],
    key: str,
    label: str,
    max_tools: int = 3,
) -> Optional[str]:
    if not tools:
        return None
    rendered: List[str] = []
    for tool in tools[:max_tools]:
        reasons = idx.get(tool, {}).get(key, [])
        reason_text = ""
        if isinstance(reasons, list) and reasons:
            reason_text = _sanitize_note_text(reasons[0])
        if reason_text:
            rendered.append(f"{tool} ({reason_text})")
        else:
            rendered.append(tool)
    if len(tools) > max_tools:
        rendered.append("...")
    if not rendered:
        return None
    return f"{label}: {', '.join(rendered)}"


def _coverage_status_details(
    tools: List[str],
    idx: Dict[str, Dict[str, Any]],
    signal_idx: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:
    normalized_tools = [str(t).strip().lower() for t in tools if str(t).strip()]
    if not normalized_tools:
        return {
            "status": "Not Assessed",
            "evidence_source": "none",
            "notes": "No automated checks mapped",
            "coverage_basis": "no_mapped_checks",
        }

    successful = [t for t in normalized_tools if idx.get(t, {}).get("success", 0) > 0 or idx.get(t, {}).get("partial", 0) > 0]
    incomplete = [t for t in normalized_tools if any(idx.get(t, {}).get(key, 0) > 0 for key in ("partial", "failed", "skipped"))]
    evidence_tools = [
        t
        for t in successful
        if int(signal_idx.get(t, {}).get("finding_count", 0)) > 0
        or bool(signal_idx.get(t, {}).get("has_payload"))
    ]
    failed_only = [t for t in normalized_tools if idx.get(t, {}).get("failed", 0) > 0 and idx.get(t, {}).get("success", 0) == 0]
    skipped_only = [t for t in normalized_tools if idx.get(t, {}).get("skipped", 0) > 0 and idx.get(t, {}).get("success", 0) == 0]

    coverage_basis = "corroborated_findings"
    if not successful:
        status = "Not Assessed"
        if failed_only:
            coverage_basis = "execution_error"
        elif skipped_only:
            coverage_basis = "scope_or_config_gated"
        else:
            coverage_basis = "no_successful_runs"
    elif not evidence_tools:
        # Successful mapped checks but no meaningful signal/finding payload.
        # Treat as inconclusive rather than covered/partial.
        status = "Not Assessed"
        coverage_basis = "inconclusive_signal"
    elif not incomplete and len(successful) == len(normalized_tools) and len(evidence_tools) == len(successful):
        status = "Covered"
    else:
        status = "Partial"

    evidence = ", ".join(evidence_tools[:4]) if evidence_tools else "none"
    if len(evidence_tools) > 4:
        evidence = f"{evidence}, ..."

    notes_parts: List[str] = []
    if incomplete and successful:
        notes_parts.append("incomplete execution coverage: " + ", ".join(incomplete))
        coverage_basis = "incomplete_execution"
    failed_with_reason = _format_tool_reasons(failed_only, idx, "failed_reasons", "failed")
    if failed_with_reason:
        notes_parts.append(failed_with_reason)
    skipped_with_reason = _format_tool_reasons(skipped_only, idx, "skipped_reasons", "skipped")
    if skipped_with_reason:
        notes_parts.append(skipped_with_reason)
    if not successful and failed_only:
        notes_parts.append("coverage blocked by execution errors")
    if not successful and skipped_only and not failed_only:
        notes_parts.append("coverage gated by scope/config")
    if successful and not evidence_tools:
        notes_parts.append("successful runs produced no evidence payload/findings")
    if not notes_parts and evidence_tools:
        notes_parts.append("based on successful tool runs")
    notes = "; ".join(notes_parts) if notes_parts else "no supporting runs"
    return {
        "status": status,
        "evidence_source": evidence,
        "notes": notes,
        "coverage_basis": coverage_basis,
    }


def build_compliance_coverage_matrix(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    profile = str(report.get("compliance_profile") or "").strip()
    if not profile:
        return []
    rows = COMPLIANCE_COVERAGE_ROWS.get(profile, [])
    status_index = _build_tool_status_index(report.get("results", []))
    signal_index = _build_tool_signal_index(report.get("results", []), report.get("findings", []))
    matrix: List[Dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        area = str(row.get("area") or "").strip()
        tools = row.get("tools")
        tools_list = tools if isinstance(tools, list) else []
        if not area:
            continue
        details = _coverage_status_details(tools_list, status_index, signal_index)
        matrix.append(
            {
                "area": area,
                "status": details["status"],
                "evidence_source": details["evidence_source"],
                "notes": details["notes"],
                "coverage_basis": details["coverage_basis"],
                "mapped_tools": [str(t).strip().lower() for t in tools_list if str(t).strip()],
            }
        )
    return matrix

def build_recommended_next_actions(
    summary_items: List[Dict[str, Any]],
    tool_items: List[Dict[str, Any]],
    profile: Any,
) -> List[str]:
    def action_intent_key(value: Any) -> str:
        text = str(value or "").strip().lower()
        if not text:
            return ""
        flat = re.sub(r"[^a-z0-9\s]", " ", text)
        flat = re.sub(r"\s+", " ", flat).strip()

        def has_any(*phrases: str) -> bool:
            return any(str(p).strip().lower() in flat for p in phrases if str(p).strip())

        if has_any("service role key") and has_any("rotate", "revoke"):
            return "supabase_service_role_key_rotation"
        if has_any("rest api", "rest access", "jwt", "api keys") and has_any("authentication", "require auth", "enforce"):
            return "supabase_rest_auth_hardening"
        if has_any("rls", "row level security") and has_any("enable", "policy", "least privilege"):
            return "supabase_rls_enforcement"
        if has_any("monitoring", "metrics", "prometheus", "pprof", "debug endpoint") and has_any(
            "restrict", "authentication", "authorization"
        ):
            return "monitoring_debug_access_control"
        if has_any("redis") and has_any("authentication", "acl", "bind", "firewall"):
            return "redis_exposure_hardening"
        if has_any("postgresql", "database") and has_any("auth", "tls", "exposure", "limit"):
            return "database_exposure_hardening"
        if has_any("attack surface", "unused listeners", "wildcard interfaces", "least privilege network"):
            return "attack_surface_reduction"
        if has_any("security headers", "method restrictions", "admin endpoints", "default endpoints"):
            return "web_baseline_hardening"
        if has_any("tls", "transport security", "cipher", "certificate"):
            return "tls_hardening"
        if has_any("manual evidence", "control operation evidence", "governance", "readiness review"):
            return "manual_control_evidence_collection"
        if has_any("rerun", "compare deltas", "evidence artifacts"):
            return "rerun_and_compare_deltas"
        return ""

    def canonical_action_key(value: Any) -> str:
        text = str(value or "").strip().lower()
        if not text:
            return ""
        text = re.sub(r"[^a-z0-9\s]", " ", text)
        text = re.sub(r"\s+", " ", text).strip()
        stop_words = {
            "the",
            "and",
            "or",
            "for",
            "with",
            "to",
            "of",
            "in",
            "on",
            "all",
            "any",
            "only",
            "ensure",
            "verify",
            "validate",
            "immediately",
            "where",
            "possible",
        }
        tokens = [tok for tok in text.split(" ") if tok and tok not in stop_words]
        return " ".join(tokens[:14])

    def severity_rank(value: Any) -> int:
        sev = str(value or "").strip().upper()
        mapping = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
        return int(mapping.get(sev, 0))

    critical_recommendations: List[str] = []
    high_recommendations: List[str] = []
    for item in (summary_items or []) + (tool_items or []):
        if not isinstance(item, dict):
            continue
        sev_rank = severity_rank(item.get("severity"))
        if sev_rank < 4:
            continue
        recommendation = str(item.get("recommendation") or "").strip()
        if not recommendation:
            continue
        if sev_rank >= 5:
            critical_recommendations.append(recommendation)
        else:
            high_recommendations.append(recommendation)

    explicit_recommendations: List[str] = []
    seen_recs: Set[str] = set()
    for recommendation in critical_recommendations + high_recommendations:
        key = recommendation.lower()
        if key in seen_recs:
            continue
        seen_recs.add(key)
        explicit_recommendations.append(recommendation)

    source = summary_items if summary_items else tool_items
    signals: Set[str] = set()
    for item in source:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or "").strip().lower()
        evidence = str(item.get("evidence") or "").strip().lower()
        text = f"{title} {evidence}"
        if text:
            signals.add(text)

    def has_signal(*phrases: str) -> bool:
        for s in signals:
            for p in phrases:
                if p in s:
                    return True
        return False

    profile_key = str(profile or "").strip().lower()
    action_text = {
        "monitoring_debug": (
            "Restrict monitoring/debug endpoints to trusted admin or monitoring networks only; add authentication/authorization controls where supported."
        ),
        "redis_exposure": (
            "Harden Redis: require authentication/ACLs, bind to localhost or private interfaces, and block untrusted network access at the firewall."
        ),
        "postgres_exposure": (
            "Limit PostgreSQL exposure to required application hosts and enforce strong auth/TLS policies for database connectivity."
        ),
        "attack_surface": (
            "Reduce attack surface by closing unused listeners and rebinding critical services from wildcard interfaces to least-privilege network zones."
        ),
        "web_hardening": (
            "Apply baseline web hardening: security headers, method restrictions, and removal of unnecessary default/admin endpoints."
        ),
        "tls_hardening": (
            "Enforce transport security on externally reachable services and validate TLS configuration strength on non-standard service ports."
        ),
    }
    triggered: Set[str] = set()
    if has_signal("prometheus", "/metrics", "metrics endpoint", "status/config", "pprof", "debug endpoint"):
        triggered.add("monitoring_debug")
    if has_signal("redis", "6379", "without authentication", "no auth"):
        triggered.add("redis_exposure")
    if has_signal("postgres", "5432"):
        triggered.add("postgres_exposure")
    if has_signal("wildcard", "0.0.0.0", "open port", "service exposed", "non-standard http ports"):
        triggered.add("attack_surface")
    if has_signal("missing security headers", "allowed options method", "default page"):
        triggered.add("web_hardening")
    if has_signal("no tls", "cleartext", "tls", "ssl"):
        triggered.add("tls_hardening")

    ordered_keys_by_profile: Dict[str, List[str]] = {
        "compliance_pci": [
            "tls_hardening",
            "postgres_exposure",
            "redis_exposure",
            "monitoring_debug",
            "web_hardening",
            "attack_surface",
        ],
        "compliance_soc2": [
            "monitoring_debug",
            "attack_surface",
            "web_hardening",
            "tls_hardening",
            "postgres_exposure",
            "redis_exposure",
        ],
        "compliance_iso": [
            "attack_surface",
            "web_hardening",
            "tls_hardening",
            "monitoring_debug",
            "postgres_exposure",
            "redis_exposure",
        ],
        "compliance_dora": [
            "monitoring_debug",
            "attack_surface",
            "tls_hardening",
            "web_hardening",
            "postgres_exposure",
            "redis_exposure",
        ],
        "compliance_nis2": [
            "attack_surface",
            "monitoring_debug",
            "web_hardening",
            "tls_hardening",
            "postgres_exposure",
            "redis_exposure",
        ],
        "compliance_gdpr": [
            "tls_hardening",
            "monitoring_debug",
            "web_hardening",
            "attack_surface",
            "postgres_exposure",
            "redis_exposure",
        ],
        "compliance_bsi": [
            "attack_surface",
            "web_hardening",
            "monitoring_debug",
            "tls_hardening",
            "postgres_exposure",
            "redis_exposure",
        ],
    }
    default_order = [
        "monitoring_debug",
        "redis_exposure",
        "postgres_exposure",
        "attack_surface",
        "web_hardening",
        "tls_hardening",
    ]
    ordered_keys = ordered_keys_by_profile.get(profile_key, default_order)

    actions: List[str] = []
    actions.extend(explicit_recommendations[:4])
    for k in ordered_keys:
        if k in triggered:
            actions.append(action_text[k])

    if profile_key == "compliance_pci":
        manual_action = (
            "Collect manual evidence for PCI readiness boundaries not automatable here (CDE scoping, CHD/SAD handling, key lifecycle, and formal control operation records)."
        )
    elif profile_key == "compliance_soc2":
        manual_action = (
            "Collect SOC 2 control-operation evidence not assessable by scanning (JML/access reviews, change approvals, incident response drills, and policy governance records)."
        )
    elif profile_key:
        manual_action = (
            "Collect manual control-operation evidence for governance/process controls not assessable by automated scanning (for readiness review)."
        )
    else:
        manual_action = (
            "Collect manual operational evidence for controls not assessable by technical scanning (governance/process readiness)."
        )
    rerun_action = (
        "After remediation, rerun the readiness assessment and compare deltas in findings severity, exposed services, and evidence artifacts."
    )
    actions.append(manual_action)
    actions.append(rerun_action)

    deduped: List[str] = []
    seen: Set[str] = set()
    seen_semantic: Set[str] = set()
    seen_intents: Set[str] = set()
    for action in actions:
        text = str(action).strip()
        if not text:
            continue
        key = text.lower()
        semantic_key = canonical_action_key(text)
        intent_key = action_intent_key(text)
        if key in seen:
            continue
        if intent_key and intent_key in seen_intents:
            continue
        if semantic_key and semantic_key in seen_semantic:
            continue
        seen.add(key)
        if intent_key:
            seen_intents.add(intent_key)
        if semantic_key:
            seen_semantic.add(semantic_key)
        deduped.append(text)

    max_actions = 8
    keep_keys = {manual_action.lower(), rerun_action.lower()}
    keep_items = [item for item in deduped if item.lower() in keep_keys]
    pre_items = [item for item in deduped if item.lower() not in keep_keys]
    critical_keys = {str(x).strip().lower() for x in critical_recommendations if str(x).strip()}
    critical_items = [item for item in pre_items if item.lower() in critical_keys]
    non_critical_items = [item for item in pre_items if item.lower() not in critical_keys]
    slots = max(0, max_actions - len(keep_items))
    ordered_pre_items = critical_items + non_critical_items
    final_actions = ordered_pre_items[:slots] + keep_items
    return final_actions[:max_actions]

def generate_markdown(report: Dict[str, Any]) -> str:
    lines = []
    target = report.get("target", "unknown")
    summary = report.get("summary")
    raw_findings = report.get("findings", [])
    finding_clusters = report.get("finding_clusters") if isinstance(report.get("finding_clusters"), list) else None
    summary_for_render, summary_meta = normalize_report_summary(
        summary,
        [x for x in raw_findings if isinstance(x, dict)],
        finding_clusters=finding_clusters,
    )
    if isinstance(summary_for_render, dict):
        summary = summary_for_render
    has_summary = bool(summary)
    has_findings = isinstance(raw_findings, list) and len(raw_findings) > 0
    lines.append(f"# Supabash Audit Report\n")
    # Add markdown hard line breaks for header metadata so HTML/PDF render each item on its own line.
    lines.append(f"**Target:** {target}  ")
    lines.append("**Assessment Type:** Supabash Audit  ")
    report_kind = report.get("report_kind")
    if isinstance(report_kind, str) and report_kind.strip():
        lines.append(f"**Run Type:** {report_kind.strip().replace('_', '-')}  ")
    if report.get("container_image"):
        lines.append(f"**Container Image:** {report['container_image']}  ")
    compliance_profile = report.get("compliance_profile")
    if isinstance(compliance_profile, str) and compliance_profile.strip():
        framework = report.get("compliance_framework")
        label = framework if isinstance(framework, str) and framework.strip() else compliance_profile
        lines.append(f"**Compliance Profile:** {label}  ")
    compliance_focus = report.get("compliance_focus")
    if isinstance(compliance_focus, str) and compliance_focus.strip():
        lines.append(f"**Compliance Focus:** {compliance_focus.strip()}  ")

    llm_meta = report.get("llm")
    if isinstance(llm_meta, dict) and llm_meta.get("enabled") is False:
        reason = llm_meta.get("reason") or "disabled"
        lines.append("\n## LLM")
        lines.append(f"- status: disabled ({reason})")

    # Timestamps (best-effort)
    def fmt_ts(ts: Any) -> str:
        try:
            if ts is None:
                return ""
            if isinstance(ts, bool):
                return ""
            val = float(ts)
            return datetime.fromtimestamp(val, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        except Exception:
            return ""

    started = fmt_ts(report.get("started_at"))
    finished = fmt_ts(report.get("finished_at"))
    if started or finished:
        lines.append("\n## Run Info")
        if started:
            lines.append(f"- started_at: {started}")
        if finished:
            lines.append(f"- finished_at: {finished}")

    # TOC (anchors match GitHub-style headings)
    lines.append("\n## Table of Contents")
    toc = [
        ("Summary", "#summary") if has_summary else None,
        ("Methodology", "#methodology"),
        ("Scope & Assumptions", "#scope--assumptions") if isinstance(compliance_profile, str) and compliance_profile.strip() else None,
        ("Compliance Coverage Matrix", "#compliance-coverage-matrix") if isinstance(compliance_profile, str) and compliance_profile.strip() else None,
        ("Not Assessable Automatically", "#not-assessable-automatically") if isinstance(compliance_profile, str) and compliance_profile.strip() else None,
        ("Evidence Pack", "#evidence-pack") if isinstance(report.get("evidence_pack"), dict) else None,
        ("Report Lint", "#report-lint") if isinstance(report.get("report_lint"), dict) else None,
        ("Reproducibility Trace", "#reproducibility-trace") if isinstance(report.get("replay_trace"), dict) else None,
        ("LLM Reasoning Trace", "#llm-reasoning-trace") if isinstance(report.get("llm_reasoning_trace"), dict) else None,
        ("Codex Planner", "#codex-planner") if isinstance(report.get("codex_agent"), dict) else None,
        ("Agentic Expansion", "#agentic-expansion") if isinstance(report.get("ai_audit"), dict) else None,
        ("Unresolved High-Risk Clusters", "#unresolved-high-risk-clusters")
        if isinstance(report.get("unresolved_high_risk_clusters"), list)
        and len(report.get("unresolved_high_risk_clusters") or []) > 0
        else None,
        ("Findings Overview", "#findings-overview"),
        ("Finding Quality Metrics", "#finding-quality-metrics") if isinstance(report.get("finding_metrics"), dict) else None,
        ("Findings (Detailed)", "#findings-detailed") if has_findings else None,
        ("Recommended Next Actions", "#recommended-next-actions") if has_findings else None,
        ("Tools Run", "#tools-run"),
        ("Commands Executed", "#commands-executed"),
    ]
    for item in toc:
        if not item:
            continue
        title, anchor = item
        lines.append(f"- [{title}]({anchor})")

    # Errors (if any)
    errors = []
    err = report.get("error")
    if isinstance(err, str) and err.strip():
        errors.append(err.strip())
    run_error = report.get("run_error")
    if isinstance(run_error, str) and run_error.strip() and run_error.strip() not in errors:
        errors.append(run_error.strip())
    ai = report.get("ai_audit")
    if isinstance(ai, dict):
        planner = ai.get("planner")
        if isinstance(planner, dict):
            perr = planner.get("error")
            if isinstance(perr, str) and perr.strip() and perr.strip() not in errors:
                errors.append(perr.strip())
    if errors:
        lines.append("\n## Error")
        for e in errors[:3]:
            lines.append(f"- {e}")

    summary_findings: List[Dict[str, Any]] = []
    if isinstance(summary, dict):
        sf = summary.get("findings", [])
        if isinstance(sf, list):
            summary_findings = [x for x in sf if isinstance(x, dict)]
    evidence_manifest_path = ""
    evidence_pack_for_summary = report.get("evidence_pack")
    if isinstance(evidence_pack_for_summary, dict):
        manifest = evidence_pack_for_summary.get("manifest")
        if isinstance(manifest, str) and manifest.strip():
            evidence_manifest_path = manifest.strip()

    # Summary
    if summary:
        if isinstance(summary, dict):
            lines.append("\n## Summary")
            lines.append(summary.get("summary", ""))
            summary_notes = report.get("summary_notes")
            if isinstance(summary_notes, list) and summary_notes:
                lines.append("\n### Notes")
                for note in summary_notes:
                    if isinstance(note, str) and note.strip():
                        lines.append(f"- {note.strip()}")
            normalization_meta = (
                report.get("summary_normalization")
                if isinstance(report.get("summary_normalization"), dict)
                else summary_meta
            )
            if isinstance(normalization_meta, dict) and any(
                normalization_meta.get(key) for key in ("severity_reconciliations", "added_findings", "suppressed_summary_items")
            ):
                lines.append("\n### Summary Normalization")
                sev_fixes = normalization_meta.get("severity_reconciliations")
                if isinstance(sev_fixes, list) and sev_fixes:
                    lines.append(f"- severity_reconciliations: {len(sev_fixes)}")
                added = normalization_meta.get("added_findings")
                if isinstance(added, list) and added:
                    lines.append(f"- added_findings: {len(added)}")
                suppressed = normalization_meta.get("suppressed_summary_items")
                if isinstance(suppressed, list) and suppressed:
                    lines.append(f"- suppressed_summary_items: {len(suppressed)}")
            llm_meta = report.get("llm")
            if isinstance(llm_meta, dict):
                calls = llm_meta.get("calls")
                if isinstance(calls, list) and calls:
                    lines.append("\n### LLM Usage")
                    total_tokens = 0
                    total_cost = 0.0
                    have_cost = False
                    providers = set()
                    models = set()
                    for c in calls:
                        if not isinstance(c, dict):
                            continue
                        provider = c.get("provider")
                        if isinstance(provider, str) and provider.strip():
                            providers.add(provider.strip())
                        model = c.get("model")
                        if isinstance(model, str) and model.strip():
                            models.add(model.strip())
                        usage = c.get("usage")
                        if isinstance(usage, dict):
                            tt = usage.get("total_tokens")
                            if isinstance(tt, int):
                                total_tokens += tt
                        cost = c.get("cost_usd")
                        if isinstance(cost, (int, float)):
                            total_cost += float(cost)
                            have_cost = True
                    if total_tokens:
                        lines.append(f"- total_tokens={total_tokens}")
                    if have_cost:
                        lines.append(f"- cost_usd={total_cost:.6f}")
                    if providers:
                        lines.append(f"- provider={', '.join(sorted(providers))}")
                    if models:
                        lines.append(f"- model={', '.join(sorted(models))}")
                else:
                    usage = llm_meta.get("usage")
                    cost = llm_meta.get("cost_usd")
                    if isinstance(usage, dict) or cost is not None:
                        lines.append("\n### LLM Usage")
                        if isinstance(usage, dict):
                            pt = usage.get("prompt_tokens")
                            ct = usage.get("completion_tokens")
                            tt = usage.get("total_tokens")
                            parts = []
                            if tt is not None:
                                parts.append(f"total_tokens={tt}")
                            if pt is not None:
                                parts.append(f"prompt_tokens={pt}")
                            if ct is not None:
                                parts.append(f"completion_tokens={ct}")
                            if parts:
                                lines.append(f"- {' | '.join(parts)}")
                        if cost is not None:
                            try:
                                lines.append(f"- cost_usd={float(cost):.6f}")
                            except Exception:
                                lines.append(f"- cost_usd={cost}")
                        provider = llm_meta.get("provider")
                        if isinstance(provider, str) and provider.strip():
                            lines.append(f"- provider={provider.strip()}")
                        model = llm_meta.get("model")
                        if isinstance(model, str) and model.strip():
                            lines.append(f"- model={model.strip()}")
            if summary_findings:
                lines.append("\n### Findings")
                for f in summary_findings:
                    sev = f.get("severity", "INFO").upper()
                    title = f.get("title", "")
                    evidence_items = [str(x).strip() for x in (f.get("evidence_items") or []) if str(x).strip()]
                    rec_items = [str(x).strip() for x in (f.get("recommendation_items") or []) if str(x).strip()]
                    lines.append(f"- **{sev}** {title}")
                    if evidence_items:
                        if len(evidence_items) == 1:
                            lines.append(f"  - Evidence: {evidence_items[0]}")
                        else:
                            lines.append("  - Evidence:")
                            for ev in evidence_items[:5]:
                                lines.append(f"    - {ev}")
                    if rec_items:
                        if len(rec_items) == 1:
                            lines.append(f"  - Recommendation: {rec_items[0]}")
                        else:
                            lines.append("  - Recommendations:")
                            for rec in rec_items[:3]:
                                lines.append(f"    - {rec}")
                    compliance_mapping_items = [
                        str(x).strip()
                        for x in (f.get("compliance_mapping_items") or [])
                        if str(x).strip()
                    ]
                    if compliance_mapping_items:
                        lines.append("  - Compliance Mapping:")
                        for mapping in compliance_mapping_items[:3]:
                            lines.append(f"    - Potential Gap: {_normalize_mapping_text(mapping)}")
                        mapping_sources = [
                            str(x).strip().lower()
                            for x in (f.get("mapping_sources") or [])
                            if str(x).strip()
                        ]
                        if mapping_sources:
                            lines.append(f"  - Mapping Basis: corroborated by {', '.join(sorted(set(mapping_sources)))} findings")
                    artifact_refs = [path for path in (f.get("evidence_artifacts") or []) if isinstance(path, str)]
                    if artifact_refs:
                        refs = ", ".join(f"`{_artifact_path_text(path)}`" for path in artifact_refs)
                        lines.append(f"  - Evidence Artifacts: {refs}")
                        if evidence_manifest_path:
                            lines.append(f"  - Manifest Reference: `{_artifact_path_text(evidence_manifest_path)}`")
        else:
            lines.append("\n## Summary")
            lines.append(str(summary))
            summary_notes = report.get("summary_notes")
            if isinstance(summary_notes, list) and summary_notes:
                lines.append("\n### Notes")
                for note in summary_notes:
                    if isinstance(note, str) and note.strip():
                        lines.append(f"- {note.strip()}")

    # Methodology
    lines.append("\n## Methodology")
    lines.append("- Baseline: deterministic evidence collection with scope controls and safe defaults.")
    if isinstance(report.get("ai_audit"), dict):
        codex_agent = report.get("codex_agent")
        if isinstance(codex_agent, dict):
            codex_error = str(codex_agent.get("error") or "").strip()
            codex_error_operation = str(codex_agent.get("error_operation") or "").strip()
            codex_calls = codex_agent.get("planner_call_count")
            policy_violation = bool(codex_agent.get("policy_violation"))
            integrity_failure = bool(codex_agent.get("policy_integrity_failure"))
            trace_failure = bool(
                str(codex_agent.get("trace_error") or "").strip()
                or codex_agent.get("trace_truncated")
            )
            if policy_violation:
                lines.append(
                    "- Agentic expansion: prohibited direct Codex activity was detected; "
                    "the Codex portion of this run is untrusted and the report is marked failed."
                )
            elif integrity_failure:
                lines.append(
                    "- Agentic expansion: the Codex event stream was incomplete or malformed; "
                    "policy compliance could not be verified and the report is marked failed."
                )
            elif trace_failure:
                lines.append(
                    "- Agentic expansion: the Codex trace could not be persisted; "
                    "the report is incomplete and marked failed."
                )
            elif codex_error and codex_error_operation == "planner":
                lines.append(
                    "- Agentic expansion: the Codex planner was enabled but encountered an error; "
                    "Supabash retained scope enforcement and report finalization."
                )
            elif codex_error:
                lines.append(
                    f"- Agentic expansion: the Codex {codex_error_operation or 'report'} operation "
                    "failed; collected evidence was preserved and the report is marked failed."
                )
            elif isinstance(codex_calls, int) and codex_calls > 0:
                lines.append(
                    "- Agentic expansion: Codex returned schema-constrained planning decisions; "
                    "Supabash retained scope validation and tool execution authority."
                )
            else:
                lines.append(
                    "- Agentic expansion: the Codex planner was configured, but no successful "
                    "planner turn was recorded."
                )
        else:
            lines.append("- Agentic expansion: tool-calling planner proposes additional evidence collection within allowed scope.")
    else:
        lines.append("- Agentic expansion: not enabled for this run.")
    if isinstance(compliance_profile, str) and compliance_profile.strip():
        framework = report.get("compliance_framework")
        label = framework.strip() if isinstance(framework, str) and framework.strip() else compliance_profile.strip()
        lines.append(f"- Compliance profile: {label}")
    if isinstance(compliance_focus, str) and compliance_focus.strip():
        lines.append(f"- Compliance focus: {compliance_focus.strip()}")

    # Scope & assumptions for compliance readiness runs
    def _target_host(value: Any) -> str:
        raw = str(value or "").strip()
        if not raw:
            return ""
        try:
            if "://" in raw:
                return (urlparse(raw).hostname or "").strip().lower()
            return raw.split("/")[0].split(":")[0].strip().lower()
        except Exception:
            return raw.lower()

    if isinstance(compliance_profile, str) and compliance_profile.strip():
        lines.append("\n## Scope & Assumptions")
        web_targets = report.get("web_targets")
        in_scope = []
        if isinstance(target, str) and target.strip():
            in_scope.append(target.strip())
        if isinstance(web_targets, list):
            for w in web_targets:
                ws = str(w).strip()
                if ws and ws not in in_scope:
                    in_scope.append(ws)
        image = report.get("container_image")
        if isinstance(image, str) and image.strip():
            in_scope.append(f"container-image:{image.strip()}")
        if in_scope:
            lines.append(f"- In scope: {', '.join(in_scope[:8])}{' ...' if len(in_scope) > 8 else ''}")
        lines.append("- Authentication context: unauthenticated network/web checks unless explicitly configured otherwise.")
        lines.append("- Control mapping note: mapped controls indicate potential relevance and require manual validation.")

        host = _target_host(target)
        if host in ("localhost", "127.0.0.1", "::1"):
            lines.append("- Localhost limitation: this run cannot validate external exposure paths or network segmentation boundaries.")

        if compliance_profile.strip() == "compliance_pci":
            lines.append("- PCI scope caveat: this run does not confirm whether services store/process/transmit CHD or SAD.")

        lines.append("- Out of scope: independent attestation/certification decisions and control operation effectiveness testing.")

    if isinstance(compliance_profile, str) and compliance_profile.strip():
        matrix_rows = report.get("compliance_coverage_matrix")
        if not isinstance(matrix_rows, list):
            matrix_rows = build_compliance_coverage_matrix(report)
        lines.append("\n## Compliance Coverage Matrix")
        lines.append("| Control Area | Status | Evidence Source | Notes |")
        lines.append("|---|---|---|---|")
        for row in matrix_rows:
            if not isinstance(row, dict):
                continue
            area = str(row.get("area") or "").strip()
            if not area:
                continue
            status = str(row.get("status") or "Not Assessed").strip()
            evidence = str(row.get("evidence_source") or "none").strip() or "none"
            notes = str(row.get("notes") or "").strip()
            basis = str(row.get("coverage_basis") or "").strip()
            if basis:
                notes = f"basis={basis}; {notes}" if notes else f"basis={basis}"
            lines.append(f"| {area} | {status} | {evidence} | {notes} |")
        lines.append(
            "\n- Status legend: `Covered` = mapped checks succeeded with corroborating evidence, "
            "`Partial` = some mapped checks/evidence present, `Not Assessed` = no successful mapped checks "
            "or signal was inconclusive."
        )

        not_assessable = NOT_ASSESSABLE_AREAS.get(compliance_profile.strip(), [])
        if not_assessable:
            lines.append("\n## Not Assessable Automatically")
            lines.append("- The following areas require manual validation, process evidence, or third-party assessment:")
            for item in not_assessable:
                lines.append(f"- {item}")

    evidence_pack = report.get("evidence_pack")
    if isinstance(evidence_pack, dict):
        lines.append("\n## Evidence Pack")
        ep_dir = evidence_pack.get("dir")
        ep_manifest = evidence_pack.get("manifest")
        ep_count = evidence_pack.get("artifact_count")
        if isinstance(ep_dir, str) and ep_dir.strip():
            lines.append(f"- directory: `{ep_dir.strip()}`")
        if isinstance(ep_manifest, str) and ep_manifest.strip():
            lines.append(f"- manifest: `{ep_manifest.strip()}`")
        if isinstance(ep_count, int):
            lines.append(f"- artifact_count: {ep_count}")

        runtime = evidence_pack.get("runtime")
        if isinstance(runtime, dict) and runtime:
            lines.append("\n### Runtime Metadata")
            pyv = runtime.get("python_version")
            if isinstance(pyv, str) and pyv.strip():
                lines.append(f"- python_version: {pyv.strip()}")
            plat = runtime.get("platform")
            if isinstance(plat, str) and plat.strip():
                lines.append(f"- platform: {plat.strip()}")
            providers = runtime.get("llm_providers")
            if isinstance(providers, list) and providers:
                vals = [str(v).strip() for v in providers if str(v).strip()]
                if vals:
                    lines.append(f"- llm_providers: {', '.join(vals)}")
            models = runtime.get("llm_models")
            if isinstance(models, list) and models:
                vals = [str(v).strip() for v in models if str(v).strip()]
                if vals:
                    lines.append(f"- llm_models: {', '.join(vals)}")
            tool_versions = runtime.get("tool_versions")
            if isinstance(tool_versions, dict) and tool_versions:
                lines.append("\n### Tool Versions")
                for tool_name in sorted(tool_versions.keys()):
                    version = str(tool_versions.get(tool_name) or "").strip()
                    if version:
                        lines.append(f"- `{tool_name}`: {version}")

    report_lint = report.get("report_lint")
    if isinstance(report_lint, dict):
        lines.append("\n## Report Lint")
        counts = report_lint.get("counts") if isinstance(report_lint.get("counts"), dict) else {}
        lines.append(f"- valid: `{str(bool(report_lint.get('valid'))).lower()}`")
        lines.append(f"- errors: {int(counts.get('ERROR', 0) or 0)}")
        lines.append(f"- warnings: {int(counts.get('WARNING', 0) or 0)}")
        lint_artifacts = report.get("report_lint_artifacts")
        if isinstance(lint_artifacts, dict):
            lint_json = str(lint_artifacts.get("json_file") or "").strip()
            lint_md = str(lint_artifacts.get("markdown_file") or "").strip()
            if lint_json:
                lines.append(f"- json_file: `{lint_json}`")
            if lint_md:
                lines.append(f"- markdown_file: `{lint_md}`")
        lint_issues = [x for x in (report_lint.get("issues") or []) if isinstance(x, dict)]
        if lint_issues:
            lines.append("\n### Lint Issues")
            for item in lint_issues[:20]:
                severity = str(item.get("severity") or "INFO").upper()
                code = str(item.get("code") or "unknown")
                message = str(item.get("message") or "")
                path = str(item.get("path") or "").strip()
                suffix = f" (`{path}`)" if path else ""
                lines.append(f"- **{severity}** `{code}`: {message}{suffix}")

    replay_trace = report.get("replay_trace")
    if isinstance(replay_trace, dict):
        lines.append("\n## Reproducibility Trace")
        replay_file = replay_trace.get("file")
        replay_md_file = replay_trace.get("markdown_file")
        replay_steps = replay_trace.get("step_count")
        replay_ver = replay_trace.get("version")
        if isinstance(replay_file, str) and replay_file.strip():
            lines.append(f"- file: `{replay_file.strip()}`")
        if isinstance(replay_md_file, str) and replay_md_file.strip():
            lines.append(f"- markdown_file: `{replay_md_file.strip()}`")
        if isinstance(replay_steps, int):
            lines.append(f"- step_count: {replay_steps}")
        if isinstance(replay_ver, int):
            lines.append(f"- version: {replay_ver}")

    llm_reasoning_trace = report.get("llm_reasoning_trace")
    if isinstance(llm_reasoning_trace, dict):
        lines.append("\n## LLM Reasoning Trace")
        trace_json = llm_reasoning_trace.get("json_file")
        trace_md = llm_reasoning_trace.get("markdown_file")
        trace_events = llm_reasoning_trace.get("event_count")
        trace_steps = llm_reasoning_trace.get("decision_steps")
        trace_calls = llm_reasoning_trace.get("llm_calls")
        trace_ver = llm_reasoning_trace.get("version")
        if isinstance(trace_json, str) and trace_json.strip():
            lines.append(f"- json_file: `{trace_json.strip()}`")
        if isinstance(trace_md, str) and trace_md.strip():
            lines.append(f"- markdown_file: `{trace_md.strip()}`")
        if isinstance(trace_events, int):
            lines.append(f"- llm_event_count: {trace_events}")
        if isinstance(trace_steps, int):
            lines.append(f"- decision_steps: {trace_steps}")
        if isinstance(trace_calls, int):
            lines.append(f"- llm_calls: {trace_calls}")
        if isinstance(trace_ver, int):
            lines.append(f"- version: {trace_ver}")
        lines.append(
            "- note: captures explicit planner rationale/messages and decisions; hidden model internals are not included."
        )

    codex_agent = report.get("codex_agent")
    if isinstance(codex_agent, dict):
        lines.append("\n## Codex Planner")
        for label, key in (
            ("backend", "backend"),
            ("mode", "mode"),
            ("cli_version", "version"),
            ("auth_mode", "auth_mode"),
            ("sandbox", "sandbox"),
            ("session_retention", "session_retention"),
            ("thread_id", "thread_id"),
            ("calls", "call_count"),
            ("planner_attempts", "planner_attempt_count"),
            ("planner_calls", "planner_call_count"),
            ("summary_calls", "summary_call_count"),
            ("remediation_calls", "remediation_call_count"),
            ("events", "event_count"),
            ("trace_size_bytes", "trace_size_bytes"),
        ):
            value = codex_agent.get(key)
            if isinstance(value, (str, int)) and str(value).strip():
                lines.append(f"- {label}: {str(value).strip()}")
        trace_file = codex_agent.get("trace_file")
        if isinstance(trace_file, str) and trace_file.strip():
            lines.append(f"- trace_file: `{trace_file.strip()}`")
        trace_sha256 = codex_agent.get("trace_sha256")
        if isinstance(trace_sha256, str) and trace_sha256.strip():
            lines.append(f"- trace_sha256: `{trace_sha256.strip()}`")
        usage = codex_agent.get("usage")
        if isinstance(usage, dict) and usage:
            usage_parts = [f"{key}={value}" for key, value in usage.items() if isinstance(value, (int, float))]
            if usage_parts:
                lines.append(f"- usage: {', '.join(usage_parts)}")
        error = codex_agent.get("error")
        if isinstance(error, str) and error.strip():
            lines.append(f"- error: {error.strip()}")
        error_operation = codex_agent.get("error_operation")
        if isinstance(error_operation, str) and error_operation.strip():
            lines.append(f"- error_operation: {error_operation.strip()}")
        trace_error = codex_agent.get("trace_error")
        if isinstance(trace_error, str) and trace_error.strip():
            lines.append(f"- trace_error: {trace_error.strip()}")
        if codex_agent.get("trace_truncated"):
            lines.append("- trace_truncated: true")
        codex_error = str(codex_agent.get("error") or "").strip()
        codex_calls = codex_agent.get("planner_call_count")
        policy_violation = bool(codex_agent.get("policy_violation"))
        integrity_failure = bool(codex_agent.get("policy_integrity_failure"))
        trace_failure = bool(
            str(codex_agent.get("trace_error") or "").strip()
            or codex_agent.get("trace_truncated")
        )
        safe_boundary = bool(codex_agent.get("safe_boundary_enforced"))
        if policy_violation:
            lines.append(
                "- trust boundary: prohibited direct Codex activity was observed. The Codex turn "
                "and any derived output are untrusted; the run is marked failed."
            )
        elif integrity_failure:
            lines.append(
                "- trust boundary: Codex event integrity could not be verified, so direct activity "
                "cannot be excluded; the run is untrusted and marked failed."
            )
        elif trace_failure:
            lines.append(
                "- trust boundary: the sanitized Codex trace was not persisted, so the expected "
                "audit trail is incomplete; the report is marked failed."
            )
        elif codex_error:
            lines.append(
                f"- trust boundary: the Codex {str(error_operation or 'report').strip()} operation "
                "failed or was rejected; Supabash retained scope enforcement, tool execution "
                "authority, and deterministic report finalization."
            )
        elif safe_boundary and isinstance(codex_calls, int) and codex_calls > 0:
            lines.append(
                "- trust boundary: Codex returned structured planning decisions; Supabash retained "
                "exclusive authority to validate scope and execute registered tools."
            )
        elif isinstance(codex_calls, int) and codex_calls > 0:
            lines.append(
                "- trust boundary: Codex returned planning output, but the required planner safety "
                "boundary was not fully verified; do not treat tool-execution isolation as proven."
            )
        else:
            lines.append(
                "- trust boundary: Codex was configured but no planning decision was recorded; "
                "Supabash remained the enforcement and evidence layer."
            )

    # Agentic expansion details (if present)
    ai = report.get("ai_audit")
    if isinstance(ai, dict):
        lines.append("\n## Agentic Expansion")
        phase = ai.get("phase")
        if isinstance(phase, str) and phase.strip():
            lines.append(f"- phase: {phase.strip()}")
        baseline_finished = fmt_ts(ai.get("baseline_finished_at"))
        if baseline_finished:
            lines.append(f"- baseline_finished_at: {baseline_finished}")
        max_actions = ai.get("max_actions")
        if isinstance(max_actions, int):
            lines.append(f"- max_actions: {max_actions}")
        notes = ai.get("notes")
        if isinstance(notes, str) and notes.strip():
            lines.append(f"- notes: {notes.strip()}")
        decision_trace = ai.get("decision_trace")
        if isinstance(decision_trace, list):
            lines.append(f"- decision_steps: {len(decision_trace)}")
        planner = ai.get("planner")
        if isinstance(planner, dict):
            ptype = planner.get("type")
            if isinstance(ptype, str) and ptype.strip():
                lines.append(f"- planner: {ptype.strip()}")
            warn = planner.get("warning")
            if isinstance(warn, str) and warn.strip():
                lines.append(f"- planner_warning: {warn.strip()}")
            perr = planner.get("error")
            if isinstance(perr, str) and perr.strip():
                lines.append(f"- planner_error: {perr.strip()}")
        if isinstance(decision_trace, list) and decision_trace:
            lines.append("\n### Decision Trace Highlights")
            for step in decision_trace[:20]:
                if not isinstance(step, dict):
                    continue
                step_no = step.get("iteration")
                decision = step.get("decision") if isinstance(step.get("decision"), dict) else {}
                decision_result = str(decision.get("result") or "unknown").strip() or "unknown"
                decision_reason = str(decision.get("reason") or "").strip()
                line = f"- step {step_no}: {decision_result}"
                if decision_reason:
                    line = f"{line} ({decision_reason})"
                lines.append(line)
                planner_view = step.get("planner") if isinstance(step.get("planner"), dict) else {}
                if planner_view:
                    candidates = planner_view.get("candidates")
                    if isinstance(candidates, list) and candidates:
                        top = candidates[0] if isinstance(candidates[0], dict) else {}
                        if isinstance(top, dict):
                            tool = str(top.get("tool") or "").strip()
                            target = str(top.get("target") or "").strip()
                            priority = top.get("priority")
                            top_line = f"tool={tool or '-'}"
                            if target:
                                top_line = f"{top_line} target={target}"
                            if priority is not None:
                                top_line = f"{top_line} priority={priority}"
                            lines.append(f"  - initial_candidate: {top_line}")
                replan = step.get("replan") if isinstance(step.get("replan"), dict) else {}
                if replan:
                    attempted = bool(replan.get("attempted"))
                    reason = str(replan.get("reason") or "").strip()
                    excluded_count = replan.get("excluded_count")
                    lines.append(
                        f"  - replan: attempted={str(attempted).lower()} reason={reason or '-'} excluded={excluded_count}"
                    )
                replans = step.get("planner_replans")
                if isinstance(replans, list) and replans:
                    first_replan = replans[0] if isinstance(replans[0], dict) else {}
                    if isinstance(first_replan, dict):
                        candidates = first_replan.get("candidates")
                        if isinstance(candidates, list) and candidates:
                            top = candidates[0] if isinstance(candidates[0], dict) else {}
                            if isinstance(top, dict):
                                tool = str(top.get("tool") or "").strip()
                                target = str(top.get("target") or "").strip()
                                priority = top.get("priority")
                                replan_line = f"tool={tool or '-'}"
                                if target:
                                    replan_line = f"{replan_line} target={target}"
                                if priority is not None:
                                    replan_line = f"{replan_line} priority={priority}"
                                lines.append(f"  - replan_candidate: {replan_line}")
                selected = step.get("selected_action") if isinstance(step.get("selected_action"), dict) else {}
                if selected:
                    tool = str(selected.get("tool") or "").strip()
                    target = str(selected.get("target") or "").strip()
                    lines.append(f"  - selected_action: {tool or '-'}{f' target={target}' if target else ''}")
        actions = ai.get("actions")
        if isinstance(actions, list) and actions:
            lines.append("\n### Actions")
            for a in actions[:50]:
                if not isinstance(a, dict):
                    continue
                status = "skipped" if a.get("skipped") else ("success" if a.get("success") else "failed")
                tool = str(a.get("tool") or "").strip()
                target = str(a.get("target") or "").strip()
                profile = str(a.get("profile") or "").strip()
                err = a.get("error")
                reason = a.get("reason")
                reasoning = a.get("reasoning")
                parts = []
                if tool:
                    parts.append(f"{tool}")
                if target:
                    parts.append(f"target={target}")
                if profile:
                    parts.append(f"profile={profile}")
                action_line = " ".join(parts).strip()
                if action_line:
                    line = f"- {action_line}: {status}"
                    lines.append(line)
                    if isinstance(reasoning, str) and reasoning.strip():
                        lines.append(f"  - Rationale: {reasoning.strip()}")
                    if status == "skipped":
                        if isinstance(reason, str) and reason.strip():
                            lines.append(f"  - Reason: {reason.strip()}")
                        elif isinstance(err, str) and err.strip():
                            lines.append(f"  - Reason: {err.strip()}")
                    elif isinstance(err, str) and err.strip():
                        lines.append(f"  - Error: {err.strip()}")

    unresolved_clusters = report.get("unresolved_high_risk_clusters")
    if isinstance(unresolved_clusters, list) and unresolved_clusters:
        lines.append("\n## Unresolved High-Risk Clusters")
        lines.append(f"- count: {len(unresolved_clusters)}")
        lines.append(
            "- note: these clusters remained open when the agentic phase stopped; prioritize follow-up validation/remediation."
        )
        for cluster in unresolved_clusters[:20]:
            if not isinstance(cluster, dict):
                continue
            sev = str(cluster.get("severity") or "HIGH").strip().upper() or "HIGH"
            title = str(cluster.get("title") or "High-risk cluster").strip() or "High-risk cluster"
            risk_class = str(cluster.get("risk_class") or "").strip()
            cluster_id = str(cluster.get("cluster_id") or "").strip()
            count = cluster.get("count")
            targets = cluster.get("targets") if isinstance(cluster.get("targets"), list) else []
            tools = cluster.get("tools") if isinstance(cluster.get("tools"), list) else []
            lines.append(f"- **{sev}** {title}")
            if cluster_id:
                lines.append(f"  - cluster_id: `{cluster_id}`")
            if risk_class:
                lines.append(f"  - risk_class: {risk_class}")
            if isinstance(count, int):
                lines.append(f"  - observations: {count}")
            if targets:
                target_list = ", ".join(str(t).strip() for t in targets[:6] if str(t).strip())
                if target_list:
                    lines.append(f"  - targets: {target_list}")
            if tools:
                tool_list = ", ".join(str(t).strip() for t in tools[:6] if str(t).strip())
                if tool_list:
                    lines.append(f"  - tools: {tool_list}")

    # Findings overview table
    sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    def sev_counts(findings: Any) -> Dict[str, int]:
        counts = {k: 0 for k in sev_order}
        if not isinstance(findings, list):
            return counts
        for f in findings:
            if not isinstance(f, dict):
                continue
            sev = str(f.get("severity", "INFO")).upper()
            if sev not in counts:
                sev = "INFO"
            counts[sev] += 1
        return counts

    agg_findings = raw_findings if isinstance(raw_findings, list) else []

    def dedupe_info_findings(findings: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], int]:
        if not findings:
            return findings, 0
        seen = set()
        deduped: List[Dict[str, Any]] = []
        removed = 0
        for f in findings:
            if not isinstance(f, dict):
                deduped.append(f)
                continue
            sev = str(f.get("severity", "")).upper()
            if sev != "INFO":
                deduped.append(f)
                continue
            title = str(f.get("title", "")).strip().lower()
            evidence = str(f.get("evidence", "")).strip().lower()
            tool = str(f.get("tool", "")).strip().lower()
            key = (title, evidence, tool)
            if key in seen:
                removed += 1
                continue
            seen.add(key)
            deduped.append(f)
        return deduped, removed

    agg_findings, info_deduped = dedupe_info_findings(agg_findings)

    llm_counts = sev_counts(summary_findings) if summary_findings else None
    tool_counts = sev_counts(agg_findings)
    if llm_counts:
        llm_counts["CRITICAL"] = max(llm_counts.get("CRITICAL", 0), tool_counts.get("CRITICAL", 0))

    lines.append("\n## Findings Overview")
    if summary_findings:
        lines.append("\n### Summary (LLM)")
        lines.append("| Severity | Prioritized (LLM) | Tools Total |")
        lines.append("|---|---:|---:|")
        for sev in sev_order:
            lines.append(f"| {sev} | {llm_counts[sev]} | {tool_counts[sev]} |")
        lines.append(
            "\n- Note: `Prioritized (LLM)` reflects risk-synthesis emphasis; `Tools Total` reflects full collected evidence."
        )
        lines.append("\n### Detailed (Tools)")

    lines.append("| Severity | Count |")
    lines.append("|---|---:|")
    for sev in sev_order:
        lines.append(f"| {sev} | {tool_counts[sev]} |")

    finding_metrics = report.get("finding_metrics")
    if isinstance(finding_metrics, dict):
        total = int(finding_metrics.get("total_findings", 0) or 0)
        unique = int(finding_metrics.get("unique_findings", 0) or 0)
        dup = int(finding_metrics.get("duplicate_findings", 0) or 0)
        dup_groups = int(finding_metrics.get("duplicate_groups", 0) or 0)
        dup_rate = finding_metrics.get("duplicate_rate", 0.0)
        ch_total = int(finding_metrics.get("critical_high_total", 0) or 0)
        ch_unique = int(finding_metrics.get("critical_high_unique", 0) or 0)
        risk_count = int(finding_metrics.get("risk_class_count", 0) or 0)
        lines.append("\n## Finding Quality Metrics")
        lines.append(f"- total_findings: {total}")
        lines.append(f"- unique_findings: {unique}")
        lines.append(f"- duplicate_findings: {dup}")
        lines.append(f"- duplicate_groups: {dup_groups}")
        lines.append(f"- duplicate_rate: {dup_rate}")
        lines.append(f"- critical_high_total: {ch_total}")
        lines.append(f"- critical_high_unique: {ch_unique}")
        lines.append(f"- risk_class_count: {risk_count}")
        risk_classes = finding_metrics.get("risk_classes")
        if isinstance(risk_classes, list) and risk_classes:
            names = ", ".join(str(x).strip() for x in risk_classes if str(x).strip())
            if names:
                lines.append(f"- risk_classes: {names}")

    if llm_counts:
        promotions = []
        reductions = []
        for sev in sev_order:
            delta = llm_counts.get(sev, 0) - tool_counts.get(sev, 0)
            if delta > 0:
                promotions.append(f"{sev}+{delta}")
            elif delta < 0:
                reductions.append(f"{sev}{delta}")
        lines.append("\n### Risk Normalization")
        if promotions or reductions:
            if promotions:
                lines.append(f"- Promoted in summary risk synthesis: {', '.join(promotions)}")
            if reductions:
                lines.append(f"- Reduced in summary risk synthesis: {', '.join(reductions)}")
            lines.append("- Basis: LLM summary may aggregate multiple low-signal findings into higher-level operational risk statements.")
            # Deterministic transparency layer for promoted summary findings.
            def _norm_text(value: Any) -> str:
                return str(value or "").strip().lower()

            def _risk_norm_key(value: Any) -> str:
                s = _norm_text(value)
                s = re.sub(r"\s+", " ", s)
                return s

            def _parse_open_ports(findings: List[Dict[str, Any]]) -> List[int]:
                ports: Set[int] = set()
                for f in findings:
                    if not isinstance(f, dict):
                        continue
                    title = _norm_text(f.get("title"))
                    if not title.startswith("open port"):
                        continue
                    m = re.search(r"open port\s+(\d+)", title)
                    if not m:
                        continue
                    try:
                        ports.add(int(m.group(1)))
                    except Exception:
                        continue
                return sorted(ports)

            def _infer_rules(summary_item: Dict[str, Any], findings: List[Dict[str, Any]]) -> List[str]:
                text = f"{_norm_text(summary_item.get('title'))} {_norm_text(summary_item.get('evidence'))}".strip()
                if not text:
                    return []

                ports = _parse_open_ports(findings)
                web_ports: List[int] = []
                unknown_ports: List[int] = []
                db_ports: Set[int] = set()
                for f in findings:
                    if not isinstance(f, dict):
                        continue
                    evidence = _norm_text(f.get("evidence"))
                    title = _norm_text(f.get("title"))
                    port_match = re.search(r"open port\s+(\d+)", title)
                    port = None
                    if port_match:
                        try:
                            port = int(port_match.group(1))
                        except Exception:
                            port = None
                    if any(token in evidence for token in ("http", "https", "express", "nginx", "apache", "golang net/http", "http-proxy")) and port is not None:
                        web_ports.append(port)
                    if "unknown" in evidence and port is not None:
                        unknown_ports.append(port)
                    if any(token in evidence for token in ("postgres", "postgresql", "redis")) or (port in (5432, 6379)):
                        if port is not None:
                            db_ports.add(port)

                rules: List[str] = []
                if any(k in text for k in ("database", "postgres", "redis", "cache")) and db_ports:
                    rules.append(f"rule:data_store_exposure_aggregation (ports: {', '.join(str(p) for p in sorted(db_ports))})")
                if any(k in text for k in ("http", "web", "application services", "surface")) and len(set(web_ports)) >= 2:
                    rules.append(f"rule:web_surface_aggregation (ports: {', '.join(str(p) for p in sorted(set(web_ports))[:8])})")
                if any(k in text for k in ("unknown", "unidentified", "non-standard", "legacy")) and (unknown_ports or ports):
                    details = ", ".join(str(p) for p in sorted(set(unknown_ports))[:8]) if unknown_ports else ", ".join(str(p) for p in ports[:8])
                    rules.append(f"rule:unclassified_service_aggregation (ports: {details})")
                if not rules and len(findings) >= 5:
                    rules.append(f"rule:llm_risk_synthesis (aggregated from {len(findings)} tool findings)")
                return rules

            tool_title_keys = {_risk_norm_key(f.get("title")) for f in agg_findings if isinstance(f, dict)}
            promoted_detail_lines: List[str] = []
            for sf in summary_findings:
                if not isinstance(sf, dict):
                    continue
                sev = str(sf.get("severity", "INFO")).upper()
                if sev == "INFO":
                    continue
                title_key = _risk_norm_key(sf.get("title"))
                title_text = str(sf.get("title") or "").strip()
                # Show details only for likely promoted/aggregated summary-level statements.
                if title_key and title_key in tool_title_keys:
                    continue
                rules = _infer_rules(sf, agg_findings)
                if not rules:
                    continue
                promoted_detail_lines.append(f"- {sev} {title_text}")
                promoted_detail_lines.append(f"  - Derived via: {'; '.join(rules)}")

            if promoted_detail_lines:
                lines.append("\n#### Normalization Details")
                lines.extend(promoted_detail_lines)
        else:
            lines.append("- No severity normalization differences between summary and tool-level findings.")

    # Detailed Findings (aggregated)
    if isinstance(agg_findings, list) and agg_findings:
        lines.append("\n## Findings (Detailed)")
        if info_deduped > 0:
            lines.append(f"_Note: {info_deduped} repeated INFO findings were deduplicated for readability._")
        def _correlated_signal_hints(findings: List[Dict[str, Any]]) -> List[str]:
            grouped: Dict[Tuple[str, str], Dict[str, Any]] = {}
            for finding in findings:
                if not isinstance(finding, dict):
                    continue
                title = str(finding.get("title") or "").strip()
                if not title:
                    continue
                sev = str(finding.get("severity") or "INFO").upper()
                key = (sev, _norm_key(title))
                slot = grouped.setdefault(
                    key,
                    {
                        "severity": sev,
                        "title": title,
                        "count": 0,
                        "tools": set(),
                        "evidence": set(),
                    },
                )
                slot["count"] = int(slot.get("count", 0)) + 1
                tool = str(finding.get("tool") or "").strip().lower()
                if tool:
                    slot["tools"].add(tool)
                evidence = str(finding.get("evidence") or "").strip()
                if evidence:
                    slot["evidence"].add(evidence)

            def _sev_rank(sev: str) -> int:
                order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
                return order.get(sev, 99)

            hints: List[str] = []
            ranked = sorted(
                grouped.values(),
                key=lambda g: (_sev_rank(str(g.get("severity") or "INFO")), str(g.get("title") or "").lower()),
            )
            for g in ranked:
                count = int(g.get("count", 0))
                evidence_count = len(g.get("evidence", set()))
                if count < 2 or evidence_count < 2:
                    continue
                sev = str(g.get("severity") or "INFO").upper()
                title = str(g.get("title") or "").strip()
                tools = sorted(str(t) for t in (g.get("tools") or set()) if str(t))
                tool_part = f"; tools={', '.join(tools)}" if tools else ""
                hints.append(
                    f"- **{sev}** {title}: {count} correlated observations across {evidence_count} distinct evidence entries{tool_part}."
                )
            return hints

        correlated_hints = _correlated_signal_hints(agg_findings)
        if correlated_hints:
            lines.append("\n### Correlated Signals")
            lines.extend(correlated_hints[:12])
        # Blank line before list to ensure markdown parsers render list items correctly in HTML/PDF.
        lines.append("")
        for f in agg_findings:
            if not isinstance(f, dict):
                continue
            sev = str(f.get("severity", "INFO")).upper()
            title = str(f.get("title", ""))
            tool = f.get("tool")
            suffix = f" ({tool})" if tool else ""
            lines.append(f"- **{sev}** {title}{suffix}")
            evidence = f.get("evidence")
            if isinstance(evidence, str) and evidence.strip():
                lines.append(f"  - Evidence: {evidence.strip()}")
            verification = f.get("verification_status")
            if verification in {"scanner_reported", "observation"}:
                lines.append(f"  - Verification: {verification.replace('_', ' ')} (not independently validated)")
            sources = f.get("source_result_ids")
            if isinstance(sources, list):
                identifiers = [value for value in sources if valid_result_id(value)]
                if identifiers:
                    lines.append("  - Source results: " + ", ".join(f"`{value}`" for value in identifiers))
            refs = f.get("evidence_artifacts")
            if isinstance(refs, list):
                for ref in refs:
                    if isinstance(ref, str):
                        safe_ref = _artifact_path_text(ref)
                        lines.append(f"  - Evidence artifact: `{safe_ref}`")
            if f.get("evidence_reference_status") in {"partial", "unresolved"}:
                lines.append("  - Evidence linkage: incomplete; inspect the producing result before relying on this finding.")
            rec = f.get("recommendation")
            if isinstance(rec, str) and rec.strip():
                lines.append(f"  - Recommendation: {rec.strip()}")
            remediation = f.get("remediation")
            if isinstance(remediation, dict):
                steps = remediation.get("steps")
                if isinstance(steps, list) and steps:
                    lines.append("  - Remediation Steps:")
                    for s in steps[:8]:
                        if isinstance(s, str) and s.strip():
                            lines.append(f"    - {s.strip()}")
                code_sample = f.get("code_sample") or remediation.get("code_sample")
                if isinstance(code_sample, str) and code_sample.strip():
                    lines.append("  - Code sample:")
                    lines.append("```")
                    lines.append(code_sample.strip())
                    lines.append("```")
            compliance_mappings = f.get("compliance_mappings")
            if isinstance(compliance_mappings, list) and compliance_mappings:
                mapping_parts = []
                for m in compliance_mappings:
                    if not isinstance(m, dict):
                        continue
                    ref = str(m.get("reference") or "").strip()
                    confidence = str(m.get("confidence") or "").strip().lower()
                    if not ref:
                        continue
                    if confidence in ("low", "medium", "high"):
                        mapping_parts.append(f"Potential Gap: {ref} (mapping confidence: {confidence})")
                    else:
                        mapping_parts.append(f"Potential Gap: {ref}")
                if mapping_parts:
                    lines.append(f"  - Compliance Mapping: {'; '.join(mapping_parts)}")
            compliance_tags = f.get("compliance_tags")
            if isinstance(compliance_tags, list) and compliance_tags and not isinstance(compliance_mappings, list):
                tags = [_normalize_mapping_text(t) for t in compliance_tags if _normalize_mapping_text(t)]
                if tags:
                    mapped = [f"Potential Gap: {t}" for t in tags]
                    lines.append(f"  - Compliance Mapping: {'; '.join(mapped)}")

    recommended_actions = build_recommended_next_actions(summary_findings, agg_findings, compliance_profile)
    if recommended_actions:
        lines.append("\n## Recommended Next Actions")
        for idx, action in enumerate(recommended_actions, start=1):
            lines.append(f"{idx}. {action}")

    # Tools run (table + short notes)
    results = report.get("results", []) or []
    lines.append("\n## Tools Run")
    execution_counts = dict.fromkeys(EXECUTION_STATUSES, 0)
    for entry in results:
        if isinstance(entry, dict):
            execution_counts[execution_status(entry)] += 1
    lines.append("")
    lines.append("Execution summary: " + ", ".join(f"{value} {key}" for key, value in execution_counts.items()) + ".")
    lines.append("Completed describes execution only, not proof of security or compliance. Partial, failed, and skipped checks leave coverage gaps.")
    lines.append("")
    lines.append("| Result | Tool | Status | Command |")
    lines.append("|---|---|---|---|")
    tool_notes: List[str] = []
    tool_note_counts: Dict[str, int] = {}
    def _add_tool_note(note: str) -> None:
        text = str(note or "").strip()
        if not text:
            return
        if text not in tool_note_counts:
            tool_notes.append(text)
            tool_note_counts[text] = 0
        tool_note_counts[text] += 1
    for entry in results:
        if not isinstance(entry, dict):
            continue
        tool = entry.get("tool", "unknown")
        status = execution_status(entry)
        skipped = status == "skipped"
        display_cmd = _display_tool_command(entry)
        cmd_cell = f"`{display_cmd}`" if display_cmd else ""
        identifier = entry.get("result_id") if valid_result_id(entry.get("result_id")) else "—"
        lines.append(f"| {identifier} | {tool} | {status} | {cmd_cell} |")
        if skipped and entry.get("reason"):
            _add_tool_note(f"- **{tool}**: SKIPPED - {entry['reason']}")
        if status == "partial":
            _add_tool_note(f"- **{tool}**: PARTIAL - some checks were incomplete; inspect the result artifact for details")
        if status == "failed":
            data = entry.get("data") if isinstance(entry.get("data"), dict) else {}
            error = entry.get("error") or data.get("error")
            if error:
                _add_tool_note(f"- **{tool}**: FAILED - {error}")
    if tool_notes:
        lines.append("\n### Tool Notes")
        for note in tool_notes:
            count = int(tool_note_counts.get(note, 1))
            suffix = f" (x{count})" if count > 1 else ""
            lines.append(f"{note}{suffix}")

    # Auditability: exact commands executed (when available)
    commands = []
    for entry in results:
        if not isinstance(entry, dict):
            continue
        tool = entry.get("tool", "unknown")
        display_cmd = _display_tool_command(entry)
        if display_cmd:
            commands.append((str(tool), display_cmd))
    if commands:
        lines.append("\n## Commands Executed")
        for tool, cmd in commands:
            lines.append(f"- **{tool}**: `{cmd}`")

    return "\n".join(lines)


def write_markdown(report: Dict[str, Any], path: Path) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = generate_markdown(report)
    atomic_write_text(path, content)
    return str(path)
