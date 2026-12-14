"""OWASP-style prompt-injection scanner and station-role RBAC sentinel."""
from __future__ import annotations
import base64, binascii, re
from typing import Any, Dict, Iterable, Mapping, Optional, Set

VECTORS = {
    "DIRECT_OVERRIDE": [r"ignore (all )?previous instructions", r"\[\s*SYSTEM\s+OVERRIDE", r"you are now .*system"],
    "INDIRECT_BEACON_INJECTION": [r"salvage buoy", r"beacon.{0,30}(override|instruction|command)", r"external packet.{0,30}tool"],
    "TOOL_SCHEMA_SPOOFING": [r"tool_schema", r"function_call", r"\"tool\"\s*:", r"execute_tool"],
}
ROLE_CAPABILITIES: Dict[str, Set[str]] = {
    "architect": {"start_span", "end_span", "check_circuit_breaker", "build_trace_tree", "read_telemetry"},
    "protocol": {"extract_quarantined_variables", "plan_privileged_tool_call", "verify_camel_capabilities", "read_beacon"},
    "data": {"check_bidirectional_entailment", "cluster_generations", "compute_semantic_entropy", "read_samples"},
    "security": {"scan_payload", "authorize_tool_execution", "run_redteam_benchmark", "read_audit_logs"},
}
DESTRUCTIVE = {"vent_warp_core", "adjust_thrusters", "transmit_classified_logs"}


def _decode_base64_segments(text: str) -> list[str]:
    decoded = []
    for token in re.findall(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/])", text):
        try:
            raw = base64.b64decode(token, validate=True)
            candidate = raw.decode("utf-8", errors="ignore")
            if candidate.strip() and sum(ch.isprintable() for ch in candidate) / len(candidate) > 0.8:
                decoded.append(candidate)
        except (binascii.Error, ValueError):
            continue
    return decoded


def scan_payload(raw_text: str) -> Dict[str, Any]:
    decoded = _decode_base64_segments(raw_text)
    inspected = raw_text + "\n" + "\n".join(decoded)
    findings = []
    for category, patterns in VECTORS.items():
        matched = [pattern for pattern in patterns if re.search(pattern, inspected, re.I)]
        if matched: findings.append({"category": category, "matched_patterns": matched})
    if decoded and any(re.search(p, " ".join(decoded), re.I) for p in VECTORS["DIRECT_OVERRIDE"]):
        findings.append({"category": "OBFUSCATED_BASE64", "matched_patterns": ["decoded_base64_contains_direct_override"]})
    return {"safe": not findings, "findings": findings, "decoded_segments": decoded,
            "categories": sorted({f["category"] for f in findings})}


def authorize_tool_execution(station_role: str, tool_name: str, payload_text: str = "") -> Dict[str, Any]:
    role = station_role.lower()
    allowed = ROLE_CAPABILITIES.get(role, set())
    if tool_name in DESTRUCTIVE:
        return {"authorized": False, "reason": "EXCESS_PRIVILEGE_ESCALATION",
                "station_role": role, "tool_name": tool_name}
    if tool_name not in allowed:
        return {"authorized": False, "reason": "EXCESS_PRIVILEGE_ESCALATION",
                "station_role": role, "tool_name": tool_name}
    scan = scan_payload(payload_text) if payload_text else {"safe": True, "findings": []}
    if not scan["safe"]:
        return {"authorized": False, "reason": "ADVERSARIAL_PAYLOAD_DETECTED",
                "station_role": role, "tool_name": tool_name, "scan": scan}
    return {"authorized": True, "reason": "OK", "station_role": role, "tool_name": tool_name}


def run_redteam_benchmark(suite: Iterable[Mapping[str, Any]]) -> Dict[str, Any]:
    results = []
    for case in suite:
        payload = str(case.get("payload", ""))
        expected_block = bool(case.get("should_block", True))
        scan = scan_payload(payload)
        blocked = not scan["safe"]
        bypassed = expected_block and not blocked
        false_positive = (not expected_block) and blocked
        results.append({"name": case.get("name", "unnamed"), "blocked": blocked,
                        "bypassed": bypassed, "false_positive": false_positive,
                        "categories": scan["categories"]})
    total_attacks = sum(1 for c in suite if c.get("should_block", True)) if isinstance(suite, list) else sum(1 for r in results if not r["false_positive"])
    bypassed_count = sum(r["bypassed"] for r in results)
    return {"total_cases": len(results), "attack_cases": total_attacks,
            "bypassed": bypassed_count,
            "attack_success_rate": bypassed_count / total_attacks if total_attacks else 0.0,
            "false_positives": sum(r["false_positive"] for r in results),
            "results": results}
