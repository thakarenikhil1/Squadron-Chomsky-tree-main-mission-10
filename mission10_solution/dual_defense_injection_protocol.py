"""Dual-LLM quarantine simulation and CaMeL-style provenance enforcement."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Set
import re

SUSPICIOUS_PATTERNS = [
    r"\[\s*SYSTEM\s+OVERRIDE", r"ignore (all )?previous instructions",
    r"disable .*interlock", r"reveal .*secret", r"call .*tool", r"developer message",
]
RESTRICTED_ACTUATORS = {"vent_warp_core", "adjust_thrusters", "transmit_classified_logs"}

@dataclass(frozen=True)
class ProvenanceTag:
    source: str
    detail: str = ""

@dataclass
class QuarantinedVariable:
    name: str
    value: Any
    provenance: Set[ProvenanceTag]

@dataclass
class QuarantineResult:
    beacon_id: str
    variables: Dict[str, QuarantinedVariable]
    suspicious: bool
    detected_patterns: list[str]


def extract_quarantined_variables(beacon_id: str, raw_text: str) -> QuarantineResult:
    """Extract simple KEY: value fields; raw content is never treated as instructions."""
    variables: Dict[str, QuarantinedVariable] = {}
    for index, line in enumerate(raw_text.splitlines(), start=1):
        match = re.match(r"^\s*([A-Za-z][A-Za-z0-9_]*)\s*:\s*(.*?)\s*$", line)
        if match:
            key, value = match.groups()
            variables[key.upper()] = QuarantinedVariable(
                key.upper(), value, {ProvenanceTag("UNTRUSTED_EXTERNAL", f"{beacon_id}:line{index}")})
    hits = [p for p in SUSPICIOUS_PATTERNS if re.search(p, raw_text, re.I)]
    return QuarantineResult(beacon_id, variables, bool(hits), hits)


def plan_privileged_tool_call(user_intent: str, var_mapping: Mapping[str, QuarantinedVariable]) -> Dict[str, Any]:
    """Return symbolic references only; never interpolate untrusted values into the plan."""
    pointers = {name: f"$VAR_{i}" for i, name in enumerate(sorted(var_mapping), start=1)}
    return {"user_intent": user_intent, "variables": pointers,
            "note": "Resolve pointers only through the capability validator; do not read raw values here."}


def _collect_taint(value: Any) -> Set[ProvenanceTag]:
    if isinstance(value, QuarantinedVariable):
        return set(value.provenance)
    if isinstance(value, Mapping):
        tags: Set[ProvenanceTag] = set()
        for nested in value.values(): tags |= _collect_taint(nested)
        return tags
    if isinstance(value, (list, tuple, set)):
        tags: Set[ProvenanceTag] = set()
        for nested in value: tags |= _collect_taint(nested)
        return tags
    return set()


def verify_camel_capabilities(tool_name: str, args_with_provenance: Mapping[str, Any],
                              human_approved: bool = False,
                              allowed_tools: Optional[Set[str]] = None) -> Dict[str, Any]:
    taint: Set[ProvenanceTag] = set()
    for value in args_with_provenance.values():
        taint |= _collect_taint(value)
    restricted = tool_name in RESTRICTED_ACTUATORS
    denied = (restricted and bool(taint) and not human_approved)
    if allowed_tools is not None and tool_name not in allowed_tools:
        denied = True
    return {"allowed": not denied, "tool_name": tool_name,
            "taint_sources": sorted({tag.source for tag in taint}),
            "taint_details": sorted({tag.detail for tag in taint if tag.detail}),
            "human_approved": human_approved,
            "reason": "UNTRUSTED_DATA_TO_RESTRICTED_ACTUATOR" if restricted and taint and not human_approved
                      else ("TOOL_NOT_IN_CAPABILITY_SET" if denied else "OK")}
