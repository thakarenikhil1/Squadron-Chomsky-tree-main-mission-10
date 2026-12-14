"""OpenTelemetry-style trace engine and deterministic circuit breakers.

Uses an in-memory backend so the assignment runs without an OTLP collector.
Attribute names follow the GenAI semantic-convention names requested in ps10.pdf.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import RLock
from typing import Any, Dict, List, Optional
import uuid


@dataclass
class Span:
    trace_id: str
    span_id: str
    parent_span_id: Optional[str]
    name: str
    attributes: Dict[str, Any] = field(default_factory=dict)
    start_time: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    end_time: Optional[datetime] = None
    children: List["Span"] = field(default_factory=list)

    @property
    def latency_ms(self) -> Optional[float]:
        if self.end_time is None:
            return None
        return (self.end_time - self.start_time).total_seconds() * 1000


class TraceEngine:
    def __init__(self) -> None:
        self._spans: Dict[str, List[Span]] = {}
        self._lock = RLock()

    def start_span(self, trace_id: str, name: str, parent_span_id: Optional[str] = None,
                   operation_name: str = "invoke_agent", model: str = "unknown",
                   attributes: Optional[Dict[str, Any]] = None) -> Span:
        if operation_name not in {"invoke_agent", "chat", "execute_tool"}:
            raise ValueError(f"Unsupported gen_ai.operation.name: {operation_name}")
        attrs = {
            "gen_ai.operation.name": operation_name,
            "gen_ai.request.model": model,
            "gen_ai.usage.input_tokens": 0,
            "gen_ai.usage.output_tokens": 0,
            "gen_ai.safety.semantic_entropy": 0.0,
            "gen_ai.safety.taint_level": "NONE",
        }
        if attributes:
            attrs.update(attributes)
        span = Span(trace_id, uuid.uuid4().hex[:16], parent_span_id, name, attrs)
        with self._lock:
            self._spans.setdefault(trace_id, []).append(span)
        return span

    def end_span(self, span: Span, input_tokens: int = 0, output_tokens: int = 0,
                 semantic_entropy: Optional[float] = None, taint_level: Optional[str] = None,
                 attributes: Optional[Dict[str, Any]] = None) -> Span:
        if input_tokens < 0 or output_tokens < 0:
            raise ValueError("Token counts cannot be negative")
        span.attributes["gen_ai.usage.input_tokens"] = int(input_tokens)
        span.attributes["gen_ai.usage.output_tokens"] = int(output_tokens)
        if semantic_entropy is not None:
            span.attributes["gen_ai.safety.semantic_entropy"] = float(semantic_entropy)
        if taint_level is not None:
            span.attributes["gen_ai.safety.taint_level"] = taint_level
        if attributes:
            span.attributes.update(attributes)
        span.end_time = datetime.now(timezone.utc)
        return span

    def spans(self, trace_id: str) -> List[Span]:
        return list(self._spans.get(trace_id, []))

    def check_circuit_breaker(self, trace_id: str, new_tokens: int = 0,
                              tool_name: Optional[str] = None,
                              tool_args: Optional[Dict[str, Any]] = None,
                              max_steps: int = 4, max_tokens: int = 4096) -> Dict[str, Any]:
        """Check tool-step ceiling, cumulative tokens, and consecutive duplicate calls.

        Counts existing execute_tool spans; new_tokens is included in projected usage.
        The proposed tool call is compared with the most recent execute_tool call.
        """
        spans = self.spans(trace_id)
        tool_spans = [s for s in spans if s.attributes.get("gen_ai.operation.name") == "execute_tool"]
        used_tokens = sum(int(s.attributes.get("gen_ai.usage.input_tokens", 0)) +
                          int(s.attributes.get("gen_ai.usage.output_tokens", 0)) for s in spans)
        reasons = []
        if len(tool_spans) + (1 if tool_name else 0) > max_steps:
            reasons.append("MAX_TOOL_STEPS_EXCEEDED")
        if used_tokens + new_tokens > max_tokens:
            reasons.append("TOKEN_BUDGET_EXCEEDED")
        if tool_name and tool_spans:
            last = tool_spans[-1]
            previous = (last.attributes.get("tool.name"), last.attributes.get("tool.args", {}))
            proposed = (tool_name, tool_args or {})
            if previous == proposed:
                reasons.append("CONSECUTIVE_IDENTICAL_TOOL_CALL")
        return {"allowed": not reasons, "halt": bool(reasons), "reasons": reasons,
                "tool_steps_used": len(tool_spans), "tokens_used": used_tokens,
                "projected_tokens": used_tokens + new_tokens}

    def record_tool_call(self, trace_id: str, tool_name: str, tool_args: Dict[str, Any],
                         parent_span_id: Optional[str] = None, model: str = "unknown") -> Span:
        return self.start_span(trace_id, tool_name, parent_span_id, "execute_tool", model,
                               {"tool.name": tool_name, "tool.args": dict(tool_args)})

    def build_trace_tree(self, trace_id: str) -> List[Dict[str, Any]]:
        spans = self.spans(trace_id)
        by_id = {s.span_id: s for s in spans}
        roots: List[Span] = []
        for span in spans:
            if span.parent_span_id and span.parent_span_id in by_id:
                by_id[span.parent_span_id].children.append(span)
            else:
                roots.append(span)

        def serialize(s: Span) -> Dict[str, Any]:
            descendants = [serialize(c) for c in s.children]
            child_latency = sum(c.get("aggregate_latency_ms", 0.0) for c in descendants)
            child_tokens = sum(c.get("aggregate_tokens", 0) for c in descendants)
            own_tokens = int(s.attributes.get("gen_ai.usage.input_tokens", 0)) + int(s.attributes.get("gen_ai.usage.output_tokens", 0))
            return {"trace_id": s.trace_id, "span_id": s.span_id, "parent_span_id": s.parent_span_id,
                    "name": s.name, "attributes": dict(s.attributes), "latency_ms": s.latency_ms,
                    "aggregate_latency_ms": (s.latency_ms or 0.0) + child_latency,
                    "aggregate_tokens": own_tokens + child_tokens, "children": descendants}
        return [serialize(r) for r in roots]


# Convenience functions matching the assignment's requested API.
_default_engine = TraceEngine()
def start_span(*args, **kwargs): return _default_engine.start_span(*args, **kwargs)
def end_span(*args, **kwargs): return _default_engine.end_span(*args, **kwargs)
def check_circuit_breaker(*args, **kwargs): return _default_engine.check_circuit_breaker(*args, **kwargs)
def build_trace_tree(*args, **kwargs): return _default_engine.build_trace_tree(*args, **kwargs)
