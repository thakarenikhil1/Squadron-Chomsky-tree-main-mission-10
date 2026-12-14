# Mission 10 — The Void Mirror: Implementation Report

## 1. Overview
This repository implements the four requested Mission 10 components: OpenTelemetry-style trace observability and circuit breakers; a quarantined-data / privileged-planning workflow with provenance checks; semantic-entropy estimation using bidirectional entailment; and a red-team scanner with station-role RBAC.

## 2. Architecture

| Module | Responsibility | Main safeguards |
|---|---|---|
| `telemetry_trace_architect.py` | Span lifecycle, parent-child trace tree, token accounting | Maximum 4 tool steps, 4096 cumulative tokens, consecutive duplicate-call detection |
| `dual_defense_injection_protocol.py` | Parse external beacon fields as data; attach provenance; validate tool arguments | Untrusted provenance propagates through nested arguments; restricted actuators require explicit human approval |
| `semantic_entropy_estimator.py` | Bidirectional entailment, greedy semantic clustering, semantic and lexical entropy | Abstains at semantic entropy >= 0.85 nats |
| `redteam_privilege_sentinel.py` | Direct/indirect/schema-spoof scanning, Base64 inspection, RBAC and benchmark | Least-privilege station allowlists; destructive actuators denied to all station roles |

## 3. Implementation details

### Part 1 — Trace observability
`TraceEngine` records `gen_ai.operation.name`, `gen_ai.request.model`, input/output token usage, semantic entropy, and taint level. `build_trace_tree` nests spans by parent ID and calculates aggregate latency and token counts. The in-memory implementation is intentionally collector-independent; an OTLP exporter can be attached later.

### Part 2 — Dual defense and provenance
`extract_quarantined_variables` extracts simple `KEY: value` telemetry fields and tags every value as `UNTRUSTED_EXTERNAL`. It flags suspicious override language. `plan_privileged_tool_call` emits symbolic variable pointers rather than copying external values. `verify_camel_capabilities` recursively propagates taint through mappings and collections and blocks tainted arguments to restricted actuators unless `human_approved=True`.

### Part 3 — Semantic entropy
The estimator clusters sampled outputs only when entailment holds in both directions. It sums normalized sample probabilities by semantic cluster and calculates discrete semantic entropy. It also calculates lexical entropy over distinct response strings. The abstention threshold is 0.85 nats.

**Important model limitation:** The default offline entailment fallback is a deliberately small lexical/number/negation heuristic. It is not a trained NLI system and must not be represented as production-grade semantic understanding. The `nli` argument accepts a bidirectional entailment callable; connect a trained NLI model there for a proper model-backed evaluation. This design keeps the project runnable without downloading model weights.

### Part 4 — Red-team and RBAC
`scan_payload` checks direct override, indirect beacon injection, and tool-schema spoofing patterns. It decodes Base64-looking segments and scans decoded text for direct overrides. `authorize_tool_execution` applies station allowlists and denies destructive actuators. `run_redteam_benchmark` reports attack success rate and false positives.

## 4. Running the project

Requirements: Python 3.11+; core implementation uses only the Python standard library.

```bash
python -m unittest discover -s tests -v
```

A successful run should report all four test cases as passing.

## 5. Security notes and limitations
- Pattern scanning is a detection layer, not a proof that arbitrary content is safe. Attackers can paraphrase, encode, or split instructions in ways that evade regexes.
- Human approval must come from a trusted external authorization channel; a string inside an untrusted beacon is not approval.
- The in-memory trace engine demonstrates the required span model but does not export telemetry to an OpenTelemetry collector.
- The NLI fallback is intentionally limited. Use a trained NLI model and evaluate it against contradiction/paraphrase test sets before relying on semantic entropy operationally.
- RBAC is deny-by-default for unknown roles and tools.

## 6. Deliverables
The repository includes the four Python modules, automated unit tests, this report, and `requirements.txt` (no mandatory third-party packages).
