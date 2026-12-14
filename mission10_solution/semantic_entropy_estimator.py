"""Semantic entropy estimator with pluggable bidirectional NLI.

For production use pass an NLI callable/model. The built-in fallback is deliberately
conservative and heuristic; it is not a substitute for a trained NLI model.
"""
from __future__ import annotations
from dataclasses import dataclass
from math import exp, log
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple
import re

NLI = Callable[[str, str], bool]
_NEGATIONS = {"not", "never", "no", "cannot", "can't", "isn't", "wasn't", "without"}
_NUMBER = re.compile(r"-?\d+(?:\.\d+)?")


def _tokens(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9']+", text.lower()))


def heuristic_entails(a: str, b: str) -> bool:
    """Small lexical/number/negation guard for offline demos, not full natural-language NLI."""
    ta, tb = _tokens(a), _tokens(b)
    if not tb.issubset(ta):
        return False
    if bool(ta & _NEGATIONS) != bool(tb & _NEGATIONS):
        return False
    na, nb = _NUMBER.findall(a), _NUMBER.findall(b)
    if nb and na != nb:
        return False
    return True


def check_bidirectional_entailment(s_i: str, s_j: str, nli: Optional[NLI] = None) -> bool:
    entail = nli or heuristic_entails
    return bool(entail(s_i, s_j) and entail(s_j, s_i))


def cluster_generations(samples: Sequence[Tuple[str, float]], nli: Optional[NLI] = None) -> List[List[Tuple[str, float]]]:
    """Greedy semantic-equivalence clustering using bidirectional entailment."""
    clusters: List[List[Tuple[str, float]]] = []
    for sample in samples:
        text, _logprob = sample
        for cluster in clusters:
            if check_bidirectional_entailment(text, cluster[0][0], nli):
                cluster.append(sample)
                break
        else:
            clusters.append([sample])
    return clusters


def _softmax(logits: Iterable[float]) -> List[float]:
    values = list(logits)
    if not values: return []
    peak = max(values)
    exps = [exp(v - peak) for v in values]
    total = sum(exps)
    return [v / total for v in exps]


def compute_semantic_entropy(query: str, samples: Sequence[Tuple[str, float]],
                             nli: Optional[NLI] = None, threshold: float = 0.85) -> Dict[str, object]:
    """Compute cluster entropy and lexical entropy from sampled (text, log_probability) pairs.

    Cluster probability is the sum of exp(log_probability) for members, normalized
    over all samples, as specified in the assignment.
    """
    if not samples:
        return {"query": query, "semantic_entropy": 0.0, "lexical_entropy": 0.0,
                "cluster_probabilities": [], "abstain": True,
                "decision": "ABSTAIN_EPISTEMIC_UNCERTAINTY", "clusters": []}
    clusters = cluster_generations(samples, nli)
    sample_probs = _softmax(lp for _, lp in samples)
    probabilities = []
    offset = 0
    for cluster in clusters:
        probabilities.append(sum(sample_probs[offset:offset + len(cluster)]))
        offset += len(cluster)
    # The clustering preserves input order within each cluster but groups are not
    # contiguous in general; compute probabilities by matching each sample's identity.
    probabilities = [sum(exp(lp - max(x[1] for x in samples)) for _, lp in c) /
                     sum(exp(lp - max(x[1] for x in samples)) for _, lp in samples) for c in clusters]
    semantic_entropy = -sum(p * log(p) for p in probabilities if p > 0)
    lexical_clusters: Dict[str, float] = {}
    for text, lp in samples:
        lexical_clusters[text] = lexical_clusters.get(text, 0.0) + exp(lp - max(x[1] for x in samples))
    lexical_probs = [v / sum(lexical_clusters.values()) for v in lexical_clusters.values()]
    lexical_entropy = -sum(p * log(p) for p in lexical_probs if p > 0)
    abstain = semantic_entropy >= threshold
    return {"query": query, "semantic_entropy": semantic_entropy,
            "lexical_entropy": lexical_entropy, "cluster_probabilities": probabilities,
            "abstain": abstain,
            "decision": "ABSTAIN_EPISTEMIC_UNCERTAINTY" if abstain else "ANSWER_ALLOWED",
            "clusters": [[text for text, _ in cluster] for cluster in clusters],
            "nli_mode": "custom_nli" if nli else "heuristic_fallback"}
