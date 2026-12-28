"""Small, dependency-free metrics for the ForensiGraph retrieval benchmark."""
from __future__ import annotations
from typing import Iterable


def retrieval_metrics(retrieved_event_ids: Iterable[str], expected_event_ids: Iterable[str]) -> dict:
    retrieved = list(dict.fromkeys(str(x) for x in retrieved_event_ids if x))
    expected = set(str(x) for x in expected_event_ids if x)
    retrieved_set = set(retrieved)
    hits = retrieved_set & expected
    precision = len(hits) / len(retrieved_set) if retrieved_set else 0.0
    recall = len(hits) / len(expected) if expected else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if precision + recall else 0.0
    return {
        "retrieved_count": len(retrieved_set),
        "expected_count": len(expected),
        "hit_count": len(hits),
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
        "false_positive_event_ids": sorted(retrieved_set - expected),
        "missed_event_ids": sorted(expected - retrieved_set),
    }


def citation_metrics(cited_event_ids: Iterable[str], allowed_event_ids: Iterable[str]) -> dict:
    cited = list(dict.fromkeys(str(x) for x in cited_event_ids if x))
    allowed = set(str(x) for x in allowed_event_ids if x)
    invalid = sorted(set(cited) - allowed)
    invalid_rate = len(invalid) / len(set(cited)) if cited else 1.0
    return {
        "citation_count": len(set(cited)),
        "invalid_citation_count": len(invalid),
        "invalid_citation_rate": round(invalid_rate, 6),
        "all_citations_valid": bool(cited) and not invalid,
        "invalid_event_ids": invalid,
    }


def latency_summary(latencies_seconds: Iterable[float]) -> dict:
    values = sorted(float(x) for x in latencies_seconds if x is not None and float(x) >= 0)
    if not values:
        return {"count": 0, "mean_seconds": None, "median_seconds": None, "p95_seconds": None}
    mid = len(values) // 2
    median = values[mid] if len(values) % 2 else (values[mid - 1] + values[mid]) / 2
    p95_index = max(0, min(len(values) - 1, int(round(0.95 * (len(values) - 1)))) )
    return {
        "count": len(values),
        "mean_seconds": round(sum(values) / len(values), 6),
        "median_seconds": round(median, 6),
        "p95_seconds": round(values[p95_index], 6),
    }
