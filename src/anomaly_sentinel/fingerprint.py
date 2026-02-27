# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
Agent behavior fingerprint generator for anomaly-sentinel.

``FingerprintGenerator`` derives an ``AgentFingerprint`` from a window of
``AuditRecord`` objects using simple arithmetic — mean, mode, and ratio.
No ML, no adaptive logic, no model weights.

``compare_fingerprints`` produces a ``FingerprintDelta`` that reports which
metrics changed significantly between two fingerprints and provides a cosine
similarity score.  This comparison is **informational only** — it does not
trigger trust changes, alerts, or automated responses.

Typical usage::

    from anomaly_sentinel.fingerprint import FingerprintGenerator, compare_fingerprints

    generator = FingerprintGenerator()
    fingerprint = generator.generate_fingerprint("agent-42", audit_records)

    delta = compare_fingerprints(current=fingerprint, baseline=baseline_fingerprint)
    if delta.similarity_score < 0.90:
        log_significant_divergence(delta)
"""

from __future__ import annotations

import logging
import math
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import uuid4

from pydantic import BaseModel, Field

from anomaly_sentinel.types import AuditRecord

__all__ = [
    "AgentFingerprint",
    "FingerprintDelta",
    "FingerprintGenerator",
    "compare_fingerprints",
]

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# AgentFingerprint
# ---------------------------------------------------------------------------


class AgentFingerprint(BaseModel, frozen=True):
    """A behavioral fingerprint for a single agent derived from audit records.

    All fields are immutable after construction (``frozen=True``).

    Attributes:
        agent_id: Identifier of the agent this fingerprint describes.
        fingerprint_id: Unique identifier for this fingerprint snapshot.
        metrics: Named numeric metrics derived from the observation window.
        tool_usage_distribution: Count of each action type seen in the window.
        typical_trust_level: Mode trust level observed (caller-supplied via
            ``AuditRecord.metadata["trust_level"]``).  Defaults to 0 if not
            present in any record.
        typical_budget_usage_pct: Mean ratio of ``budget_used / budget_limit``
            across records with a non-zero limit, expressed as a percentage.
        generated_at: UTC datetime when this fingerprint was generated.

    Example::

        fp = AgentFingerprint(
            agent_id="agent-42",
            fingerprint_id="fp-abc123",
            metrics={"action_frequency": 2.5, "denial_rate": 0.05},
            tool_usage_distribution={"tool_call": 30, "memory_write": 10},
            typical_trust_level=2,
            typical_budget_usage_pct=8.3,
            generated_at=datetime.now(timezone.utc),
        )
    """

    agent_id: str = Field(description="Identifier of the agent.")
    fingerprint_id: str = Field(description="Unique identifier for this fingerprint snapshot.")
    metrics: dict[str, float] = Field(
        description="Named numeric metrics derived from the observation window."
    )
    tool_usage_distribution: dict[str, int] = Field(
        description="Count of each action type seen in the observation window."
    )
    typical_trust_level: int = Field(
        ge=0,
        description="Mode trust level from audit record metadata (0 if absent).",
    )
    typical_budget_usage_pct: float = Field(
        ge=0.0,
        description="Mean budget utilisation ratio expressed as a percentage.",
    )
    generated_at: datetime = Field(description="UTC datetime this fingerprint was produced.")


# ---------------------------------------------------------------------------
# FingerprintDelta
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FingerprintDelta:
    """The result of comparing two ``AgentFingerprint`` objects.

    This dataclass is **informational only**.  It does not trigger automated
    responses, trust changes, or remediation actions.

    Attributes:
        agent_id: The agent both fingerprints describe.
        changed_metrics: Maps metric name to ``(baseline_value, current_value)``
            for metrics that changed significantly.
        similarity_score: Cosine similarity of the metric vectors from the two
            fingerprints (0.0 = completely different, 1.0 = identical direction).
        significant_changes: Names of metrics whose absolute relative change
            exceeds 20 % (i.e. ``|current - baseline| / max(|baseline|, 1e-9) > 0.20``).
    """

    agent_id: str
    changed_metrics: dict[str, tuple[float, float]]
    similarity_score: float
    significant_changes: list[str]


# ---------------------------------------------------------------------------
# Internal arithmetic helpers
# ---------------------------------------------------------------------------


def _compute_mean(values: list[float]) -> float:
    """Return the arithmetic mean of *values*, or 0.0 if empty."""
    if not values:
        return 0.0
    return sum(values) / len(values)


def _compute_mode_int(values: list[int]) -> int:
    """Return the mode of *values*, or 0 if empty.

    When multiple modes exist, the smallest value is returned for stability.
    """
    if not values:
        return 0
    counter: Counter[int] = Counter(values)
    max_count = max(counter.values())
    candidates = sorted(k for k, v in counter.items() if v == max_count)
    return candidates[0]


def _cosine_similarity(vector_a: list[float], vector_b: list[float]) -> float:
    """Return the cosine similarity of two equal-length float vectors.

    Returns 1.0 when both vectors are zero (identical "direction").
    Returns 0.0 when one vector is zero and the other is not.

    Args:
        vector_a: First numeric vector.
        vector_b: Second numeric vector (same length as *vector_a*).

    Returns:
        Float in [0.0, 1.0] clipped to avoid floating-point noise outside range.
    """
    if len(vector_a) != len(vector_b):
        raise ValueError(
            f"Vectors must have equal length: {len(vector_a)} != {len(vector_b)}"
        )

    dot_product = sum(a * b for a, b in zip(vector_a, vector_b))
    magnitude_a = math.sqrt(sum(a * a for a in vector_a))
    magnitude_b = math.sqrt(sum(b * b for b in vector_b))

    if magnitude_a == 0.0 and magnitude_b == 0.0:
        return 1.0
    if magnitude_a == 0.0 or magnitude_b == 0.0:
        return 0.0

    raw = dot_product / (magnitude_a * magnitude_b)
    # Clip to [-1, 1] to guard against floating-point overshoot
    return max(-1.0, min(1.0, raw))


_SIGNIFICANT_CHANGE_THRESHOLD = 0.20  # 20 % relative change


# ---------------------------------------------------------------------------
# compare_fingerprints — module-level stateless function
# ---------------------------------------------------------------------------


def compare_fingerprints(
    current: AgentFingerprint,
    baseline: AgentFingerprint,
) -> FingerprintDelta:
    """Compare *current* fingerprint against *baseline* and return a delta.

    The comparison is **informational only**.  No automated action is taken
    based on the result.

    Metric vectors are built from the union of keys in both fingerprints.
    Missing keys are treated as 0.0.

    Args:
        current: The fingerprint to evaluate.
        baseline: The reference fingerprint to compare against.

    Returns:
        A ``FingerprintDelta`` with similarity score and changed metrics.

    Raises:
        ValueError: If *current* and *baseline* belong to different agents.

    Example::

        delta = compare_fingerprints(current=fp_now, baseline=fp_reference)
        print(f"Similarity: {delta.similarity_score:.3f}")
        print(f"Significant changes: {delta.significant_changes}")
    """
    if current.agent_id != baseline.agent_id:
        raise ValueError(
            f"Cannot compare fingerprints from different agents: "
            f"{current.agent_id!r} vs {baseline.agent_id!r}"
        )

    # Build aligned metric vectors from the union of keys
    all_metric_names: list[str] = sorted(
        set(current.metrics.keys()) | set(baseline.metrics.keys())
    )

    current_vector: list[float] = [current.metrics.get(name, 0.0) for name in all_metric_names]
    baseline_vector: list[float] = [baseline.metrics.get(name, 0.0) for name in all_metric_names]

    similarity = _cosine_similarity(current_vector, baseline_vector)

    # Identify changed metrics
    changed_metrics: dict[str, tuple[float, float]] = {}
    significant_changes: list[str] = []

    for name in all_metric_names:
        current_val = current.metrics.get(name, 0.0)
        baseline_val = baseline.metrics.get(name, 0.0)

        if current_val != baseline_val:
            changed_metrics[name] = (baseline_val, current_val)

        relative_change = abs(current_val - baseline_val) / max(abs(baseline_val), 1e-9)
        if relative_change > _SIGNIFICANT_CHANGE_THRESHOLD:
            significant_changes.append(name)

    logger.debug(
        "compare_fingerprints: agent=%r similarity=%.4f changed=%d significant=%d",
        current.agent_id,
        similarity,
        len(changed_metrics),
        len(significant_changes),
    )

    return FingerprintDelta(
        agent_id=current.agent_id,
        changed_metrics=changed_metrics,
        similarity_score=similarity,
        significant_changes=significant_changes,
    )


# ---------------------------------------------------------------------------
# FingerprintGenerator
# ---------------------------------------------------------------------------


class FingerprintGenerator:
    """Generate ``AgentFingerprint`` objects from audit record windows.

    All computations are simple arithmetic — mean, mode, and ratio.
    No ML models, no adaptive weighting.

    Example::

        generator = FingerprintGenerator()
        fingerprint = generator.generate_fingerprint("agent-42", records)
    """

    def generate_fingerprint(
        self,
        agent_id: str,
        observation_window: list[AuditRecord],
    ) -> AgentFingerprint:
        """Derive a fingerprint from *observation_window* for *agent_id*.

        Computed metrics:
        - ``action_frequency`` — total actions divided by elapsed seconds
          (or by record count when the time window is zero/degenerate).
        - ``denial_rate`` — fraction of records where ``allowed=False``.
        - ``mean_budget_usage_pct`` — mean of ``budget_used / budget_limit * 100``
          for records with a non-zero ``budget_limit``.

        Args:
            agent_id: The agent identifier to embed in the fingerprint.
            observation_window: Ordered list of ``AuditRecord`` objects for
                this agent.  May be empty (produces a zero-value fingerprint).

        Returns:
            A frozen ``AgentFingerprint``.

        Example::

            fp = generator.generate_fingerprint("agent-42", records)
        """
        if not observation_window:
            return AgentFingerprint(
                agent_id=agent_id,
                fingerprint_id=str(uuid4()),
                metrics={
                    "action_frequency": 0.0,
                    "denial_rate": 0.0,
                    "mean_budget_usage_pct": 0.0,
                },
                tool_usage_distribution={},
                typical_trust_level=0,
                typical_budget_usage_pct=0.0,
                generated_at=datetime.now(timezone.utc),
            )

        record_count = len(observation_window)

        # -- Action frequency --------------------------------------------------
        timestamps = [record.timestamp for record in observation_window]
        earliest = min(timestamps)
        latest = max(timestamps)
        elapsed_seconds = (latest - earliest).total_seconds()

        if elapsed_seconds > 0:
            action_frequency = record_count / elapsed_seconds
        else:
            # All records share the same timestamp; treat count as frequency
            action_frequency = float(record_count)

        # -- Denial rate -------------------------------------------------------
        denied_count = sum(1 for record in observation_window if not record.allowed)
        denial_rate = denied_count / record_count

        # -- Budget utilisation ------------------------------------------------
        budget_ratios: list[float] = [
            record.budget_used / record.budget_limit * 100.0
            for record in observation_window
            if record.budget_limit > 0.0
        ]
        mean_budget_usage_pct = _compute_mean(budget_ratios)

        # -- Tool usage distribution -------------------------------------------
        action_counter: Counter[str] = Counter(
            record.action for record in observation_window
        )
        tool_usage_distribution: dict[str, int] = dict(action_counter)

        # -- Trust level mode --------------------------------------------------
        trust_levels: list[int] = []
        for record in observation_window:
            raw_trust = record.metadata.get("trust_level")
            if isinstance(raw_trust, int):
                trust_levels.append(raw_trust)
        typical_trust_level = _compute_mode_int(trust_levels)

        metrics: dict[str, float] = {
            "action_frequency": action_frequency,
            "denial_rate": denial_rate,
            "mean_budget_usage_pct": mean_budget_usage_pct,
        }

        fingerprint = AgentFingerprint(
            agent_id=agent_id,
            fingerprint_id=str(uuid4()),
            metrics=metrics,
            tool_usage_distribution=tool_usage_distribution,
            typical_trust_level=typical_trust_level,
            typical_budget_usage_pct=mean_budget_usage_pct,
            generated_at=datetime.now(timezone.utc),
        )

        logger.debug(
            "generate_fingerprint: agent=%r records=%d action_frequency=%.4f denial_rate=%.4f",
            agent_id,
            record_count,
            action_frequency,
            denial_rate,
        )

        return fingerprint
