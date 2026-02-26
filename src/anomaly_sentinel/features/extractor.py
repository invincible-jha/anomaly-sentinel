# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
Feature extractor for anomaly-sentinel.

``FeatureExtractor`` transforms a list of ``AuditRecord`` objects for a single
agent into a ``FeatureSet`` ready for consumption by detectors.

Extracted features
------------------
- ``action_frequency``         — actions per second over the batch time window.
- ``denial_rate``              — fraction of actions that were denied.
- ``budget_usage_rate``        — mean ``budget_used / budget_limit`` ratio.
- ``time_distribution_variance`` — variance of inter-event gap lengths in seconds.
"""

from __future__ import annotations

import statistics
from typing import Sequence

from anomaly_sentinel.features.types import FeatureSet
from anomaly_sentinel.types import AuditRecord

__all__ = ["FeatureExtractor"]


class FeatureExtractor:
    """Derive a ``FeatureSet`` from a sequence of ``AuditRecord`` objects.

    Records are assumed to belong to a single agent (they may be mixed-agent
    batches; the caller is responsible for partitioning by ``agent_id``).

    Example::

        extractor = FeatureExtractor()
        feature_set = extractor.extract("agent-42", records)
    """

    def extract(
        self,
        agent_id: str,
        records: Sequence[AuditRecord],
    ) -> FeatureSet:
        """Extract a ``FeatureSet`` from *records* for *agent_id*.

        Args:
            agent_id: Identifier of the agent whose records are being analysed.
            records: Sequence of ``AuditRecord`` objects to process.  Must
                contain at least one record; raises ``ValueError`` if empty.

        Returns:
            A ``FeatureSet`` with all four scalar features populated.

        Raises:
            ValueError: If *records* is empty.
        """
        if not records:
            raise ValueError(
                "Cannot extract features from an empty sequence of audit records."
            )

        sorted_records = sorted(records, key=lambda r: r.timestamp)

        action_frequency = self._compute_action_frequency(sorted_records)
        denial_rate = self._compute_denial_rate(sorted_records)
        budget_usage_rate = self._compute_budget_usage_rate(sorted_records)
        time_distribution_variance = self._compute_time_distribution_variance(
            sorted_records
        )

        return FeatureSet(
            agent_id=agent_id,
            action_frequency=action_frequency,
            denial_rate=denial_rate,
            budget_usage_rate=budget_usage_rate,
            time_distribution_variance=time_distribution_variance,
        )

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _compute_action_frequency(records: list[AuditRecord]) -> float:
        """Return the number of actions per second over the batch time window.

        If only one record is present the window duration is undefined; the
        method returns 1.0 (one action in an indeterminate window).
        """
        if len(records) < 2:
            return 1.0

        first_ts = records[0].timestamp
        last_ts = records[-1].timestamp
        duration_seconds = (last_ts - first_ts).total_seconds()

        if duration_seconds <= 0.0:
            # All events share the same timestamp; treat as 0-duration burst.
            return float(len(records))

        return len(records) / duration_seconds

    @staticmethod
    def _compute_denial_rate(records: list[AuditRecord]) -> float:
        """Return the fraction of records where ``allowed`` is ``False``."""
        denied = sum(1 for r in records if not r.allowed)
        return denied / len(records)

    @staticmethod
    def _compute_budget_usage_rate(records: list[AuditRecord]) -> float:
        """Return the mean ``budget_used / budget_limit`` ratio.

        Records with a zero ``budget_limit`` are excluded from the average.
        If all records have a zero limit, returns 0.0.
        """
        ratios = [
            r.budget_used / r.budget_limit
            for r in records
            if r.budget_limit > 0.0
        ]
        if not ratios:
            return 0.0
        return statistics.mean(ratios)

    @staticmethod
    def _compute_time_distribution_variance(records: list[AuditRecord]) -> float:
        """Return the variance of inter-event intervals in seconds.

        If fewer than two records are present the variance is undefined and
        0.0 is returned.
        """
        if len(records) < 2:
            return 0.0

        gaps = [
            (records[i].timestamp - records[i - 1].timestamp).total_seconds()
            for i in range(1, len(records))
        ]

        if len(gaps) < 2:
            # Only one gap — variance is zero by definition.
            return 0.0

        return statistics.variance(gaps)
