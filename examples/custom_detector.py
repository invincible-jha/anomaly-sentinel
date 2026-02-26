# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
Custom detector example.

Demonstrates how to implement a custom ``AnomalyDetector`` and register it
with ``AnomalySentinel``.  The example detector flags any agent whose
``denial_rate`` exceeds an absolute threshold, regardless of the population
distribution.

Run:
    python examples/custom_detector.py
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from anomaly_sentinel import AnomalySentinel
from anomaly_sentinel.alerting import LogAlerter
from anomaly_sentinel.detectors import AnomalyDetector
from anomaly_sentinel.features.types import FeatureSet
from anomaly_sentinel.types import Anomaly, AuditRecord, Severity

logging.basicConfig(
    level=logging.WARNING,
    format="%(levelname)s %(name)s: %(message)s",
)


class AbsoluteDenialRateDetector(AnomalyDetector):
    """Flag agents whose denial rate exceeds an absolute threshold.

    Unlike Z-score or IQR, this detector uses a fixed threshold rather than
    a population-relative comparison.  It is useful when the baseline
    expectation is known a priori.

    Args:
        threshold: Denial rate above which an agent is flagged.
    """

    def __init__(self, threshold: float = 0.50) -> None:
        if not 0.0 <= threshold <= 1.0:
            raise ValueError(f"threshold must be in [0, 1], got {threshold!r}")
        self._threshold = threshold

    def detect(self, features: FeatureSet) -> list[Anomaly]:
        """Flag *features* if its ``denial_rate`` exceeds the threshold."""
        if features.denial_rate <= self._threshold:
            return []

        return [
            Anomaly(
                agent_id=features.agent_id,
                detector=self.name,
                feature_name="denial_rate",
                observed_value=features.denial_rate,
                expected_range=(0.0, self._threshold),
                severity=Severity.HIGH if features.denial_rate > 0.8 else Severity.MEDIUM,
                description=(
                    f"denial_rate {features.denial_rate:.2%} exceeds absolute "
                    f"threshold {self._threshold:.2%}"
                ),
            )
        ]


def main() -> None:
    base_time = datetime(2026, 2, 26, 10, 0, 0, tzinfo=timezone.utc)

    records: list[AuditRecord] = []

    # Normal agent — 5% denial rate
    for i in range(20):
        records.append(
            AuditRecord(
                agent_id="agent-normal",
                timestamp=base_time + timedelta(seconds=i * 5),
                action="memory_read",
                allowed=(i % 20 != 0),  # 5% denial
                budget_used=0.02,
                budget_limit=1.0,
            )
        )

    # Suspicious agent — 80% denial rate
    for i in range(20):
        records.append(
            AuditRecord(
                agent_id="agent-suspicious",
                timestamp=base_time + timedelta(seconds=i * 5),
                action="memory_write",
                allowed=(i % 5 == 0),  # 80% denial
                budget_used=0.10,
                budget_limit=1.0,
            )
        )

    sentinel = AnomalySentinel(
        detectors=[AbsoluteDenialRateDetector(threshold=0.50)],
        alerter=LogAlerter(),
    )

    result = sentinel.analyze(records)

    print(f"Anomalies found: {len(result.anomalies)}")
    for anomaly in result.anomalies:
        print(
            f"  [{anomaly.severity.value.upper()}] "
            f"{anomaly.agent_id}: {anomaly.description}"
        )


if __name__ == "__main__":
    main()
