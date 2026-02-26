# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
Basic detection example.

Runs all three built-in detectors (Z-score, IQR, and Isolation Forest) over a
synthetic batch of audit records that includes one deliberately anomalous agent.

Run:
    python examples/basic_detection.py
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from anomaly_sentinel import (
    AnomalySentinel,
    IsolationForestDetector,
    IQRDetector,
    ZScoreDetector,
)
from anomaly_sentinel.alerting import LogAlerter
from anomaly_sentinel.types import AuditRecord

logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s %(name)s: %(message)s",
)


def make_normal_records(
    agent_id: str,
    count: int,
    base_time: datetime,
) -> list[AuditRecord]:
    """Build a list of normal-behaviour audit records for one agent."""
    records: list[AuditRecord] = []
    for i in range(count):
        records.append(
            AuditRecord(
                agent_id=agent_id,
                timestamp=base_time + timedelta(seconds=i * 5),
                action="tool_call",
                allowed=True,
                budget_used=0.05,
                budget_limit=1.00,
            )
        )
    return records


def make_anomalous_records(
    agent_id: str,
    count: int,
    base_time: datetime,
) -> list[AuditRecord]:
    """Build a list of anomalous-behaviour audit records for one agent.

    This agent has a very high denial rate and near-exhausted budget.
    """
    records: list[AuditRecord] = []
    for i in range(count):
        records.append(
            AuditRecord(
                agent_id=agent_id,
                timestamp=base_time + timedelta(seconds=i * 1),  # High frequency
                action="tool_call",
                allowed=(i % 10 == 0),  # 90% denial rate
                budget_used=0.95,
                budget_limit=1.00,
            )
        )
    return records


def main() -> None:
    base_time = datetime(2026, 2, 26, 9, 0, 0, tzinfo=timezone.utc)

    records: list[AuditRecord] = []

    # Ten normal agents
    for index in range(10):
        records.extend(
            make_normal_records(
                agent_id=f"agent-{index:02d}",
                count=20,
                base_time=base_time,
            )
        )

    # One anomalous agent
    records.extend(
        make_anomalous_records(
            agent_id="agent-anomalous",
            count=20,
            base_time=base_time,
        )
    )

    sentinel = AnomalySentinel(
        detectors=[
            ZScoreDetector(threshold=3.0),
            IQRDetector(factor=1.5),
            IsolationForestDetector(contamination="auto", random_state=42),
        ],
        alerter=LogAlerter(),
    )

    print(f"Analysing {len(records)} records across 11 agents...")
    result = sentinel.analyze(records)

    print(f"\nRecords analysed : {result.record_count}")
    print(f"Agents analysed  : {len(result.agent_ids)}")
    print(f"Detectors run    : {', '.join(result.detectors_run)}")
    print(f"Anomalies found  : {len(result.anomalies)}")

    if result.anomalies:
        print("\nFindings:")
        for anomaly in result.anomalies:
            print(
                f"  [{anomaly.severity.value.upper():6s}] "
                f"agent={anomaly.agent_id} "
                f"detector={anomaly.detector} "
                f"feature={anomaly.feature_name} "
                f"value={anomaly.observed_value:.4f}"
            )
            print(f"           {anomaly.description}")


if __name__ == "__main__":
    main()
