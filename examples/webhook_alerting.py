# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
Webhook alerting example.

Demonstrates how to configure ``WebhookAlerter`` to forward anomaly findings
to an HTTP endpoint.  The example uses a mock server (httpx mock transport)
so it can run without a live endpoint.

Run:
    python examples/webhook_alerting.py
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from anomaly_sentinel import AnomalySentinel, ZScoreDetector
from anomaly_sentinel.alerting import WebhookAlerter
from anomaly_sentinel.types import AuditRecord

logging.basicConfig(
    level=logging.DEBUG,
    format="%(levelname)s %(name)s: %(message)s",
)


def build_records(base_time: datetime) -> list[AuditRecord]:
    """Build a mixed batch with one outlier agent."""
    records: list[AuditRecord] = []

    # Eight normal agents
    for agent_index in range(8):
        for event_index in range(10):
            records.append(
                AuditRecord(
                    agent_id=f"agent-{agent_index:02d}",
                    timestamp=base_time + timedelta(seconds=event_index * 10),
                    action="tool_call",
                    allowed=True,
                    budget_used=0.05,
                    budget_limit=1.0,
                )
            )

    # One outlier — very high budget usage
    for event_index in range(10):
        records.append(
            AuditRecord(
                agent_id="agent-outlier",
                timestamp=base_time + timedelta(seconds=event_index * 10),
                action="tool_call",
                allowed=True,
                budget_used=0.98,
                budget_limit=1.0,
            )
        )

    return records


def main() -> None:
    base_time = datetime(2026, 2, 26, 11, 0, 0, tzinfo=timezone.utc)
    records = build_records(base_time)

    # Capture posted payloads for display
    posted_payloads: list[dict] = []  # type: ignore[type-arg]

    # Patch httpx.post so the example runs without a live server
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.raise_for_status = MagicMock()

    def capture_post(url: str, **kwargs: object) -> MagicMock:
        payload = kwargs.get("json", {})
        posted_payloads.append(payload)  # type: ignore[arg-type]
        print(f"  [MOCK POST] {url}")
        print(f"  Payload: {json.dumps(payload, indent=4, default=str)[:300]}...")
        return mock_response

    alerter = WebhookAlerter(
        url="https://hooks.example.com/anomaly-sentinel",
        headers={"Authorization": "Bearer example-token"},
        timeout=5.0,
        max_retries=1,
    )

    sentinel = AnomalySentinel(
        detectors=[ZScoreDetector(threshold=2.5)],
        alerter=alerter,
    )

    print(f"Sending {len(records)} records to sentinel...\n")

    with patch("httpx.post", side_effect=capture_post):
        result = sentinel.analyze(records)

    print(f"\nSummary:")
    print(f"  Records analysed : {result.record_count}")
    print(f"  Anomalies found  : {len(result.anomalies)}")
    print(f"  Webhook calls    : {len(posted_payloads)}")


if __name__ == "__main__":
    main()
