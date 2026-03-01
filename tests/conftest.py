# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""Shared fixtures for anomaly-sentinel tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from anomaly_sentinel.types import AuditRecord


def make_record(
    agent_id: str = "agent-01",
    *,
    allowed: bool = True,
    budget_used: float = 0.10,
    budget_limit: float = 1.00,
    offset_seconds: float = 0.0,
) -> AuditRecord:
    """Create an AuditRecord with sane defaults for testing."""
    return AuditRecord(
        agent_id=agent_id,
        timestamp=datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
        + timedelta(seconds=offset_seconds),
        action="tool_call",
        allowed=allowed,
        budget_used=budget_used,
        budget_limit=budget_limit,
    )


@pytest.fixture
def normal_records() -> list[AuditRecord]:
    """Ten well-spaced records for agent-01 with normal budget usage."""
    return [
        make_record("agent-01", offset_seconds=i * 10.0, budget_used=0.05, budget_limit=1.0)
        for i in range(10)
    ]


@pytest.fixture
def multi_agent_records() -> list[AuditRecord]:
    """Records for three agents with similar behavior (no outliers expected)."""
    records: list[AuditRecord] = []
    for agent_num in range(3):
        agent_id = f"agent-{agent_num:02d}"
        for i in range(5):
            records.append(
                make_record(
                    agent_id,
                    offset_seconds=float(i * 10),
                    budget_used=0.05,
                    budget_limit=1.0,
                )
            )
    return records
