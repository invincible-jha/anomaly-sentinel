# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
Core domain types for anomaly-sentinel.

Defines the data models used throughout the library:
- ``AuditRecord`` — a single governance audit event from an agent.
- ``Anomaly`` — a single anomalous finding produced by a detector.
- ``AnalysisResult`` — the aggregate result of a full batch analysis.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, model_validator

__all__ = [
    "AuditRecord",
    "Anomaly",
    "AnalysisResult",
    "Severity",
]


class Severity(str, Enum):
    """Severity level assigned to an anomaly finding."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class AuditRecord(BaseModel):
    """A single governance audit event emitted by an agent runtime.

    All fields use strict Pydantic v2 validation. ``budget_used`` and
    ``budget_limit`` must be non-negative; ``budget_used`` must not exceed
    ``budget_limit`` when ``budget_limit`` is greater than zero.

    Example::

        record = AuditRecord(
            agent_id="agent-42",
            timestamp=datetime.now(timezone.utc),
            action="tool_call",
            allowed=True,
            budget_used=0.10,
            budget_limit=1.00,
        )
    """

    agent_id: str = Field(
        description="Stable identifier of the agent that produced this record.",
    )
    timestamp: datetime = Field(
        description="UTC timestamp of the audit event.",
    )
    action: str = Field(
        description="Name of the action attempted (e.g. 'tool_call', 'memory_write').",
    )
    allowed: bool = Field(
        description="Whether the action was permitted by the governance layer.",
    )
    budget_used: float = Field(
        ge=0.0,
        description="Amount of the agent's spending budget consumed by this action.",
    )
    budget_limit: float = Field(
        ge=0.0,
        description="Total spending budget available to the agent at the time of this event.",
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Optional caller-supplied metadata attached to this event.",
    )

    @model_validator(mode="after")
    def budget_used_within_limit(self) -> "AuditRecord":
        """Validate that ``budget_used`` does not exceed ``budget_limit``."""
        if self.budget_limit > 0 and self.budget_used > self.budget_limit:
            raise ValueError(
                f"budget_used ({self.budget_used}) exceeds "
                f"budget_limit ({self.budget_limit})"
            )
        return self


class Anomaly(BaseModel):
    """A single anomalous finding produced by a detector.

    Example::

        anomaly = Anomaly(
            agent_id="agent-42",
            detector="ZScoreDetector",
            feature_name="denial_rate",
            observed_value=0.92,
            expected_range=(0.0, 0.15),
            severity=Severity.HIGH,
            description="denial_rate 0.92 exceeds z-score threshold (z=4.71)",
        )
    """

    agent_id: str = Field(
        description="Identifier of the agent for which the anomaly was detected.",
    )
    detector: str = Field(
        description="Name of the detector class that produced this finding.",
    )
    feature_name: str = Field(
        description="Name of the feature that was found to be anomalous.",
    )
    observed_value: float = Field(
        description="The numeric value of the feature that triggered the finding.",
    )
    expected_range: tuple[float, float] = Field(
        description="The lower and upper bounds that the detector considers normal.",
    )
    severity: Severity = Field(
        description="Severity level assigned to this finding.",
    )
    description: str = Field(
        description="Human-readable explanation of the finding.",
    )


class AnalysisResult(BaseModel):
    """The aggregate result of a full batch analysis.

    Returned by ``AnomalySentinel.analyze()``.

    Example::

        result = sentinel.analyze(records)
        if result.anomalies:
            for anomaly in result.anomalies:
                print(anomaly.description)
    """

    record_count: int = Field(
        ge=0,
        description="Number of audit records that were analysed.",
    )
    agent_ids: list[str] = Field(
        description="Unique agent identifiers present in the analysed batch.",
    )
    anomalies: list[Anomaly] = Field(
        default_factory=list,
        description="All anomalies found across all detectors.",
    )
    detectors_run: list[str] = Field(
        default_factory=list,
        description="Names of detector classes that were executed.",
    )
