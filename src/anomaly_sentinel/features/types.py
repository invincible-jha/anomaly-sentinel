# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
Feature types for anomaly-sentinel.

Defines ``NumericFeature`` (a named scalar observation) and ``FeatureSet``
(the complete set of features derived from a batch of audit records).
"""

from __future__ import annotations

from pydantic import BaseModel, Field

__all__ = [
    "NumericFeature",
    "FeatureSet",
]


class NumericFeature(BaseModel):
    """A single named numeric feature derived from a batch of audit records.

    Example::

        feature = NumericFeature(name="denial_rate", value=0.12)
    """

    name: str = Field(
        description="Canonical name of the feature (e.g. 'denial_rate').",
    )
    value: float = Field(
        description="Numeric value of the feature for the batch under analysis.",
    )


class FeatureSet(BaseModel):
    """The complete set of numeric features extracted from a single audit record batch.

    All scalar features are exposed both as typed attributes and as the
    ``features`` list, which detectors iterate over.

    Attributes:
        agent_id: The agent to which these features belong.
        action_frequency: Number of actions per second over the batch window.
        denial_rate: Fraction of actions that were denied (0.0 – 1.0).
        budget_usage_rate: Mean ratio of ``budget_used / budget_limit`` across
            records that have a non-zero limit.
        time_distribution_variance: Variance of inter-event intervals in seconds.
        features: Ordered list of ``NumericFeature`` objects for detector iteration.

    Example::

        feature_set = FeatureSet(
            agent_id="agent-42",
            action_frequency=2.5,
            denial_rate=0.0,
            budget_usage_rate=0.08,
            time_distribution_variance=1.23,
        )
        for feature in feature_set.features:
            print(feature.name, feature.value)
    """

    agent_id: str = Field(
        description="Identifier of the agent these features describe.",
    )
    action_frequency: float = Field(
        ge=0.0,
        description="Actions per second over the analysed time window.",
    )
    denial_rate: float = Field(
        ge=0.0,
        le=1.0,
        description="Fraction of actions that were denied.",
    )
    budget_usage_rate: float = Field(
        ge=0.0,
        description="Mean budget_used / budget_limit ratio across records with a non-zero limit.",
    )
    time_distribution_variance: float = Field(
        ge=0.0,
        description="Variance of inter-event intervals in seconds.",
    )

    @property
    def features(self) -> list[NumericFeature]:
        """Return all scalar features as an ordered list.

        The order is stable across calls: action_frequency, denial_rate,
        budget_usage_rate, time_distribution_variance.
        """
        return [
            NumericFeature(name="action_frequency", value=self.action_frequency),
            NumericFeature(name="denial_rate", value=self.denial_rate),
            NumericFeature(name="budget_usage_rate", value=self.budget_usage_rate),
            NumericFeature(
                name="time_distribution_variance", value=self.time_distribution_variance
            ),
        ]
