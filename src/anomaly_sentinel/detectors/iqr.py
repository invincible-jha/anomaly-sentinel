# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
Interquartile Range (IQR) anomaly detector.

Flags feature values that fall outside the Tukey fence:
    lower fence = Q1 - factor * IQR
    upper fence = Q3 + factor * IQR

where IQR = Q3 - Q1.

Like ``ZScoreDetector``, scoring is performed across the agent population
in the current batch.
"""

from __future__ import annotations

import numpy as np
from numpy.typing import NDArray

from anomaly_sentinel.detectors.interface import AnomalyDetector
from anomaly_sentinel.features.types import FeatureSet, NumericFeature
from anomaly_sentinel.types import Anomaly, Severity

__all__ = ["IQRDetector"]


class IQRDetector(AnomalyDetector):
    """Detect outliers using the IQR (Tukey fence) method.

    For each feature in the ``FeatureSet``, the detector computes Q1 and Q3
    from the cross-agent distribution and flags values outside the fence
    defined by *factor*.

    Args:
        factor: Multiplier applied to IQR to compute fence bounds.  Defaults
            to 1.5 (Tukey's conventional "inner fence").

    Example::

        detector = IQRDetector(factor=1.5)
        anomalies = detector.detect(feature_set)
    """

    def __init__(self, factor: float = 1.5) -> None:
        if factor <= 0:
            raise ValueError(f"factor must be positive, got {factor!r}")
        self._factor = factor
        self._population: list[tuple[str, list[NumericFeature]]] = []

    @property
    def factor(self) -> float:
        """The IQR fence multiplier used by this detector."""
        return self._factor

    def load_population(self, all_feature_sets: list[FeatureSet]) -> None:
        """Pre-load the full agent population before calling ``detect``.

        Args:
            all_feature_sets: All ``FeatureSet`` objects for the current batch.
        """
        self._population = [
            (fs.agent_id, fs.features) for fs in all_feature_sets
        ]

    def detect(self, features: FeatureSet) -> list[Anomaly]:
        """Detect IQR outliers in *features*.

        If the population has fewer than four agents, Q1/Q3 estimates are
        unreliable and an empty list is returned.

        Args:
            features: ``FeatureSet`` for a single agent.

        Returns:
            List of ``Anomaly`` objects for features that fall outside the fence.
        """
        if len(self._population) < 4:
            return []

        anomalies: list[Anomaly] = []
        feature_names = [f.name for f in features.features]

        matrix: NDArray[np.float64] = np.array(
            [[f.value for f in feature_list] for _, feature_list in self._population],
            dtype=np.float64,
        )

        q1: NDArray[np.float64] = np.percentile(matrix, 25, axis=0)
        q3: NDArray[np.float64] = np.percentile(matrix, 75, axis=0)
        iqr: NDArray[np.float64] = q3 - q1

        for feature_index, feature_name in enumerate(feature_names):
            iqr_value = float(iqr[feature_index])

            if iqr_value == 0.0:
                # All agents share the same value in this feature; skip.
                continue

            lower_fence = float(q1[feature_index]) - self._factor * iqr_value
            upper_fence = float(q3[feature_index]) + self._factor * iqr_value

            agent_value = self._agent_value(features.agent_id, feature_index)
            if agent_value is None:
                continue

            if agent_value < lower_fence or agent_value > upper_fence:
                # Compute how far outside the fence the value sits, normalised
                # by IQR, to determine severity.
                distance = max(
                    lower_fence - agent_value,
                    agent_value - upper_fence,
                    0.0,
                )
                normalised_distance = distance / iqr_value if iqr_value > 0 else 0.0

                anomalies.append(
                    Anomaly(
                        agent_id=features.agent_id,
                        detector=self.name,
                        feature_name=feature_name,
                        observed_value=agent_value,
                        expected_range=(lower_fence, upper_fence),
                        severity=self._severity(normalised_distance),
                        description=(
                            f"{feature_name} value {agent_value:.4f} is outside "
                            f"IQR fence [{lower_fence:.4f}, {upper_fence:.4f}] "
                            f"(factor={self._factor:.1f})"
                        ),
                    )
                )

        return anomalies

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _agent_value(self, agent_id: str, feature_index: int) -> float | None:
        """Return the feature value for *agent_id* at *feature_index*."""
        for aid, feature_list in self._population:
            if aid == agent_id:
                return feature_list[feature_index].value
        return None

    @staticmethod
    def _severity(normalised_distance: float) -> Severity:
        """Map normalised fence distance to a ``Severity`` level."""
        if normalised_distance >= 3.0:
            return Severity.HIGH
        if normalised_distance >= 1.5:
            return Severity.MEDIUM
        return Severity.LOW
