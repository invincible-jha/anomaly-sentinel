# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
Z-score anomaly detector.

Flags feature values whose absolute Z-score exceeds a caller-configured
threshold.  Z-scores are computed per feature across the population of all
``FeatureSet`` objects seen so far in the current ``analyze`` batch.

Because ``FeatureExtractor`` produces one ``FeatureSet`` per agent, the
Z-score is computed over the per-agent feature values across the entire
agent population in the batch — not over individual audit records.
"""

from __future__ import annotations

import numpy as np
from numpy.typing import NDArray

from anomaly_sentinel.detectors.interface import AnomalyDetector
from anomaly_sentinel.features.types import FeatureSet, NumericFeature
from anomaly_sentinel.types import Anomaly, Severity

__all__ = ["ZScoreDetector"]


class ZScoreDetector(AnomalyDetector):
    """Detect outliers using the standard Z-score method.

    For each feature in the ``FeatureSet``, the detector computes the
    population mean and standard deviation across all agents in the batch,
    then flags values whose absolute Z-score exceeds *threshold*.

    Args:
        threshold: Absolute Z-score above which a value is considered an
            outlier.  Defaults to 3.0 (the conventional three-sigma rule).

    Example::

        detector = ZScoreDetector(threshold=3.0)
        anomalies = detector.detect(feature_set)
    """

    def __init__(self, threshold: float = 3.0) -> None:
        if threshold <= 0:
            raise ValueError(f"threshold must be positive, got {threshold!r}")
        self._threshold = threshold
        # Accumulated feature vectors: list of (agent_id, list[NumericFeature])
        self._population: list[tuple[str, list[NumericFeature]]] = []

    @property
    def threshold(self) -> float:
        """The Z-score threshold used by this detector."""
        return self._threshold

    def load_population(self, all_feature_sets: list[FeatureSet]) -> None:
        """Pre-load the full agent population before calling ``detect``.

        ``AnomalySentinel.analyze`` calls this once per batch so that the
        detector has access to the cross-agent distribution when scoring
        each individual agent.

        Args:
            all_feature_sets: All ``FeatureSet`` objects for the current batch.
        """
        self._population = [
            (fs.agent_id, fs.features) for fs in all_feature_sets
        ]

    def detect(self, features: FeatureSet) -> list[Anomaly]:
        """Detect Z-score outliers in *features*.

        If the population has fewer than two agents, Z-scores cannot be
        computed (standard deviation is undefined or zero) and an empty
        list is returned.

        Args:
            features: ``FeatureSet`` for a single agent.

        Returns:
            List of ``Anomaly`` objects for each feature that exceeds the
            Z-score threshold.
        """
        if len(self._population) < 2:
            return []

        anomalies: list[Anomaly] = []
        feature_names = [f.name for f in features.features]

        # Build (n_agents x n_features) matrix from population
        matrix: NDArray[np.float64] = np.array(
            [[f.value for f in feature_list] for _, feature_list in self._population],
            dtype=np.float64,
        )

        means: NDArray[np.float64] = matrix.mean(axis=0)
        stds: NDArray[np.float64] = matrix.std(axis=0, ddof=1)

        for feature_index, feature_name in enumerate(feature_names):
            std = float(stds[feature_index])
            mean = float(means[feature_index])

            if std == 0.0:
                # All agents share the same value; no outlier possible.
                continue

            # Locate this agent's value in the population vector
            agent_value = self._agent_value(features.agent_id, feature_index)
            if agent_value is None:
                continue

            z_score = abs((agent_value - mean) / std)
            if z_score > self._threshold:
                lower_bound = mean - self._threshold * std
                upper_bound = mean + self._threshold * std
                anomalies.append(
                    Anomaly(
                        agent_id=features.agent_id,
                        detector=self.name,
                        feature_name=feature_name,
                        observed_value=agent_value,
                        expected_range=(lower_bound, upper_bound),
                        severity=self._severity(z_score),
                        description=(
                            f"{feature_name} value {agent_value:.4f} has "
                            f"z-score {z_score:.2f} (threshold={self._threshold:.1f})"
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

    def _severity(self, z_score: float) -> Severity:
        """Map a Z-score magnitude to a ``Severity`` level."""
        if z_score >= self._threshold * 2:
            return Severity.HIGH
        if z_score >= self._threshold * 1.5:
            return Severity.MEDIUM
        return Severity.LOW
