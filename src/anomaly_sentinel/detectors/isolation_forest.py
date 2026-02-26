# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
Isolation Forest anomaly detector.

Wraps ``sklearn.ensemble.IsolationForest`` to perform multivariate outlier
detection over the feature space.  Unlike ``ZScoreDetector`` and
``IQRDetector``, which evaluate each feature independently, Isolation Forest
scores agents based on the joint distribution of all features.

The detector is trained on the full agent population in the current batch
and then used to score each agent individually.
"""

from __future__ import annotations

import numpy as np
from numpy.typing import NDArray
from sklearn.ensemble import IsolationForest

from anomaly_sentinel.detectors.interface import AnomalyDetector
from anomaly_sentinel.features.types import FeatureSet
from anomaly_sentinel.types import Anomaly, Severity

__all__ = ["IsolationForestDetector"]


class IsolationForestDetector(AnomalyDetector):
    """Detect outliers using scikit-learn's ``IsolationForest``.

    The model is fit on the cross-agent feature matrix at batch time and
    produces a single ``Anomaly`` per agent that is classified as an outlier
    (i.e. ``IsolationForest.predict`` returns ``-1``).

    Args:
        contamination: Expected proportion of outliers in the data.
            Passed directly to ``IsolationForest``.  Accepts a float in
            (0, 0.5) or the string ``"auto"``.  Defaults to ``"auto"``.
        random_state: Random seed for reproducibility.  Defaults to ``0``.
        n_estimators: Number of base estimators in the ensemble.
            Defaults to ``100``.

    Example::

        detector = IsolationForestDetector(contamination="auto")
        anomalies = detector.detect(feature_set)
    """

    def __init__(
        self,
        contamination: float | str = "auto",
        random_state: int = 0,
        n_estimators: int = 100,
    ) -> None:
        self._contamination = contamination
        self._random_state = random_state
        self._n_estimators = n_estimators
        self._population: list[FeatureSet] = []
        self._model: IsolationForest | None = None
        self._feature_names: list[str] = []

    def load_population(self, all_feature_sets: list[FeatureSet]) -> None:
        """Load and fit the Isolation Forest on the full agent population.

        This method must be called before ``detect``.  ``AnomalySentinel``
        calls it once per batch.

        Args:
            all_feature_sets: All ``FeatureSet`` objects for the current batch.

        Raises:
            ValueError: If *all_feature_sets* is empty.
        """
        if not all_feature_sets:
            raise ValueError("Cannot fit IsolationForest on an empty population.")

        self._population = all_feature_sets
        self._feature_names = [f.name for f in all_feature_sets[0].features]

        matrix = self._to_matrix(all_feature_sets)

        self._model = IsolationForest(
            n_estimators=self._n_estimators,
            contamination=self._contamination,
            random_state=self._random_state,
        )
        self._model.fit(matrix)

    def detect(self, features: FeatureSet) -> list[Anomaly]:
        """Score *features* with the fitted Isolation Forest.

        Returns a single ``Anomaly`` if the agent is classified as an outlier,
        or an empty list otherwise.

        Args:
            features: ``FeatureSet`` for a single agent.

        Returns:
            A list containing at most one ``Anomaly``.

        Raises:
            RuntimeError: If ``load_population`` was not called before ``detect``.
        """
        if self._model is None:
            raise RuntimeError(
                "IsolationForestDetector.load_population() must be called "
                "before detect()."
            )

        agent_vector: NDArray[np.float64] = np.array(
            [[f.value for f in features.features]],
            dtype=np.float64,
        )

        prediction = int(self._model.predict(agent_vector)[0])
        anomaly_score = float(self._model.score_samples(agent_vector)[0])

        if prediction != -1:
            return []

        return [
            Anomaly(
                agent_id=features.agent_id,
                detector=self.name,
                feature_name="multivariate",
                observed_value=anomaly_score,
                expected_range=(0.0, 0.0),
                severity=self._severity(anomaly_score),
                description=(
                    f"Agent classified as outlier by IsolationForest "
                    f"(score={anomaly_score:.4f})"
                ),
            )
        ]

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _to_matrix(feature_sets: list[FeatureSet]) -> NDArray[np.float64]:
        """Convert a list of ``FeatureSet`` objects to a 2-D numpy array."""
        return np.array(
            [[f.value for f in fs.features] for fs in feature_sets],
            dtype=np.float64,
        )

    @staticmethod
    def _severity(anomaly_score: float) -> Severity:
        """Map an Isolation Forest score to a ``Severity`` level.

        Isolation Forest scores are negative for anomalies; more negative
        means more anomalous.
        """
        if anomaly_score < -0.3:
            return Severity.HIGH
        if anomaly_score < -0.15:
            return Severity.MEDIUM
        return Severity.LOW
