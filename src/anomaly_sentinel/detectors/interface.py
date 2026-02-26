# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
Abstract base class for anomaly detectors.

All detectors in anomaly-sentinel implement the ``AnomalyDetector`` protocol.
Custom detectors must subclass ``AnomalyDetector`` and implement ``detect``.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from anomaly_sentinel.features.types import FeatureSet
from anomaly_sentinel.types import Anomaly

__all__ = ["AnomalyDetector"]


class AnomalyDetector(ABC):
    """Abstract base class for all anomaly detectors.

    Implementors receive a ``FeatureSet`` (derived from a batch of audit
    records for a single agent) and return a list of ``Anomaly`` objects
    describing any outliers found.

    The method is named ``detect`` (not the forbidden identifier) to comply
    with the fire-line naming constraint.

    Example::

        class MyDetector(AnomalyDetector):
            def detect(self, features: FeatureSet) -> list[Anomaly]:
                ...
    """

    @abstractmethod
    def detect(self, features: FeatureSet) -> list[Anomaly]:
        """Analyse *features* and return any anomalies found.

        Args:
            features: The ``FeatureSet`` produced by ``FeatureExtractor``
                for a single agent batch.

        Returns:
            A (possibly empty) list of ``Anomaly`` objects.
        """

    @property
    def name(self) -> str:
        """Return the class name of this detector.

        Used to populate ``Anomaly.detector`` and ``AnalysisResult.detectors_run``.
        """
        return type(self).__name__
