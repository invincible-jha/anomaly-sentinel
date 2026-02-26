# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
Abstract base class for alerters.

All alerting backends in anomaly-sentinel implement the ``Alerter`` protocol.
Custom alerters must subclass ``Alerter`` and implement ``send``.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from anomaly_sentinel.types import Anomaly, AnalysisResult

__all__ = ["Alerter"]


class Alerter(ABC):
    """Abstract base class for anomaly alerting backends.

    ``AnomalySentinel`` calls ``send_result`` after every batch analysis.
    The default implementation iterates over all anomalies and calls ``send``
    for each one.  Subclasses may override ``send_result`` to implement
    batched or deduplicated delivery.

    Example::

        class MyAlerter(Alerter):
            def send(self, anomaly: Anomaly) -> None:
                my_delivery_system.post(anomaly.model_dump())
    """

    @abstractmethod
    def send(self, anomaly: Anomaly) -> None:
        """Deliver a single anomaly finding to the alerting backend.

        Args:
            anomaly: The ``Anomaly`` to deliver.
        """

    def send_result(self, result: AnalysisResult) -> None:
        """Deliver all anomalies in an ``AnalysisResult``.

        Iterates over ``result.anomalies`` and calls ``send`` for each one.
        Subclasses may override this for batched delivery semantics.

        Args:
            result: The completed ``AnalysisResult`` for the batch.
        """
        for anomaly in result.anomalies:
            self.send(anomaly)
