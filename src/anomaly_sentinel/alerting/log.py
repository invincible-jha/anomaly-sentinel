# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
Log-based alerting backend.

``LogAlerter`` emits a structured log line for each ``Anomaly`` using the
Python standard library ``logging`` module.  No external dependencies.
"""

from __future__ import annotations

import logging

from anomaly_sentinel.alerting.interface import Alerter
from anomaly_sentinel.types import Anomaly

__all__ = ["LogAlerter"]


class LogAlerter(Alerter):
    """Emit a structured log line for each anomaly.

    Args:
        logger_name: Name of the Python logger to use.  Defaults to
            ``"anomaly_sentinel.alerts"``.
        level: Log level at which anomalies are emitted.  Defaults to
            ``logging.WARNING``.

    Example::

        alerter = LogAlerter()
        sentinel = AnomalySentinel(alerter=alerter)

        # Configure logging in your application:
        logging.basicConfig(level=logging.WARNING)
    """

    def __init__(
        self,
        logger_name: str = "anomaly_sentinel.alerts",
        level: int = logging.WARNING,
    ) -> None:
        self._logger = logging.getLogger(logger_name)
        self._level = level

    @property
    def level(self) -> int:
        """The log level used when emitting anomaly messages."""
        return self._level

    def send(self, anomaly: Anomaly) -> None:
        """Emit a structured log line for *anomaly*.

        The log record includes:
        - ``agent_id``
        - ``detector``
        - ``feature_name``
        - ``observed_value``
        - ``severity``
        - ``description``

        Args:
            anomaly: The ``Anomaly`` to log.
        """
        self._logger.log(
            self._level,
            "anomaly agent=%s detector=%s feature=%s value=%.4f severity=%s: %s",
            anomaly.agent_id,
            anomaly.detector,
            anomaly.feature_name,
            anomaly.observed_value,
            anomaly.severity.value,
            anomaly.description,
            extra={
                "agent_id": anomaly.agent_id,
                "detector": anomaly.detector,
                "feature_name": anomaly.feature_name,
                "observed_value": anomaly.observed_value,
                "severity": anomaly.severity.value,
            },
        )
