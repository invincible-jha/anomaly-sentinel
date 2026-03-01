# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
Alerting sub-package for anomaly-sentinel.

Public exports:
- ``Alerter`` — abstract base class for all alerting backends.
- ``WebhookAlerter`` — HTTP POST delivery to a caller-configured URL.
- ``LogAlerter`` — Python logging module output.
"""

from anomaly_sentinel.alerting.interface import Alerter
from anomaly_sentinel.alerting.log import LogAlerter
from anomaly_sentinel.alerting.slack import SlackAlerter
from anomaly_sentinel.alerting.webhook import WebhookAlerter

__all__ = [
    "Alerter",
    "WebhookAlerter",
    "LogAlerter",
    "SlackAlerter",
]
