# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
Slack alerter for anomaly-sentinel.

Delivers anomaly findings to a Slack channel via an Incoming Webhook URL.
The webhook URL is provided by the caller — this module makes no assumptions
about OAuth tokens, workspace IDs, or channel names.

Example
-------
>>> alerter = SlackAlerter(webhook_url="https://hooks.slack.com/services/...")
>>> alerter.send(anomaly)
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from dataclasses import dataclass

from anomaly_sentinel.alerting.interface import Alerter
from anomaly_sentinel.types import Anomaly, Severity

logger = logging.getLogger(__name__)

# Severity → Slack attachment color mapping
_SEVERITY_COLORS: dict[Severity, str] = {
    Severity.LOW: "#36a64f",      # green
    Severity.MEDIUM: "#ffa500",   # orange
    Severity.HIGH: "#d00000",     # red
}


@dataclass
class SlackAlerter(Alerter):
    """Deliver anomaly alerts to Slack via an Incoming Webhook.

    Messages are formatted as Slack block-kit attachments with color-coded
    severity indicators.

    Parameters
    ----------
    webhook_url:
        The full Slack Incoming Webhook URL to POST to.
    timeout_seconds:
        HTTP request timeout in seconds. Defaults to 5.
    username:
        Bot display name shown in the Slack message. Defaults to
        ``"anomaly-sentinel"``.
    icon_emoji:
        Slack emoji code for the bot icon. Defaults to ``:warning:``.

    Example
    -------
    >>> alerter = SlackAlerter(webhook_url="https://hooks.slack.com/services/T.../...")
    >>> alerter.send(anomaly)
    """

    webhook_url: str
    timeout_seconds: float = 5.0
    username: str = "anomaly-sentinel"
    icon_emoji: str = ":warning:"

    def send(self, anomaly: Anomaly) -> None:
        """POST a Slack message for the given *anomaly*.

        Parameters
        ----------
        anomaly:
            The anomaly finding to deliver.
        """
        payload = self._build_payload(anomaly)
        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            url=self.webhook_url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                status = response.status
                if status >= 400:
                    logger.warning(
                        "SlackAlerter: HTTP %d from Slack webhook for agent '%s'.",
                        status,
                        anomaly.agent_id,
                    )
        except urllib.error.URLError as exc:
            logger.error(
                "SlackAlerter: failed to deliver alert for agent '%s' — %s",
                anomaly.agent_id,
                exc,
            )

    def _build_payload(self, anomaly: Anomaly) -> dict[str, object]:
        """Build a Slack webhook payload for the given anomaly."""
        color = _SEVERITY_COLORS.get(anomaly.severity, "#d00000")
        low, high = anomaly.expected_range

        return {
            "username": self.username,
            "icon_emoji": self.icon_emoji,
            "attachments": [
                {
                    "color": color,
                    "title": f"Anomaly Detected — {anomaly.feature_name}",
                    "fields": [
                        {"title": "Agent ID", "value": anomaly.agent_id, "short": True},
                        {"title": "Severity", "value": anomaly.severity.value.upper(), "short": True},
                        {"title": "Detector", "value": anomaly.detector, "short": True},
                        {"title": "Feature", "value": anomaly.feature_name, "short": True},
                        {
                            "title": "Observed Value",
                            "value": f"{anomaly.observed_value:.4f}",
                            "short": True,
                        },
                        {
                            "title": "Expected Range",
                            "value": f"[{low:.4f}, {high:.4f}]",
                            "short": True,
                        },
                        {
                            "title": "Description",
                            "value": anomaly.description,
                            "short": False,
                        },
                    ],
                    "footer": "anomaly-sentinel",
                }
            ],
        }
