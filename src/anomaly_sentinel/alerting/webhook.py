# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
Webhook alerting backend.

``WebhookAlerter`` fires an HTTP POST request for each ``Anomaly`` to a
caller-configured URL.  The request body is the JSON-serialised anomaly.
Authentication headers, timeouts, and retry behaviour are caller-configured.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from anomaly_sentinel.alerting.interface import Alerter
from anomaly_sentinel.types import Anomaly

__all__ = ["WebhookAlerter"]

logger = logging.getLogger(__name__)


class WebhookAlerter(Alerter):
    """Fire an HTTP POST for each anomaly to a caller-configured URL.

    Args:
        url: The webhook endpoint URL.  Must be caller-supplied — no default
            URL is provided.
        headers: Optional HTTP headers (e.g. ``Authorization``, ``Content-Type``).
            ``Content-Type: application/json`` is always included and cannot be
            overridden by this argument.
        timeout: Request timeout in seconds.  Defaults to 10.0.
        max_retries: Number of times to retry on a connection error or 5xx
            response.  Defaults to 2.

    Example::

        alerter = WebhookAlerter(
            url="https://hooks.example.com/anomaly-sentinel",
            headers={"Authorization": "Bearer <token>"},
        )
        sentinel = AnomalySentinel(alerter=alerter)
    """

    def __init__(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        timeout: float = 10.0,
        max_retries: int = 2,
    ) -> None:
        if not url:
            raise ValueError("WebhookAlerter requires a non-empty URL.")
        if timeout <= 0:
            raise ValueError(f"timeout must be positive, got {timeout!r}")
        if max_retries < 0:
            raise ValueError(f"max_retries must be >= 0, got {max_retries!r}")

        self._url = url
        self._timeout = timeout
        self._max_retries = max_retries

        base_headers: dict[str, str] = {"Content-Type": "application/json"}
        if headers:
            # Merge caller headers, but do not allow overriding Content-Type.
            merged = {k: v for k, v in headers.items() if k.lower() != "content-type"}
            base_headers.update(merged)
        self._headers = base_headers

    @property
    def url(self) -> str:
        """The webhook endpoint URL."""
        return self._url

    def send(self, anomaly: Anomaly) -> None:
        """POST the anomaly payload to the webhook URL.

        Failures are logged as warnings; they do not raise exceptions so that
        a delivery failure does not interrupt the caller's control flow.

        Args:
            anomaly: The ``Anomaly`` to deliver.
        """
        payload: dict[str, Any] = anomaly.model_dump(mode="json")
        attempts = 0

        while attempts <= self._max_retries:
            try:
                response = httpx.post(
                    self._url,
                    json=payload,
                    headers=self._headers,
                    timeout=self._timeout,
                )
                response.raise_for_status()
                logger.debug(
                    "Webhook delivery succeeded: agent=%s feature=%s status=%d",
                    anomaly.agent_id,
                    anomaly.feature_name,
                    response.status_code,
                )
                return
            except httpx.HTTPStatusError as exc:
                logger.warning(
                    "Webhook delivery failed (HTTP %d) for agent=%s feature=%s "
                    "(attempt %d/%d): %s",
                    exc.response.status_code,
                    anomaly.agent_id,
                    anomaly.feature_name,
                    attempts + 1,
                    self._max_retries + 1,
                    exc,
                )
                if exc.response.status_code < 500:
                    # Client error — do not retry.
                    return
            except httpx.RequestError as exc:
                logger.warning(
                    "Webhook request error for agent=%s feature=%s "
                    "(attempt %d/%d): %s",
                    anomaly.agent_id,
                    anomaly.feature_name,
                    attempts + 1,
                    self._max_retries + 1,
                    exc,
                )

            attempts += 1

        logger.error(
            "Webhook delivery abandoned after %d attempts for agent=%s feature=%s",
            self._max_retries + 1,
            anomaly.agent_id,
            anomaly.feature_name,
        )
