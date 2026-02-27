# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
SIEM/SOAR push integration for anomaly-sentinel.

``SIEMExporter`` formats ``SentinelAlert`` objects (wrappers over ``Anomaly``)
into industry-standard log formats and returns the formatted string for the
caller's delivery mechanism.  Delivery transport is the caller's responsibility
— this module only handles formatting.

Supported output formats:
- **CEF** — ArcSight Common Event Format (CEF:0)
- **LEEF** — IBM QRadar Log Event Extended Format 2.0
- **syslog** — RFC 5424 structured-data syslog

``SIEMBatchExporter`` adds a simple fixed-size buffer so callers can accumulate
alerts and flush them as a batch.  Buffer size is static and operator-configured.

Example::

    from anomaly_sentinel.siem_integration import SIEMExporter, SIEMConfig

    config = SIEMConfig(
        format="cef",
        endpoint="syslog://siem.corp.example:514",
        severity_mapping={"low": 3, "medium": 5, "high": 7},
    )
    exporter = SIEMExporter(config)
    formatted = exporter.export_alert(sentinel_alert)
    # deliver `formatted` via your transport layer
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field

from anomaly_sentinel.types import Anomaly, Severity

__all__ = [
    "SentinelAlert",
    "SIEMConfig",
    "SIEMExporter",
    "SIEMBatchExporter",
]

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# SentinelAlert — thin wrapper that adds delivery metadata to Anomaly
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SentinelAlert:
    """A ``SentinelAlert`` wraps an ``Anomaly`` with delivery metadata.

    Attributes:
        anomaly: The underlying ``Anomaly`` finding from a detector.
        alert_id: Unique identifier for this delivery record (caller-assigned).
        raised_at: UTC datetime when the alert was raised.
        host: The hostname or node identifier of the sentinel instance.

    Example::

        alert = SentinelAlert(
            anomaly=anomaly,
            alert_id="alert-001",
            raised_at=datetime.now(timezone.utc),
            host="sentinel-node-01",
        )
    """

    anomaly: Anomaly
    alert_id: str
    raised_at: datetime
    host: str = "anomaly-sentinel"


# ---------------------------------------------------------------------------
# SIEMConfig
# ---------------------------------------------------------------------------

OutputFormat = Literal["cef", "leef", "syslog"]


class SIEMConfig(BaseModel):
    """Configuration for a SIEM export target.

    Attributes:
        format: Output format — ``"cef"``, ``"leef"``, or ``"syslog"``.
        endpoint: Destination string (e.g. ``"syslog://siem.corp:514"``).
            Interpretation is left to the caller's transport layer.
        severity_mapping: Maps severity names to vendor-specific integer codes.
            Keys must cover ``"low"``, ``"medium"``, ``"high"``.  Defaults to
            CEF/syslog conventions (3=low, 5=medium, 7=high).

    Example::

        config = SIEMConfig(
            format="cef",
            endpoint="udp://siem.example.com:514",
            severity_mapping={"low": 3, "medium": 5, "high": 7},
        )
    """

    format: OutputFormat = Field(description="Output format: cef, leef, or syslog.")
    endpoint: str = Field(description="Destination address for the SIEM system.")
    severity_mapping: dict[str, int] = Field(
        default_factory=lambda: {"low": 3, "medium": 5, "high": 7},
        description="Maps severity level names to vendor integer codes.",
    )


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------

_CEF_VENDOR = "MuVeraAI"
_CEF_PRODUCT = "anomaly-sentinel"
_CEF_VERSION = "0"
_LEEF_VENDOR = "MuVeraAI"
_LEEF_PRODUCT = "anomaly-sentinel"
_LEEF_VERSION = "0.1.0"
_SYSLOG_APPNAME = "anomaly-sentinel"
_SYSLOG_FACILITY = 1  # user-level messages


def _cef_escape(value: str) -> str:
    """Escape special characters in a CEF extension field value.

    CEF extension values must escape backslash, pipe, and equals.
    """
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("=", "\\=")


def _leef_escape(value: str) -> str:
    """Escape tab and newline characters in LEEF field values."""
    return value.replace("\t", " ").replace("\n", " ").replace("\r", " ")


def _severity_to_cef_int(severity: Severity, mapping: dict[str, int]) -> int:
    """Return the integer severity code for CEF from *mapping*."""
    return mapping.get(severity.value, 5)


def format_cef(alert: SentinelAlert, severity_mapping: dict[str, int] | None = None) -> str:
    """Format *alert* as a CEF (Common Event Format) string.

    Produces a CEF:0 header followed by ArcSight extension fields.

    Args:
        alert: The ``SentinelAlert`` to format.
        severity_mapping: Optional override for severity-to-integer mapping.

    Returns:
        A single-line CEF string (no trailing newline).

    Example::

        line = format_cef(alert)
        # CEF:0|MuVeraAI|anomaly-sentinel|0|ZScoreDetector|...
    """
    mapping = severity_mapping or {"low": 3, "medium": 5, "high": 7}
    anomaly = alert.anomaly
    cef_severity = _severity_to_cef_int(anomaly.severity, mapping)
    event_name = _cef_escape(anomaly.feature_name)
    signature_id = _cef_escape(anomaly.detector)

    header = (
        f"CEF:0|{_CEF_VENDOR}|{_CEF_PRODUCT}|{_CEF_VERSION}"
        f"|{signature_id}|{event_name}|{cef_severity}"
    )

    # Extension fields
    raised_iso = alert.raised_at.strftime("%b %d %Y %H:%M:%S")
    extensions: list[str] = [
        f"rt={raised_iso}",
        f"src={_cef_escape(alert.host)}",
        f"suser={_cef_escape(anomaly.agent_id)}",
        f"act={_cef_escape(anomaly.detector)}",
        f"fname={_cef_escape(anomaly.feature_name)}",
        f"flexNumber1={anomaly.observed_value:.6f}",
        f"flexNumber2Low={anomaly.expected_range[0]:.6f}",
        f"flexNumber2High={anomaly.expected_range[1]:.6f}",
        f"msg={_cef_escape(anomaly.description)}",
        f"externalId={_cef_escape(alert.alert_id)}",
    ]

    return f"{header} {' '.join(extensions)}"


def format_leef(alert: SentinelAlert, severity_mapping: dict[str, int] | None = None) -> str:
    """Format *alert* as a LEEF 2.0 (Log Event Extended Format) string.

    Produces an IBM QRadar-compatible LEEF 2.0 line with tab-delimited
    attribute pairs.

    Args:
        alert: The ``SentinelAlert`` to format.
        severity_mapping: Optional override for severity-to-integer mapping.

    Returns:
        A single-line LEEF string (no trailing newline).

    Example::

        line = format_leef(alert)
        # LEEF:2.0|MuVeraAI|anomaly-sentinel|0.1.0|ZScoreDetector|...
    """
    mapping = severity_mapping or {"low": 3, "medium": 5, "high": 7}
    anomaly = alert.anomaly
    leef_severity = mapping.get(anomaly.severity.value, 5)

    header = (
        f"LEEF:2.0|{_LEEF_VENDOR}|{_LEEF_PRODUCT}|{_LEEF_VERSION}"
        f"|{_leef_escape(anomaly.detector)}|"
    )

    raised_epoch_ms = int(alert.raised_at.timestamp() * 1000)
    attributes: dict[str, str] = {
        "devTime": str(raised_epoch_ms),
        "devTimeFormat": "EpochMilliseconds",
        "sev": str(leef_severity),
        "src": _leef_escape(alert.host),
        "usrName": _leef_escape(anomaly.agent_id),
        "identHostName": _leef_escape(alert.host),
        "alertId": _leef_escape(alert.alert_id),
        "detector": _leef_escape(anomaly.detector),
        "featureName": _leef_escape(anomaly.feature_name),
        "observedValue": f"{anomaly.observed_value:.6f}",
        "expectedRangeLow": f"{anomaly.expected_range[0]:.6f}",
        "expectedRangeHigh": f"{anomaly.expected_range[1]:.6f}",
        "severityLabel": _leef_escape(anomaly.severity.value),
        "msg": _leef_escape(anomaly.description),
    }

    attr_string = "\t".join(f"{k}={v}" for k, v in attributes.items())
    return f"{header}{attr_string}"


def format_syslog(alert: SentinelAlert, severity_mapping: dict[str, int] | None = None) -> str:
    """Format *alert* as an RFC 5424 structured-data syslog message.

    Produces a syslog line with a structured-data block using the
    ``anomaly-sentinel@0`` SD-ID.

    Args:
        alert: The ``SentinelAlert`` to format.
        severity_mapping: Optional override for severity-to-integer mapping.

    Returns:
        A single-line RFC 5424 syslog string (no trailing newline).

    Example::

        line = format_syslog(alert)
        # <13>1 2026-02-26T12:00:00Z sentinel-node-01 anomaly-sentinel ...
    """
    mapping = severity_mapping or {"low": 3, "medium": 5, "high": 7}
    anomaly = alert.anomaly
    syslog_severity = mapping.get(anomaly.severity.value, 5)

    # PRI = facility * 8 + severity
    pri = _SYSLOG_FACILITY * 8 + syslog_severity
    timestamp = alert.raised_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    hostname = alert.host
    msgid = alert.alert_id

    def sd_escape(value: str) -> str:
        """Escape RFC 5424 structured-data param value characters."""
        return value.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")

    sd_fields: list[str] = [
        f'agentId="{sd_escape(anomaly.agent_id)}"',
        f'detector="{sd_escape(anomaly.detector)}"',
        f'featureName="{sd_escape(anomaly.feature_name)}"',
        f'observedValue="{anomaly.observed_value:.6f}"',
        f'expectedRangeLow="{anomaly.expected_range[0]:.6f}"',
        f'expectedRangeHigh="{anomaly.expected_range[1]:.6f}"',
        f'severity="{sd_escape(anomaly.severity.value)}"',
        f'alertId="{sd_escape(alert.alert_id)}"',
    ]
    structured_data = f"[anomaly-sentinel@0 {' '.join(sd_fields)}]"
    message = anomaly.description

    return f"<{pri}>1 {timestamp} {hostname} {_SYSLOG_APPNAME} - {msgid} {structured_data} {message}"


# ---------------------------------------------------------------------------
# SIEMExporter
# ---------------------------------------------------------------------------


class SIEMExporter:
    """Format and export ``SentinelAlert`` objects to a SIEM system.

    The exporter handles only formatting.  Transport to the ``endpoint``
    specified in *config* is the caller's responsibility — this class returns
    formatted strings, not bytes on the wire.

    Args:
        config: A ``SIEMConfig`` describing the output format and destination.

    Example::

        exporter = SIEMExporter(SIEMConfig(format="cef", endpoint="udp://siem:514"))
        line = exporter.export_alert(alert)
        # caller delivers `line` via UDP/TCP/HTTPS
    """

    def __init__(self, config: SIEMConfig) -> None:
        self._config = config

    @property
    def config(self) -> SIEMConfig:
        """The ``SIEMConfig`` for this exporter."""
        return self._config

    def export_alert(self, alert: SentinelAlert) -> str:
        """Format *alert* according to the configured output format.

        Args:
            alert: The ``SentinelAlert`` to format.

        Returns:
            A formatted string ready for delivery to the SIEM endpoint.

        Raises:
            ValueError: If ``config.format`` is not a recognised format.
        """
        mapping = self._config.severity_mapping
        if self._config.format == "cef":
            return format_cef(alert, mapping)
        if self._config.format == "leef":
            return format_leef(alert, mapping)
        if self._config.format == "syslog":
            return format_syslog(alert, mapping)
        raise ValueError(f"Unknown SIEM format: {self._config.format!r}")


# ---------------------------------------------------------------------------
# SIEMBatchExporter
# ---------------------------------------------------------------------------


@dataclass
class SIEMBatchExporter:
    """Buffer ``SentinelAlert`` objects and flush them as a batch.

    The buffer is a plain list with a static, operator-configured maximum
    size.  When the buffer reaches ``max_size``, subsequent ``add_alert``
    calls raise ``BufferError`` until ``flush`` is called.

    Args:
        exporter: The underlying ``SIEMExporter`` used for formatting.
        max_size: Maximum number of alerts the buffer may hold before a
            flush is required.  Defaults to 100.

    Example::

        batch = SIEMBatchExporter(exporter=exporter, max_size=50)
        for alert in alerts:
            batch.add_alert(alert)
        formatted_lines = batch.flush()
        # deliver formatted_lines via your transport
    """

    exporter: SIEMExporter
    max_size: int = 100
    _buffer: list[SentinelAlert] = field(default_factory=list, init=False, repr=False)

    def add_alert(self, alert: SentinelAlert) -> None:
        """Append *alert* to the buffer.

        Args:
            alert: The ``SentinelAlert`` to buffer.

        Raises:
            BufferError: If the buffer is already at ``max_size``.
        """
        if len(self._buffer) >= self.max_size:
            raise BufferError(
                f"SIEMBatchExporter buffer is full ({self.max_size} alerts). "
                "Call flush() before adding more alerts."
            )
        self._buffer.append(alert)
        logger.debug(
            "SIEMBatchExporter.add_alert: buffer=%d/%d alert_id=%r",
            len(self._buffer),
            self.max_size,
            alert.alert_id,
        )

    def flush(self) -> list[str]:
        """Format all buffered alerts and clear the buffer.

        Returns:
            A list of formatted strings in the order alerts were added.
            Returns an empty list if the buffer was empty.
        """
        if not self._buffer:
            logger.debug("SIEMBatchExporter.flush: buffer was empty.")
            return []

        formatted: list[str] = [self.exporter.export_alert(alert) for alert in self._buffer]
        count = len(self._buffer)
        self._buffer.clear()
        logger.debug("SIEMBatchExporter.flush: flushed %d alerts.", count)
        return formatted

    @property
    def buffer_size(self) -> int:
        """Number of alerts currently in the buffer."""
        return len(self._buffer)
