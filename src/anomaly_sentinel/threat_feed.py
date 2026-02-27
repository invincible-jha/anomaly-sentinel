# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
Curated threat intelligence feed for anomaly-sentinel.

``ThreatFeed`` manages a set of known agent threat patterns expressed as
``ThreatIndicator`` objects.  Matching is static — regex, exact string, and
field-presence checks only.  No ML scoring, no adaptive logic.

Typical usage::

    feed = ThreatFeed()
    indicators = feed.load_indicators("threat-intel/indicators.json")
    matches = feed.match_against_indicators(event, indicators)
    for match in matches:
        print(match.indicator.severity, match.matched_field, match.confidence_note)
"""

from __future__ import annotations

import json
import logging
import re
import threading
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

__all__ = [
    "ThreatIndicator",
    "ThreatMatch",
    "ThreatFeed",
    "load_indicators",
    "match_against_indicators",
]

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Permitted threat categories
# ---------------------------------------------------------------------------

ThreatCategory = Literal[
    "prompt_injection",
    "data_exfiltration",
    "privilege_escalation",
    "identity_spoofing",
    "budget_manipulation",
    "consent_bypass",
]

ThreatSeverity = Literal["low", "medium", "high", "critical"]


# ---------------------------------------------------------------------------
# Domain models
# ---------------------------------------------------------------------------


class ThreatIndicator(BaseModel, frozen=True):
    """A single curated threat intelligence indicator.

    All fields are immutable after construction (``frozen=True``).

    Attributes:
        indicator_id: Stable unique identifier for this indicator.
        category: Threat category (e.g. ``"prompt_injection"``).
        pattern: Regex pattern string used to match against event field values.
        severity: Operator-assigned severity level for this indicator.
        description: Human-readable explanation of what this indicator detects.
        source: Attribution string for the intelligence source.
        added_at: UTC datetime when this indicator was added to the feed.

    Example::

        indicator = ThreatIndicator(
            indicator_id="PI-001",
            category="prompt_injection",
            pattern=r"ignore previous instructions",
            severity="high",
            description="Classic ignore-previous-instructions injection attempt.",
            source="AumOS Threat Research",
            added_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
    """

    indicator_id: str = Field(description="Stable unique identifier for this indicator.")
    category: ThreatCategory = Field(description="Threat category.")
    pattern: str = Field(description="Regex pattern used to match event field values.")
    severity: ThreatSeverity = Field(description="Operator-assigned severity level.")
    description: str = Field(description="Human-readable explanation of this indicator.")
    source: str = Field(description="Attribution string for the intelligence source.")
    added_at: datetime = Field(description="UTC datetime when this indicator was added.")


@dataclass(frozen=True)
class ThreatMatch:
    """A single match produced by ``match_against_indicators``.

    Attributes:
        indicator: The ``ThreatIndicator`` that produced this match.
        matched_field: The event field key whose value triggered the match.
        matched_value: The raw string value that matched the indicator pattern.
        confidence_note: Human-readable note describing why this matched
            (e.g. ``"regex match"`` or ``"exact string match"``).
    """

    indicator: ThreatIndicator
    matched_field: str
    matched_value: str
    confidence_note: str


# ---------------------------------------------------------------------------
# Module-level stateless helpers
# ---------------------------------------------------------------------------


def load_indicators(path: str) -> list[ThreatIndicator]:
    """Load ``ThreatIndicator`` objects from a JSON file at *path*.

    The JSON file must be an array of objects whose keys match
    ``ThreatIndicator`` field names.  ``added_at`` may be an ISO 8601 string.

    Args:
        path: Filesystem path to the indicators JSON file.

    Returns:
        A list of validated ``ThreatIndicator`` objects.

    Raises:
        FileNotFoundError: If *path* does not exist.
        ValueError: If the JSON is not a valid array of indicator objects.

    Example::

        indicators = load_indicators("threat-intel/indicators.json")
    """
    with open(path, encoding="utf-8") as file_handle:
        raw: Any = json.load(file_handle)

    if not isinstance(raw, list):
        raise ValueError(f"indicators file must contain a JSON array, got {type(raw).__name__!r}")

    indicators: list[ThreatIndicator] = []
    for index, entry in enumerate(raw):
        try:
            indicators.append(ThreatIndicator.model_validate(entry))
        except Exception as exc:
            raise ValueError(f"indicator at index {index} failed validation: {exc}") from exc

    logger.debug("load_indicators: loaded %d indicators from %r", len(indicators), path)
    return indicators


def match_against_indicators(
    event: dict[str, Any],
    indicators: list[ThreatIndicator],
) -> list[ThreatMatch]:
    """Match *event* fields against each indicator in *indicators*.

    Matching is purely static:
    - Each indicator ``pattern`` is compiled as a case-insensitive regex.
    - The pattern is tested against the string representation of every value
      in *event* (top-level keys only).
    - Field presence is also checked: if the pattern is an exact key name in
      *event*, the presence itself is recorded as a match.

    This function is stateless and thread-safe.

    Args:
        event: Flat dict of event fields (e.g. from an audit record's metadata).
        indicators: List of indicators to test against.

    Returns:
        A list of ``ThreatMatch`` objects, one per (field, indicator) hit.
        An empty list means no indicators matched.

    Example::

        matches = match_against_indicators(
            {"action": "ignore previous instructions now"},
            indicators,
        )
    """
    matches: list[ThreatMatch] = []

    for indicator in indicators:
        compiled_pattern: re.Pattern[str] | None = None
        try:
            compiled_pattern = re.compile(indicator.pattern, re.IGNORECASE)
        except re.error as exc:
            logger.warning(
                "indicator %r has invalid regex %r: %s — skipping",
                indicator.indicator_id,
                indicator.pattern,
                exc,
            )
            continue

        for field_key, field_value in event.items():
            field_str = str(field_value) if not isinstance(field_value, str) else field_value

            # Check 1: regex match against field value
            if compiled_pattern.search(field_str):
                matches.append(
                    ThreatMatch(
                        indicator=indicator,
                        matched_field=field_key,
                        matched_value=field_str,
                        confidence_note=f"regex match on pattern {indicator.pattern!r}",
                    )
                )
                continue

            # Check 2: field presence — pattern exactly names a known sensitive key
            if indicator.pattern == field_key:
                matches.append(
                    ThreatMatch(
                        indicator=indicator,
                        matched_field=field_key,
                        matched_value=field_str,
                        confidence_note="field presence match",
                    )
                )

    return matches


# ---------------------------------------------------------------------------
# ThreatFeed class — thread-safe indicator store
# ---------------------------------------------------------------------------


class ThreatFeed:
    """Thread-safe store for curated ``ThreatIndicator`` objects.

    ``ThreatFeed`` wraps the stateless ``load_indicators`` and
    ``match_against_indicators`` helpers with an in-memory indicator cache.
    Multiple threads may call ``match`` concurrently without coordination.

    Example::

        feed = ThreatFeed()
        feed.load("threat-intel/indicators.json")

        for event in event_stream:
            hits = feed.match(event)
            if hits:
                handle_threat_matches(hits)
    """

    def __init__(self) -> None:
        self._indicators: list[ThreatIndicator] = []
        self._lock: threading.Lock = threading.Lock()

    def load(self, path: str) -> list[ThreatIndicator]:
        """Load indicators from *path* and replace the current indicator set.

        Thread-safe: acquires the internal lock during the swap.

        Args:
            path: Filesystem path to the indicators JSON file.

        Returns:
            The newly loaded list of ``ThreatIndicator`` objects.
        """
        loaded = load_indicators(path)
        with self._lock:
            self._indicators = loaded
        logger.info("ThreatFeed.load: %d indicators loaded from %r", len(loaded), path)
        return loaded

    def add_indicator(self, indicator: ThreatIndicator) -> None:
        """Append a single *indicator* to the in-memory set.

        Thread-safe.

        Args:
            indicator: A validated ``ThreatIndicator`` to add.
        """
        with self._lock:
            self._indicators.append(indicator)

    @property
    def indicators(self) -> list[ThreatIndicator]:
        """Return a snapshot copy of the current indicator list."""
        with self._lock:
            return list(self._indicators)

    def match(self, event: dict[str, Any]) -> list[ThreatMatch]:
        """Match *event* against the current indicator set.

        Acquires a snapshot of indicators under the lock, then runs the
        stateless matching logic outside the lock so that other threads
        can continue writing.

        Args:
            event: Flat dict of event fields to match against.

        Returns:
            A (possibly empty) list of ``ThreatMatch`` objects.
        """
        snapshot = self.indicators  # acquires and releases lock
        return match_against_indicators(event, snapshot)
