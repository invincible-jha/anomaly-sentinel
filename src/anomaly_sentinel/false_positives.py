# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
False positive tracking for anomaly-sentinel.

Operators can mark detections as false positives. The tracker records
suppressed detection IDs and exposes suppression statistics so that
downstream tooling can present adjusted false-positive rates to operators.

This module is deliberately read-only with respect to detection thresholds —
it records observations but does NOT automatically change any threshold or
configuration. Threshold adjustments must be made explicitly by operators
using ``MetricConfigRegistry``.

Example
-------
>>> tracker = FalsePositiveTracker()
>>> tracker.suppress("detection-uuid-1234", reason="Known maintenance window")
>>> tracker.is_suppressed("detection-uuid-1234")
True
>>> tracker.get_suppression_rate()
1.0
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone

__all__ = ["FalsePositiveTracker", "SuppressionRecord"]


@dataclass(frozen=True)
class SuppressionRecord:
    """An immutable record of a single false-positive suppression.

    Attributes:
        detection_id:  Opaque identifier for the suppressed detection.
        suppressed_at: UTC timestamp when the suppression was recorded.
        reason:        Optional human-readable explanation.
    """

    detection_id: str
    suppressed_at: datetime
    reason: str = ""


@dataclass
class FalsePositiveTracker:
    """Thread-safe store for false-positive suppression records.

    Tracks which detection IDs have been manually marked as false positives.
    Also exposes a suppression rate against a configurable total detection count
    so operators can monitor overall false positive rates.

    This class ONLY records suppression decisions. It does NOT:
    - Automatically adjust detection thresholds.
    - Feed back into detectors.
    - Make decisions about future detections.

    Those decisions are made by human operators using ``MetricConfigRegistry``.

    Example
    -------
    >>> tracker = FalsePositiveTracker()
    >>> tracker.record_detection("d-001")
    >>> tracker.record_detection("d-002")
    >>> tracker.suppress("d-001", reason="known anomaly")
    >>> tracker.get_suppression_rate()
    0.5
    """

    _suppressed: dict[str, SuppressionRecord] = field(default_factory=dict, init=False, repr=False)
    _seen_detections: set[str] = field(default_factory=set, init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def record_detection(self, detection_id: str) -> None:
        """Record that a detection occurred (regardless of suppression status).

        Call this for every detection the system produces. This is used as the
        denominator when computing suppression rates.

        Parameters
        ----------
        detection_id:
            Unique identifier for the detection event.
        """
        with self._lock:
            self._seen_detections.add(detection_id)

    def suppress(
        self,
        detection_id: str,
        reason: str = "",
    ) -> None:
        """Mark *detection_id* as a false positive and suppress it.

        If the detection has not been recorded via ``record_detection``, it
        is added to the seen set automatically.

        Parameters
        ----------
        detection_id:
            Unique identifier of the detection to suppress.
        reason:
            Optional human-readable explanation (for audit trail).
        """
        with self._lock:
            self._seen_detections.add(detection_id)
            self._suppressed[detection_id] = SuppressionRecord(
                detection_id=detection_id,
                suppressed_at=datetime.now(timezone.utc),
                reason=reason,
            )

    def unsuppress(self, detection_id: str) -> bool:
        """Remove a suppression record for *detection_id*.

        Parameters
        ----------
        detection_id:
            The detection to unsuppress.

        Returns
        -------
        bool:
            True if the record existed and was removed. False if not found.
        """
        with self._lock:
            if detection_id in self._suppressed:
                del self._suppressed[detection_id]
                return True
            return False

    def is_suppressed(self, detection_id: str) -> bool:
        """Return True if *detection_id* has been marked as a false positive.

        Parameters
        ----------
        detection_id:
            The detection to query.
        """
        with self._lock:
            return detection_id in self._suppressed

    def get_suppression_rate(self) -> float:
        """Return the fraction of seen detections that are suppressed.

        Returns
        -------
        float:
            A value in ``[0.0, 1.0]``. ``0.0`` means no suppressions; ``1.0``
            means every recorded detection was marked as a false positive.
            Returns ``0.0`` when no detections have been recorded.
        """
        with self._lock:
            total = len(self._seen_detections)
            suppressed = len(self._suppressed)
            return suppressed / total if total > 0 else 0.0

    def get_suppression_record(self, detection_id: str) -> SuppressionRecord | None:
        """Return the suppression record for *detection_id*, or None.

        Parameters
        ----------
        detection_id:
            The detection ID to look up.
        """
        with self._lock:
            return self._suppressed.get(detection_id)

    def all_suppressions(self) -> list[SuppressionRecord]:
        """Return all suppression records sorted by ``suppressed_at`` (oldest first).

        Returns
        -------
        list[SuppressionRecord]:
            All currently active suppression records.
        """
        with self._lock:
            return sorted(self._suppressed.values(), key=lambda r: r.suppressed_at)

    @property
    def total_detections_seen(self) -> int:
        """Total number of unique detection IDs recorded."""
        with self._lock:
            return len(self._seen_detections)

    @property
    def total_suppressed(self) -> int:
        """Total number of currently suppressed detection IDs."""
        with self._lock:
            return len(self._suppressed)
