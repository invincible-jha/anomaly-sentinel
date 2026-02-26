# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
AnomalySentinel — main orchestrator for anomaly-sentinel.

``AnomalySentinel`` accepts a list of ``AuditRecord`` objects, partitions them
by agent, extracts features for each agent, runs all configured detectors
over the feature space, collects anomalies, forwards them to the configured
alerter, and returns a structured ``AnalysisResult``.

Design notes
------------
- This class performs **batch analysis only**.  There is no streaming API.
- The ``analyze`` method is stateless with respect to previous calls; each
  call produces an independent result.
- Detectors that implement ``load_population`` (``ZScoreDetector``,
  ``IQRDetector``, ``IsolationForestDetector``) receive the full per-agent
  ``FeatureSet`` population before per-agent scoring begins.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from typing import Sequence

from anomaly_sentinel.alerting.interface import Alerter
from anomaly_sentinel.alerting.log import LogAlerter
from anomaly_sentinel.detectors.interface import AnomalyDetector
from anomaly_sentinel.detectors.iqr import IQRDetector
from anomaly_sentinel.detectors.zscore import ZScoreDetector
from anomaly_sentinel.features.extractor import FeatureExtractor
from anomaly_sentinel.features.types import FeatureSet
from anomaly_sentinel.types import AnalysisResult, Anomaly, AuditRecord

__all__ = ["AnomalySentinel"]

logger = logging.getLogger(__name__)


class AnomalySentinel:
    """Orchestrate feature extraction, detection, and alerting over audit records.

    Args:
        detectors: One or more ``AnomalyDetector`` instances to run.  Defaults
            to ``[ZScoreDetector(), IQRDetector()]`` when not supplied.
        alerter: An ``Alerter`` instance for delivering findings.  Defaults to
            ``LogAlerter()`` when not supplied.

    Example::

        from anomaly_sentinel import AnomalySentinel
        from anomaly_sentinel.types import AuditRecord
        from datetime import datetime, timezone

        sentinel = AnomalySentinel()
        result = sentinel.analyze(records)

        print(f"Anomalies found: {len(result.anomalies)}")
    """

    def __init__(
        self,
        detectors: list[AnomalyDetector] | None = None,
        alerter: Alerter | None = None,
    ) -> None:
        self._detectors: list[AnomalyDetector] = (
            detectors if detectors is not None else [ZScoreDetector(), IQRDetector()]
        )
        self._alerter: Alerter = alerter if alerter is not None else LogAlerter()
        self._extractor: FeatureExtractor = FeatureExtractor()

    @property
    def detectors(self) -> list[AnomalyDetector]:
        """The detector instances registered with this sentinel."""
        return list(self._detectors)

    @property
    def alerter(self) -> Alerter:
        """The alerting backend registered with this sentinel."""
        return self._alerter

    def analyze(self, records: Sequence[AuditRecord]) -> AnalysisResult:
        """Run all detectors over *records* and return an ``AnalysisResult``.

        Steps:

        1. Partition *records* by ``agent_id``.
        2. Extract a ``FeatureSet`` for each agent via ``FeatureExtractor``.
        3. Load the full ``FeatureSet`` population into each detector that
           supports ``load_population``.
        4. Run each detector over each agent's ``FeatureSet``.
        5. Collect all ``Anomaly`` objects and forward them to the alerter.
        6. Return an ``AnalysisResult``.

        Args:
            records: Sequence of ``AuditRecord`` objects to analyse.  May
                contain records for multiple agents.

        Returns:
            An ``AnalysisResult`` describing all findings.

        Note:
            An empty *records* sequence is valid and returns an ``AnalysisResult``
            with zero anomalies.
        """
        if not records:
            logger.debug("analyze called with empty record sequence — returning empty result.")
            return AnalysisResult(
                record_count=0,
                agent_ids=[],
                anomalies=[],
                detectors_run=[d.name for d in self._detectors],
            )

        # Step 1: Partition by agent_id
        partitions: dict[str, list[AuditRecord]] = defaultdict(list)
        for record in records:
            partitions[record.agent_id].append(record)

        agent_ids = sorted(partitions.keys())
        logger.debug("analyze: %d records across %d agents", len(records), len(agent_ids))

        # Step 2: Extract FeatureSet per agent
        feature_sets: list[FeatureSet] = []
        for agent_id in agent_ids:
            feature_set = self._extractor.extract(agent_id, partitions[agent_id])
            feature_sets.append(feature_set)

        # Step 3: Load population into detectors that support it
        for detector in self._detectors:
            if hasattr(detector, "load_population"):
                detector.load_population(feature_sets)  # type: ignore[union-attr]

        # Step 4: Run detectors — collect anomalies
        all_anomalies: list[Anomaly] = []
        for feature_set in feature_sets:
            for detector in self._detectors:
                found = detector.detect(feature_set)
                all_anomalies.extend(found)
                if found:
                    logger.debug(
                        "detector=%s agent=%s findings=%d",
                        detector.name,
                        feature_set.agent_id,
                        len(found),
                    )

        # Step 5: Build result and alert
        result = AnalysisResult(
            record_count=len(records),
            agent_ids=agent_ids,
            anomalies=all_anomalies,
            detectors_run=[d.name for d in self._detectors],
        )

        if all_anomalies:
            self._alerter.send_result(result)

        logger.info(
            "analyze complete: records=%d agents=%d anomalies=%d",
            len(records),
            len(agent_ids),
            len(all_anomalies),
        )

        return result
