# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
anomaly-sentinel — Statistical anomaly detection over agent governance audit trails.

Public API
----------
- ``AnomalySentinel`` — main orchestrator.
- ``AuditRecord`` — input record type.
- ``Anomaly`` — a single anomaly finding.
- ``AnalysisResult`` — aggregate result of a batch analysis.
- ``Severity`` — severity enumeration for anomaly findings.

Detector sub-package (``anomaly_sentinel.detectors``)
-----------------------------------------------------
- ``AnomalyDetector`` — abstract base class.
- ``ZScoreDetector`` — Z-score outlier detection.
- ``IQRDetector`` — interquartile range outlier detection.
- ``IsolationForestDetector`` — scikit-learn Isolation Forest wrapper.

Alerting sub-package (``anomaly_sentinel.alerting``)
----------------------------------------------------
- ``Alerter`` — abstract base class.
- ``WebhookAlerter`` — HTTP POST delivery.
- ``LogAlerter`` — Python logging output.

Feature sub-package (``anomaly_sentinel.features``)
---------------------------------------------------
- ``FeatureExtractor`` — derives features from audit records.
- ``FeatureSet`` — named feature container.
- ``NumericFeature`` — single named scalar observation.

Threat intelligence (``anomaly_sentinel.threat_feed``)
------------------------------------------------------
- ``ThreatFeed`` — thread-safe curated indicator store.

SIEM integration (``anomaly_sentinel.siem_integration``)
--------------------------------------------------------
- ``SIEMExporter`` — formats alerts as CEF, LEEF, or RFC 5424 syslog.

Baseline engine (``anomaly_sentinel.baseline``)
-----------------------------------------------
- ``BaselineEngine`` — fixed-window learning and frozen-baseline comparison.

Fingerprint generator (``anomaly_sentinel.fingerprint``)
--------------------------------------------------------
- ``FingerprintGenerator`` — derives behavioral fingerprints from audit records.
"""

from anomaly_sentinel.alerting import Alerter, LogAlerter, SlackAlerter, WebhookAlerter
from anomaly_sentinel.config import AnomalyConfig, DEFAULT_CONFIG, MetricConfigRegistry
from anomaly_sentinel.false_positives import FalsePositiveTracker, SuppressionRecord
from anomaly_sentinel.baseline import BaselineEngine
from anomaly_sentinel.detectors import (
    AnomalyDetector,
    IQRDetector,
    IsolationForestDetector,
    ZScoreDetector,
)
from anomaly_sentinel.features import FeatureExtractor, FeatureSet, NumericFeature
from anomaly_sentinel.fingerprint import FingerprintGenerator
from anomaly_sentinel.sentinel import AnomalySentinel
from anomaly_sentinel.siem_integration import SIEMExporter
from anomaly_sentinel.threat_feed import ThreatFeed
from anomaly_sentinel.types import AnalysisResult, Anomaly, AuditRecord, Severity

__version__ = "0.1.0"

__all__ = [
    # Main
    "AnomalySentinel",
    # Types
    "AuditRecord",
    "Anomaly",
    "AnalysisResult",
    "Severity",
    # Detectors
    "AnomalyDetector",
    "ZScoreDetector",
    "IQRDetector",
    "IsolationForestDetector",
    # Alerting
    "Alerter",
    "WebhookAlerter",
    "LogAlerter",
    "SlackAlerter",
    # Configuration
    "AnomalyConfig",
    "DEFAULT_CONFIG",
    "MetricConfigRegistry",
    # False positive tracking
    "FalsePositiveTracker",
    "SuppressionRecord",
    # Features
    "FeatureExtractor",
    "FeatureSet",
    "NumericFeature",
    # Threat intelligence
    "ThreatFeed",
    # SIEM integration
    "SIEMExporter",
    # Baseline engine
    "BaselineEngine",
    # Fingerprint generator
    "FingerprintGenerator",
]
