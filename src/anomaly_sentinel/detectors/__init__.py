# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
Detector sub-package for anomaly-sentinel.

Public exports:
- ``AnomalyDetector`` — abstract base class for all detectors.
- ``ZScoreDetector`` — Z-score outlier detection.
- ``IQRDetector`` — interquartile range outlier detection.
- ``IsolationForestDetector`` — scikit-learn Isolation Forest wrapper.
"""

from anomaly_sentinel.detectors.interface import AnomalyDetector
from anomaly_sentinel.detectors.isolation_forest import IsolationForestDetector
from anomaly_sentinel.detectors.iqr import IQRDetector
from anomaly_sentinel.detectors.zscore import ZScoreDetector

__all__ = [
    "AnomalyDetector",
    "ZScoreDetector",
    "IQRDetector",
    "IsolationForestDetector",
]
