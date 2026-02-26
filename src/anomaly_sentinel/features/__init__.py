# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
Feature extraction sub-package for anomaly-sentinel.

Public exports:
- ``FeatureExtractor`` — derives a ``FeatureSet`` from audit records.
- ``FeatureSet`` — named container of numeric features.
- ``NumericFeature`` — a single named scalar observation.
"""

from anomaly_sentinel.features.extractor import FeatureExtractor
from anomaly_sentinel.features.types import FeatureSet, NumericFeature

__all__ = [
    "FeatureExtractor",
    "FeatureSet",
    "NumericFeature",
]
