# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
Configurable threshold management for anomaly-sentinel detectors.

Provides ``AnomalyConfig`` — a dataclass that controls detection sensitivity
per-metric. Configuration can be applied globally or on a per-metric basis,
allowing operators to tune false positive rates for different features.

Example
-------
>>> config = AnomalyConfig(z_score_threshold=3.5, window_size=200, min_samples=30)
>>> config_by_metric = {
...     "denial_rate": AnomalyConfig(z_score_threshold=2.5),
...     "budget_used": AnomalyConfig(z_score_threshold=4.0),
... }
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

__all__ = ["AnomalyConfig", "ThresholdType", "DEFAULT_CONFIG"]

# Type alias for threshold flavours
ThresholdType = Literal["absolute", "percentage"]


@dataclass(frozen=True)
class AnomalyConfig:
    """Per-metric anomaly detection configuration.

    All fields have sensible defaults. Override only the settings you need
    to tune. Multiple configs can be composed using ``MetricConfigRegistry``.

    Attributes:
        z_score_threshold:
            Z-score value above which a metric is flagged as anomalous.
            Higher values → fewer, more extreme detections.
        iqr_multiplier:
            IQR fence multiplier (standard is 1.5 for mild, 3.0 for extreme).
        window_size:
            Number of historical samples to include in the statistical window.
            Smaller windows are more responsive to recent changes.
        min_samples:
            Minimum number of samples required before detection is activated.
            Below this count, all values are treated as normal.
        threshold_type:
            Whether ``z_score_threshold`` is applied as an absolute z-score
            value (``"absolute"``) or as a percentage above the mean
            (``"percentage"``). Most use-cases should use ``"absolute"``.
        severity_mapping:
            Custom mapping from z-score ranges to severity levels.
            Default uses LOW (z<3), MEDIUM (z<5), HIGH (z>=5).
    """

    z_score_threshold: float = 3.0
    iqr_multiplier: float = 1.5
    window_size: int = 100
    min_samples: int = 10
    threshold_type: ThresholdType = "absolute"
    severity_mapping: dict[str, tuple[float, float]] = field(
        default_factory=lambda: {
            "low": (0.0, 3.0),
            "medium": (3.0, 5.0),
            "high": (5.0, float("inf")),
        }
    )

    def __post_init__(self) -> None:
        if self.z_score_threshold <= 0:
            raise ValueError(
                f"z_score_threshold must be > 0, got {self.z_score_threshold!r}"
            )
        if self.iqr_multiplier <= 0:
            raise ValueError(
                f"iqr_multiplier must be > 0, got {self.iqr_multiplier!r}"
            )
        if self.window_size < 1:
            raise ValueError(
                f"window_size must be >= 1, got {self.window_size!r}"
            )
        if self.min_samples < 1:
            raise ValueError(
                f"min_samples must be >= 1, got {self.min_samples!r}"
            )

    def severity_for_z_score(self, z_score: float) -> str:
        """Map a z-score value to a severity label using this config's mapping.

        Parameters
        ----------
        z_score:
            The absolute z-score value to categorize.

        Returns
        -------
        str:
            One of ``"low"``, ``"medium"``, or ``"high"``. Returns ``"high"``
            for any z-score that exceeds all configured ranges.
        """
        for severity, (low, high) in self.severity_mapping.items():
            if low <= abs(z_score) < high:
                return severity
        return "high"


# Sensible default configuration used when no per-metric override is specified
DEFAULT_CONFIG = AnomalyConfig()


@dataclass
class MetricConfigRegistry:
    """Per-metric configuration registry with global fallback.

    Allows operators to set different sensitivity for different metrics.
    Falls back to the global ``default_config`` for any unregistered metric.

    Example
    -------
    >>> registry = MetricConfigRegistry()
    >>> registry.set_metric_config("denial_rate", AnomalyConfig(z_score_threshold=2.5))
    >>> config = registry.get("denial_rate")
    >>> config.z_score_threshold
    2.5
    >>> config = registry.get("unknown_metric")  # falls back to default
    >>> config.z_score_threshold
    3.0
    """

    default_config: AnomalyConfig = field(default_factory=AnomalyConfig)
    _metric_configs: dict[str, AnomalyConfig] = field(default_factory=dict, init=False, repr=False)

    def set_metric_config(self, metric_name: str, config: AnomalyConfig) -> None:
        """Register a custom configuration for a specific metric.

        Parameters
        ----------
        metric_name:
            The feature name this configuration applies to.
        config:
            The ``AnomalyConfig`` to use for this metric.
        """
        self._metric_configs[metric_name] = config

    def get(self, metric_name: str) -> AnomalyConfig:
        """Retrieve configuration for *metric_name*.

        Falls back to ``default_config`` if no specific config is registered.

        Parameters
        ----------
        metric_name:
            The feature name to look up.

        Returns
        -------
        AnomalyConfig:
            The metric-specific or default configuration.
        """
        return self._metric_configs.get(metric_name, self.default_config)

    def registered_metrics(self) -> list[str]:
        """Return names of metrics with registered custom configurations."""
        return list(self._metric_configs.keys())
