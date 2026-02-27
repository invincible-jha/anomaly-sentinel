# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
Baseline learning period engine for anomaly-sentinel.

``BaselineEngine`` manages a fixed-window learning period during which it
accumulates observations for named metrics per agent, then finalises a
``BaselineProfile`` containing running statistics (mean, std dev, min, max).

After the learning period ends, the baseline is **frozen permanently**.
There is no continuous adaptation, no rolling update, and no automatic
re-learning.  Trust or remediation changes based on baseline deviations are
outside the scope of this module — it is detection-only.

Comparison uses simple Z-score arithmetic against the frozen baseline.  The
Z-score threshold is static and operator-configured via ``BaselineConfig``.

Typical usage::

    config = BaselineConfig(z_score_threshold=3.0, min_samples=100)
    engine = BaselineEngine(config)

    profile = engine.start_learning("agent-42", duration_hours=24)

    # ... collect observations during the learning window ...
    engine.record_observation("agent-42", "action_frequency", 2.5)

    profile = engine.complete_learning("agent-42")

    result = engine.check_against_baseline("agent-42", "action_frequency", 9.1)
    if not result.within_baseline:
        log_deviation(result)
"""

from __future__ import annotations

import logging
import math
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import NamedTuple

from pydantic import BaseModel, Field

__all__ = [
    "MetricBaseline",
    "BaselineProfile",
    "BaselineConfig",
    "BaselineCheckResult",
    "BaselineEngine",
]

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


class BaselineConfig(BaseModel):
    """Static configuration for the ``BaselineEngine``.

    All fields are set once by the operator and never modified at runtime.

    Attributes:
        z_score_threshold: Absolute Z-score above which an observation is
            considered outside the baseline.  Defaults to 3.0.
        min_samples: Minimum number of observations required before a metric
            baseline is considered valid.  Defaults to 100.
    """

    z_score_threshold: float = Field(
        default=3.0,
        gt=0.0,
        description="Absolute Z-score threshold for baseline deviation checks.",
    )
    min_samples: int = Field(
        default=100,
        ge=1,
        description="Minimum observations required for a metric baseline to be valid.",
    )


# ---------------------------------------------------------------------------
# Pydantic models
# ---------------------------------------------------------------------------


class MetricBaseline(BaseModel):
    """Frozen statistics for a single named metric derived during learning.

    Attributes:
        metric_name: Canonical name of the metric (e.g. ``"action_frequency"``).
        mean: Arithmetic mean of all recorded observations.
        std_dev: Sample standard deviation of all recorded observations.
        min_observed: Minimum value observed during learning.
        max_observed: Maximum value observed during learning.
        sample_count: Total number of observations recorded.
    """

    metric_name: str = Field(description="Canonical name of the metric.")
    mean: float = Field(description="Arithmetic mean of all observations.")
    std_dev: float = Field(description="Sample standard deviation of all observations.")
    min_observed: float = Field(description="Minimum value observed during learning.")
    max_observed: float = Field(description="Maximum value observed during learning.")
    sample_count: int = Field(ge=0, description="Total number of observations recorded.")


class BaselineProfile(BaseModel):
    """Baseline profile for a single agent.

    A ``BaselineProfile`` is created by ``BaselineEngine.start_learning`` and
    finalised by ``BaselineEngine.complete_learning``.  Once ``is_active`` is
    ``False``, the ``metric_baselines`` dict is frozen and no further
    observations are accepted.

    Attributes:
        agent_id: The agent this profile belongs to.
        metric_baselines: Maps metric name to its ``MetricBaseline``.
        learning_period_start: UTC start of the learning window.
        learning_period_end: UTC end of the learning window, or ``None`` while
            learning is still in progress.
        is_active: ``True`` while the learning window is open; ``False`` once
            ``complete_learning`` has been called.
    """

    agent_id: str = Field(description="Identifier of the agent this profile covers.")
    metric_baselines: dict[str, MetricBaseline] = Field(
        default_factory=dict,
        description="Mapping from metric name to its computed baseline statistics.",
    )
    learning_period_start: datetime = Field(
        description="UTC timestamp when the learning period began."
    )
    learning_period_end: datetime | None = Field(
        default=None,
        description="UTC timestamp when the learning period ended, or None if ongoing.",
    )
    is_active: bool = Field(
        default=True,
        description="True while the learning window is open.",
    )


# ---------------------------------------------------------------------------
# Internal running-statistics accumulator (Welford's online algorithm)
# ---------------------------------------------------------------------------


class _RunningStats(NamedTuple):
    """Intermediate accumulator for incremental mean and variance."""

    count: int
    mean: float
    m2: float  # sum of squared deviations from current mean (Welford)
    minimum: float
    maximum: float


_EMPTY_STATS = _RunningStats(count=0, mean=0.0, m2=0.0, minimum=math.inf, maximum=-math.inf)


def _update_running_stats(stats: _RunningStats, value: float) -> _RunningStats:
    """Return new ``_RunningStats`` incorporating *value* via Welford's method.

    This is pure arithmetic — no ML, no adaptive logic.

    Args:
        stats: Current accumulator state.
        value: New observation to incorporate.

    Returns:
        Updated ``_RunningStats``.
    """
    new_count = stats.count + 1
    delta = value - stats.mean
    new_mean = stats.mean + delta / new_count
    delta2 = value - new_mean
    new_m2 = stats.m2 + delta * delta2
    return _RunningStats(
        count=new_count,
        mean=new_mean,
        m2=new_m2,
        minimum=min(stats.minimum, value),
        maximum=max(stats.maximum, value),
    )


def _sample_std_dev(stats: _RunningStats) -> float:
    """Compute sample standard deviation from *stats*.

    Returns 0.0 when fewer than two samples are available (undefined).
    """
    if stats.count < 2:
        return 0.0
    return math.sqrt(stats.m2 / (stats.count - 1))


# ---------------------------------------------------------------------------
# BaselineCheckResult
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BaselineCheckResult:
    """Result of a single baseline deviation check.

    Attributes:
        within_baseline: ``True`` if the observed value's absolute Z-score is
            within the configured threshold.
        z_score: The computed absolute Z-score (``|observed - mean| / std_dev``).
            Set to ``float('inf')`` when ``std_dev`` is zero and the value
            differs from the mean.
        metric_name: Name of the metric that was checked.
        observed_value: The value submitted for checking.
        baseline_mean: The frozen baseline mean for this metric.
        baseline_std_dev: The frozen baseline standard deviation.
    """

    within_baseline: bool
    z_score: float
    metric_name: str
    observed_value: float
    baseline_mean: float
    baseline_std_dev: float


# ---------------------------------------------------------------------------
# BaselineEngine
# ---------------------------------------------------------------------------


class BaselineEngine:
    """Manage learning periods and post-learning baseline checks.

    ``BaselineEngine`` is thread-safe.  Multiple threads may call
    ``record_observation`` concurrently for different agents; per-agent state
    is protected by individual ``threading.Lock`` instances.

    Args:
        config: A ``BaselineConfig`` with static operator-set parameters.

    Example::

        engine = BaselineEngine()
        engine.start_learning("agent-42", duration_hours=24)
        engine.record_observation("agent-42", "denial_rate", 0.05)
        profile = engine.complete_learning("agent-42")
        result = engine.check_against_baseline("agent-42", "denial_rate", 0.95)
    """

    def __init__(self, config: BaselineConfig | None = None) -> None:
        self._config: BaselineConfig = config or BaselineConfig()
        # Profiles keyed by agent_id
        self._profiles: dict[str, BaselineProfile] = {}
        # Per-agent running stats: agent_id -> {metric_name -> _RunningStats}
        self._accumulators: dict[str, dict[str, _RunningStats]] = {}
        # Per-agent locks
        self._locks: dict[str, threading.Lock] = {}
        # Global lock protects _profiles, _accumulators, and _locks dicts
        self._global_lock: threading.Lock = threading.Lock()

    @property
    def config(self) -> BaselineConfig:
        """The static ``BaselineConfig`` for this engine."""
        return self._config

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def start_learning(self, agent_id: str, duration_hours: int) -> BaselineProfile:
        """Open a new learning window for *agent_id*.

        If a profile already exists for *agent_id*, it is replaced and all
        accumulated observations are discarded.

        Args:
            agent_id: Identifier of the agent to profile.
            duration_hours: Informational length of the learning window in
                hours.  Stored in the profile for operator reference; the
                engine does not automatically close the window.

        Returns:
            A new ``BaselineProfile`` with ``is_active=True``.
        """
        if duration_hours <= 0:
            raise ValueError(f"duration_hours must be positive, got {duration_hours!r}")

        now = datetime.now(timezone.utc)
        profile = BaselineProfile(
            agent_id=agent_id,
            learning_period_start=now,
            # Store the planned end time for operator reference
            learning_period_end=now + timedelta(hours=duration_hours),
            is_active=True,
        )

        with self._global_lock:
            self._profiles[agent_id] = profile
            self._accumulators[agent_id] = {}
            self._locks[agent_id] = threading.Lock()

        logger.info(
            "BaselineEngine.start_learning: agent=%r duration_hours=%d started_at=%s",
            agent_id,
            duration_hours,
            now.isoformat(),
        )
        return profile

    def record_observation(
        self, agent_id: str, metric_name: str, value: float
    ) -> None:
        """Record a single metric observation during the learning period.

        Observations are accepted only while ``is_active`` is ``True``.
        Once ``complete_learning`` has been called, this method raises
        ``RuntimeError`` for that agent.

        Args:
            agent_id: Identifier of the agent.
            metric_name: Canonical name of the metric being observed.
            value: Numeric value of the observation.

        Raises:
            KeyError: If no learning period has been started for *agent_id*.
            RuntimeError: If the learning period for *agent_id* has already
                been completed.
        """
        with self._global_lock:
            if agent_id not in self._profiles:
                raise KeyError(
                    f"No learning period started for agent {agent_id!r}. "
                    "Call start_learning() first."
                )
            profile = self._profiles[agent_id]
            agent_lock = self._locks[agent_id]

        if not profile.is_active:
            raise RuntimeError(
                f"Learning period for agent {agent_id!r} has already been completed. "
                "The baseline is frozen."
            )

        with agent_lock:
            accumulator = self._accumulators[agent_id]
            current = accumulator.get(metric_name, _EMPTY_STATS)
            accumulator[metric_name] = _update_running_stats(current, value)

        logger.debug(
            "record_observation: agent=%r metric=%r value=%f count=%d",
            agent_id,
            metric_name,
            value,
            self._accumulators[agent_id][metric_name].count,
        )

    def complete_learning(self, agent_id: str) -> BaselineProfile:
        """Finalise the learning period and freeze the baseline.

        Computes ``MetricBaseline`` entries from the accumulated observations
        and marks the profile as inactive.  After this call, the baseline is
        permanently frozen.

        Args:
            agent_id: Identifier of the agent.

        Returns:
            The finalised ``BaselineProfile`` with populated ``metric_baselines``
            and ``is_active=False``.

        Raises:
            KeyError: If no learning period was started for *agent_id*.
            RuntimeError: If the learning period was already completed.
        """
        with self._global_lock:
            if agent_id not in self._profiles:
                raise KeyError(f"No learning period started for agent {agent_id!r}.")
            profile = self._profiles[agent_id]
            agent_lock = self._locks[agent_id]

        if not profile.is_active:
            raise RuntimeError(
                f"Learning period for agent {agent_id!r} is already completed."
            )

        with agent_lock:
            accumulator = self._accumulators[agent_id]
            metric_baselines: dict[str, MetricBaseline] = {}

            for metric_name, stats in accumulator.items():
                if stats.count < self._config.min_samples:
                    logger.warning(
                        "complete_learning: agent=%r metric=%r has only %d samples "
                        "(min_samples=%d) — baseline may be unreliable.",
                        agent_id,
                        metric_name,
                        stats.count,
                        self._config.min_samples,
                    )

                metric_baselines[metric_name] = MetricBaseline(
                    metric_name=metric_name,
                    mean=stats.mean,
                    std_dev=_sample_std_dev(stats),
                    min_observed=stats.minimum if math.isfinite(stats.minimum) else 0.0,
                    max_observed=stats.maximum if math.isfinite(stats.maximum) else 0.0,
                    sample_count=stats.count,
                )

        completed_at = datetime.now(timezone.utc)
        finalised_profile = BaselineProfile(
            agent_id=agent_id,
            metric_baselines=metric_baselines,
            learning_period_start=profile.learning_period_start,
            learning_period_end=completed_at,
            is_active=False,
        )

        with self._global_lock:
            self._profiles[agent_id] = finalised_profile

        logger.info(
            "BaselineEngine.complete_learning: agent=%r metrics=%d completed_at=%s",
            agent_id,
            len(metric_baselines),
            completed_at.isoformat(),
        )
        return finalised_profile

    def check_against_baseline(
        self, agent_id: str, metric_name: str, value: float
    ) -> BaselineCheckResult:
        """Check whether *value* falls within the frozen baseline for *metric_name*.

        Uses the simple Z-score formula: ``z = |value - mean| / std_dev``.
        When ``std_dev`` is zero and the value equals the mean, Z-score is
        defined as 0.0 (within baseline).  When ``std_dev`` is zero and the
        value differs from the mean, Z-score is ``float('inf')``.

        Args:
            agent_id: Identifier of the agent.
            metric_name: Name of the metric to check.
            value: The observed value to test.

        Returns:
            A ``BaselineCheckResult`` with the Z-score and verdict.

        Raises:
            KeyError: If no profile exists for *agent_id*, or the metric was
                never recorded during learning.
            RuntimeError: If the learning period is still active (not yet
                completed).
        """
        with self._global_lock:
            if agent_id not in self._profiles:
                raise KeyError(f"No baseline profile found for agent {agent_id!r}.")
            profile = self._profiles[agent_id]

        if profile.is_active:
            raise RuntimeError(
                f"Baseline for agent {agent_id!r} is still in the learning period. "
                "Call complete_learning() first."
            )

        if metric_name not in profile.metric_baselines:
            raise KeyError(
                f"Metric {metric_name!r} was not recorded during the learning period "
                f"for agent {agent_id!r}."
            )

        baseline = profile.metric_baselines[metric_name]
        std_dev = baseline.std_dev
        mean = baseline.mean

        if std_dev == 0.0:
            z_score = 0.0 if value == mean else float("inf")
        else:
            z_score = abs(value - mean) / std_dev

        within = z_score <= self._config.z_score_threshold

        logger.debug(
            "check_against_baseline: agent=%r metric=%r value=%f z_score=%f within=%s",
            agent_id,
            metric_name,
            value,
            z_score,
            within,
        )

        return BaselineCheckResult(
            within_baseline=within,
            z_score=z_score,
            metric_name=metric_name,
            observed_value=value,
            baseline_mean=mean,
            baseline_std_dev=std_dev,
        )

    def get_profile(self, agent_id: str) -> BaselineProfile | None:
        """Return the current ``BaselineProfile`` for *agent_id*, or ``None``.

        Args:
            agent_id: Identifier of the agent.

        Returns:
            The ``BaselineProfile`` if it exists, otherwise ``None``.
        """
        with self._global_lock:
            return self._profiles.get(agent_id)

    def list_agents(self) -> list[str]:
        """Return the sorted list of agent IDs that have profiles."""
        with self._global_lock:
            return sorted(self._profiles.keys())
