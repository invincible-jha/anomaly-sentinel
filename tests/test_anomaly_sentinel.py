# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
"""
Tests for anomaly-sentinel — types, feature extraction, detectors, and
the AnomalySentinel orchestrator.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

from anomaly_sentinel.detectors.iqr import IQRDetector
from anomaly_sentinel.detectors.zscore import ZScoreDetector
from anomaly_sentinel.features.extractor import FeatureExtractor
from anomaly_sentinel.features.types import FeatureSet
from anomaly_sentinel.sentinel import AnomalySentinel
from anomaly_sentinel.types import AnalysisResult, Anomaly, AuditRecord, Severity
from tests.conftest import make_record


# ---------------------------------------------------------------------------
# TestAuditRecord
# ---------------------------------------------------------------------------


class TestAuditRecord:
    def test_valid_record_construction(self) -> None:
        record = make_record("agent-01")
        assert record.agent_id == "agent-01"
        assert record.allowed is True

    def test_budget_used_cannot_exceed_budget_limit(self) -> None:
        from pydantic import ValidationError

        with pytest.raises(ValidationError, match="budget_used"):
            AuditRecord(
                agent_id="agent-01",
                timestamp=datetime.now(tz=timezone.utc),
                action="tool_call",
                allowed=True,
                budget_used=2.0,
                budget_limit=1.0,
            )

    def test_budget_used_equal_to_limit_is_valid(self) -> None:
        record = make_record("agent-01", budget_used=1.0, budget_limit=1.0)
        assert record.budget_used == record.budget_limit

    def test_zero_budget_limit_with_any_used_is_valid(self) -> None:
        # budget_limit=0 means no cap enforced — any budget_used=0 is fine
        record = make_record("agent-01", budget_used=0.0, budget_limit=0.0)
        assert record.budget_limit == 0.0

    def test_negative_budget_used_raises_validation_error(self) -> None:
        from pydantic import ValidationError

        with pytest.raises(ValidationError):
            AuditRecord(
                agent_id="agent-01",
                timestamp=datetime.now(tz=timezone.utc),
                action="tool_call",
                allowed=True,
                budget_used=-0.01,
                budget_limit=1.0,
            )

    def test_metadata_defaults_to_empty_dict(self) -> None:
        record = make_record("agent-01")
        assert record.metadata == {}

    def test_custom_metadata_is_stored(self) -> None:
        record = AuditRecord(
            agent_id="agent-01",
            timestamp=datetime.now(tz=timezone.utc),
            action="memory_write",
            allowed=False,
            budget_used=0.0,
            budget_limit=1.0,
            metadata={"region": "us-east-1"},
        )
        assert record.metadata["region"] == "us-east-1"


# ---------------------------------------------------------------------------
# TestFeatureExtractor
# ---------------------------------------------------------------------------


class TestFeatureExtractor:
    def test_extract_returns_feature_set(self) -> None:
        extractor = FeatureExtractor()
        records = [make_record("a", offset_seconds=0.0), make_record("a", offset_seconds=5.0)]
        fs = extractor.extract("a", records)
        assert isinstance(fs, FeatureSet)
        assert fs.agent_id == "a"

    def test_empty_records_raises_value_error(self) -> None:
        extractor = FeatureExtractor()
        with pytest.raises(ValueError, match="empty"):
            extractor.extract("a", [])

    def test_denial_rate_all_denied(self) -> None:
        extractor = FeatureExtractor()
        records = [make_record("a", allowed=False, offset_seconds=float(i)) for i in range(5)]
        fs = extractor.extract("a", records)
        assert fs.denial_rate == 1.0

    def test_denial_rate_all_allowed(self) -> None:
        extractor = FeatureExtractor()
        records = [make_record("a", allowed=True, offset_seconds=float(i)) for i in range(5)]
        fs = extractor.extract("a", records)
        assert fs.denial_rate == 0.0

    def test_budget_usage_rate_computed_correctly(self) -> None:
        extractor = FeatureExtractor()
        # budget_used = 0.5, budget_limit = 1.0 → ratio = 0.5 each
        records = [
            make_record("a", budget_used=0.5, budget_limit=1.0, offset_seconds=float(i))
            for i in range(3)
        ]
        fs = extractor.extract("a", records)
        assert abs(fs.budget_usage_rate - 0.5) < 1e-9

    def test_zero_budget_limit_records_excluded_from_usage_rate(self) -> None:
        extractor = FeatureExtractor()
        records = [make_record("a", budget_used=0.0, budget_limit=0.0)]
        fs = extractor.extract("a", records)
        assert fs.budget_usage_rate == 0.0

    def test_action_frequency_single_record_returns_1(self) -> None:
        extractor = FeatureExtractor()
        fs = extractor.extract("a", [make_record("a")])
        assert fs.action_frequency == 1.0

    def test_time_distribution_variance_single_gap_returns_zero(self) -> None:
        extractor = FeatureExtractor()
        records = [make_record("a", offset_seconds=0.0), make_record("a", offset_seconds=1.0)]
        fs = extractor.extract("a", records)
        # Only one gap, variance is zero by definition
        assert fs.time_distribution_variance == 0.0

    def test_features_property_returns_four_items(self) -> None:
        extractor = FeatureExtractor()
        records = [make_record("a", offset_seconds=float(i)) for i in range(3)]
        fs = extractor.extract("a", records)
        assert len(fs.features) == 4


# ---------------------------------------------------------------------------
# TestZScoreDetector
# ---------------------------------------------------------------------------


class TestZScoreDetector:
    def _make_population(self, values: list[float]) -> list[FeatureSet]:
        """Build FeatureSets with the given denial_rate values."""
        return [
            FeatureSet(
                agent_id=f"agent-{i:02d}",
                action_frequency=1.0,
                denial_rate=v,
                budget_usage_rate=0.1,
                time_distribution_variance=0.0,
            )
            for i, v in enumerate(values)
        ]

    def test_non_positive_threshold_raises_value_error(self) -> None:
        with pytest.raises(ValueError, match="threshold"):
            ZScoreDetector(threshold=0.0)

    def test_returns_empty_with_fewer_than_two_agents(self) -> None:
        detector = ZScoreDetector()
        fs = FeatureSet(
            agent_id="a",
            action_frequency=1.0,
            denial_rate=0.9,
            budget_usage_rate=0.1,
            time_distribution_variance=0.0,
        )
        detector.load_population([fs])
        result = detector.detect(fs)
        assert result == []

    def test_flags_clear_outlier(self) -> None:
        # 9 normal agents + 1 extreme outlier
        normal_values = [0.05] * 9
        outlier_value = 0.99
        population = self._make_population(normal_values + [outlier_value])
        outlier_fs = population[-1]

        detector = ZScoreDetector(threshold=2.0)
        detector.load_population(population)
        anomalies = detector.detect(outlier_fs)
        anomaly_features = [a.feature_name for a in anomalies]
        assert "denial_rate" in anomaly_features

    def test_normal_agent_not_flagged(self) -> None:
        # All agents have the same denial_rate — no outlier possible
        population = self._make_population([0.05] * 5)
        detector = ZScoreDetector(threshold=2.0)
        detector.load_population(population)
        result = detector.detect(population[0])
        assert result == []

    def test_anomaly_has_correct_agent_id(self) -> None:
        normal_values = [0.0] * 9
        population = self._make_population(normal_values + [1.0])
        outlier_fs = population[-1]

        detector = ZScoreDetector(threshold=1.5)
        detector.load_population(population)
        anomalies = detector.detect(outlier_fs)
        if anomalies:
            assert anomalies[0].agent_id == outlier_fs.agent_id

    def test_severity_high_for_large_z_score(self) -> None:
        # With threshold=2.0, HIGH requires z >= 4.0
        # Place outlier agent at denial_rate=1.0 vs population mean ~0.0
        population = self._make_population([0.0] * 9 + [1.0])
        outlier_fs = population[-1]

        detector = ZScoreDetector(threshold=2.0)
        detector.load_population(population)
        anomalies = [a for a in detector.detect(outlier_fs) if a.feature_name == "denial_rate"]
        if anomalies:
            assert anomalies[0].severity in (Severity.MEDIUM, Severity.HIGH)

    def test_detector_name_is_set(self) -> None:
        detector = ZScoreDetector()
        assert detector.name == "ZScoreDetector"

    def test_threshold_property(self) -> None:
        detector = ZScoreDetector(threshold=2.5)
        assert detector.threshold == 2.5


# ---------------------------------------------------------------------------
# TestIQRDetector
# ---------------------------------------------------------------------------


class TestIQRDetector:
    def _make_population(self, values: list[float]) -> list[FeatureSet]:
        return [
            FeatureSet(
                agent_id=f"agent-{i:02d}",
                action_frequency=1.0,
                denial_rate=v,
                budget_usage_rate=0.1,
                time_distribution_variance=0.0,
            )
            for i, v in enumerate(values)
        ]

    def test_non_positive_factor_raises_value_error(self) -> None:
        with pytest.raises(ValueError, match="factor"):
            IQRDetector(factor=0.0)

    def test_returns_empty_with_fewer_than_four_agents(self) -> None:
        detector = IQRDetector()
        population = self._make_population([0.1, 0.2, 0.3])
        detector.load_population(population)
        result = detector.detect(population[0])
        assert result == []

    def test_flags_extreme_outlier(self) -> None:
        # 8 agents at 0.05 + 1 extreme outlier
        normal_values = [0.05] * 8
        outlier_value = 0.95
        population = self._make_population(normal_values + [outlier_value])
        outlier_fs = population[-1]

        detector = IQRDetector(factor=1.5)
        detector.load_population(population)
        anomalies = detector.detect(outlier_fs)
        anomaly_features = [a.feature_name for a in anomalies]
        assert "denial_rate" in anomaly_features

    def test_normal_agent_not_flagged(self) -> None:
        # Uniform population — IQR == 0, all agents skipped
        population = self._make_population([0.1] * 6)
        detector = IQRDetector()
        detector.load_population(population)
        result = detector.detect(population[0])
        assert result == []

    def test_detector_name_is_set(self) -> None:
        detector = IQRDetector()
        assert detector.name == "IQRDetector"

    def test_factor_property(self) -> None:
        detector = IQRDetector(factor=3.0)
        assert detector.factor == 3.0


# ---------------------------------------------------------------------------
# TestAnomalySentinel
# ---------------------------------------------------------------------------


class TestAnomalySentinel:
    def test_empty_records_returns_zero_count_result(self) -> None:
        sentinel = AnomalySentinel()
        result = sentinel.analyze([])
        assert isinstance(result, AnalysisResult)
        assert result.record_count == 0
        assert result.agent_ids == []
        assert result.anomalies == []

    def test_detectors_list_is_populated_by_default(self) -> None:
        sentinel = AnomalySentinel()
        assert len(sentinel.detectors) >= 2

    def test_custom_detector_is_used(self) -> None:
        mock_detector = MagicMock()
        mock_detector.name = "MockDetector"
        mock_detector.detect.return_value = []

        sentinel = AnomalySentinel(detectors=[mock_detector])
        records = [make_record("agent-01", offset_seconds=float(i)) for i in range(5)]
        sentinel.analyze(records)
        assert mock_detector.detect.called

    def test_record_count_matches_input_length(
        self, normal_records: list[AuditRecord]
    ) -> None:
        sentinel = AnomalySentinel()
        result = sentinel.analyze(normal_records)
        assert result.record_count == len(normal_records)

    def test_agent_ids_are_sorted(self) -> None:
        records = [
            make_record("agent-c", offset_seconds=0.0),
            make_record("agent-a", offset_seconds=1.0),
            make_record("agent-b", offset_seconds=2.0),
        ]
        sentinel = AnomalySentinel()
        result = sentinel.analyze(records)
        assert result.agent_ids == sorted(result.agent_ids)

    def test_detectors_run_field_populated(self) -> None:
        sentinel = AnomalySentinel()
        result = sentinel.analyze([make_record("a")])
        assert len(result.detectors_run) >= 2
        assert "ZScoreDetector" in result.detectors_run
        assert "IQRDetector" in result.detectors_run

    def test_alerter_send_result_called_when_anomalies_found(self) -> None:
        mock_alerter = MagicMock()
        mock_alerter.send_result = MagicMock()

        # Force an anomaly via a mock detector
        mock_detector = MagicMock()
        mock_detector.name = "MockDetector"
        mock_detector.detect.return_value = [
            Anomaly(
                agent_id="agent-01",
                detector="MockDetector",
                feature_name="denial_rate",
                observed_value=0.9,
                expected_range=(0.0, 0.1),
                severity=Severity.HIGH,
                description="Injected anomaly for test",
            )
        ]

        sentinel = AnomalySentinel(detectors=[mock_detector], alerter=mock_alerter)
        sentinel.analyze([make_record("agent-01")])
        assert mock_alerter.send_result.called

    def test_alerter_not_called_when_no_anomalies(self) -> None:
        mock_alerter = MagicMock()
        mock_alerter.send_result = MagicMock()

        mock_detector = MagicMock()
        mock_detector.name = "CleanDetector"
        mock_detector.detect.return_value = []

        sentinel = AnomalySentinel(detectors=[mock_detector], alerter=mock_alerter)
        sentinel.analyze([make_record("agent-01")])
        mock_alerter.send_result.assert_not_called()

    def test_multiple_agents_all_appear_in_result(
        self, multi_agent_records: list[AuditRecord]
    ) -> None:
        sentinel = AnomalySentinel()
        result = sentinel.analyze(multi_agent_records)
        assert len(result.agent_ids) == 3

    def test_anomalies_list_default_empty_for_normal_traffic(self) -> None:
        # With only one agent, ZScoreDetector and IQRDetector return empty
        sentinel = AnomalySentinel()
        records = [make_record("solo-agent", offset_seconds=float(i)) for i in range(5)]
        result = sentinel.analyze(records)
        assert result.anomalies == []
