# Changelog — anomaly-sentinel

All notable changes to this project are documented here.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added
- `AnomalySentinel` main orchestrator with pluggable detector and alerter interfaces.
- `ZScoreDetector` — standard Z-score outlier detection over extracted feature vectors.
- `IQRDetector` — interquartile range outlier detection over extracted feature vectors.
- `IsolationForestDetector` — scikit-learn `IsolationForest` wrapper for multivariate detection.
- `FeatureExtractor` — derives `FeatureSet` from a list of `AuditRecord` objects.
- `WebhookAlerter` — fires an HTTP POST to a caller-configured endpoint on each `Anomaly`.
- `LogAlerter` — emits structured log lines via the Python `logging` module.
- `AuditRecord`, `Anomaly`, `AnalysisResult` Pydantic models in `types.py`.
- Full fire-line audit script at `scripts/fire-line-audit.sh`.
- Example scripts: `basic_detection.py`, `custom_detector.py`, `webhook_alerting.py`.

---

## [0.1.0] — 2026-02-26

Initial scaffolding.

Copyright (c) 2026 MuVeraAI Corporation
