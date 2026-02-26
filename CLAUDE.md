# CLAUDE.md — anomaly-sentinel

## Project Role

anomaly-sentinel is Project 4.3 in Phase 4 of the AumOS OSS suite.
It provides statistical anomaly detection over agent governance audit trails.
This is a security tool — it surfaces suspicious patterns in audit records
so that human operators can investigate and take action.

---

## Core Constraints (see FIRE_LINE.md for full details)

- Detection only — no automatic trust changes, no remediation.
- Batch analysis only — no real-time streaming.
- Standard algorithms only: Z-score, IQR, Isolation Forest.
- No Paper 17 algorithms (16 theorems, 9 algorithms are proprietary).
- No privacy-preserving baselines from the AumOS research paper.
- No trust level integration.

---

## Forbidden Identifiers

The following identifiers MUST NEVER appear in any source file:

```
progressLevel        promoteLevel         computeTrustScore    behavioralScore
adaptiveBudget       optimizeBudget       predictSpending
detectAnomaly        generateCounterfactual
PersonalWorldModel   MissionAlignment     SocialTrust
CognitiveLoop        AttentionFilter      GOVERNANCE_PIPELINE
```

CRITICAL: `detectAnomaly` is forbidden. Use `analyze`, `find_anomalies`,
`run_detection`, or similar alternatives.

---

## File Header Rule

Every Python source file must start with:

```python
# SPDX-License-Identifier: BSL-1.1
# Copyright (c) 2026 MuVeraAI Corporation
```

---

## Python Rules

- Python 3.10+.
- Type hints on every function signature.
- Pydantic v2 models for all structured data.
- `ruff` linting, zero warnings.
- `mypy --strict`, zero errors.
- Named exports via `__all__` in `__init__.py`.

---

## Architecture

```
AnomalySentinel          — main orchestrator; accepts detectors + alerter
  FeatureExtractor       — derives FeatureSet from list[AuditRecord]
  AnomalyDetector (ABC)  — interface implemented by all detectors
    ZScoreDetector       — mean ± N*std, flags outside range
    IQRDetector          — Q1/Q3 fence, flags outside range
    IsolationForestDetector — sklearn wrapper, flags negative scores
  Alerter (ABC)          — interface implemented by all alerters
    WebhookAlerter       — HTTP POST to caller-configured URL
    LogAlerter           — Python logging module output
```

Data flow:

```
list[AuditRecord]
  -> FeatureExtractor.extract()  -> FeatureSet
  -> AnomalyDetector.detect()   -> list[Anomaly]   (for each detector)
  -> Alerter.send()              -> side effect      (for each anomaly)
  -> AnalysisResult              -> returned to caller
```

---

## Build Commands

```bash
pip install -e ".[dev]"
ruff check src/
mypy src/
bash scripts/fire-line-audit.sh
```

---

## Session Commands

- `/session-start` — recover context at the beginning of a session.
- `/session-end` — persist context at the end of a session.

---

Copyright (c) 2026 MuVeraAI Corporation
