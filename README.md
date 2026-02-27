# anomaly-sentinel

[![Governance Score](https://img.shields.io/badge/governance-self--assessed-blue)](https://github.com/aumos-ai/anomaly-sentinel)

Statistical anomaly detection over agent governance audit trails.

Part of the [AumOS](https://github.com/aumos-ai) open-source suite — Project 4.3, Phase 4.

---

## Overview

anomaly-sentinel ingests batches of `AuditRecord` objects produced by agent
governance systems, extracts a numeric feature vector from each record, and
applies one or more statistical detectors to surface outliers. Findings are
returned as `Anomaly` objects and optionally forwarded to a configurable
alerting backend.

**What it does:**

- Extracts numeric features from audit records (action frequency, denial rate,
  budget usage rate, time distribution variance).
- Runs Z-score, IQR, and/or Isolation Forest detectors over the feature space.
- Returns a structured `AnalysisResult` for every batch.
- Optionally fires webhook or log alerts for each anomaly found.

**What it explicitly does NOT do:**

- Modify trust levels or agent permissions.
- Perform real-time or streaming analysis.
- Implement proprietary AumOS algorithms.
- Take any automatic remediation action.

See [FIRE_LINE.md](./FIRE_LINE.md) for the complete constraint specification.

---

## Installation

Requires Python 3.10+.

```bash
pip install anomaly-sentinel
```

With development dependencies:

```bash
pip install "anomaly-sentinel[dev]"
```

---

## Quick Start

```python
from anomaly_sentinel import AnomalySentinel
from anomaly_sentinel.types import AuditRecord
from datetime import datetime, timezone

records = [
    AuditRecord(
        agent_id="agent-42",
        timestamp=datetime.now(timezone.utc),
        action="tool_call",
        allowed=True,
        budget_used=0.10,
        budget_limit=1.00,
    ),
    # ... more records
]

sentinel = AnomalySentinel()
result = sentinel.analyze(records)

print(f"Records analysed: {result.record_count}")
print(f"Anomalies found:  {len(result.anomalies)}")
for anomaly in result.anomalies:
    print(f"  [{anomaly.severity}] {anomaly.feature_name}: {anomaly.description}")
```

---

## Detectors

| Detector | Algorithm | Default parameter |
|---|---|---|
| `ZScoreDetector` | Mean ± N standard deviations | `threshold=3.0` |
| `IQRDetector` | Q1 − f·IQR to Q3 + f·IQR fence | `factor=1.5` |
| `IsolationForestDetector` | scikit-learn `IsolationForest` | `contamination="auto"` |

See [docs/detectors.md](./docs/detectors.md) for full documentation.

---

## Alerting

| Alerter | Description |
|---|---|
| `WebhookAlerter` | HTTP POST to a caller-supplied URL |
| `LogAlerter` | Python `logging` module output |

See [docs/alerting.md](./docs/alerting.md) for full documentation.

---

## Feature Extraction

`FeatureExtractor` derives the following numeric features from a batch of
`AuditRecord` objects:

- `action_frequency` — number of actions per second over the batch window.
- `denial_rate` — fraction of actions that were denied.
- `budget_usage_rate` — average ratio of `budget_used / budget_limit`.
- `time_distribution_variance` — variance of inter-event intervals in seconds.

See [docs/feature-extraction.md](./docs/feature-extraction.md) for details.

---

## Examples

- [`examples/basic_detection.py`](./examples/basic_detection.py) — run all three detectors on a synthetic batch.
- [`examples/custom_detector.py`](./examples/custom_detector.py) — implement and register a custom detector.
- [`examples/webhook_alerting.py`](./examples/webhook_alerting.py) — configure webhook alerting.

---

## Development

```bash
pip install -e ".[dev]"
ruff check src/
mypy src/
bash scripts/fire-line-audit.sh
```

---

## License

Business Source License 1.1
See https://mariadb.com/bsl11/ for full text.
Copyright (c) 2026 MuVeraAI Corporation
