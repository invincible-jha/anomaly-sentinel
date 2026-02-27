# anomaly-sentinel

[![Governance Score](https://img.shields.io/badge/governance-self--assessed-blue)](https://github.com/aumos-ai/anomaly-sentinel)

Statistical anomaly detection over agent governance audit trails.

Part of the [AumOS](https://github.com/aumos-ai) open-source suite — Project 4.3, Phase 4.

---

## Why Does This Exist?

Every AI agent produces a stream of audit records: tool calls made, actions allowed or denied, budget consumed, timestamps. Individually, each record looks normal. The problem emerges in the pattern.

A bank does not catch fraud by looking at a single transaction. It catches fraud by watching the rhythm — an account that normally has five transactions a day suddenly running fifty, a charge that lands three seconds after an overseas login. The signal is in the deviation from the baseline, not the value of any single data point.

Agent governance has the same problem. An agent that calls a high-privilege tool once is probably fine. An agent that calls it forty times in ten minutes, with a steadily rising denial rate, is exhibiting a pattern that warrants human review. Without a tool to surface that pattern automatically, the signal drowns in noise before any human sees it.

**Without anomaly-sentinel**, governance teams must either manually trawl audit logs — which scales to roughly zero — or wait for a full breach to surface before anyone notices the warning signs. At meaningful agent scale (hundreds of agents, millions of audit records per day), neither option works.

anomaly-sentinel automates the signal extraction. It ingests batches of audit records, derives a numeric feature vector from each batch, and applies standard statistical detectors to identify batches that deviate from the norm. Findings are returned as structured `Anomaly` objects for human review.

> Like a fraud detection system at a bank — it monitors the rhythm of transactions and flags the unusual ones for a human investigator.

**What it explicitly does NOT do:** anomaly-sentinel never modifies trust levels, never takes remediation actions, and never runs proprietary AumOS algorithms. It surfaces findings for humans. Humans decide what to do next.

---

## Who Is This For?

| Audience | Use Case |
|---|---|
| **Developer** | Embed governance anomaly detection in an agent platform or audit pipeline |
| **Enterprise** | Early-warning system for governance failures across a large agent fleet |
| **Security Teams** | Detect trust escalation attempts, budget abuse, and consent violations before they become incidents |

---

## Quick Start

### Prerequisites

- Python 3.10+

### Install

```bash
pip install anomaly-sentinel
```

With development dependencies:

```bash
pip install "anomaly-sentinel[dev]"
```

### Minimal Working Example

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
    # ... more records (a real batch would have dozens to thousands)
]

sentinel = AnomalySentinel()
result = sentinel.analyze(records)

print(f"Records analysed: {result.record_count}")
print(f"Anomalies found:  {len(result.anomalies)}")
for anomaly in result.anomalies:
    print(f"  [{anomaly.severity}] {anomaly.feature_name}: {anomaly.description}")
```

**Expected output (clean batch):**

```
Records analysed: 1
Anomalies found:  0
```

**Expected output (suspicious batch):**

```
Records analysed: 847
Anomalies found:  2
  [high] action_frequency: Z-score 4.21 exceeds threshold 3.0
  [medium] denial_rate: IQR fence exceeded (value=0.73, upper=0.41)
```

### What Just Happened?

`AnomalySentinel.analyze()` did three things: it extracted a numeric feature vector from the batch (action frequency, denial rate, budget usage rate, inter-event variance), ran each configured detector over that vector, and returned a structured `AnalysisResult`. No external calls, no state mutation, no side effects unless you configure an alerter. The result is a plain data object your code can inspect and route however makes sense for your platform.

---

## Architecture Overview

```mermaid
graph TD
    A[AuditRecord batch] --> B[FeatureExtractor]
    B --> C[FeatureSet]
    C --> D[ZScoreDetector]
    C --> E[IQRDetector]
    C --> F[IsolationForestDetector]
    D --> G[list of Anomaly]
    E --> G
    F --> G
    G --> H[AnalysisResult]
    G --> I{Alerter configured?}
    I -->|yes| J[WebhookAlerter / LogAlerter]
    I -->|no| K[return to caller]
    H --> K
```

anomaly-sentinel sits downstream of your audit log pipeline and upstream of your alert routing or human review queue. It does not sit in the critical path of agent execution — analysis is batch, not real-time.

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

## Related Projects

| Project | Relationship |
|---|---|
| [aumos-core](https://github.com/aumos-ai/aumos-core) | Provides the `AuditRecord` schema and trust primitives that anomaly-sentinel consumes |
| [compliance-mapper](https://github.com/aumos-ai/compliance-mapper) | Takes governance configs and audit logs to produce regulatory evidence packages |
| [context-firewall](https://github.com/aumos-ai/context-firewall) | Prevents data leakage between domains — a complementary runtime protection layer |
| [mcp-server-trust-gate](https://github.com/aumos-ai/mcp-server-trust-gate) | The enforcement layer that generates the audit records anomaly-sentinel analyzes |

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
