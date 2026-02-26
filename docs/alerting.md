# Alerting

Alerters receive anomaly findings from ``AnomalySentinel`` and deliver them
to an external system.  All alerters implement the ``Alerter`` abstract base
class and expose two methods:

- ``send(anomaly: Anomaly) -> None`` — deliver a single finding.
- ``send_result(result: AnalysisResult) -> None`` — deliver all findings in a
  batch result (default implementation iterates and calls ``send``).

---

## LogAlerter

```python
from anomaly_sentinel.alerting import LogAlerter
alerter = LogAlerter()
```

Emits a structured log line for each anomaly using the Python ``logging``
module.  No external dependencies.

**Parameters:**

| Parameter | Type | Default | Description |
|---|---|---|---|
| `logger_name` | `str` | `"anomaly_sentinel.alerts"` | Name of the Python logger to use. |
| `level` | `int` | `logging.WARNING` | Log level for anomaly messages. |

**Log format:**

```
WARNING anomaly_sentinel.alerts: anomaly agent=agent-42 detector=ZScoreDetector
  feature=denial_rate value=0.9200 severity=high: denial_rate value 0.9200 has z-score 4.71 (threshold=3.0)
```

**Log record extra fields** (available to custom log handlers):
- `agent_id`
- `detector`
- `feature_name`
- `observed_value`
- `severity`

**Usage:**

```python
import logging
from anomaly_sentinel import AnomalySentinel
from anomaly_sentinel.alerting import LogAlerter

logging.basicConfig(level=logging.WARNING)

sentinel = AnomalySentinel(alerter=LogAlerter(level=logging.ERROR))
result = sentinel.analyze(records)
```

---

## WebhookAlerter

```python
from anomaly_sentinel.alerting import WebhookAlerter
alerter = WebhookAlerter(
    url="https://hooks.example.com/anomaly-sentinel",
    headers={"Authorization": "Bearer <token>"},
)
```

Fires an HTTP POST request for each anomaly to a caller-configured URL.
Uses `httpx` for transport.

**Parameters:**

| Parameter | Type | Default | Description |
|---|---|---|---|
| `url` | `str` | required | Webhook endpoint URL. Caller-supplied — no default. |
| `headers` | `dict[str, str] \| None` | `None` | Optional HTTP headers. `Content-Type: application/json` is always set. |
| `timeout` | `float` | `10.0` | Request timeout in seconds. |
| `max_retries` | `int` | `2` | Number of retry attempts on connection error or 5xx response. |

**Request body:**

JSON-serialised ``Anomaly`` model (Pydantic ``.model_dump(mode="json")``):

```json
{
    "agent_id": "agent-42",
    "detector": "ZScoreDetector",
    "feature_name": "denial_rate",
    "observed_value": 0.92,
    "expected_range": [0.0, 0.15],
    "severity": "high",
    "description": "denial_rate value 0.9200 has z-score 4.71 (threshold=3.0)"
}
```

**Retry behaviour:**

- Retries on connection errors and HTTP 5xx responses.
- Does NOT retry on HTTP 4xx responses (client error — retrying will not help).
- After all retries are exhausted, logs an error and continues without raising.

**Failure policy:**

Webhook failures do not raise exceptions; they are logged as warnings (per
attempt) or errors (after exhausting retries).  This ensures a failing
webhook does not interrupt the caller's analysis flow.

---

## Custom Alerters

```python
from anomaly_sentinel.alerting import Alerter
from anomaly_sentinel.types import Anomaly

class SlackAlerter(Alerter):
    def __init__(self, channel: str) -> None:
        self._channel = channel

    def send(self, anomaly: Anomaly) -> None:
        message = (
            f":rotating_light: *Anomaly detected* in `{anomaly.agent_id}`\n"
            f"Detector: `{anomaly.detector}` | Feature: `{anomaly.feature_name}`\n"
            f"Severity: `{anomaly.severity.value}` | {anomaly.description}"
        )
        # ... post to Slack API
```

Register it:

```python
from anomaly_sentinel import AnomalySentinel
sentinel = AnomalySentinel(alerter=SlackAlerter(channel="#anomaly-alerts"))
```

---

Copyright (c) 2026 MuVeraAI Corporation
