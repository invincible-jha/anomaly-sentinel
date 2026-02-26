# Detectors

anomaly-sentinel ships three built-in detectors.  All implement the
``AnomalyDetector`` abstract base class and expose a single ``detect`` method.

---

## ZScoreDetector

```python
from anomaly_sentinel import ZScoreDetector
detector = ZScoreDetector(threshold=3.0)
```

**Algorithm:** Standard Z-score outlier detection.

For each feature in the ``FeatureSet``, the detector computes the population
mean (μ) and standard deviation (σ) across all agents in the batch, then
flags the agent if its value satisfies:

```
|value − μ| / σ  >  threshold
```

**Parameters:**

| Parameter | Type | Default | Description |
|---|---|---|---|
| `threshold` | `float` | `3.0` | Absolute Z-score above which a value is flagged. Must be positive. |

**Population requirement:** At least 2 agents.  Returns an empty list for
smaller populations.

**Severity mapping:**

| Z-score | Severity |
|---|---|
| `>= threshold * 2` | `HIGH` |
| `>= threshold * 1.5` | `MEDIUM` |
| `> threshold` | `LOW` |

---

## IQRDetector

```python
from anomaly_sentinel import IQRDetector
detector = IQRDetector(factor=1.5)
```

**Algorithm:** Tukey IQR fence method.

For each feature, the detector computes Q1 and Q3 from the cross-agent
distribution and flags values outside:

```
lower fence = Q1 − factor × IQR
upper fence = Q3 + factor × IQR
```

where `IQR = Q3 − Q1`.

**Parameters:**

| Parameter | Type | Default | Description |
|---|---|---|---|
| `factor` | `float` | `1.5` | Fence multiplier applied to IQR. Must be positive. |

**Population requirement:** At least 4 agents.  Returns an empty list for
smaller populations.

**Severity mapping:**

Normalised distance = `(distance from fence) / IQR`

| Normalised distance | Severity |
|---|---|
| `>= 3.0` | `HIGH` |
| `>= 1.5` | `MEDIUM` |
| `>= 0` | `LOW` |

---

## IsolationForestDetector

```python
from anomaly_sentinel import IsolationForestDetector
detector = IsolationForestDetector(contamination="auto", random_state=0)
```

**Algorithm:** scikit-learn ``IsolationForest``.

Unlike Z-score and IQR, which evaluate features independently, Isolation
Forest scores agents based on the **joint distribution** of all four features.
An agent is flagged if ``IsolationForest.predict`` returns ``-1``.

**Parameters:**

| Parameter | Type | Default | Description |
|---|---|---|---|
| `contamination` | `float \| str` | `"auto"` | Expected proportion of outliers. Passed to `IsolationForest`. |
| `random_state` | `int` | `0` | Random seed for reproducibility. |
| `n_estimators` | `int` | `100` | Number of base estimators in the ensemble. |

**Output:** At most one ``Anomaly`` per agent per batch (multivariate score,
not per-feature).

**Severity mapping:**

| Isolation Forest score | Severity |
|---|---|
| `< -0.30` | `HIGH` |
| `< -0.15` | `MEDIUM` |
| `>= -0.15` | `LOW` |

---

## Custom Detectors

Implement the ``AnomalyDetector`` ABC:

```python
from anomaly_sentinel.detectors import AnomalyDetector
from anomaly_sentinel.features.types import FeatureSet
from anomaly_sentinel.types import Anomaly, Severity

class ThresholdDetector(AnomalyDetector):
    def __init__(self, max_budget_usage_rate: float = 0.90) -> None:
        self._max = max_budget_usage_rate

    def detect(self, features: FeatureSet) -> list[Anomaly]:
        if features.budget_usage_rate <= self._max:
            return []
        return [
            Anomaly(
                agent_id=features.agent_id,
                detector=self.name,
                feature_name="budget_usage_rate",
                observed_value=features.budget_usage_rate,
                expected_range=(0.0, self._max),
                severity=Severity.HIGH,
                description=f"budget_usage_rate {features.budget_usage_rate:.2%} exceeds limit",
            )
        ]
```

Register it with ``AnomalySentinel``:

```python
from anomaly_sentinel import AnomalySentinel
sentinel = AnomalySentinel(detectors=[ThresholdDetector()])
```

---

## Population Loading

``ZScoreDetector``, ``IQRDetector``, and ``IsolationForestDetector`` implement
an optional ``load_population(feature_sets)`` method.  ``AnomalySentinel``
calls this automatically before iterating per-agent, so detectors have the
full cross-agent distribution available when scoring each agent.

Custom detectors may optionally implement ``load_population`` using the same
signature:

```python
def load_population(self, all_feature_sets: list[FeatureSet]) -> None:
    ...
```

Copyright (c) 2026 MuVeraAI Corporation
