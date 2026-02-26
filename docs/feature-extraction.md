# Feature Extraction

``FeatureExtractor`` converts a sequence of ``AuditRecord`` objects for a
single agent into a ``FeatureSet`` — a fixed-size numeric vector that
detectors operate on.

---

## Extracted Features

| Feature | Type | Description |
|---|---|---|
| `action_frequency` | `float >= 0` | Actions per second over the batch time window |
| `denial_rate` | `float [0, 1]` | Fraction of actions that were denied |
| `budget_usage_rate` | `float >= 0` | Mean `budget_used / budget_limit` across records with a non-zero limit |
| `time_distribution_variance` | `float >= 0` | Variance of inter-event gap lengths in seconds |

---

## Feature Definitions

### action_frequency

```
action_frequency = len(records) / (last_timestamp - first_timestamp).total_seconds()
```

Edge cases:
- Single record: returns `1.0` (one action in an indeterminate window).
- All records share the same timestamp: returns `float(len(records))` to represent a burst.

### denial_rate

```
denial_rate = count(record.allowed == False) / len(records)
```

Ranges from `0.0` (all allowed) to `1.0` (all denied).

### budget_usage_rate

```
budget_usage_rate = mean(record.budget_used / record.budget_limit
                        for record in records
                        if record.budget_limit > 0)
```

Records with `budget_limit == 0` are excluded from the average.
Returns `0.0` if all records have a zero limit.

### time_distribution_variance

```
gaps = [records[i].timestamp - records[i-1].timestamp for i in range(1, len(records))]
time_distribution_variance = variance(gaps_in_seconds)
```

Records are sorted by timestamp before gap computation.
Returns `0.0` when fewer than 2 records are present.
Uses `statistics.variance` (sample variance, ddof=1).

---

## Usage

```python
from anomaly_sentinel.features import FeatureExtractor
from anomaly_sentinel.types import AuditRecord

extractor = FeatureExtractor()
feature_set = extractor.extract("agent-42", records)

print(feature_set.action_frequency)
print(feature_set.denial_rate)

for feature in feature_set.features:
    print(f"{feature.name}: {feature.value}")
```

``feature_set.features`` returns a stable-ordered ``list[NumericFeature]``:

```
[action_frequency, denial_rate, budget_usage_rate, time_distribution_variance]
```

This ordering is used by matrix-based detectors (``ZScoreDetector``,
``IQRDetector``, ``IsolationForestDetector``) to align feature columns
across agents.

---

## Extending Feature Extraction

``FeatureExtractor`` is a plain class.  To add custom features, subclass it
and override ``extract``, then return a ``FeatureSet`` subclass or derive a
new type.  Custom features are not consumed by the built-in detectors, but are
available to custom detector implementations.

---

Copyright (c) 2026 MuVeraAI Corporation
