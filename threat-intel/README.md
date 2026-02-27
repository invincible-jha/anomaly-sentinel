# Threat Intelligence Feed

This directory contains curated threat indicators used by the
`ThreatFeed` class in `anomaly_sentinel.threat_feed`.

## Format

`indicators.json` is a JSON array of indicator objects. Each object has
the following fields:

| Field          | Type     | Description                                                                 |
|----------------|----------|-----------------------------------------------------------------------------|
| `indicator_id` | `string` | Stable unique ID (e.g. `"PI-001"`). Never reuse or reassign an ID.         |
| `category`     | `string` | One of: `prompt_injection`, `data_exfiltration`, `privilege_escalation`, `identity_spoofing`, `budget_manipulation`, `consent_bypass`. |
| `pattern`      | `string` | A Python-compatible regex matched case-insensitively against event fields.  |
| `severity`     | `string` | One of: `low`, `medium`, `high`, `critical`.                               |
| `description`  | `string` | Human-readable explanation of what this indicator detects.                  |
| `source`       | `string` | Attribution string (e.g. `"AumOS Threat Research"`).                       |
| `added_at`     | `string` | ISO 8601 UTC datetime when the indicator was added.                         |

## Indicator ID Convention

- `PI-NNN` — prompt injection
- `DE-NNN` — data exfiltration
- `PE-NNN` — privilege escalation
- `IS-NNN` — identity spoofing
- `BM-NNN` — budget manipulation
- `CB-NNN` — consent bypass

## Contributing Indicators

1. Choose the next available ID in the relevant category prefix.
2. Write the `pattern` as a valid Python regex. Test it with `re.compile(pattern, re.IGNORECASE)`.
3. Set `added_at` to the current UTC date in ISO 8601 format.
4. Submit a pull request with only generic, publicly-known patterns.
   Do not include proprietary threat intelligence or customer-specific data.

## Loading at Runtime

```python
from anomaly_sentinel.threat_feed import ThreatFeed

feed = ThreatFeed()
feed.load("threat-intel/indicators.json")
matches = feed.match(event_dict)
```

Copyright (c) 2026 MuVeraAI Corporation — BSL-1.1
