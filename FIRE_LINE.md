# FIRE LINE — Hard Constraints for anomaly-sentinel

> The FIRE LINE defines absolute, non-negotiable boundaries for this project.
> Any contribution that crosses these lines will be rejected, regardless of intent.

---

## What This Project IS

- **Statistical anomaly detection** over agent governance audit trails.
- **Batch analysis only** — accepts a list of `AuditRecord` objects and returns `AnalysisResult`.
- **Standard algorithms only** — Z-score, IQR, and Isolation Forest from scikit-learn.
- **Detection and alerting** — findings are reported; no automatic remediation is taken.

---

## Hard Constraints (Never Cross These)

### 1. Standard Algorithms Only

Only the following detection strategies are permitted:

- Z-score (mean ± N standard deviations).
- Interquartile Range (IQR fence method).
- Isolation Forest (scikit-learn implementation).

Prohibited: Paper 17 algorithms (16 theorems, 9 algorithms), privacy-preserving
baselines from the AumOS research paper, or any other proprietary algorithm.

### 2. No Real-Time Streaming

This library performs **batch analysis only**. The `analyze` method accepts a list
of audit records and returns a result. There is no streaming API, no event loop
integration, and no subscription mechanism.

### 3. Detection Only — No Automatic Remediation

Detection findings are returned as `Anomaly` objects and optionally forwarded to
an alerting backend. The library MUST NOT:

- Modify trust levels.
- Revoke agent permissions.
- Write back to any audit log.
- Trigger any automatic governance action.

Callers decide what to do with findings.

### 4. No Trust Level Integration

This library has no concept of trust levels, trust scores, or trust progression.
It does not import, reference, or depend on any AumOS trust protocol package.

### 5. Forbidden Identifiers

The following identifiers MUST NEVER appear in any source file in this repository.
The fire-line audit script enforces this automatically.

```
progressLevel        promoteLevel         computeTrustScore    behavioralScore
adaptiveBudget       optimizeBudget       predictSpending
detectAnomaly        generateCounterfactual
PersonalWorldModel   MissionAlignment     SocialTrust
CognitiveLoop        AttentionFilter      GOVERNANCE_PIPELINE
```

Note: `detectAnomaly` is explicitly forbidden. Use `find_anomalies`, `analyze`,
or `run` instead.

### 6. No Hardcoded Thresholds in Specifications

Detector threshold defaults (e.g., `threshold=3.0` for Z-score) are
**caller-configurable** and are NOT normative values. No documentation or code
comment may state that a given threshold value "must" be used.

### 7. No External Model APIs

Detectors may not call any external LLM or ML inference API. All computation
is local and uses only numpy and scikit-learn.

---

## Enforcement

The fire line is enforced at three levels:

1. **Authorship** — every contributor applies this checklist before opening a PR.
2. **Pre-push hook** — `scripts/fire-line-audit.sh` runs locally before push.
3. **CI gate** — the `fire-line-audit` job must pass before merge.

To run the audit manually:

```bash
bash scripts/fire-line-audit.sh
```

---

## Evaluation Test

Before committing any symbol or sentence, ask:

> "Does this cross any fire line constraint?"

| Violates Fire Line | Compliant Equivalent |
|---|---|
| `detectAnomaly(records)` | `sentinel.analyze(records)` |
| Real-time streaming subscribe | Batch `analyze(records)` call |
| Auto-demote agent on anomaly | Return `Anomaly` to caller; caller decides |
| Paper 17 proprietary algorithm | Z-score / IQR / IsolationForest only |

---

Copyright (c) 2026 MuVeraAI Corporation
