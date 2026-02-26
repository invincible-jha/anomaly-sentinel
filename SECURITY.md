# Security Policy — anomaly-sentinel

## Supported Versions

Only the latest release receives security patches.

## Reporting a Vulnerability

Do NOT open a public GitHub issue for security vulnerabilities.

Email: security@muveraai.com

Include:
- A clear description of the vulnerability.
- Steps to reproduce.
- Impact assessment.
- Any suggested mitigations.

You will receive an acknowledgement within 72 hours.

## Security Review Requirements

All pull requests that touch the following areas require a security review before merge:

- `src/anomaly_sentinel/alerting/` — outbound HTTP calls (webhook alerter).
- `src/anomaly_sentinel/detectors/` — detector threshold configuration parsing.
- `src/anomaly_sentinel/types.py` — `AuditRecord` ingestion schema.

Security review checklist:
- [ ] No credentials or secrets in source or configuration.
- [ ] Webhook URLs are caller-supplied; no default endpoints are hardcoded.
- [ ] HTTP requests to webhook endpoints include a configurable timeout.
- [ ] `AuditRecord` fields are validated by Pydantic before feature extraction.
- [ ] No subprocess calls, `eval`, or dynamic code execution.
- [ ] Dependencies pinned to a known-good range in `pyproject.toml`.

Copyright (c) 2026 MuVeraAI Corporation
