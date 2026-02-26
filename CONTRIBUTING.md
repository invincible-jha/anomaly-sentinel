# Contributing to anomaly-sentinel

Thank you for your interest in contributing.

## License

By contributing, you agree your contributions are licensed under BSL 1.1.
See [LICENSE](./LICENSE) for details.

## Getting Started

Full contribution guidelines are coming soon. In the meantime:

1. Fork the repository and create a feature branch (`feature/your-feature`).
2. Follow the coding style described in [CLAUDE.md](./CLAUDE.md).
3. Ensure all changes respect the hard constraints in [FIRE_LINE.md](./FIRE_LINE.md).
4. Run `bash scripts/fire-line-audit.sh` before opening a pull request.
5. Open a pull request against `main` with a clear description of the change and the reason for it.

## Core Rules

- Python 3.10+. Type hints on every function signature.
- Pydantic v2 for all structured data models.
- `ruff` linting with zero warnings.
- `mypy --strict` with zero errors.
- Detectors use ONLY standard statistical algorithms (Z-score, IQR, Isolation Forest).
- No ML-based trust scoring, adaptive budgets, or counterfactual generation.
- No automatic trust level changes — this library performs detection only.

## Questions

Open a GitHub Discussion or file an issue.
