# Contributing to SentinelAI

Thanks for helping improve SentinelAI! This guide keeps contributions smooth.

## Getting started

```bash
git clone https://github.com/ranjith1002008/SentinelAI.git
cd SentinelAI
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pip install pre-commit && pre-commit install   # blocks committed secrets
python -m pytest
```

## Workflow

1. Open an issue (or comment on an existing one) before large changes.
2. Fork the repository and create a branch: `feature/short-description` or `fix/short-description`.
3. Make focused commits with clear messages (imperative mood, e.g. "Add RDP port check").
4. Add or update tests. All tests must pass: `python -m pytest`.
5. Update docs and `CHANGELOG.md` when behaviour changes.
6. Open a pull request describing **what** changed and **why**.

## Code style

- Python 3.12, full type hints, `from __future__ import annotations`.
- Keep functions small and side-effect free where possible.
- Agents communicate only through `PipelineContext`; no global state.
- `utils/formatter.py` must not import `agents` at runtime (avoids circular imports).
- Prefer clear names over comments; add docstrings for public classes and functions.

## Security rules for contributors

- Never commit secrets, `.env` files, real device data or real credentials.
- Never log, print or export secrets; route new log output through `BaseAgent.log`.
- Treat inventory and LLM text as untrusted: use `sanitize_for_prompt`, `md_escape` and `csv_safe`.
- Write output files with `write_text_private`.
- Do not add network calls without timeouts and without updating `SECURITY.md`.

## Adding a security check

1. Add a `_check_*` static method in `agents/security_agent.py`.
2. Register it in `analyze_device`.
3. Add an entry to `data/vulnerabilities.json`.
4. Add an action template to `agents/automation_agent.py`.
5. Cover it in `tests/test_security.py`.

## Reporting security issues

Do **not** open a public issue for vulnerabilities in SentinelAI itself. Follow [SECURITY.md](../SECURITY.md).

## Scope

SentinelAI is a simulation and education tool. Contributions that add active scanning or exploitation of real systems will not be accepted.

By contributing you agree that your work is released under the project's MIT License.
