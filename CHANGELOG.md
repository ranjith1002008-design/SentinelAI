# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Planned
- PDF and HTML report rendering
- Live device discovery (opt-in)

## [1.0.0] - 2026-12-02

### Added
- Multi-agent pipeline: Coordinator, Device, Security, Research, Automation and Report agents
- Rich cyberpunk terminal UI: banner, tables, trees, progress bars, spinner and risk dashboard
- Seven security checks with Low / Medium / High / Critical severity
- Local vulnerability knowledge base with CVSS sample scores
- Markdown reports with JSON and CSV export and report history
- OpenAI and Ollama optional enrichment with automatic offline fallback
- Argparse CLI (`--mode`, `--export`, `--min-severity`, `--devices`, `--fast`, `--no-banner`, `--history`, `--security-check`, `--version`)
- pytest suite and GitHub Actions workflows for Python 3.12
- Documentation: architecture, installation, workflow, roadmap

### Security
- API key hidden from `repr`, logs, console, reports and exports; registered-secret and pattern redaction
- Redacting, rotating log file (`0600`) and owner-only report/export files
- `.env` permission warning; hardened `.gitignore`
- Ollama host validation (HTTPS or loopback), no redirects, request timeouts
- Inventory validation (`.json`, 2 MB limit)
- Prompt sanitisation, LLM output cleaning, Markdown and CSV injection protection
- CI: gitleaks, pip-audit, bandit, CodeQL, Dependabot, pre-commit secret hooks
