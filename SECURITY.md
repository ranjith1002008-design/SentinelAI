# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 1.x | ✅ |

## Reporting a vulnerability

Please **do not** open a public issue. Use GitHub's private reporting:
**Security tab → Report a vulnerability** on the repository
(`https://github.com/YOUR_USERNAME/SentinelAI/security/advisories/new`).

Include reproduction steps, affected version and impact. You will receive an acknowledgement within 7 days.

## Security design

| Area | Control |
|---|---|
| API keys | Read from `.env` or the environment only; excluded from `repr()`, logs, console output, reports and exports |
| Logs | Redacting formatter masks keys, bearer tokens, `key=value` secrets and URL credentials; log files are `0600`, rotated at 1 MB |
| Output files | Reports, JSON and CSV are written with owner-only (`0600`) permissions |
| `.env` | Git-ignored; a warning is shown if it is readable by other users |
| Network | Ollama allowed only over HTTPS or loopback HTTP, no embedded credentials, no redirects, request timeouts everywhere |
| Input | `--devices` must be a `.json` file ≤ 2 MB; malformed records are skipped |
| LLM safety | Device-derived text is sanitized before prompts; output is cleaned, length-limited and Markdown-escaped; the model is told data is untrusted |
| Injection | CSV formula injection and Markdown/HTML injection in device data are neutralised |
| Supply chain | Dependency ranges are bounded; Dependabot, pip-audit, bandit, CodeQL and gitleaks run in CI |
| CI | Workflows use least-privilege `permissions` and need no repository secrets |

## Operating guidance

1. Never commit `.env`. Check with `git check-ignore -v .env`.
2. Use a dedicated OpenAI key with a spending limit, and rotate it regularly.
3. Run `python main.py --security-check` after changing configuration.
4. Enable GitHub secret scanning, push protection, branch protection and 2FA.

## If a secret leaks

1. **Revoke the key immediately** in the provider dashboard. Deleting a commit is not enough.
2. Generate a new key and update your local `.env`.
3. Purge it from history (`git filter-repo --replace-text expressions.txt`) and force-push.
4. Ask collaborators to re-clone.

## Scope and data

SentinelAI works on simulated data and does not scan real networks. The credentials in `data/devices.json` are fictional demo values; never place real credentials in inventory files.
