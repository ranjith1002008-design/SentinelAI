# Roadmap

## v1.0: Foundation ✅
- Six-agent offline pipeline
- Rich cyberpunk terminal UI and risk dashboard
- Markdown, JSON and CSV exports and report history
- Optional OpenAI and Ollama enrichment
- Secret redaction, input validation, private file permissions
- pytest suite, GitHub Actions CI, gitleaks, CodeQL, Dependabot

## v1.1: Reporting
- PDF rendering of reports
- Self-contained HTML report with charts
- Report diffing to show risk trend between runs
- Custom report templates

## v1.2: Real data sources (opt-in)
- MQTT and Home Assistant inventory import
- mDNS / SSDP discovery in authorised networks
- NVD / CISA KEV feed integration (cached locally)
- SBOM ingestion for firmware components

## v1.3: Detection depth
- Certificate and TLS configuration checks
- Behavioural baselining for CPU and traffic anomalies
- Rule packs loadable from YAML
- MITRE ATT&CK for ICS mapping

## v2.0: Autonomous operations
- Persistent agent memory and run-to-run learning
- Human-approved remediation playbooks (rotate credential, close port, schedule OTA)
- SIEM and ticketing connectors (Splunk, Jira, ServiceNow)
- Web dashboard with role-based access, SSO and audit logging
- OS keyring support for API keys

## Ideas under evaluation
- Plugin API for third-party agents
- Multi-site fleet aggregation
- Natural-language Q&A over reports
- Container image (non-root) and Helm chart

Have an idea? Open an issue using the *feature request* label.
