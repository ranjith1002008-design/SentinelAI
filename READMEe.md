<div align="center">

<img src="assets/banner.png" alt="SentinelAI banner" width="100%">

# 🛡️ SentinelAI

### Multi-Agent AI for IoT Security & Automation

[![Python](https://img.shields.io/badge/python-3.12-00f5ff?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-ff2bd6?style=for-the-badge)](LICENSE)
[![Tests](https://img.shields.io/github/actions/workflow/status/YOUR_USERNAME/SentinelAI/python.yml?style=for-the-badge&label=tests)](https://github.com/YOUR_USERNAME/SentinelAI/actions)
[![Security](https://img.shields.io/github/actions/workflow/status/YOUR_USERNAME/SentinelAI/security.yml?style=for-the-badge&label=security)](https://github.com/YOUR_USERNAME/SentinelAI/actions)
[![Rich](https://img.shields.io/badge/terminal-Rich-9d4edd?style=for-the-badge)](https://github.com/Textualize/rich)
[![Ollama](https://img.shields.io/badge/LLM-Ollama%20%7C%20OpenAI%20%7C%20Offline-39ff14?style=for-the-badge)](docs/installation.md)

*Six cooperating agents monitor a simulated IoT network, detect weaknesses, research fixes, plan remediation and publish a professional report, all from your terminal.*

</div>

---

## ✨ Features

- **Multi-agent pipeline**: Coordinator → Device → Security → Research → Automation → Report.
- **Cyberpunk terminal UI** built with [Rich](https://github.com/Textualize/rich): panels, tables, trees, progress bars, spinners and a risk dashboard.
- **7 security checks**: weak password, default credentials, risky open ports, outdated firmware, offline devices, high CPU usage and unencrypted communication.
- **Four severity levels**: Low, Medium, High and Critical, with a weighted 0–100 risk score.
- **Local knowledge base**: descriptions, risks, fixes, mitigations, references and sample CVSS scores. No web scraping.
- **Automation plan**: immediate actions, future improvements, maintenance schedule and security checklist.
- **Reports**: Markdown always, plus JSON and CSV export and a report history.
- **LLM optional**: works fully offline; can enrich results with OpenAI or a local Ollama model.
- **Secure by default**: secrets never logged or exported, redacted logs, private file permissions, input validation, CI secret scanning. See [SECURITY.md](SECURITY.md).

## 🏗️ Architecture

```mermaid
flowchart LR
    U([User / CLI]) --> C{{Coordinator Agent}}
    C --> D[Device Agent]
    D --> S[Security Agent]
    S --> R[Research Agent]
    R --> A[Automation Agent]
    A --> P[Report Agent]
    D -. reads .-> J1[(devices.json)]
    S -. reads .-> J3[(alerts.json)]
    R -. reads .-> J2[(vulnerabilities.json)]
    P --> O1[/reports/*.md/]
    P --> O2[/JSON · CSV exports/]
    R -. optional .-> L((OpenAI / Ollama))
```

All agents share a single `PipelineContext` object that is enriched at every stage. See [docs/architecture.md](docs/architecture.md).

## 🖥️ Screenshots

> Replace with real captures after your first run (`docs/screenshots/`).

```text
 ____   _____  _   _  _____  ___  _   _  _____  _
/ ___| | ____|| \ | ||_   _||_ _|| \ | || ____|| |
\___ \ |  _|  |  \| |  | |   | | |  \| ||  _|  | |
 ___) || |___ | |\  |  | |   | | | |\  || |___ | |___
|____/ |_____||_| \_|  |_|  |___||_| \_||_____||_____|
        Multi-Agent AI for IoT Security & Automation

12:04:11 ◉ DEVICE     ✔ Greenhouse ESP32 Node (192.168.1.21) is ONLINE
12:04:13 ◆ SECURITY   ▲ Lobby IP Camera: 5 finding(s), worst Critical
12:04:15 ◇ RESEARCH   ● DEFAULT_CREDENTIALS: CVSS 9.8 (Critical), 3 device(s)
12:04:17 ✱ AUTOMATION ✔ Risk score computed: 67/100 (High)
12:04:18 ▣ REPORT     ✔ Markdown report saved
```

## 🚀 Installation

```bash
git clone https://github.com/YOUR_USERNAME/SentinelAI.git
cd SentinelAI
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python scripts/generate_assets.py   # creates logo, banner and sample PDF
cp .env.example .env && chmod 600 .env   # optional, for OpenAI / Ollama
```

## ▶️ Usage

```bash
python main.py                          # full run with animations
python main.py --fast                   # no artificial delays
python main.py --export json csv        # also export JSON and CSV
python main.py --min-severity High      # only High and Critical findings
python main.py --mode ollama            # enrich with a local LLM
python main.py --mode openai            # enrich with OpenAI (needs API key)
python main.py --devices my_devices.json
python main.py --history                # list previous reports
python main.py --security-check         # verify secret handling and config
python -m pytest                        # run the test suite
```

| Flag | Description |
|------|-------------|
| `--mode {offline,openai,ollama}` | Select the intelligence backend |
| `--export {json,csv,all} [...]` | Additional export formats |
| `--min-severity {Low,Medium,High,Critical}` | Filter findings |
| `--devices PATH` | Custom device inventory (`.json`, max 2 MB) |
| `--fast` | Disable simulated delays |
| `--no-banner` | Skip the ASCII banner |
| `--history` | Show report history and exit |
| `--security-check` | Show security configuration status and exit |
| `--version` | Print version |

## 🔐 Security

- API keys live only in `.env` (git-ignored) or environment variables, and are never printed, logged or exported.
- Logs pass through a redacting formatter; reports and logs are written with owner-only permissions.
- Inventory files are validated; LLM prompts and outputs are sanitized.
- CI runs gitleaks, pip-audit, bandit and CodeQL; Dependabot keeps dependencies current.

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## 🎬 Demo

Run `python main.py --fast --export all` and open the newest file in `reports/`. A pre-generated example lives in [`reports/sample_report.md`](reports/sample_report.md).

## 📁 Folder Structure

```text
SentinelAI/
├── main.py                  # CLI entry point
├── config.py                # Configuration (offline / OpenAI / Ollama)
├── agents/
│   ├── base_agent.py        # Shared agent behaviour (logging, progress)
│   ├── coordinator.py       # Orchestrates the pipeline
│   ├── device_agent.py      # Inventory & health
│   ├── security_agent.py    # Vulnerability checks
│   ├── research_agent.py    # Knowledge-base correlation
│   ├── automation_agent.py  # Remediation plan & risk score
│   ├── report_agent.py      # Markdown / JSON / CSV reports
│   └── models.py            # Dataclasses & enums
├── utils/                   # logger, helper, security, formatter, colors, llm
├── data/                    # devices, vulnerabilities, alerts (JSON)
├── reports/                 # generated reports
├── docs/                    # architecture, workflow, roadmap, ...
├── tests/                   # pytest suite
├── scripts/                 # generate_assets.py (PNGs + sample PDF)
├── assets/                  # logo.png, banner.png (generated)
└── .github/                 # CI, security scanning, Dependabot
```

## 🔭 Future Scope

Live device discovery (mDNS/SSDP/MQTT), CVE/NVD feeds, SIEM connectors, web dashboard, autonomous remediation with human approval, and PDF report rendering. Details in [docs/roadmap.md](docs/roadmap.md).

## 🗺️ Roadmap

- [x] v1.0: Offline multi-agent simulation, reports, exports, CI, security hardening
- [ ] v1.1: PDF reports, HTML dashboard
- [ ] v1.2: Live network discovery (opt-in)
- [ ] v2.0: Agent memory, autonomous remediation workflows

## 🤝 Contributing

Contributions are welcome. Read [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) and the [Code of Conduct](docs/CODE_OF_CONDUCT.md).

## 📄 License

Released under the [MIT License](LICENSE).

## 🙏 Acknowledgements

[Rich](https://github.com/Textualize/rich), [Ollama](https://ollama.com), [OpenAI Python SDK](https://github.com/openai/openai-python), the [OWASP IoT Project](https://owasp.org/www-project-internet-of-things/), [MITRE CWE](https://cwe.mitre.org/) and [NIST IR 8259](https://csrc.nist.gov/pubs/ir/8259/final).

> ⚠️ SentinelAI operates on **simulated** data. It does not scan, probe or attack real networks. All credentials in `data/devices.json` are fictional demo values.
