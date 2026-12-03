# Architecture

SentinelAI is a small, dependency-light multi-agent system. Each agent owns exactly one responsibility and communicates **only** through a shared `PipelineContext` object. There is no hidden global state, which makes every stage independently testable.

## High-level view

```mermaid
flowchart TD
    CLI[main.py · argparse CLI] --> CFG[config.py · Config]
    CLI --> COORD{{Coordinator Agent}}
    COORD --> DEV[Device Agent]
    DEV --> SEC[Security Agent]
    SEC --> RES[Research Agent]
    RES --> AUTO[Automation Agent]
    AUTO --> REP[Report Agent]

    DEV -. read .-> D1[(data/devices.json)]
    SEC -. read .-> D3[(data/alerts.json)]
    RES -. read .-> D2[(data/vulnerabilities.json)]
    RES -. optional .-> LLM((utils/llm.py))
    REP -. optional .-> LLM
    REP --> OUT[/reports/ · md · json · csv/]
    COORD --> LOG[/logs/sentinel.log/]
```

## Layers

| Layer | Modules | Responsibility |
|---|---|---|
| Interface | `main.py` | Argument parsing, exit codes, report history, security self-check |
| Configuration | `config.py` | `.env` loading, mode selection, host validation, paths |
| Orchestration | `agents/coordinator.py` | Banner, ordering, error handling, final dashboard |
| Agents | `agents/*_agent.py` | Domain logic for each stage |
| Domain | `agents/models.py` | Dataclasses: `Device`, `Finding`, `Research`, `AutomationPlan`, `PipelineContext` |
| Infrastructure | `utils/*` | Logging, I/O, security helpers, Rich rendering, LLM adapters |
| Data | `data/*.json` | Simulated inventory and knowledge base |

## Agents

| Agent | Input | Output |
|---|---|---|
| Device | `devices.json` | `ctx.devices` |
| Security | `ctx.devices`, `alerts.json` | `ctx.findings`, `ctx.alerts` |
| Research | `ctx.findings`, `vulnerabilities.json` | `ctx.research` |
| Automation | `ctx.findings`, `ctx.devices` | `ctx.plan` (actions, schedule, checklist, risk score) |
| Report | everything | Markdown report, optional JSON/CSV |

All agents extend `BaseAgent`, which provides coloured timestamped logging, themed progress bars and timing.

## Design decisions

- **Shared context, no globals.** Agents are pure with respect to the context they receive.
- **Offline first.** The default mode needs no network. LLM calls are optional enrichment and every failure degrades to the local knowledge base.
- **No circular imports.** `utils.security` and `utils.helper` have no project imports; `utils.formatter` uses duck typing (`TYPE_CHECKING` only).
- **Deterministic ordering.** Findings are sorted by severity, device name and code, so IDs are stable between runs on the same data.

## Security architecture

```mermaid
flowchart LR
    ENV[.env / environment] --> CFG[Config<br/>key hidden from repr]
    CFG --> LLM[utils/llm.py<br/>no redirects, timeouts]
    IN[Untrusted device JSON] --> VAL[validate_json_file<br/>size + extension]
    VAL --> SAN[sanitize_for_prompt]
    SAN --> LLM
    LLM --> CLEAN[clean_llm_output<br/>redact + truncate]
    CLEAN --> MD[md_escape]
    MD --> OUT[(0600 report / JSON / CSV)]
    LOGS[Agent logs] --> RED[RedactingFormatter] --> FILE[(0600 sentinel.log)]
```

| Threat | Mitigation |
|---|---|
| API key leaked in logs / traceback / report | `repr=False`, registered-secret masking, regex redaction in console and log formatter |
| Key committed to Git | `.gitignore`, pre-commit gitleaks, CI gitleaks, GitHub push protection |
| Cleartext LLM traffic | Ollama host must be HTTPS or loopback; no embedded credentials; no redirects |
| Oversized or malicious inventory | `.json` only, 2 MB limit, malformed records skipped |
| Prompt injection via device names | Control characters stripped, length limits, "untrusted data" system prompt |
| Markdown / HTML injection in reports | `md_escape` neutralises pipes, HTML and links |
| CSV formula injection | Cells starting with `= + - @` are prefixed with `'` |
| Other users reading output | Reports, exports and logs written `0600`; log directory `0700` |
| Vulnerable dependencies | Bounded versions, Dependabot, pip-audit, bandit, CodeQL |

## Risk scoring

Each finding carries a weight: Low = 1, Medium = 3, High = 6, Critical = 10. The score is

```
score = min(100, round(sum(weights) * 100 / (device_count * 18)))
```

Bands: 0–24 Low · 25–49 Medium · 50–74 High · 75–100 Critical.

## Error handling

An exception in any agent is logged with a traceback, wrapped in `PipelineError` and surfaced as a red panel with exit code 1. Malformed device records are skipped with a warning instead of aborting.

## Extending

1. Add a new check in `SecurityAgent` (a method returning `list[Hit]`).
2. Add the matching entry in `data/vulnerabilities.json`.
3. Add an action template in `agents/automation_agent.py`.
4. Add a test in `tests/test_security.py`.
