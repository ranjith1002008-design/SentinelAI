# Workflow

## Sequence

```mermaid
sequenceDiagram
    actor U as User
    participant M as main.py
    participant C as Coordinator
    participant D as Device
    participant S as Security
    participant R as Research
    participant A as Automation
    participant P as Report

    U->>M: python main.py
    M->>C: launch()
    C->>C: banner, boot spinner, config panel
    C->>D: execute(ctx)
    D-->>C: devices
    C->>S: execute(ctx)
    S-->>C: findings + alerts
    C->>R: execute(ctx)
    R-->>C: advisories
    C->>A: execute(ctx)
    A-->>C: plan + risk score
    C->>P: execute(ctx)
    P-->>C: report path + exports
    C-->>U: risk dashboard, pipeline tree, summary
```

## Stages

### 1. Coordinator
Prints the banner and runtime configuration, creates an empty `PipelineContext` and dispatches the agents in order. Any failure aborts the run cleanly.

### 2. Device Agent
Loads `data/devices.json` (or `--devices PATH`, validated as a `.json` file of at most 2 MB), validates every record and prints the inventory table. Malformed records are skipped with a warning.

### 3. Security Agent
Runs seven checks per device:

| Check | Severity |
|---|---|
| Default credentials | Critical |
| Weak password | High |
| Risky open port | Low–Critical depending on service |
| Outdated firmware | Low (patch), Medium (minor), High (major) |
| Offline device | Low, or Medium after 48 h |
| High CPU | Medium ≥ 85 %, High ≥ 95 % |
| Unencrypted communication | Medium, High for cameras and locks |

Findings below `--min-severity` are dropped. Remaining findings are sorted and numbered `SEC-001…`. Passwords are never copied into findings.

### 4. Research Agent
Looks each finding code up in `data/vulnerabilities.json` and attaches description, risk, fix, mitigation, reference and a sample CVSS score. In `openai` or `ollama` mode it also adds a short analyst note built from sanitised inputs.

### 5. Automation Agent
Builds immediate actions (ordered by severity), future improvements, a maintenance schedule, a pass/fail/review checklist and the overall 0–100 risk score.

### 6. Report Agent
Writes `reports/sentinel_report_<timestamp>.md` and, with `--export`, matching `.json` and `.csv` files. All files are owner-only (`0600`).

## Outputs

| Artifact | Location |
|---|---|
| Markdown report | `reports/sentinel_report_*.md` |
| JSON export | `reports/sentinel_report_*.json` |
| CSV export | `reports/sentinel_report_*.csv` |
| Log file | `logs/sentinel.log` (rotated, redacted) |

Use `python main.py --history` to list previous reports.
