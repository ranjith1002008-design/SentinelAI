# Installation

## Requirements

- Python **3.12**
- `pip`
- Optional: an [OpenAI API key](https://platform.openai.com/) or a local [Ollama](https://ollama.com) install

## Steps

```bash
git clone https://github.com/YOUR_USERNAME/SentinelAI.git
cd SentinelAI

python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1

pip install -r requirements.txt
python scripts/generate_assets.py  # optional placeholders
python main.py
```

The first run creates `logs/sentinel.log` and a timestamped report in `reports/`.

## Configuration and secrets

```bash
cp .env.example .env
chmod 600 .env          # owner-only; SentinelAI warns if it is more open
```

**Never commit `.env`.** It is listed in `.gitignore`. Put API keys only in this file or in environment variables.

| Variable | Default | Description |
|---|---|---|
| `SENTINEL_MODE` | `offline` | `offline`, `openai` or `ollama` |
| `OPENAI_API_KEY` | empty | Required for `openai` mode |
| `OPENAI_MODEL` | `gpt-4o-mini` | Chat model name |
| `OLLAMA_HOST` | `http://localhost:11434` | Must be `https://…` or `http://localhost`; no credentials in the URL |
| `OLLAMA_MODEL` | `llama3.1` | Local model name |
| `SENTINEL_STEP_DELAY` | `0.12` | Simulated delay per step (seconds) |
| `SENTINEL_LOG_LEVEL` | `INFO` | Log verbosity |

### Offline mode
No setup needed.

### OpenAI mode
Set `OPENAI_API_KEY` in `.env`, then run `python main.py --mode openai`. Without a key SentinelAI prints a warning and falls back to offline mode. Use a dedicated key with a spending limit.

### Ollama mode
```bash
ollama pull llama3.1
ollama serve
python main.py --mode ollama
```
If the server is unreachable or the host is unsafe, SentinelAI continues offline.

### Verify your setup

```bash
python main.py --security-check
```

## Running tests

```bash
python -m pytest
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| Garbled box characters on Windows | Use Windows Terminal or `chcp 65001` |
| `ModuleNotFoundError: rich` | Activate the venv and re-run `pip install -r requirements.txt` |
| "`.env` is accessible by other users" | `chmod 600 .env` |
| LLM notes are empty | Check the mode, key or Ollama server; see `logs/sentinel.log` |
| Run is slow | Use `python main.py --fast` |
