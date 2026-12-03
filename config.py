"""Central configuration for SentinelAI."""
from __future__ import annotations

import os
from dataclasses import dataclass, field, replace
from pathlib import Path
from urllib.parse import urlparse

from dotenv import load_dotenv

from utils.security import env_permission_warning, register_secret

BASE_DIR = Path(__file__).resolve().parent
APP_NAME = "SentinelAI"
APP_SUBTITLE = "Multi-Agent AI for IoT Security & Automation"
APP_VERSION = "1.0.0"
VALID_MODES = ("offline", "openai", "ollama")
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        return default


def is_safe_ollama_host(url: str) -> bool:
    """Allow HTTPS anywhere and plain HTTP only on loopback; reject embedded credentials."""
    try:
        parsed = urlparse(url)
        host = parsed.hostname
    except ValueError:
        return False
    if not host or parsed.username or parsed.password:
        return False
    if parsed.scheme == "https":
        return True
    return parsed.scheme == "http" and host in LOOPBACK_HOSTS


@dataclass
class Config:
    """Runtime configuration shared by every agent.

    The API key is excluded from ``repr`` so it can never leak through logs,
    tracebacks or debugging output.
    """

    mode: str = "offline"
    openai_api_key: str = field(default="", repr=False)
    openai_model: str = "gpt-4o-mini"
    ollama_host: str = "http://localhost:11434"
    ollama_model: str = "llama3.1"
    llm_timeout: float = 30.0
    step_delay: float = 0.12
    log_level: str = "INFO"
    min_severity: str = "Low"
    export_formats: tuple[str, ...] = ()
    base_dir: Path = BASE_DIR
    data_dir: Path = BASE_DIR / "data"
    reports_dir: Path = BASE_DIR / "reports"
    logs_dir: Path = BASE_DIR / "logs"
    devices_file: Path | None = None
    extra_warnings: tuple[str, ...] = ()

    @property
    def effective_mode(self) -> str:
        """Mode actually used; unsafe or incomplete settings fall back to offline."""
        mode = self.mode if self.mode in VALID_MODES else "offline"
        if mode == "openai" and not self.openai_api_key:
            return "offline"
        if mode == "ollama" and not is_safe_ollama_host(self.ollama_host):
            return "offline"
        return mode

    @property
    def llm_enabled(self) -> bool:
        return self.effective_mode in ("openai", "ollama")

    @property
    def devices_path(self) -> Path:
        return Path(self.devices_file) if self.devices_file else self.data_dir / "devices.json"

    @property
    def vulnerabilities_path(self) -> Path:
        return self.data_dir / "vulnerabilities.json"

    @property
    def alerts_path(self) -> Path:
        return self.data_dir / "alerts.json"

    @property
    def log_file(self) -> Path:
        return self.logs_dir / "sentinel.log"

    def config_warnings(self) -> list[str]:
        warnings: list[str] = list(self.extra_warnings)
        if self.mode not in VALID_MODES:
            warnings.append(f"Unknown mode '{self.mode}'; falling back to offline mode.")
        if self.mode == "openai" and not self.openai_api_key:
            warnings.append("OPENAI_API_KEY is not set; falling back to offline mode.")
        if self.mode == "ollama" and not is_safe_ollama_host(self.ollama_host):
            warnings.append(
                "OLLAMA_HOST must use https, or http on localhost, with no embedded "
                "credentials; falling back to offline mode."
            )
        return warnings


def load_config(**overrides: object) -> Config:
    """Build a Config from .env / environment, then apply non-None overrides."""
    env_path = BASE_DIR / ".env"
    load_dotenv(env_path)

    api_key = os.getenv("OPENAI_API_KEY", "").strip()
    register_secret(api_key)  # guarantees exact-match redaction everywhere
    permission_warning = env_permission_warning(env_path)

    config = Config(
        mode=os.getenv("SENTINEL_MODE", "offline").strip().lower(),
        openai_api_key=api_key,
        openai_model=os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
        ollama_host=os.getenv("OLLAMA_HOST", "http://localhost:11434").strip().rstrip("/"),
        ollama_model=os.getenv("OLLAMA_MODEL", "llama3.1"),
        step_delay=_env_float("SENTINEL_STEP_DELAY", 0.12),
        log_level=os.getenv("SENTINEL_LOG_LEVEL", "INFO").upper(),
        extra_warnings=(permission_warning,) if permission_warning else (),
    )
    cleaned = {key: value for key, value in overrides.items() if value is not None}
    return replace(config, **cleaned) if cleaned else config
