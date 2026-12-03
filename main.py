#!/usr/bin/env python3
"""SentinelAI: Multi-Agent AI for IoT Security & Automation."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from agents.coordinator import Coordinator, PipelineError
from config import (
    APP_NAME,
    APP_SUBTITLE,
    APP_VERSION,
    VALID_MODES,
    Config,
    is_safe_ollama_host,
    load_config,
)
from utils.colors import CYBER_THEME, NEON_CYAN, NEON_GREEN, NEON_MAGENTA, NEON_PURPLE, NEON_RED, NEON_YELLOW
from utils.formatter import history_table
from utils.helper import list_reports
from utils.security import env_permission_warning, redact, validate_json_file


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinelai",
        description=f"{APP_NAME}: {APP_SUBTITLE}",
    )
    parser.add_argument("--mode", choices=VALID_MODES, help="intelligence backend (default: from .env)")
    parser.add_argument(
        "--export",
        nargs="+",
        choices=["json", "csv", "all"],
        help="additional export formats (Markdown is always written)",
    )
    parser.add_argument(
        "--min-severity",
        type=str.title,
        choices=["Low", "Medium", "High", "Critical"],
        help="drop findings below this severity",
    )
    parser.add_argument("--devices", type=Path, help="path to a custom devices JSON file (max 2 MB)")
    parser.add_argument("--fast", action="store_true", help="disable simulated delays")
    parser.add_argument("--no-banner", action="store_true", help="skip the ASCII banner")
    parser.add_argument("--history", action="store_true", help="list previous reports and exit")
    parser.add_argument("--security-check", action="store_true", help="show security configuration status and exit")
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {APP_VERSION}")
    return parser


def show_history(config: Config, console: Console) -> int:
    reports = list_reports(config.reports_dir)
    if not reports:
        console.print(Text("No reports found yet. Run `python main.py` to create one.", style="warning"))
        return 0
    console.print(history_table(reports))
    return 0


def show_security_check(config: Config, console: Console) -> int:
    """Print secret-handling status. Secret values are never displayed."""
    env_warning = env_permission_warning(config.base_dir / ".env")
    env_file = config.base_dir / ".env"
    rows = [
        ("Mode requested", config.mode, True),
        ("Mode in effect", config.effective_mode, True),
        ("OpenAI API key", "set (hidden)" if config.openai_api_key else "not set", True),
        (
            "Ollama host",
            "safe" if is_safe_ollama_host(config.ollama_host) else "UNSAFE: needs https or localhost, no credentials",
            is_safe_ollama_host(config.ollama_host),
        ),
        (
            ".env file",
            "absent" if not env_file.exists() else ("permissions too open" if env_warning else "permissions OK"),
            env_warning is None,
        ),
        ("Log file", str(config.log_file), True),
    ]
    table = Table(
        title=Text("Security self-check", style=f"bold {NEON_MAGENTA}"),
        box=box.HEAVY_HEAD,
        header_style=f"bold {NEON_CYAN}",
        border_style=NEON_PURPLE,
    )
    table.add_column("Check")
    table.add_column("Status")
    for label, value, ok in rows:
        table.add_row(label, Text(value, style=NEON_GREEN if ok else NEON_RED))
    console.print(table)

    warnings = config.config_warnings()
    for warning in warnings:
        console.print(Text(f"▲ {warning}", style=NEON_YELLOW))
    if not warnings:
        console.print(Text("✔ No security warnings.", style=NEON_GREEN))
    return 1 if warnings else 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    console = Console(theme=CYBER_THEME)

    devices_file = None
    if args.devices:
        try:
            devices_file = validate_json_file(args.devices)
        except (FileNotFoundError, ValueError) as exc:
            console.print(Text(f"Invalid --devices argument: {exc}", style="danger"))
            return 2

    config = load_config(
        mode=args.mode,
        min_severity=args.min_severity,
        devices_file=devices_file,
        step_delay=0.0 if args.fast else None,
        export_formats=tuple(args.export) if args.export else None,
    )

    if args.history:
        return show_history(config, console)
    if args.security_check:
        return show_security_check(config, console)

    try:
        Coordinator(config, console).launch(show_banner=not args.no_banner)
    except PipelineError as exc:
        console.print(
            Panel(Text(redact(str(exc)), style="danger"), title="Pipeline aborted", border_style=NEON_RED)
        )
        return 1
    except KeyboardInterrupt:
        console.print(Text("\nInterrupted by user.", style="warning"))
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
