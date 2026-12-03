"""Dependency-light helpers (I/O, versions, risk scoring)."""
from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from utils.security import MAX_JSON_BYTES, csv_safe, write_text_private

SEVERITY_ORDER = ("Critical", "High", "Medium", "Low")
SEVERITY_WEIGHTS = {"Low": 1, "Medium": 3, "High": 6, "Critical": 10}
RISK_PER_DEVICE_CAP = 18  # weighted points per device that map to a 100% score


# ---------------------------------------------------------------------- file I/O
def load_json(path: Path | str) -> Any:
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"Data file not found: {path}")
    if path.stat().st_size > MAX_JSON_BYTES:
        raise ValueError(f"{path.name} exceeds the {MAX_JSON_BYTES // 1024} KB size limit")
    try:
        with path.open(encoding="utf-8") as handle:
            return json.load(handle)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {path}: {exc}") from exc


def write_json(path: Path | str, data: Any) -> Path:
    text = json.dumps(data, indent=2, ensure_ascii=False, default=str) + "\n"
    return write_text_private(path, text)


def write_csv(path: Path | str, rows: Sequence[Mapping[str, Any]], fieldnames: Sequence[str]) -> Path:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(fieldnames), lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({key: csv_safe(value) for key, value in row.items()})
    return write_text_private(path, buffer.getvalue())


def list_reports(reports_dir: Path | str) -> list[Path]:
    """Return generated Markdown reports, newest first."""
    directory = Path(reports_dir)
    if not directory.is_dir():
        return []
    return sorted(directory.glob("sentinel_report_*.md"), key=lambda p: p.stat().st_mtime, reverse=True)


# -------------------------------------------------------------------------- time
def clock() -> str:
    return datetime.now().strftime("%H:%M:%S")


def hours_since(iso_timestamp: str) -> float | None:
    """Hours elapsed since an ISO-8601 timestamp, or None if unparsable."""
    try:
        moment = datetime.fromisoformat(iso_timestamp)
    except (ValueError, TypeError):
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - moment).total_seconds() / 3600


# ---------------------------------------------------------------------- versions
def parse_version(version: str) -> tuple[int, ...]:
    numbers = re.findall(r"\d+", str(version))
    return tuple(int(n) for n in numbers) or (0,)


def version_gap(current: str, latest: str) -> str:
    """Return 'none', 'patch', 'minor' or 'major' describing how far behind ``current`` is."""
    cur = (parse_version(current) + (0, 0, 0))[:3]
    new = (parse_version(latest) + (0, 0, 0))[:3]
    if cur >= new:
        return "none"
    if cur[0] != new[0]:
        return "major"
    if cur[1] != new[1]:
        return "minor"
    return "patch"


# -------------------------------------------------------------------------- risk
def compute_risk_score(findings: Sequence[Any], device_count: int) -> int:
    """Weighted 0-100 risk score. ``findings`` need a ``severity.value`` attribute."""
    if device_count <= 0 or not findings:
        return 0
    raw = sum(SEVERITY_WEIGHTS[f.severity.value] for f in findings)
    return max(0, min(100, round(raw * 100 / (device_count * RISK_PER_DEVICE_CAP))))


def score_band(score: int | float) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


# -------------------------------------------------------------------------- text
def truncate(text: str, length: int) -> str:
    return text if len(text) <= length else text[: max(0, length - 1)] + "…"


def md_escape(text: str) -> str:
    """Make untrusted text safe for a Markdown table cell (no pipes, HTML or links)."""
    cleaned = str(text).replace("\r", " ").replace("\n", " ")
    return (
        cleaned.replace("|", "\\|")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("[", "\\[")
        .replace("]", "\\]")
    )


def human_size(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{size} B"
