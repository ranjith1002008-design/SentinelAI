"""Dark cyberpunk palette and Rich theme."""
from __future__ import annotations

from rich.theme import Theme

NEON_CYAN = "#00f5ff"
NEON_MAGENTA = "#ff2bd6"
NEON_GREEN = "#39ff14"
NEON_YELLOW = "#fcee0a"
NEON_ORANGE = "#ff8c00"
NEON_RED = "#ff3860"
NEON_PURPLE = "#9d4edd"
MUTED = "#6c7a89"

SEVERITY_STYLES = {
    "Low": f"bold {NEON_GREEN}",
    "Medium": f"bold {NEON_YELLOW}",
    "High": f"bold {NEON_ORANGE}",
    "Critical": f"bold {NEON_RED}",
}

STATUS_STYLES = {
    "online": NEON_GREEN,
    "offline": NEON_RED,
    "degraded": NEON_YELLOW,
}

LEVEL_STYLES = {
    "debug": MUTED,
    "info": NEON_CYAN,
    "success": NEON_GREEN,
    "warning": NEON_YELLOW,
    "error": NEON_RED,
}

LEVEL_ICONS = {
    "debug": "·",
    "info": "●",
    "success": "✔",
    "warning": "▲",
    "error": "✖",
}

CYBER_THEME = Theme(
    {
        "muted": MUTED,
        "info": NEON_CYAN,
        "success": f"bold {NEON_GREEN}",
        "warning": NEON_YELLOW,
        "danger": f"bold {NEON_RED}",
        "accent": NEON_MAGENTA,
    }
)


def severity_style(name: str) -> str:
    return SEVERITY_STYLES.get(str(name), "white")


def status_style(name: str) -> str:
    return STATUS_STYLES.get(str(name).lower(), MUTED)
