"""Rich renderables for the SentinelAI terminal UI.

This module intentionally does not import ``agents`` at runtime (duck typing
only) so that agents can import it without circular imports.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Sequence

from rich import box
from rich.align import Align
from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from utils.colors import (
    MUTED,
    NEON_CYAN,
    NEON_GREEN,
    NEON_MAGENTA,
    NEON_ORANGE,
    NEON_PURPLE,
    NEON_RED,
    NEON_YELLOW,
    severity_style,
    status_style,
)
from utils.helper import SEVERITY_ORDER, SEVERITY_WEIGHTS, human_size, score_band, truncate

if TYPE_CHECKING:  # pragma: no cover
    from agents.models import AutomationPlan, Device, Finding, PipelineContext, Research

LOGO_LINES = [
    r" ____   _____  _   _  _____  ___  _   _  _____  _     ",
    r"/ ___| | ____|| \ | ||_   _||_ _|| \ | || ____|| |    ",
    r"\___ \ |  _|  |  \| |  | |   | | |  \| ||  _|  | |    ",
    r" ___) || |___ | |\  |  | |   | | | |\  || |___ | |___ ",
    r"|____/ |_____||_| \_|  |_|  |___||_| \_||_____||_____|",
]
LOGO_PALETTE = [NEON_CYAN, "#00c8ff", NEON_PURPLE, "#c13bdc", NEON_MAGENTA]


def _table(title: str) -> Table:
    return Table(
        title=Text(title, style=f"bold {NEON_MAGENTA}"),
        box=box.HEAVY_HEAD,
        header_style=f"bold {NEON_CYAN}",
        border_style=NEON_PURPLE,
        row_styles=["", "dim"],
        expand=False,
    )


def severity_text(value: str) -> Text:
    return Text(f"● {value}", style=severity_style(value))


# ------------------------------------------------------------------------ banner
def build_banner(app_name: str, subtitle: str, version: str, mode: str) -> Panel:
    logo = Text()
    for line, color in zip(LOGO_LINES, LOGO_PALETTE):
        logo.append(line + "\n", style=f"bold {color}")
    body = Group(
        Align.center(logo),
        Align.center(Text("◢◤  A I  ◢◤", style=f"bold {NEON_MAGENTA}")),
        Align.center(Text(subtitle, style=f"italic {NEON_CYAN}")),
        Align.center(Text(f"v{version}  ·  mode: {mode.upper()}  ·  6 agents online", style=MUTED)),
    )
    return Panel(
        body,
        box=box.DOUBLE,
        border_style=NEON_PURPLE,
        padding=(1, 2),
        title=Text(f" {app_name} ", style=f"bold {NEON_CYAN}"),
        subtitle=Text(" simulation · no real devices are scanned ", style=MUTED),
    )


# ----------------------------------------------------------------------- devices
def device_table(devices: Sequence["Device"]) -> Table:
    table = _table("IoT Device Inventory")
    for column in ("ID", "Device", "Type", "IP", "Firmware", "Status", "Battery", "Location", "Last seen"):
        table.add_column(column)
    for d in devices:
        if d.battery is None:
            battery = Text("AC", style=MUTED)
        else:
            style = NEON_RED if d.battery < 20 else NEON_YELLOW if d.battery < 50 else NEON_GREEN
            battery = Text(f"{d.battery}%", style=style)
        table.add_row(
            Text(d.id),
            Text(truncate(d.name, 30)),
            Text(d.type),
            Text(d.ip),
            Text(d.firmware),
            Text(f"● {d.status.upper()}", style=status_style(d.status)),
            battery,
            Text(d.location),
            Text(d.last_seen.replace("T", " ")[:16] or "-"),
        )
    return table


# ---------------------------------------------------------------------- findings
def findings_table(findings: Sequence["Finding"]) -> Table:
    table = _table("Security Findings")
    for column in ("ID", "Severity", "Device", "Finding", "Evidence"):
        table.add_column(column)
    for f in findings:
        table.add_row(
            Text(f.id),
            severity_text(f.severity.value),
            Text(truncate(f.device_name, 26)),
            Text(f.title),
            Text(truncate(f.evidence, 52)),
        )
    return table


def research_table(research: Sequence["Research"]) -> Table:
    table = _table("Research Results")
    for column in ("Code", "CVSS", "Rating", "Affected", "Recommended fix"):
        table.add_column(column)
    for r in research:
        table.add_row(
            Text(r.code),
            f"{r.cvss:.1f}",
            severity_text(r.cvss_severity.value),
            str(len(r.affected_devices)),
            Text(truncate(r.recommended_fix, 60)),
        )
    return table


# -------------------------------------------------------------------------- plan
def plan_panel(plan: "AutomationPlan") -> Panel:
    parts: list[Text] = [Text("IMMEDIATE ACTIONS", style=f"bold {NEON_RED}")]
    parts += [Text(f"  {i}. {a}") for i, a in enumerate(plan.immediate_actions, start=1)]
    parts += [Text(""), Text("FUTURE IMPROVEMENTS", style=f"bold {NEON_CYAN}")]
    parts += [Text(f"  ▸ {item}") for item in plan.future_improvements]
    parts += [Text(""), Text("MAINTENANCE SCHEDULE", style=f"bold {NEON_YELLOW}")]
    parts += [Text(f"  {row['frequency']:<10} {row['task']}") for row in plan.maintenance_schedule]
    parts += [Text(""), Text("SECURITY CHECKLIST", style=f"bold {NEON_GREEN}")]
    marks = {"pass": ("✔", NEON_GREEN), "fail": ("✖", NEON_RED), "review": ("?", NEON_YELLOW)}
    for row in plan.checklist:
        mark, color = marks.get(row["status"], ("·", MUTED))
        parts.append(Text.assemble("  ", (mark, f"bold {color}"), f" {row['item']}"))
    return Panel(
        Group(*parts),
        title=Text(" Automation Plan ", style=f"bold {NEON_MAGENTA}"),
        border_style=NEON_PURPLE,
        box=box.ROUNDED,
    )


# --------------------------------------------------------------------- dashboard
def risk_gauge(score: int, width: int = 36) -> Text:
    score = max(0, min(100, int(score)))
    filled = round(width * score / 100)
    style = severity_style(score_band(score))
    gauge = Text("█" * filled, style=style)
    gauge.append("░" * (width - filled), style=MUTED)
    gauge.append(f"  {score}/100 · {score_band(score).upper()}", style=style)
    return gauge


def risk_dashboard(ctx: "PipelineContext") -> Panel:
    score = ctx.plan.risk_score if ctx.plan else 0
    counts = {name: 0 for name in SEVERITY_ORDER}
    exposure: dict[str, int] = {}
    for f in ctx.findings:
        counts[f.severity.value] += 1
        exposure[f.device_name] = exposure.get(f.device_name, 0) + SEVERITY_WEIGHTS[f.severity.value]

    peak = max(counts.values(), default=0) or 1
    distribution = Table(box=box.SIMPLE_HEAD, header_style=f"bold {NEON_CYAN}", show_edge=False)
    distribution.add_column("Severity")
    distribution.add_column("Count", justify="right")
    distribution.add_column("Distribution")
    for name in SEVERITY_ORDER:
        distribution.add_row(
            Text(name, style=severity_style(name)),
            str(counts[name]),
            Text("█" * round(20 * counts[name] / peak), style=severity_style(name)),
        )

    ranked = sorted(exposure.items(), key=lambda kv: -kv[1])[:5]
    top_value = ranked[0][1] if ranked else 1
    top = Table(box=box.SIMPLE_HEAD, header_style=f"bold {NEON_CYAN}", show_edge=False)
    top.add_column("Most exposed device")
    top.add_column("Exposure")
    for name, value in ranked:
        top.add_row(Text(truncate(name, 28)), Text("▰" * max(1, round(16 * value / top_value)), style=NEON_ORANGE))

    grid = Table.grid(expand=True, padding=(0, 3))
    grid.add_column(ratio=1)
    grid.add_column(ratio=1)
    grid.add_row(distribution, top)

    return Panel(
        Group(
            Text.assemble(("OVERALL RISK  ", f"bold {NEON_CYAN}"), risk_gauge(score)),
            Text(""),
            grid,
        ),
        title=Text(" RISK DASHBOARD ", style=f"bold {NEON_RED}"),
        border_style=NEON_RED,
        box=box.DOUBLE,
    )


def pipeline_tree(entries: Sequence[dict]) -> Tree:
    tree = Tree(Text("◈ Coordinator pipeline", style=f"bold {NEON_MAGENTA}"), guide_style=NEON_PURPLE)
    for entry in entries:
        branch = tree.add(
            Text.assemble(
                ("✔ ", f"bold {NEON_GREEN}"),
                (f"{entry['icon']} {entry['name']} Agent", f"bold {entry['color']}"),
                (f"  {entry['elapsed']:.2f}s", MUTED),
            )
        )
        branch.add(Text(entry["role"], style=MUTED))
        branch.add(Text(entry["summary"]))
    return tree


# ----------------------------------------------------------------------- history
def history_table(paths: Sequence[Path]) -> Table:
    table = _table("Report History")
    table.add_column("#", justify="right")
    table.add_column("File")
    table.add_column("Size", justify="right")
    table.add_column("Modified")
    for index, path in enumerate(paths, start=1):
        info = path.stat()
        table.add_row(
            str(index),
            Text(path.name),
            human_size(info.st_size),
            datetime.fromtimestamp(info.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
        )
    return table
