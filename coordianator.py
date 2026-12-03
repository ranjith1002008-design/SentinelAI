"""Coordinator Agent: orchestrates the full SentinelAI pipeline."""
from __future__ import annotations

import time

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from agents.automation_agent import AutomationAgent
from agents.base_agent import BaseAgent
from agents.device_agent import DeviceAgent
from agents.models import PipelineContext
from agents.report_agent import ReportAgent
from agents.research_agent import ResearchAgent
from agents.security_agent import SecurityAgent
from config import APP_NAME, APP_SUBTITLE, APP_VERSION, Config
from utils.colors import MUTED, NEON_CYAN, NEON_GREEN, NEON_MAGENTA, NEON_PURPLE
from utils.formatter import build_banner, pipeline_tree, risk_dashboard


class PipelineError(RuntimeError):
    """Raised when an agent fails and the pipeline cannot continue."""


class Coordinator(BaseAgent):
    NAME = "Coordinator"
    ROLE = "Pipeline orchestration"
    COLOR = NEON_MAGENTA
    ICON = "◈"

    def __init__(self, config: Config | None = None, console: Console | None = None) -> None:
        super().__init__(config, console)
        self.pipeline: list[BaseAgent] = [
            DeviceAgent(self.config, self.console),
            SecurityAgent(self.config, self.console),
            ResearchAgent(self.config, self.console),
            AutomationAgent(self.config, self.console),
            ReportAgent(self.config, self.console),
        ]

    # -------------------------------------------------------------- pipeline
    def run(self, ctx: PipelineContext) -> PipelineContext:
        ctx.mode = self.config.effective_mode
        total = len(self.pipeline)
        for index, agent in enumerate(self.pipeline, start=1):
            self.log(f"Dispatching task {index}/{total} to {agent.NAME} Agent")
            try:
                ctx = agent.execute(ctx)
            except Exception as exc:  # noqa: BLE001 - surface any agent failure uniformly
                self.logger.exception("Agent %s failed", agent.NAME)
                self.log(f"{agent.NAME} Agent failed: {exc}", "error")
                raise PipelineError(f"{agent.NAME} Agent failed: {exc}") from exc
        self.log("All agents reported success", "success")
        return ctx

    # ------------------------------------------------------------------ UI
    def _config_panel(self) -> Panel:
        grid = Table.grid(padding=(0, 2))
        grid.add_column(style=f"bold {NEON_CYAN}")
        grid.add_column()
        exports = ", ".join(self.config.export_formats) or "markdown only"
        grid.add_row("Mode", self.config.effective_mode.upper())
        grid.add_row("Inventory", str(self.config.devices_path))
        grid.add_row("Min severity", self.config.min_severity)
        grid.add_row("Exports", exports)
        grid.add_row("Reports", str(self.config.reports_dir))
        grid.add_row("Log file", str(self.config.log_file))
        return Panel(
            grid,
            title=Text(" Runtime configuration ", style=f"bold {NEON_MAGENTA}"),
            border_style=NEON_PURPLE,
            box=box.ROUNDED,
        )

    @staticmethod
    def _summaries(ctx: PipelineContext) -> dict[str, str]:
        online = sum(1 for d in ctx.devices if d.status == "online")
        critical = ctx.severity_counts()["Critical"]
        score = ctx.plan.risk_score if ctx.plan else 0
        return {
            "Device": f"{len(ctx.devices)} devices, {online} online",
            "Security": f"{len(ctx.findings)} findings, {critical} critical",
            "Research": f"{len(ctx.research)} advisories correlated",
            "Automation": f"risk score {score}/100",
            "Report": f"saved {ctx.report_path.name}" if ctx.report_path else "not saved",
        }

    def _tree_entries(self, ctx: PipelineContext) -> list[dict]:
        summaries = self._summaries(ctx)
        return [
            {
                "name": agent.NAME,
                "role": agent.ROLE,
                "color": agent.COLOR,
                "icon": agent.ICON,
                "elapsed": ctx.timings.get(agent.NAME, 0.0),
                "summary": summaries.get(agent.NAME, ""),
            }
            for agent in self.pipeline
        ]

    def launch(self, show_banner: bool = True) -> PipelineContext:
        """Full interactive run: banner, boot, pipeline, dashboard."""
        if show_banner:
            self.console.print(build_banner(APP_NAME, APP_SUBTITLE, APP_VERSION, self.config.effective_mode))
        for warning in self.config.config_warnings():
            self.console.print(Text(f"▲ {warning}", style="warning"))

        with self.console.status(Text("Booting agent mesh…", style=NEON_CYAN), spinner="dots", spinner_style=NEON_MAGENTA):
            time.sleep(self.config.step_delay * 6)
        self.console.print(self._config_panel())

        ctx = self.execute(PipelineContext(mode=self.config.effective_mode))

        self.console.print()
        self.console.print(risk_dashboard(ctx))
        self.console.print(pipeline_tree(self._tree_entries(ctx)))
        self._print_footer(ctx)
        return ctx

    def _print_footer(self, ctx: PipelineContext) -> None:
        body = Text()
        body.append("Report   ", style=f"bold {NEON_CYAN}")
        body.append(f"{ctx.report_path}\n")
        for kind, path in ctx.exports.items():
            body.append(f"{kind.upper():<8} ", style=f"bold {NEON_CYAN}")
            body.append(f"{path}\n")
        body.append("Log      ", style=f"bold {NEON_CYAN}")
        body.append(f"{self.config.log_file}\n")
        body.append("\nRe-run after remediation to verify the risk score improves.", style=MUTED)
        self.console.print(
            Panel(body, title=Text(" ✔ MISSION COMPLETE ", style=f"bold {NEON_GREEN}"), border_style=NEON_GREEN, box=box.DOUBLE)
        )
