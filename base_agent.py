"""Base class shared by all SentinelAI agents."""
from __future__ import annotations

import logging
import time
from abc import ABC, abstractmethod
from typing import Iterator, Sequence, TypeVar

from rich.console import Console
from rich.markup import escape
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn, TimeElapsedColumn
from rich.rule import Rule
from rich.text import Text

from agents.models import PipelineContext
from config import Config, load_config
from utils.colors import CYBER_THEME, LEVEL_ICONS, LEVEL_STYLES, MUTED, NEON_CYAN
from utils.helper import clock
from utils.logger import get_logger
from utils.security import redact

T = TypeVar("T")

_PY_LEVELS = {
    "debug": logging.DEBUG,
    "info": logging.INFO,
    "success": logging.INFO,
    "warning": logging.WARNING,
    "error": logging.ERROR,
}


class BaseAgent(ABC):
    """Common behaviour: coloured timestamped logs, progress bars and timing."""

    NAME = "Agent"
    ROLE = "Generic agent"
    COLOR = NEON_CYAN
    ICON = "◆"

    def __init__(self, config: Config | None = None, console: Console | None = None) -> None:
        self.config = config or load_config()
        self.console = console or Console(theme=CYBER_THEME)
        self.logger = get_logger(self.config.logs_dir, self.config.log_level).getChild(self.NAME.lower())

    # ------------------------------------------------------------------ logging
    def log(self, message: str, level: str = "info") -> None:
        """Write to the log file and print a coloured, timestamped console line.

        Messages are redacted so secrets can never reach the terminal or log file.
        """
        message = redact(message)
        self.logger.log(_PY_LEVELS.get(level, logging.INFO), message)
        line = Text()
        line.append(f"{clock()} ", style=MUTED)
        line.append(f"{self.ICON} {self.NAME.upper():<10} ", style=f"bold {self.COLOR}")
        line.append(f"{LEVEL_ICONS.get(level, '●')} ", style=LEVEL_STYLES.get(level, NEON_CYAN))
        line.append(message)
        self.console.print(line)

    # ----------------------------------------------------------------- progress
    def pause(self, multiplier: float = 1.0) -> None:
        delay = self.config.step_delay * multiplier
        if delay > 0:
            time.sleep(delay)

    def track(self, items: Sequence[T], description: str) -> Iterator[T]:
        """Iterate over ``items`` while rendering a themed progress bar."""
        progress = Progress(
            SpinnerColumn(style=self.COLOR),
            TextColumn("{task.description}"),
            BarColumn(complete_style=self.COLOR, finished_style=self.COLOR),
            TaskProgressColumn(),
            TimeElapsedColumn(),
            console=self.console,
            transient=True,
        )
        with progress:
            task = progress.add_task(f"{self.ICON} {escape(description)}", total=len(items))
            for item in items:
                yield item
                self.pause()
                progress.advance(task)

    # ---------------------------------------------------------------- execution
    def execute(self, ctx: PipelineContext) -> PipelineContext:
        """Run the agent with a header, timing and completion log."""
        self.console.print()
        self.console.print(
            Rule(Text(f" {self.ICON} {self.NAME.upper()} AGENT · {self.ROLE} ", style=f"bold {self.COLOR}"), style=self.COLOR, characters="━")
        )
        self.log("Agent online", "success")
        started = time.perf_counter()
        ctx = self.run(ctx)
        elapsed = time.perf_counter() - started
        ctx.timings[self.NAME] = elapsed
        self.log(f"Task completed in {elapsed:.2f}s", "success")
        return ctx

    @abstractmethod
    def run(self, ctx: PipelineContext) -> PipelineContext:
        """Perform the agent's work and return the updated context."""
