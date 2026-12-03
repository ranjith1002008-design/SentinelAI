"""Shared pytest fixtures."""
from __future__ import annotations

import io

import pytest
from rich.console import Console

from agents.automation_agent import AutomationAgent
from agents.device_agent import DeviceAgent
from agents.models import PipelineContext
from agents.research_agent import ResearchAgent
from agents.security_agent import SecurityAgent
from config import Config
from utils.colors import CYBER_THEME


@pytest.fixture
def config(tmp_path) -> Config:
    return Config(
        mode="offline",
        step_delay=0.0,
        reports_dir=tmp_path / "reports",
        logs_dir=tmp_path / "logs",
    )


@pytest.fixture
def console() -> Console:
    return Console(file=io.StringIO(), width=140, theme=CYBER_THEME)


@pytest.fixture
def analysed_ctx(config, console) -> PipelineContext:
    ctx = PipelineContext()
    for agent_cls in (DeviceAgent, SecurityAgent, ResearchAgent, AutomationAgent):
        ctx = agent_cls(config, console).run(ctx)
    return ctx
