"""Tests for the agent pipeline."""
from __future__ import annotations

import json
from dataclasses import replace

import pytest

from agents.automation_agent import AutomationAgent
from agents.coordinator import Coordinator, PipelineError
from agents.device_agent import DeviceAgent
from agents.models import PipelineContext, Severity
from agents.research_agent import ResearchAgent
from agents.security_agent import SecurityAgent


def test_device_agent_loads_inventory(config, console):
    ctx = DeviceAgent(config, console).run(PipelineContext())
    assert len(ctx.devices) == 8
    assert sum(1 for d in ctx.devices if d.status == "offline") == 1
    assert all(d.ip and d.mac for d in ctx.devices)


def test_device_agent_skips_malformed_records(config, console, tmp_path):
    path = tmp_path / "devices.json"
    path.write_text(
        json.dumps({"devices": [{"id": "ok-1", "name": "Good Node"}, {"id": "broken"}]}),
        encoding="utf-8",
    )
    agent = DeviceAgent(replace(config, devices_file=path), console)
    ctx = agent.run(PipelineContext())
    assert [d.id for d in ctx.devices] == ["ok-1"]


def test_device_agent_missing_file_raises(config, console, tmp_path):
    agent = DeviceAgent(replace(config, devices_file=tmp_path / "nope.json"), console)
    with pytest.raises(FileNotFoundError):
        agent.run(PipelineContext())


def test_security_findings_sorted_and_numbered(analysed_ctx):
    findings = analysed_ctx.findings
    assert findings, "expected findings from the demo data"
    ranks = [f.severity.rank for f in findings]
    assert ranks == sorted(ranks, reverse=True)
    assert findings[0].id == "SEC-001"
    assert len({f.id for f in findings}) == len(findings)


def test_research_covers_every_finding_code(analysed_ctx):
    codes = {f.code for f in analysed_ctx.findings}
    researched = {r.code for r in analysed_ctx.research}
    assert codes == researched
    for entry in analysed_ctx.research:
        assert entry.description and entry.risk and entry.recommended_fix
        assert entry.reference.startswith("http")
        assert 0 < entry.cvss <= 10
        assert entry.affected_devices


def test_automation_plan_is_complete(analysed_ctx):
    plan = analysed_ctx.plan
    assert plan is not None
    assert plan.immediate_actions and plan.future_improvements
    assert plan.maintenance_schedule and plan.checklist
    assert 0 < plan.risk_score <= 100
    assert isinstance(plan.risk_level, Severity)
    assert plan.immediate_actions[0].startswith("CRITICAL")


def test_automation_with_no_findings(config, console):
    ctx = PipelineContext()
    ctx = AutomationAgent(config, console).run(ctx)
    assert ctx.plan.risk_score == 0
    assert "No immediate actions" in ctx.plan.immediate_actions[0]


def test_min_severity_filter(config, console):
    strict = replace(config, min_severity="Critical")
    ctx = DeviceAgent(strict, console).run(PipelineContext())
    ctx = SecurityAgent(strict, console).run(ctx)
    assert ctx.findings
    assert all(f.severity is Severity.CRITICAL for f in ctx.findings)


def test_research_unknown_code_uses_generic_entry(analysed_ctx, config, console):
    analysed_ctx.findings[0].code = "SOMETHING_NEW"
    ctx = ResearchAgent(config, console).run(analysed_ctx)
    assert any(r.code == "SOMETHING_NEW" for r in ctx.research)


def test_coordinator_end_to_end(config, console):
    config = replace(config, export_formats=("all",))
    ctx = Coordinator(config, console).launch()
    assert ctx.report_path and ctx.report_path.exists()
    assert set(ctx.exports) == {"json", "csv"}
    assert (config.logs_dir / "sentinel.log").exists()
    assert set(ctx.timings) >= {"Device", "Security", "Research", "Automation", "Report", "Coordinator"}


def test_coordinator_wraps_agent_failure(config, console, tmp_path):
    broken = replace(config, devices_file=tmp_path / "missing.json")
    with pytest.raises(PipelineError):
        Coordinator(broken, console).launch()
