"""Automation Agent: turns findings into an actionable remediation plan."""
from __future__ import annotations

from agents.base_agent import BaseAgent
from agents.models import AutomationPlan, Finding, PipelineContext, Severity
from utils.colors import NEON_GREEN
from utils.formatter import plan_panel
from utils.helper import compute_risk_score, score_band

IMMEDIATE_ACTIONS = {
    "DEFAULT_CREDENTIALS": "Rotate default credentials on {devices} and disable shared admin accounts.",
    "WEAK_PASSWORD": "Replace weak passwords on {devices} with unique passphrases of 16+ characters.",
    "OPEN_PORT": "Close or firewall risky exposed services on {devices} (Telnet, VNC and SMB first).",
    "OUTDATED_FIRMWARE": "Schedule firmware updates for {devices} in the next maintenance window.",
    "UNENCRYPTED_COMM": "Enable TLS/DTLS, or tunnel traffic through a VPN, for {devices}.",
    "HIGH_CPU": "Investigate abnormal CPU load on {devices} for malware or runaway processes.",
    "DEVICE_OFFLINE": "Verify power, connectivity and physical integrity of {devices}; replace batteries if low.",
}

BASE_IMPROVEMENTS = [
    "Place all IoT devices on a dedicated VLAN with default-deny firewall rules.",
    "Centralise logging and forward device events to a SIEM for correlation.",
    "Adopt a signed-firmware OTA update pipeline with staged rollouts.",
    "Maintain an up-to-date asset inventory and software bill of materials (SBOM).",
]

CONDITIONAL_IMPROVEMENTS = {
    "DEFAULT_CREDENTIALS": "Provision devices with unique per-device credentials or certificates at enrolment.",
    "WEAK_PASSWORD": "Integrate a secrets manager and enforce a password policy for device accounts.",
    "UNENCRYPTED_COMM": "Standardise on MQTT over TLS and mutual certificate authentication.",
    "HIGH_CPU": "Deploy lightweight anomaly detection to baseline CPU and traffic per device.",
    "DEVICE_OFFLINE": "Add heartbeat monitoring with automatic ticket creation for silent devices.",
}

MAINTENANCE_SCHEDULE = [
    {"task": "Review security alerts and device heartbeats", "frequency": "Daily", "owner": "SOC Analyst"},
    {"task": "Run a SentinelAI full network assessment", "frequency": "Weekly", "owner": "Security Engineer"},
    {"task": "Apply firmware updates and verify rollback", "frequency": "Monthly", "owner": "IoT Engineer"},
    {"task": "Audit exposed ports and firewall rules", "frequency": "Monthly", "owner": "Network Engineer"},
    {"task": "Rotate shared credentials and API tokens", "frequency": "Quarterly", "owner": "Security Engineer"},
    {"task": "Inspect batteries and check for physical tampering", "frequency": "Quarterly", "owner": "Facilities / IoT Engineer"},
    {"task": "Review segmentation and access policies", "frequency": "Quarterly", "owner": "Security Architect"},
]

CHECKLIST = [
    ("No devices use default credentials", "DEFAULT_CREDENTIALS"),
    ("Strong, unique passwords enforced", "WEAK_PASSWORD"),
    ("No risky services exposed", "OPEN_PORT"),
    ("Firmware is up to date", "OUTDATED_FIRMWARE"),
    ("All communication is encrypted", "UNENCRYPTED_COMM"),
    ("All devices online and reporting", "DEVICE_OFFLINE"),
    ("Resource usage within thresholds", "HIGH_CPU"),
]


def _device_list(findings: list[Finding]) -> str:
    names = sorted({f.device_name for f in findings})
    if len(names) > 3:
        return ", ".join(names[:3]) + f" (+{len(names) - 3} more)"
    return ", ".join(names)


class AutomationAgent(BaseAgent):
    NAME = "Automation"
    ROLE = "Remediation planning & risk scoring"
    COLOR = NEON_GREEN
    ICON = "✱"

    def build_plan(self, ctx: PipelineContext) -> AutomationPlan:
        by_code: dict[str, list[Finding]] = {}
        for finding in ctx.findings:
            by_code.setdefault(finding.code, []).append(finding)

        ordered = sorted(by_code.items(), key=lambda kv: (-max(f.severity.rank for f in kv[1]), kv[0]))
        actions: list[str] = []
        for code, items in ordered:
            worst = max(items, key=lambda f: f.severity.rank).severity
            template = IMMEDIATE_ACTIONS.get(code, "Review findings on {devices}.")
            actions.append(f"{worst.value.upper()}: " + template.format(devices=_device_list(items)))
        if not actions:
            actions.append("No immediate actions required. Continue routine monitoring.")

        improvements = [text for code, text in CONDITIONAL_IMPROVEMENTS.items() if code in by_code]
        improvements.extend(BASE_IMPROVEMENTS)

        checklist = [
            {"item": label, "status": "fail" if code in by_code else "pass"} for label, code in CHECKLIST
        ]
        checklist.append({"item": "IoT network segmentation verified (manual review)", "status": "review"})

        score = compute_risk_score(ctx.findings, len(ctx.devices))
        return AutomationPlan(
            immediate_actions=actions,
            future_improvements=improvements,
            maintenance_schedule=[dict(row) for row in MAINTENANCE_SCHEDULE],
            checklist=checklist,
            risk_score=score,
            risk_level=Severity.parse(score_band(score)),
        )

    def run(self, ctx: PipelineContext) -> PipelineContext:
        self.log("Prioritising remediation by severity")
        for _ in self.track(["actions", "improvements", "schedule", "checklist", "risk score"], "Building automation plan"):
            pass
        plan = self.build_plan(ctx)
        ctx.plan = plan
        self.log(
            f"Risk score computed: {plan.risk_score}/100 ({plan.risk_level.value})",
            "error" if plan.risk_level in (Severity.HIGH, Severity.CRITICAL) else "success",
        )
        self.console.print(plan_panel(plan))
        return ctx
