"""Domain models shared by every SentinelAI agent."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any

from utils.helper import SEVERITY_ORDER, SEVERITY_WEIGHTS


class Severity(str, Enum):
    """Finding severity. Always use ``.value`` for display."""

    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

    @property
    def weight(self) -> int:
        return SEVERITY_WEIGHTS[self.value]

    @property
    def rank(self) -> int:
        """Higher is more severe (Low=1 ... Critical=4)."""
        return len(SEVERITY_ORDER) - SEVERITY_ORDER.index(self.value)

    @classmethod
    def parse(cls, value: "str | Severity") -> "Severity":
        if isinstance(value, cls):
            return value
        text = str(value).strip().lower()
        for member in cls:
            if member.value.lower() == text:
                return member
        raise ValueError(f"Unknown severity: {value!r}")


def cvss_to_severity(score: float) -> Severity:
    """Map a CVSS v3 base score to a qualitative severity."""
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


@dataclass
class Device:
    """A monitored IoT device. The password is hidden from ``repr`` and exports."""

    id: str
    name: str
    type: str = "Unknown"
    ip: str = "0.0.0.0"
    mac: str = "00:00:00:00:00:00"
    firmware: str = "0.0.0"
    latest_firmware: str = "0.0.0"
    status: str = "unknown"
    battery: int | None = None
    last_seen: str = ""
    location: str = "Unknown"
    risk_level: str = "Low"
    cpu_usage: float = 0.0
    open_ports: list[int] = field(default_factory=list)
    username: str = ""
    password: str = field(default="", repr=False)
    encrypted_comm: bool = True
    protocol: str = "unknown"

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Device":
        auth = data.get("auth") or {}
        firmware = str(data.get("firmware", "0.0.0"))
        battery = data.get("battery")
        return cls(
            id=str(data["id"]),
            name=str(data["name"]),
            type=str(data.get("type", "Unknown")),
            ip=str(data.get("ip", "0.0.0.0")),
            mac=str(data.get("mac", "00:00:00:00:00:00")),
            firmware=firmware,
            latest_firmware=str(data.get("latest_firmware", firmware)),
            status=str(data.get("status", "unknown")).lower(),
            battery=int(battery) if battery is not None else None,
            last_seen=str(data.get("last_seen", "")),
            location=str(data.get("location", "Unknown")),
            risk_level=str(data.get("risk_level", "Low")),
            cpu_usage=float(data.get("cpu_usage", 0.0)),
            open_ports=[int(p) for p in data.get("open_ports", [])],
            username=str(auth.get("username", "")),
            password=str(auth.get("password", "")),
            encrypted_comm=bool(data.get("encrypted_comm", True)),
            protocol=str(data.get("protocol", "unknown")),
        )

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["password"] = "********" if self.password else ""  # never export secrets
        return data


@dataclass
class Finding:
    """A single security finding raised against a device."""

    id: str
    code: str
    device_id: str
    device_name: str
    title: str
    severity: Severity
    detail: str = ""
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class Research:
    """Knowledge-base advisory correlated with one or more findings."""

    code: str
    title: str
    description: str
    risk: str
    recommended_fix: str
    reference: str
    mitigation: str
    cvss: float
    cwe: str = ""
    affected_devices: list[str] = field(default_factory=list)
    analyst_note: str = ""

    @property
    def cvss_severity(self) -> Severity:
        return cvss_to_severity(self.cvss)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["cvss_severity"] = self.cvss_severity.value
        return data


@dataclass
class AutomationPlan:
    """Remediation plan produced by the Automation Agent."""

    immediate_actions: list[str] = field(default_factory=list)
    future_improvements: list[str] = field(default_factory=list)
    maintenance_schedule: list[dict[str, str]] = field(default_factory=list)
    checklist: list[dict[str, str]] = field(default_factory=list)
    risk_score: int = 0
    risk_level: Severity = Severity.LOW

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["risk_level"] = self.risk_level.value
        return data


@dataclass
class PipelineContext:
    """Mutable state passed from agent to agent."""

    devices: list[Device] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    research: list[Research] = field(default_factory=list)
    alerts: list[dict[str, Any]] = field(default_factory=list)
    plan: AutomationPlan | None = None
    executive_summary: str = ""
    report_markdown: str = ""
    report_path: Path | None = None
    exports: dict[str, Path] = field(default_factory=dict)
    timings: dict[str, float] = field(default_factory=dict)
    mode: str = "offline"
    started_at: datetime = field(default_factory=datetime.now)

    def severity_counts(self) -> dict[str, int]:
        counts = {name: 0 for name in SEVERITY_ORDER}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def findings_for(self, device_id: str) -> list[Finding]:
        return [f for f in self.findings if f.device_id == device_id]

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.started_at.isoformat(timespec="seconds"),
            "mode": self.mode,
            "risk": (
                {"score": self.plan.risk_score, "level": self.plan.risk_level.value}
                if self.plan
                else None
            ),
            "summary": {
                "devices": len(self.devices),
                "findings": len(self.findings),
                "severity_counts": self.severity_counts(),
            },
            "devices": [d.to_dict() for d in self.devices],
            "findings": [f.to_dict() for f in self.findings],
            "research": [r.to_dict() for r in self.research],
            "alerts": self.alerts,
            "plan": self.plan.to_dict() if self.plan else None,
            "timings": {k: round(v, 3) for k, v in self.timings.items()},
        }
