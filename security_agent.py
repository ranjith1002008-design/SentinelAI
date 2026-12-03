"""Security Agent: analyses devices and produces severity-rated findings."""
from __future__ import annotations

from dataclasses import dataclass

from agents.base_agent import BaseAgent
from agents.models import Device, Finding, PipelineContext, Severity
from utils.colors import NEON_ORANGE
from utils.formatter import findings_table
from utils.helper import hours_since, load_json, version_gap

DEFAULT_CREDENTIALS = {
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "12345"),
    ("admin", "1234"),
    ("admin", ""),
    ("root", "root"),
    ("root", "toor"),
    ("root", "admin"),
    ("pi", "raspberry"),
    ("user", "user"),
    ("guest", "guest"),
}

COMMON_PASSWORDS = {
    "123456", "12345678", "password", "password1", "qwerty", "letmein",
    "welcome1", "admin123", "iloveyou", "abc123", "changeme",
}

RISKY_PORTS: dict[int, tuple[str, Severity]] = {
    21: ("FTP", Severity.HIGH),
    23: ("Telnet", Severity.CRITICAL),
    445: ("SMB", Severity.HIGH),
    554: ("RTSP", Severity.MEDIUM),
    1883: ("MQTT plaintext", Severity.MEDIUM),
    3389: ("RDP", Severity.HIGH),
    5900: ("VNC", Severity.HIGH),
    8080: ("HTTP-alt", Severity.LOW),
}

_FIRMWARE_SEVERITY = {"major": Severity.HIGH, "minor": Severity.MEDIUM, "patch": Severity.LOW}


def is_default_credentials(username: str, password: str) -> bool:
    return (username.strip().lower(), password.strip().lower()) in DEFAULT_CREDENTIALS


def is_weak_password(password: str) -> bool:
    """Weak if empty, common, shorter than 10 chars or using < 3 character classes."""
    if not password or password.lower() in COMMON_PASSWORDS or len(password) < 10:
        return True
    classes = sum(
        (
            any(c.islower() for c in password),
            any(c.isupper() for c in password),
            any(c.isdigit() for c in password),
            any(not c.isalnum() for c in password),
        )
    )
    return classes < 3


@dataclass(frozen=True)
class Hit:
    code: str
    severity: Severity
    title: str
    detail: str
    evidence: str


class SecurityAgent(BaseAgent):
    NAME = "Security"
    ROLE = "Vulnerability detection & severity scoring"
    COLOR = NEON_ORANGE
    ICON = "◆"

    # ------------------------------------------------------------------ checks
    @staticmethod
    def _check_credentials(device: Device) -> list[Hit]:
        if is_default_credentials(device.username, device.password):
            return [
                Hit(
                    "DEFAULT_CREDENTIALS",
                    Severity.CRITICAL,
                    "Default credentials in use",
                    f"{device.name} accepts vendor-default credentials.",
                    f"Account '{device.username}' uses a factory-default password",
                )
            ]
        if is_weak_password(device.password):
            return [
                Hit(
                    "WEAK_PASSWORD",
                    Severity.HIGH,
                    "Weak password",
                    f"{device.name} uses a password that fails the complexity policy.",
                    f"Account '{device.username}' password is short, common or low-entropy",
                )
            ]
        return []

    @staticmethod
    def _check_ports(device: Device) -> list[Hit]:
        hits: list[Hit] = []
        for port in sorted(device.open_ports):
            if port in RISKY_PORTS:
                service, severity = RISKY_PORTS[port]
                hits.append(
                    Hit(
                        "OPEN_PORT",
                        severity,
                        f"Risky port {port}/{service} exposed",
                        f"{service} is reachable on {device.name}.",
                        f"Port {port}/tcp open",
                    )
                )
        return hits

    @staticmethod
    def _check_firmware(device: Device) -> list[Hit]:
        gap = version_gap(device.firmware, device.latest_firmware)
        if gap == "none":
            return []
        return [
            Hit(
                "OUTDATED_FIRMWARE",
                _FIRMWARE_SEVERITY[gap],
                "Outdated firmware",
                f"{device.name} is behind the latest vendor release.",
                f"Running {device.firmware}, latest {device.latest_firmware} ({gap} release behind)",
            )
        ]

    @staticmethod
    def _check_status(device: Device) -> list[Hit]:
        if device.status != "offline":
            return []
        hours = hours_since(device.last_seen)
        severity = Severity.MEDIUM if hours is not None and hours > 48 else Severity.LOW
        return [
            Hit(
                "DEVICE_OFFLINE",
                severity,
                "Device offline",
                f"{device.name} has stopped reporting.",
                f"Last seen {device.last_seen or 'unknown'}",
            )
        ]

    @staticmethod
    def _check_cpu(device: Device) -> list[Hit]:
        if device.cpu_usage >= 95:
            severity = Severity.HIGH
        elif device.cpu_usage >= 85:
            severity = Severity.MEDIUM
        else:
            return []
        return [
            Hit(
                "HIGH_CPU",
                severity,
                "High CPU usage",
                f"{device.name} shows sustained high CPU load.",
                f"CPU at {device.cpu_usage:.1f}%",
            )
        ]

    @staticmethod
    def _check_encryption(device: Device) -> list[Hit]:
        if device.encrypted_comm:
            return []
        sensitive = any(key in device.type.lower() for key in ("camera", "lock"))
        return [
            Hit(
                "UNENCRYPTED_COMM",
                Severity.HIGH if sensitive else Severity.MEDIUM,
                "Unencrypted communication",
                f"{device.name} exchanges data without transport encryption.",
                f"Protocol {device.protocol} without TLS/DTLS",
            )
        ]

    # --------------------------------------------------------------- public API
    def analyze_device(self, device: Device) -> list[Finding]:
        """Run every check against one device (IDs are assigned later)."""
        hits: list[Hit] = []
        for check in (
            self._check_credentials,
            self._check_ports,
            self._check_firmware,
            self._check_status,
            self._check_cpu,
            self._check_encryption,
        ):
            hits.extend(check(device))
        return [
            Finding(
                id="",
                code=hit.code,
                device_id=device.id,
                device_name=device.name,
                title=hit.title,
                severity=hit.severity,
                detail=hit.detail,
                evidence=hit.evidence,
            )
            for hit in hits
        ]

    def _load_alerts(self) -> list[dict]:
        try:
            raw = load_json(self.config.alerts_path)
        except (FileNotFoundError, ValueError) as exc:
            self.log(f"Alert history unavailable: {exc}", "warning")
            return []
        alerts = raw.get("alerts", []) if isinstance(raw, dict) else raw
        return sorted(alerts, key=lambda a: str(a.get("timestamp", "")), reverse=True)

    def run(self, ctx: PipelineContext) -> PipelineContext:
        minimum = Severity.parse(self.config.min_severity)
        findings: list[Finding] = []

        for device in self.track(ctx.devices, "Scanning devices"):
            found = [f for f in self.analyze_device(device) if f.severity.rank >= minimum.rank]
            if found:
                worst = max(found, key=lambda f: f.severity.rank).severity
                level = "error" if worst is Severity.CRITICAL else "warning"
                self.log(f"{device.name}: {len(found)} finding(s), worst {worst.value}", level)
            else:
                self.log(f"{device.name}: no findings", "success")
            findings.extend(found)

        findings.sort(key=lambda f: (-f.severity.rank, f.device_name, f.code))
        for index, finding in enumerate(findings, start=1):
            finding.id = f"SEC-{index:03d}"
        ctx.findings = findings
        ctx.alerts = self._load_alerts()

        if findings:
            self.console.print(findings_table(findings))
        counts = ctx.severity_counts()
        self.log(
            "Findings: "
            + ", ".join(f"{count} {name}" for name, count in counts.items())
            + f" | {len(ctx.alerts)} historical alerts loaded"
        )
        return ctx
