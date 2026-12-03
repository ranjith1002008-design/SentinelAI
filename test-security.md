"""Tests for security checks and scoring helpers."""
from __future__ import annotations

import pytest

from agents.models import Device, Finding, Severity
from agents.security_agent import SecurityAgent, is_default_credentials, is_weak_password
from utils.helper import compute_risk_score, parse_version, score_band, version_gap


def make_device(**overrides) -> Device:
    base = dict(
        id="t-1",
        name="Test Node",
        type="Sensor",
        username="ops",
        password="Str0ng#Passphrase-2026",
        firmware="1.0.0",
        latest_firmware="1.0.0",
        status="online",
        cpu_usage=10.0,
        open_ports=[],
        encrypted_comm=True,
        last_seen="2026-12-01T00:00:00+00:00",
    )
    base.update(overrides)
    return Device(**base)


@pytest.fixture
def agent(config, console) -> SecurityAgent:
    return SecurityAgent(config, console)


@pytest.mark.parametrize(
    "username,password",
    [("admin", "admin"), ("Admin", "PASSWORD"), ("pi", "raspberry"), ("root", "root"), ("admin", "")],
)
def test_default_credentials_detected(username, password):
    assert is_default_credentials(username, password)


def test_non_default_credentials_pass():
    assert not is_default_credentials("ops", "Str0ng#Passphrase-2026")


@pytest.mark.parametrize("password", ["", "123456", "short1A!", "alllowercaseletters", "welcome1"])
def test_weak_passwords_detected(password):
    assert is_weak_password(password)


def test_strong_password_accepted():
    assert not is_weak_password("Str0ng#Passphrase-2026")


def test_clean_device_has_no_findings(agent):
    assert agent.analyze_device(make_device()) == []


def test_default_credentials_are_critical_and_not_double_counted(agent):
    findings = agent.analyze_device(make_device(username="admin", password="admin"))
    assert [f.code for f in findings] == ["DEFAULT_CREDENTIALS"]
    assert findings[0].severity is Severity.CRITICAL


def test_weak_password_is_high(agent):
    findings = agent.analyze_device(make_device(password="Door2024"))
    assert findings[0].code == "WEAK_PASSWORD"
    assert findings[0].severity is Severity.HIGH


def test_findings_never_contain_password(agent):
    findings = agent.analyze_device(make_device(username="admin", password="admin12345X"))
    for finding in findings:
        assert "admin12345X" not in finding.evidence + finding.detail


def test_telnet_port_is_critical(agent):
    findings = agent.analyze_device(make_device(open_ports=[23, 443]))
    assert len(findings) == 1
    assert findings[0].code == "OPEN_PORT"
    assert findings[0].severity is Severity.CRITICAL


@pytest.mark.parametrize(
    "current,latest,expected",
    [("1.0.0", "2.0.0", Severity.HIGH), ("1.0.0", "1.2.0", Severity.MEDIUM), ("1.0.0", "1.0.3", Severity.LOW)],
)
def test_outdated_firmware_severity(agent, current, latest, expected):
    findings = agent.analyze_device(make_device(firmware=current, latest_firmware=latest))
    assert len(findings) == 1
    assert findings[0].code == "OUTDATED_FIRMWARE"
    assert findings[0].severity is expected


def test_long_offline_device_is_medium(agent):
    findings = agent.analyze_device(make_device(status="offline", last_seen="2020-01-01T00:00:00+00:00"))
    assert findings[0].code == "DEVICE_OFFLINE"
    assert findings[0].severity is Severity.MEDIUM


def test_offline_with_unparsable_timestamp_is_low(agent):
    findings = agent.analyze_device(make_device(status="offline", last_seen="not-a-date"))
    assert findings[0].severity is Severity.LOW


@pytest.mark.parametrize("cpu,expected", [(85.0, Severity.MEDIUM), (97.5, Severity.HIGH)])
def test_high_cpu(agent, cpu, expected):
    findings = agent.analyze_device(make_device(cpu_usage=cpu))
    assert findings[0].code == "HIGH_CPU"
    assert findings[0].severity is expected


def test_normal_cpu_is_ignored(agent):
    assert agent.analyze_device(make_device(cpu_usage=84.9)) == []


def test_unencrypted_camera_is_high_but_sensor_is_medium(agent):
    camera = agent.analyze_device(make_device(type="Camera", encrypted_comm=False))
    sensor = agent.analyze_device(make_device(type="Sensor", encrypted_comm=False))
    assert camera[0].severity is Severity.HIGH
    assert sensor[0].severity is Severity.MEDIUM


def test_severity_parse_and_ordering():
    assert Severity.parse("critical") is Severity.CRITICAL
    assert Severity.CRITICAL.rank > Severity.HIGH.rank > Severity.MEDIUM.rank > Severity.LOW.rank
    with pytest.raises(ValueError):
        Severity.parse("catastrophic")


def test_version_helpers():
    assert parse_version("v2.10.1-beta") == (2, 10, 1)
    assert version_gap("1.2.0", "1.2.0") == "none"
    assert version_gap("2.0.0", "1.9.9") == "none"
    assert version_gap("1.0", "1.0.1") == "patch"


def test_risk_score_bounds_and_bands():
    def finding(sev):
        return Finding("x", "C", "d", "D", "t", sev)

    assert compute_risk_score([], 5) == 0
    assert compute_risk_score([finding(Severity.CRITICAL)], 0) == 0
    low = compute_risk_score([finding(Severity.LOW)], 1)
    high = compute_risk_score([finding(Severity.CRITICAL)] * 5, 1)
    assert 0 < low < high == 100
    assert [score_band(s) for s in (0, 25, 50, 75)] == ["Low", "Medium", "High", "Critical"]
