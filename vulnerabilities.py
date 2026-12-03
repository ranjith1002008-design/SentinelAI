{
  "vulnerabilities": {
    "DEFAULT_CREDENTIALS": {
      "title": "Default credentials in use",
      "description": "The device still accepts the factory username and password published in vendor manuals and public wordlists.",
      "risk": "Botnets such as Mirai scan the internet for these logins and gain full administrative control within seconds.",
      "recommended_fix": "Force a unique credential change at provisioning and remove or disable all factory accounts.",
      "mitigation": "Restrict management interfaces to a dedicated VLAN, require MFA on gateways and alert on repeated authentication failures.",
      "reference": "https://cwe.mitre.org/data/definitions/1392.html",
      "cvss": 9.8,
      "cwe": "CWE-1392"
    },
    "WEAK_PASSWORD": {
      "title": "Weak password",
      "description": "The device account uses a short, common or low-entropy password that can be guessed or brute-forced.",
      "risk": "Credential stuffing and dictionary attacks can compromise the device and pivot to neighbouring systems.",
      "recommended_fix": "Enforce passphrases of 16+ characters, unique per device, stored in a secrets manager.",
      "mitigation": "Enable account lockout and rate limiting, and disable remote management where it is not needed.",
      "reference": "https://cwe.mitre.org/data/definitions/521.html",
      "cvss": 8.1,
      "cwe": "CWE-521"
    },
    "OPEN_PORT": {
      "title": "Risky network service exposed",
      "description": "Legacy or sensitive services such as Telnet, VNC, SMB or RTSP are reachable on the device.",
      "risk": "Exposed services widen the attack surface and often transmit credentials or video in cleartext.",
      "recommended_fix": "Disable unused services and expose only what is required, preferably behind a VPN or bastion host.",
      "mitigation": "Apply default-deny firewall rules, segment IoT devices and run periodic port audits.",
      "reference": "https://owasp.org/www-project-internet-of-things/",
      "cvss": 7.5,
      "cwe": "CWE-284"
    },
    "OUTDATED_FIRMWARE": {
      "title": "Outdated firmware",
      "description": "The device runs a firmware release older than the latest vendor version and may lack security patches.",
      "risk": "Known vulnerabilities in outdated firmware are quickly weaponised by automated exploit kits.",
      "recommended_fix": "Update to the latest vendor-signed firmware and verify integrity before and after the update.",
      "mitigation": "Use staged rollouts with rollback, subscribe to vendor advisories and isolate devices that cannot be patched.",
      "reference": "https://cwe.mitre.org/data/definitions/1104.html",
      "cvss": 7.3,
      "cwe": "CWE-1104"
    },
    "DEVICE_OFFLINE": {
      "title": "Device offline",
      "description": "The device has stopped reporting, which may indicate power loss, network failure, tampering or compromise.",
      "risk": "Silent devices create monitoring blind spots and may hide physical tampering or denial-of-service attacks.",
      "recommended_fix": "Verify power and connectivity, inspect the device physically and replace depleted batteries.",
      "mitigation": "Add heartbeat monitoring with automatic ticketing and redundant sensors for critical areas.",
      "reference": "https://csrc.nist.gov/pubs/ir/8259/final",
      "cvss": 4.3,
      "cwe": "CWE-693"
    },
    "HIGH_CPU": {
      "title": "High CPU usage",
      "description": "Sustained high CPU load on a constrained device can indicate malware, cryptomining or a runaway process.",
      "risk": "Resource exhaustion degrades availability and may be a symptom of a compromised device.",
      "recommended_fix": "Identify the offending process, restart the service and reflash the device if compromise is suspected.",
      "mitigation": "Baseline normal resource usage and alert on deviations; apply process allow-listing where possible.",
      "reference": "https://cwe.mitre.org/data/definitions/400.html",
      "cvss": 5.3,
      "cwe": "CWE-400"
    },
    "UNENCRYPTED_COMM": {
      "title": "Unencrypted communication",
      "description": "The device exchanges data over a protocol without TLS/DTLS, exposing traffic to interception and tampering.",
      "risk": "Attackers on the same network can read telemetry, steal credentials or inject malicious commands.",
      "recommended_fix": "Enable TLS or DTLS with certificate validation, for example MQTT over TLS or HTTPS.",
      "mitigation": "Tunnel traffic through a VPN and use network segmentation until encryption can be enabled.",
      "reference": "https://cwe.mitre.org/data/definitions/319.html",
      "cvss": 7.4,
      "cwe": "CWE-319"
    }
  }
}
