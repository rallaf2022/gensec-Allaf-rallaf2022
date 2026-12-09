"""Detection rules for LogSentinel.

Every rule here works only on the parsed events. The rules are simple
thresholds on purpose: they are easy to explain, easy to test, and
they do not guess. Each finding names the MITRE ATT&CK technique it
lines up with, using a small built-in table.
"""

from collections import Counter, defaultdict

# How many failed SSH logins from one IP count as a brute force attack.
BRUTE_FORCE_THRESHOLD = 5
# How many different "not found" paths from one IP count as probing.
PROBE_THRESHOLD = 4

# Paths attackers commonly probe on web servers that should not exist.
SUSPICIOUS_PATH_PARTS = (
    "/.env", "/wp-admin", "/wp-login", "phpmyadmin", "/.git",
    "/etc/passwd", "cmd=", "/shell", "xmlrpc.php",
)
# User agent fragments left by common scanning tools.
SCANNER_AGENT_PARTS = ("sqlmap", "nikto", "nmap", "masscan", "zgrab", "gobuster")

# MITRE ATT&CK mapping used in the report.
MITRE = {
    "brute_force": ("T1110", "Brute Force", "Credential Access"),
    "success_after_failures": ("T1110", "Brute Force", "Credential Access"),
    "invalid_user_scan": ("T1110.001", "Brute Force: Password Guessing",
                          "Credential Access"),
    "web_probing": ("T1595.002", "Active Scanning: Vulnerability Scanning",
                    "Reconnaissance"),
    "suspicious_path": ("T1190", "Exploit Public-Facing Application",
                        "Initial Access"),
    "scanner_agent": ("T1595.002", "Active Scanning: Vulnerability Scanning",
                      "Reconnaissance"),
}


def _finding(kind, ip, detail, count):
    """Build one finding dict with its MITRE technique attached."""
    technique_id, technique_name, tactic = MITRE[kind]
    return {"kind": kind, "ip": ip, "detail": detail, "count": count,
            "mitre_id": technique_id, "mitre_name": technique_name,
            "mitre_tactic": tactic}


def detect(events):
    """Run all detection rules over a list of parsed events.

    Args:
        events: Event dicts produced by log_parser.

    Returns:
        A list of finding dicts, most serious first (highest count).
    """
    findings = []

    ssh_fails = Counter()
    ssh_users = defaultdict(set)
    invalid_users = Counter()
    success_ips = set()
    for event in events:
        if event["kind"] == "ssh_fail":
            ssh_fails[event["ip"]] += 1
            ssh_users[event["ip"]].add(event.get("user"))
        elif event["kind"] == "ssh_invalid_user":
            invalid_users[event["ip"]] += 1
        elif event["kind"] == "ssh_success":
            success_ips.add(event["ip"])

    for ip, count in ssh_fails.items():
        if count >= BRUTE_FORCE_THRESHOLD:
            users = ", ".join(sorted(ssh_users[ip]))
            findings.append(_finding(
                "brute_force", ip,
                f"{count} failed SSH logins against user(s): {users}", count))
            if ip in success_ips:
                findings.append(_finding(
                    "success_after_failures", ip,
                    "This IP later logged in successfully. Treat this as a "
                    "possible compromised account and check it first.", count))

    for ip, count in invalid_users.items():
        if count >= 3:
            findings.append(_finding(
                "invalid_user_scan", ip,
                f"{count} login attempts for users that do not exist", count))

    not_found_paths = defaultdict(set)
    suspicious_paths = defaultdict(set)
    scanner_agents = {}
    for event in events:
        if event["kind"] != "http_request":
            continue
        lowered = event["path"].lower()
        if any(part in lowered for part in SUSPICIOUS_PATH_PARTS):
            suspicious_paths[event["ip"]].add(event["path"])
        agent = event.get("agent", "").lower()
        if any(part in agent for part in SCANNER_AGENT_PARTS):
            scanner_agents[event["ip"]] = event.get("agent")
        if event["status"] == 404:
            not_found_paths[event["ip"]].add(event["path"])

    for ip, paths in suspicious_paths.items():
        findings.append(_finding(
            "suspicious_path", ip,
            "Requested suspicious path(s): " + ", ".join(sorted(paths)),
            len(paths)))
    for ip, agent in scanner_agents.items():
        findings.append(_finding(
            "scanner_agent", ip,
            f"Scanning tool user agent: {agent}", 1))

    for ip, paths in not_found_paths.items():
        if len(paths) >= PROBE_THRESHOLD:
            findings.append(_finding(
                "web_probing", ip,
                f"Probed {len(paths)} different paths that returned 404",
                len(paths)))

    findings.sort(key=lambda item: item["count"], reverse=True)
    return findings
