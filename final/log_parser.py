"""Log parsing for LogSentinel.

This module reads two common log formats and turns every line into a
plain dictionary ("event") that the rest of the program can work with:

* Linux auth logs (sshd lines from /var/log/auth.log or secure)
* Apache / Nginx combined access logs

No network calls happen here. Parsing is local and deterministic, so
the same log file always produces the same events.
"""

import re
from datetime import datetime

# Example sshd lines this module understands:
#   Dec  8 09:14:02 server sshd[1234]: Failed password for root from 1.2.3.4 port 22 ssh2
#   Dec  8 09:15:44 server sshd[1235]: Accepted password for rayyan from 5.6.7.8 port 22 ssh2
SSH_FAIL = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from "
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port \d+"
)
SSH_OK = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from "
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port \d+"
)
SSH_INVALID_USER = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port \d+"
)

# Example access log line (combined format):
#   1.2.3.4 - - [08/Dec/2026:09:14:02 -0500] "GET /login HTTP/1.1" 404 512 "-" "curl/8.0"
ACCESS = re.compile(
    r'^(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" (?P<status>\d{3}) \S+ '
    r'"[^"]*" "(?P<agent>[^"]*)"'
)

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def _parse_syslog_time(line, year):
    """Pull a datetime out of a syslog style 'Dec  8 09:14:02' prefix.

    Args:
        line: One raw auth log line.
        year: Year to assume, because syslog timestamps have no year.

    Returns:
        A datetime, or None if the line does not start with a timestamp.
    """
    parts = line.split()
    if len(parts) < 3 or parts[0] not in MONTHS:
        return None
    try:
        clock = datetime.strptime(parts[2], "%H:%M:%S")
        return datetime(year, MONTHS[parts[0]], int(parts[1]),
                        clock.hour, clock.minute, clock.second)
    except ValueError:
        return None


def parse_auth_log(text, year=2026):
    """Parse sshd auth log text into a list of events.

    Args:
        text: The full text of an auth log file.
        year: Year assumed for the syslog timestamps.

    Returns:
        A list of event dicts with keys: time, kind, user, ip, source.
        kind is one of: ssh_fail, ssh_success, ssh_invalid_user.
    """
    events = []
    for line in text.splitlines():
        when = _parse_syslog_time(line, year)
        match = SSH_FAIL.search(line)
        if match:
            events.append({"time": when, "kind": "ssh_fail",
                           "user": match.group("user"),
                           "ip": match.group("ip"), "source": "auth"})
            continue
        match = SSH_OK.search(line)
        if match:
            events.append({"time": when, "kind": "ssh_success",
                           "user": match.group("user"),
                           "ip": match.group("ip"), "source": "auth"})
            continue
        match = SSH_INVALID_USER.search(line)
        if match:
            events.append({"time": when, "kind": "ssh_invalid_user",
                           "user": match.group("user"),
                           "ip": match.group("ip"), "source": "auth"})
    return events


def parse_access_log(text):
    """Parse Apache/Nginx combined access log text into events.

    Args:
        text: The full text of an access log file.

    Returns:
        A list of event dicts with keys: time, kind, ip, method, path,
        status, agent, source. kind is always http_request.
    """
    events = []
    for line in text.splitlines():
        match = ACCESS.match(line.strip())
        if not match:
            continue
        try:
            when = datetime.strptime(match.group("time"),
                                     "%d/%b/%Y:%H:%M:%S %z")
            when = when.replace(tzinfo=None)
        except ValueError:
            when = None
        events.append({"time": when, "kind": "http_request",
                       "ip": match.group("ip"),
                       "method": match.group("method"),
                       "path": match.group("path"),
                       "status": int(match.group("status")),
                       "agent": match.group("agent"), "source": "access"})
    return events


def load_log_file(path):
    """Load one log file and return its events, auto-detecting format.

    A file is treated as an access log if its first matching lines use
    the combined format, otherwise it is treated as an auth log.

    Args:
        path: Path to the log file.

    Returns:
        A list of event dicts (possibly empty).
    """
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        text = handle.read()
    access_events = parse_access_log(text)
    auth_events = parse_auth_log(text)
    # Whichever parser understood more lines wins.
    return access_events if len(access_events) >= len(auth_events) else auth_events
