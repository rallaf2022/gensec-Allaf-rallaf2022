"""Tests for the local parts of LogSentinel (no network needed).

Run with:  python -m pytest tests/ -q
       or:  python tests/test_logsentinel.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import detections
import log_parser

SAMPLES = Path(__file__).resolve().parent.parent / "sample_logs"


def test_auth_log_parses():
    """The sample auth log produces fail, success and invalid events."""
    events = log_parser.load_log_file(SAMPLES / "auth.log")
    kinds = {event["kind"] for event in events}
    assert "ssh_fail" in kinds
    assert "ssh_success" in kinds
    assert "ssh_invalid_user" in kinds
    assert len(events) == 25


def test_access_log_parses():
    """The sample access log produces http_request events."""
    events = log_parser.load_log_file(SAMPLES / "access.log")
    assert len(events) == 11
    assert all(event["kind"] == "http_request" for event in events)


def test_brute_force_found():
    """The heavy SSH guesser in the sample log is flagged."""
    events = log_parser.load_log_file(SAMPLES / "auth.log")
    findings = detections.detect(events)
    kinds = {(f["kind"], f["ip"]) for f in findings}
    assert ("brute_force", "45.155.205.233") in kinds
    assert ("success_after_failures", "193.32.162.159") in kinds


def test_web_probing_found():
    """The sqlmap probing in the sample access log is flagged."""
    events = log_parser.load_log_file(SAMPLES / "access.log")
    findings = detections.detect(events)
    kinds = {f["kind"] for f in findings}
    assert "suspicious_path" in kinds
    assert "scanner_agent" in kinds
    assert "web_probing" in kinds


def test_clean_ip_not_flagged():
    """The normal admin IP (one typo failure) is never a finding."""
    events = log_parser.load_log_file(SAMPLES / "auth.log")
    findings = detections.detect(events)
    assert all(f["ip"] != "98.76.54.32" for f in findings)


if __name__ == "__main__":
    test_auth_log_parses()
    test_access_log_parses()
    test_brute_force_found()
    test_web_probing_found()
    test_clean_ip_not_flagged()
    print("All tests passed.")
