"""LogSentinel - an agentic log analysis application.

LogSentinel reads a server log file, finds attacks in it with local
detection rules, enriches the attacker IP addresses by calling a
custom MCP server (GreyNoise, Shodan InternetDB, ipwho.is, MITRE CVE),
and writes a plain incident report, a JSON report, and a recommended
blocklist.

It is the MCP client in this project: it launches
logsentinel_mcp_server.py as a subprocess and calls its tools over
the Model Context Protocol, it does not import them.

Usage:
    python app.py <logfile> [<logfile> ...] [--out DIR] [--max-ips N]

If the environment variable GOOGLE_API_KEY is set, the report also
gets a short summary written by Gemini. Without it, a built-in plain
summary is used, so the application always runs end to end.
"""

import argparse
import asyncio
import json
import os
import sys
from collections import Counter
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

import detections
import log_parser

HERE = Path(__file__).resolve().parent
SERVER_FILE = HERE / "logsentinel_mcp_server.py"


def risk_for(finding_kinds, reputation):
    """Give one IP a simple risk label: high, medium, or low.

    The label is rule based, not a guess: a successful login after
    failures is always high, a GreyNoise malicious classification is
    high, plain scanning noise is medium, everything else is low.
    """
    if "success_after_failures" in finding_kinds:
        return "high"
    grey = (reputation or {}).get("greynoise", {})
    if grey.get("classification") == "malicious":
        return "high"
    if grey.get("noise") or finding_kinds:
        return "medium"
    return "low"


async def enrich_ips(session, ips):
    """Call the MCP server's check_ip_reputation tool for each IP.

    Args:
        session: An open MCP ClientSession connected to our server.
        ips: The IP addresses to look up.

    Returns:
        A dict mapping each IP to its reputation dict. An IP whose
        lookup fails maps to an {"error": ...} dict, never a crash.
    """
    results = {}
    for ip in ips:
        try:
            response = await session.call_tool("check_ip_reputation",
                                               {"ip": ip})
            results[ip] = json.loads(response.content[0].text)
        except Exception as error:  # one bad lookup must not stop the run
            results[ip] = {"error": f"lookup failed: {error}"}
    return results


async def run(log_paths, out_dir, max_ips):
    """Run the full pipeline and write the report files.

    Args:
        log_paths: Log files to analyse.
        out_dir: Directory for report.md, report.json, blocklist.txt.
        max_ips: Maximum number of attacker IPs to enrich via MCP,
            so a huge log cannot trigger thousands of API calls.

    Returns:
        The report data dict that was written to report.json.
    """
    events = []
    for path in log_paths:
        events.extend(log_parser.load_log_file(path))
    findings = detections.detect(events)

    # Rank attacker IPs by how many events they caused.
    event_counts = Counter(event["ip"] for event in events)
    finding_ips = []
    for finding in findings:
        if finding["ip"] not in finding_ips:
            finding_ips.append(finding["ip"])
    top_ips = sorted(finding_ips,
                     key=lambda ip: event_counts[ip], reverse=True)[:max_ips]

    # Talk to our own MCP server over stdio, like any MCP client.
    # env is passed through on purpose: by default an MCP stdio
    # server only gets a small safe subset of the environment, which
    # would hide proxy settings the server needs to reach the APIs.
    server_params = StdioServerParameters(
        command=sys.executable, args=[str(SERVER_FILE)],
        env=dict(os.environ))
    reputations = {}
    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            print("MCP server tools:", [tool.name for tool in tools.tools])
            reputations = await enrich_ips(session, top_ips)

    kinds_by_ip = {}
    for finding in findings:
        kinds_by_ip.setdefault(finding["ip"], set()).add(finding["kind"])

    attackers = []
    for ip in top_ips:
        reputation = reputations.get(ip, {})
        attackers.append({
            "ip": ip,
            "event_count": event_counts[ip],
            "risk": risk_for(kinds_by_ip.get(ip, set()), reputation),
            "reputation": reputation,
        })

    report = {
        "log_files": [str(path) for path in log_paths],
        "total_events": len(events),
        "event_kinds": dict(Counter(event["kind"] for event in events)),
        "findings": findings,
        "attackers": attackers,
    }
    report["summary"] = make_summary(report)

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "report.json").write_text(json.dumps(report, indent=2,
                                                    default=str))
    (out_dir / "report.md").write_text(render_markdown(report))
    blocklist = [a["ip"] for a in attackers if a["risk"] in ("high", "medium")]
    (out_dir / "blocklist.txt").write_text(
        "# Recommended blocks - review before applying.\n"
        + "".join(f"sudo ufw deny from {ip}\n" for ip in blocklist))
    return report


def make_summary(report):
    """Write the short plain summary at the top of the report.

    Uses Gemini when GOOGLE_API_KEY is set (the key the course labs
    already use), and falls back to a fixed template otherwise.
    """
    fallback = (
        f"LogSentinel parsed {report['total_events']} events and found "
        f"{len(report['findings'])} findings from "
        f"{len(report['attackers'])} flagged IP addresses. "
        "Check the high risk IPs first, especially any IP that logged "
        "in successfully after failed attempts."
    )
    api_key = os.environ.get("GOOGLE_API_KEY")
    if not api_key:
        return fallback
    try:
        import urllib.request
        prompt = (
            "Write a short, plain incident summary (max 5 sentences, "
            "simple words, no hype) from this JSON log analysis. Name "
            "the worst IP and what it did.\n"
            + json.dumps(report["findings"][:5])
            + "\nAttackers: " + json.dumps(
                [{"ip": a["ip"], "risk": a["risk"]} for a in report["attackers"]])
        )
        body = json.dumps(
            {"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8")
        request = urllib.request.Request(
            "https://generativelanguage.googleapis.com/v1beta/models/"
            f"gemini-2.5-flash:generateContent?key={api_key}",
            data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=30) as response:
            data = json.loads(response.read().decode("utf-8"))
        text = (data["candidates"][0]["content"]
                ["parts"][0]["text"].strip())
        return text if text else fallback
    except Exception:
        return fallback


def render_markdown(report):
    """Render the report dict as a readable Markdown document."""
    lines = ["# LogSentinel Incident Report", "", report["summary"], ""]
    lines.append(f"Log files: {', '.join(report['log_files'])}")
    lines.append(f"Total events parsed: {report['total_events']}")
    lines.append("")
    lines.append("## Findings")
    if not report["findings"]:
        lines.append("No attacks found by the detection rules.")
    for finding in report["findings"]:
        lines.append(
            f"- [{finding['mitre_id']} {finding['mitre_name']}] "
            f"{finding['ip']}: {finding['detail']}")
    lines.append("")
    lines.append("## Flagged IPs (enriched through the MCP server)")
    for attacker in report["attackers"]:
        rep = attacker["reputation"]
        grey = rep.get("greynoise", {})
        geo = rep.get("geo", {})
        inetdb = rep.get("internetdb", {})
        lines.append(f"### {attacker['ip']} - risk: {attacker['risk']}")
        lines.append(f"- Events in log: {attacker['event_count']}")
        lines.append(f"- GreyNoise: classification="
                     f"{grey.get('classification')}, noise={grey.get('noise')}, "
                     f"{grey.get('message') or grey.get('error', '')}")
        lines.append(f"- Location / ISP: {geo.get('city')}, "
                     f"{geo.get('country')} - {geo.get('isp') or geo.get('error', '')}")
        lines.append(f"- Shodan InternetDB ports: {inetdb.get('ports')}, "
                     f"tags: {inetdb.get('tags')}, "
                     f"vulns: {inetdb.get('vulns') or inetdb.get('error', '')}")
    lines.append("")
    lines.append("## What to do")
    lines.append("- Review blocklist.txt and block the high risk IPs.")
    lines.append("- If an IP logged in after failing, change that "
                 "account's password and check what it did next.")
    lines.append("- Turn on key-only SSH login and fail2ban so this "
                 "kind of guessing stops working.")
    return "\n".join(lines) + "\n"


def main():
    """Command line entry point."""
    parser = argparse.ArgumentParser(
        description="Analyse server logs and enrich attacker IPs via MCP.")
    parser.add_argument("logs", nargs="+", help="Log files to analyse")
    parser.add_argument("--out", default="output",
                        help="Output directory (default: output)")
    parser.add_argument("--max-ips", type=int, default=5,
                        help="Max IPs to enrich via the MCP server")
    args = parser.parse_args()

    report = asyncio.run(run(args.logs, args.out, args.max_ips))
    print(f"Parsed {report['total_events']} events, "
          f"{len(report['findings'])} findings, "
          f"{len(report['attackers'])} flagged IPs.")
    print(f"Report written to {args.out}/report.md")


if __name__ == "__main__":
    main()
