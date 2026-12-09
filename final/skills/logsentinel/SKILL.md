---
name: logsentinel
description: Use this skill whenever the user asks to analyse a server log file for attacks, brute force attempts, scanning, or suspicious IP addresses. It runs LogSentinel, which parses auth and web access logs, applies local detection rules, enriches the attacker IPs through a custom MCP server (GreyNoise, Shodan InternetDB, ipwho.is), maps findings to MITRE ATT&CK, and writes an incident report plus a recommended blocklist.
---

# LogSentinel

Use this skill when you need to find attacks in a server log file and
explain, in plain words, who attacked, what they did, and what to do
about it.

## Required Environment

- No API keys are required. GreyNoise Community, Shodan InternetDB,
  and ipwho.is are used through their free, no-key endpoints.
- Optional: `GOOGLE_API_KEY` - when set, the report summary is written
  by Gemini. Without it, a built-in plain summary is used.

## Local Script

Run this exact command from the `final/` directory:

```bash
python app.py <logfile> [<logfile> ...] --out output
```

The script prints how many events were parsed, how many findings
were detected, and where the report was written.

## Deterministic Workflow

1. Parse each log file with `log_parser.py`. Auth logs and Apache /
   Nginx combined access logs are both supported and auto-detected.
2. Run the detection rules in `detections.py`: SSH brute force
   (5 or more failed logins from one IP), a successful login after
   failures, invalid-user scanning, web probing (many different 404
   paths), suspicious paths such as `/.env` and `/wp-admin`, and
   known scanner user agents.
3. Rank the flagged IPs by event count and take the top ones
   (default 5, change with `--max-ips`).
4. Enrich each flagged IP by calling the `check_ip_reputation` tool
   on the LogSentinel MCP server (`logsentinel_mcp_server.py`) over
   the Model Context Protocol. The server is started as a subprocess;
   its tools are not imported directly.
5. Give each IP a simple risk label (high / medium / low) from fixed
   rules, then write `report.md`, `report.json`, and `blocklist.txt`.

## Report Back

- How many events were parsed and what kinds they were.
- Each finding, with its MITRE ATT&CK technique id and name.
- For each flagged IP: the GreyNoise classification, the Shodan
  InternetDB ports and vulnerabilities, and the location / ISP.
- The risk label for each IP and the recommended next steps,
  including the blocklist file.
- Be clear about limits: an IP with no data in the threat feeds is
  "unknown", not "safe", and the blocklist is a recommendation -
  nothing is blocked automatically.
