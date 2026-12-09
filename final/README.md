# LogSentinel

LogSentinel is a defensive log analysis application. You give it a
server log file, it finds the attacks in the log, checks the attacker
IP addresses against public threat intelligence, and writes a plain
incident report with a recommended blocklist.

## What it does

1. Parses Linux auth logs (SSH) and Apache / Nginx access logs.
2. Detects attacks with simple local rules:
   - SSH brute force (5+ failed logins from one IP)
   - A successful login after failed attempts (possible break-in)
   - Invalid-user scanning
   - Web probing (many different 404 paths from one IP)
   - Requests for suspicious paths (`/.env`, `/wp-admin`, ...)
   - Known scanner user agents (sqlmap, nikto, ...)
3. Enriches the worst IPs through a custom **MCP server**:
   GreyNoise Community, Shodan InternetDB, and ipwho.is. The server
   also has a `lookup_cve` tool backed by the MITRE CVE service.
4. Maps every finding to a MITRE ATT&CK technique.
5. Writes `report.md`, `report.json`, and `blocklist.txt`.

## How it is built

| File | Job |
| --- | --- |
| `app.py` | Main program and **MCP client**. Starts the server, calls its tools, builds the report. |
| `logsentinel_mcp_server.py` | **MCP server** (FastMCP, stdio). Holds the threat intel tools. |
| `log_parser.py` | Turns auth / access log lines into events. No network. |
| `detections.py` | The detection rules and the MITRE mapping. No network. |
| `skills/logsentinel/SKILL.md` | The **skill** that teaches an agent when and how to run LogSentinel. |
| `sample_logs/` | Sample auth and access logs with built-in attacks, for the demo. |
| `tests/` | Tests for the parser and the detection rules. |

## Run it

```bash
pip install -r requirements.txt
python app.py sample_logs/auth.log sample_logs/access.log --out output
cat output/report.md
```

No API keys are needed. If `GOOGLE_API_KEY` is set, Gemini writes the
report summary; if not, a built-in summary is used.

## Limits

- Only auth logs and combined access logs are understood. Other log
  formats are ignored line by line, not guessed at.
- The detection rules are fixed thresholds. A slow attacker who stays
  under them is missed.
- Threat feeds only know IPs they have seen. "No data" means unknown,
  not safe.
- The blocklist is a recommendation. LogSentinel never changes a
  firewall itself.
- Enrichment is capped (default 5 IPs) so a big log cannot turn into
  thousands of API calls.
