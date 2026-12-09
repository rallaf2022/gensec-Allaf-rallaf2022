"""LogSentinel MCP server.

This server exposes threat intelligence tools over the Model Context
Protocol (stdio transport). The client in app.py starts this server as
a subprocess and calls its tools the same way any MCP client would.

Tools:
    check_ip_reputation -- GreyNoise Community + Shodan InternetDB +
                           ipwho.is geolocation for one IP address.
    lookup_cve          -- Full CVE record from the MITRE CVE service.

All three IP data sources have free endpoints that need no API key,
so nothing secret is hard-coded in this file. If a source is down or
has never seen the IP, the tool says so plainly instead of guessing.
"""

import json
import urllib.request

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("logsentinel")

TIMEOUT_SECONDS = 15


def _get_json(url):
    """GET a URL and return the parsed JSON body, or None on failure.

    The free API endpoints rate-limit callers, so a failed request is
    retried up to three times with a short pause before giving up.
    A 404 is not retried: it means the source has never seen the IP.
    """
    import time
    import urllib.error
    # A named user agent matters: some feeds (Shodan InternetDB)
    # refuse the default Python user agent outright.
    request = urllib.request.Request(
        url, headers={"Accept": "application/json",
                      "User-Agent": "LogSentinel/1.0 (course project)"})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request,
                                        timeout=TIMEOUT_SECONDS) as resp:
                if resp.status == 200:
                    return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            # Some feeds answer with a JSON body even on an error
            # status (GreyNoise sends its message, including rate
            # limit notices, that way). Keep the body if it parses.
            try:
                return json.loads(error.read().decode("utf-8"))
            except Exception:
                if error.code == 404:
                    return None
        except Exception:
            pass
        time.sleep(1 + attempt)
    return None


@mcp.tool()
def check_ip_reputation(ip: str) -> dict:
    """Check one IP address against GreyNoise, Shodan InternetDB, ipwho.is.

    Args:
        ip: The IPv4 address to check, for example "45.155.205.233".

    Returns:
        A dict with three sections:
          greynoise   -- whether the IP is known internet background
                         noise / scanning, and its classification.
          internetdb  -- open ports, hostnames, tags, and CVE ids that
                         Shodan has seen on this host.
          geo         -- country, city, ASN and ISP from ipwho.is.
        A section is {"error": "..."} when that source has no data.
    """
    result = {"ip": ip}

    grey = _get_json(f"https://api.greynoise.io/v3/community/{ip}")
    if grey:
        result["greynoise"] = {
            "noise": grey.get("noise"),
            "riot": grey.get("riot"),
            "classification": grey.get("classification"),
            "name": grey.get("name"),
            "last_seen": grey.get("last_seen"),
            "message": grey.get("message"),
        }
    else:
        result["greynoise"] = {"error": "GreyNoise has no data for this IP"}

    inetdb = _get_json(f"https://internetdb.shodan.io/{ip}")
    if inetdb and "detail" in inetdb:
        inetdb = None  # InternetDB's way of saying "never seen it"
    if inetdb:
        result["internetdb"] = {
            "ports": inetdb.get("ports", []),
            "hostnames": inetdb.get("hostnames", []),
            "tags": inetdb.get("tags", []),
            "vulns": inetdb.get("vulns", []),
        }
    else:
        result["internetdb"] = {"error": "Shodan InternetDB has no data "
                                         "for this IP"}

    geo = _get_json(f"https://ipwho.is/{ip}")
    if geo and geo.get("success"):
        connection = geo.get("connection", {})
        result["geo"] = {
            "country": geo.get("country"),
            "region": geo.get("region"),
            "city": geo.get("city"),
            "asn": connection.get("asn"),
            "org": connection.get("org"),
            "isp": connection.get("isp"),
        }
    else:
        result["geo"] = {"error": "ipwho.is has no data for this IP"}

    return result


@mcp.tool()
def lookup_cve(cve_id: str) -> dict:
    """Look up one CVE in the MITRE CVE service.

    Args:
        cve_id: A CVE identifier, for example "CVE-2021-44228".

    Returns:
        A dict with the CVE description, its state, and the CVSS base
        score and severity when MITRE has them. On failure the dict
        holds an "error" key explaining that no record was found.
    """
    record = _get_json(f"https://cveawg.mitre.org/api/cve/{cve_id}")
    if not record:
        return {"cve_id": cve_id, "error": "No CVE record found"}

    metadata = record.get("cveMetadata", {})
    containers = record.get("containers", {})
    cna = containers.get("cna", {})

    description = ""
    for entry in cna.get("descriptions", []):
        if entry.get("lang") == "en":
            description = entry.get("value", "")
            break

    score = None
    severity = None
    for metric in cna.get("metrics", []):
        for key in ("cvssV3_1", "cvssV3_0", "cvssV4_0"):
            if key in metric:
                score = metric[key].get("baseScore")
                severity = metric[key].get("baseSeverity")
                break
        if score is not None:
            break

    return {"cve_id": cve_id, "state": metadata.get("state"),
            "description": description, "cvss_score": score,
            "cvss_severity": severity}


if __name__ == "__main__":
    # stdio transport: the MCP client launches this file and talks to
    # it over stdin/stdout, exactly like the servers used in the labs.
    mcp.run(transport="stdio")
