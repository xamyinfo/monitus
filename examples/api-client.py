#!/usr/bin/env python3
"""
Monitus API Client Example
====================================

Demonstrates how to interact with the scg web API programmatically.
Requires: pip install httpx

Usage:
  # Start the server first:  scg serve
  # Then run this script:
  python examples/api-client.py scan /path/to/project
  python examples/api-client.py scan --scanners dependency,license /path/to/project
  python examples/api-client.py analyze "eval(input())" python malware
  python examples/api-client.py get-scan <scan_id>
  python examples/api-client.py export-report <scan_id> html
  python examples/api-client.py dashboard
  python examples/api-client.py model-status
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.parse
from typing import Any, Optional

import httpx

BASE_URL = "http://127.0.0.1:8080"
CLIENT_TIMEOUT = 300  # seconds


def api_url(path: str) -> str:
    return urllib.parse.urljoin(BASE_URL, path)


def pp(data: Any) -> None:
    """Pretty-print JSON."""
    print(json.dumps(data, indent=2, ensure_ascii=False))


def check_response(resp: httpx.Response) -> dict:
    """Raise on HTTP errors; return the parsed JSON body."""
    resp.raise_for_status()
    return resp.json()


# ---------------------------------------------------------------------------
# API Actions
# ---------------------------------------------------------------------------

def trigger_scan(
    target: str,
    scanners: Optional[list[str]] = None,
    ai_enabled: bool = True,
    severity: str = "low",
) -> str:
    """Trigger a scan and return the scan_id."""
    print(f"🔍 Triggering scan on: {target}")
    with httpx.Client(timeout=CLIENT_TIMEOUT) as client:
        resp = client.post(
            api_url("/api/v1/scan"),
            json={
                "target": target,
                "scanners": scanners,
                "ai_enabled": ai_enabled,
                "min_severity": severity,
            },
        )
        body = check_response(resp)
        scan_id = body["data"]["scan_id"]
        print(f"   Scan started: {scan_id}")
        return scan_id


def poll_scan(scan_id: str, interval: float = 1.0) -> dict:
    """Poll scan progress until complete, then return the result."""
    print(f"\n⏳ Waiting for scan {scan_id} to complete...")
    with httpx.Client(timeout=CLIENT_TIMEOUT) as client:
        while True:
            resp = client.get(api_url(f"/api/v1/scan/{scan_id}/progress"))
            progress = check_response(resp)["data"]
            status = progress["status"]
            pct = progress.get("percent_complete", 0)
            print(f"   [{status}] {pct}%", end="\r")

            if status in ("completed", "failed"):
                print()
                break

            time.sleep(interval)

        # Fetch final result
        resp = client.get(api_url(f"/api/v1/scan/{scan_id}"))
        return check_response(resp)["data"]


def get_scan(scan_id: str) -> dict:
    """Get scan result by ID."""
    with httpx.Client(timeout=CLIENT_TIMEOUT) as client:
        resp = client.get(api_url(f"/api/v1/scan/{scan_id}"))
        return check_response(resp)["data"]


def get_findings(
    scan_id: str,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    page: int = 1,
    per_page: int = 50,
) -> dict:
    """Get findings from a scan with optional filters."""
    params = {"page": page, "per_page": per_page}
    if severity:
        params["severity"] = severity
    if category:
        params["category"] = category

    with httpx.Client(timeout=CLIENT_TIMEOUT) as client:
        resp = client.get(
            api_url(f"/api/v1/scan/{scan_id}/findings"),
            params=params,
        )
        return check_response(resp)


def export_report(scan_id: str, fmt: str = "html", output: str = "") -> None:
    """Export a scan report and optionally save to file."""
    print(f"📄 Exporting report for scan {scan_id} (format={fmt})...")
    with httpx.Client(timeout=CLIENT_TIMEOUT) as client:
        resp = client.get(
            api_url(f"/api/v1/report/{scan_id}/export"),
            params={"format": fmt},
        )
        resp.raise_for_status()

        if output:
            with open(output, "w", encoding="utf-8") as f:
                f.write(resp.text)
            print(f"   Saved to: {output}")
        else:
            # Print first 500 chars as preview
            print(resp.text[:500])
            if len(resp.text) > 500:
                print(f"\n... ({len(resp.text)} chars total)")


def analyze_snippet(code: str, language: str = "python", task_type: str = "malware") -> dict:
    """AI analyze a code snippet."""
    print(f"🤖 Analyzing {language} snippet (task={task_type})...")
    with httpx.Client(timeout=CLIENT_TIMEOUT) as client:
        resp = client.post(
            api_url("/api/v1/analyze/snippet"),
            json={
                "code": code,
                "language": language,
                "task_type": task_type,
            },
        )
        return check_response(resp)


def dashboard_summary() -> dict:
    """Get dashboard summary statistics."""
    with httpx.Client(timeout=10) as client:
        resp = client.get(api_url("/api/v1/dashboard/summary"))
        return check_response(resp)


def model_status() -> dict:
    """Get model engine status."""
    with httpx.Client(timeout=10) as client:
        resp = client.get(api_url("/api/v1/model/status"))
        return check_response(resp)


def list_scans(page: int = 1, per_page: int = 20) -> dict:
    """List all scans."""
    with httpx.Client(timeout=10) as client:
        resp = client.get(
            api_url("/api/v1/scans"),
            params={"page": page, "per_page": per_page},
        )
        return check_response(resp)


def get_stats() -> dict:
    """Get global statistics."""
    with httpx.Client(timeout=10) as client:
        resp = client.get(api_url("/api/v1/stats"))
        return check_response(resp)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Monitus API Client",
        epilog="Ensure scg serve is running before using this client.",
    )
    parser.add_argument(
        "--server",
        default=BASE_URL,
        help=f"API server base URL (default: {BASE_URL})",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # scan
    p_scan = sub.add_parser("scan", help="Trigger a new security scan")
    p_scan.add_argument("target", help="Project path to scan")
    p_scan.add_argument("--scanners", help="Comma-separated scanner list")
    p_scan.add_argument("--no-ai", action="store_true", help="Disable AI analysis")
    p_scan.add_argument("--severity", default="low", help="Min severity threshold")
    p_scan.add_argument("--poll", action="store_true", default=True, help="Poll until complete (default)")
    p_scan.add_argument("--no-poll", action="store_false", dest="poll", help="Exit after triggering")

    # get-scan
    p_get = sub.add_parser("get-scan", help="Fetch scan result by ID")
    p_get.add_argument("scan_id", help="Scan UUID")

    # findings
    p_find = sub.add_parser("findings", help="Get findings from a scan")
    p_find.add_argument("scan_id", help="Scan UUID")
    p_find.add_argument("--severity", help="Filter by severity")
    p_find.add_argument("--category", help="Filter by category")

    # export
    p_exp = sub.add_parser("export-report", help="Export scan report")
    p_exp.add_argument("scan_id", help="Scan UUID")
    p_exp.add_argument("format", nargs="?", default="html", choices=["json", "html", "sarif", "markdown"])
    p_exp.add_argument("--output", "-o", default="", help="Output file path")

    # analyze
    p_ana = sub.add_parser("analyze", help="AI code snippet analysis")
    p_ana.add_argument("code", help="Code to analyze")
    p_ana.add_argument("language", nargs="?", default="python", help="Programming language")
    p_ana.add_argument("task_type", nargs="?", default="malware",
                       choices=["malware", "posture", "dependency"])

    # list
    sub.add_parser("list-scans", help="List all scans")
    sub.add_parser("dashboard", help="Show dashboard summary")
    sub.add_parser("model-status", help="Show model engine status")
    sub.add_parser("stats", help="Show global statistics")

    args = parser.parse_args()

    global BASE_URL
    BASE_URL = args.server.rstrip("/")

    try:
        if args.command == "scan":
            scanners = args.scanners.split(",") if args.scanners else None
            scan_id = trigger_scan(
                args.target,
                scanners=scanners,
                ai_enabled=not args.no_ai,
                severity=args.severity,
            )
            if args.poll:
                result = poll_scan(scan_id)
                print()
                pp(result)
            else:
                print(f"\nScan ID: {scan_id} (use 'get-scan {scan_id}' to check results)")

        elif args.command == "get-scan":
            pp(get_scan(args.scan_id))

        elif args.command == "findings":
            result = get_findings(
                args.scan_id,
                severity=args.severity,
                category=args.category,
            )
            pp(result)

        elif args.command == "export-report":
            export_report(args.scan_id, args.format, args.output)

        elif args.command == "analyze":
            pp(analyze_snippet(args.code, args.language, args.task_type))

        elif args.command == "list-scans":
            pp(list_scans())

        elif args.command == "dashboard":
            pp(dashboard_summary())

        elif args.command == "model-status":
            pp(model_status())

        elif args.command == "stats":
            pp(get_stats())

    except httpx.ConnectError:
        print(f"❌ Cannot connect to {BASE_URL}. Is 'scg serve' running?", file=sys.stderr)
        sys.exit(1)
    except httpx.HTTPStatusError as e:
        print(f"❌ HTTP {e.response.status_code}: {e.response.text}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n⚠ Interrupted.", file=sys.stderr)
        sys.exit(130)


if __name__ == "__main__":
    main()
