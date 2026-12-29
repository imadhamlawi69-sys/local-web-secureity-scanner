"""A small, passive security scanner restricted to localhost."""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

ALLOWED_HOSTS = {"localhost", "127.0.0.1"}
SECURITY_HEADERS = {
    "Content-Security-Policy": "Helps limit which resources a page can load.",
    "X-Content-Type-Options": "Prevents browsers from guessing content types.",
    "X-Frame-Options": "Helps prevent unwanted framing.",
    "Referrer-Policy": "Controls how much referrer data is shared.",
    "Strict-Transport-Security": "Requests HTTPS-only behavior (useful with HTTPS).",
}
ADMIN_PATHS = ("/admin", "/administrator", "/login", "/wp-admin", "/%E7%AE%A1%E7%90%86")

SENSITIVE_FILES = (
    "/.env",
    "/.git/HEAD",
    "/backup.zip",
    "/config.php",
    "/database.sql",
)

SENSITIVE_PATTERNS = {
    "stack trace": re.compile(r"Traceback \(most recent call last\)|\bat [\w.$]+\([^\n]*:\d+\)", re.I),
    "local filesystem path": re.compile(
    r"(?:/home/[\w.-]+/|/var/www/|/etc/[\w.-]+|/tmp/[\w.-]+|[A-Z]:\\Users\\[\w.-]+\\)",
    re.I,
),
    "database error detail": re.compile(r"SQL syntax|sqlite3?\.OperationalError|database exception|syntax error near", re.I),
    "debug/configuration detail": re.compile(r"\b(DEBUG\s*=\s*True|SECRET_KEY\s*=|Environment variables:)\b", re.I),
}


def validate_url(url: str) -> str:
    """Return normalized URL or reject it unless it targets an allowed local host."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in {"http", "https"} or (parsed.hostname or "").lower() not in ALLOWED_HOSTS:
        raise ValueError("Only http(s) URLs on localhost or 127.0.0.1 are allowed.")
    if parsed.username or parsed.password:
        raise ValueError("URLs with embedded credentials are not allowed.")
    if not parsed.path:
        parsed = parsed._replace(path="/")
    return urllib.parse.urlunsplit(parsed)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Keep the scanner from following redirects to a non-local host."""
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return Non

class FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, Any]] = []
        self.current: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag.lower() == "form":
            self.current = {"action": attributes.get("action", ""), "method": (attributes.get("method") or "get").lower(), "inputs": []}
            self.forms.append(self.current)
        elif tag.lower() in {"input", "textarea", "select", "button"} and self.current is not None:
            self.current["inputs"].append({"tag": tag.lower(), "name": attributes.get("name", ""), "type": attributes.get("type", "text") if tag.lower() == "input" else None})

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form":
            self.current = None


def _request(url: str, timeout: float) -> tuple[int, dict[str, str], str]:
    opener = urllib.request.build_opener(NoRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": "LocalWebSecScanner/1.0"}, method="GET")
    try:
        with opener.open(req, timeout=timeout) as response:
            raw = response.read(1_000_000)
            charset = response.headers.get_content_charset() or "utf-8"
            return response.status, {k.lower(): v for k, v in response.headers.items()}, raw.decode(charset, errors="replace")
    except urllib.error.HTTPError as exc:
        raw = exc.read(1_000_000)
        charset = exc.headers.get_content_charset() or "utf-8"
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, raw.decode(charset, errors="replace")


def scan(url: str, timeout: float = 3.0) -> dict[str, Any]:
    base_url = validate_url(url)
    status, headers, body = _request(base_url, timeout)
    missing_headers = [
        name for name in SECURITY_HEADERS
        if name.lower() not in headers
        and (name != "Strict-Transport-Security" or base_url.startswith("https://"))
    ]
    parser = FormParser()
    content_type = headers.get("content-type", "")
    if "html" in content_type.lower() or "<html" in body[:1000].lower():
        parser.feed(body)
    detected: list[str] = []
    for label, pattern in SENSITIVE_PATTERNS.items():
        if pattern.search(body):
            detected.append(label)
    exposed: list[dict[str, Any]] = []
    parsed = urllib.parse.urlsplit(base_url)
    for path in ADMIN_PATHS:
        candidate = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))
        try:
            path_status, _, _ = _request(candidate, timeout)
            if path_status == 200:
                exposed.append({"path": path, "status": path_status})
        except (urllib.error.URLError, TimeoutError, OSError):
            continue
    exposed_sensitive_files: list[dict[str, Any]] = []
    for path in SENSITIVE_FILES:
        candidate = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))
        try:
            file_status, _, _ = _request(candidate, timeout)
            if file_status == 200:
                exposed_sensitive_files.append({"path": path, "status": file_status})
        except (urllib.error.URLError, TimeoutError, OSError):
            continue

    insecure_password_forms = sum(
        1 for form in parser.forms
        if form.get("method", "get").lower() == "get"
        and any(item.get("type") == "password" for item in form.get("inputs", []))
    )

    risk_points = (
        len(missing_headers)
        + 3 * len(detected)
        + 2 * len(exposed)
        + 4 * len(exposed_sensitive_files)
        + 3 * insecure_password_forms
    )
    risk_level = "Low" if risk_points <= 2 else "Medium" if risk_points <= 7 else "High"

    return {
        "target": base_url,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "http_status": status,
        "risk_points": risk_points,
        "insecure_password_forms": insecure_password_forms,
        "risk_level": risk_level,
        "missing_security_headers": [{"name": name, "purpose": SECURITY_HEADERS[name]} for name in missing_headers],
        "forms": parser.forms,
        "sensitive_error_indicators": detected,
        "admin_paths_responding": exposed,
        "exposed_sensitive_files": exposed_sensitive_files,
        "scope": "localhost only; passive requests; no payloads or brute force",
    }



def build_recommendations(result: dict[str, Any]) -> list[str]:
    recommendations = []

    for item in result["missing_security_headers"]:
        recommendations.append(
            f"Configure {item['name']}: {item['purpose']}"
        )

    for item in result["exposed_sensitive_files"]:
        recommendations.append(
            f"Restrict access to exposed sensitive file: {item['path']}"
        )

    for item in result["admin_paths_responding"]:
        recommendations.append(
            f"Review access control for responding path: {item['path']}"
        )

    if result["sensitive_error_indicators"]:
        recommendations.append(
            "Remove detailed error messages and sensitive technical information."
        )

    for form in result.get("forms", []):
        has_password = any(
            item.get("type") == "password"
            for item in form.get("inputs", [])
        )
        if has_password and form.get("method", "get").lower() == "get":
            recommendations.append(
                "Password form uses GET; use POST to avoid exposing credentials in the URL."
            )

    if not recommendations:
        recommendations.append(
            "No issues were detected by these basic checks. Continue regular security reviews."
        )

    return recommendations



def write_html_report(result: dict[str, Any], output_path: str) -> None:
    import html

    def safe(value: Any) -> str:
        return html.escape(str(value))

    level = result["risk_level"]
    risk_class = {"Low": "low", "Medium": "medium", "High": "high"}.get(level, "medium")

    missing = "".join(
        f"<tr><td>{safe(item['name'])}</td><td>{safe(item['purpose'])}</td></tr>"
        for item in result["missing_security_headers"]
    ) or '<tr><td colspan="2">None</td></tr>'

    files = "".join(
        f"<li>{safe(item['path'])} — HTTP {safe(item['status'])}</li>"
        for item in result["exposed_sensitive_files"]
    ) or "<li>None</li>"

    admin = "".join(
        f"<li>{safe(item['path'])} — HTTP {safe(item['status'])}</li>"
        for item in result["admin_paths_responding"]
    ) or "<li>None</li>"

    recommendations = "".join(
        f"<li>{safe(item)}</li>" for item in result["recommendations"]
    )

    report = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Web Security Scan Report</title>
<style>
body {{
    font-family: Arial, sans-serif;
    background: #f2f5f9;
    color: #263238;
    max-width: 950px;
    margin: 35px auto;
    padding: 0 18px;
    line-height: 1.6;
}}
header {{
    background: #183153;
    color: white;
    padding: 24px;
    border-radius: 12px;
}}
section {{
    background: white;
    padding: 20px;
    margin: 18px 0;
    border-radius: 10px;
    box-shadow: 0 2px 8px #00000012;
}}
h2 {{ color: #183153; }}
.risk {{
    padding: 12px;
    border-radius: 8px;
    font-weight: bold;
}}
.low {{ background: #d9f7e5; color: #176b39; }}
.medium {{ background: #fff0c2; color: #805600; }}
.high {{ background: #ffe0e0; color: #a00000; }}
table {{ width: 100%; border-collapse: collapse; }}
th, td {{ border: 1px solid #ddd; padding: 10px; text-align: left; }}
th {{ background: #e8eef5; }}
li {{ margin: 8px 0; }}
footer {{ color: #667; text-align: center; margin: 25px; }}
</style>
</head>
<body>
<header>
<h1>Web Security Scan Report</h1>
<p>Local Web Security Scanner</p>
</header>

<section>
<h2>Scan Summary</h2>
<p><b>Target:</b> {safe(result['target'])}</p>
<p><b>Scan date:</b> {safe(result['scanned_at'])}</p>
<p><b>HTTP status:</b> {safe(result['http_status'])}</p>
<p class="risk {risk_class}">Risk Level: {safe(level)} — {safe(result['risk_points'])} points</p>
</section>

<section>
<h2>Findings Overview</h2>
<table>
<tr><th>Check</th><th>Result</th></tr>
<tr><td>Missing security headers</td><td>{len(result['missing_security_headers'])}</td></tr> <tr><td>Insecure password forms</td><td>{result['insecure_password_forms']}</td></tr>
<tr><td>Exposed sensitive files</td><td>{len(result['exposed_sensitive_files'])}</td></tr>
<tr><td>Admin paths responding</td><td>{len(result['admin_paths_responding'])}</td></tr>
<tr><td>Sensitive error indicators</td><td>{len(result['sensitive_error_indicators'])}</td></tr>
</table>
</section>

<section>
<h2>Missing Security Headers</h2>
<table>
<tr><th>Header</th><th>Purpose</th></tr>
{missing}
</table>
</section>

<section><h2>Exposed Sensitive Files</h2><ul>{files}</ul></section>
<section><h2>Admin Paths Responding</h2><ul>{admin}</ul></section>
<section><h2>Recommendations</h2><ul>{recommendations}</ul></section>

<footer>
<p>{safe(result['scope'])}</p>
<p>Generated by Local Web Security Scanner</p>
</footer>
</body>
</html>
"""
    Path(output_path).write_text(report, encoding="utf-8")
def write_pdf_report(result: dict[str, Any], output_path: str) -> None:
    from xml.sax.saxutils import escape
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import cm
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    )

    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        rightMargin=2 * cm,
        leftMargin=2 * cm,
        topMargin=2 * cm,
        bottomMargin=2 * cm,
    )

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        textColor=colors.HexColor("#183153"),
    ))

    story = []

    def add_text(value: Any, style: str = "Normal") -> Paragraph:
        return Paragraph(escape(str(value)), styles[style])

    story.append(add_text("Web Security Scan Report", "ReportTitle"))
    story.append(Spacer(1, 15))

    story.append(add_text("Scan Summary", "Heading2"))

    summary = [
        ["Target", result["target"]],
        ["Scan date", result["scanned_at"]],
        ["HTTP status", result["http_status"]],
        ["Risk level", result["risk_level"]],
        ["Risk points", result["risk_points"]],
    ]

    table = Table(summary, colWidths=[4 * cm, 12 * cm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e8eef5")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 7),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(table)
    story.append(Spacer(1, 15))

    story.append(add_text("Findings Overview", "Heading2"))

    findings = [
        ["Check", "Count"],
        ["Missing security headers", len(result["missing_security_headers"])],
        ["Exposed sensitive files", len(result["exposed_sensitive_files"])],
        ["Admin paths responding", len(result["admin_paths_responding"])],
        ["Sensitive error indicators", len(result["sensitive_error_indicators"])],
        ["Insecure password forms", result.get("insecure_password_forms", 0)],
    ]

    table = Table(findings, colWidths=[11 * cm, 5 * cm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#183153")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 7),
    ]))
    story.append(table)
    story.append(Spacer(1, 15))

    sections = [
        ("Missing Security Headers", [
            f"{item['name']}: {item['purpose']}"
            for item in result["missing_security_headers"]
        ]),
        ("Exposed Sensitive Files", [
            f"{item['path']} - HTTP {item['status']}"
            for item in result["exposed_sensitive_files"]
        ]),
        ("Admin Paths Responding", [
            f"{item['path']} - HTTP {item['status']}"
            for item in result["admin_paths_responding"]
        ]),
        ("Sensitive Error Indicators", result["sensitive_error_indicators"]),
        ("Recommendations", result["recommendations"]),
    ]

    for heading, items in sections:
        story.append(add_text(heading, "Heading2"))
        if items:
            for item in items:
                story.append(add_text("- " + item))
                story.append(Spacer(1, 4))
        else:
            story.append(add_text("None detected."))
        story.append(Spacer(1, 10))

    story.append(add_text("Scope", "Heading2"))
    story.append(add_text(result["scope"]))

    doc.build(story)
def main(argv: list[str] | None = None) -> int:
    cli = argparse.ArgumentParser(description="Passive web checks for localhost only.")
    cli.add_argument("url", help="Example: http://127.0.0.1:8000/")
    cli.add_argument("-o", "--output", default="security-report.json", help="JSON report output path")
    cli.add_argument("--timeout", type=float, default=3.0)
    args = cli.parse_args(argv)
    try:
        result = scan(args.url, args.timeout)
        result["recommendations"] = build_recommendations(result)

        Path(args.output).write_text(
            json.dumps(result, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

        html_output = str(Path(args.output).with_suffix(".html"))
        write_html_report(result, html_output)

        pdf_output = str(Path(args.output).with_suffix(".pdf"))
        write_pdf_report(result, pdf_output)

    except (ValueError, urllib.error.URLError, TimeoutError, OSError) as exc:
        print(f"Scan failed: {exc}", file=sys.stderr)
        return 2

    print(f"JSON report saved to {args.output}")
    print(f"HTML report saved to {html_output}")
    print(f"PDF report saved to {pdf_output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
