"""Minimal web UI for the scam detector (Python standard library only)."""

from __future__ import annotations

import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from .detector import detect
from .models import RiskLevel

_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Scam Link &amp; Message Detector</title>
<style>
  body {{ font-family: system-ui, sans-serif; max-width: 820px; margin: 2rem auto;
         padding: 0 1rem; background: #f6f7fb; color: #1f2430; }}
  h1 {{ font-size: 1.5rem; }}
  textarea {{ width: 100%; height: 120px; padding: 0.7rem; border: 1px solid #cbd2e0;
             border-radius: 8px; box-sizing: border-box; font-size: 0.95rem; }}
  button {{ margin-top: 0.8rem; padding: 0.6rem 1.4rem; border: 0; border-radius: 8px;
            background: #2456c9; color: #fff; font-size: 1rem; cursor: pointer; }}
  .card {{ background: #fff; border: 1px solid #e2e6f0; border-radius: 10px;
          padding: 1.2rem; margin-top: 1.5rem; }}
  .verdict {{ display: inline-block; padding: 0.25rem 0.9rem; border-radius: 999px;
             color: #fff; font-weight: 700; }}
  .finding {{ border-left: 3px solid #2456c9; padding: 0.4rem 0.8rem; margin: 0.6rem 0;
             background: #f2f5fd; border-radius: 6px; }}
  pre {{ white-space: pre-wrap; word-break: break-word; }}
</style>
</head>
<body>
<h1>Scam Link &amp; Message Detector</h1>
<p>Paste a link or a message below. Everything runs locally in your browser's
connection to this server; no data leaves this machine.</p>
<form method="POST">
  <textarea name="text" placeholder="Paste a URL or a message...">{prefill}</textarea>
  <br>
  <button type="submit">Analyze</button>
</form>
{results}
</body>
</html>"""


def _verdict_style(level: str) -> str:
    return {
        RiskLevel.LOW: "background:#1e8e3e",
        RiskLevel.MEDIUM: "background:#b7791f",
        RiskLevel.HIGH: "background:#c5221f",
        RiskLevel.CRITICAL: "background:#8b0000",
    }.get(level, "background:#666")


def render_results(report) -> str:
    findings = "".join(
        f'<div class="finding"><b>[+{f.weight:.0f}] {html.escape(f.title)}</b>'
        f'<div>{html.escape(f.description)}'
        + (f'<br><i>evidence: {html.escape(str(f.evidence))}</i>' if f.evidence else "")
        + "</div></div>"
        for f in report.findings
    ) or "<p>No specific indicators matched.</p>"
    recs = "".join(f"<li>{html.escape(r)}</li>" for r in report.recommendations)
    urls = ""
    if report.urls:
        urls = "<h3>Links found</h3><ul>" + "".join(
            f"<li><code>{html.escape(u)}</code></li>" for u in report.urls
        ) + "</ul>"
    return (
        '<div class="card">'
        f'<p>Verdict: <span class="verdict" style="{_verdict_style(report.level)}">'
        f'{html.escape(report.level)}</span> &nbsp; Score: {report.score:.1f}/100</p>'
        f"<p>{html.escape(report.summary)}</p>"
        f"{urls}<h3>Indicators</h3>{findings}"
        f"<h3>Recommendations</h3><ul>{recs}</ul>"
        "</div>"
    )


class _Handler(BaseHTTPRequestHandler):
    def _send(self, body: str, status: int = 200) -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        self._send(_PAGE.format(prefill="", results=""))

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        parsed = parse_qs(body, keep_blank_values=True)
        text = parsed.get("text", [""])[0]
        report = detect(text)
        results = render_results(report) if text.strip() else "<p>Nothing submitted.</p>"
        self._send(_PAGE.format(prefill=html.escape(text), results=results))

    def log_message(self, *args) -> None:  # keep the console quiet
        return


def run_server(port: int = 8000) -> None:
    server = ThreadingHTTPServer(("0.0.0.0", port), _Handler)
    print(f"Scam detector web UI running at http://localhost:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
