from __future__ import annotations

import html
import json
from datetime import datetime, timezone

from .model import HostReport, Severity

_GRADE_COLOR = {"A": "#2f9e44", "B": "#66a80f", "C": "#e8a200", "F": "#c92a2a", "-": "#868e96"}


def to_json(reports: list[HostReport]) -> str:
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "hosts": [
            {
                "host": r.host,
                "port": r.observation.port,
                "grade": r.grade,
                "reachable": r.observation.reachable,
                "negotiated": r.observation.negotiated,
                "issuer": r.observation.issuer,
                "error": r.observation.error,
                "findings": [
                    {"check": f.check, "severity": f.severity.label, "detail": f.detail}
                    for f in sorted(r.findings, key=lambda f: -f.severity)
                ],
            }
            for r in reports
        ],
    }
    return json.dumps(payload, indent=2)


def to_terminal(reports: list[HostReport], color: bool = True) -> str:
    lines = []
    width = max((len(r.host) for r in reports), default=4)
    for r in _ranked(reports):
        grade = r.grade
        head = f"  {_c(grade, _tint(grade), color)}  {r.host.ljust(width)}"
        if not r.observation.reachable:
            lines.append(f"{head}  unreachable: {r.observation.error}")
            continue
        summary = r.observation.negotiated or "no TLS"
        lines.append(f"{head}  {summary}")
        for f in sorted(r.findings, key=lambda f: -f.severity):
            tag = f.severity.label.upper().ljust(6)
            lines.append(f"       {_c(tag, _sev_tint(f.severity), color)} {f.check}: {f.detail}")
    passed = sum(1 for r in reports if r.grade in ("A", "B"))
    lines.append("")
    lines.append(f"  {passed}/{len(reports)} hosts clean (grade A or B)")
    return "\n".join(lines)


def to_html(reports: list[HostReport]) -> str:
    rows = []
    for r in _ranked(reports):
        findings = "".join(
            f'<li><span class="sev sev-{f.severity.label}">{f.severity.label}</span>'
            f"<b>{html.escape(f.check)}</b> &mdash; {html.escape(f.detail)}</li>"
            for f in sorted(r.findings, key=lambda f: -f.severity)
        )
        if not findings:
            findings = '<li class="clean">no issues found</li>'
        meta = (
            html.escape(r.observation.error or "")
            if not r.observation.reachable
            else html.escape(r.observation.negotiated or "no TLS")
        )
        rows.append(
            f'<tr><td><span class="grade" style="background:{_GRADE_COLOR[r.grade]}">'
            f"{r.grade}</span></td><td class=host>{html.escape(r.host)}"
            f'<div class=meta>{meta}</div></td><td><ul>{findings}</ul></td></tr>'
        )
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    clean = sum(1 for r in reports if r.grade in ("A", "B"))
    return _HTML.format(rows="\n".join(rows), stamp=stamp, clean=clean, total=len(reports))


def worst_severity(reports: list[HostReport]) -> Severity:
    return max((r.worst for r in reports if r.observation.reachable), default=Severity.OK)


def _ranked(reports: list[HostReport]) -> list[HostReport]:
    # Unreachable last, then worst grade first, then alphabetical.
    return sorted(reports, key=lambda r: (not r.observation.reachable, -r.worst, r.host))


def _tint(grade: str) -> str:
    return {"A": "32", "B": "32", "C": "33", "F": "31", "-": "90"}.get(grade, "0")


def _sev_tint(sev: Severity) -> str:
    return {Severity.HIGH: "31", Severity.MEDIUM: "33", Severity.LOW: "36"}.get(sev, "0")


def _c(text: str, code: str, color: bool) -> str:
    return f"\033[1;{code}m{text}\033[0m" if color else text


_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TLS audit</title>
<style>
 body{{font:15px/1.55 -apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#0f1116;color:#e6e9ef}}
 .wrap{{max-width:960px;margin:0 auto;padding:40px 20px}}
 h1{{font-size:22px;margin:0 0 4px}} .sub{{color:#9aa4b2;margin:0 0 28px;font-size:13px}}
 table{{border-collapse:collapse;width:100%}}
 td{{border-top:1px solid #222733;padding:14px 10px;vertical-align:top}}
 .grade{{display:inline-block;min-width:26px;text-align:center;color:#fff;font-weight:700;
         border-radius:6px;padding:4px 0}}
 .host{{font-weight:600}} .meta{{color:#8b94a3;font-weight:400;font-size:12px;margin-top:3px}}
 ul{{margin:0;padding:0;list-style:none}} li{{margin:3px 0}}
 b{{font-weight:600}} .clean{{color:#2f9e44}}
 .sev{{display:inline-block;font-size:11px;text-transform:uppercase;letter-spacing:.04em;
       padding:1px 7px;border-radius:4px;margin-right:8px;font-weight:700}}
 .sev-high{{background:#c92a2a}} .sev-medium{{background:#e8a200;color:#1a1a1a}}
 .sev-low{{background:#1971c2}}
</style></head><body><div class="wrap">
<h1>TLS / HTTPS audit</h1>
<p class="sub">{clean}/{total} hosts clean &middot; generated {stamp}</p>
<table>{rows}</table>
</div></body></html>
"""
