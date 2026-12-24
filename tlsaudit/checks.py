from __future__ import annotations

import time

from .model import Finding, HostReport, Observation, Severity

# Days before a certificate expires at which we start complaining, and the
# point at which it becomes urgent. These are the two knobs most teams tune.
EXPIRY_SOON_DAYS = 30
EXPIRY_URGENT_DAYS = 10

_MODERN = {"TLSv1.2", "TLSv1.3"}


def evaluate(obs: Observation, now: float | None = None) -> HostReport:
    now = time.time() if now is None else now
    report = HostReport(observation=obs)
    if not obs.reachable:
        return report

    out = report.findings.append
    for finding in _certificate(obs, now):
        out(finding)
    if obs.legacy_protocols:
        out(
            Finding(
                "legacy-protocol",
                Severity.MEDIUM,
                "deprecated " + ", ".join(obs.legacy_protocols) + " still accepted",
            )
        )
    if obs.negotiated and obs.negotiated not in _MODERN:
        out(Finding("weak-protocol", Severity.HIGH, f"negotiated {obs.negotiated}"))

    for finding in _headers(obs):
        out(finding)
    if obs.redirects_to_https is False:
        out(Finding("http-redirect", Severity.MEDIUM, "plain HTTP is not redirected to HTTPS"))

    return report


def _certificate(obs: Observation, now: float):
    if obs.cert_error:
        yield Finding("certificate-trust", Severity.HIGH, obs.cert_error)
        return
    if obs.not_after is None:
        return
    days = (obs.not_after - now) / 86400
    if days < 0:
        yield Finding("certificate-expiry", Severity.HIGH, f"expired {abs(days):.0f} days ago")
    elif days < EXPIRY_URGENT_DAYS:
        yield Finding("certificate-expiry", Severity.HIGH, f"expires in {days:.0f} days")
    elif days < EXPIRY_SOON_DAYS:
        yield Finding("certificate-expiry", Severity.MEDIUM, f"expires in {days:.0f} days")


def _headers(obs: Observation):
    if obs.headers is None:
        return
    h = obs.headers
    if "strict-transport-security" not in h:
        yield Finding("hsts", Severity.MEDIUM, "Strict-Transport-Security header missing")
    if "content-security-policy" not in h:
        yield Finding("csp", Severity.LOW, "Content-Security-Policy header missing")
    if "x-content-type-options" not in h:
        yield Finding("x-content-type", Severity.LOW, "X-Content-Type-Options header missing")
    if "x-frame-options" not in h and "frame-ancestors" not in h.get(
        "content-security-policy", ""
    ):
        yield Finding("clickjacking", Severity.LOW, "no X-Frame-Options or CSP frame-ancestors")
    server = h.get("server", "")
    if any(ch.isdigit() for ch in server):
        yield Finding("server-banner", Severity.LOW, f"Server header leaks version: {server}")
