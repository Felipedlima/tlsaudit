import time

from tlsaudit.checks import EXPIRY_SOON_DAYS, evaluate
from tlsaudit.cli import parse_target
from tlsaudit.model import Observation, Severity


def obs(**kw) -> Observation:
    base = dict(host="h", reachable=True, cert_trusted=True, negotiated="TLSv1.3",
                redirects_to_https=True, headers={"strict-transport-security": "max-age=1",
                "content-security-policy": "frame-ancestors 'none'",
                "x-content-type-options": "nosniff"})
    base.update(kw)
    return Observation(**base)


def test_clean_host_scores_a():
    r = evaluate(obs(not_after=time.time() + 400 * 86400))
    assert r.findings == []
    assert r.grade == "A"


def test_unreachable_host():
    r = evaluate(Observation(host="h", reachable=False, error="timed out"))
    assert r.grade == "-"
    assert r.worst is Severity.OK


def test_expired_certificate_is_high():
    r = evaluate(obs(not_after=time.time() - 86400))
    f = _find(r, "certificate-expiry")
    assert f.severity is Severity.HIGH and "ago" in f.detail


def test_expiry_warning_window():
    soon = time.time() + (EXPIRY_SOON_DAYS - 5) * 86400
    assert _find(evaluate(obs(not_after=soon)), "certificate-expiry").severity is Severity.MEDIUM


def test_untrusted_certificate():
    r = evaluate(obs(cert_trusted=False, cert_error="self-signed certificate", not_after=None))
    assert _find(r, "certificate-trust").severity is Severity.HIGH
    assert r.grade == "F"


def test_legacy_and_weak_protocol():
    r = evaluate(obs(not_after=time.time() + 400 * 86400,
                     legacy_protocols=["TLSv1", "TLSv1.1"], negotiated="TLSv1"))
    assert _find(r, "legacy-protocol").severity is Severity.MEDIUM
    assert _find(r, "weak-protocol").severity is Severity.HIGH


def test_missing_headers():
    r = evaluate(obs(not_after=time.time() + 400 * 86400, headers={}))
    checks = {f.check for f in r.findings}
    assert {"hsts", "csp", "x-content-type", "clickjacking"} <= checks
    assert _find(r, "hsts").severity is Severity.MEDIUM


def test_server_banner_leak():
    r = evaluate(obs(not_after=time.time() + 400 * 86400,
                     headers={"strict-transport-security": "x", "server": "nginx/1.18.0"}))
    assert _find(r, "server-banner").detail.endswith("nginx/1.18.0")


def test_missing_redirect():
    r = evaluate(obs(not_after=time.time() + 400 * 86400, redirects_to_https=False))
    assert _find(r, "http-redirect").severity is Severity.MEDIUM


def test_absent_http_service_is_not_penalised():
    r = evaluate(obs(not_after=time.time() + 400 * 86400, redirects_to_https=None))
    assert not any(f.check == "http-redirect" for f in r.findings)


def test_headers_unavailable_skips_header_checks():
    r = evaluate(obs(not_after=time.time() + 400 * 86400, headers=None))
    assert not any(f.check in {"hsts", "csp"} for f in r.findings)


def test_parse_target():
    assert parse_target("example.com") == ("example.com", 443)
    assert parse_target("example.com:8443") == ("example.com", 8443)
    assert parse_target("https://example.com/") == ("example.com", 443)


def _find(report, check):
    for f in report.findings:
        if f.check == check:
            return f
    raise AssertionError(f"{check} not found in {[f.check for f in report.findings]}")
