import json
import time

from tlsaudit.checks import evaluate
from tlsaudit.model import Observation
from tlsaudit.report import to_html, to_json, to_terminal


def _reports():
    good = evaluate(Observation(host="good.example", reachable=True, cert_trusted=True,
                                negotiated="TLSv1.3", not_after=time.time() + 400 * 86400,
                                redirects_to_https=True,
                                headers={"strict-transport-security": "max-age=1",
                                         "content-security-policy": "frame-ancestors 'none'",
                                         "x-content-type-options": "nosniff"}))
    bad = evaluate(Observation(host="bad.example", reachable=True, cert_trusted=False,
                               cert_error="certificate has expired", headers={}))
    down = evaluate(Observation(host="down.example", reachable=False, error="timed out"))
    return [good, bad, down]


def test_json_round_trips_and_sorts():
    data = json.loads(to_json(_reports()))
    hosts = {h["host"]: h for h in data["hosts"]}
    assert hosts["good.example"]["grade"] == "A"
    assert hosts["bad.example"]["grade"] == "F"
    sev = [f["severity"] for f in hosts["bad.example"]["findings"]]
    assert sev == sorted(sev, key=lambda s: ["high", "medium", "low"].index(s))


def test_terminal_ranks_failures_first_and_has_no_escapes_without_color():
    text = to_terminal(_reports(), color=False)
    assert "\033[" not in text
    assert text.index("bad.example") < text.index("good.example")
    assert "1/3 hosts clean" in text


def test_html_escapes_untrusted_values():
    r = evaluate(Observation(host="x.example", reachable=True, cert_trusted=False,
                             cert_error="<script>alert(1)</script>", headers={}))
    out = to_html([r])
    assert "<script>alert" not in out
    assert "&lt;script&gt;" in out
