from __future__ import annotations

import http.client
import socket
import ssl
import warnings
from datetime import datetime, timezone

from .model import Observation

_LEGACY = [("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)]

# Headers we read back from the HTTPS response. Lower-cased keys throughout.
_WANTED_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "server",
)


def probe(host: str, port: int = 443, timeout: float = 6.0) -> Observation:
    obs = Observation(host=host, port=port)

    try:
        with socket.create_connection((host, port), timeout=timeout):
            obs.reachable = True
    except OSError as exc:
        obs.error = _oserror(exc)
        return obs

    _inspect_certificate(obs, timeout)
    obs.legacy_protocols = _legacy_protocols(host, port, timeout)
    _fetch_response(obs, timeout)
    obs.redirects_to_https = _http_redirect(host, timeout)
    return obs


def _inspect_certificate(obs: Observation, timeout: float) -> None:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((obs.host, obs.port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=obs.host) as tls:
                cert = tls.getpeercert() or {}
                obs.negotiated = tls.version()
        obs.cert_trusted = True
        obs.not_after = _parse_not_after(cert.get("notAfter"))
        obs.issuer = _name(cert.get("issuer"), "organizationName") or _name(
            cert.get("issuer"), "commonName"
        )
    except ssl.SSLCertVerificationError as exc:
        # Still try to learn the negotiated version; the cert just isn't trusted.
        obs.cert_error = (exc.verify_message or str(exc)).strip()
        obs.negotiated = _negotiate_insecure(obs.host, obs.port, timeout)
    except (ssl.SSLError, OSError) as exc:
        obs.cert_error = _oserror(exc)


def _negotiate_insecure(host: str, port: int, timeout: float) -> str | None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                return tls.version()
    except (ssl.SSLError, OSError):
        return None


def _legacy_protocols(host: str, port: int, timeout: float) -> list[str]:
    enabled = []
    for name, version in _LEGACY:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            # Pinning to an old version is the whole point here, so mute the
            # deprecation warning the ssl module raises for it.
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = version
                ctx.maximum_version = version
        except ValueError:
            # This OpenSSL build refuses to even offer the old version, which
            # is exactly what we want to see. Nothing to flag.
            continue
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host):
                    enabled.append(name)
        except (ssl.SSLError, OSError):
            pass
    return enabled


def _fetch_response(obs: Observation, timeout: float) -> None:
    ctx = ssl.create_default_context()
    if not obs.cert_trusted:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    conn = http.client.HTTPSConnection(obs.host, obs.port, timeout=timeout, context=ctx)
    try:
        conn.request("HEAD", "/", headers={"User-Agent": "tlsaudit"})
        resp = conn.getresponse()
        obs.headers = {
            k: resp.getheader(k) for k in _WANTED_HEADERS if resp.getheader(k) is not None
        }
    except (OSError, http.client.HTTPException):
        obs.headers = None
    finally:
        conn.close()


def _http_redirect(host: str, timeout: float) -> bool | None:
    conn = http.client.HTTPConnection(host, 80, timeout=timeout)
    try:
        conn.request("HEAD", "/", headers={"User-Agent": "tlsaudit"})
        resp = conn.getresponse()
        location = resp.getheader("Location", "")
        if resp.status in (301, 302, 307, 308):
            return location.lower().startswith("https://")
        return False
    except (OSError, http.client.HTTPException):
        return None  # no plain-HTTP listener; not something to penalise
    finally:
        conn.close()


def _parse_not_after(value: str | None) -> float | None:
    if not value:
        return None
    try:
        dt = datetime.strptime(value, "%b %d %H:%M:%S %Y %Z")
        return dt.replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None


def _name(rdns, key: str) -> str | None:
    for rdn in rdns or ():
        for attr, val in rdn:
            if attr == key:
                return val
    return None


def _oserror(exc: Exception) -> str:
    msg = getattr(exc, "strerror", None) or str(exc)
    return msg.strip() or exc.__class__.__name__
