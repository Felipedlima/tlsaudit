# tlsaudit

A small command-line tool that checks the TLS/HTTPS hygiene of a list of hosts and
tells you, in one glance, which ones need attention.

It answers the questions a team actually asks before an audit or a renewal window:

- Is any certificate **expired or about to expire**?
- Is the certificate **trusted** (chain and hostname), or self-signed / misissued?
- Are **outdated protocols** (TLS 1.0 / 1.1) still accepted?
- Does plain **HTTP redirect to HTTPS**?
- Are the basic **security headers** present (HSTS, CSP, X-Content-Type-Options, anti-clickjacking)?

Each host gets a grade from **A** to **F** so a long list sorts itself: you look at the F's first.

No third-party dependencies — just the Python standard library, so it runs anywhere
Python 3.9+ does and there is nothing to vet in a supply chain.

## Usage

```bash
python -m tlsaudit example.com github.com
python -m tlsaudit -f targets.txt --html report.html --json report.json
```

`targets.txt` is one host per line; `#` starts a comment and `host:port` overrides the port.

```
# production
www.example.com
api.example.com:8443
```

The process exits non-zero if any host has a HIGH finding, so it drops straight into CI
or a cron job that mails the report.

### Example

```
  F  expired.example.com   TLSv1.2
       HIGH   certificate-expiry: expired 12 days ago
       MEDIUM hsts: Strict-Transport-Security header missing
  C  shop.example.com      TLSv1.2
       MEDIUM legacy-protocol: deprecated TLSv1.1 still accepted
  A  www.example.com       TLSv1.3

  1/3 hosts clean (grade A or B)
```

## Install

```bash
pip install -e .        # adds a `tlsaudit` command
```

Or just run it in place with `python -m tlsaudit`.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

The suite covers the scoring logic directly and runs the network probe against a
throwaway HTTPS server with a self-signed certificate, so it needs no internet access.

## Scope and limits

- Read-only. It opens a TLS connection and a `HEAD` request; it does not log in, send
  payloads, or try to exploit anything. Point it at hosts you are responsible for.
- Grades are a triage aid, not a formal compliance score. A clean grade means the basics
  are in place, not that the host is audited.
- The protocol check reports what the server *accepts*. A build of OpenSSL with TLS 1.0/1.1
  disabled cannot test those, and that case is treated as "not offered".

## License

MIT
