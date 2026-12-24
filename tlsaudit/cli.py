from __future__ import annotations

import argparse
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import __version__
from .checks import evaluate
from .model import HostReport, Severity
from .probe import probe
from .report import to_html, to_json, to_terminal, worst_severity


def parse_target(token: str, default_port: int = 443) -> tuple[str, int]:
    token = token.strip()
    if token.startswith("https://"):
        token = token[len("https://") :].rstrip("/")
    if ":" in token and not token.endswith(":"):
        host, _, port = token.rpartition(":")
        if port.isdigit():
            return host, int(port)
    return token, default_port


def load_targets(path: Path) -> list[tuple[str, int]]:
    targets = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            targets.append(parse_target(line))
    return targets


def scan(targets, timeout: float, workers: int) -> list[HostReport]:
    with ThreadPoolExecutor(max_workers=workers) as pool:
        observations = pool.map(lambda t: probe(t[0], t[1], timeout), targets)
    return [evaluate(obs) for obs in observations]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="tlsaudit",
        description="Check TLS/HTTPS hygiene for a list of hosts: certificate "
        "expiry, outdated protocols, redirect and security headers.",
    )
    p.add_argument("hosts", nargs="*", help="host or host:port (default port 443)")
    p.add_argument("-f", "--file", type=Path, help="read targets from a file, one per line")
    p.add_argument("--json", type=Path, metavar="PATH", help="write a JSON report")
    p.add_argument("--html", type=Path, metavar="PATH", help="write an HTML report")
    p.add_argument("--timeout", type=float, default=6.0, help="per-connection timeout (s)")
    p.add_argument("--workers", type=int, default=12, help="parallel connections")
    p.add_argument("--no-color", action="store_true", help="disable coloured output")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    targets = [parse_target(h) for h in args.hosts]
    if args.file:
        targets += load_targets(args.file)
    if not targets:
        build_parser().error("no targets given; pass hosts or -f FILE")

    reports = scan(targets, args.timeout, max(1, args.workers))

    color = sys.stdout.isatty() and not args.no_color
    print(to_terminal(reports, color=color))
    if args.json:
        args.json.write_text(to_json(reports), encoding="utf-8")
        print(f"\n  json  -> {args.json}")
    if args.html:
        args.html.write_text(to_html(reports), encoding="utf-8")
        print(f"  html  -> {args.html}")

    # Non-zero exit when something needs attention, so this drops straight into CI.
    return 1 if worst_severity(reports) >= Severity.HIGH else 0


if __name__ == "__main__":
    raise SystemExit(main())
