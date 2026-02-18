#!/usr/bin/env python3
"""Simple port scraper (scanner).

Use only on hosts you own or have explicit permission to test.
"""

from __future__ import annotations

import argparse
import json
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Iterable, List, Optional, Set


@dataclass
class PortResult:
    """Holds one scan result for a single TCP port."""

    # Original target string the user passed (hostname or IP).
    host: str
    # Resolved IPv4 address used for the socket connection.
    ip: str
    # TCP port number that was tested.
    port: int
    # True if TCP connect succeeded, otherwise False.
    open: bool
    # Optional service text read from the socket (if requested/available).
    banner: Optional[str] = None


def parse_ports(spec: str) -> List[int]:
    """Parse a user port spec like '22,80,443' or '1-1024' into sorted unique ints."""

    # Use a set to avoid duplicates if overlapping ranges are provided.
    ports: Set[int] = set()
    # Split by comma so we can handle mixed items like '22,80,1000-1010'.
    for part in spec.split(","):
        part = part.strip()
        if not part:
            # Ignore accidental empty chunks (e.g., trailing comma).
            continue
        if "-" in part:
            # Handle a range like "20-25".
            start_s, end_s = part.split("-", maxsplit=1)
            start, end = int(start_s), int(end_s)
            if start > end:
                raise ValueError(f"Invalid range: {part}")
            for p in range(start, end + 1):
                # TCP port numbers are valid only in [1, 65535].
                if not 1 <= p <= 65535:
                    raise ValueError(f"Port out of range: {p}")
                ports.add(p)
        else:
            # Handle a single port like "443".
            p = int(part)
            if not 1 <= p <= 65535:
                raise ValueError(f"Port out of range: {p}")
            ports.add(p)

    if not ports:
        raise ValueError("No ports parsed from --ports")
    # Return deterministic output for display and JSON serialization.
    return sorted(ports)


def maybe_banner(ip: str, port: int, timeout: float) -> Optional[str]:
    """Try to read a small service banner from an open port."""

    try:
        # Create a fresh TCP connection dedicated to banner reading.
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            try:
                # Send CRLF to prompt servers that respond after client input.
                sock.sendall(b"\r\n")
            except OSError:
                # Some services don't accept writes immediately; ignore and still try recv.
                pass
            # Read only a small chunk to keep scans fast and lightweight.
            data = sock.recv(256)
            if not data:
                return None
            # Decode safely so binary/non-UTF8 bytes do not crash output.
            return data.decode("utf-8", errors="replace").strip()
    except OSError:
        # Connection/read failures are expected for many ports; treat as no banner.
        return None


def scan_one(ip: str, host_label: str, port: int, timeout: float, grab_banner: bool) -> PortResult:
    """Scan a single TCP port and optionally collect its banner."""

    is_open = False
    try:
        # TCP connect scan: connect_ex returns 0 on success.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            is_open = s.connect_ex((ip, port)) == 0
    except OSError:
        # Any socket-level exception is treated as not open.
        is_open = False

    # Banner read is only attempted when port is open and flag is enabled.
    banner = maybe_banner(ip, port, timeout) if is_open and grab_banner else None
    return PortResult(host=host_label, ip=ip, port=port, open=is_open, banner=banner)


def scan_host(
    target: str,
    ports: Iterable[int],
    timeout: float,
    workers: int,
    grab_banner: bool,
) -> List[PortResult]:
    """Resolve the target and scan all requested ports concurrently."""

    # Resolve hostname once, then reuse IP for all connections.
    ip = socket.gethostbyname(target)
    results: List[PortResult] = []

    # Thread pool speeds up I/O-bound socket scans significantly.
    with ThreadPoolExecutor(max_workers=workers) as pool:
        # Submit one future per port.
        futures = [
            pool.submit(scan_one, ip, target, p, timeout, grab_banner)
            for p in ports
        ]
        # Collect futures as they finish (not necessarily in port order).
        for fut in as_completed(futures):
            results.append(fut.result())

    # Sort final output by port number for readability.
    return sorted(results, key=lambda r: r.port)


def print_text(results: List[PortResult], elapsed: float) -> None:
    """Print human-friendly text output."""

    # Separate open ports for summary and detailed listing.
    open_ports = [r for r in results if r.open]
    closed_count = len(results) - len(open_ports)

    print(f"Scanned {len(results)} ports in {elapsed:.2f}s")
    print(f"Open: {len(open_ports)} | Closed/Filtered: {closed_count}")

    if not open_ports:
        # Nothing else to print when no open ports were found.
        return

    print("\nOpen ports:")
    for r in open_ports:
        if r.banner:
            print(f"- {r.host} ({r.ip}):{r.port} | banner={r.banner}")
        else:
            print(f"- {r.host} ({r.ip}):{r.port}")


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""

    parser = argparse.ArgumentParser(description="Simple TCP port scraper/scanner")
    # Positional target host (hostname or IP).
    parser.add_argument("target", help="IP or hostname, e.g. 127.0.0.1 or scanme.nmap.org")
    # Port specification string; parsed by parse_ports().
    parser.add_argument(
        "-p",
        "--ports",
        default="1-1024",
        help="Port list/range, e.g. 22,80,443 or 1-1024",
    )
    # Timeout per socket operation.
    parser.add_argument("-t", "--timeout", type=float, default=0.5, help="Socket timeout in seconds")
    # Number of worker threads used for parallel scan.
    parser.add_argument("-w", "--workers", type=int, default=200, help="Concurrent workers")
    # Optional extra connection attempt to read service banners.
    parser.add_argument("--banner", action="store_true", help="Try reading banners from open ports")
    # Machine-readable output mode.
    parser.add_argument("--json", action="store_true", help="Output JSON")
    return parser


def main() -> int:
    """Program entry point."""

    parser = build_parser()
    args = parser.parse_args()

    try:
        # Convert raw --ports string into validated integer list.
        ports = parse_ports(args.ports)
    except ValueError as e:
        # parser.error prints message and exits with status code 2.
        parser.error(str(e))

    # Validate runtime arguments before scanning.
    if args.workers < 1:
        parser.error("--workers must be >= 1")
    if args.timeout <= 0:
        parser.error("--timeout must be > 0")

    # Time the scan so user can gauge speed.
    start = time.perf_counter()
    try:
        results = scan_host(args.target, ports, args.timeout, args.workers, args.banner)
    except socket.gaierror:
        # DNS or hostname resolution failure.
        parser.error(f"Could not resolve target: {args.target}")
    elapsed = time.perf_counter() - start

    if args.json:
        # JSON mode includes every scanned port and metadata.
        payload = {
            "target": args.target,
            "duration_seconds": round(elapsed, 3),
            "results": [r.__dict__ for r in results],
        }
        print(json.dumps(payload, indent=2))
    else:
        # Text mode prints summary plus open ports.
        print_text(results, elapsed)

    # Explicit success exit code.
    return 0


if __name__ == "__main__":
    # Run main() only when script is executed directly.
    raise SystemExit(main())
