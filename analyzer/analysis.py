"""Glue: file in, JSON-serialisable report out."""

from __future__ import annotations

import hashlib
from pathlib import Path

from . import __version__, detectors, stats
from .parser import DEFAULT_MAX_BYTES, DEFAULT_MAX_PACKETS, parse_capture

REPORT_VERSION = 1

LIMITATIONS = [
    "Application-layer labels (DNS/HTTP/TLS) are per-packet heuristics, not TCP stream reassembly.",
    "Encrypted payloads (TLS) cannot be inspected; only the ClientHello server name is visible.",
    "TLS ClientHellos split across several TCP segments are not decoded.",
    "Detection rules are heuristics and can produce false positives and false negatives.",
]


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def analyze_file(
    path: str | Path,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_packets: int = DEFAULT_MAX_PACKETS,
) -> dict:
    path = Path(path)
    parsed = parse_capture(path, max_bytes=max_bytes, max_packets=max_packets)
    packets = parsed.packets
    return {
        "report_version": REPORT_VERSION,
        "analyzer_version": __version__,
        "capture": {
            "filename": path.name,            # basename only: never leak server paths
            "size_bytes": path.stat().st_size,
            "sha256": _sha256(path),
            "format": parsed.capture_format,
            "link_type": parsed.linktype,
            "truncated": parsed.truncated,
            "skipped": dict(parsed.skipped),
        },
        "summary": stats.summary(packets),
        "protocols": stats.protocol_distribution(packets),
        "top_talkers": stats.top_talkers(packets),
        "top_ports": stats.top_ports(packets),
        "conversations": stats.conversations(packets),
        "timeline": stats.timeline(packets),
        "dns": stats.dns_summary(packets),
        "http_requests": stats.http_requests(packets),
        "tls_servers": stats.tls_servers(packets),
        "findings": detectors.run_all(packets),
        "limitations": LIMITATIONS,
    }
