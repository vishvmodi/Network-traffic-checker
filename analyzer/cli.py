"""Command line interface:  python -m analyzer.cli capture.pcap [-o report.json] [--text]"""

from __future__ import annotations

import argparse
import json
import sys

from .analysis import analyze_file
from .parser import CaptureError


def format_text(report: dict) -> str:
    s, cap = report["summary"], report["capture"]
    lines = [
        f"Capture: {cap['filename']} ({cap['format']}, {cap['size_bytes']} bytes)",
        f"Packets: {s['total_packets']}   Bytes: {s['total_bytes']}   Duration: {s['duration_seconds']}s",
        f"Average packet size: {s['average_packet_size']}   Unique IP hosts: {s['unique_ip_hosts']}",
        "",
        "Protocols (transport layer):",
    ]
    for r in report["protocols"]["transport"]:
        lines.append(f"  {r['protocol']:<10} {r['packets']:>7} pkts  {r['bytes']:>10} B  {r['percent']:>6}%")
    lines += ["", "Top talkers:"]
    for r in report["top_talkers"][:5]:
        lines.append(f"  {r['ip']:<40} {r['bytes']:>10} B  {r['packets']:>7} pkts")
    lines += ["", f"Findings: {len(report['findings'])}"]
    for f in report["findings"]:
        lines.append(f"  [{f['severity'].upper():<6}] {f['rule']}: {f['title']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="analyzer", description="Analyze a PCAP/PCAPNG capture.")
    ap.add_argument("pcap", help="path to a .pcap or .pcapng file")
    ap.add_argument("-o", "--output", help="write the JSON report here instead of stdout")
    ap.add_argument("--text", action="store_true", help="print a human-readable summary instead of JSON")
    ap.add_argument("--max-size-mb", type=float, default=25, help="reject files larger than this (default 25)")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = analyze_file(args.pcap, max_bytes=int(args.max_size_mb * 1024 * 1024))
    except CaptureError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.text:
        print(format_text(report))
    elif args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"report written to {args.output}", file=sys.stderr)
    else:
        json.dump(report, sys.stdout, indent=2)
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
