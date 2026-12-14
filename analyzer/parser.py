"""PCAP / PCAPNG parsing with dpkt.

Turns raw capture bytes into flat `Packet` records. Two rules shape this file:

1. A capture is untrusted input. One malformed packet must never abort the analysis:
   it is counted as MALFORMED and parsing continues.
2. Limits are enforced before and during parsing (file size, packet count) so a huge
   or hostile upload cannot exhaust memory.
"""

from __future__ import annotations

import socket
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

import dpkt

from .protocols import looks_like_http, looks_like_tls

MAX_PAYLOAD_KEEP = 2048        # bytes of each packet's payload kept for inspection
DEFAULT_MAX_BYTES = 25 * 1024 * 1024
DEFAULT_MAX_PACKETS = 1_000_000

# libpcap link-layer types we understand
DLT_ETHERNET = 1
DLT_RAW_ALT = 12
DLT_RAW = 101
DLT_LINUX_SLL = 113

TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK = 0x01, 0x02, 0x04, 0x08, 0x10


class CaptureError(Exception):
    """The file is not a usable capture (bad format, too large, unreadable)."""


@dataclass(slots=True)
class Packet:
    ts: float
    length: int
    eth_src: str | None = None
    eth_dst: str | None = None
    src: str | None = None            # IP source
    dst: str | None = None            # IP destination
    proto: str = "OTHER"              # TCP UDP ICMP ICMPv6 ARP OTHER MALFORMED
    sport: int | None = None
    dport: int | None = None
    flags: int = 0                    # TCP flags
    payload: bytes = b""
    app: str = ""                     # DNS HTTP TLS FTP TELNET (per-packet heuristic)
    arp_op: int | None = None
    arp_ip: str | None = None         # ARP sender protocol address
    arp_mac: str | None = None        # ARP sender hardware address


@dataclass
class ParseResult:
    packets: list[Packet] = field(default_factory=list)
    skipped: Counter = field(default_factory=Counter)   # reason -> count
    capture_format: str = "pcap"
    linktype: int = DLT_ETHERNET
    truncated: bool = False            # stopped early (corrupt tail or packet cap)


def _mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _ip_str(raw: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw)


def _classify_app(p: Packet) -> str:
    if p.proto not in ("TCP", "UDP"):
        return ""
    if p.proto == "TCP" and p.payload:
        if looks_like_http(p.payload):
            return "HTTP"
        if looks_like_tls(p.payload):
            return "TLS"
    ports = {p.sport, p.dport}
    if 53 in ports:
        return "DNS"
    if p.proto == "TCP" and p.payload:
        if 21 in ports:
            return "FTP"
        if 23 in ports:
            return "TELNET"
    return ""


def _fill_ip(p: Packet, ip) -> None:
    p.src, p.dst = _ip_str(ip.src), _ip_str(ip.dst)
    if isinstance(ip, dpkt.ip6.IP6):
        number, transport = ip.nxt, ip.data
    else:
        number, transport = ip.p, ip.data
    if isinstance(transport, dpkt.tcp.TCP):
        p.proto, p.sport, p.dport, p.flags = "TCP", transport.sport, transport.dport, transport.flags
        p.payload = bytes(transport.data)[:MAX_PAYLOAD_KEEP]
    elif isinstance(transport, dpkt.udp.UDP):
        p.proto, p.sport, p.dport = "UDP", transport.sport, transport.dport
        p.payload = bytes(transport.data)[:MAX_PAYLOAD_KEEP]
    else:
        # Header missing/truncated/fragmented: fall back to the protocol number
        p.proto = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}.get(number, "OTHER")
    p.app = _classify_app(p)


def _decode(ts: float, buf: bytes, linktype: int) -> Packet:
    p = Packet(ts=ts, length=len(buf))
    if linktype == DLT_ETHERNET:
        eth = dpkt.ethernet.Ethernet(buf)
        p.eth_src, p.eth_dst = _mac(eth.src), _mac(eth.dst)
        data = eth.data
    elif linktype in (DLT_RAW, DLT_RAW_ALT):
        data = dpkt.ip6.IP6(buf) if buf and buf[0] >> 4 == 6 else dpkt.ip.IP(buf)
    elif linktype == DLT_LINUX_SLL:
        data = dpkt.sll.SLL(buf).data
    else:
        return p  # unsupported link layer: still counted as a frame
    if isinstance(data, (dpkt.ip.IP, dpkt.ip6.IP6)):
        _fill_ip(p, data)
    elif isinstance(data, dpkt.arp.ARP):
        p.proto, p.arp_op = "ARP", data.op
        p.arp_ip, p.arp_mac = _ip_str(data.spa), _mac(data.sha)
    return p


def _open_reader(f):
    magic = f.read(4)
    f.seek(0)
    try:
        if magic == b"\x0a\x0d\x0d\x0a":
            return dpkt.pcapng.Reader(f), "pcapng"
        return dpkt.pcap.Reader(f), "pcap"
    except Exception as exc:  # noqa: BLE001
        raise CaptureError("not a valid pcap/pcapng file") from exc


def parse_capture(
    path: str | Path,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_packets: int = DEFAULT_MAX_PACKETS,
) -> ParseResult:
    path = Path(path)
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise CaptureError(f"cannot read file: {exc.strerror}") from exc
    if size > max_bytes:
        raise CaptureError(f"file is {size} bytes; limit is {max_bytes}")
    if size == 0:
        raise CaptureError("file is empty")

    result = ParseResult()
    with path.open("rb") as f:
        reader, result.capture_format = _open_reader(f)
        result.linktype = reader.datalink()
        iterator = iter(reader)
        while True:
            try:
                ts, buf = next(iterator)
            except StopIteration:
                break
            except Exception:  # noqa: BLE001 - corrupt/truncated tail: keep what we have
                result.skipped["unreadable_record"] += 1
                result.truncated = True
                break
            if len(result.packets) >= max_packets:
                result.truncated = True
                result.skipped["packet_limit_reached"] += 1
                break
            try:
                result.packets.append(_decode(ts, buf, result.linktype))
            except Exception:  # noqa: BLE001 - one bad packet must not abort the run
                result.skipped["malformed_packet"] += 1
                result.packets.append(Packet(ts=ts, length=len(buf), proto="MALFORMED"))
    if not result.packets:
        raise CaptureError("no packets found in capture")
    return result
