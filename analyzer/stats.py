"""Statistics over parsed packets.

Every function takes the packet list and returns plain dicts/lists, so the result is
JSON-serialisable and easy to compare with Wireshark's own statistics windows.

Honest limits (also in the README):
- Application-layer labels (DNS/HTTP/TLS) are per-packet heuristics, not TCP stream
  reassembly, so they will not match Wireshark's protocol hierarchy exactly.
- Transport-layer counts and byte totals are exact and are what to validate against.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from datetime import datetime, timezone

from .parser import Packet
from .protocols import SERVICES, dns_queries, extract_sni, http_request

MAX_TIMELINE_BUCKETS = 300


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _pct(part: int, whole: int) -> float:
    return round(100 * part / whole, 2) if whole else 0.0


def summary(packets: list[Packet]) -> dict:
    total_bytes = sum(p.length for p in packets)
    first = min(p.ts for p in packets)
    last = max(p.ts for p in packets)
    hosts = {a for p in packets for a in (p.src, p.dst) if a}
    return {
        "total_packets": len(packets),
        "total_bytes": total_bytes,
        "first_packet": _iso(first),
        "last_packet": _iso(last),
        "duration_seconds": round(last - first, 6),
        "average_packet_size": round(total_bytes / len(packets), 2),
        "unique_ip_hosts": len(hosts),
    }


def protocol_distribution(packets: list[Packet]) -> dict:
    total = len(packets)
    transport: Counter = Counter()
    transport_bytes: Counter = Counter()
    application: Counter = Counter()
    application_bytes: Counter = Counter()
    for p in packets:
        transport[p.proto] += 1
        transport_bytes[p.proto] += p.length
        if p.app:
            application[p.app] += 1
            application_bytes[p.app] += p.length

    def rows(counts: Counter, byte_counts: Counter) -> list[dict]:
        return [
            {"protocol": name, "packets": n, "bytes": byte_counts[name], "percent": _pct(n, total)}
            for name, n in counts.most_common()
        ]

    return {
        "transport": rows(transport, transport_bytes),
        "application": rows(application, application_bytes),
    }


def top_talkers(packets: list[Packet], limit: int = 10) -> list[dict]:
    tx_b, rx_b = Counter(), Counter()
    tx_p, rx_p = Counter(), Counter()
    for p in packets:
        if p.src and p.dst:
            tx_b[p.src] += p.length
            tx_p[p.src] += 1
            rx_b[p.dst] += p.length
            rx_p[p.dst] += 1
    hosts = set(tx_b) | set(rx_b)
    rows = [
        {
            "ip": h,
            "packets": tx_p[h] + rx_p[h],
            "bytes": tx_b[h] + rx_b[h],
            "bytes_sent": tx_b[h],
            "bytes_received": rx_b[h],
        }
        for h in hosts
    ]
    rows.sort(key=lambda r: (-r["bytes"], r["ip"]))
    return rows[:limit]


def top_ports(packets: list[Packet], limit: int = 10) -> list[dict]:
    pk, by = Counter(), Counter()
    for p in packets:
        if p.proto in ("TCP", "UDP") and p.dport is not None:
            pk[(p.proto, p.dport)] += 1
            by[(p.proto, p.dport)] += p.length
    rows = [
        {"protocol": proto, "port": port, "service": SERVICES.get(port, ""), "packets": n, "bytes": by[(proto, port)]}
        for (proto, port), n in pk.most_common(limit)
    ]
    return rows


def conversations(packets: list[Packet], limit: int = 20) -> list[dict]:
    """IP-pair conversations (matches Wireshark: Statistics > Conversations > IPv4)."""
    conv: dict = defaultdict(lambda: {"packets": 0, "bytes": 0, "protocols": set(), "first": None, "last": None})
    for p in packets:
        if not (p.src and p.dst):
            continue
        key = tuple(sorted((p.src, p.dst)))
        c = conv[key]
        c["packets"] += 1
        c["bytes"] += p.length
        c["protocols"].add(p.proto)
        c["first"] = p.ts if c["first"] is None else min(c["first"], p.ts)
        c["last"] = p.ts if c["last"] is None else max(c["last"], p.ts)
    rows = [
        {
            "address_a": a, "address_b": b,
            "packets": c["packets"], "bytes": c["bytes"],
            "protocols": sorted(c["protocols"]),
            "duration_seconds": round(c["last"] - c["first"], 6),
        }
        for (a, b), c in conv.items()
    ]
    rows.sort(key=lambda r: (-r["bytes"], r["address_a"], r["address_b"]))
    return rows[:limit]


def timeline(packets: list[Packet]) -> dict:
    first = min(p.ts for p in packets)
    last = max(p.ts for p in packets)
    bucket = max(1, math.ceil((last - first) / MAX_TIMELINE_BUCKETS))
    pk, by = Counter(), Counter()
    for p in packets:
        i = int((p.ts - first) // bucket)
        pk[i] += 1
        by[i] += p.length
    n = max(pk) + 1
    return {
        "bucket_seconds": bucket,
        "start": _iso(first),
        "points": [{"offset": i * bucket, "packets": pk[i], "bytes": by[i]} for i in range(n)],
    }


def dns_summary(packets: list[Packet], limit: int = 100) -> dict:
    counts: Counter = Counter()
    clients: dict = defaultdict(set)
    for p in packets:
        if p.app != "DNS" or p.dport != 53:
            continue
        for name, qtype in dns_queries(p.payload, over_tcp=p.proto == "TCP"):
            counts[(name.lower(), qtype)] += 1
            if p.src:
                clients[(name.lower(), qtype)].add(p.src)
    rows = [
        {"name": name, "type": qtype, "count": n, "clients": sorted(clients[(name, qtype)])[:5]}
        for (name, qtype), n in counts.most_common(limit)
    ]
    return {"total_queries": sum(counts.values()), "unique_names": len(counts), "queries": rows}


def http_requests(packets: list[Packet], limit: int = 200) -> list[dict]:
    rows = []
    for p in packets:
        if p.app != "HTTP":
            continue
        req = http_request(p.payload)
        if not req:
            continue
        rows.append({
            "client": p.src, "server": p.dst, "port": p.dport,
            "method": req["method"],
            "host": req["headers"].get("host", ""),
            "uri": req["uri"][:200],
            "user_agent": req["headers"].get("user-agent", "")[:120],
        })
        if len(rows) >= limit:
            break
    return rows


def tls_servers(packets: list[Packet], limit: int = 100) -> list[dict]:
    counts: Counter = Counter()
    clients: dict = defaultdict(set)
    for p in packets:
        if p.app != "TLS":
            continue
        sni = extract_sni(p.payload)
        if sni:
            counts[sni.lower()] += 1
            if p.src:
                clients[sni.lower()].add(p.src)
    return [
        {"server_name": name, "client_hellos": n, "clients": sorted(clients[name])[:5]}
        for name, n in counts.most_common(limit)
    ]
