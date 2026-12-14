"""Rule-based detections. Each rule returns `Finding`s with severity and evidence.

These are HEURISTICS, not verdicts. Every rule documents what triggers it and where it
can be wrong, because a security tool that overstates its certainty is a liability.

Credentials are never copied into evidence: only usernames, field names and counts.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field

from .parser import TCP_ACK, TCP_RST, TCP_SYN, Packet
from .protocols import (
    basic_auth_username, dns_queries, form_password_fields, ftp_login, http_request,
)

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}

# Ports commonly used by default backdoors / C2 tooling. A hint, not proof: IRC on
# 6667 or ADB on 5555 can be perfectly legitimate on some networks.
SUSPICIOUS_PORTS = {
    1337: ("medium", "Common 'leet' backdoor/listener port"),
    4444: ("medium", "Metasploit default listener port"),
    5555: ("low", "Android ADB / common reverse-shell port"),
    6667: ("low", "IRC, historically used for botnet command and control"),
    9001: ("low", "Default Tor relay (ORPort) port"),
    12345: ("medium", "NetBus backdoor default port"),
    31337: ("medium", "Back Orifice / 'elite' backdoor port"),
}

# Registered domains that sit under a two-label public suffix (tiny list on purpose)
TWO_LABEL_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "com.au", "co.in", "co.jp", "com.br", "co.nz"}


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    description: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------- port scan
def detect_port_scan(packets: list[Packet], min_ports: int = 20, window: float = 10.0) -> list[Finding]:
    """One source sends SYNs to many different ports of one target within `window` seconds.

    Catches SYN and TCP-connect scans. Misses UDP/FIN/NULL scans and slow scans spread
    over longer than the window (see README: limitations).
    """
    events: dict = defaultdict(list)
    for p in packets:
        if p.proto == "TCP" and p.flags & TCP_SYN and not p.flags & TCP_ACK and p.dport is not None:
            events[(p.src, p.dst)].append((p.ts, p.dport))

    findings = []
    for (src, dst), items in events.items():
        items.sort()
        ports: Counter = Counter()
        left = 0
        best, best_span = 0, (0, 0)
        for right, (ts, port) in enumerate(items):
            ports[port] += 1
            while ts - items[left][0] > window:
                old = items[left][1]
                ports[old] -= 1
                if ports[old] == 0:
                    del ports[old]
                left += 1
            if len(ports) > best:
                best, best_span = len(ports), (left, right)
        if best >= min_ports:
            lo, hi = best_span
            seen = sorted({port for _, port in items[lo:hi + 1]})
            findings.append(Finding(
                rule="port_scan",
                severity="high" if best >= 100 else "medium",
                title=f"Port scan from {src} against {dst}",
                description=f"{src} sent SYN packets to {best} different ports on {dst} within {window:g} seconds.",
                evidence={
                    "source": src, "target": dst, "distinct_ports": best,
                    "window_seconds": window, "sample_ports": seen[:10],
                },
            ))
    return findings


# -------------------------------------------------------------------- SYN flood
def detect_syn_flood(packets: list[Packet], min_syns: int = 100, max_completion: float = 0.1) -> list[Finding]:
    """Many SYNs to one service port, almost none of which complete the handshake.

    A busy legitimate server has many SYNs too, but they complete (the client sends the
    final ACK), so the completion ratio separates the two cases.
    """
    syns: Counter = Counter()
    sources: dict = defaultdict(set)
    pending: set = set()
    done: set = set()
    completed: Counter = Counter()

    for p in packets:
        if p.proto != "TCP" or p.dport is None:
            continue
        flow = (p.src, p.sport, p.dst, p.dport)
        target = (p.dst, p.dport)
        if p.flags & TCP_SYN and not p.flags & TCP_ACK:
            syns[target] += 1
            sources[target].add(p.src)
            pending.add(flow)
        elif p.flags & TCP_ACK and not p.flags & (TCP_SYN | TCP_RST) and flow in pending and flow not in done:
            done.add(flow)
            completed[target] += 1

    findings = []
    for target, n in syns.items():
        ratio = completed[target] / n
        if n >= min_syns and ratio <= max_completion:
            findings.append(Finding(
                rule="syn_flood",
                severity="high",
                title=f"Possible SYN flood against {target[0]}:{target[1]}",
                description=(
                    f"{n} connection attempts reached {target[0]}:{target[1]} but only "
                    f"{completed[target]} completed the TCP handshake."
                ),
                evidence={
                    "target": target[0], "port": target[1], "syn_packets": n,
                    "completed_handshakes": completed[target],
                    "completion_ratio": round(ratio, 3),
                    "distinct_sources": len(sources[target]),
                },
            ))
    return findings


# ------------------------------------------------------------------ DNS tunneling
def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum(c / len(text) * math.log2(c / len(text)) for c in counts.values())


def split_domain(name: str) -> tuple[str, str]:
    """Return (registered_domain, subdomain). Approximate: no full public-suffix list."""
    labels = name.lower().rstrip(".").split(".")
    keep = 3 if ".".join(labels[-2:]) in TWO_LABEL_SUFFIXES else 2
    if len(labels) <= keep:
        return ".".join(labels), ""
    return ".".join(labels[-keep:]), ".".join(labels[:-keep])


def detect_dns_tunneling(
    packets: list[Packet], min_queries: int = 5, long_label: int = 30, entropy_min: float = 3.5, entropy_len: int = 16,
) -> list[Finding]:
    """Many queries to one domain whose subdomains are long or look random.

    Tunnels (iodine, dnscat2, ...) smuggle data inside subdomain labels. Legitimate
    traffic can look similar (CDN hashes, some antivirus lookups), so this is a lead
    to investigate, not proof.
    """
    suspicious: dict = defaultdict(list)
    for p in packets:
        if p.app != "DNS" or p.dport != 53:
            continue
        for name, _ in dns_queries(p.payload, over_tcp=p.proto == "TCP"):
            base, sub = split_domain(name)
            compact = sub.replace(".", "")
            if len(sub) >= long_label or (len(compact) >= entropy_len and shannon_entropy(compact) >= entropy_min):
                suspicious[base].append((sub, p.src))

    findings = []
    for base, items in suspicious.items():
        if len(items) < min_queries:
            continue
        subs = [s for s, _ in items]
        findings.append(Finding(
            rule="dns_tunneling",
            severity="high" if len(items) >= 50 else "medium",
            title=f"Possible DNS tunneling via {base}",
            description=f"{len(items)} DNS queries to {base} used long or high-entropy subdomains.",
            evidence={
                "domain": base,
                "suspicious_queries": len(items),
                "distinct_subdomains": len(set(subs)),
                "average_subdomain_length": round(sum(map(len, subs)) / len(subs), 1),
                "max_entropy": round(max(shannon_entropy(s.replace('.', '')) for s in subs), 2),
                "example_subdomain": subs[0][:80],
                "clients": sorted({c for _, c in items if c})[:5],
            },
        ))
    return findings


# ----------------------------------------------------------- plaintext credentials
def detect_plaintext_credentials(packets: list[Packet]) -> list[Finding]:
    """FTP logins, HTTP Basic auth, HTTP form passwords and Telnet sessions in clear text.

    Evidence holds usernames and field NAMES only. Passwords are never stored.
    """
    findings: dict = {}

    def add(key, finding: Finding, packets_seen: int = 1) -> None:
        if key in findings:
            findings[key].evidence["packets"] += packets_seen
        else:
            finding.evidence["packets"] = packets_seen
            findings[key] = finding

    for p in packets:
        if p.proto != "TCP" or not p.payload:
            continue
        if p.app == "FTP" and p.dport == 21:
            login = ftp_login(p.payload)
            if login["user"] or login["pass_seen"]:
                add(("ftp", p.src, p.dst), Finding(
                    "plaintext_credentials", "high",
                    f"FTP login sent in clear text from {p.src} to {p.dst}",
                    "FTP sends usernames and passwords unencrypted; anyone on the path can read them.",
                    {"protocol": "FTP", "client": p.src, "server": p.dst, "username": login["user"], "password": "[redacted]"},
                ))
        elif p.app == "TELNET" and p.dport == 23:
            add(("telnet", p.src, p.dst), Finding(
                "plaintext_credentials", "high",
                f"Telnet session in clear text from {p.src} to {p.dst}",
                "Telnet is unencrypted, so any login typed in the session is readable on the wire.",
                {"protocol": "Telnet", "client": p.src, "server": p.dst},
            ))
        elif p.app == "HTTP":
            req = http_request(p.payload)
            if not req:
                continue
            user = basic_auth_username(req["headers"])
            if user is not None:
                add(("basic", p.src, p.dst, user), Finding(
                    "plaintext_credentials", "high",
                    f"HTTP Basic authentication sent in clear text from {p.src} to {p.dst}",
                    "Basic auth is only base64-encoded, not encrypted; over plain HTTP the password is exposed.",
                    {"protocol": "HTTP Basic", "client": p.src, "server": p.dst,
                     "host": req["headers"].get("host", ""), "username": user, "password": "[redacted]"},
                ))
            fields = form_password_fields(req)
            if fields:
                add(("form", p.src, p.dst, req["uri"]), Finding(
                    "plaintext_credentials", "high",
                    f"Password form submitted over plain HTTP from {p.src} to {p.dst}",
                    "A form containing a password field was POSTed without TLS.",
                    {"protocol": "HTTP form", "client": p.src, "server": p.dst,
                     "host": req["headers"].get("host", ""), "uri": req["uri"][:120], "password_fields": fields},
                ))
    return list(findings.values())


# ------------------------------------------------------------------ ARP spoofing
def detect_arp_spoofing(packets: list[Packet]) -> list[Finding]:
    """One IP address announced by more than one MAC address.

    Can also be a benign DHCP/failover change (e.g. a router pair using VRRP/HSRP), so
    the evidence lists both MACs for a human to judge.
    """
    owners: dict = defaultdict(Counter)
    for p in packets:
        if p.proto == "ARP" and p.arp_ip and p.arp_ip != "0.0.0.0" and p.arp_mac:
            owners[p.arp_ip][p.arp_mac] += 1

    findings = []
    for ip, macs in owners.items():
        if len(macs) > 1:
            findings.append(Finding(
                rule="arp_spoofing",
                severity="high",
                title=f"IP address {ip} claimed by {len(macs)} different MAC addresses",
                description="Conflicting ARP announcements can mean a man-in-the-middle (ARP poisoning) attack.",
                evidence={"ip": ip, "mac_addresses": dict(macs.most_common())},
            ))
    return findings


# ------------------------------------------------------------------ unusual ports
def detect_unusual_ports(packets: list[Packet]) -> list[Finding]:
    """Traffic to ports that default malware tooling commonly uses (small, documented list)."""
    hits: dict = defaultdict(lambda: {"packets": 0, "clients": set()})
    for p in packets:
        if p.proto in ("TCP", "UDP") and p.dport in SUSPICIOUS_PORTS:
            h = hits[(p.dst, p.dport)]
            h["packets"] += 1
            h["clients"].add(p.src)

    findings = []
    for (dst, port), h in hits.items():
        severity, reason = SUSPICIOUS_PORTS[port]
        findings.append(Finding(
            rule="unusual_port",
            severity=severity,
            title=f"Traffic to {dst}:{port}",
            description=f"{reason}. This is a hint to check what service runs there, not proof of malicious activity.",
            evidence={"target": dst, "port": port, "packets": h["packets"], "clients": sorted(h["clients"])[:5]},
        ))
    return findings


RULES = (
    detect_port_scan,
    detect_syn_flood,
    detect_dns_tunneling,
    detect_plaintext_credentials,
    detect_arp_spoofing,
    detect_unusual_ports,
)


def run_all(packets: list[Packet]) -> list[dict]:
    findings: list[Finding] = []
    for rule in RULES:
        findings.extend(rule(packets))
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.rule, f.title))
    return [f.to_dict() for f in findings]
