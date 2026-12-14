"""Generate sample PCAPs with scapy: one benign capture plus one per detection rule.

All addresses come from private ranges or the RFC 5737 documentation ranges
(203.0.113.0/24, 198.51.100.0/24), so no real hosts are involved. Output is
deterministic (seeded) so tests are repeatable.

    python tools/make_samples.py            # writes to ./samples
"""

from __future__ import annotations

import argparse
import base64
import random
import struct
from pathlib import Path

from scapy.all import ARP, DNS, DNSQR, DNSRR, ICMP, IP, TCP, UDP, Ether, Raw, wrpcap

BASE_TIME = 1_700_000_000.0

CLIENT, CLIENT_MAC = "192.168.1.20", "02:00:00:00:00:20"
GATEWAY, GATEWAY_MAC = "192.168.1.1", "02:00:00:00:00:01"
ATTACKER, ATTACKER_MAC = "192.168.1.66", "02:00:00:00:00:66"
VICTIM, VICTIM_MAC = "192.168.1.10", "02:00:00:00:00:10"
WEB = "203.0.113.10"
TLS_SERVER = "198.51.100.7"


class Clock:
    """Hands out increasing timestamps and stamps packets with them."""

    def __init__(self, start: float = BASE_TIME):
        self.t = start

    def stamp(self, pkt, step: float = 0.01):
        self.t += step
        pkt.time = self.t
        return pkt


def eth(src: str, dst: str):
    return Ether(src=src, dst=dst)


def tcp_session(clock, c_ip, c_mac, s_ip, s_mac, sport, dport, client_data=b"", server_data=b""):
    """A complete TCP exchange: handshake, optional request/response, close."""
    c_seq, s_seq = 1000, 5000
    up = lambda flags, seq, ack, data=b"": eth(c_mac, s_mac) / IP(src=c_ip, dst=s_ip) / TCP(
        sport=sport, dport=dport, flags=flags, seq=seq, ack=ack) / Raw(data)
    down = lambda flags, seq, ack, data=b"": eth(s_mac, c_mac) / IP(src=s_ip, dst=c_ip) / TCP(
        sport=dport, dport=sport, flags=flags, seq=seq, ack=ack) / Raw(data)
    out = [
        clock.stamp(up("S", c_seq, 0)),
        clock.stamp(down("SA", s_seq, c_seq + 1)),
        clock.stamp(up("A", c_seq + 1, s_seq + 1)),
    ]
    c_seq += 1
    s_seq += 1
    if client_data:
        out.append(clock.stamp(up("PA", c_seq, s_seq, client_data)))
        c_seq += len(client_data)
        out.append(clock.stamp(down("A", s_seq, c_seq)))
    if server_data:
        out.append(clock.stamp(down("PA", s_seq, c_seq, server_data)))
        s_seq += len(server_data)
        out.append(clock.stamp(up("A", c_seq, s_seq)))
    out.append(clock.stamp(up("FA", c_seq, s_seq)))
    out.append(clock.stamp(down("FA", s_seq, c_seq + 1)))
    return out


def build_client_hello(sni: str) -> bytes:
    """A minimal TLS 1.2-style ClientHello carrying a server_name extension."""
    name = sni.encode()
    sni_body = struct.pack("!H", len(name) + 3) + b"\x00" + struct.pack("!H", len(name)) + name
    extensions = struct.pack("!HH", 0, len(sni_body)) + sni_body
    body = (
        b"\x03\x03" + bytes(32) + b"\x00"                  # version, random, empty session id
        + struct.pack("!H", 2) + b"\x13\x01"               # one cipher suite
        + b"\x01\x00"                                      # null compression
        + struct.pack("!H", len(extensions)) + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def http_get(host: str, path: str = "/") -> bytes:
    return f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: sample-client/1.0\r\n\r\n".encode()


# --------------------------------------------------------------------------- captures
def make_normal(rng: random.Random) -> list:
    c = Clock()
    pk = []
    resolver_mac = GATEWAY_MAC
    for name in ("example.com", "github.com", "www.example.org"):
        sport = rng.randint(20000, 60000)
        pk.append(c.stamp(eth(CLIENT_MAC, resolver_mac) / IP(src=CLIENT, dst=GATEWAY) / UDP(sport=sport, dport=53)
                          / DNS(rd=1, qd=DNSQR(qname=name))))
        pk.append(c.stamp(eth(resolver_mac, CLIENT_MAC) / IP(src=GATEWAY, dst=CLIENT) / UDP(sport=53, dport=sport)
                          / DNS(qr=1, qd=DNSQR(qname=name), an=DNSRR(rrname=name, rdata="203.0.113.10"))))
    pk += tcp_session(c, CLIENT, CLIENT_MAC, WEB, GATEWAY_MAC, 40001, 80,
                      http_get("example.com", "/index.html"), b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    pk += tcp_session(c, CLIENT, CLIENT_MAC, TLS_SERVER, GATEWAY_MAC, 40002, 443,
                      build_client_hello("www.example.org"), b"\x16\x03\x03\x00\x04\x02\x00\x00\x00")
    for i in range(30):  # many COMPLETED handshakes: must not look like a SYN flood
        pk += tcp_session(c, CLIENT, CLIENT_MAC, WEB, GATEWAY_MAC, 41000 + i, 80)
    pk.append(c.stamp(eth(CLIENT_MAC, GATEWAY_MAC) / IP(src=CLIENT, dst=GATEWAY) / ICMP(type=8, id=1, seq=1)))
    pk.append(c.stamp(eth(GATEWAY_MAC, CLIENT_MAC) / IP(src=GATEWAY, dst=CLIENT) / ICMP(type=0, id=1, seq=1)))
    pk.append(c.stamp(eth(CLIENT_MAC, "ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=CLIENT_MAC, psrc=CLIENT, pdst=GATEWAY)))
    pk.append(c.stamp(eth(GATEWAY_MAC, CLIENT_MAC) / ARP(op=2, hwsrc=GATEWAY_MAC, psrc=GATEWAY, hwdst=CLIENT_MAC, pdst=CLIENT)))
    return pk


def make_port_scan(rng: random.Random) -> list:
    c = Clock()
    pk = []
    open_ports = {22, 80}
    for port in range(1, 101):
        sport = 50000 + port
        pk.append(c.stamp(eth(ATTACKER_MAC, VICTIM_MAC) / IP(src=ATTACKER, dst=VICTIM)
                          / TCP(sport=sport, dport=port, flags="S", seq=1), step=0.02))
        reply = "SA" if port in open_ports else "RA"
        pk.append(c.stamp(eth(VICTIM_MAC, ATTACKER_MAC) / IP(src=VICTIM, dst=ATTACKER)
                          / TCP(sport=port, dport=sport, flags=reply, seq=1, ack=2), step=0.001))
    return pk


def make_syn_flood(rng: random.Random) -> list:
    c = Clock()
    pk = []
    for _ in range(300):
        src = f"198.51.100.{rng.randint(1, 254)}"
        pk.append(c.stamp(eth(ATTACKER_MAC, VICTIM_MAC) / IP(src=src, dst=VICTIM)
                          / TCP(sport=rng.randint(1024, 65535), dport=80, flags="S", seq=rng.randint(0, 2**31)),
                          step=0.001))
    return pk


def make_arp_spoof(rng: random.Random) -> list:
    c = Clock()
    pk = [c.stamp(eth(GATEWAY_MAC, VICTIM_MAC) / ARP(op=2, hwsrc=GATEWAY_MAC, psrc=GATEWAY, hwdst=VICTIM_MAC, pdst=VICTIM))]
    for _ in range(5):  # attacker keeps claiming the gateway's IP
        pk.append(c.stamp(eth(ATTACKER_MAC, VICTIM_MAC)
                          / ARP(op=2, hwsrc=ATTACKER_MAC, psrc=GATEWAY, hwdst=VICTIM_MAC, pdst=VICTIM), step=0.5))
    return pk


def make_dns_tunnel(rng: random.Random) -> list:
    c = Clock()
    pk = []
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    for _ in range(25):
        label = "".join(rng.choice(alphabet) for _ in range(48))
        pk.append(c.stamp(eth(CLIENT_MAC, GATEWAY_MAC) / IP(src=CLIENT, dst=GATEWAY)
                          / UDP(sport=rng.randint(20000, 60000), dport=53)
                          / DNS(rd=1, qd=DNSQR(qname=f"{label}.tunnel.example", qtype="TXT")), step=0.2))
    return pk


def make_plaintext_creds(rng: random.Random) -> list:
    c = Clock()
    pk = []
    ftp_server = "203.0.113.21"
    pk += tcp_session(c, CLIENT, CLIENT_MAC, ftp_server, GATEWAY_MAC, 42001, 21,
                      b"USER alice\r\nPASS S3cretPassw0rd!\r\n", b"230 Login successful.\r\n")
    token = base64.b64encode(b"bob:HunterTwo99").decode()
    pk += tcp_session(c, CLIENT, CLIENT_MAC, WEB, GATEWAY_MAC, 42002, 80,
                      f"GET /admin HTTP/1.1\r\nHost: intranet.example\r\nAuthorization: Basic {token}\r\n\r\n".encode(),
                      b"HTTP/1.1 200 OK\r\n\r\n")
    body = b"username=carol&password=Pa55w0rdXYZ"
    post = (b"POST /login HTTP/1.1\r\nHost: shop.example\r\nContent-Type: application/x-www-form-urlencoded\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
    pk += tcp_session(c, CLIENT, CLIENT_MAC, WEB, GATEWAY_MAC, 42003, 80, post, b"HTTP/1.1 302 Found\r\n\r\n")
    pk += tcp_session(c, CLIENT, CLIENT_MAC, "203.0.113.23", GATEWAY_MAC, 42004, 23,
                      b"admin\r\nhunter2\r\n", b"Welcome\r\n")
    return pk


def make_suspicious_port(rng: random.Random) -> list:
    c = Clock()
    return tcp_session(c, CLIENT, CLIENT_MAC, "203.0.113.99", GATEWAY_MAC, 43001, 4444, b"id\n", b"uid=0(root)\n")


SAMPLES = {
    "normal.pcap": make_normal,
    "port_scan.pcap": make_port_scan,
    "syn_flood.pcap": make_syn_flood,
    "arp_spoof.pcap": make_arp_spoof,
    "dns_tunnel.pcap": make_dns_tunnel,
    "plaintext_creds.pcap": make_plaintext_creds,
    "suspicious_port.pcap": make_suspicious_port,
}


def generate_all(outdir: str | Path) -> dict[str, Path]:
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    paths = {}
    for name, builder in SAMPLES.items():
        path = outdir / name
        wrpcap(str(path), builder(random.Random(1234)))   # fresh seeded RNG per file
        paths[name] = path
    return paths


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default="samples", help="output directory (default: samples)")
    args = ap.parse_args()
    for name, path in generate_all(args.out).items():
        print(f"wrote {path}")


if __name__ == "__main__":
    main()
