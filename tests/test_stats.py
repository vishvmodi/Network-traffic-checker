"""Statistics are validated against scapy, an independent reader, not against themselves."""

from collections import Counter

from scapy.all import ARP, IP, TCP, UDP, rdpcap

from analyzer.protocols import extract_sni
from tools.make_samples import build_client_hello


def test_packet_and_byte_totals_match_scapy(samples, reports):
    for name, path in samples.items():
        reference = rdpcap(str(path))
        summary = reports[name]["summary"]
        assert summary["total_packets"] == len(reference), name
        assert summary["total_bytes"] == sum(len(p) for p in reference), name


def test_transport_protocol_counts_match_scapy(samples, reports):
    reference = rdpcap(str(samples["normal.pcap"]))
    expected = Counter()
    for p in reference:
        if p.haslayer(TCP):
            expected["TCP"] += 1
        elif p.haslayer(UDP):
            expected["UDP"] += 1
        elif p.haslayer(ARP):
            expected["ARP"] += 1
        elif p.haslayer(IP):
            expected["ICMP"] += 1
    got = {r["protocol"]: r["packets"] for r in reports["normal.pcap"]["protocols"]["transport"]}
    assert got == dict(expected)


def test_top_talkers_total_bytes_match_scapy(samples, reports):
    reference = rdpcap(str(samples["normal.pcap"]))
    sent = Counter()
    for p in reference:
        if p.haslayer(IP):
            sent[p[IP].src] += len(p)
    talkers = {t["ip"]: t["bytes_sent"] for t in reports["normal.pcap"]["top_talkers"]}
    for ip, n in sent.items():
        assert talkers[ip] == n


def test_dns_queries_extracted(reports):
    names = {q["name"] for q in reports["normal.pcap"]["dns"]["queries"]}
    assert names == {"example.com", "github.com", "www.example.org"}
    assert reports["normal.pcap"]["dns"]["total_queries"] == 3


def test_http_request_extracted(reports):
    request = reports["normal.pcap"]["http_requests"][0]
    assert request["method"] == "GET"
    assert request["host"] == "example.com"
    assert request["uri"] == "/index.html"


def test_tls_sni_extracted(reports):
    assert reports["normal.pcap"]["tls_servers"][0]["server_name"] == "www.example.org"


def test_sni_parser_never_raises_on_truncated_hello():
    hello = build_client_hello("www.example.org")
    assert extract_sni(hello) == "www.example.org"
    for cut in range(len(hello)):          # every possible truncation point
        extract_sni(hello[:cut])           # must not raise
    assert extract_sni(b"") is None
    assert extract_sni(b"\x16\x03\x01\xff\xff\x01" + b"\xff" * 40) is None


def test_timeline_covers_every_packet(reports):
    report = reports["normal.pcap"]
    assert sum(p["packets"] for p in report["timeline"]["points"]) == report["summary"]["total_packets"]
