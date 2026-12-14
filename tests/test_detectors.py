"""Every rule has a capture that must trigger it, and the benign capture must trigger none."""

import json

import pytest

from tests.conftest import rules_in


def test_normal_traffic_has_no_findings(reports):
    assert reports["normal.pcap"]["findings"] == []


@pytest.mark.parametrize("sample,rule", [
    ("port_scan.pcap", "port_scan"),
    ("syn_flood.pcap", "syn_flood"),
    ("arp_spoof.pcap", "arp_spoofing"),
    ("dns_tunnel.pcap", "dns_tunneling"),
    ("plaintext_creds.pcap", "plaintext_credentials"),
    ("suspicious_port.pcap", "unusual_port"),
])
def test_attack_capture_triggers_its_rule(reports, sample, rule):
    assert rule in rules_in(reports[sample])


@pytest.mark.parametrize("sample,rule", [
    ("port_scan.pcap", "syn_flood"),       # a scan is many ports, not one flooded port
    ("syn_flood.pcap", "port_scan"),       # a flood is one port, not many
])
def test_scan_and_flood_do_not_confuse_each_other(reports, sample, rule):
    assert rule not in rules_in(reports[sample])


def test_port_scan_evidence(reports):
    finding = next(f for f in reports["port_scan.pcap"]["findings"] if f["rule"] == "port_scan")
    assert finding["evidence"]["source"] == "192.168.1.66"
    assert finding["evidence"]["target"] == "192.168.1.10"
    assert finding["evidence"]["distinct_ports"] == 100
    assert finding["severity"] == "high"


def test_syn_flood_evidence(reports):
    finding = next(f for f in reports["syn_flood.pcap"]["findings"] if f["rule"] == "syn_flood")
    assert finding["evidence"]["syn_packets"] == 300
    assert finding["evidence"]["completed_handshakes"] == 0


def test_arp_spoof_lists_both_macs(reports):
    finding = reports["arp_spoof.pcap"]["findings"][0]
    assert finding["evidence"]["ip"] == "192.168.1.1"
    assert set(finding["evidence"]["mac_addresses"]) == {"02:00:00:00:00:01", "02:00:00:00:00:66"}


def test_all_four_credential_leaks_found(reports):
    protocols = {f["evidence"]["protocol"] for f in reports["plaintext_creds.pcap"]["findings"]}
    assert protocols == {"FTP", "HTTP Basic", "HTTP form", "Telnet"}


def test_passwords_never_appear_in_the_report(reports):
    """The most important security test: secrets in the capture must not leak into output."""
    dump = json.dumps(reports["plaintext_creds.pcap"])
    for secret in ("S3cretPassw0rd!", "HunterTwo99", "Pa55w0rdXYZ", "hunter2"):
        assert secret not in dump
    assert "alice" in dump and "bob" in dump        # usernames are fine; passwords are not
