"""Captures are untrusted input: bad files must fail cleanly, bad packets must not abort."""

import json
import os
import struct

import pytest

from analyzer.analysis import analyze_file
from analyzer.cli import main
from analyzer.parser import CaptureError, parse_capture


def test_garbage_file_is_rejected(tmp_path):
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(os.urandom(2048))
    with pytest.raises(CaptureError):
        parse_capture(bad)


def test_empty_file_is_rejected(tmp_path):
    empty = tmp_path / "empty.pcap"
    empty.write_bytes(b"")
    with pytest.raises(CaptureError):
        parse_capture(empty)


def test_missing_file_is_rejected(tmp_path):
    with pytest.raises(CaptureError):
        parse_capture(tmp_path / "nope.pcap")


def test_oversized_file_is_rejected_before_parsing(samples):
    with pytest.raises(CaptureError, match="limit"):
        parse_capture(samples["normal.pcap"], max_bytes=100)


def test_truncated_capture_keeps_the_good_packets(samples, tmp_path):
    data = samples["normal.pcap"].read_bytes()
    cut = tmp_path / "cut.pcap"
    cut.write_bytes(data[: len(data) - 30])          # chop the tail mid-record
    result = parse_capture(cut)
    assert len(result.packets) > 50


def _pcap_with_records(path, records):
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)  # Ethernet
    body = b"".join(struct.pack("<IIII", 1_700_000_000 + i, 0, len(r), len(r)) + r for i, r in enumerate(records))
    path.write_bytes(header + body)


def test_malformed_packets_are_counted_not_fatal(tmp_path):
    path = tmp_path / "junk.pcap"
    # IPv4 ethertype, then random garbage where the IP header should be
    junk = b"\xaa" * 6 + b"\xbb" * 6 + b"\x08\x00" + os.urandom(40)
    _pcap_with_records(path, [junk, b"\x00" * 3, junk])
    report = analyze_file(path)
    assert report["summary"]["total_packets"] == 3     # every frame still counted


def test_packet_limit_stops_parsing(samples):
    result = parse_capture(samples["normal.pcap"], max_packets=10)
    assert len(result.packets) == 10
    assert result.truncated


def test_report_never_leaks_server_paths(samples):
    report = analyze_file(samples["normal.pcap"])
    assert report["capture"]["filename"] == "normal.pcap"
    assert str(samples["normal.pcap"].parent) not in json.dumps(report)


def test_cli_writes_valid_json(samples, tmp_path, capsys):
    out = tmp_path / "report.json"
    assert main([str(samples["port_scan.pcap"]), "-o", str(out)]) == 0
    report = json.loads(out.read_text())
    assert report["findings"][0]["rule"] == "port_scan"


def test_cli_returns_error_code_for_bad_file(tmp_path, capsys):
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"not a capture at all")
    assert main([str(bad)]) == 2
    assert "error:" in capsys.readouterr().err
