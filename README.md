# Network Traffic Analyzer

Analyze a PCAP/PCAPNG capture: protocol breakdown, top talkers, conversations, DNS
queries, HTTP requests, TLS server names, and rule-based security findings. Output is
JSON (for the upcoming web dashboard) or a readable text summary.

**Status:** Milestone 1 and 2 complete (CLI analyzer + detection rules + tests).
API (FastAPI + PostgreSQL), React dashboard and deployment come next.

## Quick start

```bash
python3 -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt

python tools/make_samples.py                  # creates ./samples/*.pcap
python -m analyzer.cli samples/port_scan.pcap --text
python -m analyzer.cli samples/port_scan.pcap -o report.json
pytest                                        # 32 tests
```

Example (`--text`):

```
Capture: port_scan.pcap (pcap, 14024 bytes)
Packets: 200   Bytes: 10800   Duration: 2.079991s
...
Findings: 1
  [HIGH  ] port_scan: Port scan from 192.168.1.66 against 192.168.1.10
```

## What it detects

| Rule | Triggers when | Known weakness |
| --- | --- | --- |
| `port_scan` | One source sends SYNs to 20+ distinct ports of one target within 10 s | Misses UDP/FIN/NULL scans and slow scans |
| `syn_flood` | 100+ SYNs to one port and at most 10% complete the handshake | Spoofed sources look like many clients; threshold is a guess |
| `dns_tunneling` | 5+ queries to a domain with long (30+ chars) or high-entropy subdomains | CDN and antivirus lookups can look similar |
| `plaintext_credentials` | FTP login, HTTP Basic auth, HTTP password form, or Telnet in clear text | Only sees traffic inside a single captured segment |
| `arp_spoofing` | One IP announced by more than one MAC | Failover pairs (VRRP/HSRP) look identical |
| `unusual_port` | Traffic to a short list of ports used by default backdoor tooling | Hint only; IRC and ADB can be legitimate |

These are heuristics. Each finding carries its evidence so a human can judge it.

## Security decisions

- **Captures are untrusted input.** Size cap (25 MB default), packet cap, and per-packet
  error handling: one malformed packet is counted and skipped, never fatal.
- **Passwords never reach the report.** Findings contain usernames and field *names*
  only. A test fails if any known secret from the sample capture appears in the output.
- **Reports show the file name, not its path**, so server directories do not leak.
- **Raw captures should be deleted after analysis** once the web API exists (they can
  hold credentials); only the computed report is kept.
- **Live capture is deliberately not supported.** It needs root and a capture driver,
  cannot run on a cloud host, and capturing on networks you do not own is legally risky.

## Validating results against Wireshark

The automated tests cross-check packet counts, byte totals, protocol counts and
per-host bytes against **scapy**, an independent reader. They do **not** replace a manual
Wireshark check, which still needs doing on a real capture:

1. Run `python -m analyzer.cli capture.pcap --text` and note the totals.
2. In Wireshark open the same file.
3. Compare *Statistics > Capture File Properties* (packets, bytes) with `summary`.
4. Compare *Statistics > Protocol Hierarchy* with `protocols.transport`.
   Application-layer rows (DNS/HTTP/TLS) will differ: this tool labels per packet and does
   not reassemble TCP streams.
5. Compare *Statistics > Conversations > IPv4* with `conversations`, and
   *Statistics > Endpoints* with `top_talkers`.

Record your results here once done (this is the evidence interviewers will ask for):

| File | Packets (tool / Wireshark) | Bytes (tool / Wireshark) | Notes |
| --- | --- | --- | --- |
| _fill in_ | | | |

## Limitations

- Application-layer labels are per-packet heuristics, not stream reassembly.
- TLS payloads are encrypted; only the ClientHello server name (SNI) is visible, and only
  when the hello fits in one TCP segment.
- IPv4 and IPv6 over Ethernet, raw IP and Linux cooked captures are supported; other
  link types are counted as frames but not decoded.
- Only the first 2048 bytes of each packet payload are inspected.

## Project layout

```
analyzer/
  parser.py      PCAP/PCAPNG -> Packet records (limits, per-packet error handling)
  protocols.py   DNS / HTTP / TLS-SNI / FTP helpers (never raise, never return passwords)
  stats.py       summary, protocols, talkers, ports, conversations, timeline, DNS, HTTP, TLS
  detectors.py   the six rules + Finding model
  analysis.py    file in -> JSON-serialisable report out
  cli.py         command line interface
tools/make_samples.py   generates benign + attack captures with scapy
tests/                  pytest suite
```

## Roadmap

- [x] Milestone 1: CLI analyzer
- [x] Milestone 2: detection rules and tests
- [ ] Milestone 3: FastAPI + PostgreSQL (upload, history, worker with timeout)
- [ ] Milestone 4: React dashboard
- [ ] Milestone 5: PDF reports, deployment, screenshots
