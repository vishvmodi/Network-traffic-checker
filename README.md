# Network Traffic Analyzer

Upload a PCAP/PCAPNG capture and get a protocol breakdown, top talkers, conversations,
DNS queries, HTTP requests, TLS server names and rule-based security findings. Use it as a
**command line tool** or as a **REST API** backed by PostgreSQL.

**Status:** analyzer, detection rules and API are done and tested. The React dashboard,
PDF reports and deployment are next (see Roadmap). Nothing here is deployed yet.

## Quick start: command line

```bash
python3 -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt

python tools/make_samples.py                  # creates ./samples/*.pcap
python -m analyzer.cli samples/port_scan.pcap --text
python -m analyzer.cli samples/port_scan.pcap -o report.json
pytest                                        # 87 tests (SQLite by default)
```

## Quick start: API

```bash
# 1. PostgreSQL 16 with a UTF8 database (any way you like, e.g. Docker):
docker run -d --name ta-db -e POSTGRES_PASSWORD=postgres -p 5432:5432 postgres:16
docker exec ta-db createdb -U postgres trafficdb

# 2. Configure and run
cp .env.example .env                          # edit TA_DATABASE_URL if needed
uvicorn app.main:app --reload                 # docs at http://127.0.0.1:8000/docs

# 3. Try it
curl -c jar.txt -F "file=@samples/port_scan.pcap" http://127.0.0.1:8000/api/analyses
curl -b jar.txt http://127.0.0.1:8000/api/analyses
```

Tables are created on startup. (Real schema migrations with Alembic are a listed
improvement.)

### Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Liveness plus a database check (503 if the DB is down) |
| `POST` | `/api/analyses` | Upload a capture (multipart field `file`); returns the summary, `201` |
| `GET` | `/api/analyses?limit=&offset=` | Your analyses, newest first (`limit` 1-100) |
| `GET` | `/api/analyses/{id}` | One analysis including the full report |
| `GET` | `/api/analyses/{id}/report` | The report as a JSON file download |
| `DELETE` | `/api/analyses/{id}` | Delete one (`204`) |

Errors: `413` too large, `422` not a usable capture or analysis timed out, `404` not found
(also returned for someone else's id), `409` per-owner quota reached, `429` rate limited
(with `Retry-After`), `503` analyzer busy.

## What it detects

| Rule | Triggers when | Known weakness |
| --- | --- | --- |
| `port_scan` | One source sends SYNs to 20+ distinct ports of one target within 10 s | Misses UDP/FIN/NULL scans and slow scans |
| `syn_flood` | 100+ SYNs to one port and at most 10% complete the handshake | Spoofed sources look like many clients; thresholds are guesses |
| `dns_tunneling` | 5+ queries to a domain with long (30+ chars) or high-entropy subdomains | CDN and antivirus lookups can look similar |
| `plaintext_credentials` | FTP login, HTTP Basic auth, HTTP password form, or Telnet in clear text | Only sees data inside a single captured segment |
| `arp_spoofing` | One IP announced by more than one MAC | Failover pairs (VRRP/HSRP) look identical |
| `unusual_port` | Traffic to a short list of ports used by default backdoor tooling | A hint only; IRC and ADB can be legitimate |

These are heuristics. Each finding carries its evidence so a human can judge it.

## Security design

**Who can see what.** There are no accounts. The first upload sets a random secret in an
`HttpOnly` cookie (`SameSite=Lax`, `Secure` in production). Only its SHA-256 hash is stored,
and every query is filtered by that hash, so one visitor cannot read, download or delete
another's analyses. Someone else's id returns `404`, the same as a missing id, so ids
cannot be probed. Clearing cookies means losing access to old analyses.

**The upload pipeline** (each step runs only if the previous one passed):

1. *Rate limit* (middleware): 10 uploads and 120 API requests per minute per IP. Runs
   before the body is read, so a throttled client costs almost nothing.
2. *Size cap* (middleware): 25 MB. Checked against `Content-Length` immediately, and
   again while bytes stream in, so a lying or chunked client is cut off early.
3. *Per-owner quota and retention*: 50 analyses per visitor; analyses expire after 7 days.
4. *Concurrency limit*: 2 analyses at once, otherwise `503`.
5. *Safe save*: random file name in a private (`0700`) directory; the size cap is
   enforced a second time; the client's file name is never used on disk.
6. *Format check*: the first 4 bytes must be a PCAP/PCAPNG magic number. The file
   extension is ignored.
7. *Sandboxed worker*: the parser runs in a separate process with a hard timeout (30 s),
   memory cap (1 GB), CPU cap, no file-write ability, and an environment containing no
   secrets (it never sees the database URL).
8. *Cleanup*: the raw capture is deleted in a `finally` block whether analysis succeeded or
   not. Only the computed report is stored. Leftovers from a crash are removed at startup.

**Other measures:** passwords found in captures are never copied into reports (usernames and
field names only, enforced by a test); responses carry `nosniff`, `X-Frame-Options: DENY`, a
deny-all CSP and `Cache-Control: no-store`; CORS is off unless configured; unexpected errors
return a generic `500` with no stack trace; response models are explicit so internal columns
like `owner_hash` cannot leak.

## Testing

```bash
pytest                                        # SQLite, no setup needed

# against real PostgreSQL (what production uses):
TA_TEST_DATABASE_URL=postgresql+psycopg://postgres:postgres@127.0.0.1:5432/trafficdb_test pytest
```

87 tests, passing on **SQLite** and on **PostgreSQL 16**. They cover: statistics checked
against scapy as an independent reader; every detection rule; ownership and cross-visitor
access; upload hardening; the size cap and magic-byte check tested **layer by layer** (the
route and the middleware overlap, so outcome tests alone would hide a broken layer);
rate limits; quotas; retention; worker timeout and memory limit; headers; CORS.

I also **mutation-tested** the security-critical code: 12 deliberate breakages (remove the
owner filter, skip deleting the raw file, drop each size check, leak the environment to the
worker, and so on). All 12 are caught by at least one test.

### Validating results against Wireshark (still to do)

The analyzer's counts are cross-checked against scapy in the tests, but **not yet against
Wireshark on a real capture**. Do this once and record it:

1. `python -m analyzer.cli capture.pcap --text` and note the totals.
2. Open the same file in Wireshark; compare *Statistics > Capture File Properties* with `summary`.
3. Compare *Statistics > Protocol Hierarchy* with `protocols.transport`. Application-layer rows
   (DNS/HTTP/TLS) will differ: this tool labels per packet and does not reassemble streams.
4. Compare *Statistics > Conversations > IPv4* with `conversations`, and *Endpoints* with `top_talkers`.

| File | Packets (tool / Wireshark) | Bytes (tool / Wireshark) | Notes |
| --- | --- | --- | --- |
| _fill in_ | | | |

## Deployment (not done yet)

`render.yaml` is a starting point for the API on Render with a Render Postgres database. It
has **not been deployed or validated**; check Render's current blueprint format and free-tier
limits first (free services can sleep and free databases can be time-limited).

**Use one origin for browser and API.** The ownership cookie is `SameSite=Lax`, so it is only
sent when the page and API share a site. Do not point the Vercel frontend straight at the
Render URL (different sites, so the cookie would not be sent). Instead add a Vercel rewrite
so the browser only talks to the Vercel domain:

```json
{ "rewrites": [{ "source": "/api/:path*", "destination": "https://YOUR-API.onrender.com/api/:path*" }] }
```

(`YOUR-API` is a placeholder. Verify the rewrite syntax against Vercel's docs.)

## Limitations

- **Rate limits are per process and per IP.** Behind Render or a proxy the server may see the
  proxy's IP, so limiting is coarse. Treat it as flood protection, not per-user fairness. I did
  not enable trusting `X-Forwarded-For`, because that header can be spoofed.
- **Anonymous ownership**, not accounts: no cross-device access, and lost cookie = lost data.
- **No schema migrations yet** (`create_all` at startup).
- **Analysis runs inside the upload request** (up to 30 s). A job queue would scale better.
- Application-layer labels are per-packet heuristics, not TCP stream reassembly.
- TLS payloads are encrypted; only the ClientHello server name is visible, and only when the
  hello fits in one TCP segment.
- Only IPv4/IPv6 over Ethernet, raw IP and Linux cooked captures are decoded.
- The worker sandbox uses OS resource limits (Linux/macOS). It is not a container; a real
  deployment should also run the service as an unprivileged user.
- Detection thresholds were chosen on synthetic captures, not tuned on real traffic.

## Troubleshooting

- **`TypeError: cannot use a string pattern on a bytes-like object` at startup:** the
  PostgreSQL database is `SQL_ASCII`. psycopg 3 then returns bytes instead of text. Create the
  database with UTF8: `CREATE DATABASE trafficdb TEMPLATE template0 ENCODING 'UTF8';`
- **Cookie not set during local development:** set `TA_COOKIE_SECURE=false` when using plain http.

## Project layout

```
analyzer/        pure analysis library
  parser.py        PCAP/PCAPNG -> Packet records (limits, per-packet error handling)
  protocols.py     DNS / HTTP / TLS-SNI / FTP helpers (never raise, never return passwords)
  stats.py         summary, protocols, talkers, ports, conversations, timeline, DNS, HTTP, TLS
  detectors.py     the six rules and the Finding model
  analysis.py      file in -> JSON-serialisable report out
  cli.py           command line interface
app/             FastAPI service
  main.py          application factory, middleware order, startup tasks
  api.py           routes and the upload pipeline
  middleware.py    rate limit, body-size cap, security headers (pure ASGI)
  security.py      anonymous ownership cookie, sliding-window limiter
  worker.py        sandboxed subprocess runner
  models.py        Analysis table, retention purge
  config.py        settings (env vars prefixed TA_)
tools/make_samples.py    benign and attack captures generated with scapy
tests/                   pytest suite
```

## Roadmap

- [x] Milestone 1: CLI analyzer
- [x] Milestone 2: detection rules and tests
- [x] Milestone 3: FastAPI + PostgreSQL
- [ ] Milestone 4: React dashboard
- [ ] Milestone 5: PDF reports, deployment, screenshots, Wireshark validation table
