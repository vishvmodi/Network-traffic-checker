"""Application-layer helpers: DNS, HTTP, TLS SNI, FTP, Basic auth.

Design rule: every function here is fed attacker-controlled bytes, so none of them
may raise. Malformed input returns an empty result and the analysis carries on.

Security rule: helpers that touch credentials return the USERNAME or the field NAME
only. Passwords are never returned, so they can never leak into a report or log.
"""

from __future__ import annotations

import base64
import binascii
from urllib.parse import parse_qsl

import dpkt

DNS_TYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
    16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY",
}

SERVICES = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    67: "dhcp", 68: "dhcp", 80: "http", 110: "pop3", 123: "ntp", 143: "imap",
    161: "snmp", 443: "https", 445: "smb", 993: "imaps", 995: "pop3s",
    3306: "mysql", 3389: "rdp", 5432: "postgres", 8080: "http-alt", 8443: "https-alt",
}

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"CONNECT ")
PASSWORD_FIELDS = {"password", "passwd", "pass", "pwd", "passphrase"}


# --------------------------------------------------------------------------- DNS
def dns_queries(payload: bytes, over_tcp: bool = False) -> list[tuple[str, str]]:
    """Return [(name, record_type)] for a DNS *query* message, else []."""
    try:
        if over_tcp:
            if len(payload) < 2:
                return []
            payload = payload[2:]  # DNS over TCP has a 2-byte length prefix
        msg = dpkt.dns.DNS(payload)
        if msg.qr != dpkt.dns.DNS_Q:
            return []
        out = []
        for q in msg.qd:
            name = q.name.decode("latin-1") if isinstance(q.name, bytes) else str(q.name)
            out.append((name, DNS_TYPES.get(q.type, str(q.type))))
        return out
    except Exception:  # noqa: BLE001 - hostile input must never crash the analysis
        return []


# -------------------------------------------------------------------------- HTTP
def looks_like_http(payload: bytes) -> bool:
    return payload.startswith(HTTP_METHODS) or payload.startswith(b"HTTP/1.")


def http_request(payload: bytes) -> dict | None:
    """Parse the start of an HTTP/1.x request. Returns None if it isn't one."""
    if not payload.startswith(HTTP_METHODS):
        return None
    try:
        head, _, body = payload.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) < 2:
            return None
        headers = {}
        for line in lines[1:]:
            name, sep, value = line.partition(":")
            if sep:
                headers[name.strip().lower()] = value.strip()
        return {"method": parts[0], "uri": parts[1], "headers": headers, "body": body}
    except Exception:  # noqa: BLE001
        return None


def basic_auth_username(headers: dict) -> str | None:
    """Username from an 'Authorization: Basic ...' header. The password is discarded."""
    value = headers.get("authorization", "")
    if not value.lower().startswith("basic "):
        return None
    try:
        decoded = base64.b64decode(value[6:].strip(), validate=True).decode("latin-1")
    except (binascii.Error, ValueError):
        return None
    return decoded.split(":", 1)[0][:64]


def form_password_fields(request: dict) -> list[str]:
    """Names (never values) of password-like fields in an urlencoded POST body."""
    ctype = request["headers"].get("content-type", "")
    if request["method"] != "POST" or "x-www-form-urlencoded" not in ctype:
        return []
    try:
        pairs = parse_qsl(request["body"].decode("latin-1"), keep_blank_values=True)
    except ValueError:
        return []
    return sorted({k.lower() for k, _ in pairs if k.lower() in PASSWORD_FIELDS})


# --------------------------------------------------------------------------- FTP
def ftp_login(payload: bytes) -> dict:
    """Return {'user': name or None, 'pass_seen': bool}. The password is never kept."""
    result = {"user": None, "pass_seen": False}
    try:
        for line in payload.decode("latin-1").splitlines():
            upper = line.upper()
            if upper.startswith("USER "):
                result["user"] = line[5:].strip()[:64]
            elif upper.startswith("PASS "):
                result["pass_seen"] = True
    except Exception:  # noqa: BLE001
        pass
    return result


# ------------------------------------------------------------------------ TLS SNI
def looks_like_tls(payload: bytes) -> bool:
    """A TLS record header: type 20-23, major version 3."""
    return len(payload) >= 5 and 20 <= payload[0] <= 23 and payload[1] == 3 and payload[2] <= 4


def extract_sni(payload: bytes) -> str | None:
    """Server name from a TLS ClientHello that fits in one TCP segment.

    HTTPS content is encrypted, but the ClientHello is sent before encryption starts,
    so the requested hostname is visible. Every read is bounds-checked: a truncated or
    hostile hello gives None instead of an exception.
    """
    try:
        if len(payload) < 9 or payload[0] != 0x16 or payload[5] != 0x01:
            return None
        record_len = int.from_bytes(payload[3:5], "big")
        hs = payload[5:5 + record_len]
        pos = 4 + 2 + 32                       # handshake header, version, random
        pos += 1 + hs[pos]                     # session id
        pos += 2 + int.from_bytes(hs[pos:pos + 2], "big")   # cipher suites
        pos += 1 + hs[pos]                     # compression methods
        ext_total = int.from_bytes(hs[pos:pos + 2], "big")
        pos += 2
        end = min(len(hs), pos + ext_total)
        while pos + 4 <= end:
            ext_type = int.from_bytes(hs[pos:pos + 2], "big")
            ext_len = int.from_bytes(hs[pos + 2:pos + 4], "big")
            pos += 4
            if ext_type == 0:                  # server_name extension
                body = hs[pos:pos + ext_len]
                if len(body) >= 5 and body[2] == 0:
                    name_len = int.from_bytes(body[3:5], "big")
                    return body[5:5 + name_len].decode("ascii")
            pos += ext_len
    except (IndexError, ValueError, UnicodeDecodeError):
        return None
    return None
