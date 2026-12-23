"""Read a pcap/pcapng into connections, DNS records and application metadata.

Works on any capture, including truncated ones (snap length): byte counts come from the IP header's
total length, not from how much of each packet was saved. Only IPv4 is analysed.
"""
from __future__ import annotations

import struct
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

import dpkt

PREFIX = 2048          # bytes of each direction's stream kept for protocol parsing


@dataclass
class Flow:
    proto: str                      # tcp | udp
    client: str
    server: str
    sport: int
    dport: int
    start: float
    end: float
    up: int = 0                     # payload bytes client -> server
    down: int = 0
    pkts: int = 0
    syn: bool = False
    synack: bool = False
    rst: bool = False
    pre_up: bytearray = field(default_factory=bytearray, repr=False)
    pre_down: bytearray = field(default_factory=bytearray, repr=False)
    _next_up: int | None = field(default=None, repr=False)
    _next_down: int | None = field(default=None, repr=False)
    # filled by parse_app
    sni: str | None = None
    http: dict | None = None
    name: str | None = None         # best known name for the server

    @property
    def established(self) -> bool:
        return self.synack or (self.proto == "tcp" and not self.syn and self.up + self.down > 0)

    @property
    def failed(self) -> bool:
        return self.proto == "tcp" and self.syn and not self.synack


@dataclass
class DnsQuery:
    ts: float
    client: str
    qname: str
    qtype: int


@dataclass
class Capture:
    flows: list[Flow]
    dns: list[DnsQuery]
    names: dict[str, str]           # ip -> name learned from DNS answers
    start: float
    end: float
    packets: int


def _ip_from_frame(buf: bytes, linktype: int) -> bytes | None:
    if linktype == 1:                           # Ethernet
        if len(buf) < 14:
            return None
        et, off = struct.unpack_from(">H", buf, 12)[0], 14
        while et in (0x8100, 0x88A8) and len(buf) >= off + 4:
            et, off = struct.unpack_from(">H", buf, off + 2)[0], off + 4
        return buf[off:] if et == 0x0800 else None
    if linktype == 113:                         # Linux cooked
        return buf[16:] if len(buf) > 16 and struct.unpack_from(">H", buf, 14)[0] == 0x0800 else None
    if linktype == 276:                         # Linux cooked v2
        return buf[20:] if len(buf) > 20 and struct.unpack_from(">H", buf, 0)[0] == 0x0800 else None
    if linktype in (101, 228, 12, 14):          # raw IP
        return buf if buf and buf[0] >> 4 == 4 else None
    if linktype == 0:                           # BSD loopback
        return buf[4:] if len(buf) > 4 and buf[4] >> 4 == 4 else None
    return None


def _ip(b: bytes) -> str:
    return "%d.%d.%d.%d" % tuple(b)


def _packets(path: Path):
    with open(path, "rb") as f:
        magic = f.read(4)
        f.seek(0)
        if magic == b"\x0a\x0d\x0d\x0a":
            r = dpkt.pcapng.Reader(f)
        else:
            r = dpkt.pcap.Reader(f)
        lt = r.datalink()
        for ts, buf in r:
            yield float(ts), lt, buf


def read(path: str | Path) -> Capture:
    flows: dict[tuple, Flow] = {}
    done: list[Flow] = []
    dns: list[DnsQuery] = []
    names: dict[str, str] = {}
    first = last = None
    n = 0
    for ts, lt, buf in _packets(Path(path)):
        ip = _ip_from_frame(buf, lt)
        if ip is None or len(ip) < 20 or ip[0] >> 4 != 4:
            continue
        n += 1
        first = ts if first is None else first
        last = ts
        ihl = (ip[0] & 15) * 4
        total = struct.unpack_from(">H", ip, 2)[0]
        frag = struct.unpack_from(">H", ip, 6)[0] & 0x1FFF
        proto = ip[9]
        src, dst = _ip(ip[12:16]), _ip(ip[16:20])
        l4 = ip[ihl:]
        if frag or len(l4) < 8:
            continue
        sp, dp = struct.unpack_from(">HH", l4, 0)
        if proto == 6 and len(l4) >= 20:
            seq = struct.unpack_from(">I", l4, 4)[0]
            doff = (l4[12] >> 4) * 4
            flags = l4[13]
            plen = max(0, total - ihl - doff)
            data = l4[doff:doff + plen]
            syn, ack, rst, fin = flags & 2, flags & 16, flags & 4, flags & 1
            key = (src, sp, dst, dp)
            rkey = (dst, dp, src, sp)
            if syn and not ack:
                old = flows.pop(key, None)
                if old:
                    done.append(old)
                fl = flows[key] = Flow("tcp", src, dst, sp, dp, ts, ts, syn=True)
                fl._next_up = (seq + 1) & 0xFFFFFFFF
            fl = flows.get(key)
            up = True
            if fl is None:
                fl = flows.get(rkey)
                up = False
            if fl is None:                        # mid-stream: guess the client by port
                if dp < sp:
                    fl = flows[key] = Flow("tcp", src, dst, sp, dp, ts, ts)
                    up = True
                else:
                    fl = flows[rkey] = Flow("tcp", dst, src, dp, sp, ts, ts)
                    up = False
            fl.end, fl.pkts = ts, fl.pkts + 1
            if syn and ack and not up:
                fl.synack = True
                fl._next_down = (seq + 1) & 0xFFFFFFFF
            if rst:
                fl.rst = True
            if plen:
                if up:
                    fl.up += plen
                    pre, nxt = fl.pre_up, fl._next_up
                else:
                    fl.down += plen
                    pre, nxt = fl.pre_down, fl._next_down
                if len(pre) < PREFIX and (nxt is None or seq == nxt):
                    pre += data[:PREFIX - len(pre)]
                    if len(data) < plen:          # truncated packet: the stream has a gap after this
                        nxt = -1
                    else:
                        nxt = (seq + plen) & 0xFFFFFFFF
                    if up:
                        fl._next_up = nxt
                    else:
                        fl._next_down = nxt
        elif proto == 17:
            plen = max(0, total - ihl - 8)
            data = l4[8:8 + plen]
            if 53 in (sp, dp) and data:
                try:
                    d = dpkt.dns.DNS(data)
                except Exception:
                    d = None
                if d is not None:
                    if d.qr == dpkt.dns.DNS_Q and d.qd:
                        dns.append(DnsQuery(ts, src, d.qd[0].name.lower(), d.qd[0].type))
                    elif d.qr == dpkt.dns.DNS_R:
                        for rr in d.an:
                            if rr.type == dpkt.dns.DNS_A and len(rr.rdata) == 4:
                                names[_ip(rr.rdata)] = rr.name.lower()
            key, rkey = (src, sp, dst, dp), (dst, dp, src, sp)
            fl = flows.get(key)
            up = True
            if fl is None:
                fl = flows.get(rkey)
                up = False
            if fl is None or ts - fl.end > 120:
                if fl is not None:
                    done.append(flows.pop(key if up else rkey))
                fl = flows[key] = Flow("udp", src, dst, sp, dp, ts, ts)
                up = True
            fl.end, fl.pkts = ts, fl.pkts + 1
            if up:
                fl.up += plen
            else:
                fl.down += plen
    done.extend(flows.values())
    done.sort(key=lambda f: f.start)
    for f in done:
        parse_app(f)
        f.name = f.sni or (f.http or {}).get("host") or names.get(f.server)
    return Capture(done, dns, names, first or 0.0, last or 0.0, n)


def _sni(b: bytes) -> str | None:
    try:
        if len(b) < 43 or b[0] != 0x16 or b[5] != 0x01:
            return None
        p = 9 + 2 + 32
        p += 1 + b[p]
        p += 2 + struct.unpack_from(">H", b, p)[0]
        p += 1 + b[p]
        end = p + 2 + struct.unpack_from(">H", b, p)[0]
        p += 2
        while p + 4 <= min(end, len(b)):
            et, el = struct.unpack_from(">HH", b, p)
            if et == 0 and p + 9 <= len(b):
                ln = struct.unpack_from(">H", b, p + 7)[0]
                return b[p + 9:p + 9 + ln].decode("ascii", "replace").lower()
            p += 4 + el
    except (IndexError, struct.error):
        return None
    return None


def _headers(b: bytes) -> tuple[str, dict, bytes] | None:
    i = b.find(b"\r\n\r\n")
    if i < 0:
        return None
    lines = b[:i].decode("latin-1").split("\r\n")
    h = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            h[k.strip().lower()] = v.strip()
    return lines[0], h, b[i + 4:]


def file_kind(body: bytes, path: str = "") -> str | None:
    """What a downloaded body looks like from its first bytes."""
    if body[:2] == b"MZ":
        return "windows-executable"
    if body[:4] == b"\x7fELF":
        return "linux-executable"
    if body[:4] == b"PK\x03\x04":
        n = struct.unpack_from("<H", body, 26)[0] if len(body) >= 30 else 0
        inner = body[30:30 + n].decode("latin-1", "replace").lower()
        if inner.endswith((".exe", ".scr", ".dll", ".js", ".vbs", ".hta", ".bat", ".ps1", ".lnk", ".iso")):
            return f"archive-with-{inner.rsplit('.', 1)[-1]} ({inner})"
        return "archive"
    if path.lower().endswith((".exe", ".scr", ".msi", ".hta", ".ps1")):
        return "executable-by-name"
    return None


def parse_app(f: Flow) -> None:
    if f.proto != "tcp":
        return
    up, down = bytes(f.pre_up), bytes(f.pre_down)
    if up[:1] == b"\x16":
        f.sni = _sni(up)
    elif up[:4] in (b"GET ", b"POST", b"PUT ", b"HEAD"):
        req = _headers(up)
        if req:
            line, h, body = req
            parts = line.split(" ")
            info = {"method": parts[0], "path": parts[1] if len(parts) > 1 else "", "host": h.get("host", "").lower(),
                    "ua": h.get("user-agent", ""), "req_body": body[:200]}
            res = _headers(down) if down[:5] == b"HTTP/" else None
            if res:
                rline, rh, rbody = res
                try:
                    info["status"] = int(rline.split(" ")[1])
                except (IndexError, ValueError):
                    info["status"] = None
                info["ctype"] = rh.get("content-type", "")
                info["length"] = int(rh.get("content-length", "0") or 0)
                info["kind"] = file_kind(rbody, info["path"])
            f.http = info
    f.pre_up, f.pre_down = bytearray(up[:300]), bytearray(down[:300])   # keep memory small


def registered_domain(name: str | None) -> str | None:
    """Last two labels (three for common two-level suffixes like co.uk)."""
    if not name:
        return None
    parts = name.rstrip(".").split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "gov", "ac", "net") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])
