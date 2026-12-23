"""Synthetic packet captures of a small finance office, with an attack woven into normal traffic.

Every capture comes with a ground-truth file: each attack step, its MITRE ATT&CK technique, when it
started and ended, and which hosts were involved. Nothing here is real malware: the "malicious
download" is random bytes behind a fake program header.

Variants of the same attack:
  plaintext   the download and the command-and-control (C2) traffic use plain HTTP
  encrypted   the same over TLS: only the server name (SNI), sizes and timing are visible
  evasive     encrypted, plus: C2 timing randomized by +/-50% around 5 minutes, a slow scan, a slow
              brute force, low-and-slow DNS tunnelling, and the stolen data uploaded in small pieces
              to the cloud-backup service the office already uses
  adaptive    an attacker who knows how the baselined detectors work and stays just under every
              threshold: malware and C2 hosted on a CDN everyone uses, 16 probes instead of 234,
              6 password tries, the tool dropped on the file server instead of another PC, and
              exfiltration capped at what the thresholds allow (about 4.5 MB and 300 bytes)

The office traffic includes look-alikes that fool naive detectors: mail clients that poll on a
timer (like beacons), a licence checker that calls one rare server on a timer, a nightly-style
backup to the cloud (like exfiltration), long CDN host names (like DNS tunnelling), and users
mistyping a password (like a brute force).

Bulk transfers are written as 16 KB segments, as captures taken on a host with segmentation
offload look, to keep files small; analysis depends on byte counts, not segment sizes.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import random
import struct
from dataclasses import dataclass, field
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import PcapWriter

START = 1_793_710_800.0            # 2026-11-03 13:00 UTC, 09:00 in the office (UTC-4)
DURATION = 7200
SUBNET = "10.20.0."
RESOLVER, FILESERVER, FINANCE_APP = SUBNET + "2", SUBNET + "5", SUBNET + "6"
VICTIM, LATERAL_TARGET = SUBNET + "17", SUBNET + "14"
GATEWAY_MAC = "02:00:00:00:00:01"
SNAP = 256                         # bytes of TCP payload kept per packet, like `tcpdump -s 310`
_R = random.Random(0)                # payload bytes: seeded too, so a seed gives the same file every time


def RB(n: int) -> bytes:
    return _R.randbytes(n)


_POOL = RB(SNAP)


class Fill:
    """A payload of `n` bytes that is never materialized: only `prefix` and filler for the captured part."""
    __slots__ = ("n", "prefix")

    def __init__(self, n: int, prefix: bytes = b""):
        self.n, self.prefix = max(n, len(prefix)), prefix


def blen(x) -> int:
    return x.n if isinstance(x, Fill) else len(x)


def part(x, off: int, k: int) -> bytes:
    if not isinstance(x, Fill):
        return x[off:off + k]
    p = x.prefix[off:off + k]
    return p + _POOL[:k - len(p)]

POPULAR = ["www.google.com", "login.microsoftonline.com", "www.office.com", "outlook.office365.com",
           "teams.microsoft.com", "www.linkedin.com", "www.youtube.com", "news.bbc.co.uk", "www.eccb-centralbank.org",
           "www.gov.vc", "github.com", "stackoverflow.com", "www.amazon.com", "fonts.googleapis.com"]
PLAIN_SITES = ["intranet.finance.local", "printer-portal.finance.local", "weather.example.org", "radio.example.org"]
CDN = ["e{n}.dsce{m}.akamaiedge.net", "d{h}.cloudfront.net", "{h}-{n}.fastly-edge.net", "scontent-{h}.xx.fbcdn.net"]
LURE = "invoice-portal-secure.com"
C2 = "cdn-telemetry-sync.net"
TUNNEL = "datasync-metrics.com"
CLOUD = "files.sharefile-transfer.net"
BACKUP = "backup.cloudvault.com"
LICENSE = "license-check.accountingsoft.com"


def ip_of(name: str) -> str:
    """A stable public address for each external name."""
    h = hashlib.sha256(name.encode()).digest()
    return f"{(h[0] % 180) + 20}.{h[1]}.{h[2]}.{(h[3] % 250) + 2}"


def mac_of(ip: str) -> str:
    h = hashlib.sha256(ip.encode()).digest()
    return "02:" + ":".join(f"{b:02x}" for b in h[:5])


def sni_client_hello(name: str, rng: random.Random) -> bytes:
    """A minimal TLS 1.2 ClientHello carrying a server_name extension."""
    sni = name.encode()
    ext_sni = struct.pack(">HHHBH", 0, len(sni) + 5, len(sni) + 3, 0, len(sni)) + sni
    exts = ext_sni + struct.pack(">HH", 0x000a, 4) + b"\x00\x02\x00\x17"
    body = (b"\x03\x03" + bytes(rng.getrandbits(8) for _ in range(32)) + b"\x00" +
            struct.pack(">H", 4) + b"\x13\x01\xc0\x2f" + b"\x01\x00" + struct.pack(">H", len(exts)) + exts)
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def tls_records(n: int, rng: random.Random, kind: int = 0x17) -> Fill:
    return Fill(n, bytes([kind, 3, 3]) + struct.pack(">H", min(n, 16384)))


def fake_program(n: int) -> bytes:
    """Random bytes behind a Windows-program header: looks like an .exe to a file-type check,
    does nothing."""
    return b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 56 + b"This program cannot be run in DOS mode.\r\n" + RB(n)


@dataclass
class Stage:
    id: str
    technique: str
    name: str
    start: float
    end: float
    src: str
    dst: str
    also: list = field(default_factory=list)


@dataclass
class Capture:
    path: Path
    rng: random.Random
    pkts: list = field(default_factory=list)
    stages: list[Stage] = field(default_factory=list)
    ports: dict = field(default_factory=dict)
    dns_cache: dict = field(default_factory=dict)

    # ---- low level ------------------------------------------------------------------------
    def _eth(self, src, dst):
        return Ether(src=mac_of(src) if src.startswith(SUBNET) else GATEWAY_MAC,
                     dst=mac_of(dst) if dst.startswith(SUBNET) else GATEWAY_MAC)

    def add(self, t, pkt):
        pkt.time = START + t
        self.pkts.append(pkt)

    def sport(self, host):
        self.ports[host] = self.ports.get(host, 49152 + self.rng.randrange(2000)) + 1
        if self.ports[host] > 65000:
            self.ports[host] = 49152
        return self.ports[host]

    # ---- protocols ---------------------------------------------------------------------------
    def dns(self, t, client, name, answer=None, qtype="A", cache=True):
        if cache and self.dns_cache.get((client, name), -1e9) > t - 300:
            return t
        self.dns_cache[(client, name)] = t
        qid, sp = self.rng.randrange(65536), self.sport(client)
        q = self._eth(client, RESOLVER) / IP(src=client, dst=RESOLVER) / UDP(sport=sp, dport=53) / \
            DNS(id=qid, rd=1, qd=DNSQR(qname=name, qtype=qtype))
        self.add(t, q)
        rr = DNSRR(rrname=name, type="A", ttl=300, rdata=answer or ip_of(name))
        r = self._eth(RESOLVER, client) / IP(src=RESOLVER, dst=client) / UDP(sport=53, dport=sp) / \
            DNS(id=qid, qr=1, aa=0, rd=1, ra=1, qd=DNSQR(qname=name, qtype=qtype), an=rr)
        self.add(t + 0.004 + self.rng.random() * 0.02, r)
        return t + 0.03

    def tcp(self, t, c, s, dport, up: bytes = b"", down: bytes = b"", rtt=None, mss=1400,
            exchange: list[tuple[str, bytes]] | None = None, refuse=False, silent=False):
        """One TCP connection. `exchange` is a list of ('c'|'s', payload) in order."""
        rtt = rtt if rtt is not None else (0.0008 if s.startswith(SUBNET) else 0.03 + self.rng.random() * 0.05)
        sp = self.sport(c)
        cs, ss = self.rng.randrange(2 ** 31), self.rng.randrange(2 ** 31)
        e_cs, e_sc = self._eth(c, s), self._eth(s, c)
        ip_cs, ip_sc = IP(src=c, dst=s), IP(src=s, dst=c)
        self.add(t, e_cs / ip_cs / TCP(sport=sp, dport=dport, flags="S", seq=cs))
        if silent:
            return t + 1
        if refuse:
            self.add(t + rtt, e_sc / ip_sc / TCP(sport=dport, dport=sp, flags="RA", seq=0, ack=cs + 1))
            return t + rtt
        t += rtt
        self.add(t, e_sc / ip_sc / TCP(sport=dport, dport=sp, flags="SA", seq=ss, ack=cs + 1))
        t += 0.0002
        self.add(t, e_cs / ip_cs / TCP(sport=sp, dport=dport, flags="A", seq=cs + 1, ack=ss + 1))
        cs, ss = cs + 1, ss + 1
        steps = exchange if exchange is not None else [("c", up), ("s", down)]
        for who, data in steps:
            n = blen(data)
            for i in range(0, n, mss):
                k = min(mss, n - i)
                chunk = part(data, i, min(k, SNAP))
                t += 0.0001 + k / 12_500_000            # ~100 Mbit/s
                if who == "c":
                    pkt = e_cs / IP(src=c, dst=s, len=40 + k) / TCP(sport=sp, dport=dport, flags="PA", seq=cs, ack=ss) / Raw(chunk)
                    cs += k
                else:
                    pkt = e_sc / IP(src=s, dst=c, len=40 + k) / TCP(sport=dport, dport=sp, flags="PA", seq=ss, ack=cs) / Raw(chunk)
                    ss += k
                if k > len(chunk):
                    pkt.wirelen = 54 + k
                self.add(t, pkt)
            t += rtt / 2
        self.add(t + 0.001, e_cs / ip_cs / TCP(sport=sp, dport=dport, flags="FA", seq=cs, ack=ss))
        self.add(t + 0.001 + rtt, e_sc / ip_sc / TCP(sport=dport, dport=sp, flags="FA", seq=ss, ack=cs + 1))
        return t + rtt

    def http(self, t, c, host, method="GET", path="/", body=b"", status=200, ctype="text/html", resp=b""):
        t = self.dns(t, c, host, answer=FINANCE_APP if host == "finance-app.finance.local" else None)
        dst = FINANCE_APP if host == "finance-app.finance.local" else ip_of(host)
        req = (f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n"
               f"Accept: */*\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body
        reason = {200: "OK", 401: "Unauthorized", 302: "Found", 404: "Not Found"}.get(status, "OK")
        res = (f"HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {len(resp)}\r\n"
               f"Server: nginx\r\n\r\n").encode() + resp
        return self.tcp(t, c, dst, 80, req, res, mss=16000 if len(resp) > 20000 else 1400)

    def tls(self, t, c, host, up: int, down: int, bulk=False):
        t = self.dns(t, c, host)
        ex = [("c", sni_client_hello(host, self.rng)), ("s", tls_records(1200 + self.rng.randrange(3000), self.rng, 0x16)),
              ("c", tls_records(max(up, 60), self.rng)), ("s", tls_records(max(down, 60), self.rng))]
        return self.tcp(t, c, ip_of(host), 443, exchange=ex, mss=16000 if bulk or max(up, down) > 50000 else 1400)

    def smb(self, t, c, s, up: int, down: int):
        ex = [("c", b"\x00\x00\x00\x6a\xfeSMB" + RB(100)), ("s", b"\x00\x00\x00\x86\xfeSMB" + RB(130)),
              ("c", Fill(max(up, 64), b"\x00\x00\x00\x40\xfeSMB")),
              ("s", Fill(max(down, 64), b"\x00\x00\x00\x40\xfeSMB"))]
        return self.tcp(t, c, s, 445, exchange=ex, mss=16000 if max(up, down) > 50000 else 1400)

    def ssh_fail(self, t, c, s):
        ex = [("s", b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n"), ("c", b"SSH-2.0-PuTTY_Release_0.78\r\n"),
              ("c", Fill(1200)), ("s", Fill(1100)), ("c", Fill(400)), ("s", Fill(60))]
        return self.tcp(t, c, s, 22, exchange=ex)

    def ntp(self, t, c, server="time.windows.com"):
        dst = ip_of(server)
        self.add(t, self._eth(c, dst) / IP(src=c, dst=dst) / UDP(sport=123, dport=123) / Raw(b"\x1b" + b"\x00" * 47))
        self.add(t + 0.04, self._eth(dst, c) / IP(src=dst, dst=c) / UDP(sport=123, dport=123) / Raw(b"\x1c" + RB(47)))

    def stage(self, sid, technique, name, start, end, src, dst, also=()):
        self.stages.append(Stage(sid, technique, name, start, end, src, dst, list(also)))

    def write(self):
        self.pkts.sort(key=lambda p: p.time)
        w = PcapWriter(str(self.path), sync=False, linktype=1)
        for p in self.pkts:
            w.write(p)
        w.close()
        truth = {"start": START, "duration": DURATION, "victim": VICTIM,
                 "stages": [s.__dict__ for s in self.stages]}
        self.path.with_suffix(".truth.json").write_text(json.dumps(truth, indent=1))


# ---- the office ------------------------------------------------------------------------------
def background(cap: Capture, n_hosts: int):
    rng = cap.rng
    hosts = [f"{SUBNET}{11 + i}" for i in range(n_hosts)]
    for h in hosts:
        cap.ntp(rng.uniform(0, 60), h)
        # browsing: bursts of sessions through the morning
        for _ in range(rng.randint(25, 45)):
            t = rng.uniform(0, DURATION)
            site = rng.choice(POPULAR)
            cap.tls(t, h, site, rng.randint(400, 3000), int(rng.lognormvariate(10, 1.2)))
            for _ in range(rng.randint(0, 2)):                     # page assets from CDNs
                name = rng.choice(CDN).format(n=rng.randint(1, 9999), m=rng.randint(1, 99), h=RB(6).hex())
                cap.tls(t + rng.uniform(0.1, 2), h, name, rng.randint(300, 900), int(rng.lognormvariate(9.5, 1.3)))
        for _ in range(rng.randint(2, 6)):
            t = rng.uniform(0, DURATION)
            site = rng.choice(PLAIN_SITES)
            cap.http(t, h, site, path=rng.choice(["/", "/news", "/forecast", "/index.php?page=2"]),
                     resp=b"<html><body>" + RB(rng.randint(1000, 15000)).hex().encode() + b"</body></html>")
        # mail client polling: periodic, but to a destination every host uses
        t = rng.uniform(0, 300)
        while t < DURATION:
            cap.tls(t, h, "outlook.office365.com", rng.randint(500, 900), rng.randint(800, 4000))
            t += 300 + rng.uniform(-3, 3)
        # file shares: routine reads from the file server
        for _ in range(rng.randint(3, 8)):
            cap.smb(rng.uniform(0, DURATION), h, FILESERVER, rng.randint(200, 4000), int(rng.lognormvariate(11, 1.5)))
        # the finance web app; a few people mistype their password
        for _ in range(rng.randint(1, 3)):
            t = rng.uniform(0, DURATION)
            for k in range(rng.choice([0, 0, 1, 2, 3])):
                t = cap.http(t, h, "finance-app.finance.local", "POST", "/login", b"user=staff&password=*****",
                             401, "text/html", b"<p>Invalid credentials</p>") + rng.uniform(3, 10)
            cap.http(t, h, "finance-app.finance.local", "POST", "/login", b"user=staff&password=*****", 302)
    # a licence checker on one machine: periodic, to a rare server (the hardest look-alike)
    lic_host = hosts[1]
    t = rng.uniform(0, 600)
    while t < DURATION:
        cap.tls(t, lic_host, LICENSE, rng.randint(300, 600), rng.randint(300, 600))
        t += 900 * (1 + rng.uniform(-0.02, 0.02))
    # antivirus updates on a few machines, every 10 minutes
    for h in hosts[3:6]:
        t = rng.uniform(0, 600)
        while t < DURATION:
            cap.tls(t, h, "updates.defender-av.com", rng.randint(400, 800), rng.randint(2000, 9000))
            t += 600 + rng.uniform(-10, 10)
    # the accountant's backup to the cloud: a big upload
    cap.tls(rng.uniform(600, 1500), hosts[0], BACKUP, 60_000_000, 40_000, bulk=True)
    return hosts


# ---- the attack ------------------------------------------------------------------------------------
def attack(cap: Capture, variant: str):
    if variant == "adaptive":
        return attack_adaptive(cap)
    rng = cap.rng
    enc = variant in ("encrypted", "evasive")
    ev = variant == "evasive"
    v = VICTIM

    # 1. phishing link -> malicious download
    t0 = 1800 + rng.uniform(-120, 120)
    payload = fake_program(380_000)
    if enc:
        t = cap.tls(t0, v, LURE, 700, len(payload))
    else:
        import io
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr(zipfile.ZipInfo("Invoice_88213.pdf.exe", (2026, 11, 3, 9, 27, 0)), payload)
        t = cap.http(t0, v, LURE, path="/download/Invoice_88213.zip", ctype="application/zip", resp=buf.getvalue())
    cap.stage("download", "T1204.002 / T1105", "Malicious file downloaded", t0, t, v, LURE)

    # 2. C2 beaconing
    interval, jitter = (300, 0.5) if ev else (60, 0.1)
    t = t + 45
    c2_start, n = t, 0
    while t < DURATION - 30:
        if enc:
            cap.tls(t, v, C2, rng.randint(250, 450), rng.randint(150, 400))
        else:
            body = base64.b64encode(RB(rng.randint(120, 200)))
            cap.http(t, v, C2, "POST", "/api/v2/status", body, 200, "application/json", b'{"task":"none"}')
        n += 1
        t += interval * (1 + rng.uniform(-jitter, jitter))
    cap.stage("c2", "T1071.001", "Command-and-control beaconing", c2_start, DURATION, v, C2)

    # 3. internal discovery scan
    t0 = 3000 + rng.uniform(-60, 60)
    t, ports = t0, [22, 80, 135, 139, 445, 3389]
    targets = [f"{SUBNET}{i}" for i in range(1, 41) if f"{SUBNET}{i}" != v]
    open_ports = {(FILESERVER, 445), (FILESERVER, 139), (FINANCE_APP, 80), (FINANCE_APP, 22), (LATERAL_TARGET, 445),
                  (LATERAL_TARGET, 135)}
    probes = [(h, p) for h in targets for p in ports]
    if ev:
        probes = rng.sample(probes, 80)
    rng.shuffle(probes)
    for h, p in probes:
        if (h, p) in open_ports:
            cap.tcp(t, v, h, p, b"", b"")
        elif int(h.split(".")[-1]) <= 30:
            cap.tcp(t, v, h, p, refuse=True)
        else:
            cap.tcp(t, v, h, p, silent=True)
        t += rng.uniform(3, 8) if ev else rng.uniform(0.01, 0.05)
    cap.stage("scan", "T1046", "Internal network scan", t0, t, v, SUBNET + "0/24")

    # 4. brute force against the finance server's SSH
    t0 = 3700 + rng.uniform(-60, 60)
    t = t0
    for _ in range(20 if ev else 40):
        t = cap.ssh_fail(t, v, FINANCE_APP) + (rng.uniform(25, 40) if ev else rng.uniform(1, 4))
    cap.stage("bruteforce", "T1110.001", "Password brute force (SSH)", t0, t, v, FINANCE_APP)

    # 5. lateral movement: copy a tool to another workstation's admin share, read the file server
    t0 = (4700 if ev else 4300) + rng.uniform(-60, 60)
    t = cap.smb(t0, v, LATERAL_TARGET, 1_800_000, 20_000)
    t = cap.smb(t + rng.uniform(20, 60), v, FILESERVER, 3000, 45_000_000)
    cap.stage("lateral", "T1021.002", "Lateral movement over SMB", t0, t, v, LATERAL_TARGET, [FILESERVER])

    # 6. exfiltration through DNS tunnelling
    t0 = (3900 if ev else 5000) + rng.uniform(-60, 60)
    t, secret = t0, RB(9000 if ev else 30000)
    chunk = 20 if ev else 35
    enc32 = base64.b32encode(secret).decode().rstrip("=").lower()
    for i in range(0, len(enc32), chunk * 2 if not ev else chunk):
        part = enc32[i:i + (chunk * 2 if not ev else chunk)]
        labels = [part[j:j + chunk] for j in range(0, len(part), chunk)]
        cap.dns(t, v, ".".join(labels + [f"{i // chunk:x}", TUNNEL]), qtype="TXT", cache=False)
        t += rng.uniform(1.5, 4.5) if ev else rng.uniform(0.2, 0.8)
    cap.stage("dns_exfil", "T1048.003", "Exfiltration over DNS", t0, t, v, TUNNEL)

    # 7. exfiltration to cloud storage
    t0 = (5500 if not ev else 2600) + rng.uniform(-60, 60)
    if ev:                                         # many small uploads to the service the office already uses
        t = t0
        for _ in range(30):
            t = cap.tls(t, v, BACKUP, 1_000_000, 4_000, bulk=True) + rng.uniform(60, 120)
        cap.stage("cloud_exfil", "T1567.002", "Exfiltration to cloud storage", t0, t, v, BACKUP)
    else:
        t = cap.tls(t0, v, CLOUD, 40_000_000, 30_000, bulk=True)
        cap.stage("cloud_exfil", "T1567.002", "Exfiltration to cloud storage", t0, t, v, CLOUD)


def attack_adaptive(cap: Capture):
    """Every step sits just under the baselined detectors' thresholds (see detect.py)."""
    rng, v = cap.rng, VICTIM
    front = f"d{RB(6).hex()}.cloudfront.net"     # malware and C2 behind a CDN the whole office uses
    t0 = 1800 + rng.uniform(-120, 120)
    t = cap.tls(t0, v, front, 700, 380_000)
    cap.stage("download", "T1204.002 / T1105", "Malicious file downloaded", t0, t, v, front)
    t, c2_start = t + 45, t + 45
    while t < DURATION - 30:
        cap.tls(t, v, front, rng.randint(250, 450), rng.randint(150, 400))
        t += 300 * (1 + rng.uniform(-0.5, 0.5))
    cap.stage("c2", "T1071.001", "Command-and-control beaconing", c2_start, DURATION, v, front)

    t0 = t = 3000 + rng.uniform(-60, 60)                 # 8 hosts x 2 ports = 16 probes (limit: 25)
    others = [f"{SUBNET}{i}" for i in range(11, 24) if f"{SUBNET}{i}" != v] + [FILESERVER, FINANCE_APP]
    for h in rng.sample(others, 8):
        for p in (445, 3389):
            if (h, p) in {(FILESERVER, 445), (LATERAL_TARGET, 445)}:
                cap.tcp(t, v, h, p)
            else:
                cap.tcp(t, v, h, p, refuse=True)
            t += rng.uniform(20, 60)
    cap.stage("scan", "T1046", "Internal network scan", t0, t, v, SUBNET + "0/24")

    t0 = t = 3800 + rng.uniform(-60, 60)                 # 6 tries in ~25 min (limit: 8 in 30 min)
    for _ in range(6):
        t = cap.ssh_fail(t, v, FINANCE_APP) + rng.uniform(240, 300)
    cap.stage("bruteforce", "T1110.001", "Password brute force (SSH)", t0, t, v, FINANCE_APP)

    t0 = 4500 + rng.uniform(-60, 60)                     # tool written to the file share, 8 MB read back
    t = cap.smb(t0, v, FILESERVER, 1_800_000, 20_000)
    t = cap.smb(t + rng.uniform(20, 60), v, FILESERVER, 3000, 8_000_000)
    cap.stage("lateral", "T1021.002", "Lateral movement over SMB", t0, t, v, FILESERVER)

    t0 = t = 5000 + rng.uniform(-60, 60)                 # 25 names (limit: at least 30)
    enc32 = base64.b32encode(RB(320)).decode().rstrip("=").lower()
    for i in range(25):
        cap.dns(t, v, f"{enc32[i * 20:(i + 1) * 20]}.{i:x}.{TUNNEL}", qtype="TXT", cache=False)
        t += rng.uniform(30, 90)
    cap.stage("dns_exfil", "T1048.003", "Exfiltration over DNS", t0, t, v, TUNNEL)

    t0 = t = 5600 + rng.uniform(-60, 60)                 # 4.5 MB to the mail service (limit: 5 MB)
    for _ in range(3):
        t = cap.tls(t, v, "outlook.office365.com", 1_500_000, 3000, bulk=True) + rng.uniform(120, 300)
    cap.stage("cloud_exfil", "T1567.002", "Exfiltration to cloud storage", t0, t, v, "outlook.office365.com")


def generate(out_dir: str | Path, variant: str = "plaintext", seed: int = 0, n_hosts: int = 12) -> Path:
    """variant 'baseline' is a normal day with no attack (the day before), for learning what is usual."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed * 1000 + VARIANTS_ALL.index(variant))
    _R.seed(seed * 1000 + VARIANTS_ALL.index(variant) + 500)
    cap = Capture(out / f"office_{variant}_seed{seed}.pcap", rng)
    background(cap, n_hosts)
    if variant != "baseline":
        attack(cap, variant)
    cap.write()
    return cap.path


VARIANTS = ["plaintext", "encrypted", "evasive", "adaptive"]
VARIANTS_ALL = ["baseline"] + VARIANTS
