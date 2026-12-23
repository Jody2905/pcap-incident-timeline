"""Tests: the parser on hand-built packets, each detector on a tiny scenario, and scoring."""
import json
import random

import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import PcapWriter

from netfor.detect import Baseline, Finding, detect, registered_domain
from netfor.generate import Capture as Gen, Fill, sni_client_hello
from netfor.reader import file_kind, read
from netfor.timeline import score


def write(path, pkts):
    w = PcapWriter(str(path), linktype=1)
    for t, p in pkts:
        p.time = t
        w.write(p)
    w.close()


def test_registered_domain():
    assert registered_domain("a.b.example.com") == "example.com"
    assert registered_domain("news.bbc.co.uk") == "bbc.co.uk"
    assert registered_domain(None) is None


def test_file_kind():
    assert file_kind(b"MZ\x90\x00rest") == "windows-executable"
    import io
    import zipfile
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("bill.pdf.exe", b"x")
    assert file_kind(b.getvalue()).startswith("archive-with-exe")
    assert file_kind(b"<html>") is None


def test_reader_counts_truncated_bytes_and_parses_sni_http_dns(tmp_path):
    g = Gen(tmp_path / "t.pcap", random.Random(1))
    g.tls(10, "10.20.0.17", "evil.example.net", 500, 200_000)
    g.http(20, "10.20.0.17", "plain.example.org", resp=b"MZ" + b"\x00" * 3000, ctype="application/octet-stream")
    g.tcp(30, "10.20.0.17", "10.20.0.30", 445, refuse=True)
    g.tcp(31, "10.20.0.17", "10.20.0.31", 445, silent=True)
    g.write()
    cap = read(tmp_path / "t.pcap")
    tls = [f for f in cap.flows if f.sni == "evil.example.net"][0]
    assert tls.down >= 200_000                      # counted from IP lengths, not saved bytes
    http = [f for f in cap.flows if f.http][0]
    assert http.http["host"] == "plain.example.org" and http.http["kind"] == "windows-executable"
    assert sum(f.failed for f in cap.flows) == 2
    assert any(q.qname == "evil.example.net" for q in cap.dns)
    assert cap.names[tls.server] == "evil.example.net"


def test_sni_parser_roundtrip():
    from netfor.reader import _sni
    assert _sni(sni_client_hello("login.example.com", random.Random(0))) == "login.example.com"
    assert _sni(b"\x16\x03\x01garbage") is None


def scenario(tmp_path, attack: bool, slow=False):
    """A small network: two normal hosts, and optionally a third doing a scan, a brute force and DNS tunnelling."""
    rng = random.Random(7)
    g = Gen(tmp_path / ("a.pcap" if attack else "b.pcap"), rng)
    for h in ("10.20.0.11", "10.20.0.12", "10.20.0.13", "10.20.0.17"):
        for k in range(4):
            g.smb(100 + k * 600 + rng.random() * 50, h, "10.20.0.5", 500, 50_000)
            g.tls(130 + k * 700, h, "www.example.com", 500, 30_000)
    if attack:
        t = 1000
        for i in range(30, 60):
            g.tcp(t, "10.20.0.17", f"10.20.0.{i}", 3389, refuse=True)
            t += 20 if slow else 0.02
        for _ in range(12):
            t = g.ssh_fail(t + 1, "10.20.0.17", "10.20.0.6") + (100 if slow else 2)
        for i in range(80):
            g.dns(t + i, "10.20.0.17", f"{'%030x' % rng.getrandbits(120)}.{i}.tunnel.example", qtype="TXT", cache=False)
    g.write()
    return read(g.path)


def test_textbook_catches_fast_attack_and_misses_slow(tmp_path):
    fast = scenario(tmp_path, True)
    kinds = {f.kind for f in detect(fast) if f.host == "10.20.0.17"}
    assert {"scan", "bruteforce", "dns_exfil"} <= kinds
    (tmp_path / "s").mkdir()
    slow = scenario(tmp_path / "s", True, slow=True)
    kinds_slow = {f.kind for f in detect(slow) if f.host == "10.20.0.17"}
    assert "scan" not in kinds_slow and "bruteforce" not in kinds_slow


def test_baselined_catches_slow_attack_and_stays_quiet_on_normal_day(tmp_path):
    base = Baseline.learn(scenario(tmp_path, False))
    (tmp_path / "s").mkdir()
    slow = scenario(tmp_path / "s", True, slow=True)
    kinds = {f.kind for f in detect(slow, base) if f.host == "10.20.0.17"}
    assert {"scan", "bruteforce", "dns_exfil"} <= kinds
    (tmp_path / "n").mkdir()
    assert detect(scenario(tmp_path / "n", False), base) == []


def test_score_needs_right_kind_host_destination_and_time():
    truth = {"start": 0, "victim": "h", "stages": [
        {"id": "c2", "start": 100, "end": 200, "src": "h", "dst": "c2.evil.net"}]}
    good = Finding("c2", "h", "evil.net", 120, 180, "high", "")
    wrong_dst = Finding("c2", "h", "office365.com", 120, 180, "high", "")
    wrong_host = Finding("c2", "x", "evil.net", 120, 180, "high", "")
    late = Finding("c2", "h", "evil.net", 900, 950, "high", "")
    assert score([good], truth, 0)["stages"]["c2"]["detected"]
    for f in (wrong_dst, wrong_host, late):
        sc = score([f], truth, 0)
        assert not sc["stages"]["c2"]["detected"] and len(sc["false"]) == 1


def test_fill_payload_never_materializes():
    f = Fill(10_000_000, b"\x17\x03\x03")
    from netfor.generate import blen, part
    assert blen(f) == 10_000_000 and part(f, 0, 3) == b"\x17\x03\x03" and len(part(f, 5000, 256)) == 256
