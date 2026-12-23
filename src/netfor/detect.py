"""Detectors for each kill-chain step, under two profiles.

textbook   the rules found in tutorials and default IDS configs: fixed thresholds over short windows,
           and no knowledge of what is normal for this network
baselined  the same evidence, judged over the whole capture and against one normal day (the baseline
           capture): which hosts already talk to which services, which servers exist, who uploads where
correlated baselined, plus weak signals (half a threshold or more) on any host that shows three or more
           different attack steps

Each finding names the internal host it is about, so findings can be chained into an incident.
"""
from __future__ import annotations

import ipaddress
import statistics
from collections import defaultdict
from dataclasses import dataclass, field

from .reader import Capture, Flow, registered_domain

ADMIN_PORTS = {135, 139, 445, 3389, 5985, 5986, 22}
AUTH_PORTS = {22: "SSH", 3389: "RDP", 21: "FTP", 23: "Telnet", 5900: "VNC"}
TECHNIQUE = {"download": "T1204.002 / T1105", "c2": "T1071.001", "scan": "T1046", "bruteforce": "T1110.001",
             "lateral": "T1021.002", "dns_exfil": "T1048.003", "cloud_exfil": "T1567.002"}
STAGE_NAME = {"download": "Malicious file downloaded", "c2": "Command-and-control beaconing",
              "scan": "Internal network scan", "bruteforce": "Password brute force",
              "lateral": "Lateral movement", "dns_exfil": "Exfiltration over DNS",
              "cloud_exfil": "Exfiltration to cloud storage"}
ORDER = list(TECHNIQUE)


def internal(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def dest(f: Flow) -> str:
    return registered_domain(f.name) or f.server


@dataclass
class Finding:
    kind: str
    host: str
    peer: str
    start: float
    end: float
    confidence: str                 # high | medium
    evidence: str

    @property
    def technique(self) -> str:
        return TECHNIQUE[self.kind]


@dataclass
class Baseline:
    """What one normal day looks like."""
    domains: set = field(default_factory=set)
    host_dest: set = field(default_factory=set)          # (host, registered domain)
    upload_pairs: set = field(default_factory=set)       # (host, registered domain) with >= 1 MB up
    servers: set = field(default_factory=set)            # internal IPs many hosts connect to
    dns_unique_max: int = 0
    server_read_max: int = 0                             # most any host read from internal servers

    @classmethod
    def learn(cls, cap: Capture) -> "Baseline":
        b = cls()
        up = defaultdict(int)
        for q in cap.dns:
            b.domains.add(registered_domain(q.qname))
        for f in cap.flows:
            if internal(f.client) and not internal(f.server):
                d = dest(f)
                b.domains.add(d)
                b.host_dest.add((f.client, d))
                up[(f.client, d)] += f.up
        b.upload_pairs = {k for k, v in up.items() if v >= 1_000_000}
        b.servers = servers_of(cap)
        b.dns_unique_max = max(dns_unique(cap).values(), default=0)
        b.server_read_max = max(server_reads(cap, b.servers).values(), default=0)
        return b


def servers_of(cap: Capture) -> set:
    clients = defaultdict(set)
    for f in cap.flows:
        if f.established and internal(f.client) and internal(f.server):
            clients[f.server].add(f.client)
    return {s for s, c in clients.items() if len(c) >= 3}


def dns_unique(cap: Capture) -> dict:
    names = defaultdict(set)
    for q in cap.dns:
        rd = registered_domain(q.qname)
        if rd and q.qname != rd:
            names[(q.client, rd)].add(q.qname)
    return {k: len(v) for k, v in names.items()}


def server_reads(cap: Capture, servers: set) -> dict:
    tot = defaultdict(int)
    for f in cap.flows:
        if f.server in servers and f.dport in (445, 139):
            tot[f.client] += f.down
    return tot


def _windows(times: list[float], width: float, need: int) -> list[tuple[float, float]]:
    """Spans where at least `need` events fall within `width` seconds."""
    out, j = [], 0
    for i in range(len(times)):
        while times[i] - times[j] > width:
            j += 1
        if i - j + 1 >= need:
            s = times[j]
            if out and s <= out[-1][1] + width:
                out[-1] = (out[-1][0], times[i])
            else:
                out.append((s, times[i]))
    return out


def _clusters(times: list[float], gap: float) -> list[list[float]]:
    out = []
    for t in times:
        if out and t - out[-1][-1] <= gap:
            out[-1].append(t)
        else:
            out.append([t])
    return out


# ---- detectors -----------------------------------------------------------------------------
def download(cap: Capture, base: Baseline | None, scale: float = 1.0) -> list[Finding]:
    out = []
    for f in cap.flows:
        h = f.http or {}
        if h.get("kind") and internal(f.client) and not internal(f.server):
            out.append(Finding("download", f.client, h.get("host") or f.server, f.start, f.end, "high",
                               f"HTTP {h.get('method')} {h.get('path')} returned {h['kind']}, {f.down:,} bytes"))
    if base is not None:
        users = defaultdict(set)
        for f in cap.flows:
            if internal(f.client) and not internal(f.server):
                users[dest(f)].add(f.client)
        seen = set()
        for f in cap.flows:
            d = dest(f)
            if (internal(f.client) and not internal(f.server) and f.down >= 100_000 * scale and d not in base.domains
                    and len(users[d]) == 1 and (f.client, d) not in seen and not (f.http or {}).get("kind")):
                seen.add((f.client, d))
                out.append(Finding("download", f.client, f.name or f.server, f.start, f.end, "medium",
                                   f"{f.down:,} bytes downloaded from {d}, a domain never seen on the baseline day "
                                   f"and visited by no other host"))
    return out


def beacon(cap: Capture, base: Baseline | None, scale: float = 1.0) -> list[Finding]:
    starts, sizes = defaultdict(list), defaultdict(list)
    users = defaultdict(set)
    for f in cap.flows:
        if f.proto == "tcp" and internal(f.client) and not internal(f.server):
            starts[(f.client, dest(f))].append(f.start)
            sizes[(f.client, dest(f))].append(f.up + f.down)
            users[dest(f)].add(f.client)
    out = []
    for (host, d), ts in starts.items():
        ts = [c[0] for c in _clusters(sorted(ts), 2.0)]
        if len(ts) < 6:
            continue
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        mean = statistics.mean(gaps)
        cv = statistics.pstdev(gaps) / mean if mean else 9
        if base is None:
            hit = cv < 0.15
        else:
            # beacons are small check-ins; regular large transfers are a different behaviour
            hit = (cv < 0.40 and (host, d) not in base.host_dest and len(users[d]) <= 2
                   and statistics.median(sizes[(host, d)]) < 100_000)
        if hit:
            out.append(Finding("c2", host, d, ts[0], ts[-1], "high" if cv < 0.15 else "medium",
                               f"{len(ts)} connections to {d}, every {mean:.0f} s on average "
                               f"(variation {cv:.2f})"))
    return out


def scan(cap: Capture, base: Baseline | None, scale: float = 1.0) -> list[Finding]:
    probes = defaultdict(list)
    for f in cap.flows:
        if f.proto == "tcp" and f.syn and f.up + f.down == 0 and internal(f.client) and internal(f.server):
            probes[f.client].append((f.start, f.server, f.dport))
    out = []
    for host, ps in probes.items():
        ps.sort()
        if base is None:
            for s, e in _windows([p[0] for p in ps], 60, 25):
                sel = [p for p in ps if s <= p[0] <= e]
                out.append(Finding("scan", host, f"{len({p[1] for p in sel})} hosts", s, e, "high",
                                   f"{len(sel)} connection attempts with no data to {len({(p[1], p[2]) for p in sel})} "
                                   f"internal host:port pairs within minutes"))
        else:
            for cl in _clusters([p[0] for p in ps], 1800):
                sel = [p for p in ps if cl[0] <= p[0] <= cl[-1]]
                hosts = {p[1] for p in sel}
                if len({(p[1], p[2]) for p in sel}) >= 25 * scale and len(hosts) >= 10 * scale:
                    ports = sorted({p[2] for p in sel})
                    out.append(Finding("scan", host, f"{len(hosts)} hosts", cl[0], cl[-1], "high",
                                       f"{len(sel)} empty connection attempts to {len(hosts)} internal hosts on ports "
                                       f"{', '.join(map(str, ports[:8]))} over {(cl[-1] - cl[0]) / 60:.0f} min"))
    return out


def bruteforce(cap: Capture, base: Baseline | None, scale: float = 1.0) -> list[Finding]:
    tries = defaultdict(list)
    for f in cap.flows:
        if f.proto != "tcp" or not internal(f.client):
            continue
        h = f.http or {}
        if h.get("status") == 401:
            tries[(f.client, f.server, "HTTP login")].append(f.start)
        elif f.dport in AUTH_PORTS and f.established and 0 < f.up < 10_000 and f.end - f.start < 30:
            tries[(f.client, f.server, AUTH_PORTS[f.dport])].append(f.start)
    out = []
    for (host, srv, svc), ts in tries.items():
        ts.sort()
        spans = _windows(ts, 60, 10) if base is None else _windows(ts, 1800, round(8 * scale))
        for s, e in spans:
            n = sum(s <= t <= e for t in ts)
            out.append(Finding("bruteforce", host, srv, s, e, "high",
                               f"{n} short failed-looking {svc} logins to {srv} in {(e - s) / 60:.1f} min"))
    return out


def lateral(cap: Capture, base: Baseline | None, scale: float = 1.0) -> list[Finding]:
    servers = base.servers if base is not None else servers_of(cap)
    out = []
    for f in cap.flows:
        if (f.proto == "tcp" and f.dport in ADMIN_PORTS and internal(f.client) and internal(f.server)
                and f.server not in servers and f.up + f.down >= 100_000 * scale):
            out.append(Finding("lateral", f.client, f.server, f.start, f.end, "high",
                               f"workstation-to-workstation port {f.dport} session moved {f.up:,} bytes to "
                               f"{f.server} (not a server)"))
    if base is not None:
        limit = max(20_000_000, 3 * base.server_read_max) * scale
        for host, tot in server_reads(cap, servers).items():
            if tot > limit:
                fs = [f for f in cap.flows if f.client == host and f.server in servers and f.dport in (445, 139)]
                big = max(fs, key=lambda f: f.down)
                out.append(Finding("lateral", host, big.server, big.start, big.end, "medium",
                                   f"read {tot / 1e6:.0f} MB from file server {big.server}; the most any host read "
                                   f"on the baseline day was {base.server_read_max / 1e6:.1f} MB"))
    return out


def dns_exfil(cap: Capture, base: Baseline | None, scale: float = 1.0) -> list[Finding]:
    by = defaultdict(list)
    for q in cap.dns:
        rd = registered_domain(q.qname)
        if rd:
            by[(q.client, rd)].append(q)
    out = []
    limit = max(30, 3 * base.dns_unique_max) * scale if base is not None else None
    for (host, rd), qs in by.items():
        qs.sort(key=lambda q: q.ts)
        prefixes = [q.qname[:-len(rd) - 1] for q in qs if q.qname != rd]
        longest = max((len(lb) for p in prefixes for lb in p.split(".")), default=0)
        if base is None:
            fast = _windows([q.ts for q in qs], 60, 60)
            if longest >= 40 or fast:
                s, e = (fast[0] if fast else (qs[0].ts, qs[-1].ts))
                out.append(Finding("dns_exfil", host, rd, s, e, "high",
                                   f"{len(qs)} queries under {rd}, labels up to {longest} characters"))
        else:
            uniq = len(set(prefixes))
            mean_len = statistics.mean(len(p) for p in prefixes) if prefixes else 0
            if uniq >= limit and mean_len >= 12:
                out.append(Finding("dns_exfil", host, rd, qs[0].ts, qs[-1].ts, "high",
                                   f"{uniq} different names under {rd} (average {mean_len:.0f} characters before "
                                   f"the domain); the most on the baseline day was {base.dns_unique_max}"))
    return out


def cloud_exfil(cap: Capture, base: Baseline | None, scale: float = 1.0) -> list[Finding]:
    out = []
    if base is None:
        for f in cap.flows:
            if internal(f.client) and not internal(f.server) and f.up >= 10_000_000 and f.up > 5 * f.down:
                out.append(Finding("cloud_exfil", f.client, f.name or f.server, f.start, f.end, "high",
                                   f"one connection uploaded {f.up / 1e6:.0f} MB to {f.name or f.server}"))
        return out
    agg = defaultdict(list)
    for f in cap.flows:
        if internal(f.client) and not internal(f.server):
            agg[(f.client, dest(f))].append(f)
    for (host, d), fs in agg.items():
        up, down = sum(f.up for f in fs), sum(f.down for f in fs)
        if up >= 5_000_000 * scale and up > 5 * down and (host, d) not in base.upload_pairs:
            big = [f for f in fs if f.up >= 100_000]
            out.append(Finding("cloud_exfil", host, d, big[0].start, big[-1].end, "high",
                               f"uploaded {up / 1e6:.1f} MB to {d} in {len(big)} connections; this host never "
                               f"uploaded there on the baseline day"))
    return out


DETECTORS = [download, beacon, scan, bruteforce, lateral, dns_exfil, cloud_exfil]


def detect(cap: Capture, base: Baseline | None = None, correlate: bool = False) -> list[Finding]:
    """With `correlate`, weak signals (at least half of a threshold) are kept for any host that shows
    three or more different attack steps, strong or weak: an attacker who stays just under every
    threshold still leaves a pattern across steps on one machine."""
    out = []
    for d in DETECTORS:
        out.extend(d(cap, base))
    if correlate and base is not None:
        weak = []
        for d in DETECTORS:
            weak.extend(d(cap, base, 0.5))
        have = {(f.kind, f.host, f.peer) for f in out}
        weak = [f for f in weak if (f.kind, f.host, f.peer) not in have]
        steps = defaultdict(set)
        for f in out + weak:
            steps[f.host].add(f.kind)
        for f in weak:
            if len(steps[f.host]) >= 3:
                f.confidence = "low"
                f.evidence = "below threshold, kept because this host shows 3+ steps: " + f.evidence
                out.append(f)
    return sorted(out, key=lambda f: f.start)


def incidents(findings: list[Finding]) -> list[dict]:
    """Chain findings by host. A host is ranked by how many different kill-chain steps it shows."""
    by = defaultdict(list)
    for f in findings:
        by[f.host].append(f)
    out = []
    for host, fs in by.items():
        kinds = {f.kind for f in fs}
        out.append({"host": host, "steps": len(kinds), "findings": sorted(fs, key=lambda f: f.start),
                    "kinds": [k for k in ORDER if k in kinds]})
    return sorted(out, key=lambda i: (-i["steps"], -len(i["findings"])))
