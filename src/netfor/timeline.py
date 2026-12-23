"""Scoring against ground truth, and the incident timeline page."""
from __future__ import annotations

import html
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .detect import ORDER, STAGE_NAME, TECHNIQUE, Finding, incidents
from .reader import registered_domain

TOLERANCE = 300           # seconds of slack when matching a finding to a ground-truth step


def _norm(x: str) -> str:
    return x if x.replace(".", "").replace("/", "").isdigit() else (registered_domain(x) or x)


def peer_ok(f: Finding, st: dict) -> bool:
    """The finding must point at the right destination, not just the right host and time."""
    if st["id"] == "scan":
        return True
    return _norm(f.peer) in {_norm(d) for d in [st["dst"], *st.get("also", [])]}


def score(findings: list[Finding], truth: dict, cap_start: float) -> dict:
    """Which attack steps were found, how far off their start times were, and which findings were false."""
    stages = truth["stages"]
    t0 = truth["start"]
    used = set()
    per = {}
    for st in stages:
        s, e = t0 + st["start"], t0 + st["end"]
        hits = [i for i, f in enumerate(findings)
                if f.kind == st["id"] and f.host == st["src"] and peer_ok(f, st)
                and f.start <= e + TOLERANCE and f.end >= s - TOLERANCE]
        used.update(hits)
        per[st["id"]] = {"detected": bool(hits),
                         "start_error": min(abs(findings[i].start - s) for i in hits) if hits else None}
    false = [f for i, f in enumerate(findings) if i not in used]
    inc = incidents(findings)
    return {"stages": per, "false": false, "top_host": inc[0]["host"] if inc else None,
            "victim_top": bool(inc) and inc[0]["host"] == truth["victim"]}


def _clock(ts: float, tz: float) -> str:
    return datetime.fromtimestamp(ts, timezone(timedelta(hours=tz))).strftime("%H:%M:%S")


def render(findings: list[Finding], cap_start: float, cap_end: float, out: str | Path, title: str,
           truth: dict | None = None, tz: float = -4.0) -> Path:
    """One self-contained HTML page: the kill chain as rows over time, and the evidence underneath."""
    inc = incidents(findings)
    focus = inc[0]["host"] if inc else None
    step = 900 if cap_end - cap_start <= 4 * 3600 else 3600
    lo, hi = int(cap_start) // step * step, -(-int(cap_end) // step) * step
    span = max(hi - lo, 1)
    W, left, row = 860, 210, 34
    rows = ORDER
    H = 40 + row * len(rows) + 30

    def x(ts):
        return left + (ts - lo) / span * (W - left - 20)

    svg = [f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="Kill-chain timeline">']
    for ts in range(lo, hi + 1, step):
        svg.append(f'<line x1="{x(ts):.1f}" y1="30" x2="{x(ts):.1f}" y2="{H - 28}" class="grid"/>'
                   f'<text x="{x(ts):.1f}" y="{H - 10}" class="tick" text-anchor="middle">{_clock(ts, tz)[:5]}</text>')
    for r, kind in enumerate(rows):
        y = 40 + r * row
        svg.append(f'<text x="{left - 12}" y="{y + row / 2 + 4}" text-anchor="end" class="lab">{STAGE_NAME[kind]}</text>')
        if truth:
            for st in truth["stages"]:
                if st["id"] == kind:
                    a, b = x(truth["start"] + st["start"]), x(truth["start"] + st["end"])
                    svg.append(f'<rect x="{a:.1f}" y="{y + 5}" width="{max(b - a, 3):.1f}" height="{row - 10}" '
                               f'class="truth" rx="3"><title>Ground truth: {html.escape(st["name"])}</title></rect>')
        for f in findings:
            if f.kind != kind:
                continue
            a, b = x(f.start), x(f.end)
            cls = "hit" if f.host == focus else "other"
            tip = html.escape(f"{_clock(f.start, tz)} {f.host} → {f.peer}: {f.evidence}")
            svg.append(f'<rect x="{a:.1f}" y="{y + 10}" width="{max(b - a, 5):.1f}" height="{row - 20}" '
                       f'class="{cls}" rx="3" tabindex="0"><title>{tip}</title></rect>')
    svg.append("</svg>")

    rows_html = []
    for f in findings:
        mark = "" if f.host == focus else ' class="dim"'
        rows_html.append(
            f"<tr{mark}><td>{_clock(f.start, tz)}</td><td>{STAGE_NAME[f.kind]}</td><td><code>{f.technique}</code></td>"
            f"<td>{html.escape(f.host)} → {html.escape(f.peer)}</td><td>{f.confidence}</td>"
            f"<td>{html.escape(f.evidence)}</td></tr>")
    summary = (f"Most likely compromised host: <strong>{focus}</strong>, showing {inc[0]['steps']} of "
               f"{len(ORDER)} attack steps." if inc else "No findings.")
    others = [i for i in inc[1:]]
    if others:
        summary += " Other hosts with findings: " + ", ".join(f"{i['host']} ({len(i['findings'])})" for i in others) + "."
    legend = ('<span class="key"><i class="k-hit"></i>finding on that host</span>'
              '<span class="key"><i class="k-other"></i>finding on another host</span>'
              + ('<span class="key"><i class="k-truth"></i>what actually happened</span>' if truth else ""))
    page = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{html.escape(title)}</title>
<style>
:root{{--ink:#1d2433;--muted:#5d6678;--line:#e3e6ec;--bg:#fff;--hit:#257de0;--other:#f47230;--truth:#d9dde5}}
@media (prefers-color-scheme:dark){{:root{{--ink:#e7eaf0;--muted:#9aa3b5;--line:#2c3342;--bg:#151a23;--truth:#323a4a}}}}
body{{font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--ink);background:var(--bg);margin:0;padding:28px;max-width:1100px}}
h1{{font-size:22px;margin:0 0 4px}} p{{margin:6px 0 14px;color:var(--muted)}} p strong{{color:var(--ink)}}
svg{{width:100%;height:auto;display:block}} .grid{{stroke:var(--line)}} .tick,.lab{{fill:var(--muted);font-size:12px}}
.lab{{fill:var(--ink)}} .truth{{fill:var(--truth)}} .hit{{fill:var(--hit)}} .other{{fill:var(--other)}}
rect[tabindex]:focus{{outline:2px solid var(--ink)}}
.key{{margin-right:18px;font-size:13px;color:var(--muted)}} .key i{{display:inline-block;width:14px;height:10px;border-radius:2px;margin-right:6px;vertical-align:middle}}
.k-hit{{background:var(--hit)}} .k-other{{background:var(--other)}} .k-truth{{background:var(--truth)}}
table{{border-collapse:collapse;width:100%;margin-top:18px;font-size:13px}} td,th{{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{color:var(--muted);font-weight:600}} tr.dim td{{color:var(--muted)}} code{{font-size:12px}}
</style></head><body>
<h1>{html.escape(title)}</h1>
<p>{summary}</p>
<div>{legend}</div>
{''.join(svg)}
<table><thead><tr><th>Time</th><th>Step</th><th>ATT&amp;CK</th><th>Host → peer</th><th>Confidence</th><th>Evidence</th></tr></thead>
<tbody>{''.join(rows_html)}</tbody></table>
</body></html>"""
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8")
    return out


def findings_json(findings: list[Finding]) -> str:
    return json.dumps([{**f.__dict__, "technique": f.technique} for f in findings], indent=1)
