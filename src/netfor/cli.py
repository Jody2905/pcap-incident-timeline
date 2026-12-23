"""netfor: turn a packet capture into an incident timeline.

  netfor generate [--variant plaintext|encrypted|evasive|baseline] [--seed N] [--out captures]
  netfor analyze CAPTURE.pcap [--baseline NORMAL_DAY.pcap [--correlate]] [--html timeline.html] [--json findings.json]
  netfor experiment [--seeds 5]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .detect import STAGE_NAME, Baseline, detect, incidents
from .generate import VARIANTS_ALL, generate
from .reader import read
from .timeline import findings_json, render, score


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="netfor", description="Packet capture to incident timeline")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate", help="write a synthetic office capture with ground truth")
    g.add_argument("--variant", default="plaintext", choices=VARIANTS_ALL)
    g.add_argument("--seed", type=int, default=0)
    g.add_argument("--out", default="captures")
    a = sub.add_parser("analyze", help="find attack steps in any pcap or pcapng file")
    a.add_argument("capture")
    a.add_argument("--baseline", help="a capture of a normal day on the same network")
    a.add_argument("--correlate", action="store_true", help="keep weak signals on hosts with 3+ steps (needs --baseline)")
    a.add_argument("--html", help="write the timeline page here")
    a.add_argument("--json", help="write findings as JSON here")
    a.add_argument("--tz", type=float, default=-4.0, help="hours from UTC for clock times (default -4, Atlantic)")
    e = sub.add_parser("experiment", help="the full comparison: 3 variants x seeds x 2 profiles")
    e.add_argument("--seeds", type=int, default=5)
    e.add_argument("--captures", default="captures")
    e.add_argument("--out", default="results")
    e.add_argument("--clean-days", type=int, default=10, help="attack-free days for the false-alarm test")
    args = ap.parse_args(argv)

    if args.cmd == "generate":
        p = generate(args.out, args.variant, args.seed)
        print(f"wrote {p} and {p.with_suffix('.truth.json').name}")
        return 0
    if args.cmd == "analyze":
        cap = read(args.capture)
        base = Baseline.learn(read(args.baseline)) if args.baseline else None
        fs = detect(cap, base, correlate=args.correlate)
        print(f"{cap.packets:,} packets, {len(cap.flows):,} connections, {len(cap.dns):,} DNS queries; "
              f"profile: {('correlated' if args.correlate else 'baselined') if base else 'textbook'}")
        for inc in incidents(fs):
            print(f"\n{inc['host']}: {inc['steps']} attack step(s)")
            for f in inc["findings"]:
                print(f"  {f.start - cap.start:8.0f}s  {STAGE_NAME[f.kind]:32s} {f.technique:18s} {f.evidence}")
        truth_path = Path(args.capture).with_suffix(".truth.json")
        truth = json.loads(truth_path.read_text()) if truth_path.exists() else None
        if truth:
            sc = score(fs, truth, cap.start)
            found = [k for k, v in sc["stages"].items() if v["detected"]]
            print(f"\nGround truth: found {len(found)} of {len(sc['stages'])} steps; {len(sc['false'])} false finding(s)")
        if args.html:
            print("timeline:", render(fs, cap.start, cap.end, args.html, f"Incident timeline: {Path(args.capture).name}",
                                     truth, args.tz))
        if args.json:
            Path(args.json).write_text(findings_json(fs))
        return 0
    if args.cmd == "experiment":
        from .experiment import run
        run(args.seeds, args.captures, args.out, clean_days=args.clean_days)
        print(Path(args.out, "summary.md").read_text())
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
