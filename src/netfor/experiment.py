"""Generate captures, analyse each under both profiles, score against ground truth, write results."""
from __future__ import annotations

import csv
import json
import time
from collections import defaultdict
from pathlib import Path

from .detect import ORDER, STAGE_NAME, Baseline, detect
from .generate import VARIANTS, generate
from .reader import read
from .timeline import render, score

PROFILES = ["textbook", "baselined", "correlated"]


def run(seeds: int = 5, caps_dir: str = "captures", out_dir: str = "results", log=print, clean_days: int = 10) -> dict:
    caps, out = Path(caps_dir), Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rows, fps, ranks = [], [], []
    for seed in range(seeds):
        base_path = caps / f"office_baseline_seed{seed}.pcap"
        if not base_path.exists():
            generate(caps, "baseline", seed)
        base = Baseline.learn(read(base_path))
        for v in VARIANTS:
            p = caps / f"office_{v}_seed{seed}.pcap"
            if not p.exists():
                t = time.time()
                generate(caps, v, seed)
                log(f"  generated {p.name} in {time.time() - t:.0f} s")
            t = time.time()
            cap = read(p)
            truth = json.loads(p.with_suffix(".truth.json").read_text())
            for prof in PROFILES:
                fs = detect(cap, None if prof == "textbook" else base, correlate=prof == "correlated")
                sc = score(fs, truth, cap.start)
                for sid, r in sc["stages"].items():
                    rows.append({"seed": seed, "variant": v, "profile": prof, "stage": sid,
                                 "detected": int(r["detected"]),
                                 "start_error_s": "" if r["start_error"] is None else round(r["start_error"], 1)})
                for f in sc["false"]:
                    fps.append({"seed": seed, "variant": v, "profile": prof, "kind": f.kind, "host": f.host,
                                "peer": f.peer, "evidence": f.evidence})
                ranks.append({"seed": seed, "variant": v, "profile": prof, "victim_top": int(sc["victim_top"]),
                              "false_findings": len(sc["false"]), "findings": len(fs)})
                if seed == 0:
                    render(fs, cap.start, cap.end, out / "timelines" / f"{v}_{prof}.html",
                           f"Incident timeline: {v} attack, {prof} detectors", truth)
            log(f"seed {seed} {v:9s} analysed in {time.time() - t:.1f} s ({cap.packets:,} packets)")
    # attack-free days: every finding is false
    clean = []
    bases = {}
    for d in range(clean_days):
        seed = 100 + d
        p = caps / f"office_baseline_seed{seed}.pcap"
        if not p.exists():
            generate(caps, "baseline", seed)
            log(f"  generated clean day {d + 1}/{clean_days}")
        cap = read(p)
        bs = d % seeds
        if bs not in bases:
            bases[bs] = Baseline.learn(read(caps / f"office_baseline_seed{bs}.pcap"))
        for prof in PROFILES:
            fs = detect(cap, None if prof == "textbook" else bases[bs], correlate=prof == "correlated")
            clean.append({"day": d, "profile": prof, "false_findings": len(fs),
                          "kinds": ";".join(sorted({f"{f.kind}:{f.peer}" for f in fs}))})
    _write(out / "clean_days.csv", clean)
    _write(out / "stage_results.csv", rows)
    _write(out / "false_findings.csv", fps)
    _write(out / "runs.csv", ranks)
    summary = summarize(rows, fps, ranks, seeds, clean)
    (out / "summary.md").write_text(summary, encoding="utf-8")
    figures(rows, ranks, out / "figures")
    return {"rows": rows, "fps": fps, "ranks": ranks}


def _write(path: Path, rows: list[dict]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        if not rows:
            f.write("")
            return
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def rate_table(rows):
    t = defaultdict(list)
    for r in rows:
        t[(r["profile"], r["variant"], r["stage"])].append(r["detected"])
    return {k: sum(v) / len(v) for k, v in t.items()}


def summarize(rows, fps, ranks, seeds, clean=()) -> str:
    rt = rate_table(rows)
    L = [f"# Results ({seeds} seeds per variant)\n", "## Attack steps found (share of captures)\n"]
    head = "| Step | " + " | ".join(f"{p} / {v}" for p in PROFILES for v in VARIANTS) + " |"
    L += [head, "|" + "---|" * (1 + len(PROFILES) * len(VARIANTS))]
    for s in ORDER:
        L.append(f"| {STAGE_NAME[s]} | " + " | ".join(f"{rt[(p, v, s)]:.0%}" for p in PROFILES for v in VARIANTS) + " |")
    L += ["", "## False findings and ranking\n", "| Profile | Variant | Steps found | False findings per capture | "
          "Victim ranked first |", "|---|---|---|---|---|"]
    for p in PROFILES:
        for v in VARIANTS:
            rs = [r for r in ranks if r["profile"] == p and r["variant"] == v]
            found = sum(rt[(p, v, s)] for s in ORDER)
            fp = sum(r["false_findings"] for r in rs) / len(rs)
            top = sum(r["victim_top"] for r in rs) / len(rs)
            L.append(f"| {p} | {v} | {found:.1f} of {len(ORDER)} | {fp:.1f} | {top:.0%} |")
    L += ["", "## What the false findings were\n", "| Profile | Kind | Destination | Count |", "|---|---|---|---|"]
    c = defaultdict(int)
    for f in fps:
        c[(f["profile"], f["kind"], f["peer"])] += 1
    for (p, k, peer), n in sorted(c.items(), key=lambda x: (x[0][0], -x[1])):
        L.append(f"| {p} | {STAGE_NAME[k]} | {peer} | {n} |")
    if clean:
        L += ["", f"## Attack-free days ({len(clean) // len(PROFILES)} days; every finding is false)\n",
              "| Profile | False findings per day | Days with any |", "|---|---|---|"]
        for p in PROFILES:
            cs = [c for c in clean if c["profile"] == p]
            L.append(f"| {p} | {sum(c['false_findings'] for c in cs) / len(cs):.1f} | "
                     f"{sum(c['false_findings'] > 0 for c in cs)} of {len(cs)} |")
    return "\n".join(L) + "\n"


def figures(rows, ranks, out: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.colors import LinearSegmentedColormap

    out.mkdir(parents=True, exist_ok=True)
    rt = rate_table(rows)
    cmap = LinearSegmentedColormap.from_list("blue", ["#f3f6fb", "#9ec5f0", "#257de0", "#0b4f9e"])
    fig, axes = plt.subplots(1, 3, figsize=(15, 4.4), sharey=True)
    for ax, p in zip(axes, PROFILES):
        m = [[rt[(p, v, s)] for v in VARIANTS] for s in ORDER]
        ax.imshow(m, cmap=cmap, vmin=0, vmax=1, aspect="auto")
        for i, row in enumerate(m):
            for j, val in enumerate(row):
                ax.text(j, i, f"{val:.0%}", ha="center", va="center", fontsize=10,
                        color="white" if val > 0.6 else "#1d2433")
        ax.set_xticks(range(len(VARIANTS)), VARIANTS)
        ax.set_yticks(range(len(ORDER)), [STAGE_NAME[s] for s in ORDER])
        ax.set_title(f"{p} detectors", fontsize=12, loc="left")
        ax.tick_params(length=0)
        for sp in ax.spines.values():
            sp.set_visible(False)
    fig.suptitle("Share of captures where each attack step was found", x=0.01, ha="left", fontsize=13)
    fig.tight_layout()
    fig.savefig(out / "detection_matrix.png", dpi=160)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(8, 3.6))
    colors = {"textbook": "#257de0", "baselined": "#f47230", "correlated": "#00b894"}
    w = 0.27
    for k, p in enumerate(PROFILES):
        vals = []
        for v in VARIANTS:
            rs = [r for r in ranks if r["profile"] == p and r["variant"] == v]
            vals.append(sum(r["false_findings"] for r in rs) / len(rs))
        xs = [i + (k - 1) * w for i in range(len(VARIANTS))]
        ax.bar(xs, vals, w - 0.04, color=colors[p], label=p)
        for xx, vv in zip(xs, vals):
            ax.text(xx, vv + 0.15, f"{vv:.1f}", ha="center", fontsize=9, color="#1d2433")
    ax.set_xticks(range(len(VARIANTS)), VARIANTS)
    ax.set_ylabel("False findings per capture")
    ax.legend(frameon=False)
    for sp in ("top", "right"):
        ax.spines[sp].set_visible(False)
    ax.grid(axis="y", color="#e3e6ec")
    ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig(out / "false_findings.png", dpi=160)
    plt.close(fig)
