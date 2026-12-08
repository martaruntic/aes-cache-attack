#!/usr/bin/env python3
# Plots the reload times the attacker measured on the Te4 lines, for the
# vulnerable T-table AES and for the preload countermeasure.
#
# Usage: plot_histogram.py <results-dir>
# Reads  hist_<lib>_<placement>.csv, writes histogram.png

import csv
import os
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

BIN = 10
MAX_CYCLES = 600


def load(path):
    counts = {}
    with open(path) as f:
        for row in csv.DictReader(f):
            cycles = min(int(row["cycles"]), MAX_CYCLES - 1)
            b = cycles // BIN * BIN
            counts[b] = counts.get(b, 0) + int(row["count"])
    total = sum(counts.values())
    xs = list(range(0, MAX_CYCLES, BIN))
    return xs, [100.0 * counts.get(x, 0) / total for x in xs]


def main():
    out_dir = sys.argv[1] if len(sys.argv) > 1 else "results"
    placements = [p for p in ("same-core", "cross-core")
                  if os.path.exists(os.path.join(out_dir, f"hist_ttable_{p}.csv"))]
    if not placements:
        print("no histogram files found", file=sys.stderr)
        return 1

    fig, axes = plt.subplots(1, len(placements), figsize=(6 * len(placements), 3.6),
                             squeeze=False)

    for ax, placement in zip(axes[0], placements):
        for lib, label, color in (("ttable", "T-table (vulnerable)", "#c0392b"),
                                  ("preload", "T-table + Te4 preload", "#2471a3")):
            path = os.path.join(out_dir, f"hist_{lib}_{placement}.csv")
            if not os.path.exists(path):
                continue
            xs, ys = load(path)
            ax.step(xs, ys, where="post", label=label, color=color, linewidth=1.4)
        ax.set_title(f"Te4 reload times, {placement}")
        ax.set_xlabel("reload time (cycles)")
        ax.set_ylabel("% of probes")
        ax.grid(alpha=0.3)
        ax.legend(frameon=False)

    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, "histogram.png"), dpi=150)
    return 0


if __name__ == "__main__":
    sys.exit(main())
