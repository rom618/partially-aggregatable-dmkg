#!/usr/bin/env python3
import csv
import math
import os

HERE = os.path.dirname(os.path.abspath(__file__))

COL = {"neji": "#1f77b4", "gurkan": "#d62728", "btsof": "#2ca02c",
       "kalai2022": "#9467bd", "aggregatable2025": "#ff7f0e"}
MK = {"neji": "o", "gurkan": "s", "btsof": "^", "kalai2022": "D",
      "aggregatable2025": "v"}

PAIRS = [("neji", "gurkan"), ("kalai2022", "aggregatable2025")]


def save(fig, path):
    base = os.path.splitext(path)[0]
    fig.savefig(base + ".png", dpi=130, bbox_inches="tight")
    fig.savefig(base + ".eps", format="eps", bbox_inches="tight")


def read(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def series(rows, protocol, column="total_ms"):
    pts = sorted((int(r["n"]), float(r[column])) for r in rows
                 if r["protocol"] == protocol)
    return pts


def crossover(a_pts, b_pts):
    a = dict(a_pts)
    b = dict(b_pts)
    ns = sorted(set(a) & set(b))
    if len(ns) < 2:
        return None
    diffs = [(n, math.log(a[n]) - math.log(b[n])) for n in ns]
    for (n0, d0), (n1, d1) in zip(diffs, diffs[1:]):
        if (a[n0] - b[n0]) * (a[n1] - b[n1]) < 0:
            x0, x1 = math.log(n0), math.log(n1)
            x = x0 - d0 * (x1 - x0) / (d1 - d0)
            return math.exp(x)
    return None


def describe(pair, a_pts, b_pts):
    ns = sorted(set(dict(a_pts)) & set(dict(b_pts)))
    label = "%s vs %s" % pair
    if not ns:
        return "%s: no common n" % label
    n_star = crossover(a_pts, b_pts)
    if n_star is None:
        return "%s: no crossover in [%d, %d]" % (label, ns[0], ns[-1])
    return "%s: crossover n* = %.1f" % (label, n_star)


def main():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    matplotlib.rcParams["axes.unicode_minus"] = False
    rows = read(os.path.join(HERE, "data.csv"))
    fig, axs = plt.subplots(1, 2, figsize=(13, 5))
    for ax, pair in zip(axs, PAIRS):
        for p in pair:
            pts = series(rows, p)
            if not pts:
                continue
            ax.plot([n for n, _ in pts], [y for _, y in pts],
                    color=COL[p], marker=MK[p], label=p)
        all_ns = sorted({int(r["n"]) for r in rows if r["protocol"] in pair})
        ax.set_xscale("log", base=2)
        ax.set_yscale("log")
        ax.set_xticks(all_ns)
        ax.set_xticklabels([str(n) for n in all_ns])
        ax.set_xlabel("n (participants)")
        ax.set_ylabel("total time (ms)")
        ax.set_title("%s vs %s" % pair)
        ax.grid(True, which="both", ls=":", alpha=0.5)
        ax.legend()
    fig.suptitle("Total time vs n at 200 ms latency (BLS12-381 G1)")
    fig.tight_layout()
    out = os.path.join(HERE, "fig9_crossover.png")
    save(fig, out)
    plt.close(fig)
    for pair in PAIRS:
        print(describe(pair, series(rows, pair[0]), series(rows, pair[1])))


if __name__ == "__main__":
    main()
