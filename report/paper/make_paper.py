#!/usr/bin/env python3
import csv
import json
import math
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
REPORT = os.path.dirname(HERE)
FIG = os.path.join(HERE, "figures")
TAB = os.path.join(HERE, "tables")
os.makedirs(FIG, exist_ok=True)
os.makedirs(TAB, exist_ok=True)

PROTOCOLS = ["neji", "gurkan", "btsof", "kalai2022", "aggregatable2025"]
SINGLE = ["neji", "gurkan"]
MULTI = ["btsof", "kalai2022", "aggregatable2025"]
PF = ["neji", "btsof", "kalai2022"]
COL = {"neji": "#257de0", "gurkan": "#f47230", "btsof": "#00b894",
       "kalai2022": "#6a4ce2", "aggregatable2025": "#ee7fac"}
MK = {"neji": "o", "gurkan": "s", "btsof": "^", "kalai2022": "D",
      "aggregatable2025": "v"}
LS = {"neji": "-", "gurkan": "--", "btsof": "-", "kalai2022": "-.",
      "aggregatable2025": ":"}
NS = [8, 16, 32, 64]
HALF = (3.4, 2.35)
FULL = (6.8, 2.5)
NUMBERS = {}

plt.rcParams.update({
    "font.size": 9, "axes.titlesize": 9, "axes.labelsize": 8.5,
    "xtick.labelsize": 8, "ytick.labelsize": 8, "legend.fontsize": 7,
    "lines.linewidth": 1.6, "lines.markersize": 4.5,
    "axes.spines.top": False, "axes.spines.right": False,
    "axes.unicode_minus": False, "font.family": "serif",
})


def path(*parts):
    return os.path.join(REPORT, *parts)


def read(p):
    if not os.path.exists(p) or os.path.getsize(p) == 0:
        return []
    with open(p, newline="") as f:
        return list(csv.DictReader(f))


def save(fig, name):
    base = os.path.join(FIG, name)
    fig.savefig(base + ".png", dpi=300, bbox_inches="tight")
    fig.savefig(base + ".eps", format="eps", bbox_inches="tight")
    plt.close(fig)
    print("wrote %s.{png,eps}" % base)


def slope(xs, ys):
    pts = [(math.log(x), math.log(y)) for x, y in zip(xs, ys) if x > 0 and y > 0]
    if len(pts) < 2:
        return float("nan")
    mx = sum(p[0] for p in pts) / len(pts)
    my = sum(p[1] for p in pts) / len(pts)
    num = sum((p[0] - mx) * (p[1] - my) for p in pts)
    den = sum((p[0] - mx) ** 2 for p in pts)
    return num / den


def logx(ax, ns=NS):
    ax.set_xscale("log", base=2)
    ax.set_xticks(ns)
    ax.set_xticklabels([str(n) for n in ns])
    ax.minorticks_off()
    ax.set_xlabel("participants n")


def grid(ax):
    ax.grid(True, which="major", ls=":", lw=0.6, color="#b0b0b0")


def plot_series(ax, p, xs, ys, label=None):
    ax.plot(xs, ys, color=COL[p], marker=MK[p], ls=LS[p], label=label or p)


bycurve = read(path("bls", "data", "sweep_bycurve.csv"))
sweep_n = read(path("data", "sweep_n.csv"))


def curve_series(curve, p, col):
    pts = sorted((int(r["n"]), float(r[col])) for r in bycurve
                 if r["curve"] == curve and r["protocol"] == p)
    return [n for n, _ in pts], [y for _, y in pts]


def n_series(p, col):
    pts = sorted((int(r["n"]), float(r[col])) for r in sweep_n
                 if r["protocol"] == p)
    return [n for n, _ in pts], [y for _, y in pts]


def at(xs, ys, n):
    return dict(zip(xs, ys)).get(n)


def rounds_for(p, n):
    log = math.ceil(math.log2(n))
    if p == "gurkan":
        return log + 1
    if p == "aggregatable2025":
        return 1 + log + 1
    return 1


def fig01():
    fig, axs = plt.subplots(1, 2, figsize=FULL)
    for ax, col, title in ((axs[0], "deal_ms", "Deal time per participant"),
                           (axs[1], "verify_ms", "Verify time per participant")):
        for p in PROTOCOLS:
            xs, ys = curve_series("BLS12-381", p, col)
            if xs:
                plot_series(ax, p, xs, ys)
                NUMBERS.setdefault(col, {})[p] = {
                    "n64": at(xs, ys, 64), "slope": round(slope(xs, ys), 2)}
        logx(ax)
        ax.set_yscale("log")
        ax.set_ylabel("time (ms)")
        ax.set_title(title)
        grid(ax)
    axs[1].legend(loc="center left", bbox_to_anchor=(1.01, 0.5), frameon=False)
    fig.tight_layout()
    save(fig, "fig01_deal_verify_bls")


def fig02():
    fig, ax = plt.subplots(figsize=HALF)
    for p in PROTOCOLS:
        xs, ys = n_series(p, "total_messages")
        if xs:
            s = slope(xs, ys)
            plot_series(ax, p, xs, ys, "%s (n^%.1f)" % (p, s))
            NUMBERS.setdefault("messages", {})[p] = {
                "n64": at(xs, ys, 64), "slope": round(s, 2)}
    logx(ax)
    ax.set_yscale("log")
    ax.set_ylabel("messages per run")
    ax.set_title("Point-to-point messages (neji, btsof, kalai2022 overlap)")
    grid(ax)
    ax.legend(frameon=False, loc="upper left")
    fig.tight_layout()
    save(fig, "fig02_messages")


def fig03():
    fig, ax = plt.subplots(figsize=HALF)
    for p in PROTOCOLS:
        xs, ys = curve_series("BLS12-381", p, "total_bytes")
        if xs:
            s = slope(xs, ys)
            plot_series(ax, p, xs, ys, "%s (n^%.1f)" % (p, s))
            NUMBERS.setdefault("bytes", {})[p] = {
                "n64": at(xs, ys, 64), "slope": round(s, 2)}
    logx(ax)
    ax.set_yscale("log")
    ax.set_ylabel("bytes per run")
    ax.set_title("Bytes sent (BLS12-381 G1)")
    grid(ax)
    ax.legend(frameon=False)
    fig.tight_layout()
    save(fig, "fig03_bytes_bls")


def fig04():
    fig, ax = plt.subplots(figsize=HALF)
    offsets = {"neji": -0.12, "btsof": -0.04, "kalai2022": 0.04,
               "gurkan": 0.0, "aggregatable2025": 0.0}
    for p in PROTOCOLS:
        ys = [rounds_for(p, n) + offsets[p] for n in NS]
        plot_series(ax, p, NS, ys)
    logx(ax)
    ax.set_ylabel("sequential rounds")
    ax.set_title("Communication rounds")
    ax.set_ylim(0, rounds_for("aggregatable2025", NS[-1]) + 1)
    grid(ax)
    ax.legend(frameon=False, loc="upper left")
    fig.tight_layout()
    save(fig, "fig04_rounds")
    NUMBERS["rounds"] = {p: {str(n): rounds_for(p, n) for n in (32, 64, 128, 256)}
                         for p in PROTOCOLS}


def fig05():
    fig, ax = plt.subplots(figsize=HALF)
    for p in MULTI:
        xs, ys = curve_series("BLS12-381", p, "total_bytes")
        if xs:
            plot_series(ax, p, xs, ys, "%s (n^%.1f)" % (p, slope(xs, ys)))
    logx(ax)
    ax.set_yscale("log")
    ax.set_ylabel("bytes per run")
    ax.set_title("Multi-key protocols: bytes sent")
    grid(ax)
    ax.legend(frameon=False)
    fig.tight_layout()
    save(fig, "fig05_multikey_bytes_bls")


def fig06():
    rows = sorted(read(path("data", "agg_layer_split.csv")), key=lambda r: int(r["n"]))
    if not rows:
        return
    ns = [int(r["n"]) for r in rows]
    fig, axs = plt.subplots(1, 2, figsize=(6.8, 2.3))
    for ax, zc, xc, title in ((axs[0], "z_bytes", "xy_bytes", "Share of bytes"),
                              (axs[1], "z_messages", "xy_messages", "Share of messages")):
        z = [int(r[zc]) for r in rows]
        xy = [int(r[xc]) for r in rows]
        zs = [100.0 * a / (a + b) for a, b in zip(z, xy)]
        xs_ = [100.0 - v for v in zs]
        idx = range(len(ns))
        ax.bar(idx, zs, color="#257de0", width=0.62, edgecolor="white", lw=1,
               label="z-layer (SCRAPE, aggregated)")
        ax.bar(idx, xs_, bottom=zs, color="#f47230", width=0.62, edgecolor="white",
               lw=1, label="four-part layer (Franklin-Yung, broadcast)")
        for i, v in zip(idx, zs):
            ax.text(i, v + 1.5, "%.1f%%" % v, ha="center", va="bottom", fontsize=7)
        ax.set_xticks(list(idx))
        ax.set_xticklabels([str(n) for n in ns])
        ax.set_xlabel("participants n")
        ax.set_ylabel("% of aggregatable2025 total")
        ax.set_ylim(0, 100)
        ax.set_title(title)
    handles, labels = axs[0].get_legend_handles_labels()
    fig.legend(handles, labels, frameon=False, ncol=2, loc="lower center")
    fig.tight_layout(rect=(0, 0.09, 1, 1))
    save(fig, "fig06_layer_split")
    last = rows[-1]
    NUMBERS["layer_split"] = {
        "n": int(last["n"]),
        "z_mb": round(int(last["z_bytes"]) / 1e6, 2),
        "xy_mb": round(int(last["xy_bytes"]) / 1e6, 1),
        "z_pct_bytes": round(100.0 * int(last["z_bytes"])
                             / (int(last["z_bytes"]) + int(last["xy_bytes"])), 2),
        "z_messages": int(last["z_messages"]),
        "xy_messages": int(last["xy_messages"]),
    }


def fig07():
    metrics = [("deal_ms", "deal"), ("verify_ms", "verify"), ("total_bytes", "bytes")]
    fig, ax = plt.subplots(figsize=HALF)
    width = 0.26
    colors = ["#257de0", "#f47230", "#00b894"]
    tax = {}
    for i, ((m, lab), c) in enumerate(zip(metrics, colors)):
        vals = []
        for p in PF:
            jx, jy = curve_series("Jubjub", p, m)
            bx, by = curve_series("BLS12-381", p, m)
            j, b = dict(zip(jx, jy)), dict(zip(bx, by))
            ratios = [b[n] / j[n] for n in j if n in b and j[n] > 0]
            vals.append(sum(ratios) / len(ratios) if ratios else float("nan"))
            tax.setdefault(p, {})[lab] = round(vals[-1], 2)
        xs = [k + (i - 1) * width for k in range(len(PF))]
        ax.bar(xs, vals, width=width, color=c, edgecolor="white", lw=1, label=lab)
        for x, v in zip(xs, vals):
            ax.text(x, v + 0.04, "%.1f" % v, ha="center", va="bottom", fontsize=6.5)
    ax.axhline(1, color="#666666", ls=":", lw=0.8)
    ax.set_xticks(range(len(PF)))
    ax.set_xticklabels(PF)
    ax.set_ylabel("BLS12-381 / Jubjub")
    ax.set_title("Curve tax (mean over n = 8..64)")
    ax.legend(frameon=False, ncol=3, loc="upper center", bbox_to_anchor=(0.5, -0.14))
    fig.tight_layout()
    save(fig, "fig07_curve_tax")
    NUMBERS["curve_tax"] = tax
    jx, jy = curve_series("Jubjub", "btsof", "verify_ms")
    bx, by = curve_series("BLS12-381", "btsof", "verify_ms")
    NUMBERS["btsof_verify_n64"] = {"jubjub": at(jx, jy, 64), "bls": at(bx, by, 64)}


def fig08():
    fig, ax = plt.subplots(figsize=HALF)
    for p in PROTOCOLS:
        xs, ys = curve_series("BLS12-381", p, "verify_ms")
        if xs:
            plot_series(ax, p, xs, ys, "%s (n^%.1f)" % (p, slope(xs, ys)))
    logx(ax)
    ax.set_yscale("log")
    ax.set_ylabel("verify time (ms)")
    ax.set_title("Verify per participant (BLS12-381 G1)")
    grid(ax)
    ax.legend(frameon=False)
    fig.tight_layout()
    save(fig, "fig08_verify_bls")


def crossover_n(a, b):
    ns = sorted(set(a) & set(b))
    for n0, n1 in zip(ns, ns[1:]):
        if (a[n0] - b[n0]) * (a[n1] - b[n1]) < 0:
            d0 = math.log(a[n0]) - math.log(b[n0])
            d1 = math.log(a[n1]) - math.log(b[n1])
            x0, x1 = math.log(n0), math.log(n1)
            return round(math.exp(x0 - d0 * (x1 - x0) / (d1 - d0)), 1)
    return None


def bandwidth_totals(raw, mbit):
    bps = mbit * 1e6 / 8.0
    out = {}
    for r in raw:
        key = (r["protocol"], int(r["n"]))
        n = int(r["n"])
        d = out.setdefault(key, 0.0)
        msgs = int(r["messages"])
        if msgs == 0:
            continue
        size = int(r["bytes"]) / msgs
        if r["pattern"] == "broadcast":
            per_node = (n - 1) * size
            out[key] = d + 1000.0 * per_node / bps
        elif r["pattern"] == "tree":
            out[key] = d + 1000.0 * int(r["rounds"]) * 2 * size / bps
        elif r["pattern"] == "delivery":
            out[key] = d + 1000.0 * (n - 1) * size / bps
    return out


def fig09():
    rows = read(path("crossover", "data.csv"))
    raw = read(path("crossover", "raw.csv"))
    if not rows:
        return
    totals = {}
    for r in rows:
        totals.setdefault(r["protocol"], {})[int(r["n"])] = float(r["total_ms"])
    extra = {mb: bandwidth_totals(raw, mb) for mb in (100, 1000)}
    fig, axs = plt.subplots(1, 2, figsize=FULL)
    pairs = [("neji", "gurkan"), ("kalai2022", "aggregatable2025")]
    for ax, pair in zip(axs, pairs):
        ns_all = set()
        for p in pair:
            pts = sorted(totals.get(p, {}).items())
            if not pts:
                continue
            xs, ys = [n for n, _ in pts], [y / 1000.0 for _, y in pts]
            ns_all.update(xs)
            plot_series(ax, p, xs, ys, "%s, latency only" % p)
            bw = [(n, (t + extra[100].get((p, n), 0.0)) / 1000.0) for n, t in pts]
            ax.plot([n for n, _ in bw], [y for _, y in bw], color=COL[p],
                    marker=MK[p], ls="none", mfc="none", markersize=5,
                    label="%s, + 100 Mbit/s" % p)
        logx(ax, sorted(ns_all))
        ax.set_yscale("log")
        ax.set_ylabel("total time (s)")
        ax.set_title("%s vs %s" % pair)
        grid(ax)
        ax.legend(frameon=False, fontsize=6.5)
    fig.tight_layout()
    save(fig, "fig09_crossover")
    res = {"totals_ms": {p: {str(n): round(t, 1) for n, t in sorted(v.items())}
                         for p, v in totals.items()}}
    for a, b in pairs:
        res["crossover_%s_%s" % (a, b)] = crossover_n(totals.get(a, {}), totals.get(b, {}))
    for mb, ex in extra.items():
        with_bw = {}
        for p, v in totals.items():
            with_bw[p] = {n: t + ex.get((p, n), 0.0) for n, t in v.items()}
        res["bw_%d_totals_ms" % mb] = {p: {str(n): round(t, 1) for n, t in sorted(v.items())}
                                      for p, v in with_bw.items()}
        for a, b in pairs:
            res["bw_%d_crossover_%s_%s" % (mb, a, b)] = crossover_n(
                with_bw.get(a, {}), with_bw.get(b, {}))
    NUMBERS["crossover"] = res


def fig10():
    metrics = [("deal_ms", "Deal"), ("verify_ms", "Verify"), ("total_bytes", "Bytes")]
    fig, axs = plt.subplots(1, 3, figsize=(6.8, 2.1), sharey=True)
    over = {}
    for ax, (m, title) in zip(axs, metrics):
        base_x, base_y = curve_series("Jubjub", "neji", m)
        base = dict(zip(base_x, base_y))
        for p in ("btsof", "kalai2022"):
            xs, ys = curve_series("Jubjub", p, m)
            pts = [(n, y / base[n]) for n, y in zip(xs, ys) if base.get(n)]
            plot_series(ax, p, [n for n, _ in pts], [r for _, r in pts],
                        "%s / neji" % p)
            over.setdefault(p, {})[title.lower()] = round(dict(pts).get(64, float("nan")), 2)
        logx(ax)
        ax.set_title(title)
        ax.axhline(1, color="#666666", ls=":", lw=0.8)
        grid(ax)
    axs[0].set_ylabel("multiple of neji")
    axs[0].set_ylim(bottom=0)
    axs[2].legend(frameon=False, loc="lower right")
    fig.tight_layout()
    save(fig, "fig10_multikey_overhead_jubjub")
    NUMBERS["multikey_overhead_n64"] = over


def table1():
    rows = read(path("data", "latency_n32.csv"))
    if not rows:
        print("skip   table1 (no data/latency_n32.csv)")
        return
    with open(os.path.join(TAB, "table1_latency_n32.csv"), "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["per-hop latency (ms)", "broadcast wall (ms)", "tree gossip wall (ms)",
                    "tree rounds"])
        for r in rows:
            w.writerow([r["latency_ms"], r["broadcast_wall_ms"], r["tree_wall_ms"],
                        r["tree_rounds"]])
    NUMBERS["table1"] = rows


def table2():
    rows = read(path("data", "sweep_malicious_n64.csv"))
    if not rows:
        return
    k = max(int(r["num_malicious"]) for r in rows)
    order = [("aggregatable2025_z", "aggregatable2025 (all z)"),
             ("aggregatable2025_mixed", "aggregatable2025 (mixed)"),
             ("aggregatable2025_xy", "aggregatable2025 (all four)"),
             ("gurkan", "gurkan"), ("btsof", "btsof"),
             ("kalai2022", "kalai2022"), ("neji", "neji")]
    out = []
    for key, label in order:
        for r in rows:
            if r["series"] == key and int(r["num_malicious"]) == k:
                out.append([label, r["complaints"], r["faulty_count"],
                            "%.1f" % float(r["complaint_ms"]), r["reconstructed_ok"]])
    with open(os.path.join(TAB, "table2_complaints_n64.csv"), "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["series", "complaints filed", "|Qagg|", "complaint time (ms)",
                    "key reconstructed"])
        w.writerows(out)
    NUMBERS["table2"] = {"k": k, "rows": out}
    zf = read(path("data", "z_fraction_sweep.csv"))
    NUMBERS["z_fraction"] = [[r["z_fraction"], r["complaints_filed"], r["qagg_count"],
                              "%.1f" % float(r["complaint_ms"])] for r in zf]


def table3():
    handling = {"neji": "disputation", "gurkan": "public (Qagg)",
                "btsof": "disputation", "kalai2022": "disputation",
                "aggregatable2025": "Qagg + disputation"}
    keys = {"neji": "single", "gurkan": "single", "btsof": "multi",
            "kalai2022": "multi", "aggregatable2025": "multi"}
    out = []
    for p in PROTOCOLS:
        vx, vy = curve_series("BLS12-381", p, "verify_ms")
        bx, by = curve_series("BLS12-381", p, "total_bytes")
        mx, my = n_series(p, "total_messages")
        v = at(vx, vy, 64)
        out.append([p, keys[p], "%.0f" % v if v is not None else "",
                    "n^%.1f" % slope(bx, by) if bx else "",
                    "%d" % at(mx, my, 64) if mx else "", handling[p]])
    with open(os.path.join(TAB, "table3_summary_n64.csv"), "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["protocol", "keys", "verify (ms)", "bytes", "messages",
                    "fault handling"])
        w.writerows(out)
    NUMBERS["table3"] = out


for step in (fig01, fig02, fig03, fig04, fig05, fig06, fig07, fig08, fig09, fig10,
             table1, table2, table3):
    step()

with open(os.path.join(HERE, "numbers.json"), "w") as f:
    json.dump(NUMBERS, f, indent=1, sort_keys=True)
print("wrote %s" % os.path.join(HERE, "numbers.json"))
