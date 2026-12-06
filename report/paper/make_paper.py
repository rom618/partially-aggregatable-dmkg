#!/usr/bin/env python3
import csv
import json
import math
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker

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


def legend_above_data(ax, rows, ncol=2):
    lo, hi = ax.get_ylim()
    a, b = math.log10(lo), math.log10(hi)
    ax.set_ylim(lo, 10 ** (a + (b - a) / (1.0 - 0.085 * rows)))
    ax.legend(frameon=False, loc="upper left", ncol=ncol, fontsize=6.5,
              columnspacing=1.0, handlelength=1.8)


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
    legend_above_data(ax, 3)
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
    legend_above_data(ax, 4)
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
    legend_above_data(ax, 2)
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
    legend_above_data(ax, 3)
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


LATENCY_MS = 50
SCENARIOS = {
    "compute": (None, None, None, None),
    "latency200": (200, None, "root", None),
    "latency": (LATENCY_MS, None, "root", None),
    "bw100_tree": (LATENCY_MS, 100, "tree", None),
    "bw100_root": (LATENCY_MS, 100, "root", None),
    "bw1000_tree": (LATENCY_MS, 1000, "tree", None),
    "bw1000_root": (LATENCY_MS, 1000, "root", None),
    "latency_rbc": (LATENCY_MS, None, "tree", "coded"),
    "bw100_tree_rbc": (LATENCY_MS, 100, "tree", "coded"),
    "bw1000_tree_rbc": (LATENCY_MS, 1000, "tree", "coded"),
    "bw100_tree_bracha": (LATENCY_MS, 100, "tree", "bracha"),
}
HASH_BYTES = 32
RBC_EXTRA_ROUNDS = 2


def rbc_echo_bytes(n, size, rbc):
    if rbc == "bracha":
        return (n - 1) * (size + HASH_BYTES)
    f = (n - 1) // 3
    proof = HASH_BYTES * math.ceil(math.log2(n))
    return (n - 1) * (size / (f + 1) + proof + HASH_BYTES)


def network_ms(group, latency, mbit, delivery, rbc=None):
    if latency is None:
        return 0.0
    per_ms = mbit * 1e6 / 8.0 / 1000.0 if mbit else None

    def xfer(nbytes):
        return nbytes / per_ms if per_ms else 0.0

    total = 0.0
    for r in group:
        n, msgs = int(r["n"]), int(r["messages"])
        if msgs == 0:
            continue
        size = int(r["bytes"]) / msgs
        rounds = int(r["rounds"])
        if r["pattern"] == "broadcast":
            total += rounds * latency + xfer((n - 1) * size)
            if rbc:
                instances = msgs / (n - 1)
                total += rounds * RBC_EXTRA_ROUNDS * latency
                total += xfer(instances * rbc_echo_bytes(n, size, rbc))
        elif r["pattern"] == "tree":
            total += rounds * (latency + xfer(2 * size))
        elif r["pattern"] == "delivery":
            if delivery == "root":
                total += latency + xfer((n - 1) * size)
            else:
                total += math.ceil(math.log2(n)) * (latency + xfer(2 * size))
            if rbc:
                total += RBC_EXTRA_ROUNDS * latency + xfer(rbc_echo_bytes(n, size, rbc))
    return total


def scenario_totals(rows, raw):
    compute = {}
    for r in rows:
        compute[(r["protocol"], int(r["n"]))] = sum(
            float(r[c]) for c in ("deal_ms", "verify_ms", "complaint_ms", "keygen_party_ms"))
    groups = {}
    for r in raw:
        groups.setdefault((r["protocol"], int(r["n"])), []).append(r)
    out = {}
    for name, (latency, mbit, delivery, rbc) in SCENARIOS.items():
        per = {}
        for key, c in compute.items():
            per.setdefault(key[0], {})[key[1]] = c + network_ms(
                groups.get(key, []), latency, mbit, delivery, rbc)
        out[name] = per
    return out


def fig09():
    rows = read(path("crossover", "data.csv"))
    raw = read(path("crossover", "raw.csv"))
    if not rows or not raw:
        return
    sc = scenario_totals(rows, raw)
    styles = [("bw100_tree", "-", "full", "50 ms + 100 Mbit/s"),
              ("bw1000_tree", "--", "full", "50 ms + 1 Gbit/s"),
              ("latency", ":", "full", "50 ms, no bandwidth cost"),
              ("bw100_root", "none", "none", "100 Mbit/s, root sends final transcript")]
    fig, axs = plt.subplots(1, 2, figsize=(6.8, 2.6))
    pairs = [("neji", "gurkan"), ("kalai2022", "aggregatable2025")]
    for ax, pair in zip(axs, pairs):
        ns_all = set()
        for p in pair:
            for name, ls, fill, _ in styles:
                if name == "bw100_root" and p not in ("gurkan", "aggregatable2025"):
                    continue
                pts = sorted(sc[name].get(p, {}).items())
                if not pts:
                    continue
                xs, ys = [n for n, _ in pts], [y / 1000.0 for _, y in pts]
                ns_all.update(xs)
                ax.plot(xs, ys, color=COL[p], marker=MK[p], ls=ls, fillstyle=fill,
                        lw=1.6 if ls == "-" else 1.1, markersize=4.5 if ls == "-" else 3.5)
        logx(ax, sorted(ns_all))
        ax.set_yscale("log")
        ax.set_ylabel("total time per participant (s)")
        ax.yaxis.set_major_locator(matplotlib.ticker.LogLocator(subs=(1.0, 2.0, 5.0)))
        ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: "%g" % v))
        ax.yaxis.set_minor_formatter(matplotlib.ticker.NullFormatter())
        ax.set_title("%s vs %s" % pair)
        grid(ax)
    from matplotlib.lines import Line2D
    handles = [Line2D([], [], color=COL[p], marker=MK[p], ls="-", label=p)
               for p in ("neji", "gurkan", "kalai2022", "aggregatable2025")]
    handles += [Line2D([], [], color="#444444", ls=ls, marker="o" if fill == "none" else None,
                       fillstyle=fill, label=lab) for _, ls, fill, lab in styles]
    fig.legend(handles=handles, frameon=False, ncol=4, loc="lower center", fontsize=6.5)
    fig.tight_layout(rect=(0, 0.17, 1, 1))
    save(fig, "fig09_crossover")
    res = {}
    for name, per in sc.items():
        res[name] = {p: {str(n): round(t, 1) for n, t in sorted(v.items())}
                     for p, v in per.items()}
        for a, b in pairs:
            res["n_star_%s_%s_%s" % (name, a, b)] = crossover_n(per.get(a, {}), per.get(b, {}))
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
    rows = read(path("data", "complaints_k31_median.csv"))
    if not rows:
        print("skip   table2 (no data/complaints_k31_median.csv)")
        return
    k = 31

    def find(protocol, z=""):
        for r in rows:
            if r["protocol"] == protocol and r["z_count"] == z:
                return r
        return None

    def cells(r):
        return [r["complaints"], r["qagg_count"], r["complaint_ms_median"],
                r["reconstructed_ok"]]

    order = [("aggregatable2025 (all z)", "aggregatable2025", str(k)),
             ("aggregatable2025 (mixed)", "aggregatable2025", str(k - k // 2)),
             ("aggregatable2025 (all four)", "aggregatable2025", "0"),
             ("gurkan", "gurkan", ""), ("btsof", "btsof", ""),
             ("kalai2022", "kalai2022", ""), ("neji", "neji", "")]
    out = [[label] + cells(find(p, z)) for label, p, z in order if find(p, z)]
    with open(os.path.join(TAB, "table2_complaints_n64.csv"), "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["series", "complaints filed", "|Qagg|", "complaint time (ms, median of 5)",
                    "key reconstructed"])
        w.writerows(out)
    NUMBERS["table2"] = {"k": k, "rows": out}
    zrows = []
    for r in sorted((r for r in rows if r["protocol"] == "aggregatable2025"),
                    key=lambda r: int(r["z_count"])):
        pct = round(int(r["z_count"]) / k * 4) * 25
        zrows.append(["%d%%" % pct, r["qagg_count"], r["complaints"],
                      r["complaint_ms_median"], r["reconstructed_ok"]])
    with open(os.path.join(TAB, "table3_z_fraction_n64.csv"), "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["faults in z part", "|Qagg|", "complaints filed",
                    "complaint time (ms, median of 5)", "key reconstructed"])
        w.writerows(zrows)
    NUMBERS["z_fraction"] = zrows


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
    with open(os.path.join(TAB, "table4_summary_n64.csv"), "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["protocol", "keys", "verify (ms)", "bytes", "messages",
                    "fault handling"])
        w.writerows(out)
    NUMBERS["table3"] = out


if __name__ == "__main__":
    for step in (fig01, fig02, fig03, fig04, fig05, fig06, fig07, fig08, fig09, fig10,
                 table1, table2, table3):
        step()

    with open(os.path.join(HERE, "numbers.json"), "w") as f:
        json.dump(NUMBERS, f, indent=1, sort_keys=True)
    print("wrote %s" % os.path.join(HERE, "numbers.json"))
