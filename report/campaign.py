#!/usr/bin/env python3
import argparse
import csv
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

PROTOCOLS = ["neji", "gurkan", "btsof", "kalai2022", "aggregatable2025"]
HONEST_NS = [8, 16, 32, 64]
MALICIOUS_N = 64
MALICIOUS_KS = [0, 2, 8, 16, 31]
Z_FRACTION_COUNTS = [0, 8, 16, 23, 31]
Z_FRACTION_K = 31
CROSSOVER_LATENCY = 200
CROSSOVER_NS = {
    "neji": [64, 96, 128, 192, 256],
    "gurkan": [64, 96, 128, 192, 256],
    "kalai2022": [64, 128, 192, 256],
    "aggregatable2025": [64, 128, 192, 256],
}
LATENCY_N = 32
LATENCY_SWEEP = [0, 50, 100, 200]
SEED = 7
SAMPLES = 3
REQUIRED_COLUMN = "keygen_party_ms"

FEATURES = {
    "jubjub": "network",
    "bls": "network pf-bls",
}


def paths(report_dir):
    return {
        "honest_jubjub": os.path.join(report_dir, "bench_sweep.csv"),
        "honest_bls": os.path.join(report_dir, "bls", "bench_sweep_bls.csv"),
        "raw_malicious": os.path.join(report_dir, "data", "raw_malicious_n64.csv"),
        "raw_z_fraction": os.path.join(report_dir, "data", "raw_z_fraction.csv"),
        "raw_crossover": os.path.join(report_dir, "crossover", "raw.csv"),
        "sweep_n": os.path.join(report_dir, "data", "sweep_n.csv"),
        "layer_split": os.path.join(report_dir, "data", "agg_layer_split.csv"),
        "sweep_malicious": os.path.join(report_dir, "data", "sweep_malicious_n64.csv"),
        "z_fraction": os.path.join(report_dir, "data", "z_fraction_sweep.csv"),
        "crossover": os.path.join(report_dir, "crossover", "data.csv"),
        "raw_latency": os.path.join(report_dir, "data", "raw_latency_n32.csv"),
        "latency": os.path.join(report_dir, "data", "latency_n32.csv"),
    }


def bench_binary(flavor):
    return os.path.join(ROOT, "target", flavor, "release", "dmkg_bench")


def spec_string(entries):
    return ",".join("%d:%s" % (i, layer) for i, layer in entries)


def malicious_runs():
    runs = []
    for k in MALICIOUS_KS:
        if k == 0:
            for p in PROTOCOLS:
                runs.append((p, "none"))
            continue
        ids = range(1, k + 1)
        runs.append(("neji", spec_string((i, "xy") for i in ids)))
        runs.append(("btsof", spec_string((i, "xy") for i in ids)))
        runs.append(("kalai2022", spec_string((i, "xy") for i in ids)))
        runs.append(("gurkan", spec_string((i, "z") for i in ids)))
        runs.append(("aggregatable2025", spec_string((i, "xy") for i in ids)))
        runs.append(("aggregatable2025", spec_string((i, "z") for i in ids)))
        z_count = k - k // 2
        mixed = [(i, "z") for i in range(1, z_count + 1)]
        mixed += [(i, "xy") for i in range(z_count + 1, k + 1)]
        runs.append(("aggregatable2025", spec_string(mixed)))
    return dedupe(runs)


def z_fraction_runs():
    runs = []
    for z_count in Z_FRACTION_COUNTS:
        entries = [(i, "z" if i <= z_count else "xy")
                   for i in range(1, Z_FRACTION_K + 1)]
        runs.append(("aggregatable2025", spec_string(entries)))
    return runs


def crossover_runs(ns_override=None):
    runs = []
    for p in PROTOCOLS:
        ns = ns_override if ns_override else CROSSOVER_NS.get(p, [])
        for n in ns:
            runs.append((p, n))
    runs.sort(key=lambda r: (r[1], PROTOCOLS.index(r[0])))
    return runs


def dedupe(runs):
    seen = set()
    out = []
    for r in runs:
        if r not in seen:
            seen.add(r)
            out.append(r)
    return out


def run_key(protocol, n, spec, latency):
    return (protocol, str(n), spec, str(latency))


def row_key(row):
    return (row["protocol"], row["n"], row["malicious_spec"], row["latency_ms"])


def read_rows(path):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return []
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def check_raw_file(path):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return
    with open(path, newline="") as f:
        header = next(csv.reader(f))
    if REQUIRED_COLUMN not in header:
        sys.exit("error: %s has the old CSV header (no %s); move it aside first"
                 % (path, REQUIRED_COLUMN))


def done_keys(path):
    return {row_key(r) for r in read_rows(path)}


def build_command(binary, cpu, protocol, n, spec, latency, out):
    cmd = [binary, "--protocol", protocol, "--n", str(n),
           "--threshold", str(n // 2), "--malicious", spec,
           "--latency-ms", str(latency), "--seed", str(SEED),
           "--samples", str(SAMPLES), "--out", out]
    if shutil.which("taskset"):
        cmd = ["taskset", "-c", str(cpu)] + cmd
    return cmd


def read_text(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ""


def machine_state(cpu):
    supplies = "/sys/class/power_supply"
    on_ac = None
    if os.path.isdir(supplies):
        for name in sorted(os.listdir(supplies)):
            base = os.path.join(supplies, name)
            if read_text(os.path.join(base, "type")) == "Mains":
                on_ac = (on_ac or False) or read_text(os.path.join(base, "online")) == "1"
    cpufreq = "/sys/devices/system/cpu/cpu%d/cpufreq" % cpu
    return {
        "on_ac": on_ac,
        "profile": read_text("/sys/firmware/acpi/platform_profile"),
        "governor": read_text(os.path.join(cpufreq, "scaling_governor")),
        "max_khz": read_text(os.path.join(cpufreq, "scaling_max_freq")),
    }


def check_machine(args):
    state = machine_state(args.cpu)
    if state["on_ac"] is False and not args.allow_battery:
        sys.exit("refusing to benchmark on battery (pass --allow-battery to override): %s" % state)
    return state


def log_machine(out, state):
    with open(out + ".machine", "a") as f:
        f.write("%s %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S"), state))


def run_bench(binary, cpu, out, runs, latency, args=None):
    os.makedirs(os.path.dirname(out), exist_ok=True)
    check_raw_file(out)
    done = done_keys(out)
    for protocol, n, spec in runs:
        if run_key(protocol, n, spec, latency) in done:
            print("skip   %s n=%s %s latency=%s" % (protocol, n, spec[:40], latency))
            continue
        if args is not None:
            log_machine(out, check_machine(args))
        cmd = build_command(binary, cpu, protocol, n, spec, latency, out)
        print(" ".join(cmd), flush=True)
        start = time.monotonic()
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
        print("  done in %.1f s" % (time.monotonic() - start), flush=True)


def step_build(args):
    for flavor, features in FEATURES.items():
        cmd = ["cargo", "build", "--release", "--features", features,
               "--bin", "dmkg_bench", "--target-dir",
               os.path.join("target", flavor)]
        print(" ".join(cmd), flush=True)
        subprocess.run(cmd, check=True, cwd=ROOT)


def step_honest(args):
    p = paths(args.report_dir)
    ns = args.ns or HONEST_NS
    runs = [(proto, n, "none") for n in ns for proto in PROTOCOLS]
    run_bench(bench_binary("jubjub"), args.cpu, p["honest_jubjub"], runs, 0, args)
    run_bench(bench_binary("bls"), args.cpu, p["honest_bls"], runs, 0, args)


def step_malicious(args):
    p = paths(args.report_dir)
    binary = bench_binary("bls")
    runs = [(proto, MALICIOUS_N, spec) for proto, spec in malicious_runs()]
    run_bench(binary, args.cpu, p["raw_malicious"], runs, 0, args)
    runs = [(proto, MALICIOUS_N, spec) for proto, spec in z_fraction_runs()]
    run_bench(binary, args.cpu, p["raw_z_fraction"], runs, 0, args)


def step_crossover(args):
    p = paths(args.report_dir)
    runs = [(proto, n, "none") for proto, n in crossover_runs(args.ns)]
    run_bench(bench_binary("bls"), args.cpu, p["raw_crossover"], runs,
              CROSSOVER_LATENCY, args)


def step_latency(args):
    p = paths(args.report_dir)
    runs = [("neji", LATENCY_N, "none"), ("gurkan", LATENCY_N, "none")]
    for latency in LATENCY_SWEEP:
        run_bench(bench_binary("bls"), args.cpu, p["raw_latency"], runs,
                  latency, args)


def group_runs(rows):
    groups = {}
    for r in rows:
        groups.setdefault(row_key(r), []).append(r)
    return groups


def pattern_rows(group, patterns):
    return [r for r in group if r["pattern"] in patterns]


def tidy_sweep_n(rows):
    out = []
    for (protocol, n, _, _), group in group_runs(rows).items():
        first = group[0]
        out.append({
            "protocol": protocol,
            "n": n,
            "deal_ms": first["deal_ms"],
            "verify_ms": first["verify_ms"],
            "complaint_ms": first["complaint_ms"],
            "keygen_party_ms": first["keygen_party_ms"],
            "total_bytes": sum(int(r["bytes"]) for r in group),
            "total_messages": sum(int(r["messages"]) for r in group),
        })
    out.sort(key=lambda r: (r["protocol"], int(r["n"])))
    return out


def tidy_layer_split(rows):
    out = []
    for (protocol, n, _, _), group in group_runs(rows).items():
        if protocol != "aggregatable2025":
            continue
        z = pattern_rows(group, ("tree", "delivery"))
        xy = pattern_rows(group, ("broadcast",))
        out.append({
            "n": n,
            "z_bytes": sum(int(r["bytes"]) for r in z),
            "xy_bytes": sum(int(r["bytes"]) for r in xy),
            "z_messages": sum(int(r["messages"]) for r in z),
            "xy_messages": sum(int(r["messages"]) for r in xy),
        })
    out.sort(key=lambda r: int(r["n"]))
    return out


def spec_entries(spec):
    if spec == "none" or not spec:
        return []
    return [e.split(":") for e in spec.split(",")]


def series_names(protocol, spec):
    if protocol != "aggregatable2025":
        return [protocol]
    layers = {layer for _, layer in spec_entries(spec)}
    if not layers:
        return ["aggregatable2025_xy", "aggregatable2025_z",
                "aggregatable2025_mixed"]
    if layers == {"xy"}:
        return ["aggregatable2025_xy"]
    if layers == {"z"}:
        return ["aggregatable2025_z"]
    return ["aggregatable2025_mixed"]


def faulty_count(row):
    return len([x for x in row["faulty"].split() if x])


def tidy_malicious(rows):
    out = []
    for (protocol, _, spec, _), group in group_runs(rows).items():
        first = group[0]
        for name in series_names(protocol, spec):
            out.append({
                "series": name,
                "num_malicious": len(spec_entries(spec)),
                "complaint_ms": first["complaint_ms"],
                "keygen_party_ms": first["keygen_party_ms"],
                "verify_ms": first["verify_ms"],
                "deal_ms": first["deal_ms"],
                "faulty_count": faulty_count(first),
                "complaints": first["complaints"],
                "qual": first["qual"],
                "reconstructed_ok": first["reconstructed_ok"],
            })
    order = ["neji", "gurkan", "btsof", "kalai2022", "aggregatable2025_xy",
             "aggregatable2025_z", "aggregatable2025_mixed"]
    out.sort(key=lambda r: (order.index(r["series"]), r["num_malicious"]))
    return out


def tidy_z_fraction(rows):
    out = []
    for (_, _, spec, _), group in group_runs(rows).items():
        first = group[0]
        entries = spec_entries(spec)
        z_count = len([1 for _, layer in entries if layer == "z"])
        fraction = round(z_count / Z_FRACTION_K * 4) / 4
        out.append({
            "z_fraction": fraction,
            "complaint_ms": first["complaint_ms"],
            "complaints_filed": first["complaints"],
            "qagg_count": faulty_count(first),
            "reconstructed_ok": first["reconstructed_ok"],
        })
    out.sort(key=lambda r: r["z_fraction"])
    return out


def tidy_crossover(rows):
    out = []
    for (protocol, n, _, _), group in group_runs(rows).items():
        first = group[0]
        network = sum(float(r["wall_ms"]) for r in group)
        parts = [float(first[c]) for c in
                 ("deal_ms", "verify_ms", "complaint_ms", "keygen_party_ms")]
        out.append({
            "protocol": protocol,
            "n": n,
            "deal_ms": first["deal_ms"],
            "verify_ms": first["verify_ms"],
            "complaint_ms": first["complaint_ms"],
            "keygen_party_ms": first["keygen_party_ms"],
            "network_ms": "%.4f" % network,
            "total_ms": "%.4f" % (sum(parts) + network),
        })
    out.sort(key=lambda r: (int(r["n"]), PROTOCOLS.index(r["protocol"])))
    return out


def tidy_latency(rows):
    by_latency = {}
    for r in rows:
        d = by_latency.setdefault(int(r["latency_ms"]), {
            "broadcast_wall_ms": 0.0, "broadcast_rounds": 0,
            "tree_wall_ms": 0.0, "tree_rounds": 0})
        if r["protocol"] == "neji" and r["pattern"] == "broadcast":
            d["broadcast_wall_ms"] += float(r["wall_ms"])
            d["broadcast_rounds"] += int(r["rounds"])
        if r["protocol"] == "gurkan" and r["pattern"] in ("tree", "delivery"):
            d["tree_wall_ms"] += float(r["wall_ms"])
            d["tree_rounds"] += int(r["rounds"])
    out = []
    for latency in sorted(by_latency):
        d = by_latency[latency]
        out.append({"latency_ms": latency,
                    "broadcast_wall_ms": "%.1f" % d["broadcast_wall_ms"],
                    "broadcast_rounds": d["broadcast_rounds"],
                    "tree_wall_ms": "%.1f" % d["tree_wall_ms"],
                    "tree_rounds": d["tree_rounds"]})
    return out


def write_rows(path, rows, columns):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=columns, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    print("wrote %s (%d rows)" % (path, len(rows)))


TIDY_JOBS = [
    ("honest_jubjub", "sweep_n", tidy_sweep_n,
     ["protocol", "n", "deal_ms", "verify_ms", "complaint_ms",
      "keygen_party_ms", "total_bytes", "total_messages"]),
    ("honest_jubjub", "layer_split", tidy_layer_split,
     ["n", "z_bytes", "xy_bytes", "z_messages", "xy_messages"]),
    ("raw_malicious", "sweep_malicious", tidy_malicious,
     ["series", "num_malicious", "complaint_ms", "keygen_party_ms",
      "verify_ms", "deal_ms", "faulty_count", "complaints", "qual",
      "reconstructed_ok"]),
    ("raw_z_fraction", "z_fraction", tidy_z_fraction,
     ["z_fraction", "complaint_ms", "complaints_filed", "qagg_count",
      "reconstructed_ok"]),
    ("raw_crossover", "crossover", tidy_crossover,
     ["protocol", "n", "deal_ms", "verify_ms", "complaint_ms",
      "keygen_party_ms", "network_ms", "total_ms"]),
    ("raw_latency", "latency", tidy_latency,
     ["latency_ms", "broadcast_wall_ms", "broadcast_rounds", "tree_wall_ms",
      "tree_rounds"]),
]


def step_tidy(args):
    p = paths(args.report_dir)
    for raw_key, out_key, fn, columns in TIDY_JOBS:
        rows = read_rows(p[raw_key])
        if not rows:
            print("skip   %s (no raw rows in %s)" % (out_key, p[raw_key]))
            continue
        write_rows(p[out_key], fn(rows), columns)


def run_script(path):
    cmd = [sys.executable, path]
    print(" ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, cwd=ROOT)


def step_plot(args):
    p = paths(args.report_dir)
    run_script(os.path.join(HERE, "bls", "plot_bls.py"))
    run_script(os.path.join(HERE, "plot_graphs.py"))
    if os.path.exists(p["crossover"]):
        run_script(os.path.join(HERE, "crossover", "plot_crossover.py"))
    else:
        print("skip   plot_crossover (no %s)" % p["crossover"])
    run_script(os.path.join(HERE, "paper", "make_paper.py"))


def step_all(args):
    for step in (step_build, step_honest, step_malicious, step_latency,
                 step_tidy, step_plot, step_crossover, step_tidy, step_plot):
        step(args)


STEPS = {
    "build": step_build,
    "honest": step_honest,
    "malicious": step_malicious,
    "latency": step_latency,
    "crossover": step_crossover,
    "tidy": step_tidy,
    "plot": step_plot,
    "all": step_all,
}


def main(argv=None):
    parser = argparse.ArgumentParser(description="DMKG benchmark campaign")
    parser.add_argument("step", choices=sorted(STEPS))
    parser.add_argument("--cpu", type=int, default=0)
    parser.add_argument("--ns", type=lambda s: [int(x) for x in s.split(",")],
                        default=None)
    parser.add_argument("--report-dir", default=HERE)
    parser.add_argument("--allow-battery", action="store_true")
    args = parser.parse_args(argv)
    STEPS[args.step](args)


if __name__ == "__main__":
    main()
