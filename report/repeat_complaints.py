#!/usr/bin/env python3
import argparse
import csv
import os
import statistics
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import campaign as c

K = c.Z_FRACTION_K
OUT_DIR = os.path.join(c.HERE, "data", "repeats")
MEDIAN = os.path.join(c.HERE, "data", "complaints_k%d_median.csv" % K)


def runs():
    out = [(p, spec) for p, spec in c.malicious_runs()
           if len(c.spec_entries(spec)) == K]
    out += c.z_fraction_runs()
    return c.dedupe(out)


def round_path(i):
    return os.path.join(OUT_DIR, "round%d.csv" % i)


def label(protocol, spec):
    if protocol != "aggregatable2025":
        return protocol, ""
    z = len([1 for _, layer in c.spec_entries(spec) if layer == "z"])
    return protocol, "%d" % z


def measure(args):
    binary = c.bench_binary("bls")
    os.makedirs(OUT_DIR, exist_ok=True)
    for i in range(1, args.rounds + 1):
        out = round_path(i)
        done = c.done_keys(out)
        for protocol, spec in runs():
            if c.run_key(protocol, c.MALICIOUS_N, spec, 0) in done:
                continue
            c.log_machine(out, c.check_machine(args))
            cmd = c.build_command(binary, args.cpu, protocol, c.MALICIOUS_N, spec, 0, out)
            start = time.monotonic()
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
            print("round %d %s %s done in %.1f s" % (i, *label(protocol, spec),
                                                     time.monotonic() - start), flush=True)


def summarize(rounds):
    by_key = {}
    for i in range(1, rounds + 1):
        for key, group in c.group_runs(c.read_rows(round_path(i))).items():
            by_key.setdefault(key, []).append(group[0])
    rows = []
    for (protocol, _, spec, _), firsts in by_key.items():
        times = sorted(float(r["complaint_ms"]) for r in firsts)
        first = firsts[0]
        name, z_count = label(protocol, spec)
        rows.append({
            "protocol": name,
            "z_count": z_count,
            "complaints": first["complaints"],
            "qagg_count": c.faulty_count(first),
            "complaint_ms_median": "%.1f" % statistics.median(times),
            "complaint_ms_min": "%.1f" % times[0],
            "complaint_ms_max": "%.1f" % times[-1],
            "runs": len(times),
            "reconstructed_ok": all(r["reconstructed_ok"] == "true" for r in firsts),
        })
    rows.sort(key=lambda r: (r["protocol"], int(r["z_count"] or 0)))
    return rows


def write(rows):
    with open(MEDIAN, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()), lineterminator="\n")
        w.writeheader()
        for r in rows:
            r = dict(r, reconstructed_ok=str(r["reconstructed_ok"]).lower())
            w.writerow(r)
    print("wrote %s (%d rows)" % (MEDIAN, len(rows)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--cpu", type=int, default=0)
    ap.add_argument("--allow-battery", action="store_true")
    ap.add_argument("--summarize-only", action="store_true")
    args = ap.parse_args()
    if not args.summarize_only:
        measure(args)
    write(summarize(args.rounds))


if __name__ == "__main__":
    main()
