# DKG / DMKG benchmark report

Comparison figures for the five protocols, in two groups:

- **single-secret:** `neji`, `gurkan`
- **multi-secret:** `btsof`, `kalai2022`, `aggregatable2025`

Single-secret and multi-secret protocols are never drawn on the same axes, except
the sanctioned cross-cardinality figures (A3 same-curve, A4 premium).

Natural curves: `neji`, `btsof`, `kalai2022` on **Jubjub** (~252-bit, no pairing);
`gurkan`, `aggregatable2025` on **BLS12-381 G1** (~381-bit pairing curve). Speed
comparisons hold the curve constant (all-BLS data under `bls/`); as-designed cost
uses each protocol's natural curve.

## Regenerate

One driver regenerates every CSV and figure the paper uses (stdlib plus matplotlib):

```bash
python3 report/campaign.py all        # build, honest, malicious, latency, tidy, plot, crossover, tidy, plot
```

Each step can run alone and is resumable: a raw CSV row already present for a
(protocol, n, malicious_spec, latency) key is skipped, so a killed run continues.
Every bench call is pinned with `taskset -c <cpu>` (default core 0, `--cpu N`) and runs
one at a time; seed 7, 3 samples, t = n/2.

| Step | What it does | Writes |
|---|---|---|
| `build` | release builds into `target/jubjub` (default curves) and `target/bls` (`pf-bls`) | binaries |
| `honest` | n in 8,16,32,64, all five protocols, latency 0 (`--ns` overrides) | `bench_sweep.csv` (Jubjub build), `bls/bench_sweep_bls.csv` (BLS build) |
| `malicious` | BLS build, n=64, k in 0,2,8,16,31 per series, plus the z-fraction sweep | `data/raw_malicious_n64.csv`, `data/raw_z_fraction.csv` |
| `latency` | BLS build, n=32: neji (broadcast) and gurkan (tree + delivery) at 0, 50, 100, 200 ms per hop (paper Table 1) | `data/raw_latency_n32.csv` |
| `crossover` | BLS build, latency 200 ms: neji and gurkan at n in 64,96,128,192,256; kalai2022 and aggregatable2025 at 64,128,192,256 | `crossover/raw.csv` |
| `tidy` | derives the tidy CSVs the plot scripts read from the raw files | `data/sweep_n.csv`, `data/agg_layer_split.csv`, `data/sweep_malicious_n64.csv`, `data/z_fraction_sweep.csv`, `crossover/data.csv`, `data/latency_n32.csv` |
| `plot` | runs `bls/plot_bls.py`, `plot_graphs.py`, `crossover/plot_crossover.py`, `paper/make_paper.py` | PNG and EPS figures; `paper/figures/fig01..fig10` (paper numbering, titled, 300 dpi), `paper/tables/table1..3.csv`, `paper/numbers.json` (every value the paper text quotes) |

Figure 9 network model (`make_paper.py`, from `crossover/raw.csv` sizes, no rerun needed): per participant, total = deal + verify + complaint + keygen + network. A broadcast round costs L + (n-1) x message / B (each node sends and receives n-1 transcripts); a tree round costs L + 2 x aggregate / B; the final delivery is either the root sending to n-1 nodes (L + (n-1) x transcript / B, as simulated) or a spread back down the tree (ceil(log2 n) rounds of L + 2 x transcript / B). Only the measured compute, rounds and byte counts are used, so the latency the crossover step simulates (200 ms) does not constrain L. Scenarios: compute only; L = 200 ms and L = 50 ms without bandwidth cost; L = 50 ms with B = 100 Mbit/s (the paper's main setting) or 1 Gbit/s, for both delivery variants; `numbers.json` holds every total and the crossover n* per pair and scenario.

A raw file written before keygen was split (old `keygen_ms` header) is refused: move it
aside and rerun. `python3 -m unittest report/test_campaign.py` checks the tidy logic.

Every figure is saved twice, `<name>.png` and `<name>.eps` (same basename). EPS has no
transparency, so only grid lines use alpha. The scripts are ASCII-only,
`axes.unicode_minus=False`, log-log for anything vs n, n on a log2 axis, one fixed color
per protocol across every figure.

### What is measured

- **Machine state is checked before every run**: `campaign.py` refuses to benchmark on
  battery (`--allow-battery` overrides) and appends the power state, platform profile and
  governor to `<raw csv>.machine`. Run plugged in, with the `performance` profile, on an
  otherwise idle machine; runs on battery were measured about 1.5 times slower.
- **verify is the mean over five receivers** spread over the index range (0, n/4, n/2,
  3n/4, n-1; fewer when n is small), each timed best-of-`samples` with its own key, node and
  evaluation point j = r + 1. The cost of a Feldman or Pedersen check grows with the
  receiver's evaluation point (at j = 1 every power is 1 and the checks are degenerate), so
  timing only receiver 0 understates it.
- **keygen is per party** for all five protocols (`keygen_party_ms`): the work party 0 does
  once QUAL is fixed, reusing the shares it already decrypted during verify (own key share
  plus the public key). For gurkan this is reading the accumulated share and the aggregated
  commitment, so it is close to 0. The old whole-committee measurement is
  `keygen_committee_ms`, only timed with `--committee-keygen yes` (O(n^2)); it is an empty
  cell otherwise.
- **Delivery round:** gurkan and aggregatable2025 also count the final delivery of the
  aggregated z transcript from the tree root to the other n-1 parties: a `delivery` row
  (n-1 messages, 1 round). Rounds are `ceil(log2 n) + 1` for gurkan and
  `ceil(log2 n) + 1 + 1` for aggregatable2025 (delivery plus the xy broadcast).

## Figures and their exact sources

| Figure | Source CSV | Series drawn |
|---|---|---|
| `graphs/A1_messages_vs_n.png` | `data/sweep_n.csv` | `total_messages` vs n; single panel {neji,gurkan}, multi panel {btsof,kalai2022,aggregatable2025} |
| `graphs/A1_rounds_vs_n.png` | derived (network model) | rounds vs n; broadcast=1, tree=`ceil(log2 n)` plus 1 root delivery (gurkan and the agg2025 z-layer), agg2025 plus 1 for the xy broadcast |
| `bls/graphs/A2_multisecret_comms_bls.png` | `bls/data/sweep_bycurve.csv` (bytes), `data/sweep_n.csv` (messages) | btsof, kalai2022, aggregatable2025 all on BLS12-381 G1 |
| `graphs/A2_multisecret_comms_natural.png` | `data/sweep_n.csv` | same three protocols on their natural curves (labelled) |
| `bls/graphs/A3_same_curve_costs.png` | `bls/data/sweep_bycurve.csv` | all five, deal/verify/keygen vs n, held on BLS12-381 G1 |
| `graphs/A4_premium_pairingfree.png` | `data/sweep_n.csv` | ratios btsof/neji and kalai2022/neji per metric (Jubjub) |
| `graphs/A4_premium_aggregatable.png` | `bls/data/sweep_bycurve.csv` | ratio aggregatable2025/gurkan per metric (BLS) |
| `graphs/B1_layer_split.png` | `data/agg_layer_split.csv` | aggregatable2025 z-layer vs xy-layer, bytes and messages, stacked |
| `graphs/B2_z_fraction.png` | `data/z_fraction_sweep.csv` | complaint_ms, complaints_filed, qagg_count vs z-fraction |
| `bls/graphs/curve_*.png`, `curve_tax.png`, `same_curve_verify.png` | `bls/data/*` | see `bls/README.md` |
| `crossover/fig9_crossover.png` (Figure 9) | `crossover/data.csv` (from `crossover/raw.csv`) | total_ms vs n at 200 ms latency: neji vs gurkan (left), kalai2022 vs aggregatable2025 (right); the script prints the crossover n* per pair. The paper's Figure 9 is `paper/figures/fig09_crossover` (network model above) |
| Table 2 (crossover n*) | `crossover/data.csv` | the n* lines printed by `crossover/plot_crossover.py` (log-log interpolation between the bracketing measured n, or "no crossover in [nmin, nmax]") |

`report/plot_graphs.py` prints this figure -> CSV -> series mapping on every run.

## New benchmark runs added in this rebuild

### B1 - per-layer communication split (`data/agg_layer_split.csv`)

Columns `n,z_bytes,xy_bytes,z_messages,xy_messages`. Derived from the raw
`bench_sweep.csv`: aggregatable2025 already emits one network row per pattern, and
those patterns *are* the layers - `tree` plus the root `delivery` row is the
aggregated SCRAPE z-layer, `broadcast` is the Franklin-Yung Pedersen xy-layer. No new
instrumentation needed; the split is already in the raw sweep and is only reshaped here.

The figure shows the aggregated z-layer is a small, near-fixed slice while the
broadcast xy-layer dominates - which is why aggregatable2025 stays at ~n^3 bytes
despite being *partially* aggregatable.

### B2 - z-fraction sweep (`data/z_fraction_sweep.csv`)

New run. Fixed n=64, t=32, 31 malicious dealers (= t-1). The fraction of those
faults placed in the z-layer is swept 0.0 -> 1.0 (the rest go to the xy-layer):

```bash
./target/release/dmkg_bench --protocol aggregatable2025 --n 64 --threshold 32 \
  --malicious "<k ids>:z,<31-k ids>:xy" --seed 7 --samples 3 --out <csv>
```

`qagg_count` is read as the length of the `faulty` column (the Qagg set the
public z-verification exports). Result: as more corruption lands in the
publicly-verifiable z-layer, complaints filed fall 31 -> 0, Qagg rises 0 -> 31, and
complaint-management time drops from ~1400 ms to ~0, with reconstruction succeeding
throughout. This generalizes the discrete `_z`/`_xy`/`_mixed` malicious series into
a continuous curve: corruption caught free by Qagg costs nothing, corruption in the
non-aggregatable xy-layer pays the full disputation price.

## Data files

Inputs carried over from the prior sweeps (unchanged):
`bench_sweep.csv`, `latency_sweep.csv`, `data/sweep_n.csv`, `data/sweep_latency*.csv`,
`data/sweep_malicious_n{16,64}.csv`, `data/gurkan_verify_breakdown.csv`,
`data/scaling_exponents.csv`, `bls/bench_sweep_bls.csv`, `bls/data/*.csv`.

New in this rebuild: `data/agg_layer_split.csv`, `data/z_fraction_sweep.csv`.
