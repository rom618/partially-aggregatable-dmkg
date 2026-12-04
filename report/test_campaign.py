import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


campaign = load("campaign", "campaign.py")
crossover = load("plot_crossover", os.path.join("crossover", "plot_crossover.py"))


def row(protocol, n, pattern, spec="none", latency="0", faulty="", **kw):
    base = {
        "protocol": protocol, "n": str(n), "malicious_spec": spec,
        "latency_ms": latency, "deal_ms": "1.0000", "verify_ms": "2.0000",
        "complaint_ms": "3.0000", "keygen_party_ms": "4.0000",
        "keygen_committee_ms": "", "pattern": pattern, "wall_ms": "10.0000",
        "messages": "7", "bytes": "100", "faulty": faulty, "complaints": "0",
        "qual": str(n), "reconstructed_ok": "true",
    }
    base.update(kw)
    return base


class MaliciousRuns(unittest.TestCase):
    def test_mixed_series_splits_ids(self):
        runs = campaign.malicious_runs()
        mixed = [s for p, s in runs if p == "aggregatable2025" and "z" in s and "xy" in s]
        self.assertIn("1:z,2:z,3:z,4:z,5:xy,6:xy,7:xy,8:xy", mixed)
        k31 = [s for s in mixed if s.count(":") == 31][0]
        self.assertEqual(k31.count(":z"), 16)
        self.assertEqual(k31.count(":xy"), 15)

    def test_k0_runs_once_per_protocol(self):
        none_runs = [r for r in campaign.malicious_runs() if r[1] == "none"]
        self.assertEqual(len(none_runs), 5)

    def test_gurkan_uses_z_only(self):
        for p, s in campaign.malicious_runs():
            if p == "gurkan":
                self.assertNotIn(":xy", s)

    def test_z_fraction_counts(self):
        counts = [s.count(":z") for _, s in campaign.z_fraction_runs()]
        self.assertEqual(counts, [0, 8, 16, 23, 31])

    def test_crossover_runs_sorted_by_n(self):
        ns = [n for _, n in campaign.crossover_runs()]
        self.assertEqual(ns, sorted(ns))


class Tidy(unittest.TestCase):
    def test_sweep_n_sums_pattern_rows(self):
        rows = [row("aggregatable2025", 8, "tree"),
                row("aggregatable2025", 8, "delivery"),
                row("aggregatable2025", 8, "broadcast")]
        out = campaign.tidy_sweep_n(rows)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["total_bytes"], 300)
        self.assertEqual(out[0]["total_messages"], 21)
        self.assertEqual(out[0]["keygen_party_ms"], "4.0000")

    def test_layer_split_z_is_tree_plus_delivery(self):
        rows = [row("aggregatable2025", 8, "tree", bytes="10", messages="7"),
                row("aggregatable2025", 8, "delivery", bytes="20", messages="7"),
                row("aggregatable2025", 8, "broadcast", bytes="500", messages="56"),
                row("gurkan", 8, "tree")]
        out = campaign.tidy_layer_split(rows)
        self.assertEqual(out, [{"n": "8", "z_bytes": 30, "xy_bytes": 500,
                                "z_messages": 14, "xy_messages": 56}])

    def test_malicious_series_and_k0_fanout(self):
        rows = [row("aggregatable2025", 64, "tree"),
                row("aggregatable2025", 64, "broadcast"),
                row("aggregatable2025", 64, "tree", spec="1:z,2:xy", faulty="1"),
                row("gurkan", 64, "tree", spec="1:z", faulty="1")]
        out = campaign.tidy_malicious(rows)
        names = sorted((r["series"], r["num_malicious"]) for r in out)
        self.assertEqual(names, [
            ("aggregatable2025_mixed", 0), ("aggregatable2025_mixed", 2),
            ("aggregatable2025_xy", 0), ("aggregatable2025_z", 0),
            ("gurkan", 1)])
        gurkan = [r for r in out if r["series"] == "gurkan"][0]
        self.assertEqual(gurkan["faulty_count"], 1)

    def test_z_fraction(self):
        spec = ",".join("%d:%s" % (i, "z" if i <= 8 else "xy") for i in range(1, 32))
        rows = [row("aggregatable2025", 64, "tree", spec=spec,
                    faulty=" ".join(str(i) for i in range(1, 9)))]
        out = campaign.tidy_z_fraction(rows)
        self.assertEqual(out[0]["z_fraction"], 0.25)
        self.assertEqual(out[0]["qagg_count"], 8)

    def test_crossover_total_sums_phases_and_network(self):
        rows = [row("neji", 64, "broadcast", latency="200", wall_ms="5.0000")]
        out = campaign.tidy_crossover(rows)
        self.assertEqual(out[0]["network_ms"], "5.0000")
        self.assertEqual(out[0]["total_ms"], "15.0000")


class CrossoverMath(unittest.TestCase):
    def test_interpolates_in_log_log(self):
        a = [(64, 10.0), (128, 40.0)]
        b = [(64, 20.0), (128, 20.0)]
        n_star = crossover.crossover(a, b)
        self.assertAlmostEqual(n_star, 64 * 2 ** 0.5, places=6)

    def test_no_crossover(self):
        a = [(64, 1.0), (128, 2.0)]
        b = [(64, 3.0), (128, 5.0)]
        self.assertIsNone(crossover.crossover(a, b))
        self.assertIn("no crossover in [64, 128]",
                      crossover.describe(("a", "b"), a, b))


if __name__ == "__main__":
    unittest.main()
