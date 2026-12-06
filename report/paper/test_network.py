import math
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import make_paper as mp


def row(pattern, n, messages, nbytes, rounds):
    return {"pattern": pattern, "n": str(n), "messages": str(messages),
            "bytes": str(nbytes), "rounds": str(rounds)}


class NetworkModel(unittest.TestCase):
    def test_compute_only_has_no_network_cost(self):
        g = [row("broadcast", 4, 12, 1200, 1)]
        self.assertEqual(mp.network_ms(g, None, None, None), 0.0)

    def test_plain_broadcast_is_one_latency_plus_sending_n_minus_1_copies(self):
        g = [row("broadcast", 4, 12, 12000, 1)]
        got = mp.network_ms(g, 50, 8, "tree")
        self.assertAlmostEqual(got, 50 + 3 * 1000 / 1000.0)

    def test_reliable_broadcast_adds_two_rounds_per_broadcast_round(self):
        g = [row("broadcast", 4, 12, 1200, 2)]
        plain = mp.network_ms(g, 50, None, "tree")
        coded = mp.network_ms(g, 50, None, "tree", "coded")
        self.assertAlmostEqual(coded - plain, 2 * 2 * 50)

    def test_coded_echo_sends_a_fragment_not_the_whole_message(self):
        n, size = 64, 100000
        f = (n - 1) // 3
        proof = 32 * math.ceil(math.log2(n))
        self.assertAlmostEqual(mp.rbc_echo_bytes(n, size, "coded"),
                               (n - 1) * (size / (f + 1) + proof + 32))
        self.assertAlmostEqual(mp.rbc_echo_bytes(n, size, "bracha"),
                               (n - 1) * (size + 32))
        self.assertLess(mp.rbc_echo_bytes(n, size, "coded"),
                        mp.rbc_echo_bytes(n, size, "bracha") / 10)

    def test_reliable_broadcast_echo_is_charged_once_per_dealer(self):
        n, size = 4, 1000
        g = [row("broadcast", n, n * (n - 1), n * (n - 1) * size, 1)]
        plain = mp.network_ms(g, 1, 8, "tree")
        bracha = mp.network_ms(g, 1, 8, "tree", "bracha")
        echo = n * mp.rbc_echo_bytes(n, size, "bracha")
        self.assertAlmostEqual(bracha - plain, 2 + echo / 1000.0)

    def test_aggregated_delivery_pays_one_reliable_broadcast(self):
        n, size = 8, 1000
        g = [row("delivery", n, n - 1, (n - 1) * size, 1)]
        plain = mp.network_ms(g, 10, 8, "tree")
        coded = mp.network_ms(g, 10, 8, "tree", "coded")
        self.assertAlmostEqual(coded - plain,
                               20 + mp.rbc_echo_bytes(n, size, "coded") / 1000.0)


if __name__ == "__main__":
    unittest.main()
