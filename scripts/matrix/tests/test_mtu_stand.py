import os
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import mtu_stand  # noqa: E402

TUNNEL = 's5core_native_udp_datagrams_total{direction="from_client",path="native"}'


class TCPDelivery(unittest.TestCase):
    def test_require_the_origin_acknowledgement_before_reporting_upload_speed(self):
        for body, code, status, moved in (("100", 200, 0, 100), ("99", 200, 0, 99),
                                           ("invalid", 200, 0, None), ("100", 503, 0, None), ("100", 200, 28, 100)):
            reply = Mock(stdout=f"{body}\n{code} {len(body)} 100 0.1 0.05", returncode=status)
            with patch.object(mtu_stand, "nsx", return_value=reply):
                row = mtu_stand.curl("A", "http://origin/sink", None, 1, 100, upload="file")
            self.assertEqual(row["bytes"], moved)
            self.assertEqual(row["sent_bytes"], 100)
            self.assertEqual(row["complete"], moved == 100 and not status)
            self.assertEqual(row["mb_per_s"] is not None, row["complete"])


def result(size, mode, up, down, n=200, kernel=None):
    return dict(size=size, mode=mode, sent=n, up=up, asked=n, down=down, kernel=kernel or {},
                metrics={TUNNEL: n} if mode == "tunnel" else None)


def cell(results):
    return dict(cell=dict(family=4, mtu=1400, ptb="filter", sizes="1300:1312:4", n=200, native_limit=1364),
                results=results, client_closed=[{}])


class UDPSummary(unittest.TestCase):
    def test_sizes_and_budget_count(self):
        sizes = "1001,1300,1364,1400"
        self.assertEqual(mtu_stand.udp_sizes(sizes, 1400), (sizes, 4))
        self.assertEqual(mtu_stand.udp_sizes("auto", 1280), ("1100:1452:4", 89))
        for bad in ("1200,1200", "1200:1400:0", "100,65536"):
            with self.assertRaises(ValueError):
                mtu_stand.udp_sizes(bad, 1400)

    def test_smoke_distinguishes_accounted_drops_from_complete_delivery(self):
        doc = cell([result(1400, "tunnel", 192, 200), result(1400, "direct", 200, 200)])
        doc["warmup"] = result(64, "tunnel", 50, 50, 50)
        self.assertEqual(mtu_stand.smoke_delivery(doc), (False, False))
        doc["client_closed"][0]["dropped_oversize_sent"] = 8
        self.assertEqual(mtu_stand.smoke_delivery(doc), (False, True))
        doc["cell"]["game_profile"] = "low-latency"
        self.assertEqual(mtu_stand.smoke_delivery(doc), (False, False))
        doc["results"][0]["up"] = 200
        self.assertEqual(mtu_stand.smoke_delivery(doc), (True, True))
        doc["warmup"]["down"] = 55
        self.assertEqual(mtu_stand.smoke_delivery(doc), (False, False))

    def test_a_band_is_what_is_neither_direct_nor_zero(self):
        s = mtu_stand.udp_summary(cell([
            result(1300, "tunnel", 200, 200), result(1300, "direct", 200, 200),
            result(1304, "tunnel", 120, 200), result(1304, "direct", 200, 200),
            result(1308, "tunnel", 0, 0), result(1308, "direct", 200, 200),
        ]))
        self.assertEqual(s["partial_up"], [(1304, 60.0, 100.0)])
        self.assertEqual(s["partial_down"], [])
        self.assertEqual(s["native_ceiling_up"], 1300)

    def test_a_loss_of_direct_is_not_a_band_of_native(self):
        s = mtu_stand.udp_summary(cell([
            result(1300, "tunnel", 200, 200), result(1300, "direct", 199, 199),
        ]))
        self.assertEqual(s["partial_up"], [])
        self.assertEqual(s["above_direct_up"], [(1300, 100.0, 99.5)])

    def test_fragments_count_only_native_sizes_of_the_tunnel(self):
        frag = {"A": {"IpFragCreates": 400}, "B": {"Ip6ReasmOKs": 200}}
        s = mtu_stand.udp_summary(cell([
            result(1300, "tunnel", 200, 200, kernel=frag), result(1300, "direct", 200, 200, kernel=frag),
            result(1400, "tunnel", 200, 200, kernel=frag), result(1400, "direct", 200, 200),
        ]))
        self.assertEqual((s["native_frags_a"], s["native_reasm_b"]), (400, 200))


if __name__ == "__main__":
    unittest.main()
