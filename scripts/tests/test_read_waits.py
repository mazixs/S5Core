from pathlib import Path
import json
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from read_waits import MS, bracket, summarize


class ReadWaitsTest(unittest.TestCase):
    def test_only_the_requested_flow_and_its_own_tunnel(self):
        stamp = "2026-01-02T03:04:05Z"
        flows = [{"flow": 1, "leg": "outer"}, {"flow": 2, "leg": "outer"},
                 {"flow": 3, "leg": "application", "outer_flow": 1, "remote": "secret"}]
        records = []

        def event(at, fid, kind, **data):
            records.append(dict(seq=len(records) + 1, utc=stamp, elapsed_ns=at * MS, flow=fid,
                                leg=flows[fid - 1]["leg"], kind=kind, data=data))

        event(0, 1, "socket", available=True, tcp={"bytes_retrans": 0})
        event(100, 2, "socket", available=True, tcp={"bytes_retrans": 300})
        event(200, 1, "stage", boundary="transport_write", slow=True, duration_ns=40 * MS)
        event(300, 3, "stage", boundary="transport_read", bytes=11, duration_ns=150 * MS)
        event(400, 3, "stage", boundary="transport_read", bytes=0, duration_ns=100 * MS)
        event(500, 1, "socket", available=True, tcp={"bytes_retrans": 12})
        m = dict(schema=5, flows=flows, limits=dict(sample_interval_ns=500 * MS, read_wait_ns=100 * MS),
                 window=dict(first_seq=1, last_seq=len(records), start_utc=stamp, end_utc=stamp,
                             truncated=True, lost_before_capture=2, shutdown_before_post_end=False),
                 health=dict(selection=dict(omitted_rate=1, omitted_active=3)))
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "demo.manifest.json"
            events = Path(d) / "demo.events.jsonl"
            path.write_text(json.dumps(m))
            events.write_text("".join(json.dumps(r) + "\n" for r in records))
            report = summarize(path, flow=3)
            self.assertNotIn("secret", json.dumps(report))
            self.assertEqual(report["matching_reads"], 1)
            wait = report["waits"][0]
            self.assertEqual(wait["overlapping_slow_writes"], {1: 1, 3: 0})
            self.assertEqual(wait["outer_tcp"]["delta"]["bytes_retrans"], 12)
            self.assertIsNone(wait["outer_tcp"]["delta"]["timeout_episodes"])
            self.assertEqual(summarize(path, min_ms=151)["matching_reads"], 0)
            del m["limits"]["read_wait_ns"]
            path.write_text(json.dumps(m))
            with self.assertRaises(ValueError):
                summarize(path)

    def test_avoid_false_zeros_and_stale_samples(self):
        samples = [(0, {"bytes_sent": 9}), (500, {"bytes_sent": 1})]
        self.assertIsNone(bracket(samples, 10, 300, 500)["delta"]["bytes_sent"])
        self.assertIsNone(bracket(samples, 10, 300, 50))
        self.assertIsNone(bracket(samples + [(10, None)], 10, 300, 500))
        self.assertIsNone(bracket(samples, 100, 550, 500))
