"""Fault and privacy checks for the independent diagnostic script."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import socket
import struct
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location("netwatch", Path(__file__).with_name("netwatch.py"))
netwatch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(netwatch)

RECORD = struct.pack("!HHIH4s", 1, 1, 60, 4, b"\xc0\x00\x02\x64")


class NetwatchTest(unittest.TestCase):
    def test_dns_reply_requires_matching_question_and_success(self):
        query = netwatch.dns_query(123)
        head = struct.pack("!HHHHHH", 123, 0x8180, 1, 1, 0, 0) + query[12:]
        reply = head + b"\xc0\x0c" + RECORD
        self.assertTrue(netwatch.valid_dns_reply(reply, query))
        self.assertTrue(netwatch.valid_dns_reply(head + query[12:-4] + RECORD, query))
        for bad in (b"", reply[:12], bytes([0, 124]) + reply[2:],
                    head, head + b"answer", reply[:-1], head + b"\xc0\x01" + RECORD,
                    head + b"\xc0\x0c\x00\x1c" + RECORD[2:],
                    reply[:6] + b"\x00\x02" + reply[8:],
                    reply[:2] + struct.pack("!H", 0x8380) + reply[4:],
                    reply[:2] + struct.pack("!H", 0x8182) + reply[4:],
                    reply[:12] + b"wrong-question"):
            self.assertFalse(netwatch.valid_dns_reply(bad, query))

    def test_external_checks_require_explicit_addresses(self):
        pool = Mock()
        self.assertEqual(netwatch.network_jobs(pool, [], 1), [])
        pool.submit.assert_not_called()
        for bad in ("resolver.invalid", "0.0.0.0", "224.0.0.1", "::", "fe80::1%test"):
            with self.assertRaises(argparse.ArgumentTypeError):
                netwatch.resolver_ip(bad)
        self.assertEqual(netwatch.resolver_ip("::ffff:127.0.0.1"), "127.0.0.1")
        self.assertEqual(len(netwatch.network_jobs(pool, ["::1"], 1)), 2)

    def test_only_known_metric_names_and_labels_are_kept(self):
        series = netwatch.metric_counters(
            's5core_known_exit_matches_total{leg="tcp",job="private"} 1\n'
            's5core_known_exit_matches_total{leg="private"} 9\n'
            's5core_native_udp_packets_total{instance="private",outcome="accepted"} 17\n'
            's5core_native_udp_packets_total{outcome="private"} 5\n'
            's5core_native_udp_packets_total_extra{outcome="tag"} 4\n'
            's5core_native_udp_datagrams_total{path="native",direction="from_client"} 20\n')
        self.assertEqual(series, {'s5core_known_exit_matches_total{leg="tcp"}': 1,
                                  's5core_native_udp_packets_total{outcome="accepted"}': 17,
                                  's5core_native_udp_datagrams_total{direction="from_client",path="native"}': 20})

    def test_closed_tcp_port_is_reported_without_address(self):
        with patch.object(socket.socket, "connect", side_effect=ConnectionRefusedError(111, "private 192.0.2.1")):
            result = netwatch.network_check("private_alias", "192.0.2.1", "tcp_443", .05)
        self.assertFalse(result["ok"])
        text = json.dumps(result)
        self.assertNotIn("192.0.2.1", text)
        self.assertNotIn("connect(", text)
        self.assertLess(result["elapsed_ms"], 1000)

    def test_connected_udp_reply_validation(self):
        # A real socket checks the DNS framing and response matching without
        # relying on external availability in this test.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
            server.bind(("127.0.0.1", 0))
            def respond():
                query, peer = server.recvfrom(4096)
                answer = query[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + query[12:]
                server.sendto(answer + b"\xc0\x0c" + RECORD, peer)
            worker = threading.Thread(target=respond)
            worker.start()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(1)
                client.connect(server.getsockname())
                query = netwatch.dns_query(17)
                client.send(query)
                self.assertTrue(netwatch.valid_dns_reply(client.recv(4096), query))
            worker.join(1)
            self.assertFalse(worker.is_alive())

    def test_rotation_bounds_disk_use_and_does_not_log_addresses(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "logs"
            handler = netwatch.log_handler(folder, 100)
            import logging
            for _ in range(30):
                handler.emit(logging.LogRecord("n", logging.INFO, "", 0, '{"target":"resolver_a","ok":false}', (), None))
            handler.close()
            self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
            files = [p for p in folder.iterdir() if p.name != ".s5-netwatch"]
            self.assertLessEqual(len(files), 8)
            self.assertTrue(all(p.stat().st_size <= 100 for p in files))
            self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in files))

    def test_shared_directory_is_never_modified(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            folder.chmod(0o755)
            old = folder / "checks.jsonl-other"
            old.write_text("operator data")
            os.utime(old, (1, 1))
            with self.assertRaises(ValueError):
                netwatch.log_handler(folder, 100)
            self.assertEqual(folder.stat().st_mode & 0o777, 0o755)
            self.assertEqual(old.read_text(), "operator data")
            self.assertEqual(sorted(p.name for p in folder.iterdir()), [old.name])

    def test_private_unmarked_directory_and_log_symlink_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            with self.assertRaises(ValueError):
                netwatch.log_handler(folder, 100)
            owned = folder / "owned"
            handler = netwatch.log_handler(owned, 100)
            handler.close()
            path = owned / "checks.jsonl"
            path.unlink()
            target = folder / "target"
            target.write_text("outside")
            path.symlink_to(target)
            with self.assertRaises(ValueError):
                netwatch.log_handler(owned, 100)
            self.assertEqual(target.read_text(), "outside")

    def test_container_inspection_failure_is_an_explicit_observation(self):
        result = netwatch.server_snapshot("s5-netwatch-nonexistent-container", 0)
        self.assertIn("error", result)
        self.assertNotIn("s5-netwatch-nonexistent-container", json.dumps(result))

    def test_exit_during_sampling_preserves_the_inspected_state(self):
        state = json.dumps({"Running": True, "Pid": 123, "StartedAt": "last-start"})
        with patch.object(netwatch.subprocess, "run", return_value=Mock(stdout=state + " 2")), \
                patch.object(Path, "read_text", side_effect=FileNotFoundError(2, "gone")):
            result = netwatch.server_snapshot("instance", 0)
        self.assertEqual(result["restart_count"], 2)
        self.assertEqual(result["StartedAt"], "last-start")
        self.assertEqual(result["error"], "os_error_2")
        self.assertNotIn("Pid", result)


if __name__ == "__main__":
    unittest.main()
