#!/usr/bin/env python3
"""Bounded, independent Linux network checks; no tunnel or routing changes.

External probes require explicit resolver IPs and measure only those targets.
Logs contain aliases and numeric counters. Answer addresses, configuration,
payloads and exception strings are omitted.
"""
import argparse
import concurrent.futures
import datetime
import http.client
import ipaddress
import json
import logging
import logging.handlers
import math
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import struct
import subprocess
import time


UDP_COUNTERS = ("InDatagrams", "OutDatagrams", "InErrors", "RcvbufErrors", "SndbufErrors", "NoPorts")
TCP_COUNTERS = ("RetransSegs", "InErrs", "OutRsts", "AttemptFails", "EstabResets")
EXT_COUNTERS = ("ListenOverflows", "ListenDrops", "TCPTimeouts", "TCPSynRetrans", "TCPBacklogDrop")


def error_kind(err):
    if isinstance(err, (TimeoutError, socket.timeout, subprocess.TimeoutExpired)):
        return "timeout"
    if isinstance(err, OSError):
        return "os_error_" + str(err.errno)
    return type(err).__name__


def dns_query(transaction):
    question = b"\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
    return struct.pack("!HHHHHH", transaction, 0x0100, 1, 0, 0, 0) + question


def valid_dns_reply(data, query):
    if len(data) < len(query) or data[:2] != query[:2]:
        return False
    flags, questions, answers = struct.unpack_from("!HHH", data, 2)
    if (flags & 0xfa0f != 0x8000 or questions != 1 or answers == 0
            or data[12:len(query)] != query[12:]):
        return False
    # This monitor asks for one fixed IN A name. Accept its ordinary compressed
    # and literal answer owners. A count in the header alone is insufficient.
    owner = query[12:-4]
    offset = len(query)
    for _ in range(answers):
        if data.startswith(b"\xc0\x0c", offset):
            offset += 2
        elif data.startswith(owner, offset):
            offset += len(owner)
        else:
            return False
        if offset + 14 > len(data):
            return False
        rtype, rclass, _, size = struct.unpack_from("!HHIH", data, offset)
        if (rtype, rclass, size) != (1, 1, 4):
            return False
        offset += 14
    return True


def resolver_ip(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise argparse.ArgumentTypeError("expected a literal resolver IP") from None
    address = getattr(address, "ipv4_mapped", None) or address
    if ("%" in value or address.is_multicast or address.is_unspecified
            or str(address) == "255.255.255.255"):
        raise argparse.ArgumentTypeError("expected an unscoped unicast resolver IP")
    return str(address)


def network_jobs(pool, resolvers, timeout):
    return [pool.submit(network_check, name, ip, protocol, timeout)
            for name, ip in zip(("resolver_a", "resolver_b"), resolvers)
            for protocol in ("dns_udp", "tcp_443")]


def network_check(alias, address, protocol, timeout):
    result = {"target": alias, "protocol": protocol}
    started = time.monotonic()
    try:
        kind = socket.SOCK_DGRAM if protocol == "dns_udp" else socket.SOCK_STREAM
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        with socket.socket(family, kind) as conn:
            conn.settimeout(timeout)
            conn.connect((address, 53 if protocol == "dns_udp" else 443))
            if protocol == "dns_udp":
                query = dns_query(secrets.randbelow(65536))
                conn.send(query)
                reply = conn.recv(4096)
                if not valid_dns_reply(reply, query):
                    result["error"] = "invalid_dns_reply"
        result["ok"] = "error" not in result
    except (OSError, ValueError) as err:
        result.update(ok=False, error=error_kind(err))
    result["elapsed_ms"] = round((time.monotonic() - started) * 1000, 2)
    return result


def protocol_counters(path):
    lines = Path(path).read_text().splitlines()
    result = {}
    for head, values in zip(lines[0::2], lines[1::2]):
        names, numbers = head.split(), values.split()
        if not names or not numbers or names[0] != numbers[0]:
            continue
        for name, value in zip(names[1:], numbers[1:]):
            if name in UDP_COUNTERS + TCP_COUNTERS + EXT_COUNTERS:
                result[names[0].rstrip(":") + "." + name] = int(value)
    return result


def socket_snapshot(pid, native_port):
    # Match inodes to this process, including when it has a bridge netns.
    inodes = set()
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            link = os.readlink(fd)
            if link.startswith("socket:["):
                inodes.add(link[8:-1])
        except FileNotFoundError:
            continue
    result = {"native": [], "outbound": []}
    for table in ("udp", "udp6"):
        for row in Path(f"/proc/{pid}/net/{table}").read_text().splitlines()[1:]:
            fields = row.split()
            if len(fields) < 13 or fields[9] not in inodes:
                continue
            port = int(fields[1].rsplit(":", 1)[1], 16)
            sendq, recvq = fields[4].split(":")
            group = "native" if native_port and port == native_port else "outbound"
            # Inode is a local socket identity, not an address. It lets a
            # later collector distinguish resets from counter increases.
            result[group].append({"inode": int(fields[9]), "rx_queue": int(recvq, 16),
                                  "tx_queue": int(sendq, 16), "drops": int(fields[-1])})
    return result


def server_snapshot(container, native_port, timeout=2, resolvers=()):
    result = {}
    try:
        raw = subprocess.run(["docker", "inspect", "--format",
                              "{{json .State}} {{.RestartCount}}", container],
                             capture_output=True, text=True, timeout=2, check=True).stdout
        state_text, restarts = raw.strip().rsplit(" ", 1)
        state = json.loads(state_text)
        result = {k: state.get(k) for k in ("Running", "OOMKilled", "StartedAt", "FinishedAt", "ExitCode")}
        result["restart_count"] = int(restarts)
        if state.get("Running"):
            pid = state["Pid"]
            # stat field 2 can contain spaces and parentheses.
            stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
            result.update(cpu_ticks=int(stat[11]) + int(stat[12]), rss_pages=int(stat[21]))
            result["udp_sockets"] = socket_snapshot(pid, native_port)
            result["network"] = protocol_counters(f"/proc/{pid}/net/snmp") | protocol_counters(f"/proc/{pid}/net/netstat")
            shared = os.stat(f"/proc/{pid}/ns/net").st_ino == os.stat("/proc/self/ns/net").st_ino
            result["shares_host_network"] = shared
            if not shared and resolvers:
                try:
                    flags = [part for ip in resolvers for part in ("--resolver", ip)]
                    check = subprocess.run(["nsenter", "--target", str(pid), "--net", "--", "python3",
                                            str(Path(__file__).resolve()), "--network-only", "--timeout", str(timeout),
                                            *flags],
                                           capture_output=True, text=True, timeout=timeout + 3, check=True)
                    result["external"] = json.loads(check.stdout)
                except (OSError, ValueError, subprocess.SubprocessError) as err:
                    result["namespace_probe_error"] = error_kind(err)
        return result
    except (OSError, ValueError, IndexError, KeyError, subprocess.SubprocessError) as err:
        # A process can exit between inspect and the first or last /proc read.
        # Preserve its last reported start, restart count and state.
        result["error"] = error_kind(err)
        return result


def host_snapshot():
    result = {}
    for name in ("cpu", "memory", "io"):
        try:
            result["pressure_" + name] = Path("/proc/pressure/" + name).read_text().strip()
        except OSError:
            result["pressure_" + name] = "unavailable"
    result["cpu_ticks"] = [int(x) for x in Path("/proc/stat").read_text().splitlines()[0].split()[1:]]
    result["uptime_s"] = float(Path("/proc/uptime").read_text().split()[0])
    result["network"] = protocol_counters("/proc/net/snmp") | protocol_counters("/proc/net/netstat")
    # Keep device names/addresses out of the log while retaining physical
    # interface error/drop counters for comparison with the network namespace.
    result["interface_errors"] = []
    for row in Path("/proc/net/dev").read_text().splitlines()[2:]:
        values = row.split(":", 1)[1].split()
        result["interface_errors"].append({"rx_errors": int(values[2]), "rx_drops": int(values[3]),
                                           "tx_errors": int(values[10]), "tx_drops": int(values[11])})
    return result


METRIC_KEYS = {
    "s5core_native_udp_packets_total": ("outcome",),
    "s5core_native_udp_queue_drops_total": ("queue",),
    "s5core_udp_receive_buffer_drops_total": (),
    "s5core_connections_active": ("transport",),
    "s5core_udp_relay_datagrams_total": ("stage",),
    "s5core_native_udp_stream_drops_total": ("reason",),
    "s5core_native_udp_datagrams_total": ("direction", "path"),
    "s5core_native_udp_route_events_total": ("event",),
    "s5core_known_exit_matches_total": ("leg",),
    "s5core_native_udp_lost_total": (),
    "s5core_native_udp_late_total": (),
}
LABEL_VALUES = {
    "leg": {"tcp", "native"},
    "outcome": {"accepted", "tag", "replay", "auth", "read_error", "probe_ack_write_error", "data_enqueued"},
    "queue": {"data", "probe_ack"},
    "transport": {"plain", "obfs", "ws"},
    "stage": {"client_in", "target_out", "target_in", "client_out"},
    "reason": {"age", "queue"},
    "direction": {"to_client", "from_client"},
    "path": {"native", "tcp_oversize", "tcp_route", "tcp_failed"},
    "event": {"to_native", "to_tcp", "stale_loss", "stale_heard"},
}


def metric_counters(body):
    result = {}
    for row in body.splitlines():
        if not row.startswith("s5core_"):
            continue
        series, _, raw = row.rpartition(" ")
        name, _, labels = series.partition("{")
        if name not in METRIC_KEYS:
            continue
        # Rebuild the series name from fixed enums. Prometheus may also send
        # instance, scope, job or other labels unsuitable for a diagnostic log.
        fields = dict(re.findall(r'(?:^|,)([a-z_]+)="([a-z_]+)"(?=,|})', labels))
        keys = METRIC_KEYS[name]
        if any(fields.get(k) not in LABEL_VALUES[k] for k in keys):
            continue
        if keys:
            name += "{" + ",".join(f'{k}="{fields[k]}"' for k in keys) + "}"
        value = float(raw)
        if not math.isfinite(value) or value < 0:
            raise ValueError("invalid metric")
        result[name] = result.get(name, 0) + value
    return result


def metrics_snapshot(port):
    # A single loopback HTTP request. No ambient proxy or redirect handling.
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        conn.request("GET", "/metrics", headers={"Connection": "close"})
        with conn.getresponse() as response:
            if response.status != 200:
                return {"ok": False, "error": "http_status_" + str(response.status)}
            limit = 1024 * 1024
            body = response.read(limit + 1)
            if len(body) > limit or response.length:
                return {"ok": False, "error": "incomplete_metrics"}
        counters = metric_counters(body.decode())
        if not counters:
            return {"ok": False, "error": "no_matching_metrics"}
        return {"ok": True, "counters": counters}
    except (OSError, ValueError, http.client.HTTPException) as err:
        return {"ok": False, "error": error_kind(err)}
    finally:
        conn.close()


def take_sample(pool, args):
    started = time.monotonic()
    jobs = network_jobs(pool, args.resolver, args.timeout)
    server_job = pool.submit(server_snapshot, args.container, args.native_port, args.timeout, args.resolver)
    metrics_job = pool.submit(metrics_snapshot, args.metrics_port)
    result = {"time_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "host": host_snapshot(), "external": [j.result() for j in jobs],
              "server": server_job.result(), "local_metrics": metrics_job.result()}
    result["sample_ms"] = round((time.monotonic() - started) * 1000, 2)
    return result


class PrivateRotatingHandler(logging.handlers.RotatingFileHandler):
    def _open(self):
        fd = os.open(self.baseFilename, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        return os.fdopen(fd, self.mode, encoding=self.encoding)


def log_handler(folder, max_bytes, filename="checks.jsonl"):
    # Only a directory created by this diagnostic may be rotated or pruned.
    # Never chmod or remove prefixed files in an operator's shared folder.
    marker = folder / ".s5-netwatch"
    try:
        folder.mkdir(parents=True, mode=0o700)
    except FileExistsError:
        info = folder.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("output must be a private diagnostic directory")
        try:
            mark_info = marker.lstat()
        except FileNotFoundError:
            raise ValueError("output directory is not owned by this diagnostic") from None
        if not stat.S_ISREG(mark_info.st_mode) or mark_info.st_uid != os.getuid() or mark_info.st_mode & 0o077:
            raise ValueError("invalid diagnostic ownership marker")
        if marker.read_text(encoding="ascii") != "s5-netwatch-v1\n":
            raise ValueError("invalid diagnostic ownership marker")
    else:
        with marker.open("x", encoding="ascii") as mark:
            mark.write("s5-netwatch-v1\n")
        marker.chmod(0o600)
    for old in folder.iterdir():
        if old.name not in {filename, *(f"{filename}.{n}" for n in range(1, 8))}:
            continue
        info = old.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("invalid diagnostic log file")
        if info.st_mtime < time.time() - 7 * 86400:
            old.unlink()
    path = folder / filename
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    handler = PrivateRotatingHandler(path, maxBytes=max_bytes,
                                                   backupCount=7, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(message)s"))
    return handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--container", default="s5core")
    parser.add_argument("--native-port", type=int, default=0)
    parser.add_argument("--metrics-port", type=int, default=8080)
    parser.add_argument("--resolver", action="append", default=[], type=resolver_ip,
                        help="opt in to UDP DNS and TCP 443 checks for this IP (up to two)")
    parser.add_argument("--interval", type=float, default=10)
    parser.add_argument("--timeout", type=float, default=2)
    parser.add_argument("--duration", type=float, default=86400)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--network-only", action="store_true")
    args = parser.parse_args()
    if len(args.resolver) > 2 or len(set(args.resolver)) != len(args.resolver):
        parser.error("provide at most two distinct resolver IPs")
    if not 0 <= args.native_port <= 65535 or not 1 <= args.metrics_port <= 65535:
        parser.error("invalid native or metrics port")
    if (not all(map(math.isfinite, (args.interval, args.timeout, args.duration)))
            or args.interval < 5 or not 0 < args.timeout <= 5 or args.duration <= 0):
        parser.error("interval must be >=5s, timeout in (0,5], duration >0")
    if args.network_only:
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            jobs = network_jobs(pool, args.resolver, args.timeout)
            print(json.dumps([job.result() for job in jobs]))
        return
    os.umask(0o077)
    logger = logging.getLogger("netwatch")
    logger.setLevel(logging.INFO)
    if args.output:
        logger.addHandler(log_handler(args.output, 8 * 1024 * 1024))
    else:
        logger.addHandler(logging.StreamHandler())
    deadline = time.monotonic() + args.duration
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        while time.monotonic() < deadline:
            started = time.monotonic()
            try:
                sample = take_sample(pool, args)
            except (OSError, ValueError, RuntimeError) as err:
                sample = {"time_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                          "collector_error": error_kind(err)}
            logger.info(json.dumps(sample, separators=(",", ":")))
            if args.once:
                break
            time.sleep(max(0, min(args.interval - (time.monotonic() - started), deadline - time.monotonic())))


if __name__ == "__main__":
    main()
