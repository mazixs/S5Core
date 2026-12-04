#!/usr/bin/env python3
"""Save metadata for stalled UDP flows of a bridge-networked S5Core container."""

import argparse
from collections import OrderedDict, deque
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address
import json
import logging
import math
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import subprocess
import time

from netwatch import log_handler

HISTORY = 120
AFTER = 60
SILENCE = 4
MIN_DATAGRAMS = 8
SEND_IDLE = 1.5
MAX_FLOWS = 2048
MAX_BUCKETS = 80_000
MAX_INCIDENTS = 8
STATS_INTERVAL = 5

PACKET_LINE = re.compile(
    r"^(\d+\.\d+)\s+(\S+)\s+(In|Out|P)\s+IP6?\s+(\S+)\.(\d+) > (\S+)\.(\d+): UDP, length \d+$"
)
CONNTRACK_TUPLE = re.compile(r"\bsrc=(\S+) dst=(\S+) sport=(\d+) dport=(\d+)")
DROPS = re.compile(rb"(\d+) packets? dropped by kernel")


@dataclass(frozen=True, slots=True)
class Packet:
    at: float
    device: str
    outgoing: bool
    source: tuple
    destination: tuple


def parse_packet(line):
    match = PACKET_LINE.fullmatch(line.strip())
    if match is None:
        return None
    stamp, device, direction, source_ip, source_port, target_ip, target_port = match.groups()
    return Packet(float(stamp), device, direction == "Out",
                  (source_ip, int(source_port)), (target_ip, int(target_port)))


def run_text(*command):
    return subprocess.run(command, capture_output=True, text=True, check=True, timeout=2).stdout


def container_network(container):
    raw = run_text("docker", "inspect", "--type", "container", "--format",
                   "{{json .State.Pid}} {{json .NetworkSettings.Ports}}", container)
    pid, ports = raw.split(maxsplit=1)
    if int(pid) == 0:
        return set(), frozenset(), None
    links = {link["ifindex"]: link for link in json.loads(run_text("ip", "-j", "addr", "show"))}
    interfaces = json.loads(run_text("nsenter", "-t", pid, "-n", "ip", "-j", "addr", "show"))
    # link_index is the ifindex of the host-side veth. Capture only there
    # to avoid double-counting the same packet on the bridge and its port.
    host_bindings = {
        (iface["link_index"], str(ip_address(address["local"])))
        for iface in interfaces
        if iface.get("link_index") in links and iface.get("link_netnsid") is not None
        for address in iface.get("addr_info", [])
        if address.get("family") in {"inet", "inet6"}
    }
    published = {int(port.split("/")[0]): values or [] for port, values in (json.loads(ports) or {}).items()
                 if port.endswith("/udp")}
    bindings = {(links[index]["ifname"], address) for index, address in host_bindings}
    if not bindings:
        return bindings, frozenset(published), None

    # Keep the host-side veth and routed packets with a local host address.
    # A Docker bridge and its other ports would repeat the same packets.
    inner_indexes = {index for index, _ in host_bindings}
    bridges = {links[index]["master"] for index in inner_indexes if "master" in links[index]}
    excluded = {index for index, link in links.items()
                if index in inner_indexes or link["ifname"] in bridges or link.get("master") in bridges}
    outer_addresses = {str(ip_address(a["local"])) for index, link in links.items() if index not in excluded
                       for a in link.get("addr_info", []) if a["scope"] == "global"}
    # Routed container addresses can reach the external interface without SNAT.
    outer_addresses.update(address for _, address in host_bindings if not ip_address(address).is_link_local)
    outer_ports = {int(binding["HostPort"]) for values in published.values() for binding in values}
    parts = [f"(ifindex {index} and {local_udp({address}, published)})" for index, address in sorted(host_bindings)]
    if outer_addresses:
        excluded_filter = " or ".join(f"ifindex {index}" for index in sorted(excluded))
        parts.append(f"(not ({excluded_filter}) and {local_udp(outer_addresses, outer_ports)})")
    return bindings, frozenset(published), f"udp and ({' or '.join(parts)})"


def local_udp(addresses, ports):
    parts = []
    for direction in ("src", "dst"):
        hosts = " or ".join(f"{direction} host {address}" for address in sorted(addresses))
        listeners = " or ".join(f"{direction} port {port}" for port in sorted(ports))
        parts.append(f"(({hosts}) and not ({listeners}))" if listeners else f"({hosts})")
    return f"({' or '.join(parts)})"


def resolve_outer(local, peer):
    try:
        family = "ipv6" if ip_address(local[0]).version == 6 else "ipv4"
        entries = run_text("conntrack", "-G", "-f", family, "-p", "udp",
                           "-s", local[0], "-d", peer[0],
                           "--orig-port-src", str(local[1]), "--orig-port-dst", str(peer[1]))
        tuples = CONNTRACK_TUPLE.findall(entries)
        if len(tuples) != 2:
            return None
        source, destination, sport, dport = tuples[0]
        if ((str(ip_address(source)), int(sport)), (str(ip_address(destination)), int(dport))) != (local, peer):
            return None
        source, destination, sport, dport = tuples[1]
        outer_local = str(ip_address(destination)), int(dport)
        outer_peer = str(ip_address(source)), int(sport)
        route = json.loads(run_text("ip", "-j", "route", "get", outer_peer[0], "from", outer_local[0]))
        return route[0]["dev"], outer_local, outer_peer
    except (OSError, subprocess.SubprocessError, KeyError, ValueError, IndexError):
        return None


@dataclass(slots=True)
class Flow:
    replies: int = 0
    sent_in_gap: int = 0
    gap_start: float = 0
    last_send: float = 0
    last_reply: float = 0
    triggered: bool = False

    def observe(self, at, sending):
        if not sending:
            self.last_reply = at
            self.replies += 1
            self.sent_in_gap = 0
            self.triggered = False
            return False
        if self.sent_in_gap == 0 or at - self.last_send > SEND_IDLE:
            self.gap_start = at
            self.sent_in_gap = 0
        self.last_send = at
        self.sent_in_gap += 1
        if (self.triggered or self.replies < MIN_DATAGRAMS or self.sent_in_gap < MIN_DATAGRAMS
                or at - self.gap_start < SILENCE):
            return False
        return True


@dataclass(slots=True)
class Incident:
    at: float
    gap_start: float
    last_reply: float
    inner: tuple
    outer: tuple | None
    dropped_before: int | None


class Collector:
    def __init__(self, started, emit, resolve=resolve_outer):
        self.started = started
        self.emit = emit
        self.resolve = resolve
        self.bindings = set()
        self.udp_listeners = frozenset()
        self.flows = OrderedDict()
        self.pending = {}
        self.seconds = {}
        self.bucket_count = 0
        self.evicted_through = -1
        self.drop_samples = deque()

    def update_network(self, bindings, udp_listeners):
        if bindings != self.bindings or udp_listeners != self.udp_listeners:
            self.flows.clear()
        self.bindings = bindings
        self.udp_listeners = udp_listeners

    def observe(self, packet, dropped):
        local, peer = ((packet.source, packet.destination) if packet.outgoing
                       else (packet.destination, packet.source))
        second = int(packet.at)
        if second > self.evicted_through:
            rows = self.seconds.setdefault(second, {})
            endpoint = packet.device, local, peer
            if endpoint not in rows:
                rows[endpoint] = [0, 0]
                self.bucket_count += 1
            rows[endpoint][0 if packet.outgoing else 1] += 1
            while self.bucket_count > MAX_BUCKETS:
                self.evict(min(self.seconds))
        # On the host-side veth, In and P (PACKET_OTHERHOST) come from the
        # container. A frame addressed to the bridge's MAC can appear as P.
        sending = not packet.outgoing
        local, peer = ((packet.source, packet.destination) if sending
                       else (packet.destination, packet.source))
        if (packet.device, local[0]) not in self.bindings or local[1] in self.udp_listeners:
            return
        key = packet.device, local, peer
        if key not in self.flows:
            if not sending:
                return
            if len(self.flows) == MAX_FLOWS:
                self.flows.popitem(last=False)
            self.flows[key] = Flow()
        self.flows.move_to_end(key)
        flow = self.flows[key]
        if flow.observe(packet.at, sending) and key not in self.pending and len(self.pending) < MAX_INCIDENTS:
            self.pending[key] = Incident(packet.at, flow.gap_start, flow.last_reply, key,
                                         self.resolve(local, peer), dropped)
            # A gap can still be recorded later if the incident queue was full.
            flow.triggered = True

    def evict(self, second):
        self.bucket_count -= len(self.seconds.pop(second))
        self.evicted_through = max(self.evicted_through, second)

    def record_drops(self, requested, received, dropped):
        self.drop_samples.append((requested, received, dropped))
        oldest = received - HISTORY - AFTER - 3 * STATS_INTERVAL
        while len(self.drop_samples) > 1 and self.drop_samples[1][1] < oldest:
            self.drop_samples.popleft()

    def advance(self, now, *, stopping=False):
        for key, incident in list(self.pending.items()):
            end = math.floor(incident.at + AFTER) + 1
            # The last sample received before the end cannot rule out drops
            # in the last few seconds. Wait for one more sample when possible.
            after = next((value for requested, _, value in reversed(self.drop_samples) if requested >= end), None)
            if stopping or (now >= end and (after is not None or now >= end + 2 * STATS_INTERVAL)):
                self.save(incident, min(now, end), after)
                del self.pending[key]
        # Keep one extra second so tick jitter cannot remove the first packet of an incident.
        keep_from = min((item.at - HISTORY for item in self.pending.values()), default=now - HISTORY) - 1
        for second in [second for second in self.seconds if second < int(keep_from)]:
            self.evict(second)

    def save(self, incident, end, dropped):
        begin = math.floor(incident.at - HISTORY)
        device, local, peer = incident.inner
        inner_capture_key = device, peer, local
        window = range(begin, math.ceil(end))
        # A filter may not cover a custom SNAT address, or a routing change
        # may invalidate the interface lookup. Only assign external zeroes
        # when this capture actually observed the resolved tuple.
        has_outer = any(incident.outer in self.seconds.get(second, {}) for second in window)
        samples = []
        for second in window:
            rows = self.seconds.get(second, {})
            inner = rows.get(inner_capture_key)
            outer = rows.get(incident.outer)
            if inner or outer:
                inner_received, inner_sent = inner or (0, 0)
                outer_counts = (outer or (0, 0)) if has_outer else (None, None)
                samples.append([second, inner_sent, inner_received, *outer_counts])
        before_window = next((value for _, received, value in reversed(self.drop_samples) if received <= begin), None)
        self.emit({
            "event": "udp_reply_gap", "trigger_utc": utc(incident.at),
            "last_inner_reply_utc": utc(incident.last_reply), "gap_send_start_utc": utc(incident.gap_start),
            "from_utc": utc(begin), "until_utc": utc(end),
            "history_truncated": begin < self.started or int(begin) <= self.evicted_through,
            "post_truncated": end < math.floor(incident.at + AFTER) + 1,
            "kernel_drops_before_window": before_window,
            "kernel_drops_at_trigger": incident.dropped_before, "kernel_drops_at_save": dropped,
            "container": endpoint_record(incident.inner), "external": endpoint_record(incident.outer),
            "columns": ["unix_second", "container_sent", "container_received", "external_sent", "external_received"],
            "samples": samples,
        })


def endpoint_record(endpoints):
    if endpoints is None:
        return None
    device, (local_ip, local_port), (peer_ip, peer_port) = endpoints
    return dict(device=device, local_ip=local_ip, local_port=local_port, peer_ip=peer_ip, peer_port=peer_port)


def utc(stamp):
    return datetime.fromtimestamp(stamp, timezone.utc).isoformat(timespec="milliseconds")


def refresh_network(container):
    try:
        return container_network(container)
    except (OSError, subprocess.SubprocessError, KeyError, ValueError):
        logging.warning("Unable to refresh S5Core container network")
        return set(), frozenset(), None


def capture(container, emit):
    network = set(), frozenset(), None
    while True:
        if network[2] is None:
            network = refresh_network(container)
        bindings, listeners, expression = network
        if expression is None:
            time.sleep(5)
            continue
        collector = Collector(time.time(), emit)
        collector.update_network(bindings, listeners)
        network = capture_network(container, network, collector)


def capture_network(container, network, collector):
    command = ["tcpdump", "-p", "-i", "any", "-y", "LINUX_SLL2", "-B", "16384",
               "-s", "128", "-nn", "-tt", "-q", "-l", network[2]]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          env={**os.environ, "LC_ALL": "C"}) as process, \
            selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ, bytearray())
        selector.register(process.stderr, selectors.EVENT_READ, bytearray())
        dropped = None
        stats_requested = None
        ready = False
        next_refresh = time.monotonic() + 5
        next_stats = next_health = next_tick = 0
        try:
            while selector.get_map():
                now = time.monotonic()
                if now >= next_refresh:
                    next_refresh = now + 5
                    updated = refresh_network(container)
                    if updated != network:
                        logging.info("Refreshing S5Core capture interfaces and addresses")
                        return updated
                if ready and stats_requested is None and now >= next_stats and process.poll() is None:
                    next_stats = now + STATS_INTERVAL
                    stats_requested = time.time()
                    process.send_signal(signal.SIGUSR1)
                for key, _ in selector.select(0.25):
                    data = os.read(key.fd, 64 * 1024)
                    if not data:
                        selector.unregister(key.fileobj)
                        continue
                    key.data.extend(data)
                    lines = key.data.split(b"\n")
                    key.data[:] = lines.pop()
                    for line in lines:
                        if key.fileobj == process.stdout:
                            packet = parse_packet(line.decode("ascii", errors="replace"))
                            if packet is not None:
                                collector.observe(packet, dropped)
                        elif match := DROPS.search(line):
                            dropped = int(match.group(1))
                            if stats_requested is not None:
                                collector.record_drops(stats_requested, time.time(), dropped)
                                stats_requested = None
                            if now >= next_health:
                                next_health = now + 60
                                logging.info("Capture stats: kernel_drops=%d history_buckets=%d",
                                             dropped, collector.bucket_count)
                        elif b"listening on any" in line:
                            ready = True
                            collector.started = time.time()
                            logging.info("%s", line.decode(errors="replace"))
                        elif not ready:
                            logging.warning("%s", line.decode(errors="replace"))
                if now >= next_tick:
                    next_tick = now + 0.25
                    collector.advance(time.time())
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
            collector.advance(time.time(), stopping=True)
        raise RuntimeError(f"tcpdump exited with status {process.returncode}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--container", default="s5core")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    for command in ("tcpdump", "conntrack", "docker", "nsenter", "ip"):
        if shutil.which(command) is None:
            parser.error(f"required command not found: {command}")
    os.umask(0o077)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    logger = logging.getLogger("udp-incidents")
    logger.propagate = False
    with closing(log_handler(args.output, 8 * 1024 * 1024, "udp-incidents.jsonl")) as handler:
        logger.addHandler(handler)

        def stop(signum, frame):
            raise KeyboardInterrupt

        signal.signal(signal.SIGTERM, stop)
        try:
            capture(args.container, lambda event: logger.info(json.dumps(event, separators=(",", ":"))))
        except KeyboardInterrupt:
            pass
        except (OSError, RuntimeError, subprocess.SubprocessError, KeyError, ValueError) as err:
            parser.exit(1, f"{err}\n")


if __name__ == "__main__":
    main()
