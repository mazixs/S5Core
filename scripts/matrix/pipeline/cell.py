"""One measurement: server, client and generator in a fresh network namespace.

Runs as `matrix.py cell SPEC` under `unshare --user --map-root-user --net`,
started by the orchestrator. Every wait here is bounded, and the outcome is
always written to run.json, including when the cell is told to stop.
"""

import base64
import datetime
import json
import os
import random
import re
import resource
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.request

from .plan import CLIENT_IP, GO_TRUE, SPARE_LINGER, blackout_problem
from .util import go_duration, netns_inode, proc_stat, read_json, seconds, set_pdeathsig, write_json

PORTS = {"plain": 41080, "obfs": 41443, "wss": 41444, "metrics": 41090, "client": 41081}
GAUGES = ("s5core_sessions", "s5core_connections_active", "s5core_obfs_handshake_failures_total",
          "s5core_half_close_failures_total", "s5core_connections_rejected_total",
          "s5core_native_udp_packets_total", "s5core_native_udp_sessions", "s5core_native_udp_lost_total",
          "s5core_native_udp_late_total")
NATIVE_PACKETS = "s5core_native_udp_packets_total"
# The outcomes pkg/s5server/native_udp.go publishes; read_error is a failed socket read, not a datagram.
NATIVE_DROPS = ("tag", "replay", "auth")
NATIVE_OUTCOMES = ("accepted", *NATIVE_DROPS, "read_error")
# Series of native associations with fixed labels, one key per label set: the path of each datagram, the moves
# of the answers and the frames the control stream dropped.
NATIVE_SERIES = {
    "s5core_native_udp_datagrams_total": ("native_udp_{direction}_{path}", ("direction", "path")),
    "s5core_native_udp_route_events_total": ("native_udp_route_{event}", ("event",)),
    "s5core_native_udp_stream_drops_total": ("native_udp_stream_drop_{reason}", ("reason",)),
}
PORT_WAIT = 10
WARMUP_TIMEOUT = 60
STOP_WAIT = 5


class SetupFailed(Exception):
    pass


class Stop(Exception):
    pass


_stop = False


def _on_term(signum, frame):
    global _stop
    _stop = True


def _child_setup():
    set_pdeathsig(signal.SIGKILL)


def _sh(cmd, timeout=10):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise SetupFailed(f"{' '.join(cmd)}: {r.stderr.strip() or r.returncode}")
    return r.stdout


def netem_args(net, out=False, wake=False):
    """One pass through lo: half the RTT, the loss and the rate. out is the
    state a spell (Spells) switches to: an outage or a delay spike; wake the
    state the generator holds while a stream resumes after a pause."""
    loss = ["loss", f"{net['loss_pct']:g}%"]
    if net.get("loss_outage_ms"):
        loss = ["loss", "100%" if out else "0%"]
    elif net.get("loss_burst", 1) > 1:
        # Gilbert-Elliott: the bad state loses every packet, the good one none;
        # a burst lasts 1/r packets on average and the loss is p/(p+r).
        r = 1 / net["loss_burst"]
        p = net["loss_pct"] / 100 * r / (1 - net["loss_pct"] / 100)
        loss = ["loss", "gemodel", f"{100 * p:.6g}%", f"{100 * r:.6g}%", "100%", "0%"]
    delay = ["delay", f"{net['rtt_ms'] / 2 + (net.get('delay_spike_ms', 0) if out else 0) + (net.get('wake_delay_ms', 0) if wake else 0):g}ms"]
    if net.get("delay_jitter_ms"):
        delay.append(f"{net['delay_jitter_ms']:g}ms")
    rate = ["rate", f"{net['rate_mbit']:g}mbit"] if net["rate_mbit"] > 0 else []
    if not rate and (net.get("delay_jitter_ms") or net.get("delay_spike_ms") or net.get("wake_delay_ms")):
        # With a rate netem queues in order: a varying delay then does not
        # reorder packets, as it would without one (tc-netem(8)).
        rate = ["rate", "10gbit"]
    return ["netem", *delay, *loss, *rate, "limit", "100000"]


def _udp_port(spec):
    return spec["env"]["server"].get("UDP_PORT")


def uplink(spec):
    """A bottleneck in one direction: both directions get half the RTT, the
    upstream one a token bucket and the queue in front of it. netem comes
    first: it orphans the skb, so TCP small queues let a local sender fill
    the queue as it fills a router's."""
    net, shape = spec["network"], spec["shape"]
    q = int(net["queue_kb"] * 1024)
    _sh(["tc", "qdisc", "add", "dev", "lo", "root", "handle", "1:", "prio", "bands", "3", "priomap", *["0"] * 16])
    for band, handle in (("1:2", "20:"), ("1:3", "30:")):
        _sh(["tc", "qdisc", "add", "dev", "lo", "parent", band, "handle", handle, *netem_args(net)])
    _sh(["tc", "qdisc", "add", "dev", "lo", "parent", "30:1", "handle", "40:", "tbf", "rate", f"{net['uplink_mbit']:g}mbit", "burst", "3028", "limit", str(q)])
    if net["queue"] == "fq_codel":
        _sh(["tc", "qdisc", "add", "dev", "lo", "parent", "40:1", "handle", "41:", "fq_codel", "limit", str(max(q // 1514, 16)), "memory_limit", str(q)])
    u32 = ["tc", "filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip", "prio", "10", "u32"]
    if shape in ("all", CLIENT_IP):
        # A direct run binds the generator to CLIENT_IP too (_gen_args).
        _sh([*u32, "match", "ip", "src", f"{CLIENT_IP}/32", "flowid", "1:3"])
        _sh([*u32, "match", "ip", "dst", f"{CLIENT_IP}/32", "flowid", "1:2"])
        return
    for proto, port in (("6", shape), ("17", _udp_port(spec))):
        if port:
            _sh([*u32, "match", "ip", "protocol", proto, "0xff", "match", "ip", "dport", str(port), "0xffff", "flowid", "1:3"])
            _sh([*u32, "match", "ip", "protocol", proto, "0xff", "match", "ip", "sport", str(port), "0xffff", "flowid", "1:2"])


def wake_target(spec):
    """The netem the generator changes when a stream resumes: the one both directions of the leg pass."""
    return ["root", "handle", "1:"] if spec["shape"] == "all" else ["parent", "1:3", "handle", "30:"]


def netem(spec):
    """Shapes lo; returns the running Spells when outages or spikes are laid on in time."""
    net, shape = spec["network"], spec["shape"]
    _sh(["ip", "link", "set", "lo", "up"])
    st = spec.get("settings", {})
    if st.get("capture") or st.get("leg_tap") or (isinstance(net, dict) and net.get("uplink_mbit")):
        # lo defaults to a 64 KiB MTU and may expose GSO super-packets to
        # AF_PACKET. Neither is the packet length on a normal 1500-byte leg.
        _sh(["ip", "link", "set", "lo", "mtu", "1500"])
        _sh(["ethtool", "-K", "lo", "gso", "off", "gro", "off", "tso", "off"])
    if net == "loopback":
        return None
    if net.get("uplink_mbit"):
        uplink(spec)
        return None
    args = netem_args(net)
    target = ["root", "handle", "1:"]
    if shape == "all":
        _sh(["tc", "qdisc", "add", "dev", "lo", *target, *args])
    else:
        _sh(["tc", "qdisc", "add", "dev", "lo", *target, "prio", "bands", "3", "priomap", *["0"] * 16])
        target = ["parent", "1:3", "handle", "30:"]
        _sh(["tc", "qdisc", "add", "dev", "lo", *target, *args])
        u32 = ["tc", "filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip", "prio", "10", "u32"]
        if shape == CLIENT_IP:
            # TCP and UDP to and from the generator; the server reaches the origins from 127.0.0.1.
            for d in ("src", "dst"):
                _sh([*u32, "match", "ip", d, f"{shape}/32", "flowid", "1:3"])
        else:
            for d in ("sport", "dport"):
                _sh([*u32, "match", "ip", "protocol", "6", "0xff", "match", "ip", d, str(shape), "0xffff", "flowid", "1:3"])
            # A native UDP association uses a second socket on the same
            # client-server leg. Shape it with the TCP control connection;
            # otherwise a game-loss cell would report an unshaped UDP path.
            udp_port = _udp_port(spec)
            if udp_port:
                for d in ("sport", "dport"):
                    _sh([*u32, "match", "ip", "protocol", "17", "0xff", "match", "ip", d, str(udp_port), "0xffff", "flowid", "1:3"])
    if not (net.get("loss_outage_ms") or net.get("delay_spike_ms")):
        return None
    # One schedule per network and round: the cells of a group see the same
    # spells, so a difference between them is not a difference of draws.
    o = Spells(net, target, f"{json.dumps(net, sort_keys=True)}/{spec['round']}")
    o.start()
    return o


def spells(loss_pct, mean_ms, rng):
    """(up, out) seconds, both exponential: out has mean mean_ms and takes loss_pct of the time."""
    out = mean_ms / 1000
    up = out * (100 - loss_pct) / loss_pct
    while True:
        yield rng.expovariate(1 / up), rng.expovariate(1 / out)


class Spells(threading.Thread):
    """Changes the leg for a spell and back, in time rather than per packet: an
    outage drops everything (loss_outage_ms), a spike adds delay (delay_spike_ms).
    netem's Gilbert-Elliott moves on per packet, so a TCP sender backing off its
    RTO sends little and keeps a burst going for seconds; a fade does not wait."""

    def __init__(self, net, target, seed=None):
        super().__init__(daemon=True)
        self.net, self.target, self.seed = net, target, seed
        self.halt = threading.Event()
        self.count, self.out_s, self.error = 0, 0.0, ""

    def run(self):
        pct, mean = (self.net["loss_pct"], self.net["loss_outage_ms"]) if self.net.get("loss_outage_ms") else (self.net["delay_spike_pct"], self.net["delay_spike_len_ms"])
        try:
            for up, out in spells(pct, mean, random.Random(self.seed)):
                if self.halt.wait(up):
                    return
                self._switch(True)
                t = time.monotonic()
                self.halt.wait(out)
                self._switch(False)
                self.count += 1
                self.out_s += time.monotonic() - t
        except (SetupFailed, subprocess.TimeoutExpired, OSError) as e:
            self.error = str(e)

    def _switch(self, out):
        _sh(["tc", "qdisc", "change", "dev", "lo", *self.target, *netem_args(self.net, out)])

    def stop(self):
        self.halt.set()
        self.join(timeout=15)
        return {"count": self.count, "out_s": round(self.out_s, 3), **({"error": self.error} if self.error else {})}


class UDPBlackout(threading.Thread):
    """Drop only the native UDP leg, leaving the 0x83 TCP fallback usable."""

    def __init__(self, port, after_s, for_s):
        super().__init__(daemon=True)
        self.port, self.after_s, self.for_s = port, after_s, for_s
        self.halt = threading.Event()
        self.started_at = self.ended_at = None
        self.error = ""

    def run(self):
        if self.halt.wait(self.after_s):
            return
        try:
            base = ["tc", "filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip", "prio", "1", "u32", "match", "ip", "protocol", "17", "0xff"]
            for direction in ("sport", "dport"):
                _sh([*base, "match", "ip", direction, str(self.port), "0xffff", "action", "drop"])
            self.started_at = time.monotonic()
            self.halt.wait(self.for_s)
        except (SetupFailed, subprocess.TimeoutExpired, OSError) as e:
            self.error = str(e)
        finally:
            try:
                _sh(["tc", "filter", "del", "dev", "lo", "parent", "1:", "protocol", "ip", "prio", "1"])
            except (SetupFailed, subprocess.TimeoutExpired, OSError) as e:
                self.error = self.error or str(e)
            self.ended_at = time.monotonic()

    def stop(self):
        self.halt.set()
        self.join(timeout=15)
        return {"applied": self.started_at is not None,
                "duration_s": round(self.ended_at - self.started_at, 3) if self.started_at and self.ended_at else 0,
                **({"error": self.error} if self.error else {})}


TCP_SUMS = ("segs_out", "data_segs_out", "retrans", "bytes_retrans", "dsack_dups", "bytes_sent")
TCP_TIMES = ("busy", "rwnd_limited", "sndbuf_limited")


def parse_ss(text):
    """`ss -tinH` output as {(local, peer): {field: int}}: the address line and
    the tab-indented tcp_info line after it. retrans is the total of X/Y."""
    socks, key = {}, None
    for line in text.splitlines():
        if not line.strip():
            continue
        if not line.startswith(("\t", " ")):
            f = line.split()
            key = (f[-2], f[-1]) if len(f) >= 2 else None
            continue
        if key is None:
            continue
        info = {}
        for m in re.finditer(r"\b([a-z_]+):([0-9./]+)(ms\b)?", line):
            k, v, ms = m.groups()
            if k == "retrans":
                info[k] = int(v.split("/")[-1])
            elif k in TCP_TIMES and ms and v.isdigit():
                info[k + "_ms"] = int(v)
            elif k in ("rto", "backoff", "lost", "reordering", "unacked") or k in TCP_SUMS:
                info[k] = int(float(v))
        socks[key] = info
        key = None
    return socks


class TCPStats(threading.Thread):
    """Retransmissions on the tunnel's TCP leg, both ends: the last tcp_info of
    every connection on the tunnel port, summed by side when the cell ends. A
    connection that closes between two polls loses at most one poll of counts."""

    def __init__(self, port, every=1.0):
        super().__init__(daemon=True)
        self.port, self.every = port, every
        self.halt = threading.Event()
        self.conns, self.peak, self.rtos, self.conn_rtos, self.error = {}, {}, {}, {}, ""

    def poll(self):
        out = _sh(["ss", "-tinH", "state", "established", f"( sport = :{self.port} or dport = :{self.port} )"], timeout=5)
        for key, info in parse_ss(out).items():
            self.conns[key] = info
            side = "server" if key[0].rsplit(":", 1)[-1] == str(self.port) else "client"
            pk = self.peak.setdefault(side, {"polls": 0, "thick_polls": 0})
            self.rtos.setdefault(side, []).append(info.get("rto", 0))
            self.conn_rtos.setdefault(key, []).append(info.get("rto", 0))
            for k in ("rto", "backoff", "unacked"):
                pk[k] = max(pk.get(k, 0), info.get(k, 0))
            # Thin-stream timeouts apply below four segments in flight (tcp_stream_is_thin).
            pk["polls"] += 1
            pk["thick_polls"] += info.get("unacked", 0) >= 4

    def run(self):
        while not self.halt.wait(self.every):
            try:
                self.poll()
            except (SetupFailed, subprocess.TimeoutExpired, OSError) as e:
                self.error = str(e)

    def stop(self):
        self.halt.set()
        self.join(timeout=10)
        try:
            self.poll()
        except (SetupFailed, subprocess.TimeoutExpired, OSError) as e:
            self.error = str(e)
        sides = {}
        for key, info in self.conns.items():
            side = "server" if key[0].rsplit(":", 1)[-1] == str(self.port) else "client"
            d = sides.setdefault(side, {"conns": 0, **{k: 0 for k in TCP_SUMS}})
            d["conns"] += 1
            for k in TCP_SUMS:
                d[k] += info.get(k, 0)
        for side, d in sides.items():
            d |= {k if k.endswith("polls") else f"max_{k}": v for k, v in self.peak.get(side, {}).items()}
            # The peak is the timer before the first samples; the median is the one the stream lived with.
            if self.rtos.get(side):
                d["rto_p50"] = sorted(self.rtos[side])[len(self.rtos[side]) // 2]
            # The side's median mixes its connections; the one that carried the
            # most segments is the tunnel being measured.
            mine = [k for k in self.conns if ("server" if k[0].rsplit(":", 1)[-1] == str(self.port) else "client") == side]
            main = max(mine, key=lambda k: self.conns[k].get("data_segs_out", 0), default=None)
            if main is not None and self.conn_rtos.get(main):
                r = sorted(self.conn_rtos[main])
                d["main_rto_p50"] = r[len(r) // 2]
            # Use a single socket for both numerator and denominator. An
            # omitted ss field has no measurement, even when busy is present.
            if main is not None:
                for name in TCP_TIMES:
                    k = name + "_ms"
                    if k in self.conns[main]:
                        d["main_" + k] = self.conns[main][k]
        return sides | ({"error": self.error} if self.error else {})


def exited(p):
    """How p ended, or None while it runs; the process is left for wait4 to reap."""
    if p.returncode is not None:
        return f"exit {p.returncode}"
    info = os.waitid(os.P_PID, p.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    if info is None:
        return None
    if info.si_code == os.CLD_EXITED:
        return f"exit {info.si_status}"
    return f"signal {signal.Signals(info.si_status).name}"


def wait_port(port, procs, logs, timeout=PORT_WAIT):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if _stop:
            raise Stop
        for name, p in procs.items():
            if (how := exited(p)) is not None:
                raise SetupFailed(f"{name} ended ({how}) before port {port} opened: {last_line(os.path.join(logs, name + '.log'))}")
        if listening(port):
            return
        time.sleep(0.05)
    raise SetupFailed(f"port {port} did not open within {timeout}s")


def listening(port):
    """A LISTEN socket on port in this netns. Read from /proc rather than
    probed with a connection, which the servers would log as a failed handshake."""
    for f in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(f) as fh:
                next(fh)
                for line in fh:
                    local, state = line.split()[1], line.split()[3]
                    if state == "0A" and int(local.rsplit(":", 1)[1], 16) == port:
                        return True
        except OSError:
            continue
    return False


_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def gauges():
    """Session gauge, failure counters and illegal transitions from the metrics endpoint."""
    try:
        body = _opener.open(f"http://127.0.0.1:{PORTS['metrics']}/metrics", timeout=3).read().decode()
    except OSError as e:
        return {"error": str(e)}
    return parse_gauges(body)


def settled_gauges(read, stopped):
    """The gauges once the sessions are gone or SPARE_LINGER has passed."""
    g = read()
    deadline = time.monotonic() + SPARE_LINGER
    while (g.get("s5core_sessions") or 0) > 0 and time.monotonic() < deadline and not stopped():
        time.sleep(0.5)
        g = read()
    return g


def parse_gauges(body):
    out = {}
    for line in body.splitlines():
        if line.startswith("#"):
            continue
        name, _, value = line.rpartition(" ")
        base = name.split("{", 1)[0]
        if base in NATIVE_SERIES:
            key, labels = NATIVE_SERIES[base]
            lb = dict(re.findall(r'(\w+)="([^"]*)"', name))
            try:
                v = float(value)
            except ValueError:
                continue
            if all(lb.get(k) for k in labels):
                key = key.format(**{k: lb[k] for k in labels})
                out[key] = out.get(key, 0) + v
            continue
        if base in GAUGES or (base == "s5core_session_transitions_total" and 'illegal="true"' in name):
            key = "illegal_transitions" if base == "s5core_session_transitions_total" else base
            try:
                v = float(value)
            except ValueError:
                continue
            if base == NATIVE_PACKETS:
                # Accepted and refused datagrams are not one volume: kept apart, drops also as their sum.
                outcome = dict(re.findall(r'(\w+)="([^"]*)"', name)).get("outcome")
                out.setdefault("native_udp_dropped", 0)
                if outcome in NATIVE_OUTCOMES:
                    out[f"native_udp_{outcome}"] = out.get(f"native_udp_{outcome}", 0) + v
                if outcome in NATIVE_DROPS:
                    out["native_udp_dropped"] += v
                continue
            out[key] = out.get(key, 0) + v
            if key == "illegal_transitions":
                # The count alone does not say which driver is wrong; the labels do.
                lb = dict(re.findall(r'(\w+)="([^"]*)"', name))
                by = out.setdefault("illegal_by", {})
                t = f"{lb.get('region', '?')}:{lb.get('from', '?')}->{lb.get('to', '?')} {lb.get('transport', '')}".strip()
                by[t] = by.get(t, 0) + v
    return out


def last_line(path, limit=300):
    try:
        with open(path, errors="replace") as f:
            lines = [x.strip() for x in f if x.strip()]
    except OSError:
        return "no log"
    if not lines:
        return "empty log"
    line = lines[-1]
    try:
        d = json.loads(line)
        line = " ".join(str(d[k]) for k in ("msg", "error") if k in d) or line
    except ValueError:
        pass
    return line[:limit]


def log_counts(path):
    counts = {}
    try:
        with open(path, errors="replace") as f:
            for line in f:
                for lvl in ("ERROR", "WARN"):
                    if f'"level":"{lvl}"' in line or f"level={lvl}" in line:
                        counts[lvl] = counts.get(lvl, 0) + 1
    except OSError:
        pass
    return counts


# What the client logs when its association changes path, and the counts it logs when the association closes.
CLIENT_EVENTS = {
    "Native UDP carrying application datagrams": "carrying",
    "Native UDP verified for association": "verified",
    "Native UDP path lost; association using 0x83": "path_lost",
    "Native UDP not answering; association using 0x83": "not_answering",
    "Native UDP path restored": "restored",
}
CLIENT_STATS = ("native_sent", "tcp_sent_oversize", "tcp_sent_other", "native_received", "tcp_received", "tunnel_drops",
                "native_lost", "native_late")


def _log_time(v):
    # slog writes nanoseconds; fromisoformat takes six digits.
    try:
        return datetime.datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", v)).timestamp()
    except (TypeError, ValueError):
        return None


def native_log(path):
    """The native UDP story of a client log: events with their times and the
    sum of the per-association counts. A release before the counts logs
    none, and then stats stays empty."""
    events, stats = {}, {}
    try:
        with open(path, errors="replace") as f:
            for line in f:
                try:
                    d = json.loads(line)
                except ValueError:
                    continue
                if k := CLIENT_EVENTS.get(d.get("msg")):
                    events.setdefault(k, []).append(_log_time(d.get("time")))
                elif d.get("msg") == "UDP Tunnel closed":
                    for k in CLIENT_STATS:
                        if isinstance(d.get(k), (int, float)):
                            stats[k] = stats.get(k, 0) + d[k]
    except OSError:
        pass
    return {"events": {k: len(v) for k, v in events.items()}, "event_at": events, "stats": stats}


class GaugeSampler(threading.Thread):
    """The native UDP counters of the server every interval, to place its
    path moves against the generator's marks."""

    def __init__(self, path, every):
        super().__init__(daemon=True)
        self.path, self.every, self.n = path, every, 0
        self.halt = threading.Event()

    def run(self):
        with open(self.path, "w") as f:
            while not self.halt.wait(self.every):
                g = gauges()
                row = {k: v for k, v in g.items() if k.startswith("native_udp_") or k == "error"}
                f.write(json.dumps({"t": round(time.time(), 3), **row}) + "\n")
                self.n += 1

    def stop(self):
        self.halt.set()
        self.join(timeout=10)
        return self.n


class LegTap(threading.Thread):
    """Packets with a payload on the client-server leg in 100 ms bins: per
    TCP connection of the tunnel and for the native UDP socket, each way.
    It counts what a server release without path counters does not, the
    0x83 datagrams on an association's control connection. A packet is
    seen when it leaves the qdisc, that is when it reaches the other side."""

    BIN = 0.1

    def __init__(self, path, port, udp_port):
        super().__init__(daemon=True)
        self.path, self.port, self.udp = path, port, int(udp_port or 0)
        self.halt = threading.Event()
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        self.sock.bind(("lo", 0))
        self.sock.setblocking(False)
        self.bins, self.n, self.error = {}, 0, ""

    def _add(self, data):
        ihl = (data[14] & 0x0F) * 4
        total = struct.unpack_from("!H", data, 16)[0]
        proto, at = data[23], 14 + ihl
        if len(data) < at + 8:
            return
        sport, dport = struct.unpack_from("!HH", data, at)
        if proto == 6 and self.port in (sport, dport):
            size = total - ihl - (data[at + 12] >> 4) * 4
            key, up = f"t{sport if dport == self.port else dport}", dport == self.port
        elif proto == 17 and self.udp and self.udp in (sport, dport):
            size = struct.unpack_from("!H", data, at + 4)[0] - 8
            key, up = "udp", dport == self.udp
        else:
            return
        if size <= 0:
            return
        b = self.bins.setdefault(int(time.time() / self.BIN), {})
        c = b.setdefault(key, [0, 0, 0, 0])
        i = 0 if up else 2
        c[i] += 1
        c[i + 1] += size
        self.n += 1

    def _flush(self, f, keep):
        for k in sorted(self.bins):
            if k >= keep:
                break
            f.write(json.dumps({"t": round(k * self.BIN, 1), **self.bins.pop(k)}) + "\n")

    def run(self):
        with open(self.path, "w") as f:
            try:
                while not self.halt.is_set():
                    r, _, _ = select.select([self.sock], [], [], 0.2)
                    while r:
                        try:
                            data, addr = self.sock.recvfrom(65535)
                        except BlockingIOError:
                            break
                        if addr[2] != socket.PACKET_OUTGOING and len(data) >= 34 and data[12:14] == b"\x08\x00":
                            self._add(data)
                    self._flush(f, int(time.time() / self.BIN) - 1)
            except OSError as e:
                self.error = str(e)
            self._flush(f, float("inf"))
        self.sock.close()

    def stop(self):
        self.halt.set()
        self.join(timeout=10)
        return {"packets": self.n, **({"error": self.error} if self.error else {})}


def _rows(path):
    try:
        with open(path) as f:
            return [json.loads(x) for x in f if x.strip()]
    except (OSError, ValueError):
        return []


def windows(spec, out, marks):
    """What the leg and the server's counters show after each mark of the
    generator: a resume after a pause, the start of a load. A datagram sent
    in the first second of a resume reaches the server up to half an RTT
    and the wake delay later, so the resume window is that much longer."""
    net = spec["network"] if isinstance(spec["network"], dict) else {}
    leg, gauge = _rows(os.path.join(out, "leg.jsonl")), _rows(os.path.join(out, "gauges.jsonl"))

    def counters(t):
        # The last sample at or before t: a counter there has not seen what came after t.
        prior = [g for g in gauge if g["t"] <= t]
        return prior[-1] if prior else None

    def delta(a, b):
        ga, gb = counters(a), counters(b)
        if not ga or not gb or gb is ga:
            return {}
        return {k: gb[k] - ga.get(k, 0) for k in gb if k.startswith("native_udp_") and gb[k] != ga.get(k, 0)}

    def carried(a, b):
        conns, udp = {}, [0, 0, 0, 0]
        for r in leg:
            if a <= r["t"] < b:
                for k, v in r.items():
                    if k == "udp":
                        udp = [x + y for x, y in zip(udp, v)]
                    elif k != "t":
                        conns[k] = [x + y for x, y in zip(conns.get(k, [0, 0, 0, 0]), v)]
        # Under a load the busiest connection is the upload's; the rest are the association's and the idle channel's.
        busiest = max(conns.values(), key=lambda v: v[0], default=[0, 0, 0, 0])
        return {"tcp_up_packets": sum(v[0] for v in conns.values()), "tcp_up_busiest": busiest[0],
                "tcp_up_rest": sum(v[0] for v in conns.values()) - busiest[0],
                "tcp_up_busiest_bytes": busiest[1], "tcp_down_packets": sum(v[2] for v in conns.values()),
                "tcp_connections": len(conns), "udp_up_packets": udp[0], "udp_down_packets": udp[2]}

    res = {}
    span = 1.0 + (net.get("rtt_ms", 0) / 2 + net.get("wake_delay_ms", 0)) / 1000 + 0.1
    for t in marks.get("resume_at", []):
        # The same span five seconds on, when the stream is steady, is the leg's own background.
        res.setdefault("resume", []).append({"at": t, "span_s": round(span, 3), "server": delta(t, t + span),
                                             "leg": carried(t, t + span), "leg_steady": carried(t + 5, t + 5 + span)})
    for on, off in zip(marks.get("bulk_on_at", []), marks.get("bulk_off_at", [])):
        # The load's first second apart: a move to 0x83 on a growing queue happens there.
        res.setdefault("load", []).append({"on": on, "off": off, "server": delta(on, off), "server_first_s": delta(on, on + 1),
                                           "server_before": delta(2 * on - off, on), "leg": carried(on, off)})
    return res


class Capture:
    """Headers of the client-server leg through AF_PACKET, written as pcap.
    tcpdump is not used: under its AppArmor profile it ignores signals from
    some parents and has to be killed by root."""

    SNAP = 128

    def __init__(self, path, port, limit):
        self.port, self.limit, self.n = port, limit, 0
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        self.sock.bind(("lo", 0))
        self.sock.setblocking(False)
        self.f = open(path, "wb")
        self.f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, self.SNAP, 1))

    def fileno(self):
        return self.sock.fileno()

    def drain(self):
        while self.n < self.limit:
            try:
                data, addr = self.sock.recvfrom(65535)
            except BlockingIOError:
                return
            if addr[2] == socket.PACKET_OUTGOING or len(data) < 34 or data[12:14] != b"\x08\x00":
                continue
            ihl = (data[14] & 0x0F) * 4
            if data[23] != 6 or len(data) < 14 + ihl + 4:
                continue
            sport, dport = struct.unpack_from("!HH", data, 14 + ihl)
            if self.port not in (sport, dport):
                continue
            t = time.time()
            cut = data[: self.SNAP]
            self.f.write(struct.pack("<IIII", int(t), int((t % 1) * 1e6), len(cut), len(data)))
            self.f.write(cut)
            self.n += 1

    def close(self):
        self.drain()
        self.sock.close()
        self.f.close()
        return self.n


def main(spec_path):
    spec = read_json(spec_path)
    out = spec["dir"]
    set_pdeathsig(signal.SIGTERM)
    if os.getppid() != spec["parent_pid"]:
        sys.exit("orchestrator is gone")
    signal.signal(signal.SIGTERM, _on_term)
    signal.signal(signal.SIGINT, _on_term)
    run = {"id": spec["id"], "status": "setup_failed", "reason": "", "started": time.time()}
    procs, cap, spells = {}, None, None
    secret = os.path.join(spec["tmp"], "secret")
    try:
        if netns_inode() == spec["parent_netns"]:
            raise SetupFailed("refusing to run outside a fresh network namespace")
        if why := blackout_problem(spec):
            raise SetupFailed(f"UDP blackout: {why}")
        spells = netem(spec)
        os.makedirs(secret, mode=0o700, exist_ok=True)
        socks = start(spec, secret, procs, run)
        if spec["settings"]["capture"] and not spec["direct"]:
            cap = Capture(os.path.join(out, "capture.pcap"), PORTS[spec["transport"]], spec["settings"]["capture_packets"])
        measure(spec, socks, procs, run, cap)
    except SetupFailed as e:
        run["status"], run["reason"] = "setup_failed", str(e)
    except Stop:
        run["status"], run["reason"] = "interrupted", "stopped by the orchestrator"
    except Exception as e:
        run["status"], run["reason"] = "cell_error", f"{type(e).__name__}: {e}"
    finally:
        if spells:
            run["outages" if spec["network"].get("loss_outage_ms") else "spikes"] = spells.stop()
        finish(spec, procs, run, cap)
        for f in os.listdir(secret) if os.path.isdir(secret) else []:
            os.remove(os.path.join(secret, f))
        if os.path.isdir(secret):
            os.rmdir(secret)
        write_json(os.path.join(out, "run.json"), run)
    sys.exit(0)


def environments(spec, psk, users, cert, key, client_cert=None, host="127.0.0.1", listen="127.0.0.1"):
    """Server and client environment of a tunnel cell and the accounts file
    it needs (None without auth). Secrets included: keep them off disk
    except in files with mode 600."""
    st = spec["settings"]
    srv = dict(GOMAXPROCS=str(st["server_procs"]), PROXY_LISTEN_IP=listen, PROXY_PORT=str(PORTS["plain"]),
               OBFS_ENABLED="true", OBFS_PORT=str(PORTS["obfs"]), OBFS_PSK=psk,
               WS_ENABLED="true", WS_ADDR=f"{listen}:{PORTS['wss']}", WS_CERT_FILE=cert, WS_KEY_FILE=key,
               METRICS_PORT=str(PORTS["metrics"]), METRICS_BIND_ADDR="127.0.0.1",
               TRAFFIC_FLUSH_INTERVAL=go_duration(seconds(st["flush"])), LOG_LEVEL="warn", REQUIRE_AUTH="false",
               ALLOW_PRIVATE_DEST="true")
    cli = dict(GOMAXPROCS=str(st["client_procs"]), CLIENT_LISTEN_ADDR=f"127.0.0.1:{PORTS['client']}",
               SERVER_ADDR=f"{host}:{PORTS['obfs']}", OBFS_PSK=psk, LOG_LEVEL="warn", TRANSPORT="obfs")
    if spec["transport"] == "wss":
        cli.update(TRANSPORT="ws", WS_URL=f"wss://{host}:{PORTS['wss']}/ws", WS_CA_FILE=client_cert or cert)
    doc = None
    auth = spec["auth"]
    if auth != "none":
        key64, pw = base64.b64encode(os.urandom(32)).decode(), os.urandom(12).hex()
        doc = {"users": [{"id": "bench", "username": "bench", "password": pw, "enabled": True, "tunnel_key": key64}]}
        srv.update(REQUIRE_AUTH="true", USERS_FILE=users)
        cli.update({
            "member": {"PROXY_AUTH_MODE": "member-only", "OBFS_MEMBER_ID": "bench", "OBFS_MEMBER_KEY": key64},
            "password": {"PROXY_USER": "bench", "PROXY_PASS": pw},
            "fallback": {"PROXY_AUTH_MODE": "password-fallback", "OBFS_MEMBER_ID": "bench", "OBFS_MEMBER_KEY": key64, "PROXY_USER": "bench", "PROXY_PASS": pw},
        }[auth])
    srv.update(spec["env"]["server"])
    cli.update(spec["env"]["client"])
    return srv, cli, doc


def start(spec, secret, procs, run):
    """Starts s5core and, for a tunnel, s5client; returns the SOCKS address for the generator."""
    if spec["direct"]:
        return ""
    out = spec["dir"]
    users = os.path.join(secret, "users.json")
    srv, cli, doc = environments(spec, os.urandom(16).hex(), users, spec["cert"], spec["key"])
    if doc:
        fd = os.open(users, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(doc, f)
    base = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    if srv.get("OBFS_TFO") in GO_TRUE:
        # A new network namespace takes Fast Open on the client side only.
        with open("/proc/sys/net/ipv4/tcp_fastopen", "w") as f:
            f.write("3")
    procs["server"] = _spawn([spec["bin"]["s5core"]], base | srv, os.path.join(out, "server.log"))
    wait_port(PORTS["plain"], procs, out)
    wait_port(PORTS["metrics"], procs, out)
    if spec["transport"] == "plain":
        return f"127.0.0.1:{PORTS['plain']}"
    wait_port(PORTS[spec["transport"]], procs, out)
    procs["client"] = _spawn([spec["bin"]["s5client"]], base | cli, os.path.join(out, "client.log"))
    wait_port(PORTS["client"], procs, out)
    return f"127.0.0.1:{PORTS['client']}"


def _spawn(args, env, log):
    with open(log, "ab") as f:
        return subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT, preexec_fn=_child_setup)


def _gen_args(spec, socks, budget=None, grace=None):
    st = spec["settings"]
    a = [spec["bin"]["matrix"], "-label", spec["id"], "-scenario-timeout", go_duration(budget or seconds(st["scenario_timeout"])),
         "-hang-grace", go_duration(grace or seconds(st["hang_grace"])), "-max-errors-in-row", str(st["max_errors_in_row"])]
    net = spec["network"] if isinstance(spec["network"], dict) else {}
    if socks:
        a += ["-socks", socks]
        if spec["shape"] == CLIENT_IP:
            a += ["-source", CLIENT_IP]
        if net:
            # The generator's own control would bypass netem; the raw cell is the control.
            a += ["-control=false"]
    elif net.get("uplink_mbit"):
        # The queue tells its directions apart by this address (uplink).
        a += ["-source", CLIENT_IP]
    if net.get("wake_delay_ms"):
        tc = ["tc", "qdisc", "change", "dev", "lo", *wake_target(spec)]
        a += ["-wake-on", json.dumps(tc + netem_args(net, wake=True)), "-wake-off", json.dumps(tc + netem_args(net))]
    return a


def _run_bounded(args, env, log, timeout):
    """A helper generator run (warmup) under a hard bound."""
    with open(log, "ab") as f:
        p = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT, preexec_fn=_child_setup)
        try:
            return p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
            return None


def snapshot(procs, phase, run):
    snap = {"phase": phase, "t": round(time.time() - run["started"], 3)}
    for name, p in procs.items():
        if name != "generator":
            snap[name] = proc_stat(p.pid)
    return snap


def measure(spec, socks, procs, run, cap):
    st, out = spec["settings"], spec["dir"]
    genv = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GOMAXPROCS": str(st["gen_procs"])}
    time.sleep(0.3)
    if st["warmup"] and socks:
        # The warmup has its own budget: it checks the path, not the series settings.
        rc = _run_bounded(_gen_args(spec, socks, WARMUP_TIMEOUT - 20, 10) + ["-only", "=tcp/connect", "-scale", "0.02"], genv, os.path.join(out, "warmup.log"), WARMUP_TIMEOUT)
        if rc != 0:
            raise SetupFailed(f"warmup {'did not finish within %ds' % WARMUP_TIMEOUT if rc is None else 'exited with %d' % rc}, see warmup.log")
    if _stop:
        raise Stop
    res = []
    run["before"] = snapshot(procs, "before", run)
    if "server" in procs:
        run["gauges_before"] = gauges()
    args = _gen_args(spec, socks) + ["-out", os.path.join(out, "result.json")]
    if spec["kind"] == "soak":
        args += ["-soak", go_duration(seconds(st["soak"])), "-workers", str(st["workers"]), "-idle", go_duration(seconds(st["idle"]))]
    else:
        args += ["-scale", f"{st['scale']:g}", "-slow-ms", str(st["slow_ms"])]
        if spec["only"]:
            args += ["-only", ",".join(spec["only"])]
    glog = os.path.join(out, "matrix.log")
    t0 = time.monotonic()
    run["measure_started"] = time.time()
    procs["generator"] = gen = _spawn(args, genv, glog)
    blackout = None
    if isinstance(spec["network"], dict) and "udp_blackout_after_s" in spec["network"]:
        blackout = UDPBlackout(spec["env"]["server"]["UDP_PORT"], spec["network"]["udp_blackout_after_s"], spec["network"]["udp_blackout_for_s"])
        blackout.start()
    tcp = sampler = tap = None
    if spec["transport"] in ("obfs", "wss") and not spec["direct"]:
        tcp = TCPStats(PORTS[spec["transport"]])
        tcp.start()
        if st.get("leg_tap"):
            tap = LegTap(os.path.join(out, "leg.jsonl"), PORTS[spec["transport"]], _udp_port(spec))
            tap.start()
    if st.get("gauges_ms") and "server" in procs:
        sampler = GaugeSampler(os.path.join(out, "gauges.jsonl"), st["gauges_ms"] / 1000)
        sampler.start()
    stall = seconds(st["scenario_timeout"]) + seconds(st["hang_grace"]) + 30
    if spec["kind"] == "soak":
        stall += max(seconds(st["soak"]), seconds(st["idle"]))
    hard = spec["deadline"] - time.time() - STOP_WAIT - seconds(st["settle"]) - SPARE_LINGER - 15
    last_size, last_change, next_sample = -1, time.monotonic(), time.monotonic() + (st["sample_s"] or 1e18)
    why = None
    while True:
        waited = os.wait4(gen.pid, os.WNOHANG)
        if waited[0] == gen.pid:
            gen.returncode = os.waitstatus_to_exitcode(waited[1])
            run["generator_cpu_s"] = waited[2].ru_utime + waited[2].ru_stime
            break
        if _stop:
            why = ("interrupted", "stopped by the orchestrator")
        for n in ("server", "client"):
            if not why and n in procs and (how := exited(procs[n])) is not None:
                why = ("crashed", f"{n} ended ({how}) during the measurement")
        size = os.path.getsize(glog) if os.path.exists(glog) else 0
        if size != last_size:
            last_size, last_change = size, time.monotonic()
        elif not why and time.monotonic() - last_change > stall:
            why = ("stalled", f"generator printed nothing for {stall:.0f}s")
        if not why and time.monotonic() - t0 > hard:
            why = ("timeout", f"cell deadline reached after {time.monotonic() - t0:.0f}s of measurement")
        if why:
            gen.kill()
            _, status, ru = os.wait4(gen.pid, 0)
            gen.returncode = os.waitstatus_to_exitcode(status)
            run["generator_cpu_s"] = ru.ru_utime + ru.ru_stime
            break
        if time.monotonic() >= next_sample:
            res.append(snapshot(procs, "sample", run))
            next_sample += st["sample_s"]
        ready = [cap] if cap else []
        if ready:
            r, _, _ = select.select(ready, [], [], 0.2)
            if r:
                cap.drain()
        else:
            time.sleep(0.2)
    run["seconds"] = round(time.monotonic() - t0, 3)
    if tcp:
        run["tcp"] = tcp.stop()
    if tap:
        run["leg_tap"] = tap.stop()
    if sampler:
        run["gauge_samples"] = sampler.stop()
    run["generator_rc"] = gen.returncode
    run["after"] = snapshot(procs, "after", run)
    if "server" in procs:
        run["gauges_after"] = gauges()
    result = read_json(os.path.join(out, "result.json"), {})
    run["complete"] = bool(result.get("complete"))
    marks = {}
    for sc in (result.get("result") or {}).values() if spec["kind"] != "soak" else ():
        for k, v in (sc.get("marks") or {}).items():
            marks.setdefault(k, []).extend(v)
    if marks and (tap or sampler):
        run["windows"] = windows(spec, out, marks)
    if why:
        run["status"], run["reason"] = why
    elif gen.returncode == 3:
        run["status"], run["reason"] = "hung", f"scenario {result.get('hung', '?')} did not return within its budget"
    elif gen.returncode != 0:
        run["status"], run["reason"] = "gen_failed", f"generator exited with {gen.returncode}, see matrix.log"
    elif not run["complete"]:
        run["status"], run["reason"] = "gen_failed", "generator exited 0 without a complete result"
    else:
        run["status"] = "ok"
    if res:
        with open(os.path.join(out, "resources.jsonl"), "w") as f:
            for r in res:
                f.write(json.dumps(r) + "\n")
    if run["status"] in ("ok", "hung") and "server" in procs:
        deadline = time.monotonic() + seconds(st["settle"])
        while time.monotonic() < deadline and not _stop:
            time.sleep(0.2)
        run["settled"] = snapshot(procs, "settled", run)
        run["gauges_settled"] = settled_gauges(gauges, lambda: _stop)
    if blackout:
        run["udp_blackout"] = blackout.stop()
        if run["status"] == "ok" and (not run["udp_blackout"]["applied"] or run["udp_blackout"].get("error")):
            run["status"], run["reason"] = "cell_error", "native UDP blackout was not applied cleanly"


def finish(spec, procs, run, cap):
    gen = procs.get("generator")
    if gen and gen.returncode is None:
        gen.kill()
        gen.wait()
    for name in ("client", "server"):
        p = procs.get(name)
        if not p:
            continue
        if exited(p) is None:
            p.terminate()
            end = time.monotonic() + STOP_WAIT
            while exited(p) is None and time.monotonic() < end:
                time.sleep(0.05)
            if exited(p) is None:
                p.kill()
        try:
            _, status, ru = os.wait4(p.pid, 0)
            p.returncode = os.waitstatus_to_exitcode(status)
            cpu = ru.ru_utime + ru.ru_stime
        except ChildProcessError:
            cpu = 0.0
        run[f"{name}_cpu_lifetime_s"] = round(cpu, 3)
        run[f"{name}_exit"] = p.returncode
        run[f"{name}_log"] = log_counts(os.path.join(spec["dir"], f"{name}.log"))
    if "client" in procs and _udp_port(spec):
        run["client_native"] = native_log(os.path.join(spec["dir"], "client.log"))
    # Everything this cell ran and reaped, tc and ip included, plus the cell itself.
    run["own_cpu_s"] = round(sum(r.ru_utime + r.ru_stime for r in map(resource.getrusage, (resource.RUSAGE_SELF, resource.RUSAGE_CHILDREN))), 3)
    if cap:
        run["capture_packets"] = cap.close()
    if spec["network"] != "loopback":
        try:
            run["qdisc"] = _sh(["tc", "-s", "qdisc", "show", "dev", "lo"], timeout=5)
        except (SetupFailed, subprocess.TimeoutExpired, OSError):
            pass
    run["finished"] = time.time()
