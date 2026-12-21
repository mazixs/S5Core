#!/usr/bin/env python3
"""Стенд всплеска ответов UDP (Ч-2 в docs/plan/draft.md, К-6 в docs/plan/v2.3-rc3.md).

Игровой сервер отвечает всплесками: на узле, где матч терял 5% входящих,
всплеск приходил волной около 450 датаграмм по 928 байт за 5-10 мс, затем
хвостом около 2000 в секунду. Сокет по пути, который держит меньше волны,
теряет остаток, как бы быстро его ни читали. Стенд поднимает s5core, s5client
и источник всплесков (`udpprobe -echo`) в своем сетевом пространстве
(`unshare -Urn`, root не нужен) и считает, сколько датаграмм дошло до
приложения и какой сокет отбросил остальные.

    ./scripts/udp_burst_stand.py --server bin/s5core --client bin/s5client --label rc3
    ./scripts/udp_burst_stand.py --server ... --client ... --pin 3 --hog --path tcp
    ./scripts/udp_burst_stand.py --path direct --label control

Путь `direct` - контроль: те же всплески прямо в приложение, без сервера и
клиента.

Без root стенд живет в user namespace, где ни у одного процесса нет
CAP_NET_ADMIN исходного пространства: и сервер, и приложение получают буфер
под потолком net.core.rmem_max хоста. Под root стенд создает только сетевое
пространство, а `--server-user` запускает s5core под этим uid без
capabilities, как в контейнере: источник и приложение остаются под root и
держат всплеск целиком, поэтому все отбросы принадлежат серверу и клиенту.

`--cut-native N` через N секунд после начала отбрасывает датаграммы сервера
к клиенту по native (nftables в том же пространстве): клиент перестает
слышать сервер, и ответы до конца прогона идут по TCP управляющего
соединения, через его очередь кадров.
"""

import argparse
import contextlib
import hashlib
import json
import math
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def stand_ports():
    # Reserve the complete set at once. The native port is shared by
    # TCP and UDP and must be distinct from the UDP echo origin.
    with contextlib.ExitStack() as stack:
        def reserve(kind, port=0):
            sock = stack.enter_context(socket.socket(socket.AF_INET, kind))
            sock.bind(("127.0.0.1", port))
            return sock.getsockname()[1]

        ports = [reserve(socket.SOCK_STREAM) for _ in range(4)]
        reserve(socket.SOCK_DGRAM, ports[0])
        return (*ports, reserve(socket.SOCK_DGRAM))


def wait_tcp(port, t=10):
    end = time.time() + t
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def rcvbuf_errors():
    total = 0
    lines = open("/proc/net/snmp").read().splitlines()
    for names, values in zip(lines, lines[1:]):
        if names.startswith("Udp: ") and values.startswith("Udp: "):
            total += int(values.split()[names.split().index("RcvbufErrors")])
            break
    try:
        for line in open("/proc/net/snmp6"):
            if line.startswith("Udp6RcvbufErrors"):
                total += int(line.split()[1])
    except OSError:
        pass
    return total


def backlog_drops():
    # Второй столбец softnet_stat - пакеты, отброшенные на полной очереди
    # приема CPU (netdev_max_backlog); счетчик общий для хоста.
    try:
        return sum(int(line.split()[1], 16) for line in open("/proc/net/softnet_stat"))
    except (OSError, IndexError, ValueError):
        return None


def metrics(port):
    try:
        body = urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
            f"http://127.0.0.1:{port}/metrics", timeout=3).read().decode()
    except OSError as e:
        return {"error": str(e)}
    out = {}
    for line in body.splitlines():
        if line.startswith(("s5core_native_udp_datagrams_total", "s5core_native_udp_route_events_total",
                            "s5core_native_udp_stream_drops_total", "s5core_udp_receive_buffer_drops_total")):
            name, val = line.rsplit(" ", 1)
            name = re.sub(r'otel_scope_\w+="[^"]*",?', "", name).replace(",}", "}").replace("{}", "")
            out[name] = float(val)
    return out


def sha256(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest() if path else None


def start(cmd, env, log, pin=None, user=None):
    if user is not None:
        cmd = ["setpriv", f"--reuid={user}", f"--regid={user}", "--clear-groups"] + cmd
    if pin is not None:
        cmd = ["taskset", "-c", str(pin)] + cmd
    return subprocess.Popen(cmd, env=dict(env, PATH=os.environ["PATH"]), stdout=log, stderr=log)


def stop(*procs):
    for p in procs:
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()


def cut_native(port, direction):
    # На входе, а не на выходе: отброс на выходе вернул бы серверу EPERM, и
    # ответ ушел бы по TCP раньше, чем клиент заметит потерю, как в сети.
    for cmd in (["add", "table", "inet", "stand"],
                ["add", "chain", "inet", "stand", "in", "{ type filter hook input priority 0; }"],
                ["add", "rule", "inet", "stand", "in", "udp",
                 "sport" if direction == "down" else "dport", str(port), "counter", "drop"]):
        subprocess.run(["nft"] + cmd, check=True)


def measure(cmd, a, port):
    # A failed or late rule must not turn a clean run into outage evidence.
    drops = 0
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as probe:
        try:
            if a.cut_native is not None:
                try:
                    _, err = probe.communicate(timeout=a.cut_native)
                except subprocess.TimeoutExpired:
                    cut_native(port, a.cut_direction)
                else:
                    raise RuntimeError(f"probe exited before --cut-native: {err.strip()}")
            stdout, stderr = probe.communicate(timeout=a.bursts * 10 + 60)
        finally:
            stop(probe)
        sys.stdout.write(stdout)
        if probe.returncode:
            raise RuntimeError(f"probe failed: {stderr.strip()}")
    if a.cut_native is not None:
        rules = json.loads(subprocess.check_output(["nft", "-j", "list", "chain", "inet", "stand", "in"]))
        drops = sum(e["counter"]["packets"] for entry in rules["nftables"]
                    for e in entry.get("rule", {}).get("expr", []) if "counter" in e)
        if not drops:
            raise RuntimeError("the cut did not intercept any native datagrams")
    return drops


@contextlib.contextmanager
def watch_queues(pid, native_port):
    """Keep per-socket peaks during the burst. The server stays up until the sampler joins."""
    from netwatch import socket_snapshot

    done = threading.Event()
    peaks = {}
    errors = []

    def sample():
        try:
            while not done.is_set():
                for kind, sockets in socket_snapshot(pid, native_port).items():
                    for row in sockets:
                        peak = peaks.setdefault((kind, row["inode"]),
                                                dict(kind=kind, peak_rx_bytes=0, drops=0, samples=0))
                        peak["peak_rx_bytes"] = max(peak["peak_rx_bytes"], row["rx_queue"])
                        peak["drops"] = max(peak["drops"], row["drops"])
                        peak["samples"] += 1
                done.wait(0.001)
        except Exception as err:
            errors.append(err)

    worker = threading.Thread(target=sample)
    worker.start()
    try:
        yield peaks
    finally:
        done.set()
        worker.join()
    if errors:
        raise RuntimeError("server queue sampling failed") from errors[0]
    if not peaks:
        raise RuntimeError("no UDP sockets observed for the server")


def run(a):
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("the burst stand requires an isolated loopback namespace")
    out = os.path.abspath(a.out)
    os.makedirs(out, exist_ok=True)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    psk = os.urandom(16).hex()
    obfs, plain, mport, cport, origin = stand_ports()
    senv = dict(PROXY_LISTEN_IP="127.0.0.1", PROXY_PORT=str(plain), OBFS_ENABLED="true",
                OBFS_PORT=str(obfs), OBFS_PSK=psk, UDP_PORT=str(obfs), METRICS_PORT=str(mport),
                METRICS_BIND_ADDR="127.0.0.1", REQUIRE_AUTH="false", ALLOW_PRIVATE_DEST="true", LOG_LEVEL="info")
    cenv = dict(CLIENT_LISTEN_ADDR=f"127.0.0.1:{cport}", SERVER_ADDR=f"127.0.0.1:{obfs}",
                OBFS_PSK=psk, TRANSPORT="obfs", UDP_NATIVE="true" if a.path == "native" else "false",
                GAME_PROFILE=a.game_profile or "", OPTIMISTIC_CONNECT=str(a.optimistic).lower(), LOG_LEVEL="info")
    if a.no_native_port:
        senv.pop("UDP_PORT")
    if a.server_profile:
        profile_dir = os.path.join(out, a.label + ".prof")
        if os.path.lexists(profile_dir):
            raise RuntimeError("use a new label for each profile")
        senv["S5_PROFILE_DIR"] = profile_dir
        if a.pin is not None:
            senv["GOMAXPROCS"] = "1"
    logs = {k: open(os.path.join(out, f"{a.label}-{k}.log"), "w") for k in ("server", "client", "origin")}
    procs = []
    hog = None
    try:
        procs.append(start([a.probe, "-echo", f"127.0.0.1:{origin}"], {}, logs["origin"]))
        socks = None
        if a.path != "direct":
            procs.append(start([a.server], senv, logs["server"], a.pin, a.server_user))
            if not wait_tcp(obfs):
                raise RuntimeError("server did not listen")
            socks = f"127.0.0.1:{plain}"
        if a.path in ("native", "tcp"):
            procs.append(start([a.client], cenv, logs["client"]))
            if not wait_tcp(cport):
                raise RuntimeError("client did not listen")
            socks = f"127.0.0.1:{cport}"
        if a.hog:
            hog = subprocess.Popen(["taskset", "-c", str(a.pin), sys.executable, "-c", "while True: pass"])
        time.sleep(0.5)
        before, backlog_before = rcvbuf_errors(), backlog_drops()
        report = os.path.join(out, f"{a.label}.probe.json")
        sampler = (watch_queues(procs[1].pid, int(senv.get("UDP_PORT", "0"))) if a.server_profile
                   else contextlib.nullcontext({}))
        with sampler as queues:
            drops = measure([a.probe, "-target", f"127.0.0.1:{origin}"] + (["-socks", socks] if socks else []) +
                            ["-bursts", str(a.bursts), "-burst-size", str(a.size), "-wave", str(a.wave),
                             "-wave-for", a.wave_for, "-tail", str(a.tail), "-tail-every", a.tail_every,
                             "-gap", a.gap, "-label", a.label, "-json", report], a, obfs)
        after, backlog_after = rcvbuf_errors(), backlog_drops()
        m = metrics(mport) if socks else {}
    finally:
        stop(hog, *reversed(procs))
        for f in logs.values():
            f.close()
    rep = json.load(open(report))
    if a.game_profile:
        with open(os.path.join(out, f"{a.label}-client.log")) as log:
            if not any(json.loads(line).get("game_profile") == a.game_profile for line in log if line.startswith("{")):
                raise RuntimeError("client did not confirm the requested game profile")
    server_log = open(os.path.join(out, f"{a.label}-server.log")).read().splitlines()
    result = {
        "label": a.label, "path": a.path, "pin": a.pin, "hog": a.hog, "cut_native": a.cut_native,
        "game_profile": a.game_profile, "optimistic": a.optimistic, "no_native_port": a.no_native_port,
        "cut_direction": a.cut_direction if a.cut_native is not None else None, "cut_drops": drops,
        "root": os.geteuid() == 0 and os.environ.get("UDP_BURST_STAND_NS") == "root", "server_user": a.server_user,
        "server_sha256": sha256(a.server), "client_sha256": sha256(a.client),
        "rmem_max": int(open("/proc/sys/net/core/rmem_max").read()),
        "rmem_default": int(open("/proc/sys/net/core/rmem_default").read()),
        "sent": rep["sent"], "lost": rep["lost"],
        "loss_pct": round(100 * rep["lost"] / max(1, rep["sent"]), 3),
        "per_burst_lost": [b["lost"] for b in rep["bursts"]],
        "per_burst_first_ms": [b.get("first_ms") if b["received"] else None for b in rep["bursts"]],
        "rcvbuf_errors": after - before,
        "backlog_drops": None if backlog_before is None or backlog_after is None else backlog_after - backlog_before,
        "socket_drops": [s for s in rep.get("sockets", []) if s["drops"]],
        "server_buffer_log": [l for l in server_log if "UDP receive buffer" in l],
        "metrics": m,
    }
    if a.server_profile:
        cpu_profile = os.path.join(profile_dir, "cpu.pprof")
        if not os.path.isfile(cpu_profile) or os.path.getsize(cpu_profile) == 0:
            raise RuntimeError("missing CPU profile, build the server with -tags profiling")
        result["server_queues"] = list(queues.values())
    with open(os.path.join(out, f"{a.label}.json"), "w") as summary:
        json.dump(result, summary, indent=1)
    print(f"{a.label}: netns RcvbufErrors +{result['rcvbuf_errors']}, backlog drops +{result['backlog_drops']}, "
          f"socket drops {[(s['owner'], s['drops']) for s in result['socket_drops']]}")
    for line in result["server_buffer_log"]:
        print(f"{a.label}: {line}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--server")
    p.add_argument("--client")
    p.add_argument("--probe", default=os.path.join(ROOT, "bin", "udpprobe"))
    p.add_argument("--label", required=True)
    p.add_argument("--out", default=os.path.join(ROOT, "bench", "burst"))
    p.add_argument("--path", choices=("native", "tcp", "plain", "direct"), default="native",
                   help="native: 0x84 через s5client, tcp: 0x83 через s5client, plain: 0x03 прямо в s5core, "
                        "direct: без прокси")
    p.add_argument("--bursts", type=int, default=20)
    p.add_argument("--size", type=int, default=928)
    p.add_argument("--wave", type=int, default=450)
    p.add_argument("--wave-for", default="5ms")
    p.add_argument("--tail", type=int, default=450)
    p.add_argument("--tail-every", default="500us")
    p.add_argument("--gap", default="2s")
    p.add_argument("--pin", type=int, help="CPU, к которому привязан s5core")
    p.add_argument("--hog", action="store_true", help="занять тот же CPU циклом, нужен --pin")
    p.add_argument("--server-user", type=int, help="uid, под которым идет s5core без capabilities, только под root")
    p.add_argument("--cut-native", type=float, metavar="N",
                   help="drop one direction of native UDP after N seconds")
    p.add_argument("--cut-direction", choices=("up", "down"), help="client to server (up) or server to client (down)")
    p.add_argument("--game-profile", choices=("low-latency", "stable-route"))
    p.add_argument("--optimistic", action="store_true", help="reply to the client before the tunnel is ready")
    p.add_argument("--server-profile", action="store_true",
                   help="collect queue peaks and server CPU samples (requires -tags profiling)")
    p.add_argument("--no-native-port", action="store_true", help="request native UDP from a TCP-only server")
    a = p.parse_args()
    if a.hog and a.pin is None:
        p.error("--hog needs --pin")
    if a.path != "direct" and not a.server or a.path in ("native", "tcp") and not a.client:
        p.error(f"--path {a.path} needs --server" + (" and --client" if a.path in ("native", "tcp") else ""))
    if (a.cut_native is not None or a.game_profile or a.no_native_port) and a.path != "native":
        p.error("cut, game profile and no-native-port options need --path native")
    if a.cut_native is not None and (a.no_native_port or not math.isfinite(a.cut_native) or a.cut_native < 0):
        p.error("--cut-native needs an enabled native port and a finite nonnegative delay")
    if a.cut_direction and a.cut_native is None:
        p.error("--cut-direction needs --cut-native")
    a.cut_direction = a.cut_direction or "down"
    if a.optimistic and a.path not in ("native", "tcp"):
        p.error("--optimistic needs an s5client path")
    if a.bursts <= 0 or not a.label or os.path.basename(a.label) != a.label:
        p.error("use a positive burst count and a single filename component as label")
    if a.path == "direct":
        if a.server_profile:
            p.error("--server-profile needs a server path")
        a.server = a.client = None
    root = os.geteuid() == 0
    if a.server_user is not None and not root:
        p.error("--server-user needs root")
    if "UDP_BURST_STAND_NS" not in os.environ:
        env = dict(os.environ, UDP_BURST_STAND_NS="root" if root else "user")
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
            env.pop(k, None)
        sys.exit(subprocess.call(["unshare", "-n" if root else "-Urn", sys.executable] + sys.argv, env=env))
    run(a)


if __name__ == "__main__":
    main()
