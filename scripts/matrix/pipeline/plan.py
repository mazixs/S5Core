"""Benchmark plan: TOML in, validated plan and the cells it expands to out."""

import copy
import hashlib
import json
import os
import tomllib

from .util import cpu_list, seconds

TRANSPORTS = ("plain", "obfs", "wss")
AUTHS = ("none", "member", "password", "fallback")
# The server port a tunnel's client-server leg uses; netem shapes only it.
TUNNEL_PORT = {"obfs": 41443, "wss": 41444}
# Plain SOCKS5 is shaped by the generator's address instead: its UDP relay port
# is chosen per association, and a port filter would leave the datagrams out.
CLIENT_IP = "127.0.0.2"
# The client's warm spare (PREWARM) stays a server session until its age, at
# most 10 s (prewarmAgeMax in internal/s5client/prewarm.go); a cell waits that
# long for the sessions to close before it calls one unclosed.
SPARE_LINGER = 12

DEFAULTS = {
    "auth": "member",
    "scale": 1.0,
    "warmup": True,
    "flush": "60s",
    "slow_ms": 0,
    "scenario_timeout": "5m",
    "hang_grace": "30s",
    "max_errors_in_row": 50,
    "server_procs": 4,
    "client_procs": 4,
    "gen_procs": 4,
    "settle": "5s",
    "sample_s": 0,
    "cell_timeout": "auto",
    "retries": 2,
    "min_pairs": 3,
    "soak": "300s",
    "workers": 32,
    "idle": "75s",
    "capture": False,
    "capture_packets": 200000,
}
# Settings kept out of DEFAULTS: only a plan that sets one carries it, so the
# hash of plans written before them stays the same.
OPTIONAL = {"gauges_ms": 0, "leg_tap": False}
GUARD = {"max_foreign_cores": 1.5, "load_wait": "120s", "min_free_mb": 1024}
# network = "wan": the server and the origins on one remote host, client and generator on another, over ssh.
WAN = {"server": None, "client": None, "server_ip": None, "server_arch": "amd64", "client_arch": "arm64",
       "server_dir": "/root/s5bench", "client_dir": "/opt/tmp/s5bench", "server_memory_max": "300M",
       "origin_memory_max": "256M", "max_foreign_cores": 0}
ARCHES = ("amd64", "arm64", "arm", "386", "mipsle", "mips")
SERIES_KEYS = {"name", "title", "network", "variants", "transports", "rounds", "only", "kind", "env", "compare", "group"} | set(DEFAULTS) | set(OPTIONAL)
QUEUES = ("fifo", "fq_codel")
VARIANT_KEYS = {"direct", "ref", "patch", "env", "title"}


class PlanError(Exception):
    pass


def _env(d, where):
    out = {"server": {}, "client": {}}
    for side, kv in (d or {}).items():
        if side not in out:
            raise PlanError(f"{where}: env.{side} - only env.server and env.client exist")
        out[side] = {str(k): str(v) for k, v in kv.items()}
    return out


def _merge_env(*envs):
    out = {"server": {}, "client": {}}
    for e in envs:
        for side in out:
            out[side].update(e[side])
    return out


def _settings(base, over, where):
    s = dict(base)
    for k, v in over.items():
        if k not in DEFAULTS and k not in OPTIONAL:
            continue
        s[k] = v
    if s.get("gauges_ms", 0) and not 50 <= s["gauges_ms"] <= 60000:
        raise PlanError(f"{where}: gauges_ms is a scrape interval from 50 to 60000 ms, or 0 for none")
    for k in ("scenario_timeout", "hang_grace", "settle", "flush", "soak", "idle"):
        try:
            seconds(s[k])
        except ValueError as e:
            raise PlanError(f"{where}: {k}: {e}") from None
    if s["cell_timeout"] != "auto":
        seconds(s["cell_timeout"])
    auths = s["auth"] if isinstance(s["auth"], list) else [s["auth"]]
    for a in auths:
        if a not in AUTHS:
            raise PlanError(f"{where}: auth {a!r} - one of {', '.join(AUTHS)}")
    s["auth"] = auths
    return s


def load(path):
    with open(path, "rb") as f:
        raw = tomllib.load(f)
    return resolve(raw, os.path.dirname(os.path.abspath(path)))


def resolve(raw, base_dir):
    known = {"name", "description", "base", "candidate", "defaults", "env", "variants", "cpus", "guard", "wan", "series"}
    for k in raw:
        if k not in known:
            raise PlanError(f"unknown top-level key {k!r}")
    for k in ("name", "base", "candidate", "variants", "series"):
        if k not in raw:
            raise PlanError(f"missing {k!r}")
    for k in raw.get("defaults", {}):
        if k not in DEFAULTS and k not in OPTIONAL:
            raise PlanError(f"defaults: unknown key {k!r}")
    for k in raw.get("guard", {}):
        if k not in GUARD:
            raise PlanError(f"guard: unknown key {k!r}")
    defaults = _settings(DEFAULTS, raw.get("defaults", {}), "defaults")
    env = _env(raw.get("env"), "env")

    variants = {}
    for name, v in raw["variants"].items():
        for k in v:
            if k not in VARIANT_KEYS:
                raise PlanError(f"variants.{name}: unknown key {k!r}")
        direct = bool(v.get("direct", False))
        if direct == ("ref" in v):
            raise PlanError(f"variants.{name}: set either direct = true or ref")
        patch = v.get("patch")
        if patch:
            patch = os.path.normpath(os.path.join(base_dir, patch))
            if not os.path.isfile(patch):
                raise PlanError(f"variants.{name}: patch {patch} not found")
        variants[name] = {"direct": direct, "ref": v.get("ref"), "patch": patch, "env": _env(v.get("env"), f"variants.{name}"), "title": v.get("title", name)}
    for k in ("base", "candidate"):
        if raw[k] not in variants or variants[raw[k]]["direct"]:
            raise PlanError(f"{k} {raw[k]!r} must name a variant with ref")

    cpus = raw.get("cpus", {})
    avail = os.sched_getaffinity(0)
    for k, v in cpus.items():
        for spec in v if isinstance(v, list) else [v]:
            missing = cpu_list(spec) - avail
            if missing:
                raise PlanError(f"cpus.{k}: CPUs {sorted(missing)} are not available here")
    guard = dict(GUARD) | raw.get("guard", {})
    wan = _wan(raw.get("wan"))

    series, names = [], set()
    for i, s in enumerate(raw["series"]):
        where = f"series[{i}]"
        for k in s:
            if k not in SERIES_KEYS:
                raise PlanError(f"{where}: unknown key {k!r}")
        name = s.get("name") or ""
        if not name or "/" in name or name in names:
            raise PlanError(f"{where}: name must be unique and without '/'")
        names.add(name)
        where = f"series {name}"
        st = _settings(defaults, s, where)
        net = s.get("network", "loopback")
        if net == "wan" and not wan:
            raise PlanError(f"{where}: network = 'wan' needs a [wan] section")
        if net not in ("loopback", "wan"):
            keys = {"rtt_ms", "loss_pct", "rate_mbit", "loss_burst", "loss_outage_ms", "delay_jitter_ms", "delay_spike_ms", "delay_spike_len_ms", "delay_spike_pct", "udp_blackout_after_s", "udp_blackout_for_s",
                    "uplink_mbit", "queue_kb", "queue", "wake_delay_ms"}
            if not isinstance(net, dict) or set(net) - keys:
                raise PlanError(f"{where}: network is 'loopback', 'wan' or {{{', '.join(sorted(keys))}}}")
            n = {"rtt_ms": float(net.get("rtt_ms", 0)), "loss_pct": float(net.get("loss_pct", 0)), "rate_mbit": float(net.get("rate_mbit", 0))}
            # Only when set: an absent key keeps the hash of plans written before it.
            if "loss_burst" in net:
                n["loss_burst"] = float(net["loss_burst"])
                if n["loss_burst"] < 1 or not 0 < n["loss_pct"] < 100:
                    raise PlanError(f"{where}: loss_burst is a mean burst of at least 1 packet and needs 0 < loss_pct < 100")
            if "loss_outage_ms" in net:
                n["loss_outage_ms"] = float(net["loss_outage_ms"])
                if n["loss_outage_ms"] <= 0 or not 0 < n["loss_pct"] < 100 or "loss_burst" in net:
                    raise PlanError(f"{where}: loss_outage_ms is a mean outage above 0 ms, needs 0 < loss_pct < 100 and excludes loss_burst")
            if "delay_jitter_ms" in net:
                n["delay_jitter_ms"] = float(net["delay_jitter_ms"])
                if not 0 < n["delay_jitter_ms"] <= n["rtt_ms"] / 2:
                    raise PlanError(f"{where}: delay_jitter_ms is above 0 and at most half of rtt_ms (one pass through lo)")
            blackout = {k for k in ("udp_blackout_after_s", "udp_blackout_for_s") if k in net}
            if blackout:
                n |= {k: float(net.get(k, 0)) for k in blackout}
                if blackout != {"udp_blackout_after_s", "udp_blackout_for_s"} or n["udp_blackout_after_s"] < 0 or n["udp_blackout_for_s"] <= 0:
                    raise PlanError(f"{where}: UDP blackout needs after_s >= 0 and for_s > 0")
            spike = {k for k in ("delay_spike_ms", "delay_spike_len_ms", "delay_spike_pct") if k in net}
            if spike:
                n |= {k: float(net.get(k, 0)) for k in ("delay_spike_ms", "delay_spike_len_ms", "delay_spike_pct")}
                if spike != {"delay_spike_ms", "delay_spike_len_ms", "delay_spike_pct"} or n["delay_spike_ms"] <= 0 or n["delay_spike_len_ms"] <= 0 or not 0 < n["delay_spike_pct"] < 100:
                    raise PlanError(f"{where}: a spike needs delay_spike_ms and delay_spike_len_ms above 0 and 0 < delay_spike_pct < 100")
                if "loss_outage_ms" in net:
                    raise PlanError(f"{where}: spikes and loss_outage_ms both change the leg in time; set one")
            uplink = {k for k in ("uplink_mbit", "queue_kb", "queue") if k in net}
            if uplink:
                n |= {"uplink_mbit": float(net.get("uplink_mbit", 0)), "queue_kb": float(net.get("queue_kb", 0)), "queue": net.get("queue", "fifo")}
                if n["uplink_mbit"] <= 0 or n["queue_kb"] <= 0 or n["queue"] not in QUEUES:
                    raise PlanError(f"{where}: an uplink bottleneck needs uplink_mbit and queue_kb above 0, queue one of {', '.join(QUEUES)}")
                if n["rate_mbit"] or n.keys() & {"loss_outage_ms", "delay_spike_ms"}:
                    raise PlanError(f"{where}: uplink_mbit shapes one direction; it excludes rate_mbit, loss_outage_ms and spikes")
            if "wake_delay_ms" in net:
                n["wake_delay_ms"] = float(net["wake_delay_ms"])
                if n["wake_delay_ms"] <= 0 or n.keys() & {"loss_outage_ms", "delay_spike_ms", "uplink_mbit"}:
                    raise PlanError(f"{where}: wake_delay_ms is above 0 and excludes loss_outage_ms, spikes and uplink_mbit, which change the same netem")
            net = n
        vs = s.get("variants", list(variants))
        for v in vs:
            if v not in variants:
                raise PlanError(f"{where}: variant {v!r} is not defined")
        ts = s.get("transports", ["obfs", "wss"])
        for t in ts:
            if t not in TRANSPORTS:
                raise PlanError(f"{where}: transport {t!r} - one of {', '.join(TRANSPORTS)}")
            if t == "plain" and st["auth"] != ["none"]:
                raise PlanError(f"{where}: plain SOCKS5 runs only with auth = 'none' (the generator does not send a password)")
        rounds = int(s.get("rounds", 1))
        if rounds < 1:
            raise PlanError(f"{where}: rounds must be at least 1")
        kind = s.get("kind", "probe")
        if kind not in ("probe", "soak"):
            raise PlanError(f"{where}: kind is 'probe' or 'soak'")
        only = s.get("only", [])
        if isinstance(only, str):
            only = [x for x in only.split(",") if x]
        tunnel = [v for v in vs if not variants[v]["direct"]]
        group = s.get("group")
        if group is not None:
            if not isinstance(group, str) or not group or "/" in group:
                raise PlanError(f"{where}: group is a name without '/'")
            if net in ("loopback", "wan"):
                raise PlanError(f"{where}: only netem series run as a group")
        # A group runs unpinned: its cells share the machine, not CPU sets.
        if net not in ("loopback", "wan") and group is None:
            if any(variants[v]["direct"] for v in vs) and "raw" not in cpus:
                raise PlanError(f"{where}: a netem series with a direct variant needs cpus.raw")
            for t in ts:
                sets = cpus.get(t)
                need = len(tunnel) if len(tunnel) * len(st["auth"]) > len(sets or []) else len(tunnel) * len(st["auth"])
                if not isinstance(sets, list) or len(sets) < need:
                    raise PlanError(f"{where}: netem runs cells of one round in parallel; cpus.{t} needs at least {need} sets")
        compare = s.get("compare")
        if compare is None:
            compare = [[raw["base"], raw["candidate"]]] if raw["base"] in vs and raw["candidate"] in vs else []
        for pair in compare:
            if len(pair) != 2 or any(p not in vs or variants[p]["direct"] for p in pair):
                raise PlanError(f"{where}: compare pairs name two tunnel variants of this series")
        series.append({
            "name": name, "title": s.get("title", name), "network": net, "variants": vs, "transports": ts,
            "rounds": rounds, "only": only, "kind": kind, "settings": st, "compare": compare,
            "env": _merge_env(env, _env(s.get("env"), where)),
            # Only when set: an absent key keeps the hash of plans written before it.
            **({"group": group} if group else {}),
        })
    groups = {}
    for s in series:
        if "group" in s:
            groups.setdefault(s["group"], set()).add(s["rounds"])
    for g, rounds in groups.items():
        if g in names:
            raise PlanError(f"group {g!r} has the name of a series")
        if len(rounds) > 1:
            raise PlanError(f"group {g}: its series need the same number of rounds")
    plan = {
        "name": raw["name"], "description": raw.get("description", ""), "base": raw["base"], "candidate": raw["candidate"],
        "variants": variants, "cpus": cpus, "guard": guard, "series": series,
    }
    if wan:
        plan["wan"] = wan
    plan["hash"] = digest(plan)
    for b in expand(plan):
        for c in b["cells"]:
            if why := blackout_problem(c):
                over = "" if c["direct"] else f" over {c['transport']}"
                raise PlanError(f"series {c['series']}: UDP blackout on variant {c['variant']}{over}: {why}")
    return plan


# strconv.ParseBool, which reads the client's UDP_NATIVE.
GO_TRUE = ("1", "t", "T", "TRUE", "true", "True")


def blackout_problem(c):
    """Why a cell cannot drop its native UDP leg, or None. The plan refuses such
    a cell before the run; the cell checks again before it shapes lo."""
    net = c["network"]
    if not isinstance(net, dict) or "udp_blackout_after_s" not in net:
        return None
    if c["direct"] or c["shape"] == "all":
        return "a direct cell has no native UDP leg, and its lo root is a classless netem that takes no filter; list only native UDP variants"
    if c["transport"] not in TUNNEL_PORT:
        return f"{c['transport']} has no native UDP leg: only s5client over obfs or wss sends 0x84"
    port = c["env"]["server"].get("UDP_PORT", "")
    if not (port.isascii() and port.isdigit() and 1 <= int(port) <= 65535):
        return f"env.server.UDP_PORT must be the native UDP port from 1 to 65535, got {port!r}"
    if c["env"]["client"].get("UDP_NATIVE") not in GO_TRUE:
        return "env.client.UDP_NATIVE is not true: the client stays on 0x83 and the blackout drops nothing"
    return None


def _wan(raw):
    if raw is None:
        return None
    for k in raw:
        if k not in WAN and k != "client_port":
            raise PlanError(f"wan: unknown key {k!r}")
    w = dict(WAN) | raw
    # Only when set, like the netem keys: two runs sharing one client host need
    # two ports, and an absent key keeps the hash of plans written before it.
    if "client_port" in w and not (isinstance(w["client_port"], int) and 1024 <= w["client_port"] <= 65535):
        raise PlanError("wan: client_port is a port number from 1024 to 65535")
    for k in ("server", "client"):
        if not w[k]:
            raise PlanError(f"wan: {k} (an ssh target) is required")
    if not w["server_ip"]:
        w["server_ip"] = w["server"].rsplit("@", 1)[-1]
    for k in ("server_arch", "client_arch"):
        if w[k] not in ARCHES:
            raise PlanError(f"wan: {k} {w[k]!r} - one of {', '.join(ARCHES)}")
    for k in ("server_dir", "client_dir"):
        # Staging wipes these directories: they must be ours by name.
        if not w[k].startswith("/") or "s5bench" not in os.path.basename(w[k].rstrip("/")):
            raise PlanError(f"wan: {k} must be an absolute path whose last part contains 's5bench'")
    return w


def digest(plan):
    body = {k: v for k, v in plan.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()[:16]


def cell_id(series, variant, transport, auth, rnd, direct):
    if direct:
        return f"{series}/{variant}-r{rnd}"
    return f"{series}/{variant}-{transport}-{auth}-r{rnd}"


def expand(plan, only_series=None):
    """Batches in run order. A batch is the unit that runs at once and is
    retried or resumed whole: a netem round (its cells share the machine) or a
    single loopback cell. A netem round with more tunnel cells than CPU sets
    runs one auth mode at a time, so the variants it compares stay concurrent.
    The netem series of one group share a batch per round and run unpinned:
    for light scenarios, where running them one by one only costs time."""
    batches, grouped = [], {}
    for s in plan["series"]:
        if only_series and s["name"] not in only_series:
            continue
        netem = s["network"] not in ("loopback", "wan")
        direct = [v for v in s["variants"] if plan["variants"][v]["direct"]]
        tunnel = [v for v in s["variants"] if not plan["variants"][v]["direct"]]
        auths = s["settings"]["auth"]
        if "group" in s:
            g = s["group"]
            if g not in grouped:
                grouped[g] = [{"id": f"{g}/r{r}", "series": g, "round": r, "cells": []} for r in range(1, s["rounds"] + 1)]
                batches += grouped[g]
            for b in grouped[g]:
                r = b["round"]
                b["cells"] += [_cell(plan, s, v, "direct", "none", r, None) for v in direct]
                b["cells"] += [_cell(plan, s, v, t, a, r, None) for t in s["transports"] for v in tunnel for a in auths]
            continue
        for r in range(1, s["rounds"] + 1):
            if not netem:
                # WAN cells run one at a time too; their CPUs are on the remote hosts.
                cpus = plan["cpus"].get("loopback") if s["network"] == "loopback" else None
                cells = [_cell(plan, s, v, "direct", "none", r, cpus) for v in direct]
                cells += [_cell(plan, s, v, t, a, r, cpus) for t in s["transports"] for v in tunnel for a in auths]
                if r % 2 == 0:
                    cells.reverse()
                batches += [{"id": c["id"], "series": s["name"], "round": r, "cells": [c]} for c in cells]
                continue
            fits = all(len(tunnel) * len(auths) <= len(plan["cpus"].get(t) or []) for t in s["transports"])
            groups = [auths] if fits else [[a] for a in (auths if r % 2 else auths[::-1])]
            for g, au in enumerate(groups):
                cells = [_cell(plan, s, v, "direct", "none", r, plan["cpus"].get("raw")) for v in direct] if g == 0 else []
                for t in s["transports"]:
                    sets = plan["cpus"][t]
                    slots = [(v, a) for v in tunnel for a in au]
                    for i, (v, a) in enumerate(slots):
                        cells.append(_cell(plan, s, v, t, a, r, sets[(i + r) % len(slots)]))
                _disjoint(cells, s["name"])
                bid = f"{s['name']}/r{r}" if fits else f"{s['name']}/r{r}-{au[0]}"
                batches.append({"id": bid, "series": s["name"], "round": r, "cells": cells})
    return batches


def _disjoint(cells, series):
    seen = {}
    for c in cells:
        for cpu in (cpu_list(c["cpus"]) if c["cpus"] else ()):
            if cpu in seen:
                raise PlanError(f"series {series}: cells {seen[cpu]} and {c['id']} would share CPU {cpu}")
            seen[cpu] = c["id"]


def _cell(plan, s, variant, transport, auth, rnd, cpus):
    v = plan["variants"][variant]
    direct = v["direct"]
    env = _merge_env(s["env"], v["env"])
    net = s["network"]
    scope = None
    if net not in ("loopback", "wan"):
        scope = "all" if direct else CLIENT_IP if transport == "plain" else TUNNEL_PORT[transport]
    return {
        "id": cell_id(s["name"], variant, transport, auth, rnd, direct),
        "series": s["name"], "variant": variant, "transport": transport, "auth": auth if not direct else "none",
        "round": rnd, "direct": direct, "kind": s["kind"], "network": net, "shape": scope, "cpus": cpus,
        "only": s["only"], "settings": copy.deepcopy(s["settings"]), "env": env,
    }


def cell_timeout(cell, n_scenarios):
    """Outer bound of one cell: each scenario's budget and grace, plus setup,
    warmup and settle. It only catches what the inner bounds did not."""
    st = cell["settings"]
    if st["cell_timeout"] != "auto":
        return seconds(st["cell_timeout"])
    per = seconds(st["scenario_timeout"]) + seconds(st["hang_grace"])
    if cell["kind"] == "soak":
        body = max(seconds(st["soak"]), seconds(st["idle"])) + per
    else:
        body = max(1, n_scenarios) * per
    # A WAN cell also starts and stops everything over ssh.
    return body + 120 + seconds(st["settle"]) + SPARE_LINGER + (60 if cell["network"] == "wan" else 0)
