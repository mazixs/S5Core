#!/usr/bin/env python3
"""Show the longest completed TCP reads in one private S5Core incident."""

import argparse
from collections import defaultdict
from datetime import datetime
import heapq
import json
from pathlib import Path

MS = 1_000_000
SUFFIX = ".manifest.json"
COUNTERS = ("bytes_received", "bytes_sent", "bytes_retrans", "total_retrans_segments",
            "timeout_episodes", "rwnd_limited_us", "sndbuf_limited_us")


def ms(ns):
    return round(ns / MS, 3)


def bracket(samples, start, end, interval):
    """Use only the closest surrounding samples, including unavailable ones."""
    before = max((x for x in samples if x[0] <= start), key=lambda x: x[0], default=None)
    after = min((x for x in samples if x[0] >= end), key=lambda x: x[0], default=None)
    if not before or not after or not before[1] or not after[1]:
        return None
    if start - before[0] > 2 * interval or after[0] - end > 2 * interval:
        return None
    left, right = before[1], after[1]
    delta = {}
    for key in COUNTERS:
        a, b = left.get(key), right.get(key)
        delta[key] = b - a if type(a) is int and type(b) is int and b >= a >= 0 else None
    return dict(start_ms=ms(before[0]), end_ms=ms(after[0]), delta=delta,
                rtt_us=[int(x["rtt_us"]) if "rtt_us" in x else None for x in (left, right)])


def summarize(path, min_ms=100, limit=20, flow=None):
    if not path.name.endswith(SUFFIX) or min_ms < 100 or not 1 <= limit <= 100:
        raise ValueError
    manifest = json.loads(path.read_bytes())
    window, limits = manifest["window"], manifest["limits"]
    if manifest["schema"] != 5 or not 0 < limits.get("read_wait_ns", 0) <= min_ms * MS:
        raise ValueError
    flows = {int(f["flow"]): f for f in manifest["flows"]}
    if flow is not None and flow not in flows:
        raise ValueError
    samples, writes = defaultdict(list), defaultdict(list)
    longest = []
    count = 0
    seq = window.get("first_seq", 1) - 1
    events = path.with_name(path.name.removesuffix(SUFFIX) + ".events.jsonl")
    last_utc = None
    with events.open("rb") as lines:
        for line in lines:
            event = json.loads(line)
            seq += 1
            last_utc = event["utc"]
            if event["seq"] != seq or (seq == window.get("first_seq") and last_utc != window["start_utc"]):
                raise ValueError
            fid, kind = int(event["flow"]), event["kind"]
            if not fid or kind not in ("socket", "stage"):
                continue
            leg = flows[fid]["leg"]
            if leg not in ("outer", "application", "target") or leg != event["leg"]:
                raise ValueError
            data, end = event["data"], int(event["elapsed_ns"])
            if kind == "socket":
                if leg == "outer":
                    samples[fid].append((end, data.get("tcp") if data["available"] else None))
                continue
            duration = int(data["duration_ns"])
            if data["boundary"] == "transport_write" and data["slow"]:
                writes[fid].append((end - duration, end))
            if (data["boundary"] != "transport_read" or duration < min_ms * MS or data["bytes"] <= 0
                    or (flow is not None and flow != fid)):
                continue
            count += 1
            heapq.heappush(longest, (duration, seq, fid, end, last_utc, int(data["bytes"])))
            if len(longest) > limit:
                heapq.heappop(longest)
    if seq != window.get("last_seq", 0) or last_utc != window.get("end_utc"):
        raise ValueError
    waits = []
    for duration, _, fid, end, utc, size in sorted(longest, reverse=True):
        start = end - duration
        outer = int(flows[fid].get("outer_flow", fid))
        stamp = datetime.fromisoformat(utc.replace("Z", "+00:00"))
        slow = {i: sum(a < end and b > start for a, b in writes[i]) for i in {fid, outer}}
        waits.append(dict(flow=fid, leg=flows[fid]["leg"], outer_flow=outer,
                          end_utc=stamp.isoformat(timespec="microseconds"), start_ms=ms(start),
                          end_ms=ms(end), wait_ms=ms(duration), bytes_read=size,
                          overlapping_slow_writes=slow,
                          outer_tcp=bracket(samples[outer], start, end, limits["sample_interval_ns"])))
    selection = manifest["health"]["selection"]
    return dict(matching_reads=count, truncated=bool(window["truncated"]),
                lost_records=int(window["lost_before_capture"]),
                early_shutdown=bool(window["shutdown_before_post_end"]),
                omitted_flows_in_run=int(selection["omitted_rate"]) + int(selection["omitted_active"]),
                waits=waits)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--min-ms", type=int, default=100, help="minimum wait in ms (at least 100)")
    parser.add_argument("--limit", type=int, default=20, help="longest waits to show (1 to 100)")
    parser.add_argument("--flow", type=int, help="one flow number from this manifest")
    args = parser.parse_args()
    try:
        result = summarize(args.manifest, args.min_ms, args.limit, args.flow)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
        parser.error("check options and the matching schema 5 incident files recorded "
                     "with S5_DIAGNOSTICS_READ_WAITS=1")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
