#!/usr/bin/env python3
"""Replay identical synthetic UDP ticks through bounded recovery policies.

No sockets, game data or protocol changes. Times are one-way milliseconds.
The budget counts fixed-size payloads. Real headers and CPU cost are extra.
"""

import math
import random

HZ = 64
TICK = 1000 / HZ
SIZE = 200
SECONDS = 600
TRIALS = 4
INF = math.inf
CASES = ("clean", "jitter", "iid1", "iid5", "burst5", "changing")
POLICIES = ("plain", "fec8", "fec4", "adaptive", "copy", "independent")


def link(case, seed):
    """Original and simultaneous extra arrival times on a single path."""
    rng = random.Random(seed)
    primary, extra = [], []
    bad = False
    for i in range(HZ * SECONDS):
        mode = case
        if mode == "changing":
            mode = ("clean", "iid1", "iid5", "burst5")[i // (30 * HZ) % 4]
        burst = mode == "burst5"
        if burst:
            bad = rng.random() < (0.75 if bad else 0.05 / (4 * 0.95))
        else:
            bad = False
        spike = 80 if mode == "jitter" and rng.random() < 0.02 else 0
        loss = {"iid1": 0.01, "iid5": 0.05}.get(mode, 0)
        for out in primary, extra:
            arrival = i * TICK + 25 + rng.uniform(-3, 3) + spike
            out.append(INF if bad or rng.random() < loss else arrival)
    return primary, extra


def groups(policy, primary):
    """Use only four seconds of observations ending one second in the past."""
    for start in range(0, len(primary), HZ):
        size = 8 if policy == "fec8" else 4
        if policy == "adaptive":
            past = primary[max(0, start - 5 * HZ):max(0, start - HZ)]
            if INF not in past:
                continue
            size = 4 if past.count(INF) >= 0.02 * len(past) else 8
        for first in range(start, start + HZ, size):
            yield range(first, first + size)


def important(first):
    # Rotate through all positions in a parity group, independent of loss.
    return first + (first // 4) % 4


def recover(policy, data, primary, extra, other):
    # A sequence slot holds only the first valid copy. No head-of-line wait.
    best = primary.copy()
    sent = 0
    if policy != "plain":
        for block in groups(policy, primary):
            sent += 1
            if policy in ("copy", "independent"):
                # One in four ticks is marked important before transmission.
                i = important(block.start)
                other_copy = extra[i] if policy == "copy" else other[i]
                best[i] = min(primary[i], other_copy)
                continue
            parity = 0
            for i in block:
                parity ^= data[i]
            # One parity packet can improve only the last arrival, including
            # one lost packet. A second missing member prevents recovery.
            last = max(block, key=primary.__getitem__)
            arrived = extra[block.stop - 1]
            reconstructed = parity
            for i in block:
                if i != last:
                    arrived = max(arrived, primary[i])
                    reconstructed ^= data[i]
            if arrived < primary[last]:
                if reconstructed != data[last]:
                    raise ValueError("invalid recovered payload")
                best[last] = arrived
    if 4 * sent > len(data):
        raise ValueError("payload overhead exceeded 25 percent")
    return best, sent


def score(best, sent):
    lost = missed50 = missed100 = important50 = reordered = 0
    next_arrival = INF
    for i in reversed(range(len(best))):
        age = best[i] - i * TICK
        lost += age == INF
        missed50 += age > 50
        missed100 += age > 100
        important50 += i == important(i - i % 4) and age > 50
        reordered += next_arrival < best[i] < INF
        next_arrival = min(next_arrival, best[i])
    return sent, lost, missed50, missed100, 4 * important50, reordered


def main():
    print("case,policy,extra_pct,lost_pct,miss50_pct,miss100_pct,"
          "important_miss50_pct,after_newer_pct")
    n = HZ * SECONDS
    rng = random.Random(20261221)
    data = [rng.getrandbits(8 * SIZE) for _ in range(n)]
    for case in CASES:
        totals = {p: [0] * 6 for p in POLICIES}
        for seed in range(TRIALS):
            primary, extra = link(case, seed)
            other, _ = link(case, seed + TRIALS)
            for p in POLICIES:
                metrics = score(*recover(p, data, primary, extra, other))
                totals[p] = [a + b for a, b in zip(totals[p], metrics)]
        for p, counts in totals.items():
            values = [f"{100 * count / (n * TRIALS):.4f}" for count in counts]
            print(",".join([case, p, *values]))


if __name__ == "__main__":
    main()
