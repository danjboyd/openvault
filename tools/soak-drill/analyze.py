#!/usr/bin/env python3
"""Read a soak run's samples (procs.tsv, disk.tsv, ops.tsv in OUTDIR) and
report, per process, whether resident memory or open files keep growing.

The run is cut in thirds. A process is flagged when its median memory in
the last third exceeds the first third's by more than 10% and 4 MiB *and*
is still rising across the last third (it hasn't levelled off), or when
its open files in the last third exceed the first third's most by more
than 3. Operations fail the run above 0.1% failures. Storage growth is
reported per acknowledged write (it is expected: the store and the audit
log only append).

The store and the keeper are judged per write instead: the store holds
every record in memory and the keeper a guarded leaf hash per record
(src/ledger.rs), so both grow with each write by design. They are flagged
only when their memory grows by more than PER_WRITE bytes per write
acknowledged between the first and last thirds.

    analyze.py OUTDIR
"""
import statistics
import sys
from collections import defaultdict

out = sys.argv[1]


def rows(name):
    with open(f"{out}/{name}") as f:
        lines = [l.rstrip("\n").split("\t") for l in f if l.strip()]
    return lines[1:] if lines and lines[0][0] == "time" else lines


def slope(pts):
    """Least-squares slope of (t, y) points, per hour."""
    if len(pts) < 3:
        return 0.0
    mt = statistics.fmean(t for t, _ in pts)
    my = statistics.fmean(y for _, y in pts)
    den = sum((t - mt) ** 2 for t, _ in pts)
    return 0.0 if den == 0 else sum((t - mt) * (y - my) for t, y in pts) / den * 3600


# Memory each write may add, by role (measured over 6 h: about 585 B in the store,
# about 240 B in the keeper; the budget leaves room for allocator slack).
PER_WRITE = {"store": 1024, "keeper": 512, "collect": 1024}
# Allocator steps: RSS moves in pages and arenas, so a short run with few
# writes can show a few hundred KB of growth that is not per write.
SLACK = 1 << 20

writes_at = []
for t, name, okc, _ in rows("ops.tsv"):
    if name in ("write", "rotate"):
        writes_at.append((int(t), int(okc)))


def writes_between(t0, t1):
    return sum(n for t, n in writes_at if t0 < t <= t1)


procs = defaultdict(list)
for t, p, rss, fds in rows("procs.tsv"):
    procs[p].append((int(t), int(rss or 0), int(fds or 0)))

problems = []
print(f"{'process':<20} {'samples':>7} {'rss first':>10} {'rss last':>10} {'last-third slope':>17} {'fds first':>9} {'fds last':>8}")
for p in sorted(procs):
    s = sorted(procs[p])
    n = len(s)
    if n < 6:
        problems.append(f"{p}: only {n} samples")
        continue
    a, z = s[: n // 3], s[-(n // 3):]
    r0 = statistics.median(r for _, r, _ in a)
    r1 = statistics.median(r for _, r, _ in z)
    sl = slope([(t, r) for t, r, _ in z])
    f0 = max(f for _, _, f in a)
    f1 = max(f for _, _, f in z)
    print(f"{p:<20} {n:>7} {r0/1024:>8.1f}MB {r1/1024:>8.1f}MB {sl/1024:>13.2f}MB/h {f0:>9} {f1:>8}")
    role = p.rsplit(":", 1)[-1]
    if role in PER_WRITE:
        tm0 = statistics.median(t for t, _, _ in a)
        tm1 = statistics.median(t for t, _, _ in z)
        w = writes_between(tm0, tm1)
        per = (r1 - r0) * 1024 / w if w else 0.0
        print(f"{'':<20} grew {per:.0f} B per write over {w} writes (budget {PER_WRITE[role]} B)")
        grown = (r1 - r0) * 1024
        if grown > w * PER_WRITE[role] + SLACK:
            problems.append(f"{p}: memory grew {per:.0f} B per write, over the {PER_WRITE[role]} B budget")
    elif r1 > r0 * 1.10 and r1 - r0 > 4096 and sl > 0:
        problems.append(f"{p}: memory grew from {r0/1024:.1f} MB to {r1/1024:.1f} MB and is still rising ({sl/1024:.2f} MB/h)")
    if f1 > f0 + 3:
        problems.append(f"{p}: open files grew from {f0} to {f1}")

ops = defaultdict(lambda: [0, 0])
for _, name, okc, bad in rows("ops.tsv"):
    ops[name][0] += int(okc)
    ops[name][1] += int(bad)
print()
for name, (okc, bad) in sorted(ops.items()):
    total = okc + bad
    rate = bad / total if total else 1.0
    print(f"{name:<8} {okc:>8} ok {bad:>6} failed ({rate:.4%})")
    if total == 0 or rate > 0.001:
        problems.append(f"{name}: {bad} of {total} failed")

disk = defaultdict(list)
for t, node, sb, ab in rows("disk.tsv"):
    disk[node].append((int(t), int(sb), int(ab)))
writes = ops["write"][0] + ops["rotate"][0]
print()
for node, s in sorted(disk.items()):
    s.sort()
    ds, da = s[-1][1] - s[0][1], s[-1][2] - s[0][2]
    per = f"{ds / writes:.0f} B store, {da / writes:.0f} B audit per write" if writes else "no writes"
    print(f"{node:<6} store {s[0][1]/1e3:.0f} -> {s[-1][1]/1e3:.0f} KB, audit {s[0][2]/1e3:.0f} -> {s[-1][2]/1e3:.0f} KB ({per})")

hours = 0.0
if procs:
    ts = [t for v in procs.values() for t, _, _ in v]
    hours = (max(ts) - min(ts)) / 3600
print()
if problems:
    for p in problems:
        print("PROBLEM:", p)
    print(f"soak-drill: FAIL ({hours:.2f} h sampled)")
else:
    print(f"soak-drill: PASS ({hours:.2f} h sampled, no growth that keeps rising, {sum(o[0] for o in ops.values())} operations)")
