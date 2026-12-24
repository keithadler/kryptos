"""Keyed double columnar transposition with a repeating tableau key: runs bin/dbl (c/dbl.c).

Two columnar stages (each width 2-8, every column order, forward or inverse) and a key of period
1-26 in any of the 8 tableau families, applied before, between or after the transpositions.
Survivors are printed with their constraint count; `bin/dbl expect` gives the number chance alone
would leave at the same threshold, and random ciphertexts with the same clues go through the same
search at small widths.

usage: python3 dblcol.py [WMAX] [MINCHK]     every width pair 2..WMAX (default 8, threshold 10)
       python3 dblcol.py lopsided           one narrow stage (2-4) with one wide stage (9-12)
"""
import os
import random
import re
import subprocess
import sys
from kryptos import K4, CRIBS, CRIB_POS, AZ, KA

BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bin", "dbl")
PARTS = os.cpu_count() or 4


def stage_perm(w, d, order, n=97):
    """Input position -> output position for one columnar stage (same convention as c/dbl.c)."""
    rows, full = -(-n // w), n % w
    fwd, t = [0] * n, 0
    for col in order:
        for r in range(rows if full == 0 or col < full else rows - 1):
            fwd[r * w + col] = t
            t += 1
    if d == 0:
        return fwd
    inv = [0] * n
    for i, j in enumerate(fwd):
        inv[j] = i
    return inv


def encrypt(pt, s1, s2, placement, kind, xa, ya, key):
    """s1, s2: (width, direction, order). placement 'A' / 'M' / 'B': key before / between / after.
    The key letter for each character is chosen by its position at the moment it is substituted."""
    X = {c: i for i, c in enumerate(xa)}

    def sub(text):
        return [ya[((X[c] + key[i % len(key)]) if kind == "vig" else (key[i % len(key)] - X[c])) % 26]
                for i, c in enumerate(text)]

    def move(text, st):
        out = [None] * len(text)
        for i, j in enumerate(stage_perm(*st)):
            out[j] = text[i]
        return out

    text = list(pt)
    if placement == "A":
        text = sub(text)
    text = move(text, s1)
    if placement == "M":
        text = sub(text)
    text = move(text, s2)
    if placement == "B":
        text = sub(text)
    return "".join(text)


def run(ct, w1, w2, minchk, parts=PARTS):
    """All survivors of bin/dbl for stage-1 widths w1=(lo, hi), stage-2 widths w2=(lo, hi)."""
    procs = [subprocess.Popen([BIN, str(w1[0]), str(w1[1]), str(w2[0]), str(w2[1]), str(minchk), ct, str(k), str(parts)],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for k in range(parts)]
    out, err = [], []
    for p in procs:
        o, e = p.communicate()
        out += [l for l in o.splitlines() if l.startswith("SURVIVOR")]
        err.append(e)
    return out, err


STAT = re.compile(r"w1=\s*(\d+) w2=\s*(\d+): (\d+) orders .*?, (\d+) search nodes, survivors (\d+)")
EXPECT = re.compile(r"w1=\s*(\d+) w2=\s*(\d+): expected chance survivors (\S+)")


def stats(errs):
    """Sum the per-pair order, node and survivor counts that the parallel parts report."""
    pairs = {}
    for e in errs:
        for m in STAT.finditer(e):
            a = pairs.setdefault((int(m[1]), int(m[2])), [0, 0, 0])
            for i in range(3):
                a[i] += int(m[3 + i])
    return pairs


def expected(w1, w2, minchk, samples=1000):
    o = subprocess.run([BIN, "expect", str(w1[0]), str(w1[1]), str(w2[0]), str(w2[1]), str(minchk), str(samples)],
                       capture_output=True, text=True).stdout
    return {(int(m[1]), int(m[2])): float(m[3]) for m in EXPECT.finditer(o)}


def table(ranges, minchk):
    surv, pairs, exp = [], {}, {}
    for w1, w2 in ranges:
        s, errs = run(K4, w1, w2, minchk)
        surv += s
        pairs.update(stats(errs))
        exp.update(expected(w1, w2, minchk))
    print(" w1 w2      orders     search nodes   K4 survivors   expected by chance")
    tot_o = tot_n = tot_s = 0
    tot_e = 0.0
    for k in sorted(pairs):
        o, n, s = pairs[k]
        tot_o += o; tot_n += n; tot_s += s; tot_e += exp.get(k, 0)
        print(f" {k[0]:2} {k[1]:2} {o:11,} {n:16,} {s:14} {exp.get(k, 0):20.3g}")
    print(f"\ntotal: {tot_o:,} orders of the enumerated stage, {tot_n:,} search nodes, K4 survivors {tot_s}, "
          f"chance expects {tot_e:.3g}")
    for line in surv:
        print(line)


def coverage(w1, w2, minchk, samples=3000, seed=1):
    """Share of random order pairs in which each (key placement, period) can reach minchk checks,
    i.e. is tested at all: with too few clue letters sharing key letters, nothing can be learned."""
    rnd = random.Random(seed)
    maxc = lambda ki, p: len(ki) - len({k % p for k in ki})
    cov = {pl: [0] * 27 for pl in "AMB"}
    for _ in range(samples):
        o1, o2 = rnd.sample(range(w1), w1), rnd.sample(range(w2), w2)
        s1, s2 = stage_perm(w1, rnd.randrange(2), o1), stage_perm(w2, rnd.randrange(2), o2)
        ki = {"A": CRIB_POS, "M": [s1[c] for c in CRIB_POS], "B": [s2[s1[c]] for c in CRIB_POS]}
        for pl in "AMB":
            for p in range(1, 27):
                cov[pl][p] += maxc(ki[pl], p) >= minchk
    print(f"\nshare of {w1}x{w2} order pairs (sampled) in which a key period is testable at >= {minchk} checks:")
    for pl, name in zip("AMB", ("before", "between", "after")):
        print(f"  key {name:7}: " + " ".join(f"{p}:{100 * cov[pl][p] // samples}%" for p in range(1, 27)))


def main():
    if sys.argv[1:2] == ["lopsided"]:
        print("double columnar, one stage 2-4 wide and the other 9-12 (either order), all column orders, "
              "4 direction pairs, key period 1-26, 8 families, key before/between/after; survivors need >= 10 checks\n")
        table([((2, 4), (9, 12)), ((9, 12), (2, 4))], 10)
        coverage(4, 12, 10)
        coverage(12, 4, 10)
        return
    wmax = int(sys.argv[1]) if len(sys.argv) > 1 else 8
    minchk = int(sys.argv[2]) if len(sys.argv) > 2 else 10
    print(f"double columnar, widths 2-{wmax} x 2-{wmax}, all column orders, 4 direction pairs, key period 1-26, "
          f"8 families, key before/between/after; survivors need >= {minchk} checks\n")
    table([((2, wmax), (2, wmax))], minchk)
    coverage(wmax, wmax, minchk)

    # calibration at a threshold low enough that chance leaves a few survivors per ciphertext
    lo, R = 5, 10
    k4 = len(run(K4, (2, 6), (2, 6), lo)[0])
    rnd = random.Random(2024)
    rs = [len(run("".join(rnd.choice(AZ) for _ in range(97)), (2, 6), (2, 6), lo)[0]) for _ in range(R)]
    e = sum(expected((2, 6), (2, 6), lo).values())
    print(f"\ncalibration, widths 2-6 x 2-6 at >= {lo} checks: K4 {k4} survivors; {R} random ciphertexts "
          f"{sorted(rs)} (mean {sum(rs) / R:.2f}); chance expects {e:.2f}")


if __name__ == "__main__":
    main()
