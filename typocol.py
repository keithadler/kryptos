"""The columnar-transposition eliminations again, allowing one wrong clue letter.

Runs bin/trans with TYPO=1 (c/trans.c): a combination also survives if dropping one of the 24
clue letters removes every contradiction. One wrong ciphertext letter (a carving slip, as in K1
and K2) only matters where it lands on a clue, so this also covers any single carving error.
Searches: every column order at widths 2-11 (columns down, up or alternating; forward and inverse;
key before or after; period 1-26; 8 families), the keyword orders of results/07, and K3-style
single and double rotations. Survivors are reported by the checks left after the drop, beside the
count chance alone would give.

usage: python3 typocol.py [MAXW]
       python3 typocol.py calibrate     K4 against random ciphertexts, widths 2-9: survivors are
                                        clumped (overlapping orders repeat one coincidence), so
                                        single levels swing well away from the chance mean
"""
import collections
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(ROOT, "bin", "trans")
PARTS = os.cpu_count() or 4
ROW = re.compile(r"checks=\s*(\d+): (\d+) / ([\d.]+)")
MINCHK = 8


def run(args, ct=None, stdin=None, parts=1):
    procs = []
    for k in range(parts):
        env = dict(os.environ, TYPO="1", PART=str(k), NPARTS=str(parts))
        procs.append(subprocess.Popen([BIN, *args] + ([ct] if ct else []), env=env, text=True,
                                      stdin=open(stdin) if stdin else subprocess.DEVNULL,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE))
    surv, obs, exp = [], collections.Counter(), collections.Counter()
    for p in procs:
        o, e = p.communicate()
        surv += [l for l in o.splitlines() if l.startswith(("TYPO", "  ^"))]
        for m in ROW.finditer(e):
            obs[int(m[1])] += int(m[2])
            exp[int(m[1])] += float(m[3])
    return surv, obs, exp


def report(title, res):
    surv, obs, exp = res
    print(f"{title}\n  checks left   survivors   chance")
    for c in sorted(set(obs) | {c for c in exp if exp[c] >= 0.005}):
        if c >= 2:
            print(f"  {c:11}  {obs.get(c, 0):10}  {exp.get(c, 0):7.2f}")
    print(f"  printed (>= {MINCHK} checks): {sum(1 for l in surv if l.startswith('TYPO'))}")
    for l in surv:
        print("  " + l)
    print()


def calibrate(R=8, w="9"):
    import random
    from kryptos import K4, AZ
    print(f"observed / chance survivors at each level of checks left, every column order, widths 2-{w}, "
          "one wrong clue allowed\n")
    rnd = random.Random(31)
    for name, ct in [("K4", K4)] + [(f"random {i}", "".join(rnd.choice(AZ) for _ in range(97))) for i in range(R)]:
        _, obs, exp = run([w, str(MINCHK)], ct=ct, parts=PARTS)
        print(f"  {name:9}" + "".join(f"  {c}: {obs.get(c, 0):6}/{exp[c]:<6.0f} = {obs.get(c, 0) / exp[c]:4.2f}"
                                      for c in range(2, 9) if exp[c] > 0.05))


def main():
    if sys.argv[1:2] == ["calibrate"]:
        calibrate()
        return
    maxw = sys.argv[1] if len(sys.argv) > 1 else "11"
    report(f"every column order, widths 2-{maxw}, one wrong clue allowed", run([maxw, str(MINCHK)], parts=PARTS))
    orders = os.path.join(ROOT, "data", "keyword_orders.txt")
    if not os.path.exists(orders):
        with open(orders, "w") as f:
            subprocess.run([sys.executable, os.path.join(ROOT, "keywords.py")], stdout=f, check=True)
    report("keyword-ordered columnar, widths 12-30 (the orders of results/07), one wrong clue allowed",
           run(["ord", str(MINCHK)], stdin=orders))
    report("K3-style rotations, one or two at any widths, one wrong clue allowed", run(["rot", str(MINCHK)]))


if __name__ == "__main__":
    main()
