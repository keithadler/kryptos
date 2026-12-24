"""Best candidate plaintexts from the unknown-alphabet annealer (c/sa.c) for K4 and two random
97-letter controls, side by side. Extends results/16: that log shows K4 does not beat random at
the Quagmire I/II settings where sa.c provably recovers a planted cipher (verify.py --slow); here
we also run the still-satisfiable Quagmire III/IV periods and PRINT the actual best decryptions.

Each run uses CRIBW=10, so the search is pushed to reproduce the 24 clue letters. We keep each
run's best restart BY SCORE (English quadgrams + crib agreement -- what a real solution maximises)
and show its English/letter (English prose is about -4.1) and crib count. The point is visible in
the output: the annealer makes EAST NORTHEAST and BERLIN CLOCK appear, with English-looking filler
around them, on random ciphertext as readily as on K4, and K4's best never clearly beats random.
sa.c is deterministic (seed fixed, XOR period), so this log reproduces.

usage: python3 checks/anneal_candidates.py   (needs bin/sa and data/quadgrams.bin; ~5 min)
"""
import os as _os, sys as _sys
_ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
_sys.path.insert(0, _ROOT); _os.chdir(_ROOT)   # run from anywhere; paths are repo-relative
import subprocess, random

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
RESTARTS, ITERS = 16, 2500000


def randct(seed):
    r = random.Random(seed)
    return "".join(r.choice(AZ) for _ in range(97))


CONTROLS = {"RANDOM1": randct(101), "RANDOM2": randct(202)}


def best(mode, per, ct):
    env = dict(_os.environ, CRIBW="10")
    p = subprocess.run(["bin/sa", str(mode), str(per), str(RESTARTS), str(ITERS), ct, str(per)],
                       capture_output=True, text=True, env=env)
    top = None
    for ln in p.stdout.splitlines():
        f = ln.split()
        if f and f[0] == "restart":
            sc = float(f[3])
            if top is None or sc > top[0]:
                top = (sc, float(f[5]), f[7], f[8])  # score, eng/letter, "cc/24", text
    return top


# modes: 1 = Quagmire I (X free, Y = KRYPTOS), 2 = Q II (X = A-Z, Y free),
#        3 = Q III (X = Y free), 4 = Q IV (X and Y independent free).
# QI 13/16/20/24 and QII 13/16 are where sa.c provably recovers a plant (SEARCH.md s.G);
# QIII beau 23 and QIV 19/23/24 are the periods the 24 clues leave satisfiable.
SETTINGS = [("QI", 1, 13), ("QI", 1, 16), ("QI", 1, 20), ("QI", 1, 24),
            ("QII", 2, 13), ("QII", 2, 16),
            ("QIII", 3, 23), ("QIV", 4, 19), ("QIV", 4, 23), ("QIV", 4, 24)]

print(f"restarts {RESTARTS}  iters {ITERS}  CRIBW 10   (English prose ~= -4.1/letter; 24/24 = all clues fit)\n")
for fam, mode, per in SETTINGS:
    print(f"== {fam} period {per} ==")
    for label, ct in [("K4", ""), *CONTROLS.items()]:
        sc, qpl, cribs, txt = best(mode, per, ct)
        print(f"  {label:8} score {sc:8.1f}  eng/letter {qpl:6.2f}  cribs {cribs:>5}  {txt}")
    print()
