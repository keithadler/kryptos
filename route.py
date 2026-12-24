"""Route-cipher transpositions combined with a repeating tableau key, exact elimination.

Grids: row-filled with W = 2..48 columns and column-filled with R = 2..48 rows. 97 is prime, so the
last row (or column) is short; routes skip the empty cells (no nulls). Routes: rows, columns, row
snake, column snake, spirals (clockwise and counter-clockwise), anti-diagonals and diagonals
(straight and zigzag), each under the 4 flips of the rectangle, read forward and reversed; every
resulting permutation is also used inverted. Duplicates are merged (4135 distinct permutations).

Keys: period 1..26, the 8 tableau families, applied
   A) after the transposition:  I[sigma(i)] = P[i],  C[j] = E(k[j mod p], I[j])
   B) before the transposition: C[sigma(i)] = E(k[i mod p], P[i])
In both, crib i forces the key value f(C[sigma(i)], P[i]) at key index sigma(i) (A) or i (B), so
the test is the repeating-key consistency check of attacks.py, vectorised over all permutations.
Columnar orders and K3's rotations are searched separately (bin/trans, bin/dfs).
"""
import collections
import math
import random
import numpy as np
from kryptos import K4, CRIBS, CRIB_POS, AZ, KA

N = 97
CP = np.array(CRIB_POS)
ALIAS = {}     # every route description -> its permutation (descriptions of duplicates included)


def base_routes(R, W):
    cells = {
        "rows": [(r, c) for r in range(R) for c in range(W)],
        "cols": [(r, c) for c in range(W) for r in range(R)],
        "rowsnake": [(r, c if r % 2 == 0 else W - 1 - c) for r in range(R) for c in range(W)],
        "colsnake": [(r if c % 2 == 0 else R - 1 - r, c) for c in range(W) for r in range(R)],
    }
    sp, t, b, l, rr = [], 0, R - 1, 0, W - 1            # clockwise from the top-left corner
    while t <= b and l <= rr:
        sp += [(t, c) for c in range(l, rr + 1)] + [(r, rr) for r in range(t + 1, b + 1)]
        if t < b:
            sp += [(b, c) for c in range(rr - 1, l - 1, -1)]
        if l < rr:
            sp += [(r, l) for r in range(b - 1, t, -1)]
        t, b, l, rr = t + 1, b - 1, l + 1, rr - 1
    cells["spiral_cw"] = sp
    sp, t, b, l, rr = [], 0, R - 1, 0, W - 1            # counter-clockwise: down the left side first
    while t <= b and l <= rr:
        sp += [(r, l) for r in range(t, b + 1)] + [(b, c) for c in range(l + 1, rr + 1)]
        if l < rr:
            sp += [(r, rr) for r in range(b - 1, t - 1, -1)]
        if t < b:
            sp += [(t, c) for c in range(rr - 1, l, -1)]
        t, b, l, rr = t + 1, b - 1, l + 1, rr - 1
    cells["spiral_ccw"] = sp
    anti = [[(r, s - r) for r in range(R) if 0 <= s - r < W] for s in range(R + W - 1)]
    main = [[(r, r + d) for r in range(R) if 0 <= r + d < W] for d in range(-(R - 1), W)]
    cells["antidiag"] = [x for d in anti for x in d]
    cells["antidiag_zz"] = [x for k, d in enumerate(anti) for x in (d if k % 2 == 0 else d[::-1])]
    cells["diag"] = [x for d in main for x in d]
    cells["diag_zz"] = [x for k, d in enumerate(main) for x in (d if k % 2 == 0 else d[::-1])]
    return cells


def permutations():
    """Distinct permutations sigma (plaintext index -> ciphertext index) -> first description."""
    seen = {}
    for fill in ("row", "col"):
        for dim in range(2, 49):
            if fill == "row":
                W, R = dim, math.ceil(N / dim)
                filled = [(r, c) for r in range(R) for c in range(W)][:N]
            else:
                R, W = dim, math.ceil(N / dim)
                filled = [(r, c) for c in range(W) for r in range(R)][:N]
            pos = {cell: i for i, cell in enumerate(filled)}
            for name, route in base_routes(R, W).items():
                for fl in range(4):
                    rt = [((R - 1 - r) if fl & 2 else r, (W - 1 - c) if fl & 1 else c) for r, c in route]
                    for rev in (0, 1):
                        order = [pos[x] for x in (rt[::-1] if rev else rt) if x in pos]
                        sigma = [0] * N
                        for j, i in enumerate(order):
                            sigma[i] = j
                        for inv in (0, 1):
                            s = sigma
                            if inv:
                                s = [0] * N
                                for i, j in enumerate(sigma):
                                    s[j] = i
                            key, d = tuple(s), f"{fill}fill dim={dim} {name} flip={fl} rev={rev} inv={inv}"
                            ALIAS[d] = key
                            seen.setdefault(key, d)
    return seen


def search(ct, perms):
    """All (constraints, description, model, family, period) with the cribs consistent."""
    sig = np.array(list(perms.keys()), dtype=np.int16)
    desc = list(perms.values())
    S, M, out = sig[:, CP], len(sig), []
    for kind in ("vig", "beau"):
        for xn, xa in (("AZ", AZ), ("KA", KA)):
            for yn, ya in (("AZ", AZ), ("KA", KA)):
                yi = np.array([ya.index(ch) for ch in ct])
                px = np.array([xa.index(CRIBS[p]) for p in CRIB_POS])
                vals = (yi[S] - px) % 26 if kind == "vig" else (yi[S] + px) % 26
                neq = vals[:, :, None] != vals[:, None, :]
                for model in ("A", "B"):
                    IDX = S if model == "A" else np.broadcast_to(CP, (M, 24))
                    for p in range(1, 27):
                        Rm = IDX % p
                        ok = ~((Rm[:, :, None] == Rm[:, None, :]) & neq).any(axis=(1, 2))
                        cons = 23 - (np.diff(np.sort(Rm, axis=1), axis=1) != 0).sum(axis=1)
                        for m in np.nonzero(ok & (cons > 0))[0]:
                            out.append((int(cons[m]), desc[m], model, f"{kind}-P{xn}-C{yn}", p))
    return out, M


def expected(perms):
    """Survivors chance alone would give: sum over every test of 26^-constraints."""
    S = np.array(list(perms.keys()), dtype=np.int16)[:, CP]
    exp = collections.Counter()
    for model in ("A", "B"):
        IDX = S if model == "A" else np.broadcast_to(CP, (len(S), 24))
        for p in range(1, 27):
            cons = 23 - (np.diff(np.sort(IDX % p, axis=1), axis=1) != 0).sum(axis=1)
            for c, n in zip(*np.unique(cons, return_counts=True)):
                if c > 0:
                    exp[int(c)] += 8 * n * 26.0 ** -int(c)
    return exp


def main(R=12):
    perms = permutations()
    surv, M = search(K4, perms)
    real = collections.Counter(s[0] for s in surv)
    agg = collections.Counter()
    for s in range(R):
        rnd = random.Random(500 + s)
        agg.update(x[0] for x in search("".join(rnd.choice(AZ) for _ in range(N)), perms)[0])
    exp = expected(perms)
    print(f"{M} distinct route permutations x 8 families x periods 1-26 x key before/after\n")
    print("survivors by constraint count (constraints = independent crib checks the test made):")
    for c in sorted(set(real) | set(agg) | {c for c in exp if exp[c] > 0.005}):
        print(f"  c={c:2}: K4 {real.get(c, 0):5}   random mean {agg.get(c, 0) / R:8.2f}   chance {exp.get(c, 0):8.2f}")
    print("\nstrongest K4 survivors:")
    for s in sorted(surv, reverse=True)[:5]:
        print("  ", s)


if __name__ == "__main__":
    main()
