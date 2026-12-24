"""Trifid (3x3x3 cube, 27 symbols: 26 letters + '+') against the cribs, any cube, any period.

Encryption per group of g letters (period p, groups start at `off` mod p; the last is short):
write each plaintext letter's (layer,row,col) as a column, read the 3 rows in sequence, and cut
that 3g-trit stream into triples -> cipher letters. So trit t of cipher letter j in a group is
coordinate m // g of plaintext letter m % g, with m = 3j + t.
Each trit is a separate equality: coord t of C = coord (m//g) of P[m%g] whenever that P is a crib.

We merge equal trit variables (letter, coord), then backtrack over values 0..2 per class,
requiring all 27 cells distinct (26 letters distinct triples) and at most 9 letters per value per
coordinate. UNSAT means no cube works: period/offset eliminated. Calibrated against random
ciphertexts, since a SAT result with few equalities means nothing.
"""
import random
import sys
from kryptos import K4, CRIBS

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def equalities(ct, per, off):
    eqs = []
    n = len(ct)
    starts = list(range(off - per if off else 0, n, per))
    for g0 in starts:
        g0c, g1 = max(g0, 0), min(g0 + per, n)
        g = g1 - g0c
        if g <= 0:
            continue
        for j in range(g):
            i = g0c + j
            for t in range(3):
                m = 3 * j + t
                src = g0c + m % g
                if src in CRIBS:
                    eqs.append(((ct[i], t), (CRIBS[src], m // g)))
    return eqs


def solve(eqs, limit=200000, D=3, cap=9, ncoord=3, group=lambda sym: 0):
    """Is there a cell assignment satisfying the equalities? (True / False / None = timed out)

    Variables are (symbol, coordinate) pairs, each with a value 0..D-1. Equal variables are merged,
    then we backtrack over class values, requiring distinct coordinate tuples for distinct symbols
    and at most `cap` symbols per value per coordinate. Trifid: D=3, cap=9, ncoord=3; the 6x6
    Bifid (bifid6.py) reuses this with D=6, cap=6, ncoord=2. `group` splits the symbols into
    independent squares (conjugated Bifid): distinctness and caps then apply within each group.

    Symmetry breaking is value precedence only (the next class may take 0..largest used + 1). That
    is sound because the system's one symmetry is a single permutation of values applied to every
    class at once. An earlier version also fixed a class to 0 when it was the first to touch a
    coordinate, which is not a symmetry once classes mix coordinates (they do); rerunning every case
    with this solver changed no verdict (SEARCH.md section D).
    """
    parent = {}

    def find(a):
        parent.setdefault(a, a)
        while parent[a] != a:
            parent[a] = parent[parent[a]]
            a = parent[a]
        return a

    for a, b in eqs:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb
    letters = sorted({v[0] for e in eqs for v in e})
    cls = {}
    for L in letters:
        for t in range(ncoord):
            cls.setdefault(find((L, t)), []).append((L, t))
    # two symbols whose every coordinate sits in the same class are forced into one cell: UNSAT
    grp = {L: group(L) for L in letters}
    tup = {L: tuple(find((L, t)) for t in range(ncoord)) for L in letters}
    if len({(grp[L], tup[L]) for L in letters}) < len(letters):
        return False, len(eqs)
    order = sorted(cls, key=lambda c: -len(cls[c]))
    val = {}
    G = sorted(set(grp.values()), key=repr)
    gi = {g: i for i, g in enumerate(G)}
    cnt = [[0] * D for _ in range(ncoord * len(G))]
    steps = [0]

    def consistent():
        seen = set()
        for L in letters:
            tv = tuple(val.get(tup[L][t]) for t in range(ncoord))
            if None not in tv:
                if (grp[L], tv) in seen:
                    return False
                seen.add((grp[L], tv))
        return all(max(row) <= cap for row in cnt)

    def bt(k, maxv):
        steps[0] += 1
        if steps[0] > limit:
            raise TimeoutError
        if k == len(order):
            return True
        c = order[k]
        for v in range(min(D, maxv + 2)):
            val[c] = v
            for (L, t) in cls[c]:
                cnt[gi[grp[L]] * ncoord + t][v] += 1
            if consistent() and bt(k + 1, max(maxv, v)):
                return True
            for (L, t) in cls[c]:
                cnt[gi[grp[L]] * ncoord + t][v] -= 1
            del val[c]
        return False

    try:
        return bt(0, -1), len(eqs)
    except TimeoutError:
        return None, len(eqs)


def encrypt(pt, per, cube):
    """cube: symbol -> (l, r, c). Groups from position 0."""
    inv = {v: k for k, v in cube.items()}
    out = []
    for g0 in range(0, len(pt), per):
        grp = pt[g0:g0 + per]
        stream = [cube[ch][t] for t in range(3) for ch in grp]
        out += [inv[tuple(stream[3 * j:3 * j + 3])] for j in range(len(grp))]
    return "".join(out)


def selftest():
    rnd = random.Random(8)
    cells = [(a, b, c) for a in range(3) for b in range(3) for c in range(3)]
    rnd.shuffle(cells)
    cube = dict(zip(AZ + "+", cells))
    pt = [rnd.choice(AZ) for _ in range(97)]
    for p, ch in CRIBS.items():
        pt[p] = ch
    ct = encrypt("".join(pt), 7, cube)
    sat, n = solve(equalities(ct, 7, 0))
    print(f"selftest: planted Trifid period 7 -> {sat} with {n} equalities")


def main():
    selftest()
    rnd = random.Random(1)
    randoms = ["".join(rnd.choice(AZ) for _ in range(97)) for _ in range(20)]
    print(f"{'per':>3} {'off':>3} {'eqs':>4}  K4    random-ciphertext SAT rate")
    tally = {True: 0, False: 0, None: 0}
    for per in range(2, 25):
        for off in range(per):
            sat, n = solve(equalities(K4, per, off))
            tally[sat] += 1
            rs = [solve(equalities(r, per, off))[0] for r in randoms]
            rate = f"{sum(1 for s in rs if s)}/{sum(1 for s in rs if s is not None)}"
            k4 = {True: "SAT", False: "UNSAT", None: "?"}[sat]
            if sat is not False or per <= 3:
                print(f"{per:3} {off:3} {n:4}  {k4:5} {rate}")
        sys.stdout.flush()
    print(f"\nK4 over all {sum(tally.values())} (period, offset) cases: SAT {tally[True]}, UNSAT {tally[False]}, "
          f"timeout {tally[None]}  (rows above: all SAT/timeout cases, plus periods 2-3 for reference)")


if __name__ == "__main__":
    main()
