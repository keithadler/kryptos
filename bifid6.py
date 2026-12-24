"""Bifid on a 6x6 square (36 cells: 26 letters + 10 other symbols) against the cribs: any square,
periods 2-48 (every group offset up to period 24), and the unperiodic case (one group of 97).

Per group of g letters: write each plaintext letter's (row, col) as a column, read the row line then
the column line, and cut that 2g stream into pairs -> cipher symbols. So coordinate t of cipher letter
j in a group is coordinate m // g of plaintext letter m % g, with m = 2j + t. Each pair whose
plaintext letter is a crib is an equality on the unknown square; trifid.solve (D=6 values, at most 6
letters per row or column, distinct cells) decides whether any square satisfies them.

Two output conventions: cipher cell = (row, col) = (stream[2j], stream[2j+1]) as above, or
(stream[2j+1], stream[2j]) ("swapped"); transposing the square does not turn one into the other.
Unknown plaintext letters never enter the equalities, so a plaintext containing digits is covered.
5x5 squares are excluded outright (K4 uses all 26 letters) and ADFGVX outputs only six letters.

Conjugated Bifid: plaintext coordinates read from one square, cipher letters looked up in a second,
independent square. The same equalities then join a coordinate of the second square to one of the
first, with distinct cells required within each square. (Here the swapped output convention is the
same cipher: it is the standard one with the second square transposed.) Random ciphertexts with
the same clues go through the identical test, since two free squares can make many cases satisfiable.
"""
import random
import sys
from kryptos import K4, CRIBS
import trifid

AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
SYM = AZ + "0123456789"


def equalities(ct, per, off, swapped=False):
    eqs, n = [], len(ct)
    for g0 in range(off - per if off else 0, n, per):
        g0c, g1 = max(g0, 0), min(g0 + per, n)
        g = g1 - g0c
        if g <= 0:
            continue
        for j in range(g):
            for t in range(2):
                m = 2 * j + (1 - t if swapped else t)
                src = g0c + m % g
                if src in CRIBS:
                    eqs.append(((ct[g0c + j], t), (CRIBS[src], m // g)))
    return eqs


def solve(eqs, limit=300000):
    return trifid.solve(eqs, limit=limit, D=6, cap=6, ncoord=2)


def equalities_conj(ct, per, off):
    """Conjugated: cipher-letter coordinates live in square "C", clue-letter coordinates in "P"."""
    return [((("C", a[0]), a[1]), (("P", b[0]), b[1])) for a, b in equalities(ct, per, off)]


def solve_conj(eqs, limit=300000):
    return trifid.solve(eqs, limit=limit, D=6, cap=6, ncoord=2, group=lambda sym: sym[0])


def encrypt(pt, per, sq, off=0, swapped=False, sq_out=None):
    """sq: symbol -> (row, col). Groups [0, off), [off, off+per), ... (or from 0 when off = 0).
    sq_out: a second square for the cipher letters (conjugated Bifid); default sq."""
    inv = {v: k for k, v in (sq_out or sq).items()}
    bounds = sorted({0, *range(off if off else per, len(pt), per)}) + [len(pt)]
    out = []
    for a, b in zip(bounds, bounds[1:]):
        grp = pt[a:b]
        s = [sq[ch][t] for t in range(2) for ch in grp]
        out += [inv[(s[2 * j + 1], s[2 * j]) if swapped else (s[2 * j], s[2 * j + 1])] for j in range(len(grp))]
    return "".join(out)


def random_square(rnd):
    cells = [(r, c) for r in range(6) for c in range(6)]
    rnd.shuffle(cells)
    return dict(zip(SYM, cells))


def cases():
    for per in range(2, 49):
        for off in (range(per) if per <= 24 else [0]):
            yield per, off
    yield 97, 0


def fake(rnd):
    pt = [rnd.choice(AZ) for _ in range(97)]
    for p, ch in CRIBS.items():
        pt[p] = ch
    return "".join(pt)


def main():
    rnd = random.Random(66)
    bad = tot = 0
    for swapped in (False, True):
        for per, off in ((5, 0), (7, 3), (11, 0), (16, 9), (23, 0), (97, 0)):
            ct = encrypt(fake(rnd), per, random_square(rnd), off, swapped)
            tot += 1
            bad += solve(equalities(ct, per, off, swapped), limit=3_000_000)[0] is not True
    for per, off in ((5, 0), (9, 4), (14, 0), (21, 3), (97, 0)):
        ct = encrypt(fake(rnd), per, random_square(rnd), off, sq_out=random_square(rnd))
        tot += 1
        bad += solve_conj(equalities_conj(ct, per, off), limit=3_000_000)[0] is not True
    print(f"selftest: {tot - bad}/{tot} planted 6x6 Bifid ciphers (single and two-square) found satisfiable\n")

    rnd = random.Random(7)
    randoms = ["".join(rnd.choice(AZ) for _ in range(97)) for _ in range(20)]
    for swapped in (False, True):
        tally = {True: 0, False: 0, None: 0}
        rsat = rtot = 0
        for k, (per, off) in enumerate(cases()):
            sat = solve(equalities(K4, per, off, swapped))[0]
            tally[sat] += 1
            if sat is not False:
                print(f"  {'swapped' if swapped else 'standard'} period {per} offset {off}: {sat}")
            if k % 6 == 0:
                for r in randoms:
                    rsat += solve(equalities(r, per, off, swapped), limit=100_000)[0] is True
                    rtot += 1
        print(f"{'swapped ' if swapped else 'standard'} output: K4 over {sum(tally.values())} (period, offset) cases: "
              f"UNSAT {tally[False]}, SAT {tally[True]}, timeout {tally[None]};  "
              f"random ciphertexts SAT {rsat}/{rtot} (every 6th case)")
        sys.stdout.flush()

    cs = list(cases())
    k4 = {c: solve_conj(equalities_conj(K4, *c))[0] for c in cs}
    opened = [c for c in cs if k4[c] is not False]
    rnd = random.Random(77)
    counts, at = [], {c: 0 for c in opened}
    R = 40
    for _ in range(R):
        r = "".join(rnd.choice(AZ) for _ in range(97))
        n = 0
        for c in cs:
            if solve_conj(equalities_conj(r, *c))[0] is not False:
                n += 1
                if c in at:
                    at[c] += 1
        counts.append(n)
    counts.sort()
    print(f"\nconjugated (two squares): K4 satisfiable in {len(opened)} of {len(cs)} cases "
          f"(timeouts {sum(v is None for v in k4.values())});  {R} random ciphertexts: "
          f"mean {sum(counts) / R:.1f}, median {counts[R // 2]}, range {counts[0]}-{counts[-1]}, "
          f"fewer than K4 in {sum(n < len(opened) for n in counts)}")
    for c in opened:
        print(f"  open: period {c[0]} offset {c[1]}  (random ciphertexts open here too: {at[c]}/{R})")


if __name__ == "__main__":
    main()
