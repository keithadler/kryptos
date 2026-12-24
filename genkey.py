"""Generated keystreams against the 24 forced key values, for the 8 tableau families.

The repo's other key searches cover repeating, progressive, autokey, running and two-layer keys.
This covers keys produced by a rule from earlier key or ciphertext letters:
 (a) linear recurrence mod 26 of order r = 1..7 with a constant: k[i] = c0 + sum_j c_j k[i-j].
     Solved exactly from both crib runs' internal windows (mod 2 and mod 13, joined by CRT); the
     recurrence is then run forward from the first run across the 29-letter gap and must reproduce
     the second. Polynomial-in-position keys of degree <= 6 are special cases (their 7th difference
     is zero).
 (b) two-tap lagged recurrence, any lags a < b <= 96, signs +/-, with or without a constant:
     k[i] = c + s1 k[i-a] + s2 k[i-b]   (lagged Fibonacci; Gromark's shape on 26 letters)
 (c) ciphertext feedback: k[i] = c + s1 C[i-a] + s2 C[i-b] (two taps), k[i] = c + m C[i-a] (one tap,
     multiplier m), and k[i] = c + s*i + C[i-a] (feedback plus a progression)
Ciphertext letters are read through the family's ciphertext alphabet. Each survivor is reported
with the number of independent constraints it met, and random ciphertexts (same cribs) go through
identical code, so only an excess over chance would count.
"""
import collections
import itertools
import random
import sys
from kryptos import K4, CRIBS, CRIB_POS, AZ, KA

A = {"AZ": AZ, "KA": KA}
IX = {n: {c: i for i, c in enumerate(a)} for n, a in A.items()}
FAMS = [(k, xn, yn) for k in ("vig", "beau") for xn in A for yn in A]
R1 = [p for p in CRIB_POS if p < 50]
R2 = [p for p in CRIB_POS if p > 50]
CS = set(CRIB_POS)
CRT = {(v % 2, v % 13): v for v in range(26)}


def forced(ct, fam):
    kind, xn, yn = fam
    x, y = IX[xn], IX[yn]
    return {p: ((y[ct[p]] - x[CRIBS[p]]) if kind == "vig" else (y[ct[p]] + x[CRIBS[p]])) % 26 for p in CRIB_POS}


def solve_mod_p(rows, rhs, p, cap=200000):
    """All solutions u of rows @ u = rhs (mod prime p); None if there are more than cap."""
    n = len(rows[0])
    M = [[v % p for v in list(r) + [b]] for r, b in zip(rows, rhs)]
    piv, r = [], 0
    for c in range(n):
        pr = next((i for i in range(r, len(M)) if M[i][c]), None)
        if pr is None:
            continue
        M[r], M[pr] = M[pr], M[r]
        inv = pow(M[r][c], p - 2, p)
        M[r] = [(v * inv) % p for v in M[r]]
        for i in range(len(M)):
            if i != r and M[i][c]:
                f = M[i][c]
                M[i] = [(a - f * b) % p for a, b in zip(M[i], M[r])]
        piv.append(c)
        r += 1
    if any(all(v == 0 for v in row[:n]) and row[n] for row in M):
        return []
    free = [c for c in range(n) if c not in piv]
    if p ** len(free) > cap:
        return None
    sols = []
    for fv in itertools.product(range(p), repeat=len(free)):
        u = [0] * n
        for c, v in zip(free, fv):
            u[c] = v
        for i, c in enumerate(piv):
            u[c] = (M[i][n] - sum(M[i][f] * u[f] for f in free)) % p
        sols.append(tuple(u))
    return sols


def test_linear(k, r):
    """(fits, constraints) for a linear recurrence of order r; fits is None if too underdetermined."""
    rows, rhs = [], []
    for run in (R1, R2):
        for idx in range(r, len(run)):
            i = run[idx]
            rows.append([1] + [k[i - j] for j in range(1, r + 1)])
            rhs.append(k[i])
    s2, s13 = solve_mod_p(rows, rhs, 2), solve_mod_p(rows, rhs, 13)
    if s2 is None or s13 is None:
        return None, len(rows)
    for a in s2:
        for b in s13:
            c = tuple(CRT[(x2, x13)] for x2, x13 in zip(a, b))
            st = {i: k[i] for i in R1}
            for i in range(R1[-1] + 1, R2[-1] + 1):
                st[i] = (c[0] + sum(c[j] * st[i - j] for j in range(1, r + 1))) % 26
            if all(st[i] == k[i] for i in R2):
                return True, len(rows) + len(R2)
    return False, len(rows) + len(R2)


def run(ct):
    """Survivors per family: lists of tuples whose last element is the constraint count."""
    out = {"linear": [], "lagged": [], "feedback2": [], "feedback1": [], "progfeed": []}
    for fam in FAMS:
        k = forced(ct, fam)
        C = [IX[fam[2]][ch] for ch in ct]
        tag = "-".join(fam)
        for r in range(1, 8):
            ok, cons = test_linear(k, r)
            if ok:
                out["linear"].append((tag, r, cons))
        for a in range(1, 97):
            for b in range(a + 1, 97):
                trip = [i for i in CRIB_POS if i - a in CS and i - b in CS]
                if trip:
                    for s1, s2 in ((1, 1), (1, -1), (-1, 1), (-1, -1)):
                        need = {(k[i] - s1 * k[i - a] - s2 * k[i - b]) % 26 for i in trip}
                        if len(need) == 1 and len(trip) > 1:
                            out["lagged"].append((tag, a, b, s1, s2, "const", len(trip) - 1))
                        if need == {0}:
                            out["lagged"].append((tag, a, b, s1, s2, "noconst", len(trip)))
                use = [i for i in CRIB_POS if i - b >= 0]
                if len(use) > 1:
                    for s1, s2 in ((1, 1), (1, -1), (-1, 1), (-1, -1)):
                        if len({(k[i] - s1 * C[i - a] - s2 * C[i - b]) % 26 for i in use}) == 1:
                            out["feedback2"].append((tag, a, b, s1, s2, len(use) - 1))
            use = [i for i in CRIB_POS if i - a >= 0]
            if len(use) > 1:
                for m in range(1, 26):
                    if len({(k[i] - m * C[i - a]) % 26 for i in use}) == 1:
                        out["feedback1"].append((tag, a, m, len(use) - 1))
                for s in range(26):
                    if len({(k[i] - s * i - C[i - a]) % 26 for i in use}) == 1:
                        out["progfeed"].append((tag, a, s, len(use) - 1))
    return out


def profile(res):
    return {name: collections.Counter(it[-1] for it in items) for name, items in res.items()}


def main(R=40):
    real = run(K4)
    agg = {n: collections.Counter() for n in real}
    for s in range(R):
        rnd = random.Random(1000 + s)
        for n, c in profile(run("".join(rnd.choice(AZ) for _ in range(97)))).items():
            agg[n].update(c)
    prof = profile(real)
    print(f"survivors by constraint count: K4 vs mean over {R} random ciphertexts with the same cribs\n")
    for n in real:
        levels = sorted(set(prof[n]) | set(agg[n]))
        row = "  ".join(f"c={c}: K4 {prof[n].get(c, 0):3} / random {agg[n].get(c, 0) / R:6.1f}" for c in levels)
        print(f"  {n:9} {row or 'no survivors (K4 or random)'}")
        for it in sorted(real[n], key=lambda t: -t[-1])[:3]:
            if it[-1] >= 2:
                print(f"  {'':9}   strongest K4: {it}")
    tot = t2 = 0
    for a in range(1, 97):
        for b in range(a + 1, 97):
            tot += 1
            t2 += sum(1 for i in CRIB_POS if i - a in CS and i - b in CS) >= 3
    print(f"\nlagged recurrences: only {t2} of {tot} lag pairs ({100 * t2 / tot:.1f}%) meet >= 2 constraints "
          "(the rest are untestable with these 24 letters)")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 40)
