"""Keys and methods taken from the physical installation, tested exactly against the 24 clues.

Sanborn has said K4 depends on the whole installation. These are the physical features that can be
turned into a concrete key or transposition, each tested on K4 and, identically, on random
ciphertexts with the same clue letters (a lead must beat them):

 A. Morse slabs (K0) as a running key: the seven lines as Wikipedia gives them, in all 5040 slab
    orders, with and without the 26 stray E's, INTERPRETATIT or INTERPRETATU, forward or reversed,
    every offset, 8 tableau families, key letters read through either alphabet.
 B. Overlays: each K4 letter keyed by the letter at the same physical spot of the tableau (right
    side) or of the cipher panel itself, after any shift of rows and columns, with the source seen
    as carved, mirrored left-right (the copper is cut through, so the back reads reversed), upside
    down, or both, with rows left- or right-aligned.
 C. K4's carved block. On the sculpture K4 is the last 97 cells of a 4-row block 31 letters wide (K3
    fills the first 27 cells of its top row). Transpositions on that exact shape: rows, columns,
    snakes, spirals and diagonals (route.py's routes, all flips, reversed, inverted), and columnar
    orders keyed by each tableau row (31 letters, like the block), columns down or up, forward or
    inverse; then a repeating key of length 1-26 before or after (route.search).
 D. Compass-bearing routes (the compass rose, and the clue EASTNORTHEAST): read a grid along
    parallel lines at slopes 1:2 (close to east-northeast), 2:1, 1:3, 3:1, 2:5 and 5:2, straight or
    zigzag, all four flips, reversed, inverted; on every grid 2-48 wide or tall (row- or
    column-filled, as route.py) and on K4's carved block; repeating key 1-26 before or after.
 E. Keyword alphabets from physical words the repo had not tried (DESPARATLY, PALIMPCEST, YAR,
    HILL, the Morse phrases, ...), against each other and A-Z / KRYPTOS, repeating key 1-26.
Already eliminated elsewhere and not repeated: digit keys of any kind (K2's coordinates, the Morse
E-counts: results/11), any keyword of length <= 26 as a repeating key (YAR, EQUAL, HILL: results/01),
and the Hill cipher the extra L may point to (results/01).
"""
import collections
import itertools
import pathlib
import random
import numpy as np
from kryptos import K4, CRIBS, CRIB_POS, AZ, KA
import attacks
import route

DATA = pathlib.Path(__file__).with_name("data")
CP = np.array(CRIB_POS)
FAMS = [(k, xn, yn) for k in ("vig", "beau") for xn in ("AZ", "KA") for yn in ("AZ", "KA")]
AL = {"AZ": AZ, "KA": KA}

MORSE = ["E E VIRTUALLY E | E E E E E E INVISIBLE", "DIGETAL E E E | INTERPRETATIT",
         "E E SHADOW E E | FORCES E E E E E", "LUCID E E E | MEMORY E", "T IS YOUR | POSITION E", "SOS", "RQ"]


def need(ct, kind, xn, yn):
    """Forced key value at each crib, as an array over CRIB_POS."""
    x, y = AL[xn], AL[yn]
    return np.array([attacks.kval(kind, {c: i for i, c in enumerate(x)}, {c: i for i, c in enumerate(y)},
                                  CRIBS[p], ct[p]) for p in CRIB_POS])


def best_matches(ct, keys, labels):
    """keys: int array (n, 24) of key letters (0-25 as A-Z) at the crib positions, -1 = none.
    Returns [(matches, label, family, key alphabet)] sorted, best first (top 5)."""
    out = []
    for kind, xn, yn in FAMS:
        nd = need(ct, kind, xn, yn)
        for kn in (xn, yn):
            idx = np.array([AL[kn].index(c) for c in AZ], dtype=np.int8)
            kv = np.where(keys >= 0, idx[np.clip(keys, 0, 25)], -1)
            m = (kv == nd).sum(axis=1)
            for i in np.argsort(-m)[:5]:
                out.append((int(m[i]), labels[i], f"{kind}-P{xn}-C{yn}", f"key letters in {kn}"))
    return sorted(out, key=lambda t: -t[0])[:5]


def match_counts(ct, keys):
    """Best match count over the 8 families and both key alphabets, for every placement."""
    best = np.zeros(len(keys), dtype=int)
    for kind, xn, yn in FAMS:
        nd = need(ct, kind, xn, yn)
        for kn in (xn, yn):
            idx = np.array([AL[kn].index(c) for c in AZ], dtype=np.int8)
            kv = np.where(keys >= 0, idx[np.clip(keys, 0, 25)], -1)
            best = np.maximum(best, (kv == nd).sum(axis=1))
    return best


# ---------------------------------------------------------------- A. Morse running key
class MorseLabels:
    """Labels for morse_keys rows, made on demand (there are 1.7 million)."""

    def __init__(self, blocks):
        self.blocks = blocks                     # (prefix, first offset, count, first row)

    def __len__(self):
        return sum(b[2] for b in self.blocks)

    def __getitem__(self, i):
        for prefix, off0, n, row0 in self.blocks:
            if row0 <= i < row0 + n:
                return f"{prefix}, offset {off0 + i - row0}"
        raise IndexError(i)

    def index(self, label):
        for prefix, off0, n, row0 in self.blocks:
            if label.startswith(prefix + ", offset "):
                off = int(label[len(prefix) + 9:])
                if off0 <= off < off0 + n:
                    return row0 + off - off0
        raise ValueError(label)


def morse_keys():
    rows, blocks, row0 = [], [], 0
    for with_e in (True, False):
        for spell in ("INTERPRETATIT", "INTERPRETATU"):
            lines = [l.replace("INTERPRETATIT", spell) for l in MORSE]
            toks = [[t for t in l.replace("|", " ").split() if with_e or t != "E"] for l in lines]
            for perm in itertools.permutations(range(7)):
                s = "".join("".join(toks[i]) for i in perm)
                for rev in (False, True):
                    t = np.frombuffer((s[::-1] if rev else s).encode(), np.uint8).astype(np.int8) - 65
                    offs = np.arange(-CP[0], len(t) - CP[-1])
                    rows.append(t[CP[None, :] + offs[:, None]])
                    blocks.append((f"Morse {'with' if with_e else 'without'} E's, {spell}, slab order "
                                   f"{''.join(map(str, perm))}{' reversed' if rev else ''}", int(offs[0]), len(offs), row0))
                    row0 += len(offs)
    return np.concatenate(rows), MorseLabels(blocks)


# ---------------------------------------------------------------- B. overlays
def grid(name):
    return [l.strip() for l in (DATA / name).read_text().splitlines() if l.strip()]


LEFT, TABLEAU = grid("sculpture_left.txt"), grid("tableau.txt")


def k4_cells():
    """(row, col) of each K4 letter on the cipher panel as carved."""
    cells = [(r, c) for r, line in enumerate(LEFT) for c, ch in enumerate(line) if ch.isalpha()]
    assert "".join(LEFT[r][c] for r, c in cells[-97:]) == K4
    return cells[-97:]


K4_CELLS = k4_cells()


def overlay_keys():
    keys, labels = [], []
    crib_cells = [K4_CELLS[p] for p in CRIB_POS]
    for sname, g0 in (("tableau", TABLEAU), ("cipher panel", LEFT)):
        width = max(len(r) for r in g0)
        for mh, mv, ra in itertools.product((False, True), repeat=3):
            g = [row[::-1] if mh else row for row in (g0[::-1] if mv else g0)]
            if ra:
                g = [" " * (width - len(row)) + row for row in g]
            for dr in range(-len(g), len(g)):
                for dc in range(-34, 34):
                    k = []
                    for r, c in crib_cells:
                        rr, cc = r + dr, c + dc
                        k.append(AZ.index(g[rr][cc]) if 0 <= rr < len(g) and 0 <= cc < len(g[rr]) and g[rr][cc].isalpha() else -1)
                    if -1 in k:
                        continue
                    keys.append(k)
                    labels.append(f"{sname}{' mirrored' if mh else ''}{' upside down' if mv else ''}"
                                  f"{' right-aligned' if ra else ''}, shift rows {dr:+d} cols {dc:+d}")
    return np.array(keys, dtype=np.int8), labels


# ---------------------------------------------------------------- C. K4's carved block
def block_perms():
    """Permutations (plaintext index -> ciphertext index) on K4's 4x31 block, offset 27."""
    R, W, OFF = 4, 31, 27
    assert K4_CELLS[0][1] == OFF and all(len(LEFT[r]) == W for r in range(K4_CELLS[0][0], K4_CELLS[0][0] + R))
    cells = [divmod(OFF + i, W) for i in range(97)]
    pos = {cell: i for i, cell in enumerate(cells)}
    perms = {}
    add = lambda order, desc: add_perm(perms, order, desc)

    for name, rt in route.base_routes(R, W).items():
        for fl in range(4):
            r2 = [((R - 1 - r) if fl & 2 else r, (W - 1 - c) if fl & 1 else c) for r, c in rt]
            for rev in (0, 1):
                add([pos[x] for x in (r2[::-1] if rev else r2) if x in pos], f"block route {name} flip={fl} rev={rev}")
    rows = [TABLEAU[r] for r in range(len(TABLEAU))]
    keywords = {}
    for r, row in enumerate(rows):
        for tag, word in ((f"tableau row {r + 1}", row[:31]), (f"tableau row {r + 1} (last 31)", row[-31:])):
            if len(word) == 31:
                keywords.setdefault(word, tag)
    for word, tag in keywords.items():
        order = sorted(range(31), key=lambda i: (word[i], i))      # column read k-th
        for up in (0, 1):
            seq = []
            for col in order:
                colcells = [(r, col) for r in range(R) if (r, col) in pos]
                seq += [pos[x] for x in (colcells[::-1] if up else colcells)]
            add(seq, f"block columnar keyed by {tag}{' columns up' if up else ''}")
    return perms


# ---------------------------------------------------------------- D. compass-bearing routes
SLOPES = [(1, 2), (2, 1), (1, 3), (3, 1), (2, 5), (5, 2)]   # (rows up, columns right) per step


def add_perm(perms, order, desc):
    sigma = [0] * 97
    for j, i in enumerate(order):
        sigma[i] = j
    inv = [0] * 97
    for i, j in enumerate(sigma):
        inv[j] = i
    perms.setdefault(tuple(sigma), desc)
    perms.setdefault(tuple(inv), desc + " inv")


def compass_perms():
    shapes = []
    for dim in range(2, 49):
        W, R = dim, -(-97 // dim)
        shapes.append((R, W, [(r, c) for r in range(R) for c in range(W)][:97], f"rowfill dim={dim}"))
        R, W = dim, -(-97 // dim)
        shapes.append((R, W, [(r, c) for c in range(W) for r in range(R)][:97], f"colfill dim={dim}"))
    shapes.append((4, 31, [divmod(27 + i, 31) for i in range(97)], "K4 block"))
    perms = {}
    for R, W, filled, label in shapes:
        pos = {cell: i for i, cell in enumerate(filled)}
        for a, b in SLOPES:
            lines = collections.defaultdict(list)
            for r in range(R):
                for c in range(W):
                    lines[b * r + a * c].append((r, c))
            ordered = [sorted(lines[k], key=lambda x: x[1]) for k in sorted(lines)]
            for zz in (0, 1):
                rt = [x for n, ln in enumerate(ordered) for x in (ln[::-1] if zz and n % 2 else ln)]
                for fl in range(4):
                    r2 = [((R - 1 - r) if fl & 2 else r, (W - 1 - c) if fl & 1 else c) for r, c in rt]
                    for rev in (0, 1):
                        add_perm(perms, [pos[x] for x in (r2[::-1] if rev else r2) if x in pos],
                                 f"{label} slope {a}:{b}{' zigzag' if zz else ''} flip={fl} rev={rev}")
    return perms


def route_report(title, perms, R):
    surv, M = route.search(K4, perms)
    real = collections.Counter(s[0] for s in surv)
    exp = route.expected(perms)
    agg = collections.Counter()
    for s in range(R):
        agg.update(x[0] for x in route.search(rand_ct(700 + s), perms)[0])
    print(f"{title}: {M} distinct permutations, 8 families, key length 1-26 before or after")
    for c in sorted(set(real) | set(agg) | {c for c in exp if exp[c] > 0.005}):
        print(f"  c={c:2}: K4 {real.get(c, 0):5}   random mean {agg.get(c, 0) / R:8.2f}   chance {exp.get(c, 0):8.2f}")
    for s in sorted(surv, reverse=True)[:3]:
        print("   strongest K4:", s)
    print()


# ---------------------------------------------------------------- E. physical-word alphabets
PHYS_WORDS = ["DESPARATLY", "PALIMPCEST", "YAR", "HILL", "EQUAL", "QUA", "VIRTUALLYINVISIBLE", "DIGETAL",
              "INTERPRETATIT", "INTERPRETATU", "SHADOWFORCES", "LUCIDMEMORY", "TISYOURPOSITION", "SOS",
              "MORSE", "LODESTONE", "COMPASSROSE"]


def alphabet_survivors(ct):
    al = {"AZ": AZ, "KA": KA, **{w: attacks.keyed(w) for w in PHYS_WORDS}}
    al = {k: v for k, v in al.items() if k in ("AZ", "KA") or v not in (AZ, KA)}
    obs, exp, hits = collections.Counter(), collections.Counter(), []
    for xn, yn in itertools.product(al, repeat=2):
        if xn in ("AZ", "KA") and yn in ("AZ", "KA"):
            continue
        x, y = ({c: i for i, c in enumerate(al[n])} for n in (xn, yn))
        for kind in ("vig", "beau"):
            pairs = [(p, attacks.kval(kind, x, y, CRIBS[p], ct[p])) for p in CRIB_POS]
            for per in range(1, 27):
                ok, c = attacks.periodic(pairs, per)
                if c:
                    exp[c] += 26.0 ** -c
                    if ok:
                        obs[c] += 1
                        hits.append((c, f"{kind} P={xn} C={yn} period {per}"))
    return obs, exp, sorted(hits, reverse=True)[:5]


def rand_ct(seed):
    rnd = random.Random(seed)
    return "".join(rnd.choice(AZ) for _ in range(97))


def main(R=20):
    print("A/B: best match counts out of 24 (a correct key scores 24), K4 against random ciphertexts\n")
    for title, (keys, labels) in (("A. Morse slabs as running key", morse_keys()), ("B. overlays", overlay_keys())):
        k4 = best_matches(K4, keys, labels)
        rs = sorted(best_matches(rand_ct(900 + s), keys, labels)[0][0] for s in range(R))
        print(f"{title}: {len(keys):,} placements x 8 families x 2 key alphabets")
        print(f"  K4 best {k4[0][0]}/24;  {R} random ciphertexts' best: {rs}")
        for m, lab, fam, ka in k4[:3]:
            print(f"    {m}/24  {lab}  {fam}  {ka}")
        print()

    route_report("C. K4's carved 4x31 block (routes, tableau-row columnar)", block_perms(), R)
    route_report("D. compass-bearing routes (slopes 1:2, 2:1, 1:3, 3:1, 2:5, 5:2)", compass_perms(), R)
    obs, exp, hits = alphabet_survivors(K4)
    print(f"E. keyword alphabets from physical words ({', '.join(PHYS_WORDS)}), repeating key 1-26")
    print("   (levels from 2 constraints: the only 1-constraint tests are key length 26, where clue 22 (E) and")
    print("    clue 74 (K->K) share a key letter; that one check's outcome is fixed by each alphabet's structure)")
    for c in sorted(c for c in set(obs) | {c for c in exp if exp[c] > 0.005} if c >= 2):
        print(f"  c={c:2}: K4 {obs.get(c, 0):5}   chance {exp.get(c, 0):8.2f}")
    for h in hits[:3]:
        print("   strongest K4:", h)


if __name__ == "__main__":
    main()
