"""Planted-cipher verification for every search in this repo.

Each check encrypts a fake 97-letter plaintext (random letters, with the four released clue words
at their real positions) using a method from a searched family, hands that ciphertext to the same
search code that was run on K4, and requires the search to find it. A search that cannot find a
planted example has proved nothing about K4, so every "eliminated" claim in SEARCH.md rests on one
of these passing.

usage: make verify          (builds bin/, then runs this)
       python3 verify.py --slow   (adds the simulated-annealing recovery checks, ~2 min)
"""
import contextlib
import io
import os
import pathlib
import random
import subprocess
import sys

import kryptos
from kryptos import AZ, KA, CRIBS, K1_CT, K1_PT, K2_PT

ROOT = pathlib.Path(__file__).resolve().parent
KAI = {c: i for i, c in enumerate(KA)}
results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""))


def fake_pt(seed):
    rnd = random.Random(seed)
    pt = [rnd.choice(AZ) for _ in range(97)]
    for p, ch in CRIBS.items():
        pt[p] = ch
    return "".join(pt), rnd


def quiet(fn, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        r = fn(*a, **k)
    return r, buf.getvalue()


def patched(mods, ct, fn):
    old = [m.K4 for m in mods]
    for m in mods:
        m.K4 = ct
    try:
        return fn()
    finally:
        for m, o in zip(mods, old):
            m.K4 = o


def run_bin(args, ct=None):
    return subprocess.run([str(ROOT / "bin" / args[0])] + args[1:] + ([ct] if ct else []),
                          capture_output=True, text=True, cwd=ROOT).stdout


def columnar_sigma(w, order, n=97):
    rows, s, t = -(-n // w), [0] * n, 0
    for col in order:
        for r in range(rows if (n % w == 0 or col < n % w) else rows - 1):
            s[r * w + col] = t
            t += 1
    return s


def rotation(w, ccw, n=97):
    rows, sig, t = -(-n // w), [0] * n, 0
    for k in range(w):
        col = w - 1 - k if ccw else k
        nrow = rows if (col < n % w or n % w == 0) else rows - 1
        for rr in range(nrow):
            sig[(rr if ccw else nrow - 1 - rr) * w + col] = t
            t += 1
    return sig


# ------------------------------------------------------------------ ground truth
k = kryptos.keyword_vals(KA, "PALIMPSEST")
check("K1 decrypts with the KRYPTOS tableau and PALIMPSEST",
      kryptos.decrypt("vig", KA, K1_CT, (k * 10)[:len(K1_CT)]) == K1_PT)
check("ciphertext is 97 letters and the clues sit at 22-34, 64-74",
      len(kryptos.K4) == 97 and kryptos.K4[21:34] == "FLRVQQPRNGKSS" and kryptos.K4[63:74] == "NYPVTTMZFPK")

# ------------------------------------------------------------------ attacks.py
import attacks
pt, _ = fake_pt(7)
key = [KAI[c] for c in "KRYPTOSCLOCK"]
ct = "".join(KA[(KAI[p] + key[i % 12]) % 26] for i, p in enumerate(pt))
_, out = quiet(patched, [attacks], ct, attacks.test_periodic)
check("periodic key (KA Vigenere, period 12)", "vig  P:KA C:KA  falsifiable survivors: [(12," in out)
ct = "".join(KA[(KAI[p] + KAI[K2_PT[100 + i]]) % 26] for i, p in enumerate(pt))
_, out = quiet(patched, [attacks], ct, attacks.test_running_key)
check("running key (K2 plaintext, offset 100)", "('vig', 'KA', 'KA', 'x', 100)" in out)
c = []
for i, p in enumerate(pt):
    c.append(KA[(KAI[p] + (KAI["Q"] if i < 5 else KAI[c[i - 5]])) % 26])
_, out = quiet(patched, [attacks], "".join(c), attacks.test_autokey)
check("ciphertext autokey (lag 5)", "vig  P:KA C:KA key=ct via x-alphabet  survivors: [(5," in out)

# ------------------------------------------------------------------ typo.py
import typo
pt, _ = fake_pt(11)
key = [KAI[c] for c in "BERLINCLOCK"]
c = [KA[(KAI[p] + key[i % 11]) % 26] for i, p in enumerate(pt)]
c[29] = "A" if c[29] != "A" else "B"
_, out = quiet(patched, [typo, attacks], "".join(c), typo.main)
check("typo tolerance: one wrong clue letter", "'drop 30', 'vig-PKA-CKA', 'periodic p=11'" in out)
pt98 = pt[:45] + "Q" + pt[45:]
c98 = [KA[(KAI[p] + key[i % 11]) % 26] for i, p in enumerate(pt98)]
_, out = quiet(patched, [typo, attacks], "".join(c98[:45] + c98[46:]), typo.main)
check("typo tolerance: one dropped letter", "'shift@35+1', 'vig-PKA-CKA', 'periodic p=11'" in out)

# ------------------------------------------------------------------ bin/trans (columnar, rotation, keyword)
pt, rnd = fake_pt(3)
sig = columnar_sigma(7, [3, 0, 6, 1, 5, 2, 4])
inter = [KA[(KAI[p] + KAI["PALIMPS"[i % 7]]) % 26] for i, p in enumerate(pt)]
ct = [None] * 97
for i in range(97):
    ct[sig[i]] = inter[i]
out = run_bin(["trans", "7", "8"], "".join(ct))
check("columnar transposition, every order (w=7) + KA Vigenere", "w=7 ord=3,0,6,1,5,2,4 updown=0 inv=0 fam=vig-PKA-CKA order=A per=7" in out)
out = run_bin(["dfs", "7", "7", "12", "8"], "".join(ct))
check("pruned column search (dfs) finds the same plant", "dir=0 fam=vig-PKA-CKA order=A per=7 checks=17 ord=3,0,6,1,5,2,4" in out)

pt, _ = fake_pt(5)
s1, s2 = rotation(24, 0), rotation(8, 0)
sig = [s2[s1[i]] for i in range(97)]
inter = [None] * 97
for i in range(97):
    inter[sig[i]] = pt[i]
key = [KAI[ch] for ch in "ABSCISSAXY"]
ct = "".join(KA[(key[j % 10] - KAI[inter[j]]) % 26] for j in range(97))
out = run_bin(["trans", "rot", "8"], ct)
check("K3-style double rotation (24 then 8) + KA Beaufort", "w=2 ord=24,8 updown=0 inv=0 fam=beau-PKA-CKA order=B per=10" in out)

pt, _ = fake_pt(9)
word = "PALIMPSESTABSCISSA"
order = sorted(range(len(word)), key=lambda i: (word[i], i))
sig = columnar_sigma(len(word), order)
inter = [None] * 97
for i in range(97):
    inter[sig[i]] = pt[i]
ct = "".join(AZ[(AZ.index(inter[j]) + AZ.index("SHADOWS"[j % 7])) % 26] for j in range(97))
line = f"{word} {len(word)} {','.join(map(str, order))}\n"
out = subprocess.run([str(ROOT / "bin/trans"), "ord", "8", ct], input=line, capture_output=True, text=True).stdout
check("keyword-ordered columnar (PALIMPSESTABSCISSA, w=18)", "keyword PALIMPSESTABSCISSA" in out)

# ------------------------------------------------------------------ alphabets
import dictalpha
import numpy as np
from attacks import keyed
W = keyed("TELESCOPE")
wi = {ch: i for i, ch in enumerate(W)}
pt, rnd = fake_pt(2)
key = [3, 17, 8, 22, 5, 11, 0, 19]
ct = "".join(W[(key[i % 8] - wi[p]) % 26] for i, p in enumerate(pt))
old = dictalpha.CL
dictalpha.CL = np.array([ord(ct[p]) - 65 for p in kryptos.CRIB_POS])
_, out = quiet(dictalpha.main, ["TELESCOPE", "GARDEN", "PIANO"])
dictalpha.CL = old
check("dictionary keyed alphabet (Quagmire III Beaufort, TELESCOPE)", "Q3 beau period 8 checks 16" in out)

import mixedalpha
pt, rnd = fake_pt(21)
xs = list(AZ); rnd.shuffle(xs); X = "".join(xs)
key = [rnd.randrange(26) for _ in range(9)]
ct = "".join(KA[(X.index(p) + key[i % 9]) % 26] for i, p in enumerate(pt))
check("any masking alphabet + periodic key (general Quagmire I)",
      patched([mixedalpha], ct, lambda: mixedalpha.run("plain", "vig", "KA", 9))[0])

import quag34
for mode, kind, per, seed in (("III", "vig", 7, 31), ("III", "beau", 7, 32), ("IV", "vig", 5, 33)):
    pt, rnd = fake_pt(seed)
    A = "".join(rnd.sample(AZ, 26)); B = "".join(rnd.sample(AZ, 26))
    key = [rnd.randrange(26) for _ in range(per)]
    if mode == "III":
        ct = "".join(A[((A.index(p) + key[i % per]) if kind == "vig" else (key[i % per] - A.index(p))) % 26] for i, p in enumerate(pt))
    else:
        ct = "".join(B[(A.index(p) + key[i % per]) % 26] for i, p in enumerate(pt))
    r = patched([quag34], ct, lambda: quag34.solve(mode, per, kind)[0])
    out = run_bin(["quag3", {"III": kind, "IV": "vig4"}[mode], str(per)], ct)
    check(f"general Quagmire {mode} {kind} period {per} (Python and C solvers)", r is True and " SAT" in out)

import layer2
pt, _ = fake_pt(4)
u = [KAI[ch] for ch in "PALIMPSEST"]; v = [KAI[ch] for ch in "ABSCISSA"]
mid = [KA[(KAI[p] + u[i % 10]) % 26] for i, p in enumerate(pt)]
ct = "".join(KA[(KAI[m] + v[i % 8]) % 26] for i, m in enumerate(mid))
check("K1/K2 cipher applied twice (PALIMPSEST then ABSCISSA)",
      layer2.test("vig", KA, 8, 10, ct=ct)[0] and not layer2.test("vig", KA, 7, 10, ct=ct)[0])

import runkey_mixed
pt, rnd = fake_pt(12)
X = "".join(rnd.sample(AZ, 26))
ct = "".join(KA[(X.index(p) + KAI[K2_PT[57 + i]]) % 26] for i, p in enumerate(pt))
r = patched([runkey_mixed], ct, lambda: (runkey_mixed.check("plain", "vig", "KA", "KA", K2_PT, 57),
                                         runkey_mixed.check("plain", "vig", "KA", "KA", K2_PT, 58)))
check("K2 as running key under a masking alphabet", r[0][0] and not r[1][0])

import digits
pt, rnd = fake_pt(6)
key = [rnd.randrange(10) for _ in range(97)]
ct = "".join(AZ[(AZ.index(p) + key[i]) % 26] for i, p in enumerate(pt))
hits, _ = quiet(digits.main, ct)
check("digit keystream (Gronsfeld/Gromark shape) passes the digit filter",
      any(h[0] == "x=AZ y=W" and h[1] == "C=P+d" and h[2] == AZ for h in hits))

# ------------------------------------------------------------------ Trifid
import trifid
bad = tot = 0
for seed in range(2):
    rnd = random.Random(100 + seed)
    cells = [(a, b, c_) for a in range(3) for b in range(3) for c_ in range(3)]
    rnd.shuffle(cells)
    cube = dict(zip(AZ + "+", cells))
    pt, _ = fake_pt(200 + seed)
    for per in (3, 7, 12, 20):
        for off in (0, 1):
            ct = (trifid.encrypt(pt[:off], per, cube) if off else "") + trifid.encrypt(pt[off:], per, cube)
            tot += 1
            bad += trifid.solve(trifid.equalities(ct, per, off))[0] is not True
check("Trifid, random cubes, several periods and offsets", bad == 0, f"{tot - bad}/{tot}")

# ------------------------------------------------------------------ 6x6 Bifid (bifid6.py)
import bifid6
bad = tot = 0
rnd = random.Random(300)
for swapped in (False, True):
    for per, off in ((5, 0), (8, 3), (13, 0), (97, 0)):
        pt, _ = fake_pt(400 + tot)
        ct = bifid6.encrypt(pt, per, bifid6.random_square(rnd), off, swapped)
        tot += 1
        bad += bifid6.solve(bifid6.equalities(ct, per, off, swapped), limit=3_000_000)[0] is not True
check("6x6 Bifid, random squares, both output conventions, several periods", bad == 0, f"{tot - bad}/{tot}")
bad = tot = 0
for per, off in ((6, 0), (9, 4), (17, 0), (97, 0)):
    pt, _ = fake_pt(450 + tot)
    ct = bifid6.encrypt(pt, per, bifid6.random_square(rnd), off, sq_out=bifid6.random_square(rnd))
    tot += 1
    bad += bifid6.solve_conj(bifid6.equalities_conj(ct, per, off), limit=3_000_000)[0] is not True
check("conjugated 6x6 Bifid (separate input and output squares)", bad == 0, f"{tot - bad}/{tot}")

# ------------------------------------------------------------------ double columnar (bin/dbl via dblcol.py)
import dblcol
for s1, s2, pl, kind, xa, ya, word, seed in (
        ((5, 0, [3, 0, 4, 1, 2]), (7, 1, [6, 2, 0, 5, 1, 3, 4]), "M", "vig", KA, KA, "KRYPTO", 61),
        ((6, 1, [4, 1, 5, 0, 3, 2]), (5, 0, [2, 4, 0, 3, 1]), "B", "beau", AZ, KA, "PALIMPS", 62),
        ((4, 0, [1, 3, 0, 2]), (6, 0, [5, 0, 2, 4, 1, 3]), "A", "vig", AZ, AZ, "BERLINCLO", 63)):
    pt, _ = fake_pt(seed)
    ct = dblcol.encrypt(pt, s1, s2, pl, kind, xa, ya, [ya.index(c) for c in word])
    out, _ = dblcol.run(ct, (s1[0], s1[0]), (s2[0], s2[0]), 10)
    fam = f"{kind}-P{'KA' if xa == KA else 'AZ'}-C{'KA' if ya == KA else 'AZ'}"
    want = (f"SURVIVOR w1={s1[0]} d1={s1[1]} o1={','.join(map(str, s1[2]))} w2={s2[0]} d2={s2[1]} "
            f"o2={','.join(map(str, s2[2]))} fam={fam} key={pl} per={len(word)} ")
    check(f"double columnar {s1[0]}x{s2[0]}, key {dict(A='before', M='between', B='after')[pl]} the stages, period {len(word)}",
          any(l.startswith(want) for l in out))

# ------------------------------------------------------------------ one wrong clue letter (bin/trans TYPO=1)
pt, rnd = fake_pt(3)
sig = columnar_sigma(7, [3, 0, 6, 1, 5, 2, 4])
inter = [KA[(KAI[p] + KAI["PALIMPS"[i % 7]]) % 26] for i, p in enumerate(pt)]
ct = [None] * 97
for i in range(97):
    ct[sig[i]] = inter[i]
ct[sig[29]] = AZ[(AZ.index(ct[sig[29]]) + 5) % 26]          # carving slip on the letter holding clue 30
typo_out = subprocess.run([str(ROOT / "bin/trans"), "7", "8", "".join(ct)], capture_output=True, text=True,
                          env={**os.environ, "TYPO": "1"}).stdout
check("columnar (w=7) + KA Vigenere with one carving slip, found with one wrong clue allowed",
      "ord=3,0,6,1,5,2,4 updown=0 inv=0 fam=vig-PKA-CKA order=A per=7 checks=16 wrong-clue-at=30" in typo_out)

# ------------------------------------------------------------------ physical installation (physical.py)
import physical
import route


def tab_enc(pt, keys, kind, xa, ya):
    X = {c: i for i, c in enumerate(xa)}
    return "".join(ya[((X[p] + k) if kind == "vig" else (k - X[p])) % 26] for p, k in zip(pt, keys))


pt, _ = fake_pt(81)
toks = [[t for t in l.replace("|", " ").split()] for l in physical.MORSE]
order = (4, 1, 6, 0, 3, 5, 2)
mkey = "".join("".join(toks[i]) for i in order)[3:100]
ct = tab_enc(pt, [KA.index(c) for c in mkey], "beau", AZ, KA)
keys, labels = physical.morse_keys()
m = physical.match_counts(ct, keys)
check("Morse slabs as running key (slab order 4160352, offset 3, Beaufort)",
      m[labels.index("Morse with E's, INTERPRETATIT, slab order 4160352, offset 3")] == 24)

pt, _ = fake_pt(82)
g = [row[::-1] for row in physical.TABLEAU]                      # mirrored tableau, shifted up 3 rows
okey = [g[r - 3][c] if 0 <= r - 3 and c < len(g[r - 3]) else "A" for r, c in physical.K4_CELLS]
ct = tab_enc(pt, [KA.index(c) for c in okey], "vig", KA, KA)   # key letters read in KRYPTOS order
keys, labels = physical.overlay_keys()
m = physical.match_counts(ct, keys)
check("overlay key: mirrored tableau shifted 3 rows (KA Vigenere)",
      m[labels.index("tableau mirrored, shift rows -3 cols +0")] == 24)

for perms_fn, want_desc, word, seed, model in (
        (physical.block_perms, "block columnar keyed by tableau row 7", "SHADOWS", 83, "A"),
        (physical.compass_perms, "rowfill dim=13 slope 1:2 flip=0 rev=0", "LODESTN", 84, "B")):
    perms = perms_fn()
    sigma = next(k for k, v in perms.items() if v == want_desc)
    pt, _ = fake_pt(seed)
    kv = [KA.index(c) for c in word]
    ct = [None] * 97
    if model == "A":                       # key after the transposition, indexed by ciphertext position
        inter = [None] * 97
        for i in range(97):
            inter[sigma[i]] = pt[i]
        ct = tab_enc(inter, [kv[j % len(kv)] for j in range(97)], "vig", KA, KA)
    else:                                  # key before it, indexed by plaintext position
        sub = tab_enc(pt, [kv[i % len(kv)] for i in range(97)], "vig", KA, KA)
        for i in range(97):
            ct[sigma[i]] = sub[i]
        ct = "".join(ct)
    surv, _ = route.search(ct, perms)
    check(f"physical transposition ({want_desc}) + KA Vigenere period {len(word)}",
          any(x[1] == want_desc and x[2] == model and x[3] == "vig-PKA-CKA" and x[4] == len(word) for x in surv))

pt, _ = fake_pt(85)
xa, ya = attacks.keyed("DESPARATLY"), KA
ct = tab_enc(pt, [ya.index(c) for c in ("SANBORN" * 14)[:97]], "vig", xa, ya)
obs, exp, hits = physical.alphabet_survivors(ct)
check("keyword alphabet from a physical word (DESPARATLY) + repeating key, period 7",
      any(h[1] == "vig P=DESPARATLY C=KA period 7" and h[0] >= 10 for h in hits))


# ------------------------------------------------------------------ generated keystreams (genkey.py)
import genkey


def tableau_enc(pt, keys, kind, xa, ya):
    X = {ch: i for i, ch in enumerate(xa)}
    return "".join(ya[((X[p] + kk) if kind == "vig" else (kk - X[p])) % 26] for p, kk in zip(pt, keys))


pt, rnd = fake_pt(41)
co = [rnd.randrange(26) for _ in range(6)]
ks = [rnd.randrange(26) for _ in range(5)]
while len(ks) < 97:
    ks.append((co[0] + sum(co[j] * ks[-j] for j in range(1, 6))) % 26)
res = genkey.run(tableau_enc(pt, ks, "vig", KA, KA))
check("linear-recurrence keystream (order 5 + constant, KA Vigenere)", any(t[:2] == ("vig-KA-KA", 5) for t in res["linear"]))
pt, rnd = fake_pt(42)
ks = [rnd.randrange(26) for _ in range(40)]
while len(ks) < 97:
    ks.append((ks[-2] + ks[-40]) % 26)
res = genkey.run(tableau_enc(pt, ks, "beau", AZ, KA))
check("lagged-Fibonacci keystream (lags 2 and 40, Beaufort)", any(t[:5] == ("beau-AZ-KA", 2, 40, 1, 1) for t in res["lagged"]))
pt, rnd = fake_pt(43)
cc = []
for i, p in enumerate(pt):
    kk = rnd.randrange(26) if i < 11 else (5 + KAI[cc[i - 3]] - KAI[cc[i - 11]]) % 26
    cc.append(KA[(AZ.index(p) + kk) % 26])
res = genkey.run("".join(cc))
check("two-tap ciphertext-feedback keystream (taps 3 and 11)", any(t[:5] == ("vig-AZ-KA", 3, 11, 1, -1) for t in res["feedback2"]))

# ------------------------------------------------------------------ route ciphers (route.py)
import route
perms = route.permutations()
for target, model, kind, xa, ya, word, seed in (
        ("rowfill dim=9 spiral_cw flip=1 rev=0 inv=0", "A", "vig", KA, KA, "PALIMPS", 51),
        ("colfill dim=7 diag_zz flip=2 rev=1 inv=1", "B", "beau", AZ, KA, "BERLINCLOK", 52)):
    sigma = route.ALIAS[target]
    pt, _ = fake_pt(seed)
    X, Y = {ch: i for i, ch in enumerate(xa)}, {ch: i for i, ch in enumerate(ya)}
    kv = [Y[ch] for ch in word]
    enc1 = lambda kk, ch: ya[((X[ch] + kk) if kind == "vig" else (kk - X[ch])) % 26]
    ct = [None] * 97
    if model == "A":
        inter = [None] * 97
        for i in range(97):
            inter[sigma[i]] = pt[i]
        ct = [enc1(kv[j % len(kv)], inter[j]) for j in range(97)]
    else:
        for i in range(97):
            ct[sigma[i]] = enc1(kv[i % len(kv)], pt[i])
    surv, _ = route.search("".join(ct), perms)
    fam = f"{kind}-P{'KA' if xa == KA else 'AZ'}-C{'KA' if ya == KA else 'AZ'}"
    check(f"route cipher ({target.split(' rev')[0]}), key {'after' if model == 'A' else 'before'} it, period {len(word)}",
          any(s[1] == perms[sigma] and s[2] == model and s[3] == fam and s[4] == len(word) for s in surv))

# ------------------------------------------------------------------ running key over downloaded texts
carter = ROOT / "data/running_keys/carter_vol1.txt"
if carter.exists():
    import runkey
    t = runkey.load(carter)
    pt, _ = fake_pt(4)
    c = [KA[(KAI[p] + KAI[AZ[t[123456 + i]]]) % 26] for i, p in enumerate(pt)]
    c[25] = "Z" if c[25] != "Z" else "Y"
    c[70] = "Q" if c[70] != "Q" else "R"
    _, out = quiet(patched, [runkey], "".join(c), runkey.main)
    check("running key from Carter vol 1 with two typos", "22/24 vig-PKA-CKA key via x offset 123456" in out)
else:
    print("SKIP  running key over downloaded texts (run checks/fetch_texts.sh first)")

# ------------------------------------------------------------------ slow: English-scored annealing
if "--slow" in sys.argv:
    for mode, per in ((1, 13), (2, 13)):
        o = subprocess.run([sys.executable, "checks/plant_sa.py", str(mode), str(per), "1"], capture_output=True, text=True, cwd=ROOT).stdout.split()
        best = subprocess.run([str(ROOT / "bin/sa"), str(mode), str(per), "12", "4000000", o[0], "1"],
                              capture_output=True, text=True, cwd=ROOT, env={"CRIBW": "10"}).stdout
        got = [l.split()[1] for l in best.splitlines() if l.startswith("BEST")][0]
        n = sum(a == b for a, b in zip(o[1], got))
        check(f"annealing recovers a planted Quagmire {'I' if mode == 1 else 'II'} period {per}", n >= 85, f"{n}/97 letters")

print(f"\n{sum(results)}/{len(results)} checks passed")
sys.exit(0 if all(results) else 1)
