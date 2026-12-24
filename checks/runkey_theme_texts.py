"""Running-key search over the two on-theme texts the repo already holds but never ran as keys:
the German Wikipedia *Weltzeituhr (Alexanderplatz)* article (data/weltzeituhr_de.txt) and the
English Wikipedia *Kryptos* article (data/wiki_kryptos.txt).

BERLINCLOCK is the Weltzeituhr (Sanborn, 2025), and K1-K3's answers are said to bear on K4, so
both texts are natural running-key candidates. The method and the 12/24 signal threshold are
exactly runkey.py's (whose planted check -- "running key from Carter vol 1 with two typos" in
verify.py -- already shows the search finds a real running key when one is present); this script
only points that same search at two extra sources. Letters A-Z only; forward and reversed.
"""
import os as _os, sys as _sys
_ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
_sys.path.insert(0, _ROOT); _os.chdir(_ROOT)   # run from anywhere; paths are repo-relative
import pathlib
import numpy as np
from kryptos import K4, CRIBS, CRIB_POS, AZ, KA

THRESH = 12
POS = np.array(CRIB_POS)


def ai(alpha):
    out = np.empty(26, dtype=np.int8)
    for i, c in enumerate(alpha):
        out[ord(c) - 65] = i
    return out


def letters(path):
    raw = pathlib.Path(path).read_text(errors="ignore").upper()
    b = np.frombuffer(raw.encode("ascii", "ignore"), dtype=np.uint8)
    return (b[(b >= 65) & (b <= 90)] - 65).astype(np.int8)


fams = [(k, xn, yn) for k in ("vig", "beau") for xn in ("AZ", "KA") for yn in ("AZ", "KA")]
A = {"AZ": ai(AZ), "KA": ai(KA)}
sources = {
    "weltzeituhr_de": letters("data/weltzeituhr_de.txt"),
    "wiki_kryptos":   letters("data/wiki_kryptos.txt"),
}

for base, t0 in sources.items():
    for name, t in ((base, t0), (base + " (reversed)", t0[::-1].copy())):
        L = len(t) - int(POS[-1])
        best = (0, None)
        for kind, xn, yn in fams:
            x, y = A[xn], A[yn]
            p = np.array([x[ord(CRIBS[q]) - 65] for q in CRIB_POS])
            c = np.array([y[ord(K4[q]) - 65] for q in CRIB_POS])
            need = (c - p) % 26 if kind == "vig" else (c + p) % 26
            for kan in ("x", "y"):
                keyidx = (x if kan == "x" else y)[t]
                score = np.zeros(L, dtype=np.int16)
                for j, pos in enumerate(POS):
                    score += keyidx[pos: pos + L] == need[j]
                m = int(score.max())
                if m > best[0]:
                    best = (m, f"{kind}-P{xn}-C{yn} key via {kan} offset {int(score.argmax())}")
                for o in np.nonzero(score >= THRESH)[0]:
                    print(f"HIT {name}: {int(score[o])}/24 {kind}-P{xn}-C{yn} key via {kan} offset {o}")
        print(f"{name:26} {len(t):7} letters  best {best[0]:2}/24  ({best[1]})")
print(f"\nthreshold {THRESH}/24; chance tops out about 9/24 at this scale (see results/10)")
