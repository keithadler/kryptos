# Kryptos K4: a documented search

*Status as of 2026-12-24. No solution found. This document records what the 24 publicly released
plaintext letters rule out, how each claim was tested, and what they cannot decide.*

## 1. What is known

K4 is the 97-letter fourth passage of Jim Sanborn's *Kryptos* (CIA headquarters, 1990):

```
OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR
```

Sanborn has released 24 plaintext letters at fixed positions:

| Positions (1-based) | Ciphertext | Plaintext | Released |
|---|---|---|---|
| 22–25 | FLRV | EAST | 2020 |
| 26–34 | QQPRNGKSS | NORTHEAST | 2020 |
| 64–69 | NYPVTT | BERLIN | 2010 |
| 70–74 | MZFPK | CLOCK | 2014 |

In November 2025 he confirmed that BERLINCLOCK means the World Clock (Weltzeituhr) at
Alexanderplatz. He also said a 1986 trip to Egypt and the 1989 fall of the Berlin Wall bear on the
solution, and that the theme is "delivering a message". In 2006 he said the answers to K1–K3
contain clues to K4.

**Public status.** Jarett Kobek and Richard Byrne found the full plaintext in Sanborn's papers at
the Smithsonian in September 2025, and Sanborn confirmed it. It has not been published, and the
files are sealed until 2075. The archive sold at auction for $962,500. Its buyer, Paradigm, checks
submitted answers against the solution for $1 each without learning it. The *method* is also
unpublished. Publicly, K4 is unsolved.

**Ground truth used here.** The sculpture text comes from Wikipedia's source (`data/SOURCES.md`).
It has 869 characters on the left side and 867 in the tableau, matching the published counts.
`verify.py` checks that K1 decrypts exactly with the KRYPTOS tableau and the key PALIMPSEST.

Two properties of the ciphertext matter throughout:
- **Index of coincidence 0.0361.** Random text is about 0.0385 and English about 0.066, so K4 is not
  English merely rearranged; some substitution flattens the letter frequencies.
- **One repeated pair.** Plaintext R becomes ciphertext P at both 28 and 66, 38 letters apart.
  **Position 74 is K→K**, a letter encrypting to itself.

## 2. How the search works

**Exact elimination.** The 24 clue letters are hard constraints. For a cipher family, the search
asks whether *any* key reproduces all 24. If none does, the family is **eliminated**, and that's a
proof, not a statistical judgment.

**Constraint counting.** A family is only tested if the clues actually constrain it. For example,
with a repeating key of length 30 no two clue letters share a key letter, so every such key "fits"
and nothing is learned. Every survivor is reported with the number of independent constraints it
satisfied. A random survivor holds c constraints with probability about 26⁻ᶜ, so survivors are
compared with the count chance alone would produce.

**Planted-cipher verification.** A search that can't find a known answer proves nothing about
K4. For every search, `verify.py` encrypts a fake plaintext (random letters, with the four clue
words in place) using a method from that family, runs the same search code on it, and requires a
find. `make verify` runs all 37 checks in about two minutes, and all pass.

**Calibration of satisfiable results.** Where the question is "does *any* alphabet or key fit"
(a constraint-satisfaction result), K4 passing can just mean the family is too flexible. Every
such result is repeated on random ciphertexts carrying the same clue letters. K4 counts as a lead
only if it passes where random text almost never does.

**English scoring only where proven.** Where the clues cannot decide a family, a
simulated-annealing attack scored by English four-letter-group statistics is used. It counts only
at settings where it first recovered planted ciphers of the same shape.

**Guesses kept separate.** Guessed plaintext (e.g. THE before BERLIN) is added only in an explicit
hypothesis mode (`KRYPTOS_GUESS=...`). It never changes the confirmed clues, and its results are
reported in their own section as conditional.

## 3. Assumptions: what "eliminated" means

Every elimination holds under these assumptions. If one is wrong, the affected results reopen.
1. **The ciphertext is the 97 letters as carved**, with no nulls and no missing letters. The
   exceptions are the typo passes: one wrong clue letter, or 1–3 letters added or dropped, for
   the repeating-key and running-key families (§4.A), and one wrong clue letter for the columnar
   transpositions (§4.C). A single wrong ciphertext letter only matters where it lands on a clue,
   so a one-wrong-clue pass also covers any single carving error.
2. **The clue positions are plaintext positions, aligned with the carved ciphertext positions.**
   Substitution-only families use them as given. Transposition searches treat them as positions in
   the plaintext before transposition.
3. **The `?` before OBKR belongs to K3**, whose plaintext ends "…CAN YOU SEE ANYTHING Q?".
4. **Letters are A–Z.** Alphabets are either A–Z, the sculpture's KRYPTOSABCDEFGHIJLMNQUVWXZ, or
   (where stated) arbitrary.
5. **"Tableau cipher" means** y(C) = x(P) + k (Vigenère) or y(C) = k − x(P) (Beaufort), with
   plaintext alphabet x and ciphertext alphabet y each A–Z or KRYPTOS-keyed. That gives 8 families,
   covering Vigenère, Beaufort, variant Beaufort and Quagmire I–IV with KRYPTOS. Variant Beaufort
   has the same survivors as Vigenère.

## 4. Results

Evidence files are in `results/`. "Verify" names the planted check in `verify.py` that shows
the search can find an example of that family.

### A. Tableau ciphers with repeating keys

| Family | Result | Evidence |
|---|---|---|
| Repeating key, length 1–26, all 8 tableau families | **Eliminated.** Lengths ≥ 27 are unconstrained by the clues. | `01` |
| Progressive key K[i mod p] + s·⌊i/p⌋ (key advances each cycle), p ≤ 26 | **Eliminated.** Only 1-constraint survivors at p = 26, which is chance. | `01` |
| Autokey, ciphertext- or plaintext-keyed, every lag | **Eliminated** | `01` |
| The 8 families with 20 theme-word alphabets (PALIMPSEST, ABSCISSA, WELTZEITUHR, …) | **Eliminated.** Best survivors hold 3 constraints, about 30 expected by chance. | `03` |
| The same with any of 209k dictionary-word alphabets (5 arrangements, Vigenère and Beaufort) | **Eliminated.** All 68k survivors sit at p = 26 on its single constraint. | `09` |
| Typo tolerance: repeating, progressive and running keys, allowing one wrong clue letter, or 1–3 letters added or dropped | **Eliminated.** 580 survivors against 516 expected by chance, none above 2 constraints. | `04` |
| Digit keys (Gronsfeld, Gromark, any keystream of 0–9 shifts), over A–Z, KRYPTOS and all dictionary alphabets | **Eliminated.** No alphabet makes all 24 shifts digits (best 21/24). | `11` |
| Keys from the World Clock that repeat every 24 or 12 letters (24 faces; the 24-lamp set-theory clock) | **Eliminated** as special cases of the repeating-key result | `01` |
| Keys generated by a rule: linear recurrence mod 26 of order 1–7 with a constant (which includes keys that are polynomials in the position, up to degree 6) | **Eliminated.** Solved exactly from both clue runs and carried across the gap; no recurrence fits, for K4 or for any of 40 random ciphertexts. | `26` |
| Lagged-Fibonacci keys k[i] = c ± k[i−a] ± k[i−b] (any lags to 96), and ciphertext-feedback keys with one tap (any multiplier), two taps, or a tap plus a progression | **No signal.** Survivors match random ciphertexts at every constraint level (e.g. lagged: 6 vs 5.4 at 2 constraints; feedback: 1 vs 0.1 at 3, which decrypts to gibberish). Only 6.5% of lag pairs meet 2+ constraints, so most lagged keys are untestable. | `26` |

### B. Keys taken from texts (running keys)

| Family | Result | Evidence |
|---|---|---|
| K1, K2, K3 plaintexts, the whole carved left side, the tableau; forward and reversed; every offset; 8 families | **Eliminated** | `02` |
| K1–K3 solutions with an *unknown* alphabet on one side (any of 26!); carved spellings, corrected spellings, K2's pre-2006 ending "IDBYROWS", and the carved K1–K3 ciphertext | **Eliminated.** 141k tests, 0 survivors, where chance survival is about 26⁻¹¹ each. | `18` |
| Carter's *The Tomb of Tut-ankh-Amen* vols 1–3 (source of K3), King James Bible, Declaration, Constitution, Bill of Rights, Poe vol 1, a 1923 Tutankhamen account; 8 families; tolerant of OCR errors and typos | **No signal.** 149M offsets; best 9/24 key letters, which chance reaches about 36 times at this scale. A planted Carter key with 2 typos scores 22/24. | `10` |
| The German *Weltzeituhr (Alexanderplatz)* and English *Kryptos* Wikipedia articles (both already in `data/`), forward and reversed, 8 families | **No signal.** Best 8/24, below the 9/24 chance reaches above. | `23` |

### C. Transposition combined with a repeating tableau key

| Family | Result | Evidence |
|---|---|---|
| Columnar, **every column order, widths 2–11**, columns read down/up/alternating, forward and inverse, key before or after, key length 1–26 | **Eliminated.** 44M column orders, 110 billion combinations. | `05`, `05b` |
| Columnar, **every column order, widths 12–14**, via pruned search (identical results to brute force at width 7) | **Eliminated.** 2.9B / 21B / 276B search nodes. Width 14 left 3 near-identical orders at exactly 8 constraints, which decrypt to gibberish: chance. | `08`, `08b` |
| Keyword-ordered columnar, widths 12–30, 115k dictionary words, names and theme phrases | **Eliminated.** 287M combinations. | `07` |
| K3's method: one grid rotation, or two at any pair of widths | **Eliminated.** 30M combinations. | `06` |
| Route ciphers: rows, columns, snakes, spirals, diagonals and zigzag diagonals on every grid 2–48 wide or tall (row- or column-filled), all four flips, read forward or reversed, and inverted: 4,135 distinct permutations; key length 1–26, before or after | **Eliminated.** Survivors at 1 / 2 / 3 / 4 constraints: 1,637 / 10 / 1 / 0, against 1,576 / 14 / 2.8 / 0.04 by chance. | `27` |
| Keyed double columnar: two columnar stages, each 2–8 wide with every column order, each forward or inverse (which includes undoing any double transposition), with a repeating key in the 8 families applied before, between or after the stages | **Eliminated for key lengths 1–14.** 1.9 billion search nodes, no survivor at 10+ constraints; chance expects 0.002. Every placement and order pair gives keys of length 1–14 at least 10 constraints; longer keys reach that in only some orders (length 20: 17–100%). At a loose 5-constraint threshold (widths 2–6), K4 leaves 1 survivor and random ciphertexts a median of 2. | `29` |
| The same with one stage 2–4 wide and the other 9–12 (either order) | **Eliminated for key lengths 1–14.** 5.1 billion search nodes, no survivor; chance expects 0.03. | `29b` |
| One wrong clue letter (or one carving slip) in the columnar searches: every order at widths 2–11, the keyword orders at widths 12–30, and K3's rotations | **No signal.** No survivor keeps 8+ constraints after the drop (chance: 0.44, 0.01 and 0.00). Lower levels swing around the chance count (width 2–11, 4 constraints: 91,773 vs 39,368; 5: 640 vs 1,306), and random ciphertexts swing just as far (from 0 to 2.6× chance at single levels), because overlapping column orders repeat one coincidence many times. | `30`, `30b` |

### D. Other classical families

| Family | Result | Evidence |
|---|---|---|
| Hill cipher 2×2, 3×3, 4×4 (A–Z and KRYPTOS indexing) | **Eliminated**, except 4×4 at two block alignments the clues can't test | `01` |
| Trifid, any 3×3×3 cube, periods 2–24, every group offset | **Eliminated.** 299 of 299 cases have no solution. | `12` |
| Anything built on a 5×5 square (Bifid, Playfair, two-square, four-square, ADFGX) | **Eliminated outright:** K4 uses all 26 letters, and a 5×5 square outputs 25 | — |
| Bifid on any 6×6 square (26 letters + 10 symbols, so digits in the plaintext are allowed), both output conventions, periods 2–48 at every group offset to 24, and unperiodic | **Eliminated.** 648 of 648 cases have no square: the clues force two letters into the same cell. Random ciphertexts: 0 of 2,160 satisfiable. | `28` |
| Conjugated Bifid: plaintext read from one 6×6 square, ciphertext from a second, independent one (any pair), same periods and offsets | **Undecided in 11 of 324 cases; no signal.** The other 313 have no pair of squares. Random ciphertexts leave 19.6 cases open on average (range 3–63), so two free squares are simply too flexible for 24 letters to settle every period. | `28` |
| ADFGVX (6×6 square plus transposition) | **Eliminated outright:** it outputs only the letters A, D, F, G, V, X | — |
| Playfair, Porta, and any cipher that never maps a letter to itself | **Eliminated outright:** position 74 is K→K | — |

The Trifid solver used to fix a class's value whenever it was the first to touch a coordinate.
That isn't a valid symmetry once equality classes mix coordinates, so in principle it could refute a
solvable case. It now breaks symmetry by value precedence only (also used for the 6×6 Bifid).
Rerunning all 299 Trifid cases gives identical verdicts: every one fails before any backtracking,
because the clues force two letters into the same cell.

### E. Unknown alphabets (any of 26!)

| Family | Result | Evidence |
|---|---|---|
| Any masking alphabet then a repeating key (general Quagmire I), or a repeating key then any substitution (general Quagmire II) | **Eliminated at lengths 1–12, 14, 15, 17, 18, 21, 22, 25** (some variants also 13, 20, 23). The rest hold at most 1 constraint, so the clues can't test them. | `13` |
| **One unknown alphabet on both sides**: K1/K2's own cipher type with any alphabet (general Quagmire III), Vigenère form | **Eliminated at every length 1–26** | `14`, `14b` |
| The same, Beaufort form | **Eliminated at 1–12, 14–17, 19–22, 24, 25.** 13 and 18 unresolved after 30 min of search. 23 and 26 satisfiable, but so are 10–27 of 30 random ciphertexts. | `14`, `14b`, `15` |
| Two independent unknown alphabets (general Quagmire IV) | **Eliminated at 1–7, 9, 10, 15, 17, 22, 25.** Satisfiable at 8, 13, 16, 19, 20, 23, 24, 26, but random ciphertexts pass at similar rates (§5 settles 19). | `14`, `15` |

The K→K at 74 does much of the work for Quagmire III: with one alphabet on both sides it forces a
zero shift on that key letter, so every other clue letter on the same key letter would have to
encrypt to itself.

### F. Two layers ("LAYER TWO", the last words of K2)

| Family | Result | Evidence |
|---|---|---|
| The K1/K2 tableau cipher applied twice, two repeating keys of lengths a ≤ b ≤ 26, same alphabet both layers, any Vigenère/Beaufort mix. The combined key u[i mod a] + v[i mod b] is solved exactly as linear equations mod 26. | **Eliminated at all 932 testable length pairs.** 2 consistent, each on 1 constraint, against about 4 expected by chance. 472 pairs have too many unknowns for 24 letters. | `17` |
| Columnar or rotation transposition before or after a repeating key | **Eliminated**, see §C | |

### G. English-scored attack on what the clues can't decide

Simulated annealing over the free alphabet and key, scored by English four-letter-group statistics
plus clue agreement (`c/sa.c`). It recovers planted ciphers **88–97 of 97 letters** for Quagmire I
at lengths 13, 16, 20, 24 and Quagmire II at 13, 16. Recovered plaintexts score −4.2 to −4.4 per
letter group with all 24 clues.

**K4 at those settings:** best −4.6 to −5.7, with 16–24 clues. That's the same range random
ciphertexts reach (−4.8 to −5.5, 16–22 clues). **No hidden Quagmire I/II at the proven settings.**
(Evidence `16`.)

**The still-open periods.** The same annealing, run at the Quagmire III/IV periods the 24 clues
leave satisfiable (III Beaufort 23; IV 19, 23, 24) with K4 beside two random ciphertexts and CRIBW
pushing the cribs, gives K4 no edge: at IV 23 and 24 a random string reaches all 24 cribs and a
better English score than K4. The logged candidates show why — the annealer makes EAST NORTHEAST
and BERLIN CLOCK surface with English-looking filler on random text as readily as on K4, so a
crib-bearing "candidate" is no evidence. (Evidence `25`.)

**Not informative:** two free alphabets at length 8 (planted recovery only 38–61/97; the method
produces English-looking nonsense), Quagmire II at 20+, Quagmire I at 26.

### H. The physical installation

Sanborn has said that solving K4 takes the whole installation, not just the text. These are the
physical features that can be turned into a definite key or transposition (`physical.py`). Each was
run on K4 and, identically, on 20 random ciphertexts carrying the same clue letters.

| Feature | Test | Result | Evidence |
|---|---|---|---|
| The Morse slabs at the entrance (K0) | The seven Morse lines (text as Wikipedia gives it) as a running key: all 5,040 slab orders, with and without the 26 stray E's, INTERPRETATIT or INTERPRETATU, forward or reversed, every offset; 8 tableau families, key letters read in either alphabet | **No signal.** 1.7M placements; K4's best is 8/24 key letters, and random ciphertexts reach 7–10/24 (median 8). A correct key scores 24. | `31` |
| The tableau facing the cipher panel, and the panel itself | Overlay: each K4 letter keyed by the letter at the same spot of the tableau or of the panel, shifted by any number of rows and columns; source as carved, mirrored (the copper is cut through, so from behind the letters read reversed), upside down or both; rows left- or right-aligned | **No signal.** K4's best is 5/24; random ciphertexts reach 4–8/24. | `31` |
| How K4 is carved: the last 97 cells of a 4-row block 31 letters wide (K3 fills the first 27 cells of its top row, ending in "?") | Rows, columns, snakes, spirals and diagonals on that exact shape (all flips, reversed, inverted), and columnar orders keyed by each tableau row (31 letters, like the block); repeating key 1–26 before or after | **Eliminated.** 199 permutations; no survivor above 1 constraint (chance 0.17 at 2). | `31` |
| The compass rose, and the clue EAST NORTHEAST | Grids read along parallel lines at compass-like slopes (1:2, close to east-northeast, and 2:1, 1:3, 3:1, 2:5, 5:2), straight or zigzag, all flips, reversed, inverted, on every grid 2–48 wide or tall and on K4's carved block; repeating key 1–26 before or after | **Eliminated.** 6,230 permutations; survivors at 2 / 3 / 4 constraints: 12 / 6 / 0, against 14.0 / 3.8 / 0.06 by chance and 12.8 / 4.5 / 0.05 for random ciphertexts. | `31` |
| Words from the installation not yet tried as alphabets: DESPARATLY, PALIMPCEST, YAR (the raised letters), HILL (the extra L), EQUAL, the Morse phrases, LODESTONE, COMPASSROSE, … | Keyword alphabets on either side (paired with each other or with A–Z / KRYPTOS), repeating key 1–26 | **Eliminated.** No survivor at 2+ constraints (chance 1.0). | `31` |

Already covered elsewhere: K2's coordinates and any other digit key (`11`), YAR, EQUAL or HILL
as a repeating key (any key of length 1–26, `01`), the Hill cipher the extra L may point to (`01`),
and the tableau and carved panel as linear running keys (`02`). Verify: Morse running key,
mirrored-tableau overlay, a block columnar keyed by a tableau row, a compass route, and a
DESPARATLY alphabet, each planted and recovered.

## 5. Guessed plaintext (conditional: holds only if the guess is right)

The best guesses sit where grammar forces them next to the known words: **THE** at 61–63
(…THEBERLINCLOCK), **OF** at 35–36 (…NORTHEASTOF…), **IS** at 75–76 (…CLOCKIS…). A guess only
adds constraints, so it can never reopen an eliminated family; each was rerun only on what the
confirmed clues left open (`guess_run.py`; evidence `20_*`).

- **Hill 4×4:** with OF or IS, all four alignments become testable and all are eliminated.
- **Quagmire I/II, any alphabet:** with all three guesses, only lengths 23 and 24 stay open (plus 19
  for Quagmire II on one constraint).
- **Quagmire III Beaufort:** with all three guesses, 13, 18 and 26 are eliminated. 23 stays
  satisfiable at random-text rates.
- **Quagmire IV:** with all three guesses, 8, 13, 16, 20 are eliminated, and 23 and 24 stay
  satisfiable at random-text rates. **Length 19** stays satisfiable with or without guesses, while
  plain random text almost never is (0/30). The cause is K4's repeated pair (R→P at 28 and 66, 38 =
  2×19 apart). Random ciphertexts given that same repeat are satisfiable 21/30, so length 19 is
  explained, not a signal (evidence `21`, `21b`).
- IS alone makes Quagmire IV length 8 satisfiable, but random text is too, 9/30 (evidence `22`).
- **Nothing under any guess beats the random-text rate.**

Earlier, 52 theme words (WELTZEITUHR, BERLINWALL, EGYPT, COMPASSROSE, DELIVER, …) were slid across
every open position against repeating keys of length 27–48. That gave 23 survivors against 109
expected by chance, and none held 4+ constraints (evidence `19`).

Words tied to Sanborn's 2025 remarks (URANIA, the 1989 dates, the Wende slogan WIRSINDDASVOLK, the
1997-renamed clock cities LENINGRAD/ALMATY/PRESSBURG, …) were dragged the same way at periods
27–48: 8 survivors against 35 expected by chance, none holding 4+ constraints (evidence `24`).

## 6. What remains open, and why

Every classical single-layer cipher that 24 letters can test is eliminated, along with every
transposition-plus-repeating-key combination searched. What remains falls into cases the clues
**cannot decide**. The obstacle there is information, not computing power:

- **Too many unknowns.** Two free alphabets, keys longer than 26, or stacked layers with long keys
  have more unknowns than 24 letters can pin down. Many keys fit equally well, so neither exact
  search nor English scoring can single one out from 97 letters.
- **Methods without a clean form.** Ed Scheidt, who taught Sanborn, has described "masking"
  techniques. A hand method invented for the sculpture may not belong to any family that can be
  written down and searched.
- **Keys from sources not tried.** Running keys from other texts, or from the World Clock's city
  names. There's no reliable per-face list, and the 1997 renovation changed the names, so today's
  clock isn't the one Sanborn saw in 1990. The two on-theme texts the repo already holds — the
  German Weltzeituhr article and the English Kryptos article — have now been tried as running keys
  and show no signal (`23`); a 1990-accurate World Clock face-list is still unsourced. The
  installation's own features that give a definite key (Morse slabs, tableau overlays, K4's carved
  block, compass-bearing routes) have been tried too, with no signal (§4H). The courtyard's other
  stones, the pool and the planting carry no letters to key with.
- **Limits of the transposition results.** Double columnar is eliminated only for widths up to 8
  (and lopsided pairs to 12) and key lengths up to 14; wider grids and longer keys are beyond what
  can be enumerated, or what 24 letters can test. The one-wrong-clue pass covers columnar widths
  2–11 but not the pruned widths 12–14 or two or more wrong letters. Conjugated Bifid stays open
  in 11 period/offset cases, which the clues cannot settle.

**What would change this:** more confirmed plaintext, or **K5**. Sanborn created a second
97-character passage, reportedly in the same system, and Paradigm plans to release it. Two
messages under one method double the constraints, and much of what is undecidable today would
become decidable. Every search here can be rerun against K5 as soon as it is public.

## 7. Reproduce

```
make verify                   # build, then 37 planted-cipher checks (~2 min)
checks/fetch_texts.sh         # download the public-domain running-key texts (~6 MB)
checks/reproduce.sh           # regenerate the quick evidence logs in results/ (~1 min)
checks/reproduce.sh --long    # also rerun the multi-hour searches
KRYPTOS_GUESS="61:THE" python3 guess_run.py    # rerun the open families under a guess
```

Requires Python 3 with numpy, and a C compiler. The dictionary searches use macOS's
`/usr/share/dict/words` and `propernames`.

## 8. Sources

- Wikipedia, *Kryptos*: https://en.wikipedia.org/wiki/Kryptos (ciphertext, clue history, auction, archive discovery)
- Paradigm, *Project Kryptos*: https://www.paradigm.xyz/writing/kryptos (verification service)
- Scientific American, *A Solution to the CIA's Kryptos Code Is Found after 35 Years*: https://www.scientificamerican.com/article/a-solution-to-the-cias-kryptos-code-is-found-after-35-years/
- Scientific American, *Artist Releases Final Clues to Solve CIA Kryptos Puzzle*: https://www.scientificamerican.com/article/cia-kryptos-puzzle-creator-releases-final-clues/
- German Wikipedia, *Weltzeituhr (Alexanderplatz)*: https://de.wikipedia.org/wiki/Weltzeituhr_(Alexanderplatz)
- Running-key texts: Internet Archive and Project Gutenberg (`data/SOURCES.md`)
