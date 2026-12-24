/* Double columnar transposition x periodic tableau key, exact by pruned search.
 *
 * Two columnar stages applied in turn: stage 1 (width W1, column order o1) then stage 2 (W2, o2).
 * Each stage is forward (write rows, read columns top-down in rank order) or inverse (write
 * columns in rank order, read rows); the four direction pairs include the inverse of every
 * forward double transposition. The tableau key (8 families, period 1..26) is applied
 *   A: before both transpositions   key index = plaintext position
 *   M: between them                 key index = position after stage 1
 *   B: after both                   key index = ciphertext position
 * All 624 (family, placement, period) combinations are carried through one search together.
 *
 * Search: every order of the narrower stage is enumerated; the other stage's columns are placed
 * one at a time (as in dfs.c). Each placed column fixes the ciphertext position of the clue
 * letters in it, so each combination gets forced key values; a combination dies at its first
 * contradiction, or once it can no longer reach MINCHK checks. A subtree is cut when every
 * combination is dead. Equivalent to brute force over all o1 x o2, only pruned.
 *
 * usage: dbl W1MIN W1MAX W2MIN W2MAX MINCHK [ciphertext|-] [PART NPARTS]
 *          (PART/NPARTS: only every NPARTS-th enumerated order, for running in parallel)
 *        dbl expect W1MIN W1MAX W2MIN W2MAX MINCHK SAMPLES
 *          (expected chance survivors: sum of 26^-checks over every combination reaching MINCHK,
 *           estimated from random order pairs)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define N 97
#define NG 24                  /* (family, placement) groups; 26 periods each */
static const char *CT = "OBKRUOXOGHULBSOLIFBBWFLRVQQPRNGKSSOTWTQSJQSSEKZZWATJKLUDIAWINFBNYPVTTMZFPKWGDKZXTJCDIGKUHUAUEKCAR";
static const char *AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
static const char *KA = "KRYPTOSABCDEFGHIJLMNQUVWXZ";
static int NC, cpos[32], cpv[2][32], ai[2][26];
static int MINCHK = 12;
static unsigned char F[8][32][N];          /* forced key value: family, crib, ciphertext position */

static int Wd[3], Dd[3], colen[3][64];
static int S;                              /* stage searched by DFS (the other is enumerated) */
static int sigO[N];                        /* enumerated stage: input position -> output position */
static int ordO[64], ordS[64], usedS[64];
static int x[32];                          /* input position of each clue letter to the DFS stage */
static int bycol[64][32], nby[64];

static unsigned alive[NG], alive0[NG];
static signed char val[NG * 26][26];
static unsigned char cnt[NG * 26][26], chk[NG * 26];
static int placed;
static long long nodes, survivors, outer;
static int PART = 0, NPARTS = 1;

/* undo log: kind 0 cnt[k][r]--, 1 chk[k]--, 2 revive (g, bit) */
typedef struct { short k; signed char r, kind; } U;
static U *ustk; static long usp;

static void stage_perm(int w, int d, const int *ord, int *sig) {
    int rows = (N + w - 1) / w, full = N % w, t = 0, fwd[N];
    for (int k = 0; k < w; k++) {
        int col = ord[k], nrow = (full == 0 || col < full) ? rows : rows - 1;
        for (int r = 0; r < nrow; r++) fwd[r * w + col] = t++;
    }
    if (d == 0) memcpy(sig, fwd, sizeof fwd);
    else for (int i = 0; i < N; i++) sig[fwd[i]] = i;
}

static void place(int j, int u, int f) {
    for (int g = 0; g < NG; g++) {
        unsigned m = alive[g];
        if (!m) continue;
        int fam = g / 3, pl = g % 3, v = F[fam][j][f];
        int ki = pl == 0 ? cpos[j] : pl == 1 ? u : f;
        while (m) {
            int b = __builtin_ctz(m), k = g * 26 + b, r = ki % (b + 1);
            m &= m - 1;
            if (cnt[k][r]) {
                if (val[k][r] != v) { alive[g] &= ~(1u << b); ustk[usp++] = (U){(short)g, (signed char)b, 2}; }
                else { chk[k]++; ustk[usp++] = (U){(short)k, 0, 1}; }
            } else { val[k][r] = (signed char)v; cnt[k][r]++; ustk[usp++] = (U){(short)k, (signed char)r, 0}; }
        }
    }
}

static int prune(void) {           /* kill combinations that can no longer reach MINCHK; any left? */
    int rem = NC - placed, any = 0;
    for (int g = 0; g < NG; g++) {
        unsigned m = alive[g];
        while (m) {
            int b = __builtin_ctz(m);
            m &= m - 1;
            if (chk[g * 26 + b] + rem < MINCHK) { alive[g] &= ~(1u << b); ustk[usp++] = (U){(short)g, (signed char)b, 2}; }
        }
        any |= alive[g] != 0;
    }
    return any;
}

static void undo(long to) {
    while (usp > to) {
        U e = ustk[--usp];
        if (e.kind == 0) cnt[e.k][e.r]--;
        else if (e.kind == 1) chk[e.k]--;
        else alive[e.k] |= 1u << e.r;
    }
}

static void report(void) {
    static const char *PL = "AMB";
    for (int g = 0; g < NG; g++)
        for (unsigned m = alive[g]; m; m &= m - 1) {
            int b = __builtin_ctz(m), fam = g / 3;
            survivors++;
            int *o1 = S == 2 ? ordO : ordS, *o2 = S == 2 ? ordS : ordO;
            printf("SURVIVOR w1=%d d1=%d o1=", Wd[1], Dd[1]);
            for (int i = 0; i < Wd[1]; i++) printf("%d%s", o1[i], i + 1 < Wd[1] ? "," : "");
            printf(" w2=%d d2=%d o2=", Wd[2], Dd[2]);
            for (int i = 0; i < Wd[2]; i++) printf("%d%s", o2[i], i + 1 < Wd[2] ? "," : "");
            printf(" fam=%s-P%s-C%s key=%c per=%d checks=%d\n", fam >> 2 ? "beau" : "vig", (fam >> 1) & 1 ? "KA" : "AZ",
                   fam & 1 ? "KA" : "AZ", PL[g % 3], b + 1, chk[g * 26 + b]);
        }
}

static void dfs(int k, int start) {
    nodes++;
    int W = Wd[S];
    if (k == W) { report(); return; }
    for (int c = 0; c < W; c++) {
        if (usedS[c]) continue;
        long u0 = usp;
        int p0 = placed;
        if (Dd[S] == 0) {
            for (int q = 0; q < nby[c]; q++) {
                int j = bycol[c][q], y = start + x[j] / W;
                if (S == 2) place(j, x[j], y); else place(j, y, sigO[y]);
                placed++;
            }
        } else {
            for (int j = 0; j < NC; j++)
                if (x[j] >= start && x[j] < start + colen[S][c]) {
                    int y = (x[j] - start) * W + c;
                    if (S == 2) place(j, x[j], y); else place(j, y, sigO[y]);
                    placed++;
                }
        }
        if (prune()) { usedS[c] = 1; ordS[k] = c; dfs(k + 1, start + colen[S][c]); usedS[c] = 0; }
        undo(u0);
        placed = p0;
    }
}

static int maxchecks(const int *ki, int p) {   /* most checks possible with these key indices */
    int seen[26] = {0}, d = 0;
    for (int j = 0; j < NC; j++) if (!seen[ki[j] % p]++) d++;
    return NC - d;
}

static int next_perm(int *a, int n) {
    int i = n - 2;
    while (i >= 0 && a[i] >= a[i + 1]) i--;
    if (i < 0) return 0;
    int j = n - 1;
    while (a[j] <= a[i]) j--;
    int t = a[i]; a[i] = a[j]; a[j] = t;
    for (int l = i + 1, r = n - 1; l < r; l++, r--) { t = a[l]; a[l] = a[r]; a[r] = t; }
    return 1;
}

static void setup_widths(int w1, int w2) {
    Wd[1] = w1; Wd[2] = w2;
    for (int s = 1; s <= 2; s++) {
        int w = Wd[s], rows = (N + w - 1) / w, full = N % w;
        for (int c = 0; c < w; c++) colen[s][c] = (full == 0 || c < full) ? rows : rows - 1;
    }
}

static void run_pair(int w1, int w2) {
    setup_widths(w1, w2);
    S = w1 <= w2 ? 2 : 1;                 /* enumerate the narrower stage, search the wider */
    int O = 3 - S, WO = Wd[O];
    long long n0 = nodes, s0 = survivors, o0 = outer;
    for (Dd[1] = 0; Dd[1] < 2; Dd[1]++)
        for (Dd[2] = 0; Dd[2] < 2; Dd[2]++) {
            for (int i = 0; i < WO; i++) ordO[i] = i;
            do {
                if (outer++ % NPARTS != PART) continue;
                stage_perm(WO, Dd[O], ordO, sigO);
                for (int j = 0; j < NC; j++) x[j] = S == 2 ? sigO[cpos[j]] : cpos[j];
                int W = Wd[S];
                memset(nby, 0, sizeof nby);
                for (int j = 0; j < NC; j++) { int c = x[j] % W; bycol[c][nby[c]++] = j; }
                for (int g = 0; g < NG; g++) alive[g] = alive0[g];
                if (S == 2)                    /* placement M has known key indices here */
                    for (int p = 1; p <= 26; p++)
                        if (maxchecks(x, p) < MINCHK) for (int f = 0; f < 8; f++) alive[f * 3 + 1] &= ~(1u << (p - 1));
                placed = 0;
                dfs(0, 0);
            } while (next_perm(ordO, WO));
        }
    fprintf(stderr, "w1=%2d w2=%2d: %lld orders (all 4 direction pairs), %lld search nodes, survivors %lld\n",
            w1, w2, (outer - o0 + NPARTS - 1 - PART) / NPARTS, nodes - n0, survivors - s0);
    fflush(stdout);
}

static double fact(int n) { double f = 1; for (int i = 2; i <= n; i++) f *= i; return f; }

static void expect_pair(int w1, int w2, int samples, unsigned *seed) {
    setup_widths(w1, w2);
    double tot = 0, hist[25] = {0};
    for (int d = 0; d < 4; d++)
        for (int s = 0; s < samples; s++) {
            int o1[64], o2[64], s1[N], s2[N], ki[3][32];
            for (int i = 0; i < w1; i++) o1[i] = i;
            for (int i = 0; i < w2; i++) o2[i] = i;
            for (int i = w1 - 1; i > 0; i--) { int r = rand_r(seed) % (i + 1), t = o1[i]; o1[i] = o1[r]; o1[r] = t; }
            for (int i = w2 - 1; i > 0; i--) { int r = rand_r(seed) % (i + 1), t = o2[i]; o2[i] = o2[r]; o2[r] = t; }
            stage_perm(w1, d & 1, o1, s1);
            stage_perm(w2, d >> 1, o2, s2);
            for (int j = 0; j < NC; j++) { ki[0][j] = cpos[j]; ki[1][j] = s1[cpos[j]]; ki[2][j] = s2[s1[cpos[j]]]; }
            for (int pl = 0; pl < 3; pl++)
                for (int p = 1; p <= 26; p++) {
                    int c = maxchecks(ki[pl], p);
                    if (c >= MINCHK) { double e = 8.0; for (int i = 0; i < c; i++) e /= 26; tot += e; hist[c] += e; }
                }
        }
    double scale = fact(w1) * fact(w2) / samples;
    printf("w1=%2d w2=%2d: expected chance survivors %.3g  (", w1, w2, tot * scale);
    for (int c = MINCHK; c < 25 && c < MINCHK + 4; c++) printf("%s%d checks: %.2g", c > MINCHK ? ", " : "", c, hist[c] * scale);
    printf(")\n");
}

static void add_crib(int s1, const char *w) {
    for (int k = 0; w[k]; k++) {
        cpos[NC] = s1 - 1 + k;
        cpv[0][NC] = ai[0][w[k] - 'A']; cpv[1][NC] = ai[1][w[k] - 'A'];
        NC++;
    }
}

int main(int argc, char **argv) {
    for (int i = 0; i < 26; i++) { ai[0][AZ[i] - 'A'] = i; ai[1][KA[i] - 'A'] = i; }
    add_crib(22, "EASTNORTHEAST");
    add_crib(64, "BERLINCLOCK");
    int ex = argc > 1 && !strcmp(argv[1], "expect"), a = ex ? 2 : 1;
    if (argc < a + 5) { fprintf(stderr, "usage: see header\n"); return 1; }
    int w1a = atoi(argv[a]), w1b = atoi(argv[a + 1]), w2a = atoi(argv[a + 2]), w2b = atoi(argv[a + 3]);
    MINCHK = atoi(argv[a + 4]);
    if (ex) {
        unsigned seed = 12345;
        int samples = argc > a + 5 ? atoi(argv[a + 5]) : 2000;
        for (int w1 = w1a; w1 <= w1b; w1++)
            for (int w2 = w2a; w2 <= w2b; w2++) expect_pair(w1, w2, samples, &seed);
        return 0;
    }
    if (argc > a + 5 && strcmp(argv[a + 5], "-")) CT = argv[a + 5];
    if (argc > a + 7) { PART = atoi(argv[a + 6]); NPARTS = atoi(argv[a + 7]); }
    for (int f = 0; f < 8; f++) {
        int beau = f >> 2, xa = (f >> 1) & 1, ya = f & 1;
        for (int j = 0; j < NC; j++)
            for (int pos = 0; pos < N; pos++) {
                int c = ai[ya][CT[pos] - 'A'], p = cpv[xa][j];
                F[f][j][pos] = (unsigned char)(beau ? (c + p) % 26 : (c - p + 26) % 26);
            }
    }
    for (int g = 0; g < NG; g++) {          /* placement A: key indices fixed, drop hopeless periods */
        alive0[g] = (1u << 26) - 1;
        if (g % 3 == 0)
            for (int p = 1; p <= 26; p++) if (maxchecks(cpos, p) < MINCHK) alive0[g] &= ~(1u << (p - 1));
    }
    ustk = malloc(sizeof(U) * 4000000);
    for (int w1 = w1a; w1 <= w1b; w1++)
        for (int w2 = w2a; w2 <= w2b; w2++) run_pair(w1, w2);
    fprintf(stderr, "total: %lld enumerated orders, %lld search nodes, %lld survivors (checks >= %d)\n",
            outer, nodes, survivors, MINCHK);
    return 0;
}
