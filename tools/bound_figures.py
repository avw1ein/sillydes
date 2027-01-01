#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Andy van Wezel
#
# The figures of the bounds for format 5.3.0 (ANALYSIS.md, sections 5.9 to 5.11, and section 10.4 where
# it quotes them). This script recomputes with exact arithmetic every number that the text gives for the
# bounds, and checks the two counts that section 5.11 takes from a union bound against their exact
# distribution:
#
#   1. section 5.9: the term of the salts for 2^32 and 2^64 files, the work at which the integrity terms of
#      rung 1 reach 1, and the figures of rung 3 for 64 GiB, 1 PiB and 512 PiB;
#   2. section 5.10: the lengths of the messages that sort the evaluations of HMAC-SHA-512, the numbers of
#      files and of blocks at which the terms of the files, the words and the keys reach 1, the evaluations
#      of AES-128 at which the terms in q_e reach 1, the reach of the result of Dodis et al., and the work
#      at which the bound from HMAC-SHA-512 as a PRF reaches 1;
#   3. section 5.11: the factor nu and the level 2^512/nu for 2^32 to 2^128 files made in all, the
#      multicollision bound with 171!, and with three evaluations, the constants of a foreign file, the term
#      of the key files and that of two key files with one MAC key; and the figures of section 10.4 that
#      come from these bounds or from AES-256-GCM;
#   4. the two counts: the expected largest number of key files that make a file with one salt is at most
#      nu, and t of q uniform draws among N values are equal with probability at most binom(q, t)
#      N^-(t-1). Both are checked against the exact distribution of the largest number of equal draws, for
#      N from 4 to 1024 values and up to 128 draws, so for any way in which the files are shared among the
#      key files.
#
# The salt and the IV are uniform draws, 2^128 and 2^512 values: a run that draws an all-zero one ends in
# error 14 in every world of the derivations, so a draw is counted as a uniform one.
#
# It needs Python 3 and nothing else, takes no argument and a few seconds, and exits with 1 if a figure
# is not what the analysis says.
#
#   tools/bound_figures.py

import math
import sys
from fractions import Fraction
from math import comb, factorial

failed = False
N = 2**128  # the salts


def check(ok, text):
    global failed
    if not ok:
        failed = True
    print(("  ok    " if ok else "  FAIL  ") + text)


def lg(x):
    """log2 of a positive integer or fraction, also far beyond the range of a float."""
    x = Fraction(x)
    return math.log2(x.numerator) - math.log2(x.denominator)


def nu(q, u=None, n=N):
    """The factor of section 5.11, sum over t = 1 .. u of min(1, q^t / (t! n^(t-1))), and an upper bound
    of what is left of it when u is unbounded: (value, bound of the rest)."""
    total, t = Fraction(0), 1
    while u is None or t <= u:
        term = Fraction(q**t, factorial(t) * n ** (t - 1))
        if term >= 1:
            total += 1
        else:
            total += term
            if u is None and term < Fraction(1, 2**200):
                # each further term is at most q/(n (t+1)) < 1/2 times the one before it
                return total, 2 * term
        t += 1
    return total, Fraction(0)


def at_most(q, n, t):
    """The number of the sequences of q draws among n values in which no value comes more than t times."""
    ways = [1] + [0] * q  # ways[c]: c draws put on the values so far
    for _ in range(n):
        new = [0] * (q + 1)
        for c, w in enumerate(ways):
            if w:
                for i in range(min(t, q - c) + 1):
                    new[c + i] += comb(c + i, i) * w
        ways = new
    return ways[q]


def at_one(f):
    """The largest x for which f(x) < 1, f growing, as log2."""
    lo, hi = 1, 2**600
    while hi - lo > 1:
        mid = (lo + hi) // 2
        lo, hi = (mid, hi) if f(mid) < 1 else (lo, mid)
    return lg(lo)


GiB, PiB = 2**30, 2**50
print("1. Section 5.9")
q = 2**32
salts = Fraction(q * (q - 1), 2 * N)
check(round(lg(salts)) == -65, f"rung 1: a salt drawn twice among 2^32 files, q(q-1)/2^129 = 2^{lg(salts):.2f}")
q = 2**64
salts = Fraction(q * (q - 1), 2 * N)
check(Fraction(49, 100) < salts < Fraction(1, 2), f"2^64 files: the term of the salts is {float(salts):.6f}, about 1/2")
q = qd = 2**32
check(round(lg(Fraction(2**512, q + qd + 2))) == 479,
      f"rung 1: (q + q_d + 2) t/2^512 = 1 at t = 2^{lg(Fraction(2**512, q + qd + 2)):.2f} for 2^32 files and as many submitted")
for size, text, level in ((64 * GiB, "64 GiB", 223), (PiB, "1 PiB", 209), (512 * PiB, "512 PiB", 200)):
    sigma = size // 64
    check(lg(Fraction(2**253, sigma)) == level,
          f"rung 3: {text} of files are 2^{lg(sigma):.0f} blocks, and 8 sigma q_e/2^256 = 1 at q_e = 2^{lg(Fraction(2**253, sigma)):.0f}")
n = 64 * GiB // 64
check(lg(Fraction(4 * n * (4 * n - 1), 2**128)) < -63.99 and round(lg(Fraction(4 * n * (4 * n - 1), 2**128))) == -64,
      f"rungs 2 and 3: a file of 64 GiB, 2^30 blocks: 4n(4n-1)/2^128 = 2^{lg(Fraction(4 * n * (4 * n - 1), 2**128)):.2f}")
q = 2**32
check(round(lg(Fraction(q * (7 * q - 1), 2**128))) == -61,
      f"rung 3: 2^32 files: q(7q-1)/2^128 = 2^{lg(Fraction(q * (7 * q - 1), 2**128)):.2f}, about 2^-61")

print("2. Section 5.10")
lengths = {
    "aes": len("SillyDES 5.3.0 aes") + 16 + 1, "mask": len("SillyDES 5.3.0 mask") + 16,
    "mac": len("SillyDES 5.3.0 mac") + 16, "pad": len("SillyDES 5.3.0 pad") + 16,
    "mac of 5.2.0": len("SillyDES 5.2.0 mac"),
    "white": len("SillyDES 5.3.0 white") + 1, "tweak": len("SillyDES 5.3.0 tweak") + 8,
    "body of 5.3.0": 4 + 4 + 16 + 64 + 64, "body of 5.2.0": 4 + 4 + 16 + 256 + 256,
}
under_K = {lengths[x] for x in ("aes", "mask", "mac", "pad", "mac of 5.2.0")}
under_mask = {lengths["white"], lengths["tweak"]}
bodies = min(lengths["body of 5.3.0"], lengths["body of 5.2.0"])
check(under_K == {18, 34, 35} and under_mask == {21, 28} and bodies == 152 and lengths["body of 5.2.0"] == 536,
      "the messages under K have 18, 34 or 35 bytes, under a mask key 21 or 28, and the smallest bodies 152 "
      "(88 + 64) and 536 (280 + 256) bytes: the three sets do not meet")
level = at_one(lambda q: Fraction(q * (7 * q - 1), 2**128))
check(round(level, 1) == 62.6, f"q(7q-1)/2^128 stays below 1 up to 2^{level:.2f} files, about 2^62.6")
level = at_one(lambda n: Fraction(4 * n * (4 * n - 1), 2**128))
check(round(level) == 62 and round(level + 6) == 68,
      f"one file: 4n(4n-1)/2^128 stays below 1 up to 2^{level:.2f} blocks, about 2^62, 2^{level + 6:.0f} bytes")
sigma = 2**64
check(round(lg(Fraction(16 * sigma * (sigma - 1), 2**256))) == -124,
      f"two files with one salt, 2^64 blocks in all: 16 sigma(sigma-1)/2^256 = 2^{lg(Fraction(16 * sigma * (sigma - 1), 2**256)):.2f}")
q = 2**32
check(lg(Fraction(2**640, q)) == 608, f"q q_mask q_e/2^640 = 1 at q_mask q_e = 2^{lg(Fraction(2**640, q)):.0f} for 2^32 files")
c = 2**256 / math.sqrt(13)
check(round(math.log2(c)) == 254, f"Dodis et al.: 13 c^2/2^512 = 1 at c = 2^256/sqrt(13) = 2^{math.log2(c):.2f}, about 2^254")
check(lg(Fraction(2**512, 2)) == 511 and lg(Fraction(2**512, 2**32)) == 480,
      "the bound from HMAC-SHA-512 as a PRF: 2t/2^512 = 1 at t = 2^511, and q t/2^512 = 1 at t = 2^480 for 2^32 files")
check(lg(Fraction(2**128, 1)) == 128, "with known tweaks, q_e/2^128 = 1 at 2^128 evaluations: the search for one AES-128 key")

print("3. Section 5.11, and section 10.4")
table = ((32, None, 512.0), (64, "1.5", 511.4), (80, "2.0", 511.0), (96, "3.04", 510.4), (112, "7.0", 509.2))
for e, shown, level in table:
    v, rest = nu(2**e)
    value = float(v)
    text = f"{value:.{len(shown) - 2}f}" if shown else f"1 + 2^{lg(v - 1):.2f}"
    ok = (text == shown) if shown else round(lg(v - 1)) == -65
    check(ok and round(512 - lg(v), 1) == level, f"2^{e} files in all: nu = {text}, 2^512/nu = 2^{512 - lg(v):.2f}")
v, rest = nu(N - 1)
check(v + rest <= Fraction(3404, 100) and round(512 - lg(v + rest), 1) >= 506.9,
      f"below 2^128 files: nu at most {float(v + rest):.6f}, at most 34.04, and 2^512/nu at least 2^{512 - lg(v + rest):.2f}")
check(all(nu(q2, u)[0] <= nu(q2)[0] + nu(q2)[1] for q2 in (2**64, 2**96) for u in (1, 2, 5, 40)) and nu(2**64, 1)[0] == 1,
      "nu for u key files is at most nu for any number, and 1 for one key file")
check(factorial(34) < N < factorial(35), f"34! = 2^{lg(factorial(34)):.2f} is below 2^128 and 35! = 2^{lg(factorial(35)):.2f} above it")
small = Fraction(2**512, factorial(171))
check(lg(small) < -514 and lg(Fraction(2**512, factorial(170))) > -514,
      f"2^512/171! = 2^{lg(small):.2f}, below 2^-514, and 171 is the least such number (2^512/170! = "
      f"2^{lg(Fraction(2**512, factorial(170))):.2f})")
qh = 2**512
union = Fraction(comb(qh, 171), 2 ** (512 * 170))
check(union <= small, "binom(2^512, 171) 2^(-512*170) is at most 2^512/171!")
qh = 2**256
three = Fraction(comb(qh, 3), 2**1024)
check(three < Fraction(1, 2**258), f"q_h = 2^256: binom(q_h, 3) 2^-1024 = 2^{lg(three):.2f}, below 2^-258")
v, rest = nu(N - 1)
const = 29072 + 2 * (v + rest)
check(170 * 170 + 170 + 2 == 29072 and lg(const) < 14.84 and lg(const) - 512 < -497.1,
      f"m <= 170: c + w + 2 + 2m' is at most 170^2 + 170 + 2 + 2M = 29072 + 2M; 29072 + 2 nu is at most "
      f"{float(const):.2f} = 2^{lg(const):.4f}; per file 2^{lg(const) - 512:.3f}, below 2^-497.1")
v64, _ = nu(2**64)
check(round(float(8 + 2 * v64), 2) == 11.0 and 2 * 2 + 2 + 2 == 8,
      f"q_h <= 2^256, m <= 2: c + w + 2 + 2m' is at most 8 + 2M; 2^64 files: 8 + 2 nu = {float(8 + 2 * v64):.6f}, about 11")
u = 2**64
check(abs(lg(Fraction(u * (u - 1), 2**513)) + 385) < 0.001, f"2^64 key files: u(u-1)/2^513 = 2^{lg(Fraction(u * (u - 1), 2**513)):.6f}")
q = N - 1
mac = Fraction(q * (q - 1), 2**641)
check(mac < Fraction(1, 2**385), f"two key files with one MAC key, below 2^128 files: q(q-1)/2^641 = 2^{lg(mac):.4f}, below 2^-385")
check(Fraction(1, 2**640) <= Fraction(32, 2**256),
      "one MAC key for two files of two key files with one salt, 2^-640, is below the 32/2^256 of their pair in 16 sigma(sigma-1)/2^256")
v, _ = nu(2**64)
check(round(512 - lg(v), 1) == 511.4, f"section 10.4: 2^64 files in all, 2^512/nu = 2^{512 - lg(v):.2f}")
check(256 - 32 == 224 and Fraction(128 * 2**126, 2**256) == Fraction(128, 2**130),
      "section 10.4: 2^256/u is 2^224 for 2^32 users, and (d + 128) p/2^256 is (d + 128)/2^130 at p = 2^126")
q = 2**32
iv = Fraction(q * (q - 1), 2 * 2**96)
check(round(lg(iv)) == -33, f"section 10.4: an IV of 96 bits drawn twice among 2^32 files of AES-256-GCM: 2^{lg(iv):.2f}")
even = at_one(lambda q: Fraction(q * (q - 1), 2 * 2**96) * 2)
check(round(even) == 48, f"         an even chance (q^2/2^97 = 1/2) near 2^{even:.2f} files; for the salt of 128 bits near 2^64")
check(round(1 - math.exp(-0.5), 2) == 0.39, f"         the count of equal blocks under one key at 2^64 blocks: 1 - e^(-1/2) = {1 - math.exp(-0.5):.3f}")
check(lg(Fraction((2**32 * 2**20) ** 2, 2**129)) == -25, "         2^32 files of 16 MiB, 2^20 blocks each, under one GCM key: (qn)^2/2^129 = 2^-25")
check(round(9.2e9 / 110e6) == 84, f"         9.2 GB/s against 110 MB/s: {9.2e9 / 110e6:.0f} times")

print("4. The two counts, against the exact distribution of the largest number of equal draws")
cases, closest_tail, closest_mean = 0, (0, ""), (0, "")
for n in (4, 8, 16, 32, 64, 128, 256, 512, 1024):
    for q in (2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128):
        if q > 2 * n:
            continue
        top = q if q <= 16 else 9
        below = [Fraction(at_most(q, n, t), n**q) for t in range(top + 1)]  # P(largest <= t)
        at_least = [1 - below[t - 1] for t in range(1, top + 1)]  # P(largest >= t), t = 1 .. top
        for t in range(1, top + 1):
            union = min(Fraction(1), Fraction(comb(q, t), n ** (t - 1)))
            cases += 1
            if at_least[t - 1] > union:
                check(False, f"N = {n}, q = {q}: P({t} equal draws) = {float(at_least[t - 1])} above binom(q,t) N^-(t-1)")
            elif 2 <= t and union < 1 and at_least[t - 1] / union > closest_tail[0]:
                closest_tail = (at_least[t - 1] / union, f"N = {n}, q = {q}, t = {t}")
        for u in sorted({2, 3, 4, 5, 6, 8, top} & set(range(2, top + 1))):
            mean = sum(at_least[:u])  # E[min(u, largest)]: the largest number of key files with one salt
            bound = nu(q, u, n)[0]
            cases += 1
            if mean > bound:
                check(False, f"N = {n}, q = {q}, u = {u}: E = {float(mean)} above nu = {float(bound)}")
            elif bound < u and mean / bound > closest_mean[0]:
                closest_mean = (mean / bound, f"N = {n}, q = {q}, u = {u}: {float(mean):.4f} against {float(bound):.4f}")
check(not failed, f"{cases} cases, none above its bound")
print(f"        closest: t equal draws {float(closest_tail[0]):.3f} of binom(q,t) N^-(t-1) where that is below 1 "
      f"({closest_tail[1]});")
print(f"        the expected largest number {float(closest_mean[0]):.3f} of nu where nu is below u ({closest_mean[1]})")

sys.exit(1 if failed else 0)
