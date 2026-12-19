// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// A first attempt at a formal proof for format 5.3.0 (ANALYSIS.md section 5.9), second rung: equal values
// of the core at random points, derived and counted.
//
// Under the assumptions of the first rung a file shows F(y) = G(y) ^ y at uniform points y that nobody
// sees, one for each block. The proof of the second rung replaces the first layer alone by a random
// permutation at the 4n inputs of the words of n blocks, and then the outputs of that permutation by
// uniform values. The second replacement costs the birthday bound of a word, 4n(4n - 1)/2^128: two
// blocks with an equal word at the input of a layer have an equal word at its output, so behind one
// layer two blocks agree in a word twice as often as uniform values do. This program finds how often
// two blocks agree in a word of F, and in the whole block, behind 1 to 8 layers with the quarter shuffle.
//
// The excess. For words of N values, two uniform values agree in a word with probability 1/N and in the
// block with probability 1/N^4. The excess of a word is N times the rate at which two distinct points
// agree in it, less 1; the excess of the block is N^4 times that rate, less 1. Uniform values have 0. A
// random permutation of the block has (N - 1)/(N^4 - 1)^2 for a word and 1/(N^4 - 1) for the block. One
// layer has (N^4 - N + 1)/(N^4 - 1) for a word, about 1: twice the rate of uniform values.
//
// Derived. The chain of the design study (mix_study.h) gives, for two points that differ in a set A of
// words, the set B of the words that differ at the output of the last layer, exactly when every layer and
// word has a permutation of its own. A is a set with probability (N - 1)^|A| / (N^4 - 1). The points agree
// in a word that is in neither set, never in a word that is in one of them, and with probability
// 1/(N - 1) in a word that is in both, since the output difference of a word that differs is uniform over
// the values that are not 0 and independent of the other words. The program computes both excesses in
// whole numbers for words of 4, 8 and 128 bits.
//
// Counted. The scaled models of the design study, words of 4 and 8 bits: a permutation of its own for
// every layer and word, which is the model of the chain; one permutation for a layer with a whitening word
// for every word, which is what one AES key for a layer gives; and the latter with no mixing between the
// layers, as a control. The core with L layers is the first L layers of a core with 8, so one instance
// gives the counts for every L. With words of 4 bits the block has 16 bits and every pair of the 65536
// points is counted; with words of 8 bits, every pair of about 2^20 distinct random points.
//
// What the figures show, and what main() checks (5 standard errors):
//   - with a permutation for every layer and word the counts are those of the chain, and with one
//     permutation for a layer they are the same to within the counts' errors;
//   - with no mixing every word of F depends on its own word of y alone, and the excess of a word stays
//     at that of one layer, about 1, at every number of layers;
//   - with the quarter shuffle the excess of a word falls with every layer from 2 layers on: by about 3
//     with words of 4 bits, by about 20 with words of 8 bits, and by 2^94 with words of 128 bits, where
//     the chain gives 2^-96 for 2 layers and 2^-566 for 7. With 7 layers the excess of the block is that
//     of a random permutation of the block, 2^-512. These figures are the ones written down in the program.
//
// About 20 seconds.
//
// Not part of the program or of the default tests: -DSILLYDES_ANALYSIS_TOOLS=ON, target check_ladder.

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <vector>

#include "mix_study.h"

namespace {

using namespace mix;

const int LAYERS = 8;
std::mt19937_64 rng(20261219);
int failures = 0;

void check(bool ok, const char *what)
{
  if (!ok) { failures++; fprintf(stderr, "FAIL: %s\n", what); }
}

double pairs_of(double h) { return h * (h - 1) / 2; }

// ---- Derived: the chain ----

struct Exact {
  int sign;       // -1, 0 or 1
  double log2;    // log2 of the magnitude
  double value() const { return sign == 0 ? 0.0 : sign * std::exp2(log2); }
};

Exact exact(const Big &num, const Big &den)
{
  Exact r;
  r.sign = num.zero() ? 0 : num.neg ? -1 : 1;
  r.log2 = num.log2() - den.log2();
  return r;
}

struct Derived { Exact word, block, above; };   // above: the excess of the block over a random permutation's

// The excesses of word 0 and of the block behind the given number of layers.
Derived derive(const Chain &c, int bits, int layers)
{
  const Big N = Big::pow2(bits), N1 = N - Big(1), M = Big::pow2(4 * bits), M1 = M - Big(1);
  Big word, block, den(1);
  for (int A = 1; A < 16; A++) {
    const Dist d = c.run(A, layers);
    den = d.den;   // (N - 1)^(4 (layers - 1)) for every A
    const bool in_a = (A & 1) != 0;
    Big same;      // the sets B with word 0 in B exactly when it is in A
    for (int B = 1; B < 16; B++)
      if (((B & 1) != 0) == in_a) same = same + d.num[B];
    word = word + same * N1.pow(popcount4(A) - (in_a ? 1 : 0));
    block = block + d.num[A];
  }
  // The rate of a word is word / ((N^4 - 1) den), that of the block block / ((N^4 - 1) den). A random
  // permutation of the block has the rate 1 / (N^4 - 1) for the block, so its excess is 1 / (N^4 - 1) too,
  // and the excess of the block stands M (block - den) / (den (N^4 - 1)) above it.
  const Big all = M1 * den;
  Derived r;
  r.word = exact(N * word - all, all);
  r.block = exact(M * block - all, all);
  r.above = exact(M * (block - den), den * M1);
  return r;
}

// ---- Counted: the scaled models ----

// The mean over the instances and its standard error.
struct Mean {
  double sum = 0, squares = 0;
  int count = 0;
  void add(double x) { sum += x; squares += x * x; count++; }
  double mean() const { return sum / count; }
  double error() const
  {
    const double m = mean();
    return std::sqrt(std::max(0.0, squares / count - m * m) / (count - 1));
  }
  bool near(double expected) const { return std::fabs(mean() - expected) <= 5 * error() + 1e-12; }
};

struct Excesses { Mean word[LAYERS + 1], block[LAYERS + 1]; };

// One instance: the excesses for 1 to LAYERS layers. points: distinct inputs y. blocks: the block has at
// most 16 bits, and the pairs that agree in the whole block are counted as well.
void count(const Core &c, bool mixed, const std::vector<uint32_t> &points, bool blocks, Excesses &r)
{
  const int bits = c.bits;
  const uint32_t N = c.N, m = N - 1;
  const size_t M = (size_t)1 << (4 * bits);
  const double all = pairs_of((double)points.size());
  std::vector<double> words[LAYERS + 1], block[LAYERS + 1];   // words: [word * N + value]
  for (int L = 1; L <= LAYERS; L++) {
    words[L].assign(4 * (size_t)N, 0);
    if (blocks) block[L].assign(M, 0);
  }
  for (const uint32_t point : points) {
    uint16_t s[4], y[4];
    for (int w = 0; w < 4; w++) y[w] = s[w] = (uint16_t)(point >> (bits * w) & m);
    for (int l = 0; l < LAYERS; l++) {
      for (int w = 0; w < 4; w++) s[w] = c.table(l, w)[s[w]];
      uint32_t v = 0;
      for (int w = 0; w < 4; w++) {
        const uint32_t f = (uint32_t)(s[w] ^ y[w]);
        words[l + 1][w * N + f] += 1;
        v |= f << (bits * w);
      }
      if (blocks) block[l + 1][v] += 1;
      if (mixed && l + 1 < LAYERS) c.mixing(s, l);
    }
  }
  for (int L = 1; L <= LAYERS; L++) {
    double equal = 0;
    for (const double h : words[L]) equal += pairs_of(h);
    r.word[L].add(equal / (4 * all) * N - 1);
    if (!blocks) continue;
    double same = 0;
    for (const double h : block[L]) same += pairs_of(h);
    r.block[L].add(same / all * (double)M - 1);
  }
}

void run(int bits, int instances)
{
  const bool whole = bits == 4;
  const Chain chain(QUARTER, bits);
  Derived d[LAYERS + 1];
  for (int L = 1; L <= LAYERS; L++) d[L] = derive(chain, bits, L);

  Core own(QUARTER, bits, LAYERS, false), shared(QUARTER, bits, LAYERS, true);
  Excesses o, s, none;
  std::vector<uint32_t> points;
  for (int i = 0; i < instances; i++) {
    own.new_key(rng);
    shared.new_key(rng);
    if (whole) {
      points.resize((size_t)1 << 16);
      for (uint32_t y = 0; y < (uint32_t)points.size(); y++) points[y] = y;
    } else {
      points.resize((size_t)1 << 20);
      for (uint32_t &y : points) y = (uint32_t)rng();
      std::sort(points.begin(), points.end());
      points.erase(std::unique(points.begin(), points.end()), points.end());
    }
    count(own, true, points, whole, o);
    count(shared, true, points, whole, s);
    count(shared, false, points, whole, none);
  }

  if (whole)
    printf("\nWords of 4 bits: every pair of the 65536 points, %d instances. Standard errors in brackets.\n", instances);
  else
    printf("\nWords of 8 bits: every pair of about 2^20 distinct random points, %d instances. Standard errors in brackets.\n", instances);
  printf("The excess of a word (uniform values: 0):\n"
         "  layers  chain      a permutation for every layer and word   one permutation for a layer   no mixing\n");
  for (int L = 1; L <= LAYERS; L++)
    printf("  %d       %10.3e   %10.3e (%.1e)                       %10.3e (%.1e)            %10.3e (%.1e)\n", L, d[L].word.value(),
           o.word[L].mean(), o.word[L].error(), s.word[L].mean(), s.word[L].error(), none.word[L].mean(), none.word[L].error());
  if (whole) {
    printf("The excess of the block (uniform values: 0; a random permutation of the block: %.3e):\n"
           "  layers  chain      a permutation for every layer and word   one permutation for a layer   no mixing\n", 1.0 / 65535);
    for (int L = 1; L <= LAYERS; L++)
      printf("  %d       %10.3e   %10.3e (%.1e)                       %10.3e (%.1e)            %10.3e (%.1e)\n", L, d[L].block.value(),
             o.block[L].mean(), o.block[L].error(), s.block[L].mean(), s.block[L].error(), none.block[L].mean(), none.block[L].error());
  }

  for (int L = 1; L <= LAYERS; L++) {
    check(o.word[L].near(d[L].word.value()), "a permutation for every layer and word: the excess of a word is not that of the chain");
    if (whole) check(o.block[L].near(d[L].block.value()), "a permutation for every layer and word: the excess of the block is not that of the chain");
    check(none.word[L].near(d[1].word.value()), "no mixing: the excess of a word is not that of one layer");
  }
  check(s.word[1].near(d[1].word.value()), "one permutation for a layer, one layer: the excess of a word is not that of the chain");
  for (int L = 2; L < LAYERS; L++)
    if (s.word[L].mean() > 5 * s.word[L].error())
      check(s.word[L + 1].mean() < s.word[L].mean(), "one permutation for a layer: the excess of a word does not fall with the layers");
}

// The chain for words of 128 bits, and the figures that ANALYSIS.md gives: log2 of the excesses.
void words_of_128_bits()
{
  const Chain chain(QUARTER, 128);
  const double word[LAYERS + 1] = { 0, 0, -96, -190, -284, -378, -472, -566, -660 };
  const double block[LAYERS + 1] = { 0, 3.807, -93, -187, -281, -375, -469, -512, -512 };
  const double above[LAYERS + 1] = { 0, 3.807, -93, -187, -281, -375, -469, -563, -657 };
  printf("\nWords of 128 bits, by the chain: the excesses as powers of 2 (a random permutation of the block has 2^-896.0\n"
         "for a word and 2^-512.0 for the block)\n"
         "  layers  word          block         the block above a random permutation's\n");
  for (int L = 1; L <= LAYERS; L++) {
    const Derived d = derive(chain, 128, L);
    printf("  %d       %s2^%-9.3f  %s2^%-9.3f  %s2^%.3f\n", L, d.word.sign < 0 ? "-" : " ", d.word.log2,
           d.block.sign < 0 ? "-" : " ", d.block.log2, d.above.sign < 0 ? "-" : " ", d.above.log2);
    check(d.word.sign > 0 && std::fabs(d.word.log2 - word[L]) < 0.001, "words of 128 bits: the excess of a word is not the one written down");
    check(d.block.sign > 0 && std::fabs(d.block.log2 - block[L]) < 0.001, "words of 128 bits: the excess of the block is not the one written down");
    check(d.above.sign > 0 && std::fabs(d.above.log2 - above[L]) < 0.001, "words of 128 bits: the block above a random permutation's is not the one written down");
  }
}

}  // namespace

int main()
{
  printf("A first attempt at a formal proof for format 5.3.0 (ANALYSIS.md section 5.9), second rung: how often two\n"
         "blocks of F(y) = G(y) ^ y at random points agree in a word and in the whole block, behind 1 to 8 layers\n"
         "with the quarter shuffle\n");
  run(4, 256);
  run(8, 32);
  words_of_128_bits();
  if (!failures) printf("\nok: one layer doubles the equal words, and behind the quarter shuffle their excess falls with every layer\n");
  return failures ? 1 : 0;
}
