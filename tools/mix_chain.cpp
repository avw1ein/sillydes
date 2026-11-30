// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// Design study for format 5.3.0, part 1: the exact chain for two texts. A block of four words of 128
// bits, 2 to 10 layers of secret word permutations (AES-128 behind a whitening word), and one of three
// keyless mixings between the layers: the nibble swap of format 5.2.0 on words, the quarter shuffle,
// and the XOR word mix (mix_study.h). The question is how much data one fixed instance of this core
// gives away, for every mixing and every number of layers.
//
// Model. Every word of every layer is an independent random permutation. For two texts the set of
// words in which they differ is then a Markov chain, and this program computes it in whole numbers
// (mix_study.h). What it prints is derived, with no estimate in it, under that model. mix_model.cpp
// counts the same rates with random permutations, also when the four words of a layer share one
// permutation as they do in the cipher, where one AES key serves a layer.
//
// What is printed for every mixing and every number of layers:
//   - Telling the core from a random permutation of 512 bits. The texts of a structure agree outside
//     1, 2, 3 or 4 chosen words at the input of the first layer. For the pairs of texts of a structure
//     the chain gives the probability p of every set of ciphertext words that differ; a random
//     permutation gives q. A count over T pairs differs from its expectation by one standard deviation
//     when T times the sum of (p - q)^2 / max(p, q) over the 15 sets is 1; the texts needed for that
//     many pairs are the figure given. mix_model.cpp counts how many times these pairs a decision on
//     one instance takes.
//     Encryption and decryption are computed separately. A swap in front of the first layer, as format
//     5.2.0 has, is a public one-to-one map of the plaintext: the attacker builds his structures behind
//     it, and no figure of this part changes.
//   - Key recovery through the first layer. A guess of the AES key of the first layer and of one
//     whitening word, 256 bits, gives the output of one word of the first layer for every text, and
//     with it which pieces of that word two texts share. The pairs that show a given set of differing
//     ciphertext words are listed without any key. Under the right guess a share r of the listed pairs
//     share a piece, under a wrong guess the share b that any pair has. The listed pairs needed to tell
//     the right guess from 2^256 wrong ones follow from the tail of the Poisson distribution:
//     M (r ln(r/b) - r + b) = 256 ln 2. A wrong guess is dropped after M (1 - r) + 1 pairs, two AES
//     calls each. The XOR word mix moves whole words, so the output of the first layer has no piece
//     to share and this attack does not exist for it.
//   - Key recovery through the last layer. A guess of the AES key of the last layer and of the
//     whitening words behind 2 (swap), 4 (quarter shuffle) or 3 (XOR word mix) ciphertext words
//     rebuilds one word of the output of the layer before. That word is equal for two texts as often as
//     a ciphertext word of the core with one layer less. The pairs needed are 2 g ln 2 times those of
//     one standard deviation, for a guess of g bits.
//   - Linear approximations with the same mask on both sides, the one leak that the tweak of the mode
//     does not remove. With independent random permutations the expected square of the correlation of
//     an approximation is the probability that the chain takes the words of the input mask to the
//     words of the output mask, divided by (N - 1) for every word of the output mask: a mask goes
//     through a word permutation and through these mixings as a difference does (every mixing equals
//     its own transpose and inverse). A random permutation of 512 bits gives 2^-512 for every mask.
//   - The bounds of the cascade theory for one word of 128 bits with a key of 128 bits.
//
// Checks, exit code 1 when one fails: the counts behind the chain equal a count over all difference
// values for words of 4 bits; every mixing is its own inverse; the distribution of a random permutation
// is left unchanged by a step of the chain; the first-layer figures add up to the chain; encryption and
// decryption need the same data; and the data figures are the ones written down in main().
//
// Not part of the program or of the default tests: -DSILLYDES_ANALYSIS_TOOLS=ON, target check_design.

#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "mix_study.h"

namespace {

using namespace mix;

const int BITS = 128, MAXL = 10;
const double LN2 = 0.6931471805599453;
int failures = 0;

void check(bool ok, const char *what)
{
  if (!ok) { failures++; fprintf(stderr, "FAIL: %s\n", what); }
}

const char *words(int A, char *buf)
{
  int n = 0;
  for (int w = 0; w < 4; w++)
    if (A >> w & 1) buf[n++] = (char)('0' + w);
  if (!n) buf[n++] = '-';
  buf[n] = 0;
  return buf;
}

double log2_sum(double a, double b)   // log2(2^a + 2^b)
{
  if (a < b) std::swap(a, b);
  return b == -HUGE_VAL ? a : a + std::log2(1 + std::exp2(b - a));
}

// log2 of the texts that give 2^lp pairs, in structures of 2^size texts.
double texts_for(double lp, double size)
{
  return (lp + 1) / 2 <= size ? (lp + 1) / 2 : lp + 1 - size;
}

// ---- The transition counts against a count over all difference values ----

uint32_t apply(const Rows &rows, int P, int piece_bits, uint32_t state)   // the state: four words of P * piece_bits bits
{
  const uint32_t mask = (1u << piece_bits) - 1;
  uint32_t out = 0;
  for (int i = 0; i < 4 * P; i++) {
    uint32_t v = 0;
    for (int j = 0; j < 4 * P; j++)
      if (rows[(size_t)i] >> j & 1) v ^= state >> (j * piece_bits) & mask;
    out |= v << (i * piece_bits);
  }
  return out;
}

int support(uint32_t state, int word_bits)
{
  int A = 0;
  for (int w = 0; w < 4; w++)
    if (state >> (w * word_bits) & ((1u << word_bits) - 1)) A |= 1 << w;
  return A;
}

void check_counts(Kind k, int layer)
{
  const int P = pieces(k), bits = 4;
  const Rows rows = rows_after(k, layer);
  const Counts c = transition_counts(rows, P, bits / P);
  static long counted[16][16];
  memset(counted, 0, sizeof counted);
  bool own_inverse = true;
  for (uint32_t d = 0; d < 65536; d++) {
    const uint32_t m = apply(rows, P, bits / P, d);
    counted[support(d, bits)][support(m, bits)]++;
    own_inverse = own_inverse && apply(rows, P, bits / P, m) == d;
  }
  bool same = true;
  for (int A = 0; A < 16; A++)
    for (int B = 0; B < 16; B++) same = same && c.c[A][B] == Big(counted[A][B]);
  check(own_inverse, "a mixing is not its own inverse");
  check(same, "the transition counts are not those of a count over all difference values");
}

// ---- Telling the core from a random permutation ----

struct Event { double chi, p, q; int set; };   // the set of differing ciphertext words that says most

// log2 of the sum of (p - q)^2 / max(p, q) over the sets, for one pair of texts.
double information(const Dist &d, const Dist &r, Event *best)
{
  double sum = -HUGE_VAL;
  best->chi = -HUGE_VAL;
  best->set = 0;
  for (int B = 1; B < 16; B++) {
    const Big diff = d.num[B] * r.den - r.num[B] * d.den;
    if (diff.zero()) continue;
    const double lp = log2_ratio(d.num[B], d.den), lq = log2_ratio(r.num[B], r.den);
    const double term = 2 * (diff.log2() - d.den.log2() - r.den.log2()) - std::max(lp, lq);
    sum = log2_sum(sum, term);
    if (term > best->chi) { best->chi = term; best->p = lp; best->q = lq; best->set = B; }
  }
  return sum;
}

struct Data { double texts; int start; Event event; };

// The least data over the structures of k words.
Data distinguish(const Chain &c, int layers, int k, bool decrypt)
{
  const Dist r = c.random();
  Data best = { HUGE_VAL, 0, { 0, 0, 0, 0 } };
  for (int A = 1; A < 16; A++) {
    if (popcount4(A) != k) continue;
    Event e;
    const double chi = information(c.run(A, layers, decrypt), r, &e);
    if (chi == -HUGE_VAL) continue;
    const double t = texts_for(-chi, (double)k * c.word_bits);
    if (t < best.texts) { best.texts = t; best.start = A; best.event = e; }
  }
  return best;
}

// ---- Key recovery through the first layer ----

struct First { bool found; double texts, listed, work, share; int set; };

// One word differs at the input of the first layer. The pieces in which its output differs are the set S;
// the chain goes on from the words that these pieces reach.
First first_layer(const Chain &c, int layers)
{
  First best = { false, HUGE_VAL, 0, 0, 0, 0 };
  if (c.P == 1) return best;
  const int P = c.P, sets = 1 << P, full = sets - 1;
  const Big h1 = Big::pow2(c.word_bits / P) - Big(1);
  const Rows rows = rows_after(c.kind, 0);
  std::vector<Dist> after((size_t)sets);
  std::vector<Big> weight((size_t)sets);   // the outputs that differ exactly in the pieces of S: (h - 1)^|S| of N - 1
  for (int S = 1; S < sets; S++) {
    int A = 0, n = 0;
    for (int p = 0; p < P; p++) n += S >> p & 1;
    for (int w = 0; w < 4; w++)
      for (int p = 0; p < P; p++)
        if (rows[(size_t)(P * w + p)] & (uint32_t)S) A |= 1 << w;   // word 0 holds the pieces 0 .. P - 1
    Dist d = c.start(A);
    for (int l = 1; l + 1 < layers; l++) c.advance(d, l);
    after[(size_t)S] = d;
    weight[(size_t)S] = h1.pow(n);
  }
  const Dist whole = c.run(1, layers);
  const Big den = after[1].den;
  const double log_b = log2_ratio(c.N1 - weight[(size_t)full], c.N1);   // a pair shares a piece: all outputs but those that differ in every piece
  bool adds_up = true;
  for (int B = 1; B < 16; B++) {
    Big all, shared;
    for (int S = 1; S < sets; S++) all = all + weight[(size_t)S] * after[(size_t)S].num[B];
    adds_up = adds_up && all * whole.den == whole.num[B] * c.N1 * den;
    if (all.zero()) continue;
    for (int S = 1; S < full; S++) shared = shared + weight[(size_t)S] * after[(size_t)S].num[B];
    // r = shared / all; rho = r / b - 1, from the exact difference shared - b * all.
    const Big excess = shared * c.N1 - (c.N1 - weight[(size_t)full]) * all;
    if (excess.zero() || excess.neg) continue;
    const double r = std::exp2(log2_ratio(shared, all));
    const double log_rho = excess.log2() - c.N1.log2() - all.log2() - log_b;
    double log_g;   // log2 of (1 + rho) ln(1 + rho) - rho
    if (log_rho < -20) log_g = 2 * log_rho - 1;
    else {
      const double rho = std::exp2(log_rho);
      log_g = std::log2((1 + rho) * std::log1p(rho) - rho);
    }
    const double listed = std::log2(256 * LN2) - log_b - log_g;
    const double pairs = listed - log2_ratio(all, c.N1 * den);
    const double texts = texts_for(pairs, c.word_bits);
    if (texts < best.texts) {
      best.found = true;
      best.texts = texts;
      best.listed = listed;
      best.share = r;
      best.set = B;
      best.work = 257 + std::log2(std::exp2(listed) * (1 - r) + 1);
    }
  }
  check(adds_up, "the first-layer figures do not add up to the chain");
  return best;
}

// ---- Key recovery through the last layer ----

int last_layer_guess(Kind k) { return 128 + 128 * (k == SWAP ? 2 : k == QUARTER ? 4 : 3); }

struct Last { double texts; int start, word; };

Last last_layer(const Chain &c, int layers)
{
  Last best = { HUGE_VAL, 0, 0 };
  const Dist r = c.random();
  const double g = last_layer_guess(c.kind);
  for (int A = 1; A < 16; A++) {
    const Dist d = c.run(A, layers - 1);
    for (int w = 0; w < 4; w++) {
      Big p, q;
      for (int B = 1; B < 16; B++)
        if (!(B >> w & 1)) { p = p + d.num[B]; q = q + r.num[B]; }
      const Big diff = p * r.den - q * d.den;
      if (diff.zero()) continue;
      const double lp = p.zero() ? -HUGE_VAL : log2_ratio(p, d.den), lq = log2_ratio(q, r.den);
      const double chi = 2 * (diff.log2() - d.den.log2() - r.den.log2()) - std::max(lp, lq);
      const double t = texts_for(std::log2(2 * g * LN2) - chi, (double)popcount4(A) * c.word_bits);
      if (t < best.texts) { best.texts = t; best.start = A; best.word = w; }
    }
  }
  return best;
}

// ---- Linear approximations with the same mask on both sides ----

struct Linear { double square; int set; double sum; };

// The largest expected square of a correlation over the masks, and the sum over all masks less the 1
// that a random permutation gives (log2 of the magnitude). front: a swap of stride 2 before the first layer.
Linear linear(const Chain &c, int layers, bool front)
{
  Linear best = { -HUGE_VAL, 0, 0 };
  Big trace_num, trace_den(1);
  for (int A = 1; A < 16; A++) {
    const Dist d = c.run(A, layers);
    if (A == 1) trace_den = d.den;
    trace_num = trace_num + d.num[A];
    if (front) continue;
    if (d.num[A].zero()) continue;
    const double s = log2_ratio(d.num[A], d.den) - popcount4(A) * c.N1.log2();
    if (s > best.square) { best.square = s; best.set = A; }
  }
  best.sum = (trace_num - trace_den).zero() ? -HUGE_VAL : log2_ratio(trace_num - trace_den, trace_den);
  if (front) {
    // The mask has the pieces of `mask`; the swap in front moves them, and the output mask must have the words of the input mask.
    const Rows rows = swap_rows(2);
    const Big h1 = Big::pow2(c.word_bits / 2) - Big(1);
    Big sum;
    for (uint32_t mask = 1; mask < 256; mask++) {
      int in = 0, at_layer = 0, n = 0;
      for (int w = 0; w < 4; w++) {
        if (mask >> (2 * w) & 3) in |= 1 << w;
        if ((rows[(size_t)(2 * w)] | rows[(size_t)(2 * w + 1)]) & mask) at_layer |= 1 << w;
        n += (int)(mask >> (2 * w) & 1) + (int)(mask >> (2 * w + 1) & 1);
      }
      const Dist d = c.run(at_layer, layers);
      if (d.num[in].zero()) continue;
      sum = sum + h1.pow(n) * d.num[in] * c.N1pow[4 - popcount4(in)];   // (h - 1)^n masks have these pieces
      const double s = log2_ratio(d.num[in], d.den) - popcount4(in) * c.N1.log2();
      if (s > best.square) { best.square = s; best.set = in; }
    }
    const Big den = trace_den * c.N1pow[4];
    best.sum = (sum - den).zero() ? -HUGE_VAL : log2_ratio(sum - den, den);
  }
  return best;
}

// ---- The tables ----

void print_texts(double t)
{
  if (t == HUGE_VAL) printf("     none");
  else if (t > 4 * BITS) printf("   (%6.1f)", t);
  else printf("    %6.1f ", t);
}

double table(Kind k, double first_texts[MAXL + 1])
{
  const Chain c(k, BITS);
  char a[8], b[8];
  double total = 0;
  printf("\n== %s: %d piece%s of %d bits in a word ==\n", name(k), c.P, c.P > 1 ? "s" : "", BITS / c.P);

  printf("\nChosen texts of one instance that tell the core from a random permutation, as log2. Figures in brackets are\n"
         "more than the 2^512 texts that exist. The event is the set of differing ciphertext words that says most for\n"
         "structures of one word, with its probability for the core and for a random permutation.\n");
  printf("layers   1 word    2 words    3 words    4 words   decryption, 1 to 4 words               event for 1 word\n");
  bool same = true;
  for (int L = 2; L <= MAXL; L++) {
    printf("  %2d  ", L);
    Data one = { 0, 0, { 0, 0, 0, 0 } };
    double enc[5], dec[5];
    for (int n = 1; n <= 4; n++) {
      const Data d = distinguish(c, L, n, false);
      if (n == 1) one = d;
      enc[n] = d.texts;
      dec[n] = distinguish(c, L, n, true).texts;
      print_texts(d.texts);
      same = same && std::fabs(enc[n] - dec[n]) < 1e-6;
    }
    printf("  ");
    for (int n = 1; n <= 4; n++) print_texts(dec[n]);
    printf("   words %-4s differ: 2^%.2f against 2^%.2f\n", words(one.event.set, a), one.event.p, one.event.q);
    first_texts[L] = one.texts;
    total += std::min(std::min(enc[1], enc[2]), std::min(enc[3], enc[4]));
  }
  check(same, "encryption and decryption do not need the same data");

  printf("\nKey recovery through the first layer (a guess of 256 bits) and through the last layer (a guess of %d bits):\n"
         "log2 of the chosen texts, of the listed pairs and of the AES calls; the share of the listed pairs that share a\n"
         "piece of the output of the first layer under the right guess.\n", last_layer_guess(k));
  printf("layers   first: texts  listed pairs  share   AES calls   ciphertext words that differ      last: texts   AES calls\n");
  for (int L = 3; L <= MAXL; L++) {
    const First f = first_layer(c, L);
    const Last l = last_layer(c, L);
    printf("  %2d   ", L);
    if (f.found) printf("    %6.1f      %6.1f     %7.1e   %6.1f     %-4s                      ", f.texts, f.listed, f.share, f.work, words(f.set, a));
    else printf("    no piece to share                                                    ");
    if (l.texts == HUGE_VAL) printf("         none\n");
    else printf("  %10.1f    above %d   (structure of the words %s, word %d rebuilt)\n", l.texts, last_layer_guess(k), words(l.start, b), l.word);
  }

  printf("\nLinear approximations with the same mask on both sides: log2 of the largest expected square of a correlation,\n"
         "the words of that mask, and log2 of the sum over all masks less the 1 of a random permutation%s.\n",
         k == SWAP ? "; then the\nsame two figures with a swap of stride 2 in front of the first layer" : "");
  for (int L = 2; L <= MAXL; L++) {
    const Linear n = linear(c, L, false);
    printf("  %2d layers: 2^%.1f for a mask on the words %-4s (a random permutation: 2^-512), sum of all less 1: 2^%.1f", L, n.square, words(n.set, a), n.sum);
    if (k == SWAP) {
      const Linear f = linear(c, L, true);
      printf("; with a swap in front 2^%.1f, words %s, sum 2^%.1f", f.square, words(f.set, b), f.sum);
    }
    printf("\n");
  }
  return total;
}

void cascade()
{
  printf("\n== The cascade theory for one word: key 128 bits, block 128 bits (ANALYSIS.md section 12) ==\n");
  printf("log2 of the AES calls. Plain cascade without whitening: the attack of Gazi 2013, and the level that paper proves\n"
         "for the XOR-cascade. Lee 2013: proven for the XOR-cascade. Gazi, Lee, Seurin, Steinberger and Tessaro 2015: for\n"
         "the XOR-cascade, texts times calls^length = 2^(256 length), proven and reached by an attack; given for the whole\n"
         "codebook of the word and for 2^96 and 2^64 texts. No construction from AES-128 passes 256.\n");
  printf("length   plain cascade   Lee 2013   XOR-cascade, 2^128 texts   2^96 texts   2^64 texts   AES calls for a byte\n");
  for (int l = 2; l <= MAXL; l++) {
    const double gazi = 128 + 128.0 * (l % 2 ? l - 1 : l - 2) / (l % 2 ? l + 1 : l);
    const double lee = 256 - 8.0 / l * (128 / 2 + 2);
    printf("  %2d       %6.1f       %6.1f            %6.1f              %6.1f       %6.1f           %.4f\n",
           l, gazi, lee > 0 ? lee : 0.0, 256 - 128.0 / l, 256 - 96.0 / l, 256 - 64.0 / l, l / 16.0);
  }
  printf("Two calls with one whitening key between them (Gazi and Tessaro 2012): 192, proven and reached.\n");
}

}  // namespace

int main()
{
  for (int k = 0; k < KINDS; k++)
    for (int layer = 0; layer < 2; layer++) check_counts((Kind)k, layer);

  // A random permutation of the block is a fixed point of the chain.
  for (int k = 0; k < KINDS; k++)
    for (int bits = 4; bits <= BITS; bits *= 2) {
      const Chain c((Kind)k, bits);
      Dist r = c.random();
      const Dist before = r;
      c.advance(r, 0);
      c.advance(r, 1);
      bool fixed = true;
      for (int A = 1; A < 16; A++) fixed = fixed && r.num[A] * before.den == before.num[A] * r.den;
      check(fixed, "a step of the chain changes the distribution of a random permutation");
    }

  printf("Design study for format 5.3.0: two texts of one instance, every word of every layer an independent random\n"
         "permutation of 128 bits. Exact under that model; see mix_model.cpp for the counts with random permutations.\n");
  double first[KINDS][MAXL + 1], total[KINDS];
  for (int k = 0; k < KINDS; k++) total[k] = table((Kind)k, first[k]);
  cascade();

  // The figures for structures of one word, as this program gives them.
  static const double expect[KINDS][MAXL + 1] = {
    { 0, 0, 0.0, 31.2, 62.4, 94.7, 126.1, 246.3, 371.5, 497.5, 623.5 },
    { 0, 0, 15.5, 61.6, 125.3, 249.0, 431.0, 619.0, 807.0, 995.0, 1183.0 },
    { 0, 0, 0.0, 127.1, 257.0, 513.0, 769.0, 1025.0, 1281.0, 1537.0, 1793.0 },
  };
  bool as_written = true;
  for (int k = 0; k < KINDS; k++)
    for (int L = 2; L <= MAXL; L++) as_written = as_written && std::fabs(first[k][L] - expect[k][L]) < 0.06;
  check(as_written, "the data figures for structures of one word are not the ones written down");
  (void)total;

  if (!failures) printf("\nok: the chain equals a count over all difference values, and the figures are the ones written down\n");
  return failures ? 1 : 0;
}
