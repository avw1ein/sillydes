// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// Design study for format 5.3.0, part 5: linear approximations with the same mask on both sides, counted.
// In the mode around the core, a block is XORed with a secret mask before the core and with the same
// mask after it. The one thing that passes through this is a linear approximation of the core with the
// same mask a on its input and its output: its correlation is the bias of a . (x ^ c) for the chained
// input x and the ciphertext c of a block, the same for every block of a file (ANALYSIS.md 5.2 and 6.3).
//
// mix_chain.cpp derives, for independent word permutations, the expected square of that correlation:
// the probability that the chain takes the words of the mask to the same words, divided by N - 1 for
// every word of the mask. This program counts it. The scaled model has words of 4 bits, so the block
// has 16 bits and the whole codebook is 65536 texts. For one instance, the number of texts x with
// x ^ G(x) = v, for every v, gives the correlations of all 65535 masks at once by a Walsh transform.
// The squares are averaged over the instances and over the masks with the same set of words.
//
// Counted for 2 to 8 layers, the three mixings, and both ways to fill the layers (a permutation for
// every layer and word; one permutation for a layer with a whitening word for every word):
//   - the mean square for the masks on one word, on two, three and four words, against the chain;
//   - the sum of the squares over all masks, which is 1 for a random permutation of the block and is
//     65536 times the probability that x ^ G(x) is equal for two texts, less 1;
//   - for the swap, the same sum with a swap in front of the first layer, as format 5.2.0 has, which the
//     chain puts at the sum of a core with one layer more.
//
// What the counts show, and what main() checks:
//   - Independent permutations: every mean square is the one of the chain, within 5 standard errors.
//   - One permutation for a layer: the swap and the quarter shuffle stay within a tenth of the chain's
//     sum from 3 layers on. The XOR word mix does not. With 3 layers its masks on one word have about
//     16 N times the square of a random permutation, where the chain has N: 258 times at 4 bits and 490
//     times at 5 bits. With 5 layers they have 20 times at 4 bits and 10 times at 5 bits: an excess that
//     falls as the word grows, which puts the square for words of 128 bits at that of a random
//     permutation from 4 layers on, as the chain has it. With 4 and 6 layers they are at or below the
//     random level at both sizes (0.4 and 0.7 times; 0.9 and 1.0 times).
//
// About 45 seconds.
//
// Not part of the program or of the default tests: -DSILLYDES_ANALYSIS_TOOLS=ON, target check_design.

#include <cstdio>
#include <cstring>

#include "mix_study.h"

namespace {

using namespace mix;

const int BITS = 4;
std::mt19937_64 rng(20261203);
int failures = 0;

void check(bool ok, const char *what)
{
  if (!ok) { failures++; fprintf(stderr, "FAIL: %s\n", what); }
}

int words_of(int mask, int bits)
{
  int A = 0;
  for (int w = 0; w < 4; w++)
    if (mask >> (bits * w) & ((1 << bits) - 1)) A |= 1 << w;
  return A;
}

struct Counted {
  double mean[16], error[16];   // the mean square of the correlation over the masks with these words, and its standard error
  double sum, sum_error;        // the sum over all masks
};

// front: a swap of stride 2 on the plaintext before the first layer.
Counted count(Kind k, int bits, int layers, bool shared, bool front, int keys)
{
  const int TEXTS = 1 << (4 * bits), m = (1 << bits) - 1;
  Core c(k, bits, layers, shared);
  const Core in_front(SWAP, bits, 0, false);   // for its swap only
  std::vector<int32_t> h((size_t)TEXTS);
  double total[16] = { 0 }, squares[16] = { 0 }, sum = 0, sum_squares = 0;
  int masks[16] = { 0 };
  for (int a = 1; a < TEXTS; a++) masks[words_of(a, bits)]++;
  for (int key = 0; key < keys; key++) {
    c.new_key(rng);
    std::fill(h.begin(), h.end(), 0);
    for (int x = 0; x < TEXTS; x++) {
      uint16_t s[4] = { (uint16_t)(x & m), (uint16_t)(x >> bits & m), (uint16_t)(x >> 2 * bits & m), (uint16_t)(x >> 3 * bits & m) };
      if (front) in_front.mixing(s, 1);   // the swap on the pairs of words 0, 2 and 1, 3: the stride of an odd layer
      c.encrypt(s);
      h[(size_t)(x ^ (s[0] | s[1] << bits | s[2] << 2 * bits | s[3] << 3 * bits))]++;
    }
    for (int step = 1; step < TEXTS; step *= 2)
      for (int i = 0; i < TEXTS; i += 2 * step)
        for (int j = i; j < i + step; j++) {
          const int32_t a = h[(size_t)j], b = h[(size_t)(j + step)];
          h[(size_t)j] = a + b;
          h[(size_t)(j + step)] = a - b;
        }
    double of_key[16] = { 0 }, all = 0;
    for (int a = 1; a < TEXTS; a++) {
      const double corr = (double)h[(size_t)a] / TEXTS;
      of_key[words_of(a, bits)] += corr * corr;
      all += corr * corr;
    }
    for (int A = 1; A < 16; A++) {
      total[A] += of_key[A] / masks[A];
      squares[A] += of_key[A] / masks[A] * (of_key[A] / masks[A]);
    }
    sum += all;
    sum_squares += all * all;
  }
  Counted r;
  for (int A = 1; A < 16; A++) {
    r.mean[A] = total[A] / keys;
    r.error[A] = std::sqrt(std::max((squares[A] - total[A] * total[A] / keys) / (keys - 1), 0.0) / keys);
  }
  r.mean[0] = r.error[0] = 0;
  r.sum = sum / keys;
  r.sum_error = std::sqrt(std::max((sum_squares - sum * sum / keys) / (keys - 1), 0.0) / keys);
  return r;
}

// The chain: the expected square for a mask on the words of A, and the sum over all masks.
void predict(const Chain &c, int layers, double mean[16], double *sum)
{
  *sum = 0;
  mean[0] = 0;
  for (int A = 1; A < 16; A++) {
    const double back = probability(c.run(A, layers), A);
    mean[A] = back / std::pow(15.0, popcount4(A));
    *sum += back;
  }
}

// The sum with a swap of stride 2 in front: a mask with the pieces of `pieces` meets the first layer in the words that
// the swap takes them to, and must leave the last layer in its own words.
double predict_front(const Chain &c, int layers)
{
  const Rows rows = swap_rows(2);
  double sum = 0;
  for (uint32_t mask = 1; mask < 256; mask++) {
    int in = 0, at_layer = 0, n = 0;
    for (int w = 0; w < 4; w++) {
      if (mask >> (2 * w) & 3) in |= 1 << w;
      if ((rows[(size_t)(2 * w)] | rows[(size_t)(2 * w + 1)]) & mask) at_layer |= 1 << w;
      n += (int)(mask >> (2 * w) & 1) + (int)(mask >> (2 * w + 1) & 1);
    }
    sum += std::pow(3.0, n) * probability(c.run(at_layer, layers), in) / std::pow(15.0, popcount4(in));   // 3 values of a piece are not zero
  }
  return sum;
}

void table(Kind k)
{
  const Chain chain(k, BITS);
  const int keys = 240;
  printf("\n%s: the mean square of the correlation, as a multiple of the 1/65535 of a random permutation, for masks on 1, 2, 3 and 4\n"
         "words; then the sum over all masks. Chain / counted with independent permutations / counted with one permutation for a layer.\n", name(k));
  for (int L = 2; L <= 8; L++) {
    double mean[16], sum;
    predict(chain, L, mean, &sum);
    const Counted own = count(k, BITS, L, false, false, keys), one = count(k, BITS, L, true, false, keys);
    printf("  %d layers:", L);
    double worst = 0;
    for (int n = 1; n <= 4; n++) {
      double p = 0, a = 0, b = 0;
      int sets = 0;
      for (int A = 1; A < 16; A++) {
        if (popcount4(A) != n) continue;
        p += mean[A]; a += own.mean[A]; b += one.mean[A]; sets++;
        if (own.error[A] > 0) worst = std::max(worst, std::fabs(own.mean[A] - mean[A]) / own.error[A]);
      }
      printf("  %d: %.4g / %.4g / %.4g", n, p / sets * 65535, a / sets * 65535, b / sets * 65535);
    }
    printf("  sum: %.4f / %.4f / %.4f", sum, own.sum, one.sum);
    if (k == SWAP) {
      const Counted front = count(k, BITS, L, false, true, keys);
      const double p = predict_front(chain, L);
      printf("  swap in front: %.4f / %.4f", p, front.sum);
      check(std::fabs(front.sum - p) < 5 * front.sum_error + 1e-9, "the sum with a swap in front is not the one of the chain");
    }
    printf("\n");
    check(worst < 5, "independent permutations: a mean square is not the one of the chain");
    check(std::fabs(own.sum - sum) < 5 * own.sum_error + 1e-9, "independent permutations: the sum over all masks is not the one of the chain");
    if (k != XORMIX && L >= 3) check(std::fabs(one.sum / sum - 1) < 0.1, "one permutation for a layer: swap or quarter shuffle leaves the sum of the chain");
    if (k == XORMIX && L == 3) check(one.mean[1] > 5 * mean[1], "one permutation for a layer: the XOR word mix with 3 layers does not stand above the chain");
  }
}

// The XOR word mix with one permutation for a layer, masks on one word, at two word sizes: how the mean square
// stands to the 1 / (N^4 - 1) of a random permutation as the word grows.
void xor_two_sizes()
{
  printf("\nXOR word mix, one permutation for a layer, masks on one word: the mean square as a multiple of that of a random permutation,\n"
         "for words of 4 bits and of 5 bits (60 instances of a block of 20 bits):\n");
  for (int L = 3; L <= 6; L++) {
    double ratio[2];
    for (int i = 0; i < 2; i++) {
      const int bits = 4 + i;
      const Counted n = count(XORMIX, bits, L, true, false, i ? 60 : 240);
      ratio[i] = (n.mean[1] + n.mean[2] + n.mean[4] + n.mean[8]) / 4 * (std::exp2(4 * bits) - 1);
    }
    printf("  %d layers: %.2f and %.2f\n", L, ratio[0], ratio[1]);
    if (L == 3) check(ratio[1] > 1.6 * ratio[0], "3 layers: the multiple does not grow with the word");
    if (L == 5) check(ratio[1] - 1 < 0.7 * (ratio[0] - 1), "5 layers: the excess over a random permutation does not fall with the word");
    if (L == 4 || L == 6) check(std::fabs(ratio[1] - 1) < 0.5, "4 or 6 layers: the masks on one word are not near a random permutation");
  }
}

}  // namespace

int main()
{
  printf("Design study for format 5.3.0: linear approximations with the same mask on both sides, counted on the whole codebook\n"
         "of a model with words of 4 bits (a block of 16 bits), 240 instances for every line.\n");
  for (int k = 0; k < KINDS; k++) table((Kind)k);
  xor_two_sizes();
  if (!failures) printf("\nok: with independent permutations the squares of the correlations are those of the chain\n");
  return failures ? 1 : 0;
}
