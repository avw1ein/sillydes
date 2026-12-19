// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// A first attempt at a formal proof for format 5.3.0 (ANALYSIS.md section 5.9), third rung: what a part
// of the table of the layer cipher shows of a block, computed exactly in scaled models.
//
// In the ideal-cipher model the attacker has evaluated the layer cipher at chosen keys and inputs.
// The proof of the third rung uses the first layer alone, and its bound does not improve with the number
// of layers. What the other layers are worth depends on the entries of the table that the attacker does
// not have. This program measures it in models small enough to follow every point exactly.
//
// The model. One word of B bits; or two words of B bits joined between the layers by the quarter shuffle
// of the cipher on two words, where piece p of word w goes to word w ^ p and the high halves of the two
// words change places; or the two words with no mixing. A layer XORs a whitening value onto the block and
// puts every word through a random permutation of its own. The attacker knows the whitening, knows which
// permutation every layer and word uses, and knows of every permutation each entry with probability beta,
// independently of the others, and sees one block F(y) = G(y) ^ y at a uniform point y that stays hidden.
//
// The computation. Given what the attacker knows, a permutation takes an input of a known entry to its
// output, and an input of an unknown entry to an output that is uniform over the outputs of the unknown
// entries. A point passes every permutation once, so its law can be followed layer by layer: the program
// does this for every y, exactly, and adds up the laws of F(y). From the law of F(y) it gives:
//   - the distance from uniform (total variation), which is the advantage of the best test of one block;
//   - the share lambda of the points y whose whole path, every word at every layer, lies in known entries;
//   - lambda exp(-lambda), the distance if only whole paths counted: a point with a whole known path gives
//     a value that the attacker can compute, lambda S such values fall on the S values of the block as in
//     a Poisson distribution, and everything else is uniform.
// The core with R layers is the first R layers of a core with 7, so one instance gives every R.
//
// What the computations show, and what main() checks:
//   - every layer counts. With one word lambda is beta^R, and the distance is lambda exp(-lambda);
//   - the quarter shuffle counts. With two words a whole path needs the entries of both words, and lambda
//     is beta^(2R) with the shuffle and without it. With the shuffle the distance falls with every layer;
//     with no mixing each word is a cascade of its own, and the distance stands further above that of
//     the shuffle with every layer from 3 on, more than twice as high from 4 layers on;
//   - with two words the whole paths are not all: with the shuffle the distance stands above lambda
//     exp(-lambda), from 2 to 17 times as high behind 2 to 7 layers with words of 6 bits and half of every
//     table known. What stands above falls as the word grows: it is smaller with words of 6 bits than with
//     words of 4 bits at every number of layers from 3 on. Where it comes from is not derived here;
//   - the law of F(y) adds up to 1, and lambda is beta^R or beta^(2R) to within 5 standard errors.
//
// About 30 seconds.
//
// Not part of the program or of the default tests: -DSILLYDES_ANALYSIS_TOOLS=ON, target check_ladder.

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <random>
#include <vector>

namespace {

const int R = 7;
std::mt19937_64 rng(20261219);
int failures = 0;

void check(bool ok, const char *what)
{
  if (!ok) { failures++; fprintf(stderr, "FAIL: %s\n", what); }
}

// The random numbers are raw mt19937_64 output, so every platform computes the same figures.
uint32_t below(uint32_t n) { return (uint32_t)(rng() % n); }
bool with_probability(double p) { return (double)(rng() >> 11) / 9007199254740992.0 < p; }

// A permutation of a word and what the attacker knows of it.
struct Table {
  std::vector<uint32_t> out;
  std::vector<char> known;
  std::vector<uint32_t> unknown_out;   // the outputs of the unknown entries
};

Table random_table(uint32_t N, double beta)
{
  Table t;
  t.out.resize(N);
  for (uint32_t i = 0; i < N; i++) t.out[i] = i;
  for (uint32_t i = N - 1; i > 0; i--) std::swap(t.out[i], t.out[below(i + 1)]);
  t.known.assign(N, 0);
  std::vector<char> taken(N, 0);
  for (uint32_t x = 0; x < N; x++)
    if (with_probability(beta)) { t.known[x] = 1; taken[t.out[x]] = 1; }
  for (uint32_t v = 0; v < N; v++)
    if (!taken[v]) t.unknown_out.push_back(v);
  return t;
}

enum Mixing { ONE_WORD, SHUFFLE, NO_MIXING };

struct Model {
  Mixing mixing;
  int words, bits;
  uint32_t N, S;   // the values of a word and of the block
  Model(Mixing m, int b)
    : mixing(m), words(m == ONE_WORD ? 1 : 2), bits(b), N(1u << b), S(1u << (b * (m == ONE_WORD ? 1 : 2))) {}

  // The quarter shuffle on two words: piece p of word w goes to word w ^ p.
  uint32_t shuffle(uint32_t s) const
  {
    if (mixing != SHUFFLE) return s;
    const uint32_t lo = (1u << (bits / 2)) - 1, hi = (N - 1) & ~lo, w0 = s & (N - 1), w1 = s >> bits;
    return ((w0 & lo) | (w1 & hi)) | ((w1 & lo) | (w0 & hi)) << bits;
  }
};

struct Result {
  double distance[R + 1] = { 0 }, lambda[R + 1] = { 0 }, mass[R + 1] = { 0 };
};

// One instance: the law of F(y) behind 1 to R layers.
Result instance(const Model &m, double beta)
{
  std::vector<std::vector<Table>> tables(R);
  for (int l = 0; l < R; l++)
    for (int w = 0; w < m.words; w++) tables[l].push_back(random_table(m.N, beta));
  std::vector<uint32_t> white(R + 1);
  for (uint32_t &x : white) x = below(m.S);
  std::vector<uint32_t> after(m.S);   // where the shuffle takes a value
  for (uint32_t s = 0; s < m.S; s++) after[s] = m.shuffle(s);

  std::vector<std::vector<double>> law(R + 1, std::vector<double>(m.S, 0.0));   // the law of F(y), summed over y
  std::vector<double> whole(R + 1, 0.0);
  std::vector<double> a(m.S), b(m.S);
  for (uint32_t y = 0; y < m.S; y++) {
    std::fill(a.begin(), a.end(), 0.0);
    a[y] = 1;
    uint32_t point = y;   // the path of y while it lies in known entries
    bool known = true;
    for (int l = 0; l < R; l++) {
      for (uint32_t s = 0; s < m.S; s++) b[s ^ white[l]] = a[s];
      point ^= white[l];
      // Every word through its permutation. For a word, the other words fix a fibre of N values.
      for (int w = 0; w < m.words; w++) {
        const Table &t = tables[l][w];
        const uint32_t stride = w == 0 ? 1 : m.N, fibres = m.S / m.N;
        const double spread = t.unknown_out.empty() ? 0.0 : 1.0 / (double)t.unknown_out.size();
        std::fill(a.begin(), a.end(), 0.0);
        for (uint32_t f = 0; f < fibres; f++) {
          const uint32_t base = w == 0 ? f * m.N : f;
          double unknown = 0;
          for (uint32_t x = 0; x < m.N; x++) {
            const double p = b[base + x * stride];
            if (p == 0) continue;
            if (t.known[x]) a[base + t.out[x] * stride] += p;
            else unknown += p;
          }
          if (unknown > 0)
            for (const uint32_t v : t.unknown_out) a[base + v * stride] += unknown * spread;
        }
        if (w + 1 < m.words) std::swap(a, b);
        const uint32_t x = (point >> (w * m.bits)) & (m.N - 1);
        if (known && t.known[x]) point = (point & ~((m.N - 1) << (w * m.bits))) | t.out[x] << (w * m.bits);
        else known = false;
      }
      // Behind l + 1 layers: the block is G(y) ^ white[l + 1], and F(y) is that ^ y.
      std::vector<double> &into = law[l + 1];
      for (uint32_t s = 0; s < m.S; s++)
        if (a[s] != 0) into[s ^ white[l + 1] ^ y] += a[s];
      if (known) whole[l + 1] += 1;
      if (l + 1 < R) {
        for (uint32_t s = 0; s < m.S; s++) b[after[s]] = a[s];
        std::swap(a, b);
        point = after[point];
      }
    }
  }
  Result r;
  for (int L = 1; L <= R; L++) {
    double mass = 0, distance = 0;
    for (const double sum : law[L]) {
      const double p = sum / m.S;   // the probability of the value
      mass += p;
      distance += std::fabs(p - 1.0 / m.S);
    }
    r.mass[L] = mass;
    r.distance[L] = distance / 2;
    r.lambda[L] = whole[L] / m.S;
  }
  return r;
}

struct Summary {
  double distance[R + 1] = { 0 }, lambda[R + 1] = { 0 };
  double figure(int L) const { return lambda[L] * std::exp(-lambda[L]); }   // the distance if only whole paths counted
};

Summary run(Mixing mixing, int bits, double beta, int instances)
{
  const Model m(mixing, bits);
  Summary s;
  for (int i = 0; i < instances; i++) {
    const Result r = instance(m, beta);
    for (int L = 1; L <= R; L++) {
      s.distance[L] += r.distance[L] / instances;
      s.lambda[L] += r.lambda[L] / instances;
      check(std::fabs(r.mass[L] - 1) < 1e-9, "the law of F(y) does not add up to 1");
    }
  }
  const char *name = mixing == ONE_WORD ? "one word" : mixing == SHUFFLE ? "two words, quarter shuffle" : "two words, no mixing";
  printf("\n%s, words of %d bits, share %.2f of every table known, %d instances\n"
         "  layers  distance    whole paths   %s   distance if only whole paths counted\n",
         name, bits, beta, instances, m.words == 1 ? "beta^R    " : "beta^(2R) ");
  for (int L = 1; L <= R; L++) {
    const double expected = std::pow(beta, m.words * L);
    printf("  %d       %.6f    %.6f      %.6f     %.6f\n", L, s.distance[L], s.lambda[L], expected, s.figure(L));
    // The share of whole paths. The points of an instance share the known entries, so it varies about as
    // much as a share of N instances trials, each whole with probability beta^R or beta^(2R).
    const double error = std::sqrt(expected * (1 - expected) / ((double)m.N * instances));
    check(std::fabs(s.lambda[L] - expected) <= 5 * error, "the share of whole paths is not beta^R or beta^(2R)");
  }
  return s;
}

}  // namespace

int main()
{
  printf("A first attempt at a formal proof for format 5.3.0 (ANALYSIS.md section 5.9), third rung: what a part of\n"
         "the table of the layer cipher shows of one block F(y) = G(y) ^ y, computed exactly in scaled models\n");

  // Every layer counts. The small word has a floor: a share of the points that is well below 1/N cannot
  // be told from the uniform law of a word of N values, so the distance is checked to within 2e-4 as well.
  for (const double beta : { 0.5, 0.25 }) {
    const Summary s = run(ONE_WORD, 12, beta, 6);
    for (int L = 1; L <= R; L++)
      check(std::fabs(s.distance[L] - s.figure(L)) <= 0.01 * s.figure(L) + 2e-4, "one word: the distance is not lambda exp(-lambda)");
  }

  // The quarter shuffle counts.
  Summary six;
  for (const double beta : { 0.75, 0.5 }) {
    const Summary with = run(SHUFFLE, 6, beta, 16), without = run(NO_MIXING, 6, beta, 16);
    for (int L = 2; L <= R; L++) {
      check(with.distance[L] < with.distance[L - 1], "two words, quarter shuffle: the distance does not fall with every layer");
      if (L >= 3) check(without.distance[L] / with.distance[L] > without.distance[L - 1] / with.distance[L - 1],
                        "two words: no mixing does not stand further above the quarter shuffle with every layer");
      if (L >= 4) check(without.distance[L] > 2 * with.distance[L], "two words: no mixing is not twice the quarter shuffle");
    }
    if (beta == 0.5) six = with;
  }

  // What the shuffle leaves above the whole paths falls as the word grows.
  const Summary four = run(SHUFFLE, 4, 0.5, 64);
  printf("\nTwo words, quarter shuffle, share 0.50: the distance above that of the whole paths\n"
         "  layers  words of 4 bits   words of 6 bits\n");
  for (int L = 1; L <= R; L++) {
    const double e4 = four.distance[L] - four.figure(L), e6 = six.distance[L] - six.figure(L);
    printf("  %d       %.6f          %.6f\n", L, e4, e6);
    if (L >= 3) check(e6 < 0.75 * e4, "the distance above the whole paths does not fall as the word grows");
  }

  if (!failures) printf("\nok: every layer and the quarter shuffle count against a part of the table\n");
  return failures ? 1 : 0;
}
