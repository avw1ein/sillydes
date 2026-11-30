// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// Design study for format 5.3.0, part 2: the rates of mix_chain.cpp, counted. A scaled model of the core
// with words of 4, 8 and 12 bits, built from random permutations (mix_study.h), three mixings, 3 to 10
// layers. For structures of one word (every value of word 0 at the input of the first layer, the other
// words constant) it counts, over all pairs of texts of a structure, how often the two ciphertexts stand
// in each of the 67 possible sets of linear relations between their four word differences: which words
// are equal, which words have the same difference, and so on.
//
// Two ways to fill the layers, and what each count is compared with:
//   - A permutation of its own for every layer and word. This is the model of the chain, which must
//     give every one of the 67 shares. The check is on every share with 100 or more expected pairs, in
//     standard errors taken from 32 batches of keys.
//   - One permutation for a layer and a whitening word for every word, as in the cipher, where one AES
//     key serves the four words of a layer. Nothing predicts these counts here; they show where the
//     model of the chain holds for the cipher's structure and where it does not.
//
// The figure printed for a count is the number of pairs at which the counted shares differ from those of
// a random permutation by one standard deviation, the measure of mix_chain.cpp: 1 over the sum of
// (p - q)^2 / max(p, q), with the square of the standard error of p taken off. A count of T pairs cannot
// show a figure much above T; such figures are printed as "more than".
//
// What the counts show, and what main() checks:
//   - Independent permutations: every share is the one that the chain gives, for all three mixings, all
//     numbers of layers and all three word sizes.
//   - One permutation for a layer, nibble swap and quarter shuffle: the pairs needed are those of the
//     chain to within a quarter of a bit at 8 and 12 bits, and to within one bit at 4 bits, where the
//     swap needs up to 0.6 bit less from 6 layers on.
//   - One permutation for a layer, XOR word mix: far fewer pairs than the chain says, at every size and
//     from 3 layers on. mix_shared.cpp has the chain for this case.
//   - A decision between one instance of the core (one permutation for a layer) and a random
//     permutation, made from the count of the event that the chain names: the wrong decisions are
//     counted with about 4, 16 and 64 times the pairs of the figure. With 64 times the pairs, which is
//     3 bits more texts inside one structure and 6 bits more over many structures, fewer than one
//     decision in ten is wrong.
//
// Exit code 0 when every figure is in its range. About a minute and a half.
//
// Not part of the program or of the default tests: -DSILLYDES_ANALYSIS_TOOLS=ON, target check_design.

#include <cstdio>
#include <cstring>

#include "mix_study.h"

namespace {

using namespace mix;

std::mt19937_64 rng(20261130);
const Spaces spaces;
int failures = 0;

void check(bool ok, const char *what)
{
  if (!ok) { failures++; fprintf(stderr, "FAIL: %s\n", what); }
}

// One structure: every value of word 0, the other words constant; the ciphertexts.
void structure(const Core &c, std::vector<uint16_t> &ct, uint32_t texts)
{
  uint16_t base[4];
  for (int w = 0; w < 4; w++) base[w] = (uint16_t)(rng() % c.N);
  const uint32_t first = (uint32_t)(rng() % c.N);
  ct.resize((size_t)texts * 4);
  for (uint32_t i = 0; i < texts; i++) {
    uint16_t s[4] = { (uint16_t)((first + i) & (c.N - 1)), base[1], base[2], base[3] };
    c.encrypt(s);
    memcpy(&ct[(size_t)i * 4], s, sizeof s);
  }
}

struct Counted {
  double share[67], error[67];   // the share of the pairs in every space, and its standard error
  double pairs;
};

enum { BATCHES = 32 };

Counted count(Kind k, int bits, int layers, bool shared, int structures_in_batch)
{
  Core c(k, bits, layers, shared);
  std::vector<uint16_t> ct;
  std::vector<double> tally(67);
  double sum[67] = { 0 }, squares[67] = { 0 };
  Counted r;
  r.pairs = 0;
  const double pairs_in_structure = (double)c.N * (c.N - 1) / 2;
  for (int b = 0; b < BATCHES; b++) {
    std::fill(tally.begin(), tally.end(), 0.0);
    for (int i = 0; i < structures_in_batch; i++) {
      if (i % 8 == 0) c.new_key(rng);
      structure(c, ct, c.N);
      tally_pairs(spaces, ct.data(), c.N, bits, tally);
    }
    const double pairs = pairs_in_structure * structures_in_batch;
    for (int s = 0; s < 67; s++) {
      sum[s] += tally[(size_t)s] / pairs;
      squares[s] += tally[(size_t)s] / pairs * (tally[(size_t)s] / pairs);
    }
    r.pairs += pairs;
  }
  for (int s = 0; s < 67; s++) {
    r.share[s] = sum[s] / BATCHES;
    const double var = (squares[s] - sum[s] * sum[s] / BATCHES) / (BATCHES - 1);
    r.error[s] = std::sqrt(std::max(var, 0.0) / BATCHES);
  }
  return r;
}

// The shares that the chain gives for independent permutations, and those of a random permutation.
void predict(const Chain &c, int layers, double p[67], double q[67])
{
  const Dist d = c.run(1, layers), r = c.random();
  for (int s = 0; s < spaces.count; s++) {
    const int A = spaces.differing(s);
    Big num, den;
    spaces.share_given_words(s, c.word_bits, num, den);
    const double share = std::exp2(log2_ratio(num, den));
    p[s] = A ? probability(d, A) * share : 0;
    q[s] = A ? probability(r, A) * share : 0;
  }
}

// log2 of the pairs at which the chain differs from a random permutation by one standard deviation, in whole numbers.
double chain_pairs(const Chain &c, int layers)
{
  const Dist d = c.run(1, layers), r = c.random();
  double sum = -HUGE_VAL;
  for (int B = 1; B < 16; B++) {
    const Big diff = d.num[B] * r.den - r.num[B] * d.den;
    if (diff.zero()) continue;
    const double lp = d.num[B].zero() ? -HUGE_VAL : log2_ratio(d.num[B], d.den), lq = log2_ratio(r.num[B], r.den);
    const double term = 2 * (diff.log2() - d.den.log2() - r.den.log2()) - std::max(lp, lq);
    sum = sum == -HUGE_VAL ? term : std::max(sum, term) + std::log2(1 + std::exp2(-std::fabs(sum - term)));
  }
  return -sum;
}

struct Result { double pairs, limit, worst; int worst_space; };   // log2 of the pairs needed, of what the count can show; largest deviation from p

Result compare(const Counted &n, const double p[67], const double q[67])
{
  double info = 0, noise = 0;
  Result r = { 0, 0, 0, 0 };
  for (int s = 0; s < spaces.count; s++) {
    if (q[s] <= 0) continue;
    const double m = std::max(n.share[s], q[s]);
    info += ((n.share[s] - q[s]) * (n.share[s] - q[s]) - n.error[s] * n.error[s]) / m;
    noise += n.error[s] * n.error[s] / m;
    if (p[s] * n.pairs >= 100 && n.error[s] > 0) {
      const double z = (n.share[s] - p[s]) / n.error[s];
      if (std::fabs(z) > std::fabs(r.worst)) { r.worst = z; r.worst_space = s; }
    }
  }
  r.limit = -std::log2(4 * noise);
  r.pairs = info > 4 * noise ? -std::log2(info) : HUGE_VAL;
  return r;
}

const char *describe(int space, char *buf)
{
  // A basis of the space, lightest relations first: "0" is "word 0 is equal", "1+2" is "words 1 and 2 have the same difference".
  char *o = buf;
  uint16_t have = 1;
  for (int weight = 1; weight <= 4; weight++)
    for (int c = 1; c < 16; c++) {
      if (popcount4(c) != weight || !(spaces.members[space] >> c & 1) || (have >> c & 1)) continue;
      uint16_t more = have;
      for (int x = 0; x < 16; x++)
        if (have >> x & 1) more = (uint16_t)(more | 1u << (x ^ c));
      have = more;
      if (o != buf) *o++ = ' ';
      bool plus = false;
      for (int w = 0; w < 4; w++)
        if (c >> w & 1) { if (plus) *o++ = '+'; *o++ = (char)('0' + w); plus = true; }
    }
  if (o == buf) *o++ = '-';
  *o = 0;
  return buf;
}

void print_pairs(const Result &r)
{
  if (r.pairs == HUGE_VAL) printf("more than 2^%4.1f", r.limit);
  else printf("          2^%4.1f", r.pairs);
}

void counts(Kind k, int bits, int structures_in_batch, int max_layers)
{
  const Chain chain(k, bits);
  char a[32], b[32];
  printf("\n%s, words of %d bits, %d structures of %u texts for every line: pairs needed, as log2\n", name(k), bits,
         BATCHES * structures_in_batch, 1u << bits);
  printf("layers   chain   independent permutations: counted, worst share   one permutation for a layer: counted, worst share against the chain\n");
  for (int L = 3; L <= max_layers; L++) {
    double p[67], q[67];
    predict(chain, L, p, q);
    const double predicted = chain_pairs(chain, L);
    const Counted own = count(k, bits, L, false, structures_in_batch), one = count(k, bits, L, true, structures_in_batch);
    const Result ro = compare(own, p, q), rs = compare(one, p, q);
    printf("  %2d    %5.1f      ", L, predicted);
    print_pairs(ro);
    printf(", %+5.1f s.e. (%-9s)         ", ro.worst, describe(ro.worst_space, a));
    print_pairs(rs);
    printf(", %+8.1f s.e. (%s)\n", rs.worst, describe(rs.worst_space, b));

    check(std::fabs(ro.worst) < 6, "independent permutations: a counted share is not the one of the chain");
    const bool resolved = predicted < ro.limit - 2;
    if (resolved) check(ro.pairs != HUGE_VAL && std::fabs(ro.pairs - predicted) < 0.5, "independent permutations: the pairs needed are not those of the chain");
    if (k != XORMIX && resolved)
      check(rs.pairs != HUGE_VAL && std::fabs(rs.pairs - predicted) < (bits == 4 ? 1.0 : 0.25),
            "one permutation for a layer: swap or quarter shuffle does not need the pairs of the chain");
    if (k == XORMIX && (bits == 4 ? L <= 7 : bits == 8 ? L <= 4 : L == 3))
      check(rs.pairs != HUGE_VAL && rs.pairs < predicted - 3, "one permutation for a layer: the XOR word mix does not need far fewer pairs than the chain says");
  }
}

// ---- A decision on single instances ----

// The count of pairs whose ciphertexts differ exactly in the words of `set`, for the core or for random
// distinct blocks. The pairs come from parts of structures, a quarter of a structure each: the pairs of one
// structure that show an event come in groups (all the texts that share a piece behind the first layer),
// and with a small part of every structure the groups fall apart, as they do at full size with the data of
// mix_chain.cpp, which is a small part of a structure for most numbers of layers.
double event_count(const Core *c, int bits, int set, double pairs_wanted)
{
  const uint32_t N = 1u << bits, texts = N / 4;
  std::vector<uint16_t> ct;
  std::vector<double> tally(67);
  for (double left = pairs_wanted; left > 0; left -= (double)texts * (texts - 1) / 2) {
    if (c) structure(*c, ct, texts);
    else {
      // A random permutation of the block gives random blocks that differ from each other.
      std::vector<uint64_t> blocks(texts);
      for (;;) {
        for (uint32_t i = 0; i < texts; i++) blocks[i] = rng() & ((1ull << (4 * bits)) - 1);
        std::vector<uint64_t> sorted = blocks;
        std::sort(sorted.begin(), sorted.end());
        if (std::adjacent_find(sorted.begin(), sorted.end()) == sorted.end()) break;
      }
      ct.resize((size_t)texts * 4);
      for (uint32_t i = 0; i < texts; i++)
        for (int w = 0; w < 4; w++) ct[(size_t)i * 4 + w] = (uint16_t)(blocks[i] >> (w * bits) & (N - 1));
    }
    tally_pairs(spaces, ct.data(), texts, bits, tally);
  }
  double n = 0;
  for (int s = 0; s < spaces.count; s++)
    if (spaces.differing(s) == set) n += tally[(size_t)s];
  return n;
}

void decide(Kind k, int bits, int layers)
{
  const Chain chain(k, bits);
  const Dist d = chain.run(1, layers), r = chain.random();
  // The set of differing words that says most.
  int set = 0;
  double best = 0, p = 0, q = 0;
  for (int B = 1; B < 16; B++) {
    const double pb = probability(d, B), qb = probability(r, B);
    const double term = (pb - qb) * (pb - qb) / std::max(pb, qb);
    if (term > best) { best = term; set = B; p = pb; q = qb; }
  }
  char a[8];
  int n = 0;
  for (int w = 0; w < 4; w++)
    if (set >> w & 1) a[n++] = (char)('0' + w);
  a[n] = 0;
  const int trials = 100;
  const uint32_t part = (1u << bits) / 4;
  printf("  %-15s %2d layers, words of %2d bits, ciphertexts that differ exactly in the words %-3s (figure for this event: 2^%.1f pairs):",
         name(k), layers, bits, a, -std::log2(best));
  Core c(k, bits, layers, true);
  for (int times = 4; times <= 64; times *= 4) {
    // Whole parts of structures: the pairs counted are a multiple of the pairs of one part.
    const double in_part = (double)part * (part - 1) / 2, pairs = std::ceil(times / best / in_part) * in_part;
    const double threshold = pairs * (p + q) / 2;
    int wrong_core = 0, wrong_random = 0;
    for (int t = 0; t < trials; t++) {
      c.new_key(rng);
      wrong_core += (event_count(&c, bits, set, pairs) > threshold) != (p > q);
      wrong_random += (event_count(0, bits, set, pairs) > threshold) == (p > q);
    }
    printf("%s 2^%.1f pairs %d and %d", times == 4 ? "" : ";", std::log2(pairs), wrong_core, wrong_random);
    if (times == 64) check(wrong_core + wrong_random <= trials / 10, "the decision between the core and a random permutation fails too often with 64 times the pairs");
  }
  printf("\n");
}

}  // namespace

int main()
{
  printf("Design study for format 5.3.0: the shares of the chain, counted in scaled models with random permutations.\n"
         "A share is named by the relations that hold between the word differences of two ciphertexts: 0 = word 0 is equal,\n"
         "1+2 = the words 1 and 2 have the same difference, - = no relation.\n");
  for (int k = 0; k < KINDS; k++) {
    counts((Kind)k, 4, 2048, 10);
    counts((Kind)k, 8, 256, 10);
    counts((Kind)k, 12, 4, 6);
  }

  printf("\nA decision on single instances, one permutation for a layer, from the count of the event that the chain names, with about\n"
         "4, 16 and 64 times the pairs of the figure for that event. Wrong decisions of 100 instances of the core and of 100 random\n"
         "permutations:\n");
  decide(SWAP, 8, 5);
  decide(SWAP, 8, 6);
  decide(SWAP, 8, 7);
  decide(QUARTER, 8, 4);
  decide(SWAP, 12, 5);
  decide(QUARTER, 12, 4);

  if (!failures) printf("\nok: the counts are those of the chain where the chain applies; with one permutation for a layer the XOR word mix needs fewer pairs\n");
  return failures ? 1 : 0;
}
