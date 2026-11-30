// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// Design study for format 5.3.0, part 3: the XOR word mix when the four words of a layer share one
// permutation. In the cipher one AES key serves a layer, so word w passes x -> E(x ^ W[w]) with the
// same E for the four words. The chain of mix_chain.cpp takes the four words for independent
// permutations; mix_model.cpp counts that this is good enough for the nibble swap and the quarter
// shuffle and not for the XOR word mix, which XORs whole words and so brings equal values of E in
// different words together. This program has the exact chain for that case. It follows difference
// values, not only which words differ.
//
// The state. For two texts, the four word differences d0 .. d3 at the input of a layer. What matters of
// them is which XORs of them are zero: a relation is a set of words whose differences XOR to zero, and
// the relations of a pair form one of the 67 subspaces of GF(2)^4 (mix_study.h). "Word 0 is equal" is
// the relation {0}, "the words 1 and 2 have the same difference" is {1, 2}.
//
// One layer. The whitening words are uniform, so the eight inputs of E (four words, two texts) are
// u_w and u_w ^ d_w with uniform u_w. Some of these eight points can coincide: two words of one text
// meet the same input of E, or word 1 of the first text meets the input of word 2 of the second. How
// often each pattern of coincidences occurs depends only on the relations of the differences, and is
// counted here over all positions of the words relative to each other. E then gives the points that
// differ random values that differ, and the relations of the four output differences follow by
// inclusion and exclusion over the ways in which those values can be equal or XOR to zero. The XOR word
// mix then takes relations to relations. All of it is a matter of counting and is done in whole
// numbers, as polynomials in the number N of values of a word.
//
// What the attacker sees and chooses. He sees the relations of the four ciphertext word differences,
// behind the last layer. He chooses the relations at the input: texts that differ in one word, or in two
// words by the same difference, and so on; a structure for a choice with r independent differences has
// N^r texts. The data figure is that of mix_chain.cpp: the pairs T with T times the sum of
// (p - q)^2 / max(p, q) over the 67 spaces equal to 1, and the texts that give so many pairs.
//
// What it finds for words of 128 bits. The data grows by about 2^251 texts for every layer, where the
// chain for independent permutations has 2^256: 2^64 texts for 3 layers, 2^247 for 4, 2^496 for 5, and
// more than the 2^512 texts that exist from 6 layers on. With 3 layers a ciphertext word is equal three
// times as often as for a random permutation: once by chance; once because word 1 behind the second
// layer is E(x ^ a) ^ E(x ^ b) for the value x of the one word that varies, which is the same for x and
// x ^ a ^ b; and once because a = b in one structure of N. A guess of the first layer (256 bits) is
// confirmed by that second kind of pair, since all such pairs of a structure have the same difference
// behind the first layer. From 4 layers on no event of that kind is left: the pairs that show an event
// are not marked by anything that the first layer alone decides.
//
// Checks, exit code 1 when one fails:
//   - the transition probabilities out of every state add up to 1;
//   - a random permutation of the block is a fixed point: two random blocks that differ go to two random
//     blocks that differ through any layer, so the shares of the 67 spaces must come out unchanged;
//   - the scaled model with words of 4 and 8 bits and one random permutation for a layer (mix_study.h)
//     gives the shares of this chain, for 3 to 6 layers;
//   - the figures for 128 bits are the ones written down in main().
//
// Not part of the program or of the default tests: -DSILLYDES_ANALYSIS_TOOLS=ON, target check_design.

#include <cstdio>
#include <cstring>
#include <map>

#include "mix_study.h"

namespace {

using namespace mix;

const Spaces spaces;
int failures = 0;
int FULL = 0;   // the space of all relations: two equal texts

void check(bool ok, const char *what)
{
  if (!ok) { failures++; fprintf(stderr, "FAIL: %s\n", what); }
}

int rank_of(const uint32_t *v, int n)   // n <= 4
{
  uint32_t b[4];
  int r = 0;
  for (int i = 0; i < n; i++) {
    uint32_t x = v[i];
    for (int j = 0; j < r; j++)
      if (x & (b[j] & (0u - b[j]))) x ^= b[j];   // b[j] is the only one so far that has its lowest bit
    if (x) b[r++] = x;
  }
  return r;
}

// sum += a * b, for numbers that are not negative.
void add_product(Big &sum, const Big &a, const Big &b)
{
  if (a.zero() || b.zero()) return;
  sum.m.resize(std::max(sum.m.size(), a.m.size() + b.m.size()) + 1, 0);   // one limb more than either: room for the last carry
  for (size_t i = 0; i < a.m.size(); i++) {
    uint64_t c = 0;
    size_t k = i;
    for (size_t j = 0; j < b.m.size(); j++, k++) {
      c += (uint64_t)a.m[i] * b.m[j] + sum.m[k];
      sum.m[k] = (uint32_t)c;
      c >>= 32;
    }
    for (; c; k++) {
      c += sum.m[k];
      sum.m[k] = (uint32_t)c;
      c >>= 32;
    }
  }
  while (!sum.m.empty() && sum.m.back() == 0) sum.m.pop_back();
}

// A basis of a space, and its dimension.
int basis_of(int space, int basis[4])
{
  uint16_t have = 1;
  int n = 0;
  for (int c = 1; c < 16; c++) {
    if (!(spaces.members[space] >> c & 1) || (have >> c & 1)) continue;
    uint16_t more = have;
    for (int x = 0; x < 16; x++)
      if (have >> x & 1) more = (uint16_t)(more | 1u << (x ^ c));
    have = more;
    basis[n++] = c;
  }
  return n;
}

// ---- Set partitions, for the ways in which values can be equal ----

struct Partition { int block[8], blocks; long long mobius; };
std::vector<Partition> partitions[9];   // of 1 .. 8 things

void make_partitions()
{
  static const long long factorial[8] = { 1, 1, 2, 6, 24, 120, 720, 5040 };
  for (int m = 1; m <= 8; m++) {
    int a[8] = { 0 };
    for (;;) {
      Partition p;
      int size[8] = { 0 };
      p.blocks = 0;
      for (int i = 0; i < m; i++) {
        p.block[i] = a[i];
        size[a[i]]++;
        p.blocks = std::max(p.blocks, a[i] + 1);
      }
      p.mobius = 1;
      for (int b = 0; b < p.blocks; b++) p.mobius *= (size[b] % 2 ? 1 : -1) * factorial[size[b] - 1];
      partitions[m].push_back(p);
      int i = m - 1;
      for (; i > 0; i--) {
        int most = 0;
        for (int j = 0; j < i; j++) most = std::max(most, a[j]);
        if (a[i] <= most) break;
      }
      if (i == 0) break;
      a[i]++;
      for (int j = i + 1; j < m; j++) a[j] = 0;
    }
  }
}

// ---- Polynomials in N with whole coefficients ----

struct Poly {
  long long c[12];
  Poly() { memset(c, 0, sizeof c); }
  Big at(int word_bits) const
  {
    Big r;
    for (int k = 0; k < 12; k++)
      if (c[k]) r = r + Big(c[k]) * Big::pow2(word_bits * k);
    return r;
  }
};

// ---- The outputs of one layer, for a pattern of coincidences between its eight inputs ----
//
// The eight points are (word, text); cls[2 * w + t] is the number of the value that the point has, 0 .. m - 1.
// exact[S] is the number of ways to give the m values of E, all different, such that the relations of the
// four output differences are exactly those of the space S; a polynomial in N. The ways number N (N - 1) .. (N - m + 1).
struct Outputs { int m; Poly exact[67]; };

Outputs outputs_for(const int cls[8], int m)
{
  // The XOR of the output differences of the words of c is the XOR of the values that an odd number of its points have.
  uint32_t odd[16];
  for (int c = 0; c < 16; c++) {
    odd[c] = 0;
    for (int w = 0; w < 4; w++)
      if (c >> w & 1) odd[c] ^= 1u << cls[2 * w] ^ 1u << cls[2 * w + 1];
  }
  // at_least[S]: the ways in which every relation of S holds. Inclusion and exclusion over the values that are allowed to be equal.
  Poly at_least[67];
  for (int S = 0; S < spaces.count; S++) {
    int basis[4];
    const int n = basis_of(S, basis);
    for (size_t i = 0; i < partitions[m].size(); i++) {
      const Partition &p = partitions[m][i];
      uint32_t merged[4];
      for (int j = 0; j < n; j++) {
        merged[j] = 0;
        for (int v = 0; v < m; v++)
          if (odd[basis[j]] >> v & 1) merged[j] ^= 1u << p.block[v];
      }
      at_least[S].c[p.blocks - rank_of(merged, n)] += p.mobius;
    }
  }
  // Exactly S: Moebius inversion over the spaces that contain S.
  static const long long mobius[5] = { 1, -1, 2, -8, 64 };
  Outputs r;
  r.m = m;
  for (int S = 0; S < spaces.count; S++)
    for (int T = 0; T < spaces.count; T++) {
      if (spaces.members[S] & ~spaces.members[T]) continue;
      for (int k = 0; k < 12; k++) r.exact[S].c[k] += mobius[spaces.dim[T] - spaces.dim[S]] * at_least[T].c[k];
    }
  return r;
}

// ---- The inputs of one layer, for the relations R of the differences ----
//
// The differences span a space of 2^r values, r = 4 - dim R. Two words can meet in a point only when
// their positions differ by a value of that space. The words fall in classes of such positions; a class
// that is not the first has N - k 2^r places for its first word when k classes stand already, and every
// other word of a class has one of the 2^r places relative to the first word of its class. The result is
// the number of positions, a polynomial in N, for every pattern of coincidences; of N^3 positions in all.
typedef std::map<uint32_t, Poly> Patterns;   // from the pattern (the value number of each of the eight points) to its positions

Patterns patterns_for(int R)
{
  const int r = 4 - spaces.dim[R];
  // The differences as vectors of r bits: a linear map from GF(2)^4 onto GF(2)^r that is zero exactly on R.
  int D[16], complement[4], n = 0;
  uint16_t have = spaces.members[R];
  for (int c = 1; c < 16 && n < r; c++) {
    if (have >> c & 1) continue;
    uint16_t more = have;
    for (int x = 0; x < 16; x++)
      if (have >> x & 1) more = (uint16_t)(more | 1u << (x ^ c));
    have = more;
    complement[n++] = c;
  }
  for (int a = 0; a < (1 << r); a++) {
    int v = 0;
    for (int i = 0; i < r; i++)
      if (a >> i & 1) v ^= complement[i];
    for (int x = 0; x < 16; x++)
      if (spaces.members[R] >> x & 1) D[v ^ x] = a;
  }
  Patterns result;
  const std::vector<Partition> &classes = partitions[4];
  for (size_t t = 0; t < classes.size(); t++) {
    const Partition &p = classes[t];
    // (N - 2^r) (N - 2 2^r) .. for the classes after the first.
    Poly places;
    places.c[0] = 1;
    for (int k = 1; k < p.blocks; k++) {
      Poly next;
      for (int i = 0; i < 4; i++) {
        next.c[i + 1] += places.c[i];
        next.c[i] -= places.c[i] * k * (1 << r);
      }
      places = next;
    }
    int first[4], others[4], no = 0;
    for (int b = 0; b < p.blocks; b++) first[b] = -1;
    for (int w = 0; w < 4; w++) {
      if (first[p.block[w]] < 0) first[p.block[w]] = w;
      else others[no++] = w;
    }
    for (int combo = 0; combo < 1 << (r * no); combo++) {
      int offset[4] = { 0, 0, 0, 0 };
      for (int i = 0; i < no; i++) offset[others[i]] = combo >> (r * i) & ((1 << r) - 1);
      // Number the values of the eight points in the order in which they appear.
      int seen[8], m = 0;
      uint32_t key = 0;
      for (int i = 0; i < 8; i++) {
        const int w = i / 2, value = p.block[w] << 4 | (offset[w] ^ (i & 1 ? D[1 << w] : 0));
        int j = 0;
        while (j < m && seen[j] != value) j++;
        if (j == m) seen[m++] = value;
        key |= (uint32_t)j << (3 * i);
      }
      Poly &sum = result[key];
      for (int i = 0; i < 4; i++) sum.c[i] += places.c[i];
    }
  }
  return result;
}

// ---- The chain ----

struct SharedChain {
  int word_bits;
  Big N, den;                 // one layer: its probabilities are step[R][S] / den, den = N^3 N (N - 1) .. (N - 7)
  std::vector<Big> step;      // [R][S]
  int mixed[67];              // the space of the relations after the XOR word mix
  std::vector<Big> random_num;
  Big random_den;

  explicit SharedChain(int bits) : word_bits(bits), N(Big::pow2(bits)), step(67 * 67), random_num(67)
  {
    // The mix is its own transpose and inverse: the relation c holds behind it when the relation mix(c) holds in front of it.
    for (int S = 0; S < spaces.count; S++) {
      uint16_t m = 0;
      for (int c = 0; c < 16; c++) {
        const int parity = popcount4(c) & 1, image = parity ? c ^ 15 : c;
        if (spaces.members[S] >> image & 1) m = (uint16_t)(m | 1u << c);
      }
      mixed[S] = spaces.index[m];
    }
    Big falling[9];   // falling[m] = (N - m) .. (N - 7)
    falling[8] = Big(1);
    for (int m = 7; m >= 0; m--) falling[m] = falling[m + 1] * (N - Big(m));
    den = N.pow(3) * falling[0];

    static std::map<uint32_t, Outputs> cache;         // the polynomials are the same for every word size
    std::map<uint32_t, std::vector<Big> > ways;       // their values for this word size
    for (int R = 0; R < spaces.count; R++) {
      if (R == FULL) continue;
      const Patterns patterns = patterns_for(R);
      for (Patterns::const_iterator it = patterns.begin(); it != patterns.end(); ++it) {
        std::map<uint32_t, Outputs>::iterator o = cache.find(it->first);
        if (o == cache.end()) {
          int cls[8], m = 0;
          for (int i = 0; i < 8; i++) { cls[i] = (int)(it->first >> (3 * i) & 7); m = std::max(m, cls[i] + 1); }
          o = cache.insert(std::make_pair(it->first, outputs_for(cls, m))).first;
        }
        std::vector<Big> &w = ways[it->first];
        if (w.empty()) {
          w.resize(67);
          for (int S = 0; S < spaces.count; S++) w[(size_t)S] = o->second.exact[S].at(bits);
        }
        const Big positions = it->second.at(bits) * falling[o->second.m];
        if (positions.zero()) continue;
        for (int S = 0; S < spaces.count; S++) add_product(step[(size_t)(R * 67 + S)], positions, w[(size_t)S]);
      }
    }
    for (int S = 0; S < spaces.count; S++) {
      random_num[(size_t)S] = S == FULL ? Big(0) : Big(1);
      for (int i = 0; i < 4 - spaces.dim[S]; i++) random_num[(size_t)S] = random_num[(size_t)S] * (N - Big::pow2(i));
    }
    random_den = N.pow(4) - Big(1);
  }

  void layer(std::vector<Big> &v) const
  {
    std::vector<Big> n(67);
    for (int R = 0; R < spaces.count; R++) {
      if (v[(size_t)R].zero()) continue;
      for (int S = 0; S < spaces.count; S++) add_product(n[(size_t)S], v[(size_t)R], step[(size_t)(R * 67 + S)]);
    }
    v.swap(n);
  }
  void mixing(std::vector<Big> &v) const
  {
    std::vector<Big> n(67);
    for (int S = 0; S < spaces.count; S++) n[(size_t)mixed[S]].m.swap(v[(size_t)S].m);
    v.swap(n);
  }
  // The relations of the ciphertext differences behind `layers` layers, for the relations R at the input:
  // numerators over den^layers.
  std::vector<Big> run(int R, int layers) const
  {
    std::vector<Big> v(67);
    v[(size_t)R] = Big(1);
    for (int l = 0; l < layers; l++) {
      layer(v);
      if (l + 1 < layers) mixing(v);
    }
    return v;
  }
};

const char *describe(int space, char *buf)
{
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

// ---- The data that tells the core from a random permutation ----

struct Data { double texts, pairs, p, q; int start, event; };

// v: the relations of the ciphertext differences behind `layers` layers as numerators over den, for the relations R at the input.
Data data_for(const SharedChain &c, int R, const std::vector<Big> &v, const Big &den)
{
  const double log_den = den.log2(), log_rden = c.random_den.log2();
  double sum = -HUGE_VAL, best = -HUGE_VAL;
  Data d = { HUGE_VAL, HUGE_VAL, 0, 0, R, 0 };
  for (int S = 0; S < spaces.count; S++) {
    if (S == FULL) continue;
    const Big diff = v[(size_t)S] * c.random_den - c.random_num[(size_t)S] * den;
    if (diff.zero()) continue;
    const double lp = v[(size_t)S].zero() ? -HUGE_VAL : v[(size_t)S].log2() - log_den, lq = c.random_num[(size_t)S].log2() - log_rden;
    const double term = 2 * (diff.log2() - log_den - log_rden) - std::max(lp, lq);
    sum = sum == -HUGE_VAL ? term : std::max(sum, term) + std::log2(1 + std::exp2(-std::fabs(sum - term)));
    if (term > best) { best = term; d.event = S; d.p = lp; d.q = lq; }
  }
  if (sum == -HUGE_VAL) return d;
  const double size = (double)(4 - spaces.dim[R]) * c.word_bits;
  d.pairs = -sum;
  d.texts = (d.pairs + 1) / 2 <= size ? (d.pairs + 1) / 2 : d.pairs + 1 - size;
  return d;
}

// Key recovery through the last layer: a guess of 512 bits (the AES key of the last layer and three whitening
// words) rebuilds one word of the output of the layer before. v holds the relations behind that layer. log2 of the
// texts at which the count of pairs with an equal rebuilt word tells the right guess from 2^512 wrong ones.
double rebuilt_word(const SharedChain &c, int R, const std::vector<Big> &v, const Big &den)
{
  double least = HUGE_VAL;
  for (int w = 0; w < 4; w++) {
    Big p, q;
    for (int S = 0; S < spaces.count; S++)
      if (spaces.members[S] >> (1 << w) & 1) { p = p + v[(size_t)S]; q = q + c.random_num[(size_t)S]; }
    const Big diff = p * c.random_den - q * den;
    if (diff.zero()) continue;
    const double lp = p.zero() ? -HUGE_VAL : p.log2() - den.log2(), lq = q.log2() - c.random_den.log2();
    const double pairs = std::log2(2 * 512 * 0.6931471805599453) - 2 * (diff.log2() - den.log2() - c.random_den.log2()) + std::max(lp, lq);
    const double size = (double)(4 - spaces.dim[R]) * c.word_bits;
    least = std::min(least, (pairs + 1) / 2 <= size ? (pairs + 1) / 2 : pairs + 1 - size);
  }
  return least;
}

// One space from every class of spaces that a permutation of the four words takes to each other: the
// layers and the mix treat the four words alike, so the figures of a class are equal.
std::vector<int> one_of_each_class()
{
  std::vector<int> r;
  std::vector<bool> done(67, false);
  for (int i = -1; i < spaces.count; i++) {
    const int S = i < 0 ? spaces.index[0x5555] : i;   // texts that differ in word 0 only stand for their class
    if (S == FULL || done[(size_t)S]) continue;
    r.push_back(S);
    int perm[4] = { 0, 1, 2, 3 };
    do {
      uint16_t m = 0;
      for (int c = 0; c < 16; c++) {
        if (!(spaces.members[S] >> c & 1)) continue;
        int image = 0;
        for (int w = 0; w < 4; w++)
          if (c >> w & 1) image |= 1 << perm[w];
        m = (uint16_t)(m | 1u << image);
      }
      done[(size_t)spaces.index[m]] = true;
    } while (std::next_permutation(perm, perm + 4));
  }
  return r;
}

// ---- The chain against a count ----

void count_check(const SharedChain &chain, int layers, int batches, int structures_in_batch, std::mt19937_64 &rng)
{
  const int bits = chain.word_bits;
  const int one_word = spaces.index[0x5555];   // the words 1, 2 and 3 are equal: every relation without word 0
  const std::vector<Big> v = chain.run(one_word, layers);
  const Big den = chain.den.pow(layers);
  Core c(XORMIX, bits, layers, true);
  std::vector<uint16_t> ct((size_t)c.N * 4);
  std::vector<double> tally(67), sum(67), squares(67);
  const double pairs = (double)c.N * (c.N - 1) / 2 * structures_in_batch;
  for (int b = 0; b < batches; b++) {
    std::fill(tally.begin(), tally.end(), 0.0);
    for (int i = 0; i < structures_in_batch; i++) {
      if (i % 8 == 0) c.new_key(rng);
      uint16_t base[4];
      for (int w = 0; w < 4; w++) base[w] = (uint16_t)(rng() % c.N);
      for (uint32_t x = 0; x < c.N; x++) {
        uint16_t s[4] = { (uint16_t)x, base[1], base[2], base[3] };
        c.encrypt(s);
        memcpy(&ct[(size_t)x * 4], s, sizeof s);
      }
      tally_pairs(spaces, ct.data(), c.N, bits, tally);
    }
    for (int S = 0; S < 67; S++) {
      sum[(size_t)S] += tally[(size_t)S] / pairs;
      squares[(size_t)S] += tally[(size_t)S] / pairs * (tally[(size_t)S] / pairs);
    }
  }
  double worst = 0, most = 0, most_counted = 0, most_random = 0;
  int worst_space = 0, most_space = 0, compared = 0;
  for (int S = 0; S < spaces.count; S++) {
    if (S == FULL) continue;
    const double p = v[(size_t)S].zero() ? 0 : std::exp2(v[(size_t)S].log2() - den.log2());
    const double q = std::exp2(chain.random_num[(size_t)S].log2() - chain.random_den.log2());
    const double mean = sum[(size_t)S] / batches;
    const double error = std::sqrt(std::max((squares[(size_t)S] - sum[(size_t)S] * sum[(size_t)S] / batches) / (batches - 1), 0.0) / batches);
    if (p * pairs * batches < 100 || error <= 0) continue;
    compared++;
    const double z = (mean - p) / error;
    if (std::fabs(z) > std::fabs(worst)) { worst = z; worst_space = S; }
    if (std::fabs(p / q - 1) > std::fabs(most - 1) || most == 0) { most = p / q; most_counted = mean / q; most_random = q; most_space = S; }
  }
  char a[32], b2[32];
  printf("  words of %d bits, %d layers, 2^%.1f pairs: %d shares compared, the worst is %+.1f standard errors off (%s); the share that is\n"
         "      furthest from a random permutation, %s: %.4f times the random share by the chain, %.4f times counted (random share 2^%.1f)\n",
         bits, layers, std::log2(pairs * batches), compared, worst, describe(worst_space, a), describe(most_space, b2), most, most_counted,
         std::log2(most_random));
  check(std::fabs(worst) < 6 && compared >= 10, "the counted shares are not those of the chain");
}

}  // namespace

int main()
{
  make_partitions();
  FULL = spaces.index[0xFFFF];
  char a[32], b[32];

  printf("Design study for format 5.3.0: the XOR word mix when the four words of a layer share one permutation.\n"
         "Relations between the word differences of two texts: 0 = word 0 is equal, 1+2 = the words 1 and 2 have the same\n"
         "difference, 0+1+2 = the differences of the words 0, 1 and 2 XOR to zero, - = no relation.\n");

  const SharedChain small(4), medium(8), c(128);
  const SharedChain *chains[3] = { &small, &medium, &c };
  for (int i = 0; i < 3; i++) {
    const SharedChain &t = *chains[i];
    bool adds_up = true, fixed = true;
    std::vector<Big> r = t.random_num;
    t.layer(r);
    for (int R = 0; R < spaces.count; R++) {
      if (R == FULL) continue;
      Big sum;
      for (int S = 0; S < spaces.count; S++) sum = sum + t.step[(size_t)(R * 67 + S)];
      adds_up = adds_up && sum == t.den && t.step[(size_t)(R * 67 + FULL)].zero();
      fixed = fixed && r[(size_t)R] == t.random_num[(size_t)R] * t.den;
    }
    check(adds_up, "the probabilities out of a state do not add up to 1");
    check(fixed, "a layer changes the shares of a random permutation");
    std::vector<Big> m = t.random_num;
    t.mixing(m);
    bool mix_fixed = true;
    for (int R = 0; R < spaces.count; R++) mix_fixed = mix_fixed && m[(size_t)R] == t.random_num[(size_t)R];
    check(mix_fixed, "the mix changes the shares of a random permutation");
  }

  printf("\nThe chain against counts in the scaled model, structures of one word:\n");
  std::mt19937_64 rng(20261201);
  count_check(small, 3, 32, 1024, rng);
  count_check(small, 4, 32, 1024, rng);
  count_check(small, 5, 32, 1024, rng);
  count_check(small, 6, 32, 2048, rng);
  count_check(medium, 3, 32, 128, rng);
  count_check(medium, 4, 32, 128, rng);
  count_check(medium, 5, 32, 256, rng);

  // Every choice of input relations, layer by layer.
  const std::vector<int> starts = one_of_each_class();
  const int one_word = spaces.index[0x5555];
  Data best[11][5], one[11];
  double last[12];
  for (int L = 0; L <= 10; L++) {
    last[L + 1] = HUGE_VAL;
    for (int r = 0; r <= 4; r++) best[L][r].texts = HUGE_VAL;
  }
  for (size_t i = 0; i < starts.size(); i++) {
    std::vector<Big> v(67);
    v[(size_t)starts[i]] = Big(1);
    Big den(1);
    const int r = 4 - spaces.dim[starts[i]];
    for (int L = 1; L <= 10; L++) {
      if (L > 1) c.mixing(v);
      c.layer(v);
      den = den * c.den;
      const Data d = data_for(c, starts[i], v, den);
      if (d.texts < best[L][r].texts) best[L][r] = d;
      if (starts[i] == one_word) one[L] = d;
      last[L + 1] = std::min(last[L + 1], rebuilt_word(c, starts[i], v, den));
    }
  }

  printf("\nWords of 128 bits. Chosen texts of one instance that tell the core from a random permutation, as log2, for\n"
         "structures of N, N^2, N^3 and N^4 texts (N = 2^128): the least over the relations that the attacker can give the\n"
         "input differences of his pairs. Figures in brackets are more than the 2^512 texts that exist. Then the input\n"
         "relations and the ciphertext relations that say most for the structures of N texts.\n");
  printf("layers       N        N^2        N^3        N^4    input relations, ciphertext relations: core against random permutation\n");
  for (int L = 2; L <= 10; L++) {
    printf("  %2d  ", L);
    for (int r = 1; r <= 4; r++) {
      if (best[L][r].texts > 512) printf("  (%6.1f) ", best[L][r].texts);
      else printf("   %6.1f  ", best[L][r].texts);
    }
    printf("   %s; %s: 2^%.2f against 2^%.2f\n", describe(best[L][1].start, a), describe(best[L][1].event, b), best[L][1].p, best[L][1].q);
  }

  printf("\nThe same for texts that differ in one word only (word 0), the structures of mix_chain.cpp:\n");
  for (int L = 2; L <= 10; L++)
    printf("  %2d layers: 2^%.1f texts%s; ciphertext relations %s: 2^%.2f against 2^%.2f\n", L, one[L].texts, one[L].texts > 512 ? " (more than exist)" : "",
           describe(one[L].event, b), one[L].p, one[L].q);

  printf("\nKey recovery through the last layer, a guess of 512 bits: log2 of the chosen texts at which the count of pairs with\n"
         "an equal rebuilt word of the layer before tells the right guess from the wrong ones.\n ");
  for (int L = 3; L <= 10; L++) printf(" %d layers: %.1f%s", L, last[L], L < 10 ? ";" : "\n");

  // The figures as this program gives them: texts that differ in one word, and the least over all choices.
  static const double expect_one[11] = { 0, 0, 0.0, 63.5, 246.6, 497.3, 748.7, 1000.0, 1251.1, 1502.4, 1753.5 };
  static const double expect_least[11] = { 0, 0, 0.0, 63.5, 246.6, 496.4, 748.6, 999.2, 1250.9, 1501.8, 1753.2 };
  bool as_written = true;
  for (int L = 2; L <= 10; L++) {
    double least = HUGE_VAL;
    for (int r = 1; r <= 4; r++) least = std::min(least, best[L][r].texts);
    as_written = as_written && std::fabs(one[L].texts - expect_one[L]) < 0.06 && std::fabs(least - expect_least[L]) < 0.06;
  }
  check(as_written, "the data figures for 128 bits are not the ones written down");

  if (!failures) printf("\nok: the chain keeps a random permutation fixed, and the scaled model counts its shares\n");
  return failures ? 1 : 0;
}
