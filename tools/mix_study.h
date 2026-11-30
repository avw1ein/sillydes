// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// Shared by the tools of the design study for format 5.3.0 (mix_chain.cpp, mix_model.cpp and the other
// mix_*.cpp): the three keyless mixings that the study compares, the exact chain of patterns for two
// texts, and a scaled model of the core built from random permutations.
//
// The block is four words. A word passes one layer cipher call per layer, x -> AES_k(x ^ W), which the
// study models as a secret random permutation of the word. Between the layers stands a mixing that is
// linear over GF(2) and has no key. A word is cut in P pieces of equal size and the mixing is a 0/1
// matrix on the 4 P pieces:
//   - swap:    P = 2. The words w and w ^ stride are joined; the lower one becomes (its own piece 0,
//              piece 0 of the upper), the upper one (piece 1 of the lower, its own piece 1). This is
//              swap_nibbles of sillydes_cipher.cpp on words, piece 0 the low nibbles and piece 1 the
//              high nibbles. The stride after layer l is 1 for even l and 2 for odd l.
//   - quarter: P = 4. Piece p of word w goes to piece p of word w ^ p.
//   - xor:     P = 1. Every word becomes the XOR of the other three.
// All three are their own inverse.
//
// The chain. Two texts differ at the input of a layer in a set A of words. When every word of every
// layer is an independent random permutation, the difference at the output of a word in A is uniform
// over the values that are not zero, and independent of the other words. The mixing takes these
// differences to the input of the next layer, where they are zero in some words and not in others. The
// set of words that differ is therefore a Markov chain on the 15 sets that are not empty, and its
// transition probabilities are counts of difference values: for the sets A and B, the number of
// differences that are not zero exactly in the words of A and that the mixing takes to a difference
// that is not zero exactly in the words of B, divided by (N - 1)^|A| for a word of N values. The count
// follows by inclusion and exclusion from the dimensions of the spaces in which given words are zero
// before and after the mixing, and is a polynomial in the number of values of a piece. All of it is
// computed in whole numbers, so the same code gives the probabilities for words of 4, 8, 12, 16 and
// 128 bits. For a pair of texts and independent permutations the chain is exact, not an approximation.

#ifndef SILLYDES_TOOLS_MIX_STUDY_H
#define SILLYDES_TOOLS_MIX_STUDY_H

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <random>
#include <vector>

namespace mix {

// ---- Whole numbers of any size, with a sign ----

struct Big {
  bool neg;
  std::vector<uint32_t> m;   // the magnitude, least significant limb first, no leading zero limb

  Big(long long v = 0) : neg(v < 0)
  {
    uint64_t u = neg ? (uint64_t)0 - (uint64_t)v : (uint64_t)v;
    while (u) { m.push_back((uint32_t)u); u >>= 32; }
  }
  bool zero() const { return m.empty(); }

  static int cmp_mag(const Big &a, const Big &b)
  {
    if (a.m.size() != b.m.size()) return a.m.size() < b.m.size() ? -1 : 1;
    for (size_t i = a.m.size(); i-- > 0;)
      if (a.m[i] != b.m[i]) return a.m[i] < b.m[i] ? -1 : 1;
    return 0;
  }
  static void add_mag(const Big &a, const Big &b, Big &r)
  {
    const size_t n = std::max(a.m.size(), b.m.size());
    r.m.assign(n, 0);
    uint64_t c = 0;
    for (size_t i = 0; i < n; i++) {
      c += (uint64_t)(i < a.m.size() ? a.m[i] : 0) + (i < b.m.size() ? b.m[i] : 0);
      r.m[i] = (uint32_t)c;
      c >>= 32;
    }
    if (c) r.m.push_back((uint32_t)c);
  }
  static void sub_mag(const Big &a, const Big &b, Big &r)   // |a| >= |b|
  {
    r.m.assign(a.m.size(), 0);
    int64_t c = 0;
    for (size_t i = 0; i < a.m.size(); i++) {
      c += (int64_t)a.m[i] - (int64_t)(i < b.m.size() ? b.m[i] : 0);
      r.m[i] = (uint32_t)c;
      c >>= 32;
    }
    while (!r.m.empty() && r.m.back() == 0) r.m.pop_back();
  }

  Big operator-() const { Big r = *this; if (!r.zero()) r.neg = !neg; return r; }
  Big operator+(const Big &b) const
  {
    Big r;
    if (neg == b.neg) { add_mag(*this, b, r); r.neg = neg; }
    else if (cmp_mag(*this, b) >= 0) { sub_mag(*this, b, r); r.neg = neg; }
    else { sub_mag(b, *this, r); r.neg = b.neg; }
    if (r.zero()) r.neg = false;
    return r;
  }
  Big operator-(const Big &b) const { return *this + (-b); }
  Big operator*(const Big &b) const
  {
    Big r;
    if (zero() || b.zero()) return r;
    r.m.assign(m.size() + b.m.size(), 0);
    for (size_t i = 0; i < m.size(); i++) {
      uint64_t c = 0;
      for (size_t j = 0; j < b.m.size(); j++) {
        c += (uint64_t)m[i] * b.m[j] + r.m[i + j];
        r.m[i + j] = (uint32_t)c;
        c >>= 32;
      }
      r.m[i + b.m.size()] = (uint32_t)c;
    }
    while (!r.m.empty() && r.m.back() == 0) r.m.pop_back();
    r.neg = neg != b.neg;
    return r;
  }
  bool operator==(const Big &b) const { return neg == b.neg && m == b.m; }
  bool operator<(const Big &b) const { return (*this - b).neg; }

  static Big pow2(int e)
  {
    Big r;
    r.m.assign((size_t)e / 32 + 1, 0);
    r.m.back() = (uint32_t)1 << (e % 32);
    return r;
  }
  Big pow(int e) const
  {
    Big r(1);
    for (int i = 0; i < e; i++) r = r * *this;
    return r;
  }
  // log2 of the magnitude; minus infinity for zero.
  double log2() const
  {
    if (zero()) return -HUGE_VAL;
    double top = 0;
    const size_t n = m.size();
    for (size_t i = 0; i < 3 && i < n; i++) top = top * 4294967296.0 + m[n - 1 - i];
    return std::log2(top) + 32.0 * (double)(n - std::min<size_t>(n, 3));
  }
};

// ---- The mixings ----

typedef std::vector<uint32_t> Rows;   // rows[P * w + p]: the pieces whose XOR is piece p of word w after the mixing

enum Kind { SWAP, QUARTER, XORMIX, KINDS };

inline const char *name(Kind k)
{
  return k == SWAP ? "nibble swap" : k == QUARTER ? "quarter shuffle" : "XOR word mix";
}
inline int pieces(Kind k) { return k == SWAP ? 2 : k == QUARTER ? 4 : 1; }

// The stride of the swap that follows layer l.
inline int stride_after(int layer) { return 1 << (layer % 2); }

inline Rows swap_rows(int stride)
{
  Rows r(8, 0);
  for (int w = 0; w < 4; w++) {
    if (w & stride) continue;
    const int a = w, b = w ^ stride;
    r[(size_t)(2 * a)] = 1u << (2 * a);
    r[(size_t)(2 * a + 1)] = 1u << (2 * b);
    r[(size_t)(2 * b)] = 1u << (2 * a + 1);
    r[(size_t)(2 * b + 1)] = 1u << (2 * b + 1);
  }
  return r;
}
inline Rows quarter_rows()
{
  Rows r(16, 0);
  for (int w = 0; w < 4; w++)
    for (int p = 0; p < 4; p++) r[(size_t)(4 * (w ^ p) + p)] = 1u << (4 * w + p);
  return r;
}
inline Rows xor_rows()
{
  Rows r(4, 0);
  for (int w = 0; w < 4; w++) r[(size_t)w] = 15u ^ (1u << w);
  return r;
}
// The mixing that follows the given layer.
inline Rows rows_after(Kind k, int layer)
{
  return k == SWAP ? swap_rows(stride_after(layer)) : k == QUARTER ? quarter_rows() : xor_rows();
}

inline int popcount4(int a) { return (a & 1) + (a >> 1 & 1) + (a >> 2 & 1) + (a >> 3 & 1); }

inline int rank(std::vector<uint32_t> v)
{
  int r = 0;
  for (int bit = 0; bit < 32; bit++) {
    size_t piv = v.size();
    for (size_t i = (size_t)r; i < v.size(); i++)
      if (v[i] >> bit & 1) { piv = i; break; }
    if (piv == v.size()) continue;
    std::swap(v[(size_t)r], v[piv]);
    for (size_t i = 0; i < v.size(); i++)
      if (i != (size_t)r && (v[i] >> bit & 1)) v[i] ^= v[(size_t)r];
    r++;
  }
  return r;
}

// ---- The chain ----

// count[A][B]: the differences that are not zero exactly in the words of A before the mixing and
// exactly in the words of B after it, for pieces of piece_bits bits.
struct Counts { Big c[16][16]; };

inline Counts transition_counts(const Rows &rows, int P, int piece_bits)
{
  // within[A][Z]: the differences that are zero outside A before the mixing and zero in the words of Z after it.
  Big within[16][16];
  for (int A = 0; A < 16; A++)
    for (int Z = 0; Z < 16; Z++) {
      std::vector<uint32_t> zero;
      for (int w = 0; w < 4; w++)
        for (int p = 0; p < P; p++) {
          if (!(A >> w & 1)) zero.push_back(1u << (P * w + p));
          if (Z >> w & 1) zero.push_back(rows[(size_t)(P * w + p)]);
        }
      within[A][Z] = Big::pow2(piece_bits * (4 * P - rank(zero)));
    }
  Counts r;
  for (int A = 0; A < 16; A++)
    for (int B = 0; B < 16; B++) {
      const int Z = 15 ^ B;
      Big sum;
      for (int a = 0; a < 16; a++) {
        if (a & ~A) continue;
        for (int z = 0; z < 16; z++) {
          if (Z & ~z) continue;
          if ((popcount4(A ^ a) + popcount4(z ^ Z)) & 1) sum = sum - within[a][z];
          else sum = sum + within[a][z];
        }
      }
      r.c[A][B] = sum;
    }
  return r;
}

// The probabilities of the 16 sets of differing words as numerators over one denominator.
struct Dist {
  Big num[16], den;
};

struct Chain {
  Kind kind;
  int word_bits, P;
  Big N1;            // N - 1
  Big N1pow[5];
  Counts step[2];    // the swap has two strides; the other mixings use step[0] only

  Chain(Kind k, int bits) : kind(k), word_bits(bits), P(pieces(k))
  {
    N1 = Big::pow2(bits) - Big(1);
    for (int i = 0; i <= 4; i++) N1pow[i] = N1.pow(i);
    step[0] = transition_counts(rows_after(k, 0), P, bits / P);
    step[1] = transition_counts(rows_after(k, 1), P, bits / P);
  }

  Dist start(int A) const
  {
    Dist d;
    d.num[A] = Big(1);
    d.den = Big(1);
    return d;
  }
  // One layer and the mixing after it.
  void advance(Dist &d, int layer) const
  {
    const Counts &t = step[kind == SWAP ? layer % 2 : 0];
    Dist n;
    for (int A = 1; A < 16; A++) {
      if (d.num[A].zero()) continue;
      const Big scaled = d.num[A] * N1pow[4 - popcount4(A)];
      for (int B = 1; B < 16; B++)
        if (!t.c[A][B].zero()) n.num[B] = n.num[B] + scaled * t.c[A][B];
    }
    n.den = d.den * N1pow[4];
    d = n;
  }
  // The words that differ at the input of the last of `layers` layers, which are the ciphertext words
  // that differ, for two texts that differ in the words of A at the input of the first layer.
  // Decryption runs the mixings in the opposite order; every mixing is its own inverse.
  Dist run(int A, int layers, bool decrypt = false) const
  {
    Dist d = start(A);
    for (int i = 0; i + 1 < layers; i++) advance(d, decrypt ? layers - 2 - i : i);
    return d;
  }
  // A random permutation of the whole block: the difference of two ciphertexts is uniform over the values that are not zero.
  Dist random() const
  {
    Dist d;
    for (int A = 1; A < 16; A++) d.num[A] = N1pow[popcount4(A)];
    d.den = Big::pow2(4 * word_bits) - Big(1);
    return d;
  }
};

inline double log2_ratio(const Big &a, const Big &b) { return a.log2() - b.log2(); }
inline double probability(const Dist &d, int A) { return d.num[A].zero() ? 0.0 : std::exp2(log2_ratio(d.num[A], d.den)); }

// ---- Key recovery through the first layer ----
//
// One word differs at the input of the first layer. A guess of the layer cipher's key and of the whitening word
// of that word gives the output of the word for every text, and with it the pieces in which two texts agree
// there. The pairs that show a given set of differing ciphertext words are listed without a key. Under the
// right guess a share r of them agree in a piece, under a wrong guess the share b that any pair has. The listed
// pairs M that tell the right guess from 2^guess_bits wrong ones: M (r ln(r/b) - r + b) = guess_bits ln 2, from
// the tail of the Poisson distribution. Of the 15 sets, the one that needs the fewest texts is returned, or the
// set only_set when that is given.

const double LN2 = 0.6931471805599453;

// log2 of the texts that give 2^log_pairs pairs, in structures of 2^size texts.
inline double texts_for(double log_pairs, double size)
{
  return (log_pairs + 1) / 2 <= size ? (log_pairs + 1) / 2 : log_pairs + 1 - size;
}

struct First {
  bool found;
  double texts, listed, work;   // log2: chosen texts, listed pairs, calls of the layer cipher (two for a pair, M (1 - r) + 1 pairs for a wrong guess)
  double share, any, event;     // r; b; log2 of the probability that a pair of a structure shows the set
  int set;                      // the ciphertext words that differ
};

inline First first_layer(const Chain &c, int layers, double guess_bits, bool *adds_up, int only_set = 0)
{
  First best = { false, HUGE_VAL, 0, 0, 0, 0, 0, 0 };
  *adds_up = true;
  if (c.P == 1) return best;   // the XOR word mix moves whole words: no piece to agree in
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
  const double log_b = log2_ratio(c.N1 - weight[(size_t)full], c.N1);   // all outputs but those that differ in every piece
  for (int B = 1; B < 16; B++) {
    Big all, shared;
    for (int S = 1; S < sets; S++) all = all + weight[(size_t)S] * after[(size_t)S].num[B];
    *adds_up = *adds_up && all * whole.den == whole.num[B] * c.N1 * den;
    if (all.zero() || (only_set && B != only_set)) continue;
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
    const double listed = std::log2(guess_bits * LN2) - log_b - log_g;
    const double event = log2_ratio(all, c.N1 * den);
    const double texts = texts_for(listed - event, c.word_bits);
    if (texts < best.texts) {
      best.found = true;
      best.texts = texts;
      best.listed = listed;
      best.share = r;
      best.any = std::exp2(log_b);
      best.event = event;
      best.set = B;
      best.work = guess_bits + 1 + std::log2(std::exp2(listed) * (1 - r) + 1);
    }
  }
  return best;
}

// ---- Linear relations between the four word differences of two texts ----
//
// A relation is a set c of words, written as a vector of GF(2)^4: the differences of the words of c XOR
// to zero. A single word is the relation "this word is equal in both texts"; two words, "these two words
// have the same difference". The relations of one pair of texts form a subspace of GF(2)^4, one of 67.
// With independent word permutations only the single words carry information; when the words of a layer
// share one permutation the other relations do as well, so the counts are kept for all 67 spaces.

struct Spaces {
  int count;
  uint16_t members[67];          // bit c is set when the vector c belongs to the space
  int dim[67];
  std::vector<int> index;        // from the members to the number of the space

  Spaces() : count(0), index(65536, -1)
  {
    for (int a = 0; a < 16; a++)
      for (int b = a; b < 16; b++)
        for (int c = b; c < 16; c++)
          for (int d = c; d < 16; d++) {
            uint16_t m = 1;
            for (int x = 0; x < 16; x++) {
              const int v = ((x & 1) ? a : 0) ^ ((x & 2) ? b : 0) ^ ((x & 4) ? c : 0) ^ ((x & 8) ? d : 0);
              m = (uint16_t)(m | 1u << v);
            }
            if (index[m] >= 0) continue;
            int n = 0, size = 0;
            for (int x = 0; x < 16; x++) size += m >> x & 1;
            while ((1 << n) < size) n++;
            index[m] = count;
            members[count] = m;
            dim[count++] = n;
          }
  }
  // The words that differ: those whose single-word relation is not in the space.
  int differing(int space) const
  {
    int A = 0;
    for (int w = 0; w < 4; w++)
      if (!(members[space] >> (1 << w) & 1)) A |= 1 << w;
    return A;
  }
  // The space of a difference that is uniform over the values that are not zero exactly in the words of A,
  // or of a difference that is uniform over all values but zero (A = 15): the share with exactly this space.
  // It is the number of one-to-one linear maps from the quotient into the word, over (N - 1)^|A|.
  void share_given_words(int space, int word_bits, Big &num, Big &den) const
  {
    const int A = differing(space);
    num = Big(1);
    for (int i = 0; i < 4 - dim[space]; i++) num = num * (Big::pow2(word_bits) - Big::pow2(i));
    den = (Big::pow2(word_bits) - Big(1)).pow(popcount4(A));
  }
};

// The pairs among `texts` ciphertexts (four words each) by the space of their relations: tally[space]
// grows by the number of pairs. Pairs are found through equal values of the XOR of the words of a relation.
inline void tally_pairs(const Spaces &sp, const uint16_t *ct, uint32_t texts, int word_bits, std::vector<double> &tally)
{
  const uint32_t N = 1u << word_bits;
  std::vector<uint32_t> order(texts), start((size_t)N + 1), key(texts);
  double found = 0;
  for (int c = 1; c < 16; c++) {
    std::fill(start.begin(), start.end(), 0u);
    for (uint32_t i = 0; i < texts; i++) {
      uint32_t v = 0;
      for (int w = 0; w < 4; w++)
        if (c >> w & 1) v ^= ct[(size_t)i * 4 + w];
      key[i] = v;
      start[(size_t)v + 1]++;
    }
    for (uint32_t v = 0; v < N; v++) start[v + 1] += start[v];
    for (uint32_t i = 0; i < texts; i++) order[start[key[i]]++] = i;   // start[v] has become the end of bucket v
    for (uint32_t v = 0, from = 0; v < N; from = start[v++])
      for (uint32_t x = from; x < start[v]; x++)
        for (uint32_t y = x + 1; y < start[v]; y++) {
          const uint16_t *a = &ct[(size_t)order[x] * 4], *b = &ct[(size_t)order[y] * 4];
          const uint16_t d[4] = { (uint16_t)(a[0] ^ b[0]), (uint16_t)(a[1] ^ b[1]), (uint16_t)(a[2] ^ b[2]), (uint16_t)(a[3] ^ b[3]) };
          uint16_t m = 1;
          int lowest = 0;
          for (int r = 15; r >= 1; r--) {
            const uint16_t x4 = (uint16_t)(((r & 1) ? d[0] : 0) ^ ((r & 2) ? d[1] : 0) ^ ((r & 4) ? d[2] : 0) ^ ((r & 8) ? d[3] : 0));
            if (x4 == 0) { m = (uint16_t)(m | 1u << r); lowest = r; }
          }
          if (lowest == c) { tally[(size_t)sp.index[m]]++; found++; }   // a pair counts once, under its lowest relation
        }
  }
  tally[(size_t)sp.index[1]] += (double)texts * (texts - 1) / 2 - found;
}

// ---- The scaled model: the core with words of 4 to 16 bits and random permutations ----
//
// Two ways to fill the layers:
//   - independent: a random permutation of its own for every layer and word. This is the model of the chain.
//   - shared: one random permutation for a layer and a random whitening word for every layer and word,
//     x -> E(x ^ W[w]). This is what the cipher does: one AES key serves the four words of a layer.
// The random numbers are raw mt19937_64 output and the shuffle is written out, so every platform
// computes the same figures.

struct Core {
  Kind kind;
  int bits, layers;
  bool shared;
  uint32_t N;
  std::vector<uint16_t> perm;    // [layer][word][N]; in shared mode the four words of a layer hold x -> E(x ^ W[w])
  std::vector<uint16_t> inverse; // filled by make_inverse()

  Core(Kind k, int word_bits, int nlayers, bool one_permutation_for_a_layer)
    : kind(k), bits(word_bits), layers(nlayers), shared(one_permutation_for_a_layer), N(1u << word_bits),
      perm((size_t)nlayers * 4 * ((size_t)1 << word_bits)) {}

  uint16_t *table(int layer, int word) { return &perm[((size_t)layer * 4 + (size_t)word) * N]; }
  const uint16_t *table(int layer, int word) const { return &perm[((size_t)layer * 4 + (size_t)word) * N]; }
  const uint16_t *inverse_table(int layer, int word) const { return &inverse[((size_t)layer * 4 + (size_t)word) * N]; }

  static void random_permutation(std::mt19937_64 &rng, uint16_t *p, uint32_t n)
  {
    for (uint32_t i = 0; i < n; i++) p[i] = (uint16_t)i;
    for (uint32_t i = n - 1; i > 0; i--) std::swap(p[i], p[(size_t)(rng() % (uint64_t)(i + 1))]);
  }

  void new_key(std::mt19937_64 &rng)
  {
    std::vector<uint16_t> e(N);
    for (int l = 0; l < layers; l++) {
      if (shared) random_permutation(rng, e.data(), N);
      for (int w = 0; w < 4; w++) {
        if (!shared) { random_permutation(rng, table(l, w), N); continue; }
        const uint32_t white = (uint32_t)(rng() % N);
        uint16_t *t = table(l, w);
        for (uint32_t x = 0; x < N; x++) t[x] = e[x ^ white];
      }
    }
  }

  void make_inverse()
  {
    inverse.resize(perm.size());
    for (int l = 0; l < layers; l++)
      for (int w = 0; w < 4; w++) {
        const uint16_t *t = table(l, w);
        uint16_t *i = &inverse[((size_t)l * 4 + (size_t)w) * N];
        for (uint32_t x = 0; x < N; x++) i[t[x]] = (uint16_t)x;
      }
  }

  // The mixing that follows the given layer, on four words. Piece p of a word is its bits p * bits / P and up.
  void mixing(uint16_t *s, int layer) const
  {
    if (kind == SWAP) {
      const int half = bits / 2, stride = stride_after(layer);
      const uint32_t lo = (1u << half) - 1;
      for (int w = 0; w < 4; w++) {
        if (w & stride) continue;
        const uint32_t a = s[w], b = s[w ^ stride];
        s[w] = (uint16_t)((a & lo) | (b & lo) << half);
        s[w ^ stride] = (uint16_t)(a >> half | (b & ~lo));
      }
    } else if (kind == QUARTER) {
      const int q = bits / 4;
      const uint32_t m = (1u << q) - 1;
      uint16_t n[4];
      for (int v = 0; v < 4; v++) {
        uint32_t x = 0;
        for (int p = 0; p < 4; p++) x |= s[v ^ p] & (m << (p * q));
        n[v] = (uint16_t)x;
      }
      for (int v = 0; v < 4; v++) s[v] = n[v];
    } else {
      const uint16_t t = (uint16_t)(s[0] ^ s[1] ^ s[2] ^ s[3]);
      for (int w = 0; w < 4; w++) s[w] ^= t;
    }
  }

  // The core on four words: the word permutations of every layer and the mixing between the layers.
  // after: when not null, the 4 words at the output of every layer.
  void encrypt(uint16_t *s, uint16_t *after = 0) const
  {
    for (int l = 0; l < layers; l++) {
      for (int w = 0; w < 4; w++) s[w] = table(l, w)[s[w]];
      if (after)
        for (int w = 0; w < 4; w++) after[4 * l + w] = s[w];
      if (l + 1 < layers) mixing(s, l);
    }
  }
  void decrypt(uint16_t *s) const
  {
    for (int l = layers - 1; l >= 0; l--) {
      if (l + 1 < layers) mixing(s, l);
      for (int w = 0; w < 4; w++) s[w] = inverse_table(l, w)[s[w]];
    }
  }
};

}  // namespace mix

#endif
