// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// Shared by the tools of the design study for format 5.3.0 (mix_chain.cpp, mix_model.cpp): the three
// keyless mixings that the study compares, and the exact chain of patterns for two texts.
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

}  // namespace mix

#endif
