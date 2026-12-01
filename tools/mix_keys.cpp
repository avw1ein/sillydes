// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// Design study for format 5.3.0, part 6: key recovery, counted. The scaled model of the core
// (mix_study.h) with one permutation for a layer and a whitening word for every word, as in the cipher.
//
// Through the first layer (nibble swap and quarter shuffle). The first layer is a small keyed cipher:
// a key of 4 bits selects one of 16 random permutations, and every word has a whitening word. The
// attacker has texts that differ in word 0 only. He lists, without any key, the pairs of texts whose
// ciphertexts differ in exactly the words that mix_chain.cpp names for the number of layers. Then he
// tries every guess of the key and of the whitening word of word 0 (2^12 to 2^20 guesses) and scores a
// guess by the listed pairs that agree in a piece of the output of the first layer under it. The
// program takes about twice the listed pairs that the formula of mix_study.h asks for at this size and
// reports the score of the right guess, the best score of a wrong guess, and how many wrong guesses
// reach the right one. The set of ciphertext words is the one for words of 128 bits. Up to 6 layers
// (swap) and 5 layers (quarter shuffle) nearly every listed pair agrees in a piece under the right
// guess, and a handful of pairs is enough. For the swap with 8 and 9 layers, at words of 8 bits, the
// share under the right guess is 24% and 14% against 12% under a wrong one: the right guess stands out
// by a count over hundreds or thousands of listed pairs, all of which every guess has to go through.
//
// With a part of the table. An attacker who may evaluate the layer cipher at one input in f only (those
// with the low bits zero) can use a text under a guess only when its input to the cipher is such a
// value. f times the texts of one structure give as many usable pairs, and the right guess stands out
// as before; with the texts of the whole table it does not. When the texts do not fit in one structure
// it takes f^2 times as many. This is the trade of texts against calls of the layer cipher that
// ANALYSIS-5.2.0.md 12.4 describes for format 5.2.0.
//
// Through the last layer (all three mixings). A guess of the last layer (its permutation and the
// whitening words) takes the ciphertexts back to the output of the layer before, where one word is
// rebuilt and the pairs of texts with an equal rebuilt word are counted. The right guess is compared
// with 20 wrong ones, which are a random permutation and random whitening words. Wrong guesses give the
// count of a random permutation; the right one gives the count of the core with one layer less.
//
// The XOR word mix has no key recovery through the first layer in this program: a word has no piece.
// With 3 layers it has one of its own kind, which is counted here: of the pairs with an equal
// ciphertext word in a structure, about half have one and the same difference behind the first layer
// (mix_shared.cpp), which only the right guess of the first layer shows.
//
// Exit code 0 when every right guess stands out and every control does not. About 10 seconds.
//
// Not part of the program or of the default tests: -DSILLYDES_ANALYSIS_TOOLS=ON, target check_design.

#include <cstdio>
#include <cstring>
#include <map>
#include <utility>

#include "mix_study.h"

namespace {

using namespace mix;

enum { KEYBITS = 4, KEYS = 1 << KEYBITS };
std::mt19937_64 rng(20261204);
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
  buf[n] = 0;
  return buf;
}

// The core with a keyed first layer: cipher[k] is the layer cipher under key k, and the four words of the first
// layer are x -> cipher[k0][x ^ W[w]].
struct Keyed {
  Core c;
  std::vector<uint16_t> cipher;   // [KEYS][N]
  int k0;
  uint32_t W0;

  Keyed(Kind k, int bits, int layers) : c(k, bits, layers, true), cipher((size_t)KEYS << bits), k0(0), W0(0) {}
  const uint16_t *of_key(int k) const { return &cipher[(size_t)k * c.N]; }
  void new_key()
  {
    c.new_key(rng);
    for (int k = 0; k < KEYS; k++) Core::random_permutation(rng, &cipher[(size_t)k * c.N], c.N);
    k0 = (int)(rng() % KEYS);
    for (int w = 0; w < 4; w++) {
      const uint32_t white = (uint32_t)(rng() % c.N);
      if (w == 0) W0 = white;
      uint16_t *t = c.table(0, w);
      for (uint32_t x = 0; x < c.N; x++) t[x] = of_key(k0)[x ^ white];
    }
  }
};

typedef std::vector<std::pair<uint16_t, uint16_t> > Pairs;   // the values of word 0 of the two texts

// The pairs of `texts` texts of a structure (word 0 takes the values first, first + step, ...) whose ciphertexts
// differ in exactly the words of `set`.
void list_pairs(const Core &c, int set, uint32_t texts, Pairs &out)
{
  uint16_t base[4];
  for (int w = 0; w < 4; w++) base[w] = (uint16_t)(rng() % c.N);
  const uint32_t first = (uint32_t)(rng() % c.N);
  // Texts with equal words outside `set`, found through those words.
  std::vector<std::pair<uint64_t, uint16_t> > same(texts);
  std::vector<uint16_t> ct((size_t)c.N * 4);
  for (uint32_t i = 0; i < texts; i++) {
    const uint16_t x = (uint16_t)((first + i) & (c.N - 1));
    uint16_t s[4] = { x, base[1], base[2], base[3] };
    c.encrypt(s);
    memcpy(&ct[(size_t)x * 4], s, sizeof s);
    uint64_t key = 0;
    for (int w = 0; w < 4; w++)
      if (!(set >> w & 1)) key = key << 16 | s[w];
    same[i] = std::make_pair(key, x);
  }
  std::sort(same.begin(), same.end());
  for (size_t from = 0; from < same.size();) {
    size_t to = from;
    while (to < same.size() && same[to].first == same[from].first) to++;
    for (size_t a = from; a < to; a++)
      for (size_t b = a + 1; b < to; b++) {
        bool exact = true;   // the words of `set` must all differ
        for (int w = 0; w < 4; w++)
          if ((set >> w & 1) && ct[(size_t)same[a].second * 4 + w] == ct[(size_t)same[b].second * 4 + w]) exact = false;
        if (exact) out.push_back(std::make_pair(same[a].second, same[b].second));
      }
    from = to;
  }
}

// Two outputs of the first layer agree in a piece.
bool agree(uint32_t a, uint32_t b, int P, int piece_bits)
{
  const uint32_t d = a ^ b, m = (1u << piece_bits) - 1;
  for (int p = 0; p < P; p++)
    if (!(d >> (p * piece_bits) & m)) return true;
  return false;
}

struct Scores { long right, best_wrong, wrong_as_good, listed; };

// Every guess of the key and of the whitening word of word 0, with a table of the layer cipher that holds one
// input in f: those with the low bits zero. A pair counts under a guess when both its inputs are in the table.
Scores guess_first(const Keyed &m, const Pairs &listed, int f)
{
  const Core &c = m.c;
  const int P = pieces(c.kind), piece_bits = c.bits / P;
  int lf = 0;
  while ((1 << lf) < f) lf++;
  // Both inputs x ^ W and x' ^ W have the low bits zero only when x and x' agree in them, and then for the W of that class.
  std::vector<Pairs> of_class((size_t)f);
  for (size_t i = 0; i < listed.size(); i++)
    if (((listed[i].first ^ listed[i].second) & (f - 1)) == 0) of_class[(size_t)(listed[i].first & (f - 1))].push_back(listed[i]);
  Scores r = { 0, 0, 0, (long)listed.size() };
  std::vector<long> score((size_t)KEYS * c.N);
  for (int k = 0; k < KEYS; k++) {
    const uint16_t *e = m.of_key(k);
    for (uint32_t W = 0; W < c.N; W++) {
      const Pairs &p = of_class[(size_t)(W & (uint32_t)(f - 1))];
      long n = 0;
      for (size_t i = 0; i < p.size(); i++) n += agree(e[p[i].first ^ W], e[p[i].second ^ W], P, piece_bits);
      score[(size_t)k * c.N + W] = n;
    }
  }
  r.right = score[(size_t)m.k0 * c.N + m.W0];
  for (size_t i = 0; i < score.size(); i++) {
    if (i == (size_t)m.k0 * c.N + m.W0) continue;
    r.best_wrong = std::max(r.best_wrong, score[i]);
    r.wrong_as_good += score[i] >= r.right;
  }
  return r;
}

// One case: the listed pairs that the formula asks for, twice over, from as many structures as it takes. The set of
// differing ciphertext words is the one that mix_chain.cpp names for words of 128 bits.
void first_layer_case(Kind k, int bits, int layers)
{
  const Chain chain(k, bits), full_size(k, 128);
  bool adds_up;
  const First f = first_layer(chain, layers, KEYBITS + bits, &adds_up, first_layer(full_size, layers, 256, &adds_up).set);
  const double wanted = 2 * std::exp2(f.listed);
  Keyed m(k, bits, layers);
  m.new_key();
  Pairs listed;
  double texts = 0;
  // Parts of structures of a size that gives about a tenth of the wanted pairs each, or whole structures.
  const double part = std::sqrt(2 * wanted / 10 / std::exp2(f.event));
  const uint32_t n = part >= m.c.N ? m.c.N : std::max<uint32_t>(16, (uint32_t)part);
  while ((double)listed.size() < wanted) {
    list_pairs(m.c, f.set, n, listed);
    texts += n;
  }
  const Scores s = guess_first(m, listed, 1);
  char a[8];
  printf("  %-15s %d layers, words of %2d bits, 2^%d guesses: ciphertexts that differ in exactly the words %-3s; the formula asks for %.0f listed\n"
         "      pairs, of which %.0f%% agree in a piece under the right guess and %.0f%% under a wrong one. %ld listed pairs from 2^%.1f texts:\n"
         "      right guess %ld, best wrong guess %ld, wrong guesses that reach the right one: %ld\n",
         name(k), layers, bits, KEYBITS + bits, words(f.set, a), std::exp2(f.listed), 100 * f.share, 100 * f.any, s.listed, std::log2(texts),
         s.right, s.best_wrong, s.wrong_as_good);
  check(s.wrong_as_good == 0, "first layer: a wrong guess scores as high as the right one");
}

// The trade of texts against the table of the layer cipher.
void table_trade(Kind k, int bits, int layers, uint32_t texts_whole)
{
  const Chain full_size(k, 128);
  bool adds_up;
  const First f = first_layer(full_size, layers, 256, &adds_up);   // for the set of differing ciphertext words
  Keyed m(k, bits, layers);
  m.new_key();
  printf("  %s, %d layers, words of %d bits:", name(k), layers, bits);
  bool ok = true;
  for (int i = 0; i < 4; i++) {
    const int part = i == 3 ? 16 : 1 << (2 * i);                    // the table: whole, a quarter, a sixteenth; then the control
    const uint32_t texts = i == 3 ? texts_whole : texts_whole * (uint32_t)part;
    Pairs listed;
    for (uint32_t done = 0; done < texts; done += std::min(texts, m.c.N)) list_pairs(m.c, f.set, std::min(texts, m.c.N), listed);
    const Scores s = guess_first(m, listed, part);
    printf("%s 1/%d of the table, %u texts%s: right %ld, best wrong %ld", i ? ";" : "", part, texts, i == 3 ? " (control)" : "", s.right, s.best_wrong);
    ok = ok && (s.wrong_as_good == 0 && s.right >= 8) != (i == 3);
  }
  printf("\n");
  check(ok, "f times the texts do not make up for a table of 1/f");
}

// ---- Through the last layer ----

double equal_pairs(std::vector<uint16_t> v)
{
  std::sort(v.begin(), v.end());
  double n = 0;
  for (size_t i = 0; i < v.size();) {
    size_t j = i;
    while (j < v.size() && v[j] == v[i]) j++;
    n += (double)(j - i) * (double)(j - i - 1) / 2;
    i = j;
  }
  return n;
}

void last_layer_case(Kind k, int bits, int layers, int word, uint32_t texts_in_structure, int structures)
{
  Core c(k, bits, layers, true);
  c.new_key(rng);
  c.make_inverse();
  const uint32_t N = c.N;
  std::vector<uint16_t> guess((size_t)4 * N), e(N), ct((size_t)texts_in_structure * 4), rebuilt(texts_in_structure);
  const int wrong = 20;
  double right = 0, most = 0, sum = 0;
  std::vector<double> count((size_t)wrong + 1, 0.0);
  std::vector<std::vector<uint16_t> > tables((size_t)wrong + 1, std::vector<uint16_t>((size_t)4 * N));
  for (int g = 0; g <= wrong; g++) {
    // Guess 0 is right. A wrong guess: a random permutation for the layer and a random whitening word for every word.
    if (g) Core::random_permutation(rng, e.data(), N);
    for (int w = 0; w < 4; w++) {
      const uint32_t white = (uint32_t)(rng() % N);
      for (uint32_t y = 0; y < N; y++)
        tables[(size_t)g][(size_t)w * N + y] = g ? (uint16_t)(e[y] ^ white) : c.inverse_table(layers - 1, w)[y];
    }
  }
  for (int i = 0; i < structures; i++) {
    uint16_t base[4];
    for (int w = 0; w < 4; w++) base[w] = (uint16_t)(rng() % N);
    const uint32_t first = (uint32_t)(rng() % N);
    for (uint32_t t = 0; t < texts_in_structure; t++) {
      uint16_t s[4] = { (uint16_t)((first + t) & (N - 1)), base[1], base[2], base[3] };
      c.encrypt(s);
      memcpy(&ct[(size_t)t * 4], s, sizeof s);
    }
    for (int g = 0; g <= wrong; g++) {
      for (uint32_t t = 0; t < texts_in_structure; t++) {
        uint16_t s[4];
        for (int w = 0; w < 4; w++) s[w] = tables[(size_t)g][(size_t)w * N + ct[(size_t)t * 4 + w]];
        c.mixing(s, layers - 2);   // its own inverse: the output of the layer before, up to its whitening
        rebuilt[t] = s[word];
      }
      count[(size_t)g] += equal_pairs(rebuilt);
    }
  }
  right = count[0];
  for (int g = 1; g <= wrong; g++) { most = std::max(most, count[(size_t)g]); sum += count[(size_t)g]; }
  const double pairs = (double)texts_in_structure * (texts_in_structure - 1) / 2 * structures;
  printf("  %-15s %d layers, words of %2d bits, 2^%.1f pairs of texts: pairs with an equal rebuilt word %d under the right guess %.0f; under 20\n"
         "      wrong guesses %.0f on average and at most %.0f; a random permutation gives %.0f\n",
         name(k), layers, bits, std::log2(pairs), word, right, sum / wrong, most, pairs / N);
  check(right > most && right - sum / wrong > 6 * std::sqrt(sum / wrong), "last layer: the right guess does not stand out");
}

// ---- The XOR word mix with 3 layers: the pairs with an equal ciphertext word and their difference behind the first layer ----

void xor_three_layers()
{
  const int bits = 12, structures = 20;
  Keyed m(XORMIX, bits, 3);
  const uint32_t N = m.c.N;
  long listed = 0, right_most = 0, wrong_most = 0;
  for (int i = 0; i < structures; i++) {
    m.new_key();
    Pairs pairs;
    list_pairs(m.c, 13, N, pairs);   // word 1 equal, the others differ
    listed += (long)pairs.size();
    // The most frequent difference behind the first layer, under the right guess and under a wrong key.
    for (int g = 0; g < 2; g++) {
      const uint16_t *e = m.of_key(g ? m.k0 ^ 1 : m.k0);
      std::map<uint16_t, long> times;
      long most = 0;
      for (size_t p = 0; p < pairs.size(); p++) most = std::max(most, ++times[(uint16_t)(e[pairs[p].first ^ m.W0] ^ e[pairs[p].second ^ m.W0])]);
      (g ? wrong_most : right_most) += most;
    }
  }
  printf("  XOR word mix, 3 layers, words of %d bits, %d whole structures: %ld pairs with ciphertext word 1 equal and the others not. The most\n"
         "      frequent difference behind the first layer is that of %ld of them under the right guess and of %ld under a wrong key\n",
         bits, structures, listed, right_most, wrong_most);
  check(right_most > listed / 5 && wrong_most < listed / 50, "XOR word mix, 3 layers: the listed pairs do not share one difference behind the first layer");
}

}  // namespace

int main()
{
  printf("Design study for format 5.3.0: key recovery counted in the scaled model, one permutation for a layer.\n");

  printf("\nThrough the first layer, every guess of a key of 4 bits and of the whitening word tried:\n");
  first_layer_case(SWAP, 16, 4);
  first_layer_case(SWAP, 16, 5);
  first_layer_case(SWAP, 16, 6);
  first_layer_case(SWAP, 8, 7);
  first_layer_case(SWAP, 8, 8);
  first_layer_case(SWAP, 8, 9);
  first_layer_case(QUARTER, 16, 3);
  first_layer_case(QUARTER, 16, 4);
  first_layer_case(QUARTER, 12, 5);

  printf("\nThrough the first layer with a part of the table of the layer cipher:\n");
  table_trade(SWAP, 16, 4, 2048);
  table_trade(QUARTER, 16, 3, 1024);

  printf("\nThrough the last layer, one word of the output of the layer before rebuilt:\n");
  last_layer_case(SWAP, 16, 5, 0, 1024, 4);
  last_layer_case(SWAP, 12, 6, 0, 4096, 16);
  last_layer_case(QUARTER, 16, 4, 0, 2048, 4);
  last_layer_case(QUARTER, 12, 5, 0, 4096, 64);
  last_layer_case(XORMIX, 16, 4, 1, 4096, 4);
  last_layer_case(XORMIX, 8, 5, 0, 256, 2048);

  printf("\nThe first layer of the XOR word mix:\n");
  xor_three_layers();

  if (!failures) printf("\nok: the right guesses stand out, through the first layer and through the last\n");
  return failures ? 1 : 0;
}
