// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// Design study for format 5.3.0, part 4: integral structures. A structure holds every value of one word
// of the block (or of two or three words, or of one piece of a word) with the rest constant. This program
// runs such structures through the scaled model of the core (mix_study.h) and looks, for every word at
// the output of every layer and at the input of the next, at what the values of the word over the whole
// structure have in common:
//   C  the word is constant;
//   A  every value occurs equally often;
//   E  every value occurs an even number of times;
//   Z  the values XOR to zero;
//   .  none of these.
// A property is reported when it holds for every one of the keys and structures tried, so it is a
// property of the network and holds for words of 128 bits as it does for words of 8 or 16. It needs no
// probability and no count of pairs: it holds for every key.
//
// What it means for a core of L layers. The ciphertext is the output of layer L - 1 (the layers are
// numbered from 0), with a whitening word on it that does not change a property of this kind.
//   - A letter at the output of layer L - 1 is seen in the ciphertexts: the core is told from a random
//     permutation with one structure.
//   - A letter at the input of layer L - 1 is behind one word permutation. A guess of the AES key of the
//     last layer and of one whitening word, 256 bits, takes one ciphertext word back to it, and the
//     guess is right when the letter shows. For Z one structure removes all but one guess in N.
// The structures tried, with the word size of the model:
//   - every value of word 0 (16 bits); of the words 0 and 1, 0 and 2, 0 and 3 (8 bits; 12 bits for the
//     quarter shuffle, which treats the three pairs alike); of the words 0, 1 and 2 (8 bits);
//   - every value of one piece of word 0 at the input of the first layer, the other pieces constant
//     (16 bits);
//   - every value of one piece of the output of word 0 of the first layer, the other pieces constant
//     (16 bits). Such texts can be chosen only with the first layer known (a guess of 256 bits).
// Both ways to fill the layers are tried: a permutation for every layer and word, and one permutation
// for a layer with a whitening word for every word, as in the cipher.
//
// The last part counts the guess through the last layer in the model with words of 16 bits: for the
// deepest core that shows Z at the input of its last layer, the right inverse of the last layer gives a
// zero XOR for every structure, and wrong permutations give one about once in N.
//
// What it finds. The most layers of a core that shows a letter in its ciphertexts, and (after the stroke)
// at the input of its last layer:
//                                  one word   two words          three words   texts: N, N^2, N^3
//   nibble swap                     3 / 4     4 / 5 (0 and 1)      4 / 5
//   quarter shuffle                 2 / 3     2 / 3                2 / 3
//   XOR word mix, independent       2 / 3     3 / 3                3 / 4
//   XOR word mix, one permutation   3 / 4     3 / 4                4 / 5
// For the swap and the quarter shuffle the two ways to fill the layers give the same letters. For the
// swap the words 0 and 1 are a pair of the first swap and reach one layer further than the words 0 and 2
// or 0 and 3 (3 / 4). A piece of a word, at the input or behind the first layer, gives nothing but the
// words that it does not reach, which stay constant for one or two layers. No structure reaches the
// input of the last layer of a core of 6 layers.
//
// Exit code 0 when the reach of every structure is the one written down in main(). About a minute.
//
// Not part of the program or of the default tests: -DSILLYDES_ANALYSIS_TOOLS=ON, target check_design.

#include <cstdio>
#include <cstring>

#include "mix_study.h"

namespace {

using namespace mix;

enum { LAYERS = 6 };
std::mt19937_64 rng(20261202);
int failures = 0;

void check(bool ok, const char *what)
{
  if (!ok) { failures++; fprintf(stderr, "FAIL: %s\n", what); }
}

enum Structure { ONE_WORD, WORDS_01, WORDS_02, WORDS_03, WORDS_012, INPUT_PIECE, FIRST_LAYER_PIECE, STRUCTURES };

const char *structure_name(Structure s)
{
  static const char *n[STRUCTURES] = { "every value of word 0", "every value of the words 0 and 1", "every value of the words 0 and 2",
    "every value of the words 0 and 3", "every value of the words 0, 1 and 2", "every value of one piece of word 0 at the input",
    "every value of one piece of the output of the first layer, word 0" };
  return n[s];
}

// What the values of one word have in common over a structure: bit 3 constant, bit 2 equally often, bit 1 even, bit 0 zero XOR.
struct Seen {
  std::vector<uint32_t> times;
  uint16_t sum;
  explicit Seen(uint32_t N) : times(N, 0), sum(0) {}
  void add(uint16_t v) { times[v]++; sum ^= v; }
  int letters(uint32_t texts) const
  {
    bool constant = false, equal = true, even = true;
    for (size_t v = 0; v < times.size(); v++) {
      constant = constant || times[v] == texts;
      equal = equal && times[v] * times.size() == texts;
      even = even && times[v] % 2 == 0;
    }
    return (constant ? 8 : 0) | (equal ? 4 : 0) | (even ? 2 : 0) | (sum == 0 ? 1 : 0);
  }
};

char letter(int bits)
{
  return bits & 8 ? 'C' : bits & 4 ? 'A' : bits & 2 ? 'E' : bits & 1 ? 'Z' : '.';
}

struct Reach {
  int out[LAYERS][4], in[LAYERS][4];   // what every key showed: at the output of a layer, and at the input of a layer
  int ciphertext, last_input;          // the most layers of a core with a letter in a ciphertext word; in an input word of its last layer
};

// The texts of a structure, as states at the input of the first layer.
struct Texts {
  const Core &c;
  Structure s;
  int varied;
  uint32_t count;
  uint16_t base[4];

  Texts(const Core &core, Structure structure) : c(core), s(structure)
  {
    varied = s == ONE_WORD ? 1 : s == WORDS_01 ? 3 : s == WORDS_02 ? 5 : s == WORDS_03 ? 9 : s == WORDS_012 ? 7 : 0;
    count = varied ? 1u << (popcount4(varied) * c.bits) : 1u << (c.bits / pieces(c.kind));
    for (int w = 0; w < 4; w++) base[w] = (uint16_t)(rng() % c.N);
  }
  void get(uint32_t i, uint16_t *state) const
  {
    for (int w = 0; w < 4; w++) state[w] = base[w];
    if (varied) {
      for (int w = 0; w < 4; w++)
        if (varied >> w & 1) { state[w] = (uint16_t)(i & (c.N - 1)); i >>= c.bits; }
      return;
    }
    state[0] = (uint16_t)((base[0] & ~(count - 1)) | i);   // piece 0 takes every value
    if (s == FIRST_LAYER_PIECE) state[0] = c.inverse_table(0, 0)[state[0]];
  }
};

Reach reach(Kind k, int bits, bool shared, Structure s, int keys)
{
  Core c(k, bits, LAYERS, shared);
  Reach r;
  for (int l = 0; l < LAYERS; l++)
    for (int w = 0; w < 4; w++) r.out[l][w] = r.in[l][w] = 15;
  for (int key = 0; key < keys; key++) {
    c.new_key(rng);
    c.make_inverse();
    const Texts texts(c, s);
    const uint32_t n = texts.count;
    std::vector<Seen> out((size_t)LAYERS * 4, Seen(c.N)), in((size_t)LAYERS * 4, Seen(c.N));
    for (uint32_t i = 0; i < n; i++) {
      uint16_t state[4], after[4 * LAYERS];
      texts.get(i, state);
      for (int w = 0; w < 4; w++) in[(size_t)w].add(state[w]);
      c.encrypt(state, after);
      for (int l = 0; l < LAYERS; l++) {
        for (int w = 0; w < 4; w++) out[(size_t)(4 * l + w)].add(after[4 * l + w]);
        if (l + 1 < LAYERS) {
          uint16_t next[4];
          memcpy(next, &after[4 * l], sizeof next);
          c.mixing(next, l);
          for (int w = 0; w < 4; w++) in[(size_t)(4 * (l + 1) + w)].add(next[w]);
        }
      }
    }
    for (int l = 0; l < LAYERS; l++)
      for (int w = 0; w < 4; w++) {
        r.out[l][w] &= out[(size_t)(4 * l + w)].letters(n);
        r.in[l][w] &= in[(size_t)(4 * l + w)].letters(n);
      }
  }
  r.ciphertext = r.last_input = 0;
  for (int l = 0; l < LAYERS; l++) {
    if (r.out[l][0] || r.out[l][1] || r.out[l][2] || r.out[l][3]) r.ciphertext = l + 1;
    if (r.in[l][0] || r.in[l][1] || r.in[l][2] || r.in[l][3]) r.last_input = l + 1;
  }
  return r;
}

void print(const Reach &r)
{
  printf("      output of layer 0 .. %d:", LAYERS - 1);
  for (int l = 0; l < LAYERS; l++) printf(" %c%c%c%c", letter(r.out[l][0]), letter(r.out[l][1]), letter(r.out[l][2]), letter(r.out[l][3]));
  printf("\n      input of layer 0 .. %d: ", LAYERS - 1);
  for (int l = 0; l < LAYERS; l++) printf(" %c%c%c%c", letter(r.in[l][0]), letter(r.in[l][1]), letter(r.in[l][2]), letter(r.in[l][3]));
  printf("\n");
}

// The reach of every structure: [mixing][one permutation for a layer][structure] = { the most layers of a core that
// shows a letter in a ciphertext word, the most layers of a core that shows one in an input word of its last layer }.
int found[KINDS][2][STRUCTURES][2];

void survey(Kind k, bool shared)
{
  printf("\n%s, %s\n", name(k), shared ? "one permutation for a layer" : "a permutation for every layer and word");
  for (int s = 0; s < STRUCTURES; s++) {
    found[k][shared][s][0] = found[k][shared][s][1] = -1;
    if (k == XORMIX && (s == INPUT_PIECE || s == FIRST_LAYER_PIECE)) continue;   // a word is one piece
    if (k == QUARTER && (s == WORDS_02 || s == WORDS_03)) continue;              // as the words 0 and 1
    const bool two = s == WORDS_01 || s == WORDS_02 || s == WORDS_03;
    const int bits = s == WORDS_012 ? 8 : two ? (k == QUARTER ? 12 : 8) : 16;
    const Reach r = reach(k, bits, shared, (Structure)s, s == WORDS_012 || bits == 12 ? 3 : 12);
    printf("  %s (words of %d bits): a letter in the ciphertexts of a core of up to %d layers, at the input of the last layer of a\n"
           "  core of up to %d layers\n", structure_name((Structure)s), bits, r.ciphertext, r.last_input);
    print(r);
    found[k][shared][s][0] = r.ciphertext;
    found[k][shared][s][1] = r.last_input;
  }
}

// The guess through the last layer: the XOR of one input word of the last layer over a structure of one word,
// rebuilt with the right inverse and with wrong ones.
void last_layer_guess(Kind k, bool shared, int layers, int word)
{
  const int bits = 16, structures = 12, wrong = 20;
  Core c(k, bits, layers, shared);
  int right_zero = 0, wrong_zero = 0;
  std::vector<uint16_t> guess(c.N), ct(c.N);
  for (int i = 0; i < structures; i++) {
    c.new_key(rng);
    c.make_inverse();
    const Texts texts(c, ONE_WORD);
    for (uint32_t x = 0; x < c.N; x++) {
      uint16_t state[4];
      texts.get(x, state);
      c.encrypt(state);
      ct[x] = state[word];
    }
    uint16_t sum = 0;
    for (uint32_t x = 0; x < c.N; x++) sum ^= c.inverse_table(layers - 1, word)[ct[x]];
    right_zero += sum == 0;
    for (int g = 0; g < wrong; g++) {
      Core::random_permutation(rng, guess.data(), c.N);
      sum = 0;
      for (uint32_t x = 0; x < c.N; x++) sum ^= guess[ct[x]];
      wrong_zero += sum == 0;
    }
  }
  printf("  %s, %s, %d layers, word %d: zero XOR under the right guess in %d of %d structures, under wrong guesses in %d of %d\n",
         name(k), shared ? "one permutation for a layer" : "a permutation for every layer and word", layers, word, right_zero, structures,
         wrong_zero, structures * wrong);
  check(right_zero == structures && wrong_zero <= 1, "the guess through the last layer does not stand out");
}

}  // namespace

int main()
{
  printf("Design study for format 5.3.0: integral structures in the scaled model. For the four words of the block, at the\n"
         "output and at the input of every layer: C constant, A every value equally often, E every value an even number of\n"
         "times, Z the values XOR to zero, . none; what every key and structure tried shows.\n");
  for (int k = 0; k < KINDS; k++)
    for (int shared = 0; shared < 2; shared++) survey((Kind)k, shared != 0);

  printf("\nThe guess through the last layer, words of 16 bits, structures of one word, for the deepest core that has Z at the\n"
         "input of its last layer:\n");
  for (int k = 0; k < KINDS; k++)
    for (int shared = 0; shared < 2; shared++) {
      const int layers = found[k][shared][ONE_WORD][1];
      const Reach r = reach((Kind)k, 16, shared != 0, ONE_WORD, 4);
      int word = 0;
      while (word < 3 && r.in[layers - 1][word] != 1) word++;   // exactly Z: behind the last layer nothing shows
      last_layer_guess((Kind)k, shared != 0, layers, word);
    }

  // The reach as this program finds it: layers with a letter in the ciphertexts, and at the input of the last layer.
  static const int expect[KINDS][2][STRUCTURES][2] = {
    { { { 3, 4 }, { 4, 5 }, { 3, 4 }, { 3, 4 }, { 4, 5 }, { 2, 2 }, { 3, 3 } },
      { { 3, 4 }, { 4, 5 }, { 3, 4 }, { 3, 4 }, { 4, 5 }, { 2, 2 }, { 3, 3 } } },
    { { { 2, 3 }, { 2, 3 }, { -1, -1 }, { -1, -1 }, { 2, 3 }, { 1, 1 }, { 2, 2 } },
      { { 2, 3 }, { 2, 3 }, { -1, -1 }, { -1, -1 }, { 2, 3 }, { 1, 1 }, { 2, 2 } } },
    { { { 2, 3 }, { 3, 3 }, { 3, 3 }, { 3, 3 }, { 3, 4 }, { -1, -1 }, { -1, -1 } },
      { { 3, 4 }, { 3, 4 }, { 3, 4 }, { 3, 4 }, { 4, 5 }, { -1, -1 }, { -1, -1 } } },
  };
  bool as_written = true;
  for (int k = 0; k < KINDS; k++)
    for (int shared = 0; shared < 2; shared++)
      for (int st = 0; st < STRUCTURES; st++)
        as_written = as_written && found[k][shared][st][0] == expect[k][shared][st][0] && found[k][shared][st][1] == expect[k][shared][st][1];
  check(as_written, "the reach of an integral structure is not the one written down");

  if (!failures) printf("\nok: the reach of the integral structures is the one written down\n");
  return failures ? 1 : 0;
}
