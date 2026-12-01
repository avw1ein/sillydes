// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// The structure of the core of format 5.3.0, on the real cipher: seven AES-128 layers with one key
// for a layer, whitening before every layer and after the last, and the quarter shuffle between the
// layers. A word is 16 bytes, a piece 4 bytes of a word, one column of its AES state; the shuffle
// sends piece p of word w to piece p of word w ^ p. Three facts that the analysis of the bare core
// rests on, each with a control, followed through the layers with the project's Aes128 and the
// whitening derived as the cipher derives it:
//
// 1. The first layer. Two plaintexts that agree in every word but w, and whose outputs of layer 0
//    differ in piece p of word w only, differ at the input of layer 1 in piece p of word w ^ p and
//    nowhere else; at the input of layer 2 in all four words, one piece each; from layer 3 on in all
//    sixteen pieces. The words that differ at the input of layers 0 to 6 number 1 1 4 4 4 4 4, the
//    pieces 4 1 4 16 16 16 16. Such a pair is made from the key of layer 0 and the word w of W_0,
//    256 bits, and nothing else: the other words of the plaintext are held equal. The control is a
//    pair whose outputs of layer 0 differ in all four pieces of word w: 1 4 4 4 4 4 4 words and
//    4 4 16 16 16 16 16 pieces, four words at the input of layer 1.
// 2. The last layer. The ciphertext word v is AES under the key of layer 6, with W_6[v] and W_7[v],
//    of the four pieces p of the words v ^ p of the output of layer 5. Two texts whose outputs of
//    layer 5 agree in exactly those four pieces agree in exactly the ciphertext word v; the control,
//    two texts whose outputs of layer 5 agree in exactly one word, agree in no ciphertext word. No
//    word of the output of layer 5 is seen through fewer than all four ciphertext words, so a guess
//    through the last layer is the key of layer 6 and all of W_7, 640 bits.
// 3. One key for a layer. Two words of one text whose inputs to the AES of a layer are equal have
//    equal outputs of that layer; the control, two random words, do not.
//
// The walk uses its own copy of the quarter shuffle, written from its definition, and derives the
// whitening itself with Hmac512; it must give the same block as SillyAesCipher::encrypt_block, and
// decrypt_block must give the plaintext back, or the walk says nothing about the cipher.
//
// Not part of the program or of the default tests: -DSILLYDES_ANALYSIS_TOOLS=ON, target check_analysis.

#include <cstdio>
#include <cstring>
#include <random>

#include "aes.h"
#include "sha512.h"
#include "sillyaes_cipher.h"

namespace {

enum { WORDS = 4, PIECES = 4, WORD = 16, PIECE = 4, BLOCK = 64 };

// Piece p of word w goes to piece p of word w ^ p.
void shuffle(uint8_t *b)
{
  uint8_t t[BLOCK];
  for (int w = 0; w < WORDS; w++)
    for (int p = 0; p < PIECES; p++) memcpy(t + WORD * (w ^ p) + PIECE * p, b + WORD * w + PIECE * p, PIECE);
  memcpy(b, t, BLOCK);
}

void xor64(uint8_t *b, const uint8_t *w)
{
  for (int i = 0; i < BLOCK; i++) b[i] ^= w[i];
}

bool piece_differs(const uint8_t *a, const uint8_t *b, int w, int p)
{
  return memcmp(a + WORD * w + PIECE * p, b + WORD * w + PIECE * p, PIECE) != 0;
}

bool word_differs(const uint8_t *a, const uint8_t *b, int w)
{
  return memcmp(a + WORD * w, b + WORD * w, WORD) != 0;
}

int words_differing(const uint8_t *a, const uint8_t *b)
{
  int n = 0;
  for (int w = 0; w < WORDS; w++) n += word_differs(a, b, w);
  return n;
}

int pieces_differing(const uint8_t *a, const uint8_t *b)
{
  int n = 0;
  for (int w = 0; w < WORDS; w++)
    for (int p = 0; p < PIECES; p++) n += piece_differs(a, b, w, p);
  return n;
}

// Every byte of piece p of the word at `word` changes.
void change_piece(uint8_t *word, int p, std::mt19937_64 &rng)
{
  for (int i = 0; i < PIECE; i++) word[PIECE * p + i] ^= (uint8_t)(rng() | 1);
}

// One instance of the core: seven random AES keys, a random mask key, and the whitening derived as the cipher does.
struct Instance {
  uint8_t aeskey[AES_LAYERS][16], maskkey[64], white[AES_LAYERS + 1][BLOCK];
  Aes128 aes[AES_LAYERS];

  explicit Instance(std::mt19937_64 &rng)
  {
    for (int l = 0; l < AES_LAYERS; l++)
      for (int i = 0; i < 16; i++) aeskey[l][i] = (uint8_t)rng();
    for (int i = 0; i < 64; i++) maskkey[i] = (uint8_t)rng();
    for (int l = 0; l < AES_LAYERS; l++) aes[l].setkey(aeskey[l]);
    static const char label[] = FORMAT_NAME_530 " white";
    uint8_t msg[sizeof label];
    memcpy(msg, label, sizeof label - 1);
    Hmac512 mac(maskkey, 64);
    for (int j = 0; j <= AES_LAYERS; j++) {
      msg[sizeof label - 1] = (uint8_t)j;
      mac.mac(msg, sizeof msg, white[j]);
    }
  }

  // The core on a plaintext, with the state at the input of every layer recorded.
  void walk(uint8_t *b, uint8_t (*in)[BLOCK]) const
  {
    for (int l = 0; l < AES_LAYERS; l++) {
      memcpy(in[l], b, BLOCK);
      xor64(b, white[l]);
      aes[l].layer(b, true);
      if (l < AES_LAYERS - 1) shuffle(b);
    }
    xor64(b, white[AES_LAYERS]);
  }

  // Both ways through the cipher class.
  bool same_as_cipher(const uint8_t *plain, const uint8_t *cipher) const
  {
    uint8_t chk[BLOCK];
    memcpy(chk, plain, BLOCK);
    SillyAesCipher c(aeskey, maskkey);
    c.encrypt_block(chk);
    if (memcmp(chk, cipher, BLOCK) != 0) return false;
    c.decrypt_block(chk);
    return memcmp(chk, plain, BLOCK) == 0;
  }
};

struct Walk {
  int words_in[AES_LAYERS], pieces_in[AES_LAYERS];  // words and pieces that differ at the input of each layer
  bool only_the_piece;                               // at the input of layer 1 the difference is piece p of word w ^ p and nothing else
  bool one_word_in_plain;                            // the plaintexts differ in word w only
  bool same_as_cipher;
};

// Two outputs of layer 0 that differ in piece p of word w (or, for the control, in all four pieces), taken
// back to word w of the plaintexts with the key of layer 0 and W_0[w] only; the other words are equal.
Walk walk(std::mt19937_64 &rng, bool one_piece)
{
  Instance in(rng);
  const int w = (int)(rng() % WORDS), p = (int)(rng() % PIECES);
  uint8_t y[2][WORD], m[2][BLOCK], in_l[2][AES_LAYERS][BLOCK];
  for (int i = 0; i < WORD; i++) y[0][i] = (uint8_t)rng();
  memcpy(y[1], y[0], WORD);
  for (int q = 0; q < PIECES; q++)
    if (!one_piece || q == p) change_piece(y[1], q, rng);
  for (int i = 0; i < BLOCK; i++) m[0][i] = (uint8_t)rng();
  memcpy(m[1], m[0], BLOCK);
  for (int t = 0; t < 2; t++) {
    uint8_t x[WORD];
    memcpy(x, y[t], WORD);
    in.aes[0].block(x, false);
    for (int i = 0; i < WORD; i++) m[t][WORD * w + i] = (uint8_t)(x[i] ^ in.white[0][WORD * w + i]);
  }

  Walk r;
  r.one_word_in_plain = words_differing(m[0], m[1]) == 1 && word_differs(m[0], m[1], w);
  uint8_t c[2][BLOCK];
  for (int t = 0; t < 2; t++) {
    memcpy(c[t], m[t], BLOCK);
    in.walk(c[t], in_l[t]);
  }
  for (int l = 0; l < AES_LAYERS; l++) {
    r.words_in[l] = words_differing(in_l[0][l], in_l[1][l]);
    r.pieces_in[l] = pieces_differing(in_l[0][l], in_l[1][l]);
  }
  r.only_the_piece = r.pieces_in[1] == 1 && piece_differs(in_l[0][1], in_l[1][1], w ^ p, p);
  r.same_as_cipher = in.same_as_cipher(m[0], c[0]) && in.same_as_cipher(m[1], c[1]);
  return r;
}

struct LastLayer {
  int equal_words;      // ciphertext words in which the two texts agree
  bool the_word;        // they agree in word v
  bool same_as_cipher;  // both ciphertexts are what encrypt_block gives for the plaintexts
};

// Two outputs of layer 5 that agree in piece p of word v ^ p for every p (feed_v), or in all four pieces of word v only.
LastLayer last_layer(std::mt19937_64 &rng, bool feed_v)
{
  Instance in(rng);
  const int v = (int)(rng() % WORDS);
  uint8_t z[2][BLOCK], c[2][BLOCK];
  for (int i = 0; i < BLOCK; i++) z[0][i] = (uint8_t)rng();
  memcpy(z[1], z[0], BLOCK);
  for (int w = 0; w < WORDS; w++)
    for (int p = 0; p < PIECES; p++)
      if (!(feed_v ? w == (v ^ p) : w == v)) change_piece(z[1] + WORD * w, p, rng);

  LastLayer r;
  r.same_as_cipher = true;
  for (int t = 0; t < 2; t++) {
    memcpy(c[t], z[t], BLOCK);
    shuffle(c[t]);
    xor64(c[t], in.white[AES_LAYERS - 1]);
    in.aes[AES_LAYERS - 1].layer(c[t], true);
    xor64(c[t], in.white[AES_LAYERS]);

    uint8_t m[BLOCK];  // back through layers 5 to 0 to the plaintext
    memcpy(m, z[t], BLOCK);
    for (int l = AES_LAYERS - 2; l >= 0; l--) {
      in.aes[l].layer(m, false);
      xor64(m, in.white[l]);
      if (l > 0) shuffle(m);
    }
    r.same_as_cipher = r.same_as_cipher && in.same_as_cipher(m, c[t]);
  }
  r.equal_words = WORDS - words_differing(c[0], c[1]);
  r.the_word = !word_differs(c[0], c[1], v);
  return r;
}

// At every layer: a random input in which word w2 is set so that its AES input equals that of word w. Returns
// the layers at which the two output words are equal; the control takes word w2 as it comes.
int equal_words_out(std::mt19937_64 &rng, bool equal_in)
{
  Instance in(rng);
  const int w = (int)(rng() % WORDS), w2 = (int)((w + 1 + rng() % (WORDS - 1)) % WORDS);
  int layers = 0;
  for (int l = 0; l < AES_LAYERS; l++) {
    uint8_t s[BLOCK];
    for (int i = 0; i < BLOCK; i++) s[i] = (uint8_t)rng();
    if (equal_in)
      for (int i = 0; i < WORD; i++)
        s[WORD * w2 + i] = (uint8_t)(s[WORD * w + i] ^ in.white[l][WORD * w + i] ^ in.white[l][WORD * w2 + i]);
    xor64(s, in.white[l]);
    in.aes[l].layer(s, true);
    layers += memcmp(s + WORD * w, s + WORD * w2, WORD) == 0;
  }
  return layers;
}

}  // namespace

int main()
{
  static const int words[AES_LAYERS] = { 1, 1, 4, 4, 4, 4, 4 }, pieces[AES_LAYERS] = { 4, 1, 4, 16, 16, 16, 16 };
  static const int words_control[AES_LAYERS] = { 1, 4, 4, 4, 4, 4, 4 }, pieces_control[AES_LAYERS] = { 4, 4, 16, 16, 16, 16, 16 };
  const int trials = 400;
  std::mt19937_64 rng(20261201);
  int fail = 0;

  // 1. The first layer.
  int piece_ok = 0, word_ok = 0;
  for (int n = 0; n < trials; n++) {
    Walk r = walk(rng, true);
    bool ok = r.same_as_cipher && r.one_word_in_plain && r.only_the_piece;
    for (int l = 0; l < AES_LAYERS; l++) ok = ok && r.words_in[l] == words[l] && r.pieces_in[l] == pieces[l];
    piece_ok += ok;
    if (!ok) {
      fprintf(stderr, "FAIL: trial %d: cipher %d one word %d the piece %d; words", n, r.same_as_cipher, r.one_word_in_plain, r.only_the_piece);
      for (int l = 0; l < AES_LAYERS; l++) fprintf(stderr, " %d", r.words_in[l]);
      fprintf(stderr, ", pieces");
      for (int l = 0; l < AES_LAYERS; l++) fprintf(stderr, " %d", r.pieces_in[l]);
      fprintf(stderr, "\n");
    }
    r = walk(rng, false);
    ok = r.same_as_cipher && r.one_word_in_plain;
    for (int l = 0; l < AES_LAYERS; l++) ok = ok && r.words_in[l] == words_control[l] && r.pieces_in[l] == pieces_control[l];
    word_ok += ok;
  }
  if (piece_ok == trials && word_ok == trials)
    printf("ok: %d random keys, words and pieces: a pair made with the key of layer 0 and one word of W_0, whose outputs of layer 0\n"
           "    differ in one piece, differs at the input of layers 0 to 6 in 1 1 4 4 4 4 4 words and 4 1 4 16 16 16 16 pieces, at\n"
           "    the input of layer 1 in piece p of word w ^ p only; control, %d pairs that differ in all four pieces of the word:\n"
           "    1 4 4 4 4 4 4 words and 4 4 16 16 16 16 16 pieces; every walk equals encrypt_block and decrypt_block gives it back\n",
           trials, trials);
  else {
    fail++;
    fprintf(stderr, "FAIL: first layer: %d of %d one-piece pairs and %d of %d controls as expected\n", piece_ok, trials, word_ok, trials);
  }

  // 2. The last layer.
  int feed_ok = 0, feed_control = 0;
  for (int n = 0; n < trials; n++) {
    LastLayer r = last_layer(rng, true);
    feed_ok += r.same_as_cipher && r.equal_words == 1 && r.the_word;
    r = last_layer(rng, false);
    feed_control += r.same_as_cipher && r.equal_words == 0;
  }
  if (feed_ok == trials && feed_control == trials)
    printf("ok: %d pairs whose outputs of layer 5 agree in piece p of word v ^ p for every p, and in nothing else, agree in the\n"
           "    ciphertext word v only; control, %d pairs whose outputs of layer 5 agree in one whole word only: no ciphertext word\n"
           "    agrees; every ciphertext equals encrypt_block\n", trials, trials);
  else {
    fail++;
    fprintf(stderr, "FAIL: last layer: %d of %d pairs keep exactly word v, %d of %d controls keep none\n", feed_ok, trials, feed_control, trials);
  }

  // 3. One key for a layer.
  int same_key = 0, same_key_control = 0;
  for (int n = 0; n < trials; n++) {
    same_key += equal_words_out(rng, true) == AES_LAYERS;
    same_key_control += equal_words_out(rng, false) == 0;
  }
  if (same_key == trials && same_key_control == trials)
    printf("ok: at every layer of %d random instances two words with equal AES inputs have equal outputs; control, %d random\n"
           "    texts: no two words agree\n", trials, trials);
  else {
    fail++;
    fprintf(stderr, "FAIL: one key for a layer: %d of %d instances at all layers, %d of %d controls at none\n", same_key, trials, same_key_control, trials);
  }
  return fail ? 1 : 0;
}
