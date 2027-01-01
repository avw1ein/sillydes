// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#include "sillyaes_cipher.h"
#include "tweak_ring.h"

#include <cstring>

namespace {

void xor64(uint8_t *b, const uint8_t *w)
{
  for (int i = 0; i < 64; i++) b[i] ^= w[i];
}

const char WHITE_LABEL[] = FORMAT_NAME_530 " white";
const char TWEAK_LABEL[] = FORMAT_NAME_530 " tweak";

}  // namespace

void quarter_shuffle(uint8_t *b)
{
  for (int p = 1; p < 4; p++)
    for (int w = 0; w < 4; w++) {
      if ((w ^ p) < w) continue;  // every pair of words once
      uint8_t *x = b + 16 * w + 4 * p, *y = b + 16 * (w ^ p) + 4 * p;
      for (int i = 0; i < 4; i++) {
        uint8_t t = x[i];
        x[i] = y[i];
        y[i] = t;
      }
    }
}

// The whitening block of layer j, and the one after the last layer, is HMAC under the mask key of
// "SillyDES 5.3.0 white" and the byte j: one call for 64 bytes.
SillyAesCipher::SillyAesCipher(const uint8_t aeskey[AES_LAYERS][16], const uint8_t maskkey[64])
  : maskmac_(maskkey, 64)
{
  for (int l = 0; l < AES_LAYERS; l++) aes_[l].setkey(aeskey[l]);
  uint8_t msg[sizeof WHITE_LABEL];
  memcpy(msg, WHITE_LABEL, sizeof WHITE_LABEL - 1);
  for (int j = 0; j <= AES_LAYERS; j++) {
    msg[sizeof WHITE_LABEL - 1] = (uint8_t)j;
    maskmac_.mac(msg, sizeof msg, white_[j]);
  }
}

SillyAesCipher::~SillyAesCipher()
{
  wipe(white_, sizeof white_);
}

// HMAC under the mask key of "SillyDES 5.3.0 tweak" and the block index as 8 bytes, most significant first.
void SillyAesCipher::tweak(uint64_t index, uint8_t out[64]) const
{
  uint8_t msg[sizeof TWEAK_LABEL - 1 + 8];
  memcpy(msg, TWEAK_LABEL, sizeof TWEAK_LABEL - 1);
  for (int k = 0; k < 8; k++) msg[sizeof TWEAK_LABEL - 1 + k] = (uint8_t)(index >> (56 - 8 * k));
  maskmac_.mac(msg, sizeof msg, out);
}

// Per layer: XOR, AES, and the quarter shuffle between layers; final XOR.
void SillyAesCipher::encrypt_block(uint8_t *b) const
{
  for (int l = 0; l < AES_LAYERS; l++) {
    xor64(b, white_[l]);
    aes_[l].layer(b, true);
    if (l < AES_LAYERS - 1) quarter_shuffle(b);
  }
  xor64(b, white_[AES_LAYERS]);
}

void SillyAesCipher::decrypt_block(uint8_t *b) const
{
  xor64(b, white_[AES_LAYERS]);
  for (int l = AES_LAYERS - 1; l >= 0; l--) {
    if (l < AES_LAYERS - 1) quarter_shuffle(b);
    aes_[l].layer(b, false);
    xor64(b, white_[l]);
  }
}

// CBC around all layers, with an XEX tweak per block: every block is its own permutation instance,
// and no single layer sees a known input difference.
namespace {

void tweaks_of(const void *cipher, uint64_t first, size_t count, uint8_t *out)
{
  for (size_t i = 0; i < count; i++) ((const SillyAesCipher *)cipher)->tweak(first + i, out + 64 * i);
}

void encrypt_run(const void *cipher, uint8_t *p, size_t blocks, const uint8_t *tw, uint8_t *prev)
{
  for (size_t b = 0; b < blocks; b++, p += 64, tw += 64) {
    for (int i = 0; i < 64; i++) p[i] ^= prev[i] ^ tw[i];
    ((const SillyAesCipher *)cipher)->encrypt_block(p);
    for (int i = 0; i < 64; i++) p[i] ^= tw[i];
    memcpy(prev, p, 64);
  }
}

void decrypt_run(const void *cipher, uint8_t *p, size_t blocks, const uint8_t *tw, uint8_t *prev)
{
  uint8_t cur[64];
  for (size_t b = 0; b < blocks; b++, p += 64, tw += 64) {
    memcpy(cur, p, 64);
    for (int i = 0; i < 64; i++) p[i] ^= tw[i];
    ((const SillyAesCipher *)cipher)->decrypt_block(p);
    for (int i = 0; i < 64; i++) p[i] ^= prev[i] ^ tw[i];
    memcpy(prev, cur, 64);
  }
}

}  // namespace

void SillyAesCipher::cbc_encrypt(uint8_t *p, size_t n, const uint8_t *iv, unsigned workers) const
{
  const TweakedCipher c = { this, 64, tweaks_of, encrypt_run };
  tweaked_cbc(c, p, n, iv, workers);
}

void SillyAesCipher::cbc_decrypt(uint8_t *p, size_t n, const uint8_t *iv, unsigned workers) const
{
  const TweakedCipher c = { this, 64, tweaks_of, decrypt_run };
  tweaked_cbc(c, p, n, iv, workers);
}

// The last byte holds the number of data bytes in the last block, 0 to 63, in its low six bits and
// random bits above them, XORed with the mask; the bytes between the data and it are random.
void pad64(Buf &b, uint8_t lenmask)
{
  size_t cnt = b.size() % 64, len = b.size();
  const size_t padded = checked_add(len - cnt, 64);
  b.reserve(padded);
  b.resize(padded);
  randbytes(&b[len], 64 - cnt);
  b[b.size() - 1] = (uint8_t)(((b[b.size() - 1] & 0xC0) | cnt) ^ lenmask);
}

void unpad64(Buf &b, uint8_t lenmask)
{
  size_t cnt = (uint8_t)(b[b.size() - 1] ^ lenmask) & 63;
  size_t len = b.size() - 64 + cnt;
  wipe(b.data() + len, b.size() - len);
  b.resize(len);
}
