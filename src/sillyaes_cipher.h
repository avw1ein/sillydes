// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include "aes.h"
#include "common.h"
#include "sha512.h"

// The cipher of format 5.3.0: a 512-bit wide block of four 128-bit words. The core is AES_LAYERS
// layers of AES-128, one key for a layer, with a whitening block XORed before every layer and after
// the last, and the quarter shuffle between the layers. It is wrapped in CBC with a per-block XEX
// tweak. Whitening and tweak are HMAC-SHA-512 under the mask key, which depends on every key bit and
// on the salt (keys.h).
class SillyAesCipher {
public:
  SillyAesCipher(const uint8_t aeskey[AES_LAYERS][16], const uint8_t maskkey[64]);
  ~SillyAesCipher();

  void encrypt_block(uint8_t *b) const;
  void decrypt_block(uint8_t *b) const;

  // Per-block 512-bit XEX mask: a PRF of the mask key and the block index.
  void tweak(uint64_t index, uint8_t out[64]) const;

  // In place; n must be a multiple of 64.
  void cbc_encrypt(uint8_t *p, size_t n, const uint8_t *iv) const;
  void cbc_decrypt(uint8_t *p, size_t n, const uint8_t *iv) const;

private:
  Aes128 aes_[AES_LAYERS];
  uint8_t white_[AES_LAYERS + 1][64];
  Hmac512 maskmac_;  // keyed once; pad states are reused for every block
};

// The keyless mixing between the layers, on a block of 64 bytes. A word is 16 bytes and has four
// pieces of 4 bytes, the columns of its AES state; piece p of word w goes to piece p of word w ^ p,
// so every word keeps one piece and gets one from each of the other three. Its own inverse.
void quarter_shuffle(uint8_t *b);

// In place. Random fill plus a masked length byte, always at least one byte of padding; unpad
// wipes the bytes it removes.
void pad64(Buf &b, uint8_t lenmask);
void unpad64(Buf &b, uint8_t lenmask);
