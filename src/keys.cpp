// SPDX-License-Identifier: MIT
// Copyright (c) 1993-1994, 2026 Andy van Wezel

#include "keys.h"

#include <cstring>

#include "kdf.h"
#include "platform.h"
#include "sha512.h"
#include "text.h"

namespace {

// All ones if a < b (unsigned, the whole range), else zero.
uint32_t below(uint32_t a, uint32_t b)
{
  return 0u - (((~a & b) | (~(a ^ b) & (a - b))) >> 31);
}

uint8_t length_mask(const uint8_t key[NL][8])
{
  uint8_t m = 0;
  for (int n = 0, k = 1; n < NL; n += 2, k += 2) {
    for (int i = 0; i < 8; i++) m ^= key[n][i] & 0x7F;
    for (int i = 0; i < 8; i++) m ^= (uint8_t)(key[k][i] << 1);
  }
  return m;
}

// PC-1 of FIPS 46: the 56 key bits, parity bits left out, as the halves C and D of the key schedule.
const uint8_t PC1[56] = {
  57, 49, 41, 33, 25, 17,  9,  1, 58, 50, 42, 34, 26, 18,
  10,  2, 59, 51, 43, 35, 27, 19, 11,  3, 60, 52, 44, 36,
  63, 55, 47, 39, 31, 23, 15,  7, 62, 54, 46, 38, 30, 22,
  14,  6, 61, 53, 45, 37, 29, 21, 13,  5, 28, 20, 12,  4
};

// 1 if the 28-bit half repeats with a period that divides 4, else 0.
uint64_t period_four(uint64_t h)
{
  uint64_t diff = h ^ (((h << 4) | (h >> 24)) & 0xFFFFFFFull);
  return ((diff | (0u - diff)) >> 63) ^ 1;
}

}  // namespace

// The round keys are rotations of C and D, so a key has at most four different round keys exactly when
// both halves have a period that divides 4: 16 x 16 = 256 settings of the 56 key bits (times 256
// parity settings), which are the 4 weak keys (one round key), the 12 semi-weak keys (two) and 240
// keys with four round keys, each used four times; the 48 "possibly weak" keys of the published list
// are among the last. An exhaustive search over all 2^28 halves finds no other key with four or fewer.
bool has_weak_key(const uint8_t key[NL][8])
{
  uint64_t hit = 0;
  for (int n = 0; n < NL; n++) {
    uint64_t c = 0, d = 0;
    for (int i = 0; i < 28; i++) {
      c = (c << 1) | ((key[n][(PC1[i] - 1) / 8] >> (7 - (PC1[i] - 1) % 8)) & 1);
      d = (d << 1) | ((key[n][(PC1[28 + i] - 1) / 8] >> (7 - (PC1[28 + i] - 1) % 8)) & 1);
    }
    hit |= period_four(c) & period_four(d);
  }
  return value_barrier((uint32_t)hit) != 0;
}

// The value of a hexadecimal digit, with bit 8 set if c is none. Key digits are secret, so there is
// no branch and no table index on c (STRUCTURE.md section 12).
uint32_t hex_digit(uint8_t c)
{
  uint32_t x = c;
  uint32_t is_digit = below(x - '0', 10);           // '0'-'9' (below '0' the difference wraps and is large)
  uint32_t is_letter = below((x | 0x20) - 'a', 6);  // 'a'-'f' and 'A'-'F'
  uint32_t v = ((x - '0') & is_digit) | ((((x | 0x20) - 'a') + 10) & is_letter);
  return value_barrier(v | (~(is_digit | is_letter) & 0x100));
}

KeyInput::~KeyInput()
{
  wipe(key, sizeof key);
}

KeyMaterial::~KeyMaterial()
{
  wipe(key, sizeof key);
  wipe(mackey, sizeof mackey);
  wipe(&lenmask, sizeof lenmask);  // not a plain store: the compiler drops one to an object that ends here
}

KeyMaterial530::~KeyMaterial530()
{
  wipe(aeskey, sizeof aeskey);
  wipe(maskkey, sizeof maskkey);
  wipe(mackey, sizeof mackey);
  wipe(&lenmask, sizeof lenmask);  // not a plain store: the compiler drops one to an object that ends here
}

// The file is read through readsecretfile, so no stdio buffer holds a copy of the key text, and the
// SecretBuf keeps it in locked memory and wipes it on every path out of here, errors included. Lines
// may end in LF, CR LF or CR.
void readkeyfile(const std::string &name, uint8_t key[NL][8])
{
  SecretBuf f = readsecretfile(name);
  f.resize(decode_text(f.data(), f.size()));
  const size_t size = f.size();
  size_t pos = 0;
  for (int n = 0; n < NL; n++) {
    size_t tok = 0, len = 0;
    while (pos < size) {
      size_t end = pos;
      while (end < size && f[end] != '\n' && f[end] != '\r') end++;
      size_t s = pos;
      while (s < end && (f[s] == ' ' || f[s] == '\t')) s++;
      size_t t = s;
      while (t < end && f[t] != ' ' && f[t] != '\t') t++;
      pos = end < size ? end + 1 : end;
      if (t > s && f[s] != ';') { tok = s; len = t - s; break; }
    }
    errarg = name;  // never echo key material
    if (len != 16) errorexit(5);
    uint32_t bad = 0;
    for (int i = 0; i < 16; i += 2) {
      uint32_t hi = hex_digit(f[tok + i]), lo = hex_digit(f[tok + i + 1]);
      bad |= hi | lo;
      key[n][i / 2] = (uint8_t)((hi << 4) | lo);
    }
    if (bad & 0x100) errorexit(5);
  }
}

namespace {

// What to tell the user about a phrase that cannot be used.
const char *fault_text(PhraseFault f)
{
  switch (f) {
    case PHRASE_NOT_UTF8: return "Phrase is not valid UTF-8 text.\n";
    case PHRASE_CONTROL:  return "Phrase holds a control character (a tab or an arrow key, for example).\n";
    case PHRASE_SHORT:    return "Phrase too short.\n";
    case PHRASE_LONG:     return "Phrase too long.\n";
    default:              return nullptr;
  }
}

}  // namespace

SecretBuf getphrase(bool confirm)
{
  SecretBuf s, again;
  bool tty = stdin_is_terminal();
  for (;;) {
    if (!read_secret_line("Enter key phrase (20 to 1000 characters): ", s)) { errarg = "phrase"; errorexit(10); }
    if (const char *fault = fault_text(canonical_phrase(s))) {
      write_message(MSG_ERR, fault);
      if (!tty) { errarg = "phrase"; errorexit(10); }
      continue;
    }
    if (confirm && tty) {
      if (!read_secret_line("Repeat key phrase: ", again)) { errarg = "phrase"; errorexit(10); }
      // The length of a canonical form is public; where two of one length differ is not.
      if (canonical_phrase(again) != PHRASE_OK || again.size() != s.size() || !ct_equal(again.data(), s.data(), s.size())) {
        write_message(MSG_ERR, "Phrases differ.\n");
        continue;
      }
    }
    break;
  }
  return s;
}

bool kdf_ok(const KdfParams &k)
{
  if (k.logm < 10 || k.logm > 21 || k.p < 1 || k.p > 8) return false;
  // Argon2i needs more passes than Argon2id for the same resistance, so a header cannot ask it for fewer than 3.
  if (k.variant == KDF_ARGON2ID) { if (k.t < 1 || k.t > 4) return false; }
  else if (k.variant == KDF_ARGON2I) { if (k.t < 3 || k.t > 8) return false; }
  else return false;
  return (1024ull << k.logm) <= MAX_KDF_BYTES;
}

bool kdf_written(const KdfParams &k)
{
  for (const KdfParams &w : { ARGON2ID_KDF, ARGON2I_KDF })
    if (k.logm == w.logm && k.t == w.t && k.p == w.p && k.variant == w.variant) return true;
  return false;
}

KeyMaterial derive_keys(const KeyInput &in, const uint8_t *salt, const KdfParams &kdf)
{
  KeyMaterial km;
  if (in.usephrase) {
    SecretBuf dk = argon2(kdf.variant, in.phrase.data(), in.phrase.size(), salt, SALT_LEN, 1u << kdf.logm, kdf.t, kdf.p, NL * 8 + sizeof km.mackey,
                          nullptr, 0, nullptr, 0, in.require_lock);
    memcpy(km.key, dk.data(), NL * 8);
    memcpy(km.mackey, dk.data() + NL * 8, sizeof km.mackey);
    wipe(dk.data(), dk.size());
  } else {
    memcpy(km.key, in.key, NL * 8);
    static const char label[] = FORMAT_NAME " mac";
    Hmac512(&km.key[0][0], NL * 8).mac((const uint8_t *)label, sizeof label - 1, km.mackey);
  }
  km.lenmask = length_mask(km.key);
  return km;
}

namespace {

// HMAC-SHA-512 under K of the label, the salt and, for the AES keys, the number of the layer.
void labelled(const Hmac512 &prf, const char *label, size_t label_len, const uint8_t *salt, int layer, uint8_t out[64])
{
  uint8_t msg[32 + SALT_LEN + 1];
  memcpy(msg, label, label_len);
  memcpy(msg + label_len, salt, SALT_LEN);
  size_t n = label_len + SALT_LEN;
  if (layer >= 0) msg[n++] = (uint8_t)layer;
  prf.mac(msg, n, out);
}

}  // namespace

// Format 5.3.0. The labels differ in the word after the name of the format, so the keys are outputs of
// one PRF under K at different inputs: the AES key of layer l is the first 16 bytes of
// HMAC(K, "SillyDES 5.3.0 aes" | salt | l), the mask key HMAC(K, "SillyDES 5.3.0 mask" | salt), the MAC
// key HMAC(K, "SillyDES 5.3.0 mac" | salt), and the mask of the length byte the first byte of
// HMAC(K, "SillyDES 5.3.0 pad" | salt). A phrase gives K as 64 bytes of Argon2 output.
KeyMaterial530 derive_keys_530(const KeyInput &in, const uint8_t *salt, const KdfParams &kdf)
{
  static const char aes[] = FORMAT_NAME_530 " aes", mask[] = FORMAT_NAME_530 " mask", mac[] = FORMAT_NAME_530 " mac", pad[] = FORMAT_NAME_530 " pad";
  KeyMaterial530 km;
  uint8_t K[NL * 8], out[64];
  if (in.usephrase) {
    SecretBuf dk = argon2(kdf.variant, in.phrase.data(), in.phrase.size(), salt, SALT_LEN, 1u << kdf.logm, kdf.t, kdf.p, sizeof K,
                          nullptr, 0, nullptr, 0, in.require_lock);
    memcpy(K, dk.data(), sizeof K);
    wipe(dk.data(), dk.size());
  } else {
    memcpy(K, in.key, sizeof K);
  }
  {
    const Hmac512 prf(K, sizeof K);
    for (int l = 0; l < AES_LAYERS; l++) {
      labelled(prf, aes, sizeof aes - 1, salt, l, out);
      memcpy(km.aeskey[l], out, sizeof km.aeskey[l]);
    }
    labelled(prf, mask, sizeof mask - 1, salt, -1, km.maskkey);
    labelled(prf, mac, sizeof mac - 1, salt, -1, km.mackey);
    labelled(prf, pad, sizeof pad - 1, salt, -1, out);
    km.lenmask = out[0];
  }
  wipe(K, sizeof K);
  wipe(out, sizeof out);
  return km;
}
