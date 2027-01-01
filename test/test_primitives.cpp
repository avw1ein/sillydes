// SPDX-License-Identifier: MIT
// Copyright (c) 1993-1994, 2026 Andy van Wezel
//
// Unit tests for the hash primitives, the block cipher and the handling of text from outside.
#define _CRT_SECURE_NO_WARNINGS  // getenv is fine here
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <new>
#include <algorithm>

#include "aes.h"
#include "aes_sbox_ct.h"
#include "armor.h"
#include "blake2b.h"
#include "common.h"
#include "container.h"
#include "crc32.h"
#include "des.h"
#include "des_sbox_ct.h"
#include "kdf.h"
#include "keys.h"
#include "platform.h"
#include "sillyaes_cipher.h"
#include "sillydes_cipher.h"
#include "sha512.h"
#include "test_os.h"
#include "text.h"
#include "text_reference.h"
#include "tweak_ring.h"
#include "unicode_tables.h"

static std::string hex(const uint8_t *p, size_t n)
{
  static const char d[] = "0123456789abcdef";
  std::string s;
  for (size_t i = 0; i < n; i++) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
  return s;
}

static void unhex(const char *s, uint8_t *out, size_t n)
{
  for (size_t i = 0; i < n; i++) {
    unsigned v = 0;
    for (int k = 0; k < 2; k++) {
      char c = s[2 * i + k];
      v = v * 16 + (unsigned)(c >= 'a' ? c - 'a' + 10 : c >= 'A' ? c - 'A' + 10 : c - '0');
    }
    out[i] = (uint8_t)v;
  }
}

static int fails;

// The sizes and the magic of format 5.2.0, for the tests of the DES core and of its container.
enum { IV_LEN = 256, HDR_LEN = 4 + 4 + SALT_LEN + IV_LEN };
static const char *const MAGIC = MAGIC_520;

// FIPS 46 S-boxes, the reference for the generated circuits in des_sbox_ct.h.
static const uint8_t fips_sbox[8][64] = {
  { 14,  4, 13,  1,  2, 15, 11,  8,  3, 10,  6, 12,  5,  9,  0,  7,
     0, 15,  7,  4, 14,  2, 13,  1, 10,  6, 12, 11,  9,  5,  3,  8,
     4,  1, 14,  8, 13,  6,  2, 11, 15, 12,  9,  7,  3, 10,  5,  0,
    15, 12,  8,  2,  4,  9,  1,  7,  5, 11,  3, 14, 10,  0,  6, 13 },
  { 15,  1,  8, 14,  6, 11,  3,  4,  9,  7,  2, 13, 12,  0,  5, 10,
     3, 13,  4,  7, 15,  2,  8, 14, 12,  0,  1, 10,  6,  9, 11,  5,
     0, 14,  7, 11, 10,  4, 13,  1,  5,  8, 12,  6,  9,  3,  2, 15,
    13,  8, 10,  1,  3, 15,  4,  2, 11,  6,  7, 12,  0,  5, 14,  9 },
  { 10,  0,  9, 14,  6,  3, 15,  5,  1, 13, 12,  7, 11,  4,  2,  8,
    13,  7,  0,  9,  3,  4,  6, 10,  2,  8,  5, 14, 12, 11, 15,  1,
    13,  6,  4,  9,  8, 15,  3,  0, 11,  1,  2, 12,  5, 10, 14,  7,
     1, 10, 13,  0,  6,  9,  8,  7,  4, 15, 14,  3, 11,  5,  2, 12 },
  {  7, 13, 14,  3,  0,  6,  9, 10,  1,  2,  8,  5, 11, 12,  4, 15,
    13,  8, 11,  5,  6, 15,  0,  3,  4,  7,  2, 12,  1, 10, 14,  9,
    10,  6,  9,  0, 12, 11,  7, 13, 15,  1,  3, 14,  5,  2,  8,  4,
     3, 15,  0,  6, 10,  1, 13,  8,  9,  4,  5, 11, 12,  7,  2, 14 },
  {  2, 12,  4,  1,  7, 10, 11,  6,  8,  5,  3, 15, 13,  0, 14,  9,
    14, 11,  2, 12,  4,  7, 13,  1,  5,  0, 15, 10,  3,  9,  8,  6,
     4,  2,  1, 11, 10, 13,  7,  8, 15,  9, 12,  5,  6,  3,  0, 14,
    11,  8, 12,  7,  1, 14,  2, 13,  6, 15,  0,  9, 10,  4,  5,  3 },
  { 12,  1, 10, 15,  9,  2,  6,  8,  0, 13,  3,  4, 14,  7,  5, 11,
    10, 15,  4,  2,  7, 12,  9,  5,  6,  1, 13, 14,  0, 11,  3,  8,
     9, 14, 15,  5,  2,  8, 12,  3,  7,  0,  4, 10,  1, 13, 11,  6,
     4,  3,  2, 12,  9,  5, 15, 10, 11, 14,  1,  7,  6,  0,  8, 13 },
  {  4, 11,  2, 14, 15,  0,  8, 13,  3, 12,  9,  7,  5, 10,  6,  1,
    13,  0, 11,  7,  4,  9,  1, 10, 14,  3,  5, 12,  2, 15,  8,  6,
     1,  4, 11, 13, 12,  3,  7, 14, 10, 15,  6,  8,  0,  5,  9,  2,
     6, 11, 13,  8,  1,  4, 10,  7,  9,  5,  0, 15, 14,  2,  3, 12 },
  { 13,  2,  8,  4,  6, 15, 11,  1, 10,  9,  3, 14,  5,  0, 12,  7,
     1, 15, 13,  8, 10,  3,  7,  4, 12,  5,  6, 11,  0, 14,  9,  2,
     7, 11,  4,  1,  9, 12, 14,  2,  0,  6, 10, 13, 15,  3,  5,  8,
     2,  1, 14,  7,  4, 10,  8, 13, 15, 12,  9,  0,  3,  5,  6, 11 }
};

// Evaluates generated S-box s+1 on the 6-bit input x (b1 is the top bit) in lane 0.
static int circuit_sbox(int s, int x)
{
  uint32_t b[6], o[4];
  for (int j = 0; j < 6; j++) b[j] = 0u - ((x >> (5 - j)) & 1u);
  switch (s) {
    case 0: des_sbox1(b[0], b[1], b[2], b[3], b[4], b[5], o[0], o[1], o[2], o[3]); break;
    case 1: des_sbox2(b[0], b[1], b[2], b[3], b[4], b[5], o[0], o[1], o[2], o[3]); break;
    case 2: des_sbox3(b[0], b[1], b[2], b[3], b[4], b[5], o[0], o[1], o[2], o[3]); break;
    case 3: des_sbox4(b[0], b[1], b[2], b[3], b[4], b[5], o[0], o[1], o[2], o[3]); break;
    case 4: des_sbox5(b[0], b[1], b[2], b[3], b[4], b[5], o[0], o[1], o[2], o[3]); break;
    case 5: des_sbox6(b[0], b[1], b[2], b[3], b[4], b[5], o[0], o[1], o[2], o[3]); break;
    case 6: des_sbox7(b[0], b[1], b[2], b[3], b[4], b[5], o[0], o[1], o[2], o[3]); break;
    default: des_sbox8(b[0], b[1], b[2], b[3], b[4], b[5], o[0], o[1], o[2], o[3]); break;
  }
  int v = 0;
  for (int k = 0; k < 4; k++) {
    if (o[k] != 0 && o[k] != 0xffffffffu) return -1;  // every lane must agree
    v |= (o[k] & 1) << (3 - k);
  }
  return v;
}

// The AES S-box from its definition (FIPS 197, section 5.1.1), the reference for the circuits in
// aes_sbox_ct.h: the inverse in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1, then the affine map.
static uint8_t gf256_mul(uint8_t a, uint8_t b)
{
  uint8_t p = 0;
  for (int i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    a = (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1B : 0));
    b >>= 1;
  }
  return p;
}

static uint8_t fips_aes_sbox(uint8_t x)
{
  uint8_t inv = 0;
  for (int y = 1; y < 256; y++)
    if (gf256_mul(x, (uint8_t)y) == 1) inv = (uint8_t)y;
  uint8_t s = 0x63;
  for (int i = 0; i < 5; i++) s ^= (uint8_t)((inv << i) | (inv >> (8 - i)));
  return s;
}

// MB/s of one pass of the AES layer over data in memory, measured for a tenth of a second.
static double aes_speed(const Aes128 &a)
{
  Buf data(1 << 16);
  randbytes(data.data(), data.size());
  const auto t0 = std::chrono::steady_clock::now();
  double seconds = 0;
  size_t bytes = 0;
  while (seconds < 0.1) {
    for (size_t i = 0; i < data.size(); i += 64) a.layer(&data[i], true);
    bytes += data.size();
    seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
  }
  return (double)bytes / 1e6 / seconds;
}

// Megabytes a second of the compression of SHA-512, over 0.1 s.
static double sha512_speed(bool instructions)
{
  Buf m(64 * 128);
  uint64_t h[8] = {0};
  randbytes(m.data(), m.size());
  const auto t0 = std::chrono::steady_clock::now();
  double seconds = 0;
  size_t bytes = 0;
  while (seconds < 0.1) {
    for (int i = 0; i < 16; i++) sha512_compress(h, m.data(), 64, instructions);
    bytes += 16 * m.size();
    seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
  }
  return (double)bytes / 1e6 / seconds;
}

// The tweaks computed ahead by threads: for every number of workers the bytes of a plain CBC written here,
// block by block with tweak and encrypt_block, around the ends of a chunk and of the ring of chunks; and
// decryption back. More workers than TWEAK_MAX_WORKERS are that many.
template <size_t BLOCK, class C>
static void cbc_with_workers(const C &c, const char *name, std::initializer_list<size_t> sizes)
{
  uint8_t iv[BLOCK];
  randbytes(iv, sizeof iv);
  for (size_t blocks : sizes) {
    Buf plain(BLOCK * blocks), want;
    randbytes(plain.data(), plain.size());
    want = plain;
    uint8_t prev[BLOCK], t[BLOCK];
    memcpy(prev, iv, BLOCK);
    for (size_t i = 0; i < blocks; i++) {
      c.tweak(i, t);
      uint8_t *b = &want[BLOCK * i];
      for (size_t k = 0; k < BLOCK; k++) b[k] ^= prev[k] ^ t[k];
      c.encrypt_block(b);
      for (size_t k = 0; k < BLOCK; k++) b[k] ^= t[k];
      memcpy(prev, b, BLOCK);
    }
    for (unsigned workers : { 0u, 1u, 2u, 4u, 7u }) {
      Buf x = plain;
      c.cbc_encrypt(x.data(), x.size(), iv, workers);
      if (x != want) { printf("FAIL: %s: CBC of %zu blocks with %u workers is not the plain CBC\n", name, blocks, workers); fails++; }
      c.cbc_decrypt(x.data(), x.size(), iv, workers);
      if (x != plain) { printf("FAIL: %s: CBC of %zu blocks with %u workers does not decrypt\n", name, blocks, workers); fails++; }
    }
  }
}

static int diffbytes(const uint8_t *a, const uint8_t *b)
{
  int n = 0;
  for (int i = 0; i < 256; i++) n += a[i] != b[i];
  return n;
}

static int diffbits(const uint8_t *a, const uint8_t *b, int n)
{
  int c = 0;
  for (int i = 0; i < n; i++)
    for (unsigned x = a[i] ^ b[i]; x; x >>= 1) c += x & 1;
  return c;
}

static int activewords(const uint8_t *a, const uint8_t *b)
{
  int n = 0;
  for (int w = 0; w < 32; w++) n += memcmp(a + 8 * w, b + 8 * w, 8) != 0;
  return n;
}

// Flips one bit or one random word of the input and demands that every output word changes and
// that the number of flipped output bits is near 1024. Covers the forward and backward cones.
static void avalanche(const SillyDesCipher &c, bool enc, const char *name)
{
  for (int t = 0; t < 64; t++) {
    uint8_t x[256], y[256];
    randbytes(x, 256);
    memcpy(y, x, 256);
    if (t & 1) randbytes(y + 8 * (t % 32), 8);          // a difference confined to one word
    else y[t % 256] ^= (uint8_t)(1 << (t / 8 % 8));      // a single bit
    if (!memcmp(x, y, 256)) continue;
    enc ? c.encrypt_block(x) : c.decrypt_block(x);
    enc ? c.encrypt_block(y) : c.decrypt_block(y);
    int words = activewords(x, y), bits = diffbits(x, y, 256);
    if (words != 32 || bits < 896 || bits > 1152) { printf("FAIL: %s avalanche: %d words, %d bits\n", name, words, bits); fails++; return; }
  }
}

// The same for the cipher of format 5.3.0: four words of 128 bits, and near 256 flipped output bits.
static void avalanche530(const SillyAesCipher &c, bool enc, const char *name)
{
  for (int t = 0; t < 64; t++) {
    uint8_t x[64], y[64];
    randbytes(x, 64);
    memcpy(y, x, 64);
    if (t & 1) randbytes(y + 16 * (t / 2 % 4), 16);    // a difference confined to one word
    else y[t % 64] ^= (uint8_t)(1 << (t / 2 % 8));      // a single bit
    if (!memcmp(x, y, 64)) continue;
    enc ? c.encrypt_block(x) : c.decrypt_block(x);
    enc ? c.encrypt_block(y) : c.decrypt_block(y);
    int words = 0;
    for (int w = 0; w < 4; w++) words += memcmp(x + 16 * w, y + 16 * w, 16) != 0;
    const int bits = diffbits(x, y, 64);
    if (words != 4 || bits < 192 || bits > 320) { printf("FAIL: %s avalanche: %d words, %d bits\n", name, words, bits); fails++; return; }
  }
}

static void check(const char *name, const std::string &got, const char *want)
{
  if (got != want) { printf("FAIL: %s\n  got  %s\n  want %s\n", name, got.c_str(), want); fails++; }
}

static std::string blake2b(const std::string &m, size_t n)
{
  Blake2b b(n);
  uint8_t o[64];
  b.update((const uint8_t *)m.data(), m.size());
  b.final(o);
  return hex(o, n);
}

static std::string sha512(const std::string &m)
{
  Sha512 s;
  uint8_t o[64];
  s.update((const uint8_t *)m.data(), m.size());
  s.final(o);
  return hex(o, 64);
}

static std::string a2(const char *pw, const char *salt, uint32_t m, uint32_t t, uint32_t p, uint32_t variant = KDF_ARGON2ID)
{
  SecretBuf b = argon2(variant, (const uint8_t *)pw, strlen(pw), (const uint8_t *)salt, strlen(salt), m, t, p, 32);
  return hex(b.data(), b.size());
}

// Error messages go to stderr; the tests that provoke them keep the output readable.
struct QuietStderr {
  intptr_t saved;
  QuietStderr() : saved(silence_stderr()) {}
  ~QuietStderr() { restore_stderr(saved); }
};

// The ExitError code that fn() throws, or -1 if it returns.
template <class F>
static int exit_code(F fn)
{
  QuietStderr q;
  try { fn(); } catch (const ExitError &e) { return e.code; }
  return -1;
}

// The sanitizers replace mlock by a call that succeeds and locks nothing.
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define SANITIZED 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || __has_feature(memory_sanitizer)
#define SANITIZED 1
#endif
#endif

#ifdef _WIN32
const size_t STACK_LEFT_MAX = 80;
#else
const size_t STACK_LEFT_MAX = 16;
#endif

// Leaves a pattern in a large stack frame, and counts how much of it a frame of the same size
// finds in uninitialised memory at the same place.
SILLYDES_NOINLINE static void leave_pattern()
{
  volatile uint8_t junk[30000];
  for (size_t i = 0; i < sizeof junk; i++) junk[i] = 0xA7;
}

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wuninitialized"
#ifndef __clang__
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#endif
#endif
SILLYDES_NOINLINE static size_t find_pattern()
{
  volatile uint8_t probe[30000];  // read on purpose before it is written
  size_t n = 0;
  for (size_t i = 0; i < sizeof probe; i++) n += probe[i] == 0xA7;
  return n;
}
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

static std::string write_temp(const std::string &text)
{
  std::string name = temp_file_name();
  FileHandle f = open_output(name);
  if (f != NO_FILE) {
    write_output(f, (const uint8_t *)text.data(), text.size());
    close_file(f);
  }
  return name;
}

// UTF-8 of a list of code points; the tests name every character by its number, so that this
// file stays ASCII.
static std::string utf8(std::initializer_list<uint32_t> cps)
{
  std::string s;
  for (uint32_t c : cps) {
    if (c < 0x80) s += (char)c;
    else if (c < 0x800) { s += (char)(0xC0 | (c >> 6)); s += (char)(0x80 | (c & 0x3F)); }
    else if (c < 0x10000) { s += (char)(0xE0 | (c >> 12)); s += (char)(0x80 | ((c >> 6) & 0x3F)); s += (char)(0x80 | (c & 0x3F)); }
    else { s += (char)(0xF0 | (c >> 18)); s += (char)(0x80 | ((c >> 12) & 0x3F)); s += (char)(0x80 | ((c >> 6) & 0x3F)); s += (char)(0x80 | (c & 0x3F)); }
  }
  return s;
}

// ASCII text as UTF-16 with a byte order mark.
static std::string utf16(const std::string &ascii, bool little_endian)
{
  std::string s = little_endian ? "\xFF\xFE" : "\xFE\xFF";
  for (char c : ascii) {
    if (!little_endian) s += '\0';
    s += c;
    if (little_endian) s += '\0';
  }
  return s;
}

static std::string replace_all(std::string s, const std::string &from, const std::string &to)
{
  for (size_t pos = 0; (pos = s.find(from, pos)) != std::string::npos; pos += to.size()) s.replace(pos, from.size(), to);
  return s;
}

// canonical_phrase on a copy of `in`: the fault, and in `out` the canonical bytes.
static PhraseFault canon(const std::string &in, std::string &out)
{
  SecretBuf s(in.begin(), in.end());
  PhraseFault f = canonical_phrase(s);
  out.assign(s.begin(), s.end());
  return f;
}

// A generator for test inputs: the same numbers on every system.
static uint64_t test_random(uint64_t &state)
{
  state ^= state >> 12;
  state ^= state << 25;
  state ^= state >> 27;
  return state * 0x2545F4914F6CDD1Dull;
}

// A code point that the normalisation has something to do with, or any other.
static uint32_t test_code_point(uint64_t &state)
{
  const uint64_t r = test_random(state);
  const uint32_t pick = (uint32_t)(r >> 32);
  switch (r % 12) {
    case 0: return UNI_DECOMP[pick % (sizeof UNI_DECOMP / sizeof UNI_DECOMP[0])].cp;
    case 1: { const UniClass &c = UNI_CCC[pick % (sizeof UNI_CCC / sizeof UNI_CCC[0])]; return c.first + (pick >> 12) % (c.last - c.first + 1); }
    case 2: return UNI_COMPOSE[pick % (sizeof UNI_COMPOSE / sizeof UNI_COMPOSE[0])].first;
    case 3: return UNI_COMPOSE[pick % (sizeof UNI_COMPOSE / sizeof UNI_COMPOSE[0])].second;
    case 4: return UNI_COMPOSE[pick % (sizeof UNI_COMPOSE / sizeof UNI_COMPOSE[0])].composed;
    case 5: return 0xAC00 + pick % 11172;
    case 6: return 0x1100 + pick % 0x100;
    case 7: { const UniRange &g = UNI_IGNORABLE[pick % (sizeof UNI_IGNORABLE / sizeof UNI_IGNORABLE[0])]; return g.first + (pick >> 12) % (g.last - g.first + 1); }
    case 8: return 0x20;
    case 9: return 0x21 + pick % 0x5E;
    case 10: { const uint32_t c = pick % 0x110000; return c >= 0xD800 && c < 0xE000 ? 0x41 : c; }
    default: return 0x300 + pick % 0x70;
  }
}

static std::string utf8_of(uint32_t c) { return utf8({ c }); }

// The program's normaliser and the plain one of the tests on the same code points, both ways.
static bool same_normal_form(const std::vector<uint32_t> &in)
{
  for (int drop = 0; drop < 2; drop++) {
    CodePoints got(in.begin(), in.end()), want(in.begin(), in.end());
    normalize(got, drop != 0);
    reference::normalize(want, drop != 0);
    if (got != want) return false;
  }
  return true;
}

// The same for the canonical form of a phrase: the fault, and the bytes of a phrase that can be used.
static bool same_canonical_form(const std::string &in)
{
  SecretBuf got(in.begin(), in.end()), want(in.begin(), in.end());
  const PhraseFault f = canonical_phrase(got), w = reference::canonical_phrase(want);
  return f == w && (f != PHRASE_OK || got == want);
}

static void hash32(Sha512 &h, uint32_t v)
{
  const uint8_t b[4] = { (uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24) };
  h.update(b, 4);
}

int main()
{
  check("blake2b abc", blake2b("abc", 64),
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");
  check("blake2b empty", blake2b("", 64),
        "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce");
  check("blake2b abc 20 bytes", blake2b("abc", 20), "384264f676f39536840523f284921cdc68b6846b");
  {
    std::string m;
    for (int i = 0; i < 300; i++) m += (char)i;
    check("blake2b three blocks", blake2b(m, 64),
          "d9cf5983dc6b34c0fa1f0226926855ad3eccd2bcdcd8f8053b9a80664d33b5afcc32fd21c70ea14f4ef50ca97c3203c4d1803159f0e01bb6cb1d1c83db52b63c");
    check("blake2b exactly one block", blake2b(m.substr(0, 128), 64),
          "2319e3789c47e2daa5fe807f61bec2a1a6537fa03f19ff32e87eecbfd64b7e0e8ccff439ac333b040f19b0c4ddd11a61e24ac1fe0f10a039806c5dcc0da3d115");
    uint8_t l[100];
    blake2b_long(l, 100, (const uint8_t *)"abc", 3);
    check("argon2 H' 100 bytes", hex(l, 100),
          "4c9ba23bcafae5e571a5d41673bb8084a4a1de2688416ed390f669d33d364f3d4d9bfa7fe762680c6b2362711c4ce5b2c60ddcd14c1277ec1369c79f44c28966"
          "98a2b0773a3ce2e410532fa7c72f0bb61ccca0c24c362f337555cbf2998f2d3601be70d1");
  }

  check("sha512 empty", sha512(""),
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");
  check("sha512 abc", sha512("abc"),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
  check("sha512 two blocks", sha512("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909");

  // The padding at every fill of the last block: the hash of the hashes of 257 messages of 0 to 256 bytes, byte i
  // of the message of n bytes being 7i + n mod 256. The value is that of Python's hashlib.
  {
    std::string all;
    for (int n = 0; n <= 256; n++) {
      Sha512 s;
      uint8_t m[256], o[64];
      for (int i = 0; i < n; i++) m[i] = (uint8_t)(7 * i + n);
      s.update(m, (size_t)n);
      s.final(o);
      all.append((const char *)o, sizeof o);
    }
    check("sha512 of 0 to 256 bytes", sha512(all),
          "3138757684caea1cb7fd3c1c5b41d9346c262bcdc8de8a6959c1c3c667cd19a3fca271650ba06211ff63294e86545242edf2f737cb3ec0a2fe6afbd97512efd8");
  }

  // The two implementations of the compression give the same state, for random states and blocks.
  const bool sha_ins = sha512_instructions_available();
  if (sha_ins) {
    for (int t = 0; t < 10000; t++) {
      uint64_t x[8], y[8];
      uint8_t m[8 * 128], r;
      randbytes((uint8_t *)x, sizeof x);
      randbytes(m, sizeof m);
      randbytes(&r, 1);
      memcpy(y, x, sizeof y);
      const size_t blocks = 1 + r % 8;
      sha512_compress(x, m, blocks, false);
      sha512_compress(y, m, blocks, true);
      if (memcmp(x, y, sizeof x)) { printf("FAIL: sha512: portable code and SHA-512 instructions differ (%zu blocks)\n", blocks); fails++; break; }
    }
  } else {
    puts("skipped: SHA-512 portable code against the SHA-512 instructions (the build or the CPU has none)");
    // The fallback to the portable code is silent, so a runner whose CPU has the instructions says so.
    const char *expected = getenv("SILLYDES_EXPECT_SHA512");
    if (expected && strcmp(expected, "1") == 0) { puts("FAIL: SILLYDES_EXPECT_SHA512=1 says that this CPU has the SHA-512 instructions, and the program does not use them"); fails++; }
  }
  printf("info: SHA-512 compression: portable code %.0f MB/s", sha512_speed(false));
  if (sha_ins) printf(", SHA-512 instructions %.0f MB/s (what the program uses here)\n", sha512_speed(true));
  else puts(" (what the program uses here: the build or the CPU has no SHA-512 instructions)");

  uint8_t mac512[64];
  const std::string msg = "what do ya want for nothing?";
  Hmac512((const uint8_t *)"Jefe", 4).mac((const uint8_t *)msg.data(), msg.size(), mac512);
  check("hmac-sha512 rfc4231 #2", hex(mac512, 64),
        "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737");
  const std::string longmsg = "Test Using Larger Than Block-Size Key - Hash Key First";
  Hmac512(Buf(131, 0xaa).data(), 131).mac((const uint8_t *)longmsg.data(), longmsg.size(), mac512);
  check("hmac-sha512 rfc4231 #6", hex(mac512, 64),
        "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598");

  // Argon2id: the RFC 9106 vector (with secret and associated data) and the reference
  // implementation's test vectors (phc-winner-argon2, src/test.c, version 0x13).
  {
    std::string pw(32, '\x01');
    uint8_t salt[16], sec[8], ad[12];
    memset(salt, 2, sizeof salt); memset(sec, 3, sizeof sec); memset(ad, 4, sizeof ad);
    SecretBuf o = argon2id((const uint8_t *)pw.data(), pw.size(), salt, sizeof salt, 32, 3, 4, 32, sec, sizeof sec, ad, sizeof ad);
    check("argon2id rfc9106", hex(o.data(), o.size()), "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
  }
  check("argon2id m=256 t=2 p=1", a2("password", "somesalt", 256, 2, 1), "9dfeb910e80bad0311fee20f9c0e2b12c17987b4cac90c2ef54d5b3021c68bfe");
  check("argon2id m=256 t=2 p=2", a2("password", "somesalt", 256, 2, 2), "6d093c501fd5999645e0ea3bf620d7b8be7fd2db59c20d9fff9539da2bf57037");
  check("argon2id m=64 MiB t=1 p=1", a2("password", "somesalt", 65536, 1, 1), "f6a5adc1ba723dddef9b5ac1d464e180fcd9dffc9d1cbf76cca2fed795d9ca98");
  check("argon2id m=64 MiB t=2 p=1", a2("password", "somesalt", 65536, 2, 1), "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7");
  check("argon2id m=64 MiB t=4 p=1", a2("password", "somesalt", 65536, 4, 1), "9025d48e68ef7395cca9079da4c4ec3affb3c8911fe4f86d1a2520856f63172c");
  check("argon2id other password", a2("differentpassword", "somesalt", 65536, 2, 1), "0b84d652cf6b0c4beaef0dfe278ba6a80df6696281d7e0d2891b817d8c458fde");
  check("argon2id other salt", a2("password", "diffsalt", 65536, 2, 1), "bdf32b05ccc42eb15d58fd19b1f856b113da1e9a5874fdcc544308565aa8141c");

  // Argon2i: the RFC 9106 section 5.2 vector, the reference implementation's m=64 MiB t=2 vector and two
  // more computed with argon2-cffi (the reference C library), one of them with the passes and lanes
  // shape of our mode. The same input under the other variant must give another result.
  {
    std::string pw(32, '\x01');
    uint8_t salt[16], sec[8], ad[12];
    memset(salt, 2, sizeof salt); memset(sec, 3, sizeof sec); memset(ad, 4, sizeof ad);
    SecretBuf o = argon2(KDF_ARGON2I, (const uint8_t *)pw.data(), pw.size(), salt, sizeof salt, 32, 3, 4, 32, sec, sizeof sec, ad, sizeof ad);
    check("argon2i rfc9106", hex(o.data(), o.size()), "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8");
  }
  check("argon2i m=256 t=2 p=1", a2("password", "somesalt", 256, 2, 1, KDF_ARGON2I), "89e9029f4637b295beb027056a7336c414fadd43f6b208645281cb214a56452f");
  check("argon2i m=64 MiB t=2 p=1", a2("password", "somesalt", 65536, 2, 1, KDF_ARGON2I), "c1628832147d9720c5bd1cfd61367078729f6dfb6f8fea9ff98158e0d7816ed0");
  check("argon2i m=1024 t=3 p=4", a2("password", "somesalt", 1024, 3, 4, KDF_ARGON2I), "3380af9ea4088a6568f235dd5ae23afbfff0ac7ad166df91186d50ddc244e200");
  check("argon2i m=1024 t=6 p=2", a2("differentpassword", "somesalt", 1024, 6, 2, KDF_ARGON2I), "d0af9446f1bc8628ddbb3102b01068cc305ec600489fab446ee65bff3c969ad9");
  if (a2("password", "somesalt", 256, 2, 1, KDF_ARGON2I) == a2("password", "somesalt", 256, 2, 1)) { puts("FAIL: argon2i equals argon2id"); fails++; }

  // Header bounds: the default passes, and each limit is enforced on its own.
  {
    if (!kdf_ok(DEFAULT_KDF)) { puts("FAIL: default KDF parameters rejected"); fails++; }
    if (!kdf_ok(ARGON2I_KDF)) { puts("FAIL: Argon2i KDF parameters rejected"); fails++; }
    if (!kdf_ok(ARGON2ID_KDF) || !kdf_ok(KEYFILE_KDF)) { puts("FAIL: Argon2id KDF parameters rejected"); fails++; }
    // A phrase goes through Argon2i with six passes unless something asks for Argon2id with one, both
    // with 2 GiB and four lanes; a key file container carries the Argon2id bytes.
    auto is = [](const KdfParams &k, uint32_t t, uint32_t variant) { return k.logm == 21 && k.t == t && k.p == 4 && k.variant == variant; };
    if (!is(DEFAULT_KDF, 6, KDF_ARGON2I) || !is(ARGON2I_KDF, 6, KDF_ARGON2I) || !is(ARGON2ID_KDF, 1, KDF_ARGON2ID) || !is(KEYFILE_KDF, 1, KDF_ARGON2ID))
      { puts("FAIL: the KDF parameters of the program"); fails++; }
    KdfParams bad[] = { { 9, 1, 1, 0 }, { 22, 1, 1, 0 }, { 21, 0, 1, 0 }, { 21, 5, 1, 0 }, { 21, 1, 0, 0 }, { 21, 1, 9, 0 },
                        { 21, 2, 4, 1 }, { 21, 9, 4, 1 }, { 9, 6, 4, 1 }, { 22, 6, 4, 1 }, { 21, 6, 0, 1 }, { 21, 6, 9, 1 },  // Argon2i
                        { 21, 1, 4, 2 }, { 21, 6, 4, 255 } };                                                                  // unknown variant
    for (auto &k : bad)
      if (kdf_ok(k)) { printf("FAIL: KDF parameters %u %u %u %u accepted\n", k.logm, k.t, k.p, k.variant); fails++; }
    KdfParams good[] = { { 10, 1, 1, 0 }, { 11, 4, 8, 0 }, { 21, 4, 8, 0 }, { 10, 3, 1, 1 }, { 11, 8, 8, 1 }, { 21, 8, 8, 1 } };
    for (auto &k : good)
      if (!kdf_ok(k)) { printf("FAIL: KDF parameters %u %u %u %u rejected\n", k.logm, k.t, k.p, k.variant); fails++; }
    // What a container may carry when it is read is narrower: the two sets that encryption writes, and
    // nothing that differs from one of them in a single byte.
    if (!kdf_written(ARGON2I_KDF) || !kdf_written(ARGON2ID_KDF) || !kdf_written(DEFAULT_KDF) || !kdf_written(KEYFILE_KDF)) { puts("FAIL: KDF parameters that encryption writes are not taken back"); fails++; }
    KdfParams unwritten[] = { { 20, 1, 4, 0 }, { 21, 2, 4, 0 }, { 21, 1, 3, 0 }, { 21, 1, 4, 1 }, { 20, 6, 4, 1 }, { 21, 5, 4, 1 }, { 21, 6, 5, 1 }, { 21, 6, 4, 0 } };
    for (auto &k : good)
      if (kdf_written(k)) { printf("FAIL: KDF parameters %u %u %u %u count as written\n", k.logm, k.t, k.p, k.variant); fails++; }
    for (auto &k : unwritten)
      if (kdf_written(k)) { printf("FAIL: KDF parameters %u %u %u %u count as written\n", k.logm, k.t, k.p, k.variant); fails++; }
  }

  // CRC-32 (IEEE 802.3, as in zlib): the standard check value for "123456789" is 0xCBF43926 after the
  // final inversion, which the class leaves to the armor code.
  {
    Crc32 crc;
    for (const char *p = "123456789"; *p; p++) crc.update((uint8_t)*p);
    char got[9];
    snprintf(got, sizeof got, "%08x", crc.value() ^ 0xFFFFFFFFu);
    check("crc32 check value", got, "cbf43926");
  }

  // Single DES against published vectors (FIPS 46 / SP 800-17), both directions.
  {
    // First the generated S-box circuits, exhaustively, against the FIPS 46 tables.
    for (int s = 0; s < 8; s++)
      for (int x = 0; x < 64; x++) {
        int row = ((x >> 4) & 2) | (x & 1), col = (x >> 1) & 15;
        int want = fips_sbox[s][16 * row + col], got = circuit_sbox(s, x);
        if (got != want) { printf("FAIL: S%d(%02o) = %d, want %d\n", s + 1, x, got, want); fails++; }
      }
    struct { const char *k, *p, *c; } v[] = {
      { "0000000000000000", "0000000000000000", "8ca64de9c1b123a7" },
      { "133457799bbcdff1", "0123456789abcdef", "85e813540f0ab405" },
      { "0123456789abcdef", "4e6f772069732074", "3fa40e8a984d4815" },
      { "ffffffffffffffff", "ffffffffffffffff", "7359b2163e4edc58" },
    };
    for (auto &t : v) {
      uint8_t k[8], x[8];
      unhex(t.k, k, 8);
      unhex(t.p, x, 8);
      Des d;
      d.setkey(k);
      d.block(x, true);
      check((std::string("des encrypt ") + t.k).c_str(), hex(x, 8), t.c);
      d.block(x, false);
      check((std::string("des decrypt ") + t.k).c_str(), hex(x, 8), t.p);
    }
  }

  // The bitsliced layer must treat its 32 lanes as 32 independent DES words.
  {
    uint8_t k[8], x[256], y[256], z[256];
    randbytes(k, 8);
    randbytes(x, 256);
    Des d;
    d.setkey(k);
    memcpy(y, x, 256);
    d.layer(y, true);
    memcpy(z, x, 256);
    for (int w = 0; w < 32; w++) d.block(z + 8 * w, true);
    if (memcmp(y, z, 256)) { puts("FAIL: layer differs from 32 single words"); fails++; }
    memcpy(z, y, 256);
    d.layer(z, false);
    if (memcmp(x, z, 256)) { puts("FAIL: layer decrypt is not the inverse"); fails++; }
    memcpy(z, x, 256);
    z[8 * 13 + 2] ^= 0x10;
    d.layer(z, true);
    if (activewords(y, z) != 1 || !memcmp(y + 8 * 13, z + 8 * 13, 8)) { puts("FAIL: lanes not independent"); fails++; }
  }

  // AES-128. First the S-box circuits, on every byte, against the S-box computed from its definition
  // (and that against the two values FIPS 197 names).
  {
    if (fips_aes_sbox(0x00) != 0x63 || fips_aes_sbox(0x53) != 0xED) { puts("FAIL: the reference AES S-box"); fails++; }
    for (int first = 0; first < 256; first += 64) {
      uint64_t q[8] = {}, back[8];
      for (int j = 0; j < 64; j++)
        for (int k = 0; k < 8; k++) q[k] |= (uint64_t)(((first + j) >> k) & 1) << j;
      aes_sbox(q);
      memcpy(back, q, sizeof back);
      aes_inv_sbox(back);
      for (int j = 0; j < 64; j++) {
        int got = 0, inv = 0;
        for (int k = 0; k < 8; k++) { got |= (int)((q[k] >> j) & 1) << k; inv |= (int)((back[k] >> j) & 1) << k; }
        if (got != fips_aes_sbox((uint8_t)(first + j))) { printf("FAIL: AES S-box circuit at %02x: %02x\n", first + j, got); fails++; }
        if (inv != first + j) { printf("FAIL: AES inverse S-box circuit at %02x: %02x\n", got, inv); fails++; }
      }
    }
  }

  // AES-128 against published vectors, both directions: FIPS 197 appendix B and appendix C.1, one word
  // at a time, and the four blocks of SP 800-38A F.1.1 as the four words of one layer. The portable code
  // always, and the code for the AES instructions where the build and the CPU have them.
  {
    const bool hw = Aes128::hardware_available();
    struct { const char *k, *p, *c; } v[] = {
      { "2b7e151628aed2a6abf7158809cf4f3c", "3243f6a8885a308d313198a2e0370734", "3925841d02dc09fbdc118597196a0b32" },
      { "000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff", "69c4e0d86a7b0430d8cdb78070b4c55a" },
    };
    const char *ecb_key = "2b7e151628aed2a6abf7158809cf4f3c";
    const char *ecb_plain = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";
    const char *ecb_cipher = "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf43b1cd7f598ece23881b00e3ed0306887b0c785e27e8ad3f8223207104725dd4";
    for (int path = 0; path < (hw ? 2 : 1); path++) {
      const bool hardware = path == 1;
      const std::string name = hardware ? "aes (CPU instructions) " : "aes (portable) ";
      for (auto &t : v) {
        uint8_t k[16], x[16];
        unhex(t.k, k, 16);
        unhex(t.p, x, 16);
        Aes128 a;
        a.setkey(k, hardware);
        a.block(x, true);
        check((name + "encrypt " + t.k).c_str(), hex(x, 16), t.c);
        a.block(x, false);
        check((name + "decrypt " + t.k).c_str(), hex(x, 16), t.p);
      }
      uint8_t k[16], x[64];
      unhex(ecb_key, k, 16);
      unhex(ecb_plain, x, 64);
      Aes128 a;
      a.setkey(k, hardware);
      a.layer(x, true);
      check((name + "layer encrypt").c_str(), hex(x, 64), ecb_cipher);
      a.layer(x, false);
      check((name + "layer decrypt").c_str(), hex(x, 64), ecb_plain);

      // Random keys and blocks: decryption inverts encryption, the layer is four independent words, a key
      // set again replaces the one before, and what the destructor leaves does not depend on the key.
      alignas(Aes128) static uint8_t room[2][sizeof(Aes128)];
      for (int t = 0; t < 200; t++) {
        uint8_t key[2][16], p[64], c[64], z[64];
        randbytes(&key[0][0], sizeof key);
        randbytes(p, sizeof p);
        Aes128 *r[2] = { new (room[0]) Aes128, new (room[1]) Aes128 };
        r[0]->setkey(key[1], hardware);
        r[0]->setkey(key[0], hardware);
        r[1]->setkey(key[1], hardware);
        memcpy(c, p, 64);
        r[0]->layer(c, true);
        memcpy(z, p, 64);
        for (int w = 0; w < 4; w++) r[0]->block(z + 16 * w, true);
        if (memcmp(c, z, 64)) { printf("FAIL: %slayer differs from four single words\n", name.c_str()); fails++; }
        memcpy(z, c, 64);
        r[0]->layer(z, false);
        if (memcmp(z, p, 64)) { printf("FAIL: %slayer decrypt is not the inverse\n", name.c_str()); fails++; }
        memcpy(z, p, 64);
        z[16 * (t % 4) + t % 16] ^= (uint8_t)(1 << (t % 8));
        r[0]->layer(z, true);
        for (int w = 0; w < 4; w++)
          if ((memcmp(c + 16 * w, z + 16 * w, 16) != 0) != (w == t % 4)) { printf("FAIL: %swords not independent\n", name.c_str()); fails++; }
        memcpy(z, p, 64);
        r[1]->layer(z, true);
        if (!memcmp(c, z, 64)) { printf("FAIL: %sthe key has no effect\n", name.c_str()); fails++; }
        const bool differ = memcmp(room[0], room[1], sizeof room[0]) != 0;
        r[0]->~Aes128();
        r[1]->~Aes128();
        if (!differ || memcmp(room[0], room[1], sizeof room[0]) != 0) { printf("FAIL: %sround keys are left behind by the destructor\n", name.c_str()); fails++; }
      }
    }

    // The two implementations give the same bytes, for random keys and blocks.
    if (hw) {
      for (int t = 0; t < 1000; t++) {
        uint8_t key[16], x[64], y[64];
        randbytes(key, sizeof key);
        randbytes(x, sizeof x);
        memcpy(y, x, 64);
        Aes128 portable, hardware;
        portable.setkey(key, false);
        hardware.setkey(key, true);
        portable.layer(x, true);
        hardware.layer(y, true);
        if (memcmp(x, y, 64)) { puts("FAIL: aes: portable and CPU instructions encrypt differently"); fails++; break; }
        randbytes(x, sizeof x);
        memcpy(y, x, 64);
        portable.layer(x, false);
        hardware.layer(y, false);
        if (memcmp(x, y, 64)) { puts("FAIL: aes: portable and CPU instructions decrypt differently"); fails++; break; }
      }
    } else {
      puts("skipped: AES portable code against the AES instructions of the CPU (the build or the CPU has none)");
    }

    uint8_t key[16];
    randbytes(key, sizeof key);
    Aes128 portable, chosen;
    portable.setkey(key, false);
    chosen.setkey(key);
    printf("info: AES-128, one pass over data in memory: portable code %.0f MB/s", aes_speed(portable));
    if (hw) printf(", the AES instructions of the CPU %.0f MB/s (what the program uses here)\n", aes_speed(chosen));
    else puts(" (what the program uses here: the build or the CPU has no AES instructions)");
  }

  // One block through the core with a fixed key and salt: pins the whitening and the DES layers.
  {
    uint8_t k[NL][8], s[SALT_LEN], x[256];
    for (int i = 0; i < NL * 8; i++) k[i / 8][i % 8] = (uint8_t)i;
    for (int i = 0; i < SALT_LEN; i++) s[i] = (uint8_t)(0xa0 + i);
    for (int i = 0; i < 256; i++) x[i] = (uint8_t)(255 - i);
    SillyDesCipher c(k, s);
    c.encrypt_block(x);
    check("encrypt_block known answer", hex(x, 256),
          "ea3faee23ef0e679663baff373b8950f315087293345cd6e00b92b237d6056a032ddbf25970463cd825639fc6dffa13eb04330f4098221eba8fa07f34a25a069"
          "c2407f1a1ed6baffda3a5f67adf120dde95df51cbbdc657de64915b4df6da730f68ad6981a5971bd46951bdff91e5c0267da511b45411b0727437f963258412a"
          "99318316745ad9c82e7aa27f913b6d863de3353bf6ff9b91a17e31017b46756b26e6c961a98db4751a7af7186deb0365a88b7b20fcdcde59bcab2e7c36787a9a"
          "23efba70c1b159663910929ee7c7cfb7a0d5fc37a6e552efeea7e46a61051dd31b16475ffde2c38d45c8e119b2c954a7d164e4f9c1faa103cdcaf45dbd10be6c");
    c.decrypt_block(x);
    bool id = true;
    for (int i = 0; i < 256; i++) id &= x[i] == (uint8_t)(255 - i);
    if (!id) { puts("FAIL: decrypt_block known answer"); fails++; }
  }

  uint8_t key[NL][8], iv[IV_LEN], salt[SALT_LEN];
  randbytes(&key[0][0], NL * 8);
  randbytes(iv, IV_LEN);
  randbytes(salt, SALT_LEN);
  SillyDesCipher cipher(key, salt);
  // Copying wrappers around the in-place primitives.
  auto enc = [](const SillyDesCipher &c, Buf x, const uint8_t *v) { c.cbc_encrypt(x.data(), x.size(), v); return x; };
  auto dec = [](const SillyDesCipher &c, Buf x, const uint8_t *v) { c.cbc_decrypt(x.data(), x.size(), v); return x; };

  Buf a(256), b(256);
  randbytes(a.data(), 256);
  randbytes(b.data(), 256);
  Buf blocks = a;
  blocks.insert(blocks.end(), b.begin(), b.end());
  blocks.insert(blocks.end(), a.begin(), a.end());
  Buf ct = enc(cipher, blocks, iv);
  if (dec(cipher, ct, iv) != blocks) { puts("FAIL: cbc round trip"); fails++; }

  const uint8_t lenmask = 0x5a;
  for (size_t n : { 0, 1, 255, 256, 257, 700 }) {
    Buf p(n), q;
    randbytes(p.data(), n);
    q = p;
    pad256(q, lenmask);
    if (q.size() != (n / 256 + 1) * 256) { printf("FAIL: pad size %zu\n", n); fails++; }
    q = dec(cipher, enc(cipher, q, iv), iv);
    unpad256(q, lenmask);
    if (q != p) { printf("FAIL: pad round trip %zu\n", n); fails++; }
  }

  // Equal plaintext blocks must give unrelated ciphertext blocks.
  if (diffbytes(&ct[0], &ct[512]) < 200) { puts("FAIL: equal blocks give related ciphertext"); fails++; }
  for (int i = 0; i < 256; i += 8)
    if (!memcmp(&ct[i], &ct[512 + i], 8)) { puts("FAIL: repeated 8-byte word"); fails++; break; }

  // Every key bit, parity bits included, must change the ciphertext (whitening uses all of them).
  Buf first(blocks.begin(), blocks.begin() + 256);
  Buf base = enc(cipher, first, iv);
  for (int k = 0; k < NL; k++)
    for (int bit = 0; bit < 64; bit += 9) {
      uint8_t alt[NL][8];
      memcpy(alt, key, sizeof alt);
      alt[k][bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      Buf c2 = enc(SillyDesCipher(alt, salt), first, iv);
      if (diffbytes(base.data(), c2.data()) < 200) { printf("FAIL: key %d bit %d has no effect\n", k, bit); fails++; }
    }

  // The salt must change whitening and tweak, so the same key gives an unrelated ciphertext.
  uint8_t salt2[SALT_LEN];
  memcpy(salt2, salt, SALT_LEN);
  salt2[SALT_LEN - 1] ^= 1;
  if (diffbytes(base.data(), enc(SillyDesCipher(key, salt2), first, iv).data()) < 200) { puts("FAIL: salt has no effect"); fails++; }

  // The tweak must differ per block index: equal inputs to G at different positions give unrelated outputs.
  {
    uint8_t zero[IV_LEN] = {0};
    Buf two(512, 0);
    Buf c = enc(cipher, two, zero);                                  // block 0: u = 0; block 1: u = c_0
    Buf c1 = enc(cipher, Buf(c.begin(), c.begin() + 256), zero);    // block 0 with u = c_0
    if (diffbytes(&c[256], c1.data()) < 200) { puts("FAIL: tweak does not depend on block index"); fails++; }
    uint8_t t0[256], t1[256];
    cipher.tweak(0, t0); cipher.tweak(1, t1);
    if (diffbytes(t0, t1) < 200) { puts("FAIL: tweak values related"); fails++; }
  }

  // Diffusion in both directions: one changed input bit or word changes every output word.
  avalanche(cipher, true, "encrypt");
  avalanche(cipher, false, "decrypt");

  // Eight identical DES keys must still give eight distinct layers: the whitening carries the
  // layer index, so the cipher has no slid structure and no involution even for this key file.
  {
    uint8_t same[NL][8];
    for (int i = 0; i < NL; i++) memcpy(same[i], key[0], 8);
    SillyDesCipher weak(same, salt);
    avalanche(weak, true, "identical-keys encrypt");
    uint8_t x[256], y[256];
    randbytes(x, 256);
    memcpy(y, x, 256);
    weak.encrypt_block(y);
    if (diffbytes(x, y) < 200) { puts("FAIL: identical keys: output related to input"); fails++; }
    weak.encrypt_block(y);
    if (diffbytes(x, y) < 200) { puts("FAIL: identical keys: encrypt twice is the identity"); fails++; }
  }

  // The container must draw a fresh salt and IV every time: equal input never yields a shared
  // permutation instance, which is what keeps every block a single-use pair of its cipher.
  {
    KeyInput ki;
    memcpy(ki.key, key, sizeof ki.key);
    Buf msg(300);
    randbytes(msg.data(), msg.size());
    Buf f1 = msg, f2 = msg;
    seal(f1, ki, FORMAT_520, KEYFILE_KDF);
    seal(f2, ki, FORMAT_520, KEYFILE_KDF);
    size_t want = HDR_LEN + 256 * (msg.size() / 256 + 1) + TAG_LEN;
    if (f1.size() != want || memcmp(f1.data(), MAGIC, 4) != 0 || f1[7] != 0) { puts("FAIL: container format"); fails++; }
    if (!memcmp(&f1[8], &f2[8], SALT_LEN)) { puts("FAIL: salt repeated"); fails++; }
    if (diffbytes(&f1[8 + SALT_LEN], &f2[8 + SALT_LEN]) < 200) { puts("FAIL: IV repeated"); fails++; }
    if (diffbytes(&f1[HDR_LEN], &f2[HDR_LEN]) < 200) { puts("FAIL: first blocks related across encryptions"); fails++; }
    // In-place sealing must leave no plaintext in the buffer: search the whole container for a
    // 16-byte window of the message (a random message cannot occur in ciphertext by chance).
    for (size_t i = 0; i + 16 <= f1.size(); i++)
      if (!memcmp(&f1[i], msg.data(), 16) || !memcmp(&f1[i], msg.data() + msg.size() - 16, 16)) { puts("FAIL: plaintext left in sealed buffer"); fails++; break; }
    unseal(f1, ki);
    unseal(f2, ki);
    if (f1 != msg || f2 != msg) { puts("FAIL: seal/unseal round trip"); fails++; }
  }

  // Phrase mode through the container with small KDF parameters: the header carries them. unseal
  // refuses them (error 13, nothing touched), because no encryption writes them; with any_kdf, which
  // is for tests like this one, it runs what the header says.
  {
    KeyInput ki;
    ki.usephrase = true;
    const char phr[] = "a phrase of twenty+ characters";
    ki.phrase.assign(phr, phr + strlen(phr));
    Buf msg(100);
    randbytes(msg.data(), msg.size());
    Buf f = msg;
    KdfParams small = { 10, 1, 1, KDF_ARGON2ID };
    seal(f, ki, FORMAT_520, small);
    if (f[4] != 10 || f[5] != 1 || f[6] != 1 || f[7] != 0) { puts("FAIL: KDF parameters not in header"); fails++; }
    Buf refused = f;
    if (exit_code([&] { unseal(refused, ki); }) != 13 || refused != f) { puts("FAIL: a 5.2.0 container with a 1 MiB table is not refused"); fails++; }
    ki.any_kdf = true;
    unseal(f, ki);
    if (f != msg) { puts("FAIL: phrase seal/unseal round trip"); fails++; }

    // Argon2i: the variant is in the header, unseal needs nothing else, and flipping the byte (to the
    // other variant, or to an unknown one) is error 13 and never a decryption.
    Buf fi = msg;
    KdfParams small_i = { 10, 3, 1, KDF_ARGON2I };
    seal(fi, ki, FORMAT_520, small_i);
    if (fi[4] != 10 || fi[5] != 3 || fi[6] != 1 || fi[7] != 1) { puts("FAIL: Argon2i parameters not in header"); fails++; }
    Buf tampered = fi;
    for (uint8_t v : { (uint8_t)0, (uint8_t)2 }) {
      tampered[7] = v;
      Buf t = tampered;
      if (exit_code([&] { unseal(t, ki); }) != 13) { printf("FAIL: variant byte %u accepted\n", v); fails++; }
    }
    unseal(fi, ki);
    if (fi != msg) { puts("FAIL: Argon2i seal/unseal round trip"); fails++; }
  }


  // Weak DES keys: has_weak_key sees all the classes whatever the parity bits and wherever in the key
  // file they stand, seal refuses them (error 16) unless allowed, and unseal never refuses them.
  {
    auto hexkey = [](const char *h, uint8_t out[8]) { for (int i = 0; i < 8; i++) out[i] = (uint8_t)strtoul(std::string(h + 2 * i, 2).c_str(), nullptr, 16); };
    const char *weak[] = { "0101010101010101", "FEFEFEFEFEFEFEFE", "E0E0E0E0F1F1F1F1", "1F1F1F1F0E0E0E0E",  // weak
                           "01FE01FE01FE01FE", "FE01FE01FE01FE01", "E0FEE0FEF1FEF1FE", "1F011F010E010E01",  // semi-weak
                           "1F1F01010E0E0101", "01FE1FE001FE0EF1", "E00101E0F10101F1", "FE1F01E0FE0E01F1",  // possibly weak
                           "01011F0101010E01", "FEFEFE01FEFEFE01", "1F0101FE0E0101FE", "E001FE01F101FE01" };  // four round keys, not in the published list
    uint8_t k[NL][8];
    memcpy(k, key, sizeof k);
    if (has_weak_key(k)) { puts("FAIL: random keys reported weak"); fails++; }
    for (const char *w : weak)
      for (int pos = 0; pos < NL; pos += 7) {
        memcpy(k, key, sizeof k);
        hexkey(w, k[pos]);
        if (!has_weak_key(k)) { printf("FAIL: weak key %s at %d not seen\n", w, pos); fails++; }
        for (int i = 0; i < 8; i++) {
          k[pos][i] ^= 1;  // parity bits do not matter to DES
          if (!has_weak_key(k)) { printf("FAIL: weak key %s with a parity bit flipped not seen\n", w); fails++; }
          k[pos][i] ^= 3;  // but a key bit does
          if (has_weak_key(k)) { printf("FAIL: key next to weak key %s reported weak\n", w); fails++; }
          k[pos][i] ^= 2;
        }
      }

    KeyInput ki;
    memcpy(ki.key, key, sizeof ki.key);
    hexkey("E0E0E0E0F1F1F1F1", ki.key[3]);
    Buf msg(300);
    randbytes(msg.data(), msg.size());
    Buf f = msg;
    if (exit_code([&] { seal(f, ki, FORMAT_520, KEYFILE_KDF); }) != 16 || f != msg) { puts("FAIL: seal with a weak key is not error 16 with the data untouched"); fails++; }
    ki.allow_weak = true;
    seal(f, ki, FORMAT_520, KEYFILE_KDF);
    ki.allow_weak = false;
    unseal(f, ki);
    if (f != msg) { puts("FAIL: weak key round trip"); fails++; }
  }

  // Errors are exceptions, so the destructors on the way out wipe the keys and the data.
  {
    Buf junk(HDR_LEN + 256 + TAG_LEN, 0x42);
    KeyInput ki;
    memcpy(ki.key, key, sizeof ki.key);
    if (exit_code([&] { unseal(junk, ki); }) != 13) { puts("FAIL: unseal of garbage does not throw ExitError 13"); fails++; }
    if (exit_code([] { errorexit(14); }) != 14) { puts("FAIL: errorexit does not throw its code"); fails++; }
  }

  // The two formats: what the container of each looks like, and which magic is which.
  {
    const FormatInfo &d = format_info(FORMAT_520), &a = format_info(FORMAT_530);
    bool ok = d.block_len == 256 && d.iv_len == 256 && d.hdr_len == 280 && !memcmp(d.magic, "SD\x05\x20", 4) && !strcmp(d.name, "SillyDES 5.2.0")
           && a.block_len == 64 && a.iv_len == 64 && a.hdr_len == 88 && !memcmp(a.magic, "SD\x05\x30", 4) && !strcmp(a.name, "SillyDES 5.3.0")
           && d.iv_len <= MAX_IV_LEN && a.iv_len <= MAX_IV_LEN && d.hdr_len == HDR_LEN && !memcmp(d.magic, MAGIC, 4);
    Format f = FORMAT_530, g = FORMAT_520;
    ok = ok && format_of_magic((const uint8_t *)"SD\x05\x20", &f) && f == FORMAT_520 && format_of_magic((const uint8_t *)"SD\x05\x30", &g) && g == FORMAT_530;
    for (const char *other : { "SD\x05\x10", "SD\x05\x40", "SD\x05\x21", "SD\x06\x20", "sD\x05\x20", "S\x05\x20" "D", "\0\0\0" })
      ok = ok && !format_of_magic((const uint8_t *)other, &f);
    if (!ok) { puts("FAIL: the two formats and their magics"); fails++; }
  }

  // seal writes the format it is told and unseal takes the format from the magic. Error 13, with nothing
  // decrypted: a magic of no format, the magic of the other format on a container, a container cut
  // short, and a container whose format is not the one that the tag lines of its e-mail text named.
  {
    KeyInput ki;
    memcpy(ki.key, key, sizeof ki.key);
    Buf msg(300);
    randbytes(msg.data(), msg.size());
    Buf sealed = msg;
    seal(sealed, ki, FORMAT_520, KEYFILE_KDF);
    const Format tag520 = FORMAT_520, tag530 = FORMAT_530;
    Buf t = sealed;
    unseal(t, ki, &tag520);
    if (t != msg) { puts("FAIL: unseal of a container whose tag lines named its format"); fails++; }
    t = sealed;
    if (exit_code([&] { unseal(t, ki, &tag530); }) != 13 || t != sealed) { puts("FAIL: a 5.2.0 container under 5.3.0 tag lines is not error 13"); fails++; }
    for (int at = 0; at < 4; at++)
      for (int flip : { 0x01, 0x10, 0x20, 0x30, 0x80 }) {
        t = sealed;
        t[at] ^= (uint8_t)flip;  // 0x10 at byte 3 makes the magic of format 5.3.0, 0x30 that of 5.1.0
        if (exit_code([&] { unseal(t, ki); }) != 13 || memcmp(&t[4], &sealed[4], sealed.size() - 4) != 0) { printf("FAIL: magic byte %d changed by %02x is not error 13\n", at, flip); fails++; }
      }
    for (size_t n : { (size_t)0, (size_t)3, (size_t)4, (size_t)HDR_LEN, (size_t)(HDR_LEN + TAG_LEN), sealed.size() - 1, sealed.size() - 256 }) {
      t.assign(sealed.begin(), sealed.begin() + n);
      if (exit_code([&] { unseal(t, ki); }) != 13) { printf("FAIL: a container cut to %zu bytes is not error 13\n", n); fails++; }
    }
    // The 5.3.0 magic on bytes of the size of a 5.3.0 container, under either kind of tag line.
    Buf other(88 + 64 + TAG_LEN, 0x42);
    memcpy(other.data(), MAGIC_530, 4);
    other[4] = 21; other[5] = 1; other[6] = 4; other[7] = 0;
    for (const Format *tagged : { (const Format *)nullptr, &tag520, &tag530 }) {
      t = other;
      if (exit_code([&] { unseal(t, ki, tagged); }) != 13 || t != other) { puts("FAIL: bytes under the 5.3.0 magic are not error 13"); fails++; }
    }
  }

  // Format 5.3.0. The expected bytes come from another implementation of the format as it is written down:
  // Python's hmac and hashlib for HMAC-SHA-512 and the AES of its cryptography library, with the key bytes
  // 0 .. 63 and the salt a0 .. af.
  {
    KeyInput ki;
    for (int i = 0; i < NL * 8; i++) ki.key[i / 8][i % 8] = (uint8_t)i;
    uint8_t s[SALT_LEN];
    for (int i = 0; i < SALT_LEN; i++) s[i] = (uint8_t)(0xa0 + i);
    const KeyMaterial530 km = derive_keys_530(ki, s, KEYFILE_KDF);
    check("5.3.0 AES keys", hex(&km.aeskey[0][0], sizeof km.aeskey),
          "bdf5bb4f2b6a1dd103a89721f650b926e32713aeb9d507dd4ea211a3af36fe1455d05bf97469554fcdce73616e24ec92eff09c1c64eb65bd1ca2d4eabb78f421"
          "fa43e81ef478c141bda4726191eeb647bee7482b536bdd1dcec0f29ef5ed749619a0e5178800c893187ce0865d597f1f");
    check("5.3.0 mask key", hex(km.maskkey, 64),
          "66728fb847503fc9c61ce5b2887f2e2445aa31484c8e4668b2492928401dab1eb7b22e8d285711b2886415cde192507f5be365f8090c817ebd25e1184817b355");
    check("5.3.0 MAC key", hex(km.mackey, 64),
          "89372d1d4b02f89fcbbea4503f0d65c6efe833d5f24b6fc9c1041eac3bac8c540c36ec85dde3f74d872837e2b03548ab2d1ad34040475920d4e102a2a4b5c622");
    if (km.lenmask != 0xcb) { puts("FAIL: 5.3.0 mask of the length byte"); fails++; }

    // One block through the core: pins the whitening, the AES layers and the quarter shuffle.
    const SillyAesCipher c(km.aeskey, km.maskkey);
    uint8_t x[64], t[64];
    for (int i = 0; i < 64; i++) x[i] = (uint8_t)(255 - i);
    c.encrypt_block(x);
    check("5.3.0 encrypt_block known answer", hex(x, 64),
          "885745e9c19cdecec9213f635d4f17c1fda99b784e354b4b515494cfd9235d0d286fabeea9e649824563373751438bc0cf36ac95172bbc987b309e26c6ad937b");
    c.decrypt_block(x);
    bool id = true;
    for (int i = 0; i < 64; i++) id &= x[i] == (uint8_t)(255 - i);
    if (!id) { puts("FAIL: 5.3.0 decrypt_block known answer"); fails++; }
    c.tweak(0, t);
    check("5.3.0 tweak of block 0", hex(t, 64),
          "e03eec17d03fe44ac141bf117436423c0193d774910196378c21d0959623fd957994d673842f8663d4b82bf2c623147190399ba7aa612d2ee99294dd0f229d37");
    c.tweak(258, t);
    check("5.3.0 tweak of block 258", hex(t, 64),
          "0857e302e41d794d88b9fd8a8f7c000669bee42eb942453d035b49e908eb9b2ab4f0a16a22d449643a41ff1d3bf6bd10d83289dd6347250261d9d39468ad328c");

    // Three blocks in CBC with the tweak, and back.
    Buf data(192), iv(64);
    for (size_t i = 0; i < data.size(); i++) data[i] = (uint8_t)(7 * i + 3);
    for (size_t i = 0; i < iv.size(); i++) iv[i] = (uint8_t)(0x40 + i);
    Buf ct = data;
    c.cbc_encrypt(ct.data(), ct.size(), iv.data());
    check("5.3.0 CBC known answer", hex(ct.data(), ct.size()),
          "e40441b0c7a6b0860f9e36c82a8c7fac202f8b484c325ac9099d97d03fd9425679a76cd2d80e4bb3ffb4df1085c90d64f8e35414f5770eecedba625554aa8d30"
          "5c5ba8982aeba97ea49734632d4464b2d78d6d1915e91b5617b4d408a397fbeb6dab3f08f190f69331eafa2f4711d219a24e2dec8eb1e00876d856c63446623b"
          "1a62ec89691f4de1473579c70fd53496114e2b6e31d4cc7fb480e1e8f9297832c3dda1c6929c4ece8d1777591795f9c51d58b1c846ff43410fb3507d1d36ee75");
    c.cbc_decrypt(ct.data(), ct.size(), iv.data());
    if (ct != data) { puts("FAIL: 5.3.0 CBC round trip"); fails++; }

    // The quarter shuffle: piece p of word w goes to word w ^ p, and twice is nothing.
    uint8_t q[64];
    for (int i = 0; i < 64; i++) q[i] = (uint8_t)i;
    quarter_shuffle(q);
    check("quarter shuffle", hex(q, 64),
          "000102031415161728292a2b3c3d3e3f101112130405060738393a3b2c2d2e2f202122233435363708090a0b1c1d1e1f303132332425262718191a1b0c0d0e0f");
    quarter_shuffle(q);
    for (int i = 0; i < 64; i++) id &= q[i] == i;
    if (!id) { puts("FAIL: the quarter shuffle is not its own inverse"); fails++; }

    // A phrase gives the 64 key bytes as Argon2 output, and from there the keys of a key file with those bytes.
    KeyInput phrase, same;
    phrase.usephrase = true;
    const char phr[] = "a phrase of twenty+ characters";
    phrase.phrase.assign(phr, phr + strlen(phr));
    const KdfParams small = { 10, 3, 1, KDF_ARGON2I };
    SecretBuf k = argon2(small.variant, (const uint8_t *)phr, strlen(phr), s, SALT_LEN, 1u << small.logm, small.t, small.p, 64, nullptr, 0, nullptr, 0, false);
    memcpy(same.key, k.data(), 64);
    const KeyMaterial530 from_phrase = derive_keys_530(phrase, s, small), from_bytes = derive_keys_530(same, s, small);
    if (memcmp(from_phrase.aeskey, from_bytes.aeskey, sizeof from_bytes.aeskey) || memcmp(from_phrase.maskkey, from_bytes.maskkey, 64) ||
        memcmp(from_phrase.mackey, from_bytes.mackey, 64) || from_phrase.lenmask != from_bytes.lenmask || !memcmp(from_phrase.mackey, km.mackey, 64))
      { puts("FAIL: 5.3.0 keys of a phrase"); fails++; }
  }

  // pad64 fills up to the next block and always adds a byte; unpad64 takes it off again, whatever the two
  // random bits above the length are.
  for (size_t n : { 0, 1, 63, 64, 65, 200 }) {
    Buf p(n), q;
    randbytes(p.data(), n);
    for (int mask : { 0x00, 0x5a, 0xff }) {
      q = p;
      pad64(q, (uint8_t)mask);
      if (q.size() != (n / 64 + 1) * 64 || (n && memcmp(q.data(), p.data(), n) != 0)) { printf("FAIL: pad64 of %zu bytes\n", n); fails++; }
      q[q.size() - 1] ^= 0xC0;
      unpad64(q, (uint8_t)mask);
      if (q != p) { printf("FAIL: pad64 round trip of %zu bytes\n", n); fails++; }
    }
  }

  // Format 5.3.0 through the container, with a key file and with a phrase: the size and the magic, a fresh
  // salt and IV for every container, and error 13 with nothing decrypted for a changed byte, for the tag
  // lines of the other format and for the other key.
  {
    KeyInput ki, other;
    memcpy(ki.key, key, sizeof ki.key);
    memcpy(other.key, key, sizeof other.key);
    other.key[NL - 1][7] ^= 1;
    for (size_t n : { 0, 1, 63, 64, 300 }) {
      Buf msg(n);
      randbytes(msg.data(), n);
      Buf f = msg, g = msg;
      seal(f, ki, FORMAT_530, KEYFILE_KDF);
      seal(g, ki, FORMAT_530, KEYFILE_KDF);
      if (f.size() != 88 + 64 * (n / 64 + 1) + TAG_LEN || memcmp(f.data(), MAGIC_530, 4) != 0) { printf("FAIL: 5.3.0 container of %zu bytes\n", n); fails++; }
      if (!memcmp(&f[8], &g[8], SALT_LEN) || !memcmp(&f[24], &g[24], 64) || !memcmp(&f[88], &g[88], 64)) { puts("FAIL: 5.3.0 salt, IV or first block repeat"); fails++; }
      const Format tag520 = FORMAT_520, tag530 = FORMAT_530;
      Buf t = f;
      if (exit_code([&] { unseal(t, ki, &tag520); }) != 13 || t != f) { puts("FAIL: a 5.3.0 container under 5.2.0 tag lines is not error 13"); fails++; }
      if (exit_code([&] { unseal(t, other); }) != 13 || t != f) { puts("FAIL: a 5.3.0 container opens with another key"); fails++; }
      for (size_t at : { (size_t)4, (size_t)8, (size_t)24, (size_t)88, f.size() - TAG_LEN - 1, f.size() - 1 }) {
        t = f;
        t[at] ^= 0x01;
        if (exit_code([&] { unseal(t, ki); }) != 13) { printf("FAIL: a 5.3.0 container with byte %zu changed is not error 13\n", at); fails++; }
      }
      unseal(f, ki, &tag530);
      unseal(g, ki);
      if (f != msg || g != msg) { printf("FAIL: 5.3.0 seal and unseal of %zu bytes\n", n); fails++; }
    }
    KeyInput phrase;
    phrase.usephrase = true;
    const char phr[] = "a phrase of twenty+ characters";
    phrase.phrase.assign(phr, phr + strlen(phr));
    Buf msg(100);
    randbytes(msg.data(), msg.size());
    for (const KdfParams &small : { KdfParams{ 10, 1, 1, KDF_ARGON2ID }, KdfParams{ 10, 3, 1, KDF_ARGON2I } }) {
      Buf f = msg;
      seal(f, phrase, FORMAT_530, small);
      if (f[4] != small.logm || f[5] != small.t || f[6] != small.p || f[7] != small.variant) { puts("FAIL: 5.3.0 KDF parameters not in header"); fails++; }
      Buf refused = f;
      phrase.any_kdf = false;
      if (exit_code([&] { unseal(refused, phrase); }) != 13 || refused != f) { puts("FAIL: a 5.3.0 container with a 1 MiB table is not refused"); fails++; }
      phrase.any_kdf = true;
      unseal(f, phrase);
      if (f != msg) { puts("FAIL: 5.3.0 phrase seal and unseal"); fails++; }
    }
  }

  // The quarter shuffle from its definition, on random bytes: piece p of word w is piece p of word w ^ p
  // of the input, so every word keeps piece 0 and gets one piece from each of the other three words.
  {
    uint8_t in[64], out[64];
    randbytes(in, sizeof in);
    memcpy(out, in, sizeof out);
    quarter_shuffle(out);
    bool ok = true;
    for (int w = 0; w < 4; w++)
      for (int p = 0; p < 4; p++) ok = ok && memcmp(out + 16 * w + 4 * p, in + 16 * (w ^ p) + 4 * p, 4) == 0;
    if (!ok) { puts("FAIL: the quarter shuffle does not take piece p of word w to word w ^ p"); fails++; }
  }

  // CBC with the tweaks computed ahead, in both formats, and the number of threads for a file.
  {
    uint8_t aeskey[AES_LAYERS][16], maskkey[64];
    randbytes(&aeskey[0][0], sizeof aeskey);
    randbytes(maskkey, sizeof maskkey);
    const size_t A = TWEAK_CHUNK / 64, D = TWEAK_CHUNK / 256;  // the blocks of a chunk
    cbc_with_workers<64>(SillyAesCipher(aeskey, maskkey), "5.3.0", { 1, 2, 3, A - 1, A, A + 1, 2 * A, 2 * A + 1, 10 * A + 3, 40 * A + 1 });
    cbc_with_workers<256>(cipher, "5.2.0", { 1, 2, 3, D - 1, D, D + 1, 2 * D + 1, 10 * D + 3, 13 * D });

    // None on one CPU, one CPU for the chain, at most what the format has use for, none for fewer than 16
    // chunks (256 KiB).
    const size_t big = 64 * TWEAK_CHUNK, least = 15 * TWEAK_CHUNK + 1;
    struct { unsigned cpus; size_t n; unsigned most, want; } cases[] = {
      { 1, big, 4, 0 }, { 2, big, 4, 1 }, { 3, big, 4, 2 }, { 4, big, 4, 3 }, { 5, big, 4, 4 }, { 64, big, 4, 4 }, { 64, big, 1, 1 },
      { 8, least - 1, 4, 0 }, { 8, least, 4, 4 }, { 2, least, 4, 1 }, { 0, big, 4, 0 }, { 8, 0, 4, 0 }, { 8, 1, 4, 0 },
    };
    for (auto &k : cases)
      if (tweak_workers(k.cpus, k.n, k.most) != k.want) { printf("FAIL: tweak_workers(%u, %zu, %u) is %u, not %u\n", k.cpus, k.n, k.most, tweak_workers(k.cpus, k.n, k.most), k.want); fails++; }
    const unsigned cpus = usable_cpus();
    if (cpus < 1) { puts("FAIL: usable_cpus is 0"); fails++; }
    printf("info: this process may use %u CPUs; for a file of 1 MiB, threads that compute tweaks ahead: %u in format 5.3.0, %u in format 5.2.0\n",
           cpus, tweak_workers(cpus, 1 << 20, SillyAesCipher::TWEAK_WORKERS), tweak_workers(cpus, 1 << 20, SillyDesCipher::TWEAK_WORKERS));
  }

  // The cipher of format 5.3.0 with random keys, as the DES core above: CBC and back, equal plaintext
  // blocks, every layer key and the mask key, the tweak per block, diffusion both ways, and seven equal
  // AES keys, which the whitening still makes seven different layers.
  {
    uint8_t aeskey[AES_LAYERS][16], maskkey[64], iv64[64];
    randbytes(&aeskey[0][0], sizeof aeskey);
    randbytes(maskkey, sizeof maskkey);
    randbytes(iv64, sizeof iv64);
    const SillyAesCipher c(aeskey, maskkey);
    auto enc530 = [](const SillyAesCipher &with, Buf x, const uint8_t *v) { with.cbc_encrypt(x.data(), x.size(), v); return x; };
    auto dec530 = [](const SillyAesCipher &with, Buf x, const uint8_t *v) { with.cbc_decrypt(x.data(), x.size(), v); return x; };
    Buf one(64), other(64);
    randbytes(one.data(), 64);
    randbytes(other.data(), 64);
    Buf three = one;
    three.insert(three.end(), other.begin(), other.end());
    three.insert(three.end(), one.begin(), one.end());
    const Buf sealed = enc530(c, three, iv64);
    if (dec530(c, sealed, iv64) != three) { puts("FAIL: 5.3.0 cbc round trip"); fails++; }
    if (diffbits(&sealed[0], &sealed[128], 64) < 192) { puts("FAIL: 5.3.0 equal blocks give related ciphertext"); fails++; }
    for (int i = 0; i < 64; i += 16)
      if (!memcmp(&sealed[i], &sealed[128 + i], 16)) { puts("FAIL: 5.3.0 repeated 16-byte word"); fails++; break; }

    const Buf base = enc530(c, one, iv64);
    for (int l = 0; l < AES_LAYERS; l++)
      for (int bit : { 0, 61, 127 }) {
        uint8_t alt[AES_LAYERS][16];
        memcpy(alt, aeskey, sizeof alt);
        alt[l][bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
        if (diffbits(base.data(), enc530(SillyAesCipher(alt, maskkey), one, iv64).data(), 64) < 192) { printf("FAIL: 5.3.0 AES key %d bit %d has no effect\n", l, bit); fails++; }
      }
    for (int bit : { 0, 255, 511 }) {
      uint8_t alt[64];
      memcpy(alt, maskkey, sizeof alt);
      alt[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      if (diffbits(base.data(), enc530(SillyAesCipher(aeskey, alt), one, iv64).data(), 64) < 192) { printf("FAIL: 5.3.0 mask key bit %d has no effect\n", bit); fails++; }
    }

    // The tweak differs per block index, in every byte of the index: equal inputs to the core at
    // different places give unrelated outputs.
    {
      const uint8_t zero[64] = { 0 };
      const Buf two(128, 0);
      const Buf x = enc530(c, two, zero);                                  // block 0: u = 0; block 1: u = c_0
      const Buf x1 = enc530(c, Buf(x.begin(), x.begin() + 64), zero);     // block 0 with u = c_0
      if (diffbits(&x[64], x1.data(), 64) < 192) { puts("FAIL: 5.3.0 tweak does not depend on block index"); fails++; }
      uint8_t t0[64], t1[64];
      c.tweak(0, t0);
      for (int byte = 0; byte < 8; byte++) {
        c.tweak((uint64_t)1 << (8 * byte), t1);
        if (diffbits(t0, t1, 64) < 192) { printf("FAIL: 5.3.0 tweak values related (index byte %d)\n", byte); fails++; }
      }
    }

    avalanche530(c, true, "5.3.0 encrypt");
    avalanche530(c, false, "5.3.0 decrypt");
    {
      uint8_t same[AES_LAYERS][16];
      for (int l = 0; l < AES_LAYERS; l++) memcpy(same[l], aeskey[0], 16);
      const SillyAesCipher equal(same, maskkey);
      avalanche530(equal, true, "5.3.0 identical-keys encrypt");
      uint8_t x[64], y[64];
      randbytes(x, 64);
      memcpy(y, x, 64);
      equal.encrypt_block(y);
      if (diffbits(x, y, 64) < 192) { puts("FAIL: 5.3.0 identical keys: output related to input"); fails++; }
      equal.encrypt_block(y);
      if (diffbits(x, y, 64) < 192) { puts("FAIL: 5.3.0 identical keys: encrypt twice is the identity"); fails++; }
    }

    // What the destructor leaves does not depend on the keys: two ciphers that differ in every key are
    // the same bytes afterwards (round keys, whitening and the keyed HMAC states are gone).
    alignas(SillyAesCipher) static uint8_t room[2][sizeof(SillyAesCipher)];
    uint8_t aeskey2[AES_LAYERS][16], maskkey2[64];
    randbytes(&aeskey2[0][0], sizeof aeskey2);
    randbytes(maskkey2, sizeof maskkey2);
    SillyAesCipher *r[2] = { new (room[0]) SillyAesCipher(aeskey, maskkey), new (room[1]) SillyAesCipher(aeskey2, maskkey2) };
    const bool differ = memcmp(room[0], room[1], sizeof room[0]) != 0;
    r[0]->~SillyAesCipher();
    r[1]->~SillyAesCipher();
    if (!differ || memcmp(room[0], room[1], sizeof room[0]) != 0) { puts("FAIL: 5.3.0 keys are left behind by the destructor of the cipher"); fails++; }
  }

  // The keys of format 5.3.0: a changed bit of the 64 key bytes or of the salt changes every key, the
  // seven AES keys differ from each other, the MAC key is not the one that format 5.2.0 makes of the same
  // key file and salt, and the destructor leaves none of them.
  {
    KeyInput ki;
    memcpy(ki.key, key, sizeof ki.key);
    const KeyMaterial530 base = derive_keys_530(ki, salt, KEYFILE_KDF);
    auto shares_a_key = [&](const KeyMaterial530 &o) {
      bool same = !memcmp(o.maskkey, base.maskkey, 64) || !memcmp(o.mackey, base.mackey, 64);
      for (int l = 0; l < AES_LAYERS; l++) same = same || !memcmp(o.aeskey[l], base.aeskey[l], 16);
      return same;
    };
    for (int bit = 0; bit < NL * 64; bit += 7) {
      KeyInput alt;
      memcpy(alt.key, key, sizeof alt.key);
      alt.key[bit / 64][bit / 8 % 8] ^= (uint8_t)(0x80 >> (bit % 8));
      if (shares_a_key(derive_keys_530(alt, salt, KEYFILE_KDF))) { printf("FAIL: 5.3.0 key bit %d leaves a key as it was\n", bit); fails++; }
    }
    for (int bit = 0; bit < SALT_LEN * 8; bit += 5) {
      uint8_t s2[SALT_LEN];
      memcpy(s2, salt, SALT_LEN);
      s2[bit / 8] ^= (uint8_t)(0x80 >> (bit % 8));
      if (shares_a_key(derive_keys_530(ki, s2, KEYFILE_KDF))) { printf("FAIL: 5.3.0 salt bit %d leaves a key as it was\n", bit); fails++; }
    }
    for (int l = 0; l < AES_LAYERS; l++)
      for (int m = l + 1; m < AES_LAYERS; m++)
        if (!memcmp(base.aeskey[l], base.aeskey[m], 16)) { printf("FAIL: 5.3.0 AES keys %d and %d are equal\n", l, m); fails++; }
    const KeyMaterial des = derive_keys(ki, salt, KEYFILE_KDF);
    if (!memcmp(base.maskkey, base.mackey, 64) || !memcmp(base.mackey, des.mackey, 64) || !memcmp(base.maskkey, des.mackey, 64)) { puts("FAIL: 5.3.0 keys that should differ are equal"); fails++; }

    alignas(KeyMaterial530) static uint8_t room[2][sizeof(KeyMaterial530)];
    uint8_t s2[SALT_LEN];
    randbytes(s2, sizeof s2);
    KeyMaterial530 *r[2] = { new (room[0]) KeyMaterial530(derive_keys_530(ki, salt, KEYFILE_KDF)), new (room[1]) KeyMaterial530(derive_keys_530(ki, s2, KEYFILE_KDF)) };
    const bool differ = memcmp(room[0], room[1], sizeof room[0]) != 0;
    r[0]->~KeyMaterial530();
    r[1]->~KeyMaterial530();
    if (!differ || memcmp(room[0], room[1], sizeof room[0]) != 0) { puts("FAIL: 5.3.0 keys are left behind by the destructor of the key material"); fails++; }

    KeyInput ki2;
    memcpy(ki2.key, key, sizeof ki2.key);
    ki2.key[0][0] ^= 0xff;
    alignas(KeyMaterial) static uint8_t room520[2][sizeof(KeyMaterial)];
    KeyMaterial *d[2] = { new (room520[0]) KeyMaterial(derive_keys(ki, salt, KEYFILE_KDF)), new (room520[1]) KeyMaterial(derive_keys(ki2, salt, KEYFILE_KDF)) };
    const bool differ520 = memcmp(room520[0], room520[1], sizeof room520[0]) != 0;
    d[0]->~KeyMaterial();
    d[1]->~KeyMaterial();
    if (!differ520 || memcmp(room520[0], room520[1], sizeof room520[0]) != 0) { puts("FAIL: 5.2.0 keys are left behind by the destructor of the key material"); fails++; }
  }

  // A container of format 5.3.0 that is cut short, or whose KDF bytes are out of range, is error 13; and
  // sealing in place leaves no 16 bytes of the message anywhere in the container.
  {
    KeyInput ki;
    memcpy(ki.key, key, sizeof ki.key);
    Buf msg(300);
    randbytes(msg.data(), msg.size());
    Buf sealed = msg;
    seal(sealed, ki, FORMAT_530, KEYFILE_KDF);
    for (size_t i = 0; i + 16 <= sealed.size(); i++)
      if (!memcmp(&sealed[i], msg.data(), 16) || !memcmp(&sealed[i], msg.data() + msg.size() - 16, 16)) { puts("FAIL: plaintext left in a sealed 5.3.0 buffer"); fails++; break; }
    Buf t;
    for (size_t n : { (size_t)0, (size_t)3, (size_t)4, (size_t)88, (size_t)(88 + TAG_LEN), (size_t)(88 + 63 + TAG_LEN), sealed.size() - 1, sealed.size() - 64 }) {
      t.assign(sealed.begin(), sealed.begin() + n);
      if (exit_code([&] { unseal(t, ki); }) != 13) { printf("FAIL: a 5.3.0 container cut to %zu bytes is not error 13\n", n); fails++; }
    }
    const struct { size_t at; uint8_t value; } bad[] = { { 4, 22 }, { 4, 9 }, { 5, 0 }, { 5, 5 }, { 6, 0 }, { 6, 9 }, { 7, 2 } };
    for (const auto &b : bad) {
      t = sealed;
      t[b.at] = b.value;
      if (exit_code([&] { unseal(t, ki); }) != 13 || memcmp(&t[8], &sealed[8], sealed.size() - 8) != 0) { printf("FAIL: a 5.3.0 container with KDF byte %zu set to %u is not error 13\n", b.at, b.value); fails++; }
    }
    unseal(sealed, ki);
    if (sealed != msg) { puts("FAIL: 5.3.0 seal and unseal after the refusals"); fails++; }
  }

  // ct_equal: a difference at any place, in any bit, is seen; equal is equal; nothing is equal to nothing.
  {
    uint8_t a[64], b[64];
    for (int i = 0; i < 64; i++) a[i] = b[i] = (uint8_t)(i * 7 + 1);
    bool ok = ct_equal(a, b, 64) && ct_equal(a, b, 0) && ct_equal(a, a, 64);
    for (int i = 0; i < 64; i++)
      for (int bit = 0; bit < 8; bit++) {
        b[i] ^= (uint8_t)(1 << bit);
        if (ct_equal(a, b, 64)) ok = false;
        b[i] ^= (uint8_t)(1 << bit);
      }
    if (!ok) { puts("FAIL: ct_equal"); fails++; }
  }

  // The key file parser: comments, blank lines, tabs and a missing final newline are fine;
  // anything else that is not exactly eight 16-digit hexadecimal keys is error 5.
  {
    const char *good = "; comment\n\n  0001020304050607 trailing words\n\t08090A0B0C0D0E0F\n"
                       "1011121314151617\n1819202122232425\n2627282930313233\n3435363738394041\n"
                       "4243444546474849\n; no newline after the last key\n5051525354555657";
    std::string f = write_temp(good);
    uint8_t k[NL][8];
    readkeyfile(f, k);
    if (k[0][0] != 0x00 || k[0][7] != 0x07 || k[1][0] != 0x08 || k[1][7] != 0x0F || k[7][0] != 0x50 || k[7][7] != 0x57)
      { puts("FAIL: key file parsed wrongly"); fails++; }
    remove_file(f);
    const struct { const char *first; int more; } bad[] = {
      { "0001020304050607\n", 6 },  // seven keys
      { "000102030405060\n", 7 },   // 15 digits
      { "000102030405060G\n", 7 },  // not hexadecimal
      { "00010203040506070\n", 7 }  // 17 digits
    };
    for (const auto &c : bad) {
      std::string text = c.first;
      for (int i = 0; i < c.more; i++) text += "0001020304050607\n";
      f = write_temp(text);
      uint8_t kk[NL][8];
      if (exit_code([&] { readkeyfile(f, kk); }) != 5) { puts("FAIL: faulty key file accepted"); fails++; }
      remove_file(f);
    }
    // Every byte value in a digit place: only 0-9, a-f and A-F are accepted, with the right value. The
    // decoder works without branches, so this covers the whole table, the neighbours of each range included.
    for (int c = 0; c < 256; c++) {
      if (c == ' ' || c == '\t' || c == '\n' || c == '\r') continue;  // they split lines and tokens
      std::string text = "0";
      text += (char)c;
      text += std::string(14, '0') + "\n";
      for (int i = 1; i < NL; i++) text += "0001020304050607\n";
      f = write_temp(text);
      uint8_t kk[NL][8] = {};
      int rc = exit_code([&] { readkeyfile(f, kk); });
      remove_file(f);
      int want = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
      if (want < 0 ? rc != 5 : (rc != -1 || kk[0][0] != want)) { printf("FAIL: key file digit 0x%02X\n", c); fails++; }
    }
    uint8_t kk[NL][8];
    if (exit_code([&] { readkeyfile("/nonexistent/sillydes.key", kk); }) != 1) { puts("FAIL: missing key file is not error 1"); fails++; }
  }

  // Text made on another system. decode_text undoes the encoding that an editor or a shell gave a
  // key file or an e-mail text: a byte order mark, or UTF-16.
  {
    const struct { std::string in, want; } cases[] = {
      { "abc\n", "abc\n" },
      { "", "" },
      { "\xEF\xBB\xBF" "abc", "abc" },
      { "\xEF\xBB\xBF", "" },
      { utf16("ab\r\n", true), "ab\r\n" },
      { utf16("ab\r\n", false), "ab\r\n" },
      { std::string("\xFF\xFE\xE9\x00" "a\x00\x3D\xD8", 8), "?a?" },  // e acute, a, half of a surrogate pair
      { std::string("\xFE\xFF\x00" "a\x01\x00", 6), "a?" },
      { std::string("\xFF\xFE" "a\x00" "b", 5), "a" }                   // an odd last byte is dropped
    };
    for (const auto &c : cases) {
      std::string t = c.in;
      t.resize(decode_text((uint8_t *)&t[0], t.size()));
      if (t != c.want) { printf("FAIL: decode_text of %s\n", hex((const uint8_t *)c.in.data(), c.in.size()).c_str()); fails++; }
    }
  }

  // One key file, as the editors and shells of other systems write it, must give the same keys.
  {
    const std::string lf = "; a comment\n0001020304050607 first key\n\n\t08090A0B0C0D0E0F\n1011121314151617\n1819202122232425\n"
                           "2627282930313233\n3435363738394041\n4243444546474849\n5051525354555657\n";
    const std::string crlf = replace_all(lf, "\n", "\r\n"), cr = replace_all(lf, "\n", "\r");
    const std::string variants[] = { lf, crlf, cr, "\xEF\xBB\xBF" + lf, "\xEF\xBB\xBF" + crlf,
                                     utf16(lf, true), utf16(crlf, true), utf16(crlf, false), utf16(cr, false) };
    uint8_t first[NL][8];
    for (size_t i = 0; i < sizeof variants / sizeof variants[0]; i++) {
      std::string f = write_temp(variants[i]);
      uint8_t k[NL][8] = {};
      int rc = exit_code([&] { readkeyfile(f, k); });
      remove_file(f);
      if (i == 0) memcpy(first, k, sizeof first);
      if (rc != -1 || memcmp(first, k, sizeof k) != 0 || k[7][7] != 0x57) { printf("FAIL: key file variant %zu\n", i); fails++; }
    }
  }

  // E-mail text is written with LF only, the same bytes on every system, and is read back with
  // any line ending, with a byte order mark, as UTF-16 and inside a message.
  {
    check("armor known answer", [] { Buf a = high2low(Buf{ 'S', 'i', 'l', 'l', 'y', 'D', 'E', 'S' }, FORMAT_520); return std::string(a.begin(), a.end()); }().c_str(),
          "\n*BEGIN " FORMAT_NAME " message, valid char: 12\n\nIqZgP7Z4FJDz\n\n*END " FORMAT_NAME " message, CRC: -2065946841\n\n");
    Buf msg;
    for (int i = 0; i < 100; i++) msg.push_back((uint8_t)(i * 37 + 11));
    const Buf arm = high2low(msg, FORMAT_520);
    const std::string lf(arm.begin(), arm.end());
    check("armor of three lines", lf,
          "\n*BEGIN " FORMAT_NAME " message, valid char: 135\n\n2n1JSdz4uEsnK7qWlykFBZi0dQfj53ZSUuXBwVQwMMOfoDIODqG9fhDs7I9b\n"
          "X;7Kym15OcyoqTsXG6qGhxk19YhkZPfT12ZCQtWxsUQgILOPkCI:;pFtbgDc\n3H9LT:76ul0pKjw\n\n*END " FORMAT_NAME " message, CRC: -499477409\n\n");
    const std::string crlf = replace_all(lf, "\n", "\r\n"), cr = replace_all(lf, "\n", "\r");
    const std::string variants[] = { lf, crlf, cr, "\xEF\xBB\xBF" + lf.substr(1), "\xEF\xBB\xBF" + crlf,
                                     utf16(lf, true), utf16(crlf, true), utf16(crlf, false), utf16(cr, false),
                                     "Subject: a message\r\n\r\nSee below.\r\n" + crlf + "-- \r\nsent from somewhere\r\n" };
    for (size_t i = 0; i < sizeof variants / sizeof variants[0]; i++) {
      Buf out;
      Format named = FORMAT_530;
      int rc = exit_code([&] { out = low2high(Buf(variants[i].begin(), variants[i].end()), "test", &named); });
      if (rc != -1 || out != msg || named != FORMAT_520) { printf("FAIL: e-mail text variant %zu (error %d)\n", i, rc); fails++; }
    }
    const std::string old = replace_all(lf, FORMAT_NAME, "SillyDES 5.1.0");
    Format named = FORMAT_520;
    if (exit_code([&] { low2high(Buf(old.begin(), old.end()), "test", &named); }) != 8) { puts("FAIL: e-mail text of another format accepted"); fails++; }

    // The counts are 64-bit numbers on every system (unsigned long and long are 32 bits on Windows):
    // a count of 2^32 + n is not n, a count too large for 64 bits is only damage, and so is a CRC
    // that is not a 32-bit number.
    const struct { const char *name; const char *from, *to; int want; } damaged[] = {
      { "character count above 2^32", "valid char: 135", "valid char: 4294967431", 11 },
      { "character count above 2^64", "valid char: 135", "valid char: 99999999999999999999999", 11 },
      { "CRC above 2^32", "CRC: -499477409", "CRC: 3795489887", 12 },
    };
    for (const auto &d : damaged) {
      const std::string t = replace_all(lf, d.from, d.to);
      if (t == lf || exit_code([&] { low2high(Buf(t.begin(), t.end()), "test", &named); }) != d.want) { printf("FAIL: e-mail text with a %s\n", d.name); fails++; }
    }
  }

  // E-mail text of either format: the tag lines name the format that high2low is given, low2high reads
  // both and says which it was, the first BEGIN line decides, and an END line of the other format is no
  // END line (error 11).
  {
    Buf msg;
    for (int i = 0; i < 100; i++) msg.push_back((uint8_t)(i * 37 + 11));
    const Buf a520 = high2low(msg, FORMAT_520), a530 = high2low(msg, FORMAT_530);
    const std::string t520(a520.begin(), a520.end()), t530(a530.begin(), a530.end());
    const std::string begin530 = "\n*BEGIN SillyDES 5.3.0 message, valid char: 135\n\n2n1JSdz4";
    if (t530 == t520 || t530 != replace_all(t520, "SillyDES 5.2.0", "SillyDES 5.3.0") || t530.compare(0, begin530.size(), begin530) != 0 ||
        t530.find("\n\n*END SillyDES 5.3.0 message, CRC: -499477409\n\n") == std::string::npos || t530.find("5.2.0") != std::string::npos)
      { puts("FAIL: e-mail text of format 5.3.0"); fails++; }
    const std::string end520 = "*END SillyDES 5.2.0 message", end530 = "*END SillyDES 5.3.0 message";
    const struct { const char *name; std::string text; int want; Format named; } cases[] = {
      { "5.2.0", t520, -1, FORMAT_520 },
      { "5.3.0", t530, -1, FORMAT_530 },
      { "5.3.0 with CR LF inside a message", "Subject: a message\r\n\r\n" + replace_all(t530, "\n", "\r\n") + "-- \r\n", -1, FORMAT_530 },
      { "5.2.0 followed by 5.3.0", t520 + t530, -1, FORMAT_520 },
      { "5.3.0 followed by 5.2.0", t530 + t520, -1, FORMAT_530 },
      { "5.2.0 with the END line of 5.3.0", replace_all(t520, end520, end530), 11, FORMAT_520 },
      { "5.3.0 with the END line of 5.2.0", replace_all(t530, end530, end520), 11, FORMAT_530 },
    };
    for (const auto &c : cases) {
      Buf out;
      Format named = c.named == FORMAT_520 ? FORMAT_530 : FORMAT_520;
      int rc = exit_code([&] { out = low2high(Buf(c.text.begin(), c.text.end()), "test", &named); });
      if (rc != c.want || named != c.named || (rc == -1 && out != msg)) { printf("FAIL: e-mail text: %s (error %d)\n", c.name, rc); fails++; }
    }
  }

  // Size arithmetic stops at the largest size instead of wrapping around.
  {
    bool ok = checked_add(SIZE_MAX - 1, 1) == SIZE_MAX && checked_mul(SIZE_MAX / 2, 2) == SIZE_MAX - 1 && checked_mul(0, SIZE_MAX) == 0;
    int thrown = 0;
    try { checked_add(SIZE_MAX, 1); } catch (const std::bad_alloc &) { thrown++; }
    try { checked_mul(SIZE_MAX / 2 + 1, 2); } catch (const std::bad_alloc &) { thrown++; }
    if (!ok || thrown != 2) { puts("FAIL: checked_add or checked_mul"); fails++; }
  }

  // Normalisation (NFKC) on cases whose answers come from the Unicode conformance file and from
  // Python's unicodedata; the complete file is run by the CMake target check_unicode.
  {
    typedef std::initializer_list<uint32_t> L;
    const struct { const char *name; L in, want; } cases[] = {
      { "composition", { 0x41, 0x30A }, { 0xC5 } },
      { "singleton", { 0x212B }, { 0xC5 } },
      { "canonical ordering", { 0x61, 0x315, 0x300, 0x5AE, 0x62 }, { 0xE0, 0x5AE, 0x315, 0x62 } },
      { "blocked by an equal class", { 0x61, 0x301, 0x301 }, { 0xE1, 0x301 } },
      { "not blocked by a lower class", { 0x61, 0x5AE, 0x300 }, { 0xE0, 0x5AE } },
      { "composition exclusion", { 0x958 }, { 0x915, 0x93C } },
      { "excluded mark", { 0x344 }, { 0x308, 0x301 } },
      { "decompose, reorder, compose", { 0x1E9B, 0x323 }, { 0x1E69 } },
      { "two starters", { 0x9C7, 0x9BE }, { 0x9CB } },
      { "text starting with a mark", { 0x301, 0x41, 0x30A }, { 0x301, 0xC5 } },
      { "full-width letter", { 0xFF21 }, { 0x41 } },
      { "half-width katakana", { 0xFF76, 0xFF9E }, { 0x30AC } },
      { "ligature", { 0xFB01 }, { 0x66, 0x69 } },
      { "superscript", { 0xB2 }, { 0x32 } },
      { "no-break space", { 0xA0 }, { 0x20 } },
      { "ideographic space", { 0x3000 }, { 0x20 } },
      { "spacing diaeresis", { 0xA8 }, { 0x20, 0x308 } },
      { "ohm sign", { 0x2126 }, { 0x3A9 } },
      { "outside the BMP, folded", { 0x1D400 }, { 0x41 } },
      { "outside the BMP, kept", { 0x1D11E }, { 0x1D11E } },
      { "Hangul jamo", { 0x1100, 0x1161, 0x11A8 }, { 0xAC01 } },
      { "Hangul LV and T", { 0xAC00, 0x11A8 }, { 0xAC01 } },
      { "Hangul LVT and T", { 0xAC01, 0x11A8 }, { 0xAC01, 0x11A8 } },
      { "longest decomposition", { 0xFDFA }, { 0x635, 0x644, 0x649, 0x20, 0x627, 0x644, 0x644, 0x647, 0x20, 0x639, 0x644, 0x64A, 0x647, 0x20, 0x648, 0x633, 0x644, 0x645 } },
      { "joiner kept by NFKC", { 0x65, 0x200D, 0x301 }, { 0x65, 0x200D, 0x301 } }
    };
    for (const auto &c : cases) {
      CodePoints cp(c.in), want(c.want), oracle(c.in);
      normalize(cp, false);
      if (cp != want) { printf("FAIL: normalisation: %s\n", c.name); fails++; }
      reference::normalize(oracle, false);  // what the normaliser is compared with below knows these answers too
      if (oracle != want) { printf("FAIL: normalisation by the reference: %s\n", c.name); fails++; }
      normalize(cp, false);
      if (cp != want) { printf("FAIL: normalisation not stable: %s\n", c.name); fails++; }
    }
    // Without the invisible characters, as a phrase is folded: what they kept apart now composes.
    const struct { const char *name; L in, want; } folded[] = {
      { "joiner between letter and mark", { 0x65, 0x200D, 0x301 }, { 0xE9 } },
      { "grapheme joiner between letter and mark", { 0x65, 0x34F, 0x301 }, { 0xE9 } },
      { "byte order mark", { 0xFEFF, 0x41 }, { 0x41 } },
      { "soft hyphen and zero width space", { 0x61, 0xAD, 0x62, 0x200B, 0x63 }, { 0x61, 0x62, 0x63 } },
      { "variation selector", { 0x2764, 0xFE0F }, { 0x2764 } },
      { "half-width Hangul filler", { 0x61, 0xFFA0, 0x62 }, { 0x61, 0x62 } },
      { "only invisible characters", { 0x200B, 0xFEFF }, {} }
    };
    for (const auto &c : folded) {
      CodePoints cp(c.in), want(c.want), oracle(c.in);
      normalize(cp, true);
      if (cp != want) { printf("FAIL: folding: %s\n", c.name); fails++; }
      reference::normalize(oracle, true);
      if (oracle != want) { printf("FAIL: folding by the reference: %s\n", c.name); fails++; }
    }
  }

  // The canonical form of a phrase: what is refused, and what is the same phrase.
  {
    const std::string base = "correct horse battery staple";
    std::string out;
    const struct { const char *name; std::string in; PhraseFault want; } faults[] = {
      { "tab", "correct horse\tbattery staple", PHRASE_CONTROL },
      { "arrow key", base + "\x1B[D", PHRASE_CONTROL },
      { "NUL", std::string("correct horse\0battery staple", 28), PHRASE_CONTROL },
      { "DEL", base + "\x7F", PHRASE_CONTROL },
      { "two CR", base + "\r\r", PHRASE_CONTROL },
      { "C1 control", base + utf8({ 0x85 }), PHRASE_CONTROL },
      { "control in a short phrase", "short\t", PHRASE_CONTROL },
      { "Latin-1", "cr\xE8me br\xFBl\xE9" "e \xE0 la carte", PHRASE_NOT_UTF8 },
      { "UTF-16", utf16(base, true), PHRASE_NOT_UTF8 },
      { "overlong, two bytes", base + "\xC0\x80", PHRASE_NOT_UTF8 },
      { "overlong, three bytes", base + "\xE0\x80\x80", PHRASE_NOT_UTF8 },
      { "overlong, four bytes", base + "\xF0\x80\x80\x80", PHRASE_NOT_UTF8 },
      { "surrogate", base + "\xED\xA0\x80", PHRASE_NOT_UTF8 },
      { "above U+10FFFF", base + "\xF4\x90\x80\x80", PHRASE_NOT_UTF8 },
      { "five-byte form", base + "\xF8\x88\x80\x80\x80", PHRASE_NOT_UTF8 },
      { "cut off", base + "\xC3", PHRASE_NOT_UTF8 },
      { "lone continuation byte", base + "\x80", PHRASE_NOT_UTF8 },
      { "19 characters", "nineteen characters", PHRASE_SHORT },
      { "19 characters and spaces", "nineteen characters      ", PHRASE_SHORT },
      { "19 characters of three bytes", utf8({ 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E,
                                               0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E, 0x65E5 }), PHRASE_SHORT },
      { "only invisible characters", utf8({ 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B,
                                            0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B, 0x200B }), PHRASE_SHORT },
      { "empty", "", PHRASE_SHORT }
    };
    for (const auto &c : faults)
      if (canon(c.in, out) != c.want) { printf("FAIL: phrase with %s is not refused as expected\n", c.name); fails++; }

    // Each of these is the phrase on the right, typed, piped or pasted in another way.
    const std::string creme = utf8({ 'c', 'r', 0xE8, 'm', 'e', ' ', 'b', 'r', 0xFB, 'l', 0xE9, 'e', ' ', 0xE0, ' ', 'l', 'a', ' ', 'c', 'a', 'r', 't', 'e' });
    const std::string twenty = "exactly 20 character";
    const std::string kanji20 = utf8({ 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E,
                                       0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C, 0x8A9E, 0x65E5, 0x672C });
    const struct { const char *name; std::string in, want; } same[] = {
      { "plain ASCII", base, base },
      { "CR", base + "\r", base },
      { "trailing spaces", base + "   ", base },
      { "trailing spaces and CR", base + "  \r", base },
      { "leading spaces are kept", "  " + base, "  " + base },
      { "exactly 20 characters", twenty, twenty },
      { "20 characters of three bytes", kanji20, kanji20 },
      { "NFC", creme, creme },
      { "NFD", utf8({ 'c', 'r', 'e', 0x300, 'm', 'e', ' ', 'b', 'r', 'u', 0x302, 'l', 'e', 0x301, 'e', ' ', 'a', 0x300, ' ', 'l', 'a', ' ', 'c', 'a', 'r', 't', 'e' }), creme },
      { "byte order mark and CR", "\xEF\xBB\xBF" + creme + "\r", creme },
      { "no-break spaces", replace_all(creme, " ", utf8({ 0xA0 })), creme },
      { "trailing ideographic space", creme + utf8({ 0x3000 }), creme },
      { "invisible characters", replace_all(creme, "br", utf8({ 'b', 0x200B, 0xAD, 'r', 0x200E })), creme },
      { "full-width letters", utf8({ 0xFF43, 0xFF52, 0xE8, 0xFF4D, 0xFF45, 0x3000, 'b', 'r', 0xFB, 'l', 0xE9, 'e', ' ', 0xE0, ' ', 'l', 'a', ' ', 0xFF43, 0xFF41, 0xFF52, 0xFF54, 0xFF45 }), creme },
      { "outside the BMP", base + utf8({ ' ', 0x1D11E }), base + utf8({ ' ', 0x1D11E }) },
      { "mathematical letters", utf8({ 0x1D41C, 0x1D428, 0x1D42B, 0x1D42B, 0x1D41E, 0x1D41C, 0x1D42D }) + base.substr(7), base }
    };
    for (const auto &c : same) {
      std::string again;
      if (canon(c.in, out) != PHRASE_OK || out != c.want) { printf("FAIL: phrase canonical form: %s\n", c.name); fails++; }
      if (canon(out, again) != PHRASE_OK || again != out) { printf("FAIL: phrase canonical form not stable: %s\n", c.name); fails++; }
    }
    // What stays different: case, and look-alikes that Unicode keeps apart.
    std::string a, b;
    canon(base, a);
    canon("Correct horse battery staple", b);
    if (a == b) { puts("FAIL: phrase folding ignores case"); fails++; }
    canon(replace_all(base, "c", utf8({ 0x441 })), b);  // Cyrillic es
    if (a == b) { puts("FAIL: phrase folding confuses Latin and Cyrillic"); fails++; }
  }

  // The canonical form is computed in constant time by src/text.cpp and in the plain way by
  // test/text_reference.cpp. Both must give the same for every phrase, or a phrase gives other keys:
  // every code point that a table names, strings of such code points, and lines with wrong bytes.
  {
    long differ = 0, done = 0;
    for (const UniDecomp &d : UNI_DECOMP) { differ += !same_normal_form({ d.cp }); done++; }
    for (const UniPair &c : UNI_COMPOSE) {
      differ += !same_normal_form({ c.first, c.second }) + !same_normal_form({ c.composed }) + !same_normal_form({ c.second, c.first });
      done += 3;
    }
    for (const UniClass &c : UNI_CCC) { differ += !same_normal_form({ 0x61, c.last, 0x301, c.first }); done++; }
    for (const UniRange &g : UNI_IGNORABLE) { differ += !same_normal_form({ 0x65, g.first, 0x301, g.last }); done++; }
    uint64_t state = 0x5EED5EED5EED5EEDull;
    for (int i = 0; i < 600; i++) {
      std::vector<uint32_t> v(test_random(state) % 20);
      for (uint32_t &c : v) c = test_code_point(state);
      differ += !same_normal_form(v);
      done++;
    }
    for (int i = 0; i < 800; i++) {
      std::string line;
      const bool plain = test_random(state) % 4 == 0;
      for (uint64_t k = test_random(state) % 36; k > 0; k--) line += utf8_of(plain ? 0x20 + (uint32_t)(test_random(state) % 0x5F) : test_code_point(state));
      for (uint64_t k = test_random(state) % 4; k > 0; k--) line += ' ';
      switch (test_random(state) % 10) {
        case 0: if (!line.empty()) line[test_random(state) % line.size()] = (char)test_random(state); break;  // a wrong byte
        case 1: if (!line.empty()) line.resize(test_random(state) % line.size()); break;                      // cut anywhere
        case 2: if (!line.empty()) line.insert(test_random(state) % line.size(), 1, (char)(test_random(state) % 0x20)); break;  // a control character
        case 3: line.insert(line.empty() ? 0 : test_random(state) % line.size(), 1, (char)(0x80 + test_random(state) % 0x80)); break;
        default: break;
      }
      if (test_random(state) % 3 == 0) line += '\r';
      if (test_random(state) % 40 == 0) line += '\r';
      differ += !same_canonical_form(line);
      done++;
    }
    // Every start of a sequence of two bytes or more, well-formed or not, in front of a phrase.
    for (uint32_t a = 0x80; a < 0x100; a++)
      for (uint32_t b : { 0x00, 0x41, 0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF, 0xC0, 0xFF }) {
        std::string line = { (char)a, (char)b };
        if (a >= 0xE0) line += (char)(0x80 + test_random(state) % 0x48);
        if (a >= 0xF0) line += (char)(0x80 + test_random(state) % 0x48);
        differ += !same_canonical_form(line + "nineteen characters");
        done++;
      }
    if (differ) { printf("FAIL: the normaliser differs from the reference on %ld of %ld inputs\n", differ, done); fails++; }
    // The control: the comparison sees a difference where there is one.
    {
      CodePoints kept = { 0x65, 0x200D, 0x301 }, folded = kept;
      normalize(kept, false);
      reference::normalize(folded, true);
      if (kept == folded) { puts("FAIL: the comparison with the reference sees no difference"); fails++; }
    }
  }

  // Hangul is computed, with multiplications where the definition divides. Every syllable stays
  // what it is, which it does only if it is taken apart and put together rightly; every syllable
  // takes a final consonant if it has none and keeps it apart if it has one; and a sample of the
  // syllables is put together from conjoining jamo.
  {
    long wrong = 0;
    for (uint32_t s = 0; s < 11172; s++) {
      const uint32_t final = 0x11A8 + s % 27;
      CodePoints one = { 0xAC00 + s }, two = { 0xAC00 + s, final };
      normalize(one, false);
      normalize(two, false);
      wrong += one != CodePoints({ 0xAC00 + s });
      wrong += two != (s % 28 ? CodePoints({ 0xAC00 + s, final }) : CodePoints({ 0xAC00 + s + (final - 0x11A7) }));
      if (s % 7 == 0) {
        CodePoints jamo = { 0x1100 + s / 588, 0x1161 + s % 588 / 28 };
        if (s % 28) jamo.push_back(0x11A7 + s % 28);
        normalize(jamo, false);
        wrong += jamo != one;
      }
    }
    if (wrong) { printf("FAIL: Hangul syllables: %ld wrong\n", wrong); fails++; }
  }

  // What the layout of the normaliser rests on: the longest decomposition has 18 code points, a
  // decomposition is at most 6 code points long for every byte of UTF-8 of what it replaces, and a
  // code point of the canonical form needs at most 16 bytes when it is typed in its parts.
  {
    size_t longest = 0;
    bool fits = true;
    for (const UniDecomp &d : UNI_DECOMP) {
      longest = std::max(longest, (size_t)d.len);
      fits = fits && d.cp >= 0xA0 && d.len <= 6 * utf8_of(d.cp).size();
    }
    // The bytes of a composed code point typed as its parts; a part that is composed is opened too.
    std::vector<size_t> typed(sizeof UNI_COMPOSE / sizeof UNI_COMPOSE[0], 0);
    size_t most = 9;  // a Hangul syllable as three conjoining jamo
    for (int pass = 0; pass < 8; pass++)
      for (size_t i = 0; i < typed.size(); i++) {
        size_t bytes = 0;
        for (uint32_t part : { UNI_COMPOSE[i].first, UNI_COMPOSE[i].second }) {
          size_t b = utf8_of(part).size();
          for (size_t k = 0; k < typed.size(); k++)
            if (UNI_COMPOSE[k].composed == part) b = std::max(b, typed[k]);
          bytes += b;
        }
        typed[i] = bytes;
        most = std::max(most, bytes);
      }
    if (longest != 18 || !fits || most * PHRASE_MAX > PHRASE_LINE_MAX) { printf("FAIL: the bounds of the normaliser: longest %zu, a code point in %zu bytes\n", longest, most); fails++; }
  }

  // The sort of the normaliser: every input of zeros and ones up to 12 elements (a network that sorts
  // these sorts everything), and random inputs of other lengths, in both widths.
  {
    bool ok = true;
    for (size_t n = 0; n <= 12; n++)
      for (uint32_t bits = 0; bits < (1u << n); bits++) {
        uint64_t wide[12];
        uint32_t narrow[12];
        size_t ones = 0;
        for (size_t i = 0; i < n; i++) { wide[i] = narrow[i] = (bits >> i) & 1; ones += (bits >> i) & 1; }
        ct_sort(wide, n);
        ct_sort(narrow, n);
        for (size_t i = 0; i < n; i++) ok = ok && wide[i] == (i >= n - ones ? 1u : 0u) && narrow[i] == wide[i];
      }
    uint64_t state = 0x1234567887654321ull;
    for (size_t n : { 13, 17, 31, 32, 33, 100, 257, 1000, 4097 }) {
      std::vector<uint64_t> wide(n), want;
      std::vector<uint32_t> narrow(n), want32;
      for (size_t i = 0; i < n; i++) {
        wide[i] = test_random(state) >> (test_random(state) % 64);  // also values that differ in the top bit only
        narrow[i] = (uint32_t)test_random(state) >> (test_random(state) % 32);
      }
      wide[n / 2] = ~(uint64_t)0;
      narrow[n / 2] = ~0u;
      want = wide;
      want32 = narrow;
      std::sort(want.begin(), want.end());
      std::sort(want32.begin(), want32.end());
      ct_sort(wide.data(), n);
      ct_sort(narrow.data(), n);
      ok = ok && wide == want && narrow == want32;
    }
    if (!ok) { puts("FAIL: the sort of the normaliser"); fails++; }
  }

  // A line of a Windows console becomes the same UTF-8 as with the plain conversion of the tests:
  // pairs, halves of pairs in every place, and what has one, two and three bytes.
  {
    uint64_t state = 0x0123456789ABCDEFull;
    long differ = 0;
    for (int i = 0; i < 2000; i++) {
      std::vector<uint16_t> w(i < 4 ? (size_t)i : test_random(state) % 40);
      for (uint16_t &u : w) {
        const uint64_t r = test_random(state);
        switch (r % 6) {
          case 0: u = (uint16_t)(0xD800 + (r >> 8) % 0x400); break;
          case 1: u = (uint16_t)(0xDC00 + (r >> 8) % 0x400); break;
          case 2: u = (uint16_t)(0x20 + (r >> 8) % 0x5F); break;
          case 3: u = (uint16_t)(0x80 + (r >> 8) % 0x780); break;
          default: u = (uint16_t)(r >> 8); break;
        }
      }
      SecretBuf got, want;
      const size_t len = utf16_to_utf8(w.data(), w.size(), got);
      if (got.size() != 4 * w.size() || len > got.size()) { differ++; continue; }
      got.resize(len);
      reference::utf16_to_utf8(w.data(), w.size(), want);
      differ += got != want;
    }
    if (differ) { printf("FAIL: UTF-16 to UTF-8: %ld lines differ from the reference\n", differ); fails++; }
  }

  // A phrase holds at most 1000 code points, counted as the 20 are, and comes from a line of at most
  // 16000 bytes.
  {
    const std::string e_acute = utf8({ 0x65, 0x301 }), invisible = utf8({ 0x200B });
    std::string ascii, kanji, music, typed_in_parts, out;
    for (int i = 0; i < PHRASE_MAX; i++) {
      ascii += (char)('a' + i % 26);
      kanji += utf8({ 0x65E5 + (uint32_t)(i % 7) });
      music += utf8({ 0x1D11E });
      typed_in_parts += e_acute;
    }
    std::string filled = "twenty-two characters.";
    while (filled.size() < PHRASE_LINE_MAX) filled += invisible;
    const struct { const char *name; std::string in; PhraseFault want; size_t bytes; } cases[] = {
      { "1000 characters of one byte", ascii, PHRASE_OK, 1000 },
      { "1001 characters of one byte", ascii + "x", PHRASE_LONG, 0 },
      { "1000 characters of three bytes", kanji, PHRASE_OK, 3000 },
      { "1001 characters of three bytes", kanji + utf8({ 0x65E5 }), PHRASE_LONG, 0 },
      { "1000 characters of four bytes", music, PHRASE_OK, 4000 },
      { "1001 characters of four bytes", music + utf8({ 0x1D11E }), PHRASE_LONG, 0 },
      { "1000 characters typed as 2000, with spaces and a CR behind them", typed_in_parts + "   \r", PHRASE_OK, 2000 },
      { "1001 characters typed as 2002", typed_in_parts + e_acute, PHRASE_LONG, 0 },
      { "1000 characters and invisible ones", ascii.substr(0, 500) + invisible + invisible + ascii.substr(500), PHRASE_OK, 1000 },
      { "a line of 16000 bytes", filled, PHRASE_OK, 22 },
      { "a line of 16000 bytes and a CR", filled + "\r", PHRASE_OK, 22 },
      { "a line of 16001 bytes", filled + " ", PHRASE_LONG, 0 },
      { "a line of 16001 bytes and a CR", filled + " \r", PHRASE_LONG, 0 },
      { "a line of 40000 bytes", filled + filled + filled, PHRASE_LONG, 0 },
      { "too long and not UTF-8", ascii + "x\xFF", PHRASE_NOT_UTF8, 0 },
      { "too long with a control character", ascii + "\tx", PHRASE_CONTROL, 0 },
    };
    for (const auto &c : cases) {
      const PhraseFault f = canon(c.in, out);
      if (f != c.want || (f == PHRASE_OK && out.size() != c.bytes)) { printf("FAIL: the longest phrase: %s\n", c.name); fails++; }
      // The reference has no limit: what it makes of a phrase that can be used is the same bytes.
      SecretBuf plain(c.in.begin(), c.in.end());
      if (f == PHRASE_OK && (reference::canonical_phrase(plain) != PHRASE_OK || std::string(plain.begin(), plain.end()) != out)) { printf("FAIL: the longest phrase differs from the reference: %s\n", c.name); fails++; }
    }
  }

  // The Unicode tables are part of the file format: other tables give other keys for some phrases.
  // If this fails, the tables were regenerated; that needs a new format (see version.h).
  {
    Sha512 h;
    h.update((const uint8_t *)UNICODE_VERSION, sizeof UNICODE_VERSION);
    for (uint32_t v : UNI_DECOMP_POOL) hash32(h, v);
    for (const UniDecomp &d : UNI_DECOMP) { hash32(h, d.cp); hash32(h, d.pos); hash32(h, d.len); }
    for (const UniClass &c : UNI_CCC) { hash32(h, c.first); hash32(h, c.last); hash32(h, c.ccc); }
    for (const UniPair &p : UNI_COMPOSE) { hash32(h, p.first); hash32(h, p.second); hash32(h, p.composed); }
    for (const UniRange &r : UNI_IGNORABLE) { hash32(h, r.first); hash32(h, r.last); }
    uint8_t o[64];
    h.final(o);
    check("Unicode tables of format " FORMAT_NAME, hex(o, 64),
          "443ae981d8ff0cced092ab53044bd7b53f5e083055c5f254f0178b32d0e359e535ba846ec793940295b4cecf1b8204709bc166067da0bac77bfb7f73ebe0c6f1");
  }

  // Both secret buffer types keep their contents while they grow, across the page and the
  // 64 KiB mapping thresholds.
  {
    Buf a;
    SecretBuf b;
    for (size_t i = 0; i < 200000; i++) { a.push_back((uint8_t)(i * 7)); b.push_back((uint8_t)(i * 13)); }
    bool ok = true;
    for (size_t i = 0; i < 200000; i++) ok = ok && a[i] == (uint8_t)(i * 7) && b[i] == (uint8_t)(i * 13);
    Buf c = a;
    ok = ok && c == a;
    if (!ok) { puts("FAIL: secret buffers lose data when they grow"); fails++; }
  }

  // scrub_stack must remove what finished functions left on the stack. The control first shows that
  // the pattern is there, since under a sanitizer or another optimiser the frames may not line up.
  {
    leave_pattern();
#ifdef SANITIZED
    // The sanitizers move locals into red zones and fake stacks of their own: no layout to compare.
    if (true) {
#else
    if (find_pattern() < 1000) {
#endif
      puts("skipped: stack scrub test (the stack frames do not line up in this build)");
    } else {
      // scrub_stack cannot wipe its own frame, which is live while it works; its alignment padding
      // may keep a word, so a few bytes are allowed (Windows x64 also keeps 32 bytes of home space
      // for the callees below that frame).
      scrub_stack();
      size_t left = find_pattern();
      if (left > STACK_LEFT_MAX) { printf("FAIL: scrub_stack left %zu bytes of the pattern on the stack\n", left); fails++; }
    }
  }

  // Locking is best effort, so these run only when RLIMIT_MEMLOCK leaves room for them.
  {
    long limit_kb = memlock_limit_kb();
    long before = locked_kb();
#ifdef SANITIZED
    before = -1;
#endif
    if (before < 0 || limit_kb < 1024) {
      puts("skipped: memory locking tests (the lock limit is below 1 MiB, the OS does not report locked memory, or a sanitizer build)");
    } else {
      lock_stack();
      long after_stack = locked_kb();
      if (after_stack <= before) { puts("FAIL: lock_stack locked nothing"); fails++; }
      {
        SecretBuf s(100);
        if (locked_kb() < after_stack + 4) { puts("FAIL: SecretBuf is not locked"); fails++; }
      }
      if (locked_kb() != after_stack) { puts("FAIL: SecretBuf stays locked after it is freed"); fails++; }
      if (limit_kb < (512L << 10)) {
        size_t big = (size_t)(limit_kb + (64 << 10)) * 1024;  // 64 MiB over the limit
        void *p = secure_alloc(big);
        if (lock_memory(p, big) || locked_kb() != after_stack) { puts("FAIL: lock_memory past the limit"); fails++; }
        secure_free(p, big);
      }
    }
  }

  // A secret mapping exists only where the OS has one (Linux with memfd_secret) and is limited by
  // RLIMIT_MEMLOCK like mlock; it must be zero-filled and writable, and must refuse, not crash, past the limit.
  {
    const size_t n = 2 << 20;
    uint8_t *p = (uint8_t *)secret_map(n);
    if (!p) {
      puts("skipped: secret_map (this OS has no memfd_secret, the kernel or a filter refuses it, or the lock limit is below 2 MiB)");
    } else {
      bool zero = true;
      for (size_t i = 0; i < n; i += 4096) zero = zero && p[i] == 0;
      if (!zero) { puts("FAIL: secret_map is not zero-filled"); fails++; }
      memset(p, 0xA5, n);
      secure_free(p, n);
      puts("ok: secret_map gave a zero-filled mapping");
    }
    long limit_kb = memlock_limit_kb();
    if (limit_kb < (1L << 20)) {
      // The caller may hold CAP_IPC_LOCK, so a mapping past the limit is not wrong; a crash is.
      size_t big = (size_t)(limit_kb + (64 << 10)) * 1024;
      void *q = secret_map(big);
      if (q) secure_free(q, big);
      puts("ok: secret_map past the lock limit did not crash");
    }
  }

  // What the OS says is free decides error 7. It must be a real figure on every OS (UINT64_MAX is
  // "unknown", which the other systems must not need), and below what any machine has.
  {
    uint64_t avail = available_memory();
    printf("info: available_memory() reports %llu MiB\n", (unsigned long long)(avail >> 20));
    if (avail == 0) { puts("FAIL: available_memory reports nothing"); fails++; }
#if defined(_WIN32) || defined(__APPLE__)
    if (avail == UINT64_MAX) { puts("FAIL: available_memory does not know"); fails++; }
#endif
    if (avail != UINT64_MAX && avail > ((uint64_t)1 << 50)) { puts("FAIL: available_memory is beyond any machine"); fails++; }
  }

  // harden_process, last because it changes the process for good (no dumps, no debugger of the same user, and on
  // Windows no new code and no child process): the OS is asked what is in force.
  {
    harden_process();
    std::string detail;
    int state = check_hardening(detail);
    if (state > 0) { printf("FAIL: process hardening: %s\n", detail.c_str()); fails++; }
    else printf("info: process hardening: %s%s\n", state == 0 ? "" : "cannot be read back: ", detail.c_str());
  }

  if (fails) return 1;
  puts("ok: BLAKE2b, SHA-512, HMAC, Argon2id, DES, AES-128 and CRC-32 known answers; KDF bounds; S-box circuits exhaustive; bitsliced lanes independent; "
       "AES and SHA-512 portable code and CPU instructions agree; SHA-512 at every fill of the last block; CBC with the tweaks computed ahead by 0 to 7 threads; the number of threads; core block known answer; "
       "format 5.3.0: keys, core block, tweak, CBC and quarter shuffle known answers, padding, container, "
       "the quarter shuffle from its definition, key, salt, mask key and tweak dependence, avalanche both ways, what the destructors leave; "
       "cipher round trips; whitening, salt, tweak and key-bit dependence; "
       "avalanche both ways; identical keys give distinct layers; fresh salt and IV per container; the two formats, their magics and their e-mail text; "
       "errors as exceptions; key file parser; secret buffers; "
       "key files and e-mail text in other line endings and encodings; normalisation; phrase canonical form; "
       "the normaliser against its reference, its sort and its bounds; Hangul; UTF-16; the longest phrase; Unicode tables");
  return 0;
}
