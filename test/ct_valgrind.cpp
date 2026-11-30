// SPDX-License-Identifier: MIT
// Copyright (c) 1993-1994, 2026 Andy van Wezel
//
// Constant-time check in the style of ctgrind (TESTING.md section 5): the secret inputs are marked
// as uninitialised for Valgrind's Memcheck, which reports every conditional jump and every memory
// address that depends on them. Run under Valgrind with --error-exitcode, any report fails the test:
//
//   valgrind --error-exitcode=99 ./ct_valgrind
//
// Run alone the program only exercises the same code and prints ok.
//
// In scope: the key schedule and the layer of DES and of AES-128 (the portable code, and the glue
// around the AES instructions of the CPU where the build and the CPU have them), SHA-512, HMAC,
// BLAKE2b, the MAC compare, the hex decoding of key files, and for both formats the key derivation
// from a key file, the cipher in CBC mode, padding, and seal.
// Out of scope, by design (STRUCTURE.md section 12): Argon2id in phrase mode (data-dependent addressing),
// the normalisation of a phrase, and what runs after authentication (unpad256 and unpad64 branch on
// the length, which is public).
//
// Plaintext and keys are marked undefined; whatever is meant to be public, a ciphertext, a tag, the
// outcome of a comparison, is declassified before the program looks at it.

#include <cstdio>
#include <cstring>
#include <valgrind/memcheck.h>

#include "aes.h"
#include "blake2b.h"
#include "common.h"
#include "container.h"
#include "des.h"
#include "keys.h"
#include "sha512.h"
#include "sillyaes_cipher.h"
#include "sillydes_cipher.h"

static int fails;

static void secret(void *p, size_t n) { VALGRIND_MAKE_MEM_UNDEFINED(p, n); }
static void declassify(void *p, size_t n) { VALGRIND_MAKE_MEM_DEFINED(p, n); }

static void fill(uint8_t *p, size_t n, uint8_t seed)
{
  for (size_t i = 0; i < n; i++) p[i] = (uint8_t)(seed + i * 37u);
}

static void expect(bool ok, const char *what)
{
  if (!ok) { printf("FAIL: %s\n", what); fails++; }
}

// The control: a branch and a table index on a secret. Valgrind must report both; the test
// ct_valgrind_detects_a_leak expects this run to fail, so that a silent harness cannot pass.
static int leak()
{
  static const uint8_t table[256] = { 1 };
  volatile uint8_t byte = 7;
  secret((void *)&byte, 1);
  int n = 0;
  if (byte == 7) n++;
  n += table[byte];
  return n;
}

int main(int argc, char **argv)
{
  if (argc > 1 && strcmp(argv[1], "--leak") == 0) return leak() > 100;
  // DES: a secret key, then a secret key and secret data, both directions.
  {
    uint8_t key[8], data[256], copy[256];
    fill(key, sizeof key, 1);
    fill(data, sizeof data, 9);
    secret(key, sizeof key);
    Des d;
    d.setkey(key);
    for (int dir = 0; dir < 2; dir++) {
      memcpy(copy, data, sizeof copy);
      secret(copy, sizeof copy);
      d.layer(copy, dir == 0);
      declassify(copy, sizeof copy);
    }
    uint8_t one[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    secret(one, sizeof one);
    d.block(one, true);
    declassify(one, sizeof one);
  }

  // AES-128: a secret key through the key schedule, then secret data through the layer, both directions.
  // The portable code is the one that has to be free of secret branches and addresses; the code for the
  // AES instructions has none to begin with and is run where the build and the CPU have it. The key and
  // the block are those of FIPS 197 appendix C.1, so the answer is known.
  for (int hardware = 0; hardware < (Aes128::hardware_available() ? 2 : 1); hardware++) {
    uint8_t key[16], data[64], copy[64];
    for (int i = 0; i < 16; i++) key[i] = (uint8_t)i;
    for (int i = 0; i < 64; i++) data[i] = (uint8_t)(0x11 * (i % 16));
    static const uint8_t answer[16] = { 0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a };
    secret(key, sizeof key);
    Aes128 a;
    a.setkey(key, hardware == 1);
    memcpy(copy, data, sizeof copy);
    secret(copy, sizeof copy);
    a.layer(copy, true);
    declassify(copy, sizeof copy);
    for (int w = 0; w < 4; w++) expect(memcmp(copy + 16 * w, answer, 16) == 0, hardware ? "AES layer, CPU instructions" : "AES layer, portable");
    secret(copy, sizeof copy);
    a.layer(copy, false);
    declassify(copy, sizeof copy);
    expect(memcmp(copy, data, sizeof copy) == 0, hardware ? "AES layer back, CPU instructions" : "AES layer back, portable");
    uint8_t one[16];
    memcpy(one, data, sizeof one);
    secret(one, sizeof one);
    a.block(one, true);
    declassify(one, sizeof one);
    expect(memcmp(one, answer, 16) == 0, "AES single word");
  }

  // SHA-512, HMAC and BLAKE2b over secret input; HMAC with a secret key.
  {
    uint8_t msg[300], key[64], out[64];
    fill(msg, sizeof msg, 3);
    fill(key, sizeof key, 5);
    secret(msg, sizeof msg);
    secret(key, sizeof key);
    Sha512 s;
    s.update(msg, sizeof msg);
    s.final(out);
    declassify(out, sizeof out);
    Hmac512(key, sizeof key).mac(msg, sizeof msg, out);
    declassify(out, sizeof out);
    Blake2b b(64);
    b.update(msg, sizeof msg);
    b.final(out);
    declassify(out, sizeof out);
    uint8_t longout[200];
    blake2b_long(longout, sizeof longout, msg, 100);
    declassify(longout, sizeof longout);
  }

  // The MAC compare: a secret on either side; the outcome is the one thing that may become public.
  {
    uint8_t a[64], b[64];
    fill(a, sizeof a, 7);
    memcpy(b, a, sizeof b);
    secret(a, sizeof a);
    volatile bool eq = ct_equal(a, b, sizeof a);
    declassify((void *)&eq, sizeof eq);
    expect(eq, "ct_equal of equal arrays");
    b[63] ^= 1;
    secret(b, sizeof b);
    declassify(a, sizeof a);
    volatile bool ne = ct_equal(a, b, sizeof a);
    declassify((void *)&ne, sizeof ne);
    expect(!ne, "ct_equal of different arrays");
  }

  // The weak-key test, with the keys secret: only the verdict may depend on them.
  for (int weak = 0; weak < 2; weak++) {
    uint8_t key[NL][8];
    for (int n = 0; n < NL; n++) fill(key[n], 8, (uint8_t)(5 * n + 2));
    if (weak) memcpy(key[5], "\xE0\xE0\xE0\xE0\xF1\xF1\xF1\xF0", 8);  // E0E0E0E0F1F1F1F1 with another parity bit
    secret(key, sizeof key);
    volatile bool v = has_weak_key(key);
    declassify((void *)&v, sizeof v);
    expect(v == (weak == 1), "has_weak_key verdict");
  }

  // The hex decoding of a key file, every byte value with the byte secret.
  for (int c = 0; c < 256; c++) {
    uint8_t byte = (uint8_t)c;
    secret(&byte, 1);
    volatile uint32_t v = hex_digit(byte);
    declassify((void *)&v, sizeof v);
    bool digit = c >= '0' && c <= '9', lower = c >= 'a' && c <= 'f', upper = c >= 'A' && c <= 'F';
    uint32_t want = digit ? c - '0' : lower ? c - 'a' + 10 : upper ? c - 'A' + 10 : 0x100;
    if (!digit && !lower && !upper) {
      if (!(v & 0x100)) { printf("FAIL: hex_digit(0x%02X)\n", c); fails++; }
    } else if (v != want) {
      printf("FAIL: hex_digit(0x%02X)\n", c);
      fails++;
    }
  }

  // Key derivation from a key file and the cipher: a secret key file, plaintext and padding.
  {
    KeyInput in;
    in.usephrase = false;
    for (int n = 0; n < NL; n++) fill(in.key[n], 8, (uint8_t)(11 * n + 1));
    uint8_t salt[SALT_LEN], iv[256];
    fill(salt, sizeof salt, 21);
    fill(iv, sizeof iv, 22);
    uint8_t keycopy[NL][8];
    memcpy(keycopy, in.key, sizeof keycopy);
    secret(in.key, sizeof in.key);
    KeyMaterial km = derive_keys(in, salt, KEYFILE_KDF);

    SillyDesCipher c(km.key, salt);
    Buf plain(700);
    fill(plain.data(), plain.size(), 33);
    Buf data = plain;
    pad256(data, km.lenmask);  // the length byte is masked with a secret
    secret(data.data(), data.size());
    c.cbc_encrypt(data.data(), data.size(), iv);
    uint8_t tw[256];
    c.tweak(5, tw);
    declassify(tw, sizeof tw);
    declassify(data.data(), data.size());  // a ciphertext is public
    uint8_t tag[TAG_LEN], again[TAG_LEN];
    Hmac512(km.mackey, sizeof km.mackey).mac(data.data(), data.size(), tag);
    declassify(tag, sizeof tag);

    // What unseal does with a ciphertext: the same keys, the tag compare, the decryption.
    Hmac512(km.mackey, sizeof km.mackey).mac(data.data(), data.size(), again);
    volatile bool same = ct_equal(tag, again, TAG_LEN);
    declassify((void *)&same, sizeof same);
    expect(same, "tag compare");
    Buf back = data;
    c.cbc_decrypt(back.data(), back.size(), iv);
    declassify(back.data(), back.size());
    declassify(&km.lenmask, 1);
    unpad256(back, km.lenmask);
    expect(back == plain, "key file round trip");
    declassify(in.key, sizeof in.key);
    declassify(km.key, sizeof km.key);
    (void)keycopy;
  }

  // The same for format 5.3.0: a secret key file through its key derivation, the whitening and the AES
  // round keys made of the result, then plaintext and padding through the cipher, and what unseal does
  // with the ciphertext. One block through the core on its own and the quarter shuffle, with secret data.
  {
    KeyInput in;
    in.usephrase = false;
    for (int n = 0; n < NL; n++) fill(in.key[n], 8, (uint8_t)(13 * n + 3));
    uint8_t salt[SALT_LEN], iv[64];
    fill(salt, sizeof salt, 23);
    fill(iv, sizeof iv, 24);
    secret(in.key, sizeof in.key);
    KeyMaterial530 km = derive_keys_530(in, salt, KEYFILE_KDF);

    SillyAesCipher c(km.aeskey, km.maskkey);
    Buf plain(200);
    fill(plain.data(), plain.size(), 35);
    Buf data = plain;
    pad64(data, km.lenmask);  // the length byte is masked with a secret
    secret(data.data(), data.size());
    c.cbc_encrypt(data.data(), data.size(), iv);
    uint8_t tw[64];
    c.tweak(5, tw);
    declassify(tw, sizeof tw);
    declassify(data.data(), data.size());  // a ciphertext is public
    uint8_t tag[TAG_LEN], again[TAG_LEN];
    Hmac512(km.mackey, sizeof km.mackey).mac(data.data(), data.size(), tag);
    declassify(tag, sizeof tag);

    Hmac512(km.mackey, sizeof km.mackey).mac(data.data(), data.size(), again);
    volatile bool same = ct_equal(tag, again, TAG_LEN);
    declassify((void *)&same, sizeof same);
    expect(same, "5.3.0 tag compare");
    Buf back = data;
    c.cbc_decrypt(back.data(), back.size(), iv);
    declassify(back.data(), back.size());
    declassify(&km.lenmask, 1);
    unpad64(back, km.lenmask);
    expect(back == plain, "5.3.0 key file round trip");

    uint8_t block[64], copy[64];
    fill(block, sizeof block, 36);
    memcpy(copy, block, sizeof copy);
    secret(copy, sizeof copy);
    c.encrypt_block(copy);
    c.decrypt_block(copy);
    quarter_shuffle(copy);
    quarter_shuffle(copy);
    declassify(copy, sizeof copy);
    expect(memcmp(copy, block, sizeof copy) == 0, "5.3.0 one block there and back");
    declassify(in.key, sizeof in.key);
    declassify(km.aeskey, sizeof km.aeskey);
    declassify(km.maskkey, sizeof km.maskkey);
    declassify(km.mackey, sizeof km.mackey);
  }

  // The whole seal with a secret key file and secret plaintext (no Argon2id: key file mode).
  {
    KeyInput in;
    in.usephrase = false;
    in.allow_weak = true;  // seal branches on the weak-key verdict, the one thing about the key that it says; has_weak_key is checked below
    for (int n = 0; n < NL; n++) fill(in.key[n], 8, (uint8_t)(5 * n + 2));
    secret(in.key, sizeof in.key);
    Buf d(1000);
    fill(d.data(), d.size(), 44);
    secret(d.data(), d.size());
    seal(d, in, FORMAT_520, KEYFILE_KDF);
    declassify(d.data(), d.size());
    declassify(in.key, sizeof in.key);
    expect(d.size() == format_info(FORMAT_520).hdr_len + 1024 + TAG_LEN, "sealed size");
  }
  {
    KeyInput in;
    in.usephrase = false;
    for (int n = 0; n < NL; n++) fill(in.key[n], 8, (uint8_t)(7 * n + 4));
    secret(in.key, sizeof in.key);
    Buf d(1000);
    fill(d.data(), d.size(), 45);
    secret(d.data(), d.size());
    seal(d, in, FORMAT_530, KEYFILE_KDF);
    declassify(d.data(), d.size());
    declassify(in.key, sizeof in.key);
    expect(d.size() == format_info(FORMAT_530).hdr_len + 1024 + TAG_LEN, "sealed size of format 5.3.0");
  }

  // Argon2i in phrase mode (a small table, so that Valgrind stays quick): with a secret phrase no branch and no
  // memory address depends on it, which is the reason for the mode. The result is compared with a run that
  // has no secrets. Argon2id is not in this test: its second half pass is data-dependent by design.
  {
    const uint8_t phrase[] = "a secret phrase of twenty+ characters";
    uint8_t salt[SALT_LEN];
    fill(salt, sizeof salt, 55);
    const KdfParams small = { 10, 3, 2, KDF_ARGON2I };
    KeyInput open;
    open.usephrase = true;
    open.phrase.assign(phrase, phrase + sizeof phrase - 1);
    KeyMaterial want = derive_keys(open, salt, small);

    KeyInput in;
    in.usephrase = true;
    in.phrase.assign(phrase, phrase + sizeof phrase - 1);
    secret(in.phrase.data(), in.phrase.size());
    KeyMaterial km = derive_keys(in, salt, small);
    declassify(km.key, sizeof km.key);
    declassify(km.mackey, sizeof km.mackey);
    declassify(in.phrase.data(), in.phrase.size());
    expect(memcmp(km.key, want.key, sizeof km.key) == 0 && memcmp(km.mackey, want.mackey, sizeof km.mackey) == 0, "Argon2i key derivation");

    // The keys of format 5.3.0 from the same secret phrase.
    KeyMaterial530 want530 = derive_keys_530(open, salt, small);
    secret(in.phrase.data(), in.phrase.size());
    KeyMaterial530 km530 = derive_keys_530(in, salt, small);
    declassify(km530.aeskey, sizeof km530.aeskey);
    declassify(km530.maskkey, sizeof km530.maskkey);
    declassify(km530.mackey, sizeof km530.mackey);
    declassify(&km530.lenmask, 1);
    declassify(in.phrase.data(), in.phrase.size());
    expect(memcmp(km530.aeskey, want530.aeskey, sizeof km530.aeskey) == 0 && memcmp(km530.maskkey, want530.maskkey, 64) == 0 &&
           memcmp(km530.mackey, want530.mackey, 64) == 0 && km530.lenmask == want530.lenmask, "Argon2i key derivation of format 5.3.0");
  }

  if (fails) return 1;
  puts("ok: no branch or address depends on a secret in DES, AES-128, SHA-512, HMAC, BLAKE2b, ct_equal, the hex decoder, and in both formats key derivation (key file, and a phrase through Argon2i), the cipher and seal");
  return 0;
}
