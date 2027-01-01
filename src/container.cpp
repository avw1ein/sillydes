// SPDX-License-Identifier: MIT
// Copyright (c) 1993-1994, 2026 Andy van Wezel

#include "container.h"

#include <cstring>

#include "platform.h"
#include "sha512.h"
#include "sillyaes_cipher.h"
#include "sillydes_cipher.h"
#include "tweak_ring.h"

namespace {

bool all_zero(const uint8_t *p, size_t n)
{
  uint8_t acc = 0;
  for (size_t i = 0; i < n; i++) acc |= p[i];
  return acc == 0;
}

// What a format puts inside the container: its keys from the key file or the phrase and the salt, and
// its cipher. seal_as and unseal_as below are the container around it, the same for every format.
//
// Format 5.2.0: the keys of keys.h and the DES core of sillydes_cipher.h.
struct Scheme520 {
  KeyMaterial km;

  Scheme520(const KeyInput &keys, const uint8_t *salt, const KdfParams &kdf) : km(derive_keys(keys, salt, kdf)) {}

  // Only on the way in, and also for the keys of a phrase: a file that was sealed with such a key before
  // this check existed must still open.
  void check_keys(const KeyInput &keys) const
  {
    if (!keys.allow_weak && has_weak_key(km.key)) errorexit(16);
  }
  const uint8_t *mackey() const { return km.mackey; }
  void encrypt(Buf &data, const uint8_t *salt, const uint8_t *iv) const
  {
    SillyDesCipher cipher(km.key, salt);
    pad256(data, km.lenmask);
    cipher.cbc_encrypt(data.data(), data.size(), iv, tweak_workers(usable_cpus(), data.size(), SillyDesCipher::TWEAK_WORKERS));
  }
  void decrypt(uint8_t *p, size_t n, const uint8_t *salt, const uint8_t *iv) const
  {
    SillyDesCipher cipher(km.key, salt);
    cipher.cbc_decrypt(p, n, iv, tweak_workers(usable_cpus(), n, SillyDesCipher::TWEAK_WORKERS));
  }
  void unpad(Buf &data) const { unpad256(data, km.lenmask); }
};

// Format 5.3.0: the keys of KeyMaterial530 and the AES core of sillyaes_cipher.h. The salt is in every
// key, so the cipher does not take it.
struct Scheme530 {
  KeyMaterial530 km;

  Scheme530(const KeyInput &keys, const uint8_t *salt, const KdfParams &kdf) : km(derive_keys_530(keys, salt, kdf)) {}

  void check_keys(const KeyInput &) const {}  // AES-128 has no key that is refused
  const uint8_t *mackey() const { return km.mackey; }
  void encrypt(Buf &data, const uint8_t *, const uint8_t *iv) const
  {
    SillyAesCipher cipher(km.aeskey, km.maskkey);
    pad64(data, km.lenmask);
    cipher.cbc_encrypt(data.data(), data.size(), iv, tweak_workers(usable_cpus(), data.size(), SillyAesCipher::TWEAK_WORKERS));
  }
  void decrypt(uint8_t *p, size_t n, const uint8_t *, const uint8_t *iv) const
  {
    SillyAesCipher cipher(km.aeskey, km.maskkey);
    cipher.cbc_decrypt(p, n, iv, tweak_workers(usable_cpus(), n, SillyAesCipher::TWEAK_WORKERS));
  }
  void unpad(Buf &data) const { unpad64(data, km.lenmask); }
};

// Salt and IV are always drawn here; no caller can supply them. A fixed salt or IV would let two
// files share a permutation instance, which is the one thing the analysis requires never happens.
template <class Scheme>
void seal_as(Buf &data, const KeyInput &keys, const FormatInfo &f, const KdfParams &kdf)
{
  uint8_t iv[MAX_IV_LEN], salt[SALT_LEN];
  randbytes(salt, SALT_LEN);
  randbytes(iv, f.iv_len);
  if (all_zero(salt, SALT_LEN) || all_zero(iv, f.iv_len)) errorexit(14);
  Scheme scheme(keys, salt, kdf);
  scheme.check_keys(keys);  // the data is untouched when this fails

  // One allocation for the whole container, so the plaintext is never copied.
  data.reserve(checked_add(checked_add(checked_add(f.hdr_len, data.size()), f.block_len), TAG_LEN));
  scheme.encrypt(data, salt, iv);

  uint8_t hdr[4 + 4 + SALT_LEN + MAX_IV_LEN] = {};
  memcpy(hdr, f.magic, 4);
  hdr[4] = (uint8_t)kdf.logm; hdr[5] = (uint8_t)kdf.t; hdr[6] = (uint8_t)kdf.p; hdr[7] = (uint8_t)kdf.variant;
  memcpy(hdr + 8, salt, SALT_LEN);
  memcpy(hdr + 8 + SALT_LEN, iv, f.iv_len);
  data.insert(data.begin(), hdr, hdr + f.hdr_len);
  uint8_t tag[TAG_LEN];
  Hmac512(scheme.mackey(), 64).mac(data.data(), data.size(), tag);
  data.insert(data.end(), tag, tag + TAG_LEN);
}

template <class Scheme>
void unseal_as(Buf &d, const KeyInput &keys, const FormatInfo &f)
{
  size_t body = d.size() >= f.hdr_len + TAG_LEN ? d.size() - f.hdr_len - TAG_LEN : 0;
  if (body < f.block_len || body % f.block_len != 0) errorexit(13);
  KdfParams kdf = { d[4], d[5], d[6], d[7] };
  if (!(keys.any_kdf ? kdf_ok(kdf) : kdf_written(kdf))) errorexit(13);
  uint8_t iv[MAX_IV_LEN], salt[SALT_LEN];
  memcpy(salt, &d[8], SALT_LEN);
  memcpy(iv, &d[8 + SALT_LEN], f.iv_len);
  Scheme scheme(keys, salt, kdf);

  uint8_t tag[TAG_LEN];
  Hmac512(scheme.mackey(), 64).mac(d.data(), d.size() - TAG_LEN, tag);
  if (!ct_equal(tag, d.data() + d.size() - TAG_LEN, TAG_LEN)) errorexit(13);

  scheme.decrypt(d.data() + f.hdr_len, body, salt, iv);
  // Slide the plaintext down over the header; wipe the stale tail and the tag, then unpad.
  memmove(d.data(), d.data() + f.hdr_len, body);
  wipe(d.data() + body, d.size() - body);
  d.resize(body);
  scheme.unpad(d);
}

}  // namespace

// The two functions below are where a format is tied to its scheme.
void seal(Buf &data, const KeyInput &keys, Format format, const KdfParams &kdf)
{
  switch (format) {
    case FORMAT_520: seal_as<Scheme520>(data, keys, format_info(format), kdf); return;
    case FORMAT_530: seal_as<Scheme530>(data, keys, format_info(format), kdf); return;
  }
}

void unseal(Buf &d, const KeyInput &keys, const Format *tagged)
{
  Format format;
  if (d.size() < 4 || !format_of_magic(d.data(), &format) || (tagged && *tagged != format)) errorexit(13);
  switch (format) {
    case FORMAT_520: unseal_as<Scheme520>(d, keys, format_info(format)); return;
    case FORMAT_530: unseal_as<Scheme530>(d, keys, format_info(format)); return;
  }
}
