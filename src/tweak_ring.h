// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#pragma once

#include <cstddef>
#include <cstdint>

// CBC with a tweak for every block, for the ciphers of both formats. The tweaks depend on the keys and on the
// number of the block and not on the data, so threads can compute them ahead of the chain, which takes one
// block after the other. They are made in chunks of TWEAK_CHUNK bytes; threads start only for a run of at
// least TWEAK_MIN_CHUNKS chunks (256 KiB), and there are at most TWEAK_MAX_WORKERS of them.
enum { TWEAK_CHUNK = 16384, TWEAK_MIN_CHUNKS = 16, TWEAK_MAX_WORKERS = 4 };

// What the chain needs of a cipher. Both functions get the cipher; tweaks may be called from several threads
// at once, and throws nothing.
struct TweakedCipher {
  const void *cipher;
  size_t block;  // bytes, a divisor of TWEAK_CHUNK and at most 256
  // The tweaks of the blocks first to first + count - 1, `block` bytes for each.
  void (*tweaks)(const void *cipher, uint64_t first, size_t count, uint8_t *out);
  // A run of blocks with their tweaks at tw and the chain value before them in prev, which is replaced by the
  // last ciphertext block of the run.
  void (*run)(const void *cipher, uint8_t *p, size_t blocks, const uint8_t *tw, uint8_t *prev);
};

// In place; n must be a multiple of the block. `workers` threads besides the caller compute the tweaks ahead
// (at most TWEAK_MAX_WORKERS). The bytes are the same for every number of workers, 0 included, and if the OS
// gives fewer threads the caller computes what is left.
void tweaked_cbc(const TweakedCipher &c, uint8_t *p, size_t n, const uint8_t *iv, unsigned workers);

// The number of threads that compute tweaks ahead for n bytes, when the process may run on `cpus` CPUs and
// the format has use for `most` of them: one CPU stays for the chain, so none on one CPU and at most cpus - 1;
// none for fewer than TWEAK_MIN_CHUNKS chunks.
unsigned tweak_workers(unsigned cpus, size_t n, unsigned most);
