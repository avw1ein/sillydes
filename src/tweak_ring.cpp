// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel

#include "tweak_ring.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <new>

#include "common.h"
#include "platform.h"

namespace {

uint64_t chunks_of(size_t n) { return (uint64_t)n / TWEAK_CHUNK + (n % TWEAK_CHUNK != 0); }

// A loop that waits for another thread pauses a little, then gives up its time slice, so that a machine with
// fewer CPUs than threads goes on. A worker that is far ahead of the chain sleeps after that.
void wait_a_little(unsigned &spins, bool may_nap)
{
  if (spins < 64) pause_cpu();
  else if (!may_nap || spins < 1024) yield_thread();
  else nap_thread();
  if (spins < 1024) spins++;
}

// The tweaks of a file, computed ahead by workers in a ring of 2 * workers + 2 slots of a chunk each, in locked
// memory that is wiped when the ring ends. A chunk is claimed once, by a worker or by the chain (the caller),
// through the counter `claimed`. A worker claims chunk k only when the chain has used chunk k - slots
// (`consumed`), so that its slot is free, fills the slot and marks it ready. The chain takes the chunks in
// order: one that nobody has claimed it computes itself, so it never waits for a worker that has not started or
// that sleeps; it waits only for a chunk that a worker is computing. So the ring cannot stall, whatever the
// number of threads that the OS gives.
struct TweakRing {
  enum { MAX_SLOTS = 2 * TWEAK_MAX_WORKERS + 2 };

  const TweakedCipher &c;
  const uint64_t blocks, chunks;
  const unsigned slots;
  uint8_t *const mem;
  std::atomic<uint64_t> claimed, consumed;
  std::atomic<uint64_t> ready[MAX_SLOTS];  // chunk k + 1 when the tweaks of chunk k are in its slot
  Thread threads[TWEAK_MAX_WORKERS];
  unsigned started = 0;

  TweakRing(const TweakedCipher &cipher, size_t n, unsigned workers)
    : c(cipher), blocks(n / cipher.block), chunks(chunks_of(n)), slots(2 * workers + 2),
      mem((uint8_t *)locked_alloc(slots * (size_t)TWEAK_CHUNK)), claimed(0), consumed(0)
  {
    for (unsigned i = 0; i < MAX_SLOTS; i++) ready[i].store(0, std::memory_order_relaxed);
    for (unsigned i = 0; i < workers && start_thread(threads[i], work, this); i++) started++;
  }

  ~TweakRing()
  {
    for (unsigned i = 0; i < started; i++) join_thread(threads[i]);
    locked_free(mem, slots * (size_t)TWEAK_CHUNK);
  }

  TweakRing(const TweakRing &) = delete;
  TweakRing &operator=(const TweakRing &) = delete;

  uint8_t *slot(uint64_t k) const { return mem + (size_t)(k % slots) * TWEAK_CHUNK; }

  void fill(uint64_t k) const
  {
    const uint64_t per = TWEAK_CHUNK / c.block, first = k * per;
    c.tweaks(c.cipher, first, (size_t)std::min<uint64_t>(per, blocks - first), slot(k));
  }

  static void work(void *self)
  {
    TweakRing &r = *(TweakRing *)self;
    unsigned spins = 0;
    for (;;) {
      uint64_t k = r.claimed.load();
      if (k >= r.chunks) return;
      if (k >= r.consumed.load(std::memory_order_acquire) + r.slots) {
        wait_a_little(spins, true);
        continue;
      }
      if (!r.claimed.compare_exchange_weak(k, k + 1)) continue;
      r.fill(k);
      r.ready[k % r.slots].store(k + 1, std::memory_order_release);
      spins = 0;
    }
  }

  // The tweaks of chunk k, for the chain, which has used chunks 0 to k - 1.
  const uint8_t *take(uint64_t k)
  {
    uint64_t expected = k;
    if (claimed.compare_exchange_strong(expected, k + 1)) {
      fill(k);
      return slot(k);
    }
    unsigned spins = 0;
    while (ready[k % slots].load(std::memory_order_acquire) != k + 1) wait_a_little(spins, false);
    return slot(k);
  }

  void used(uint64_t k) { consumed.store(k + 1, std::memory_order_release); }
};

}  // namespace

unsigned tweak_workers(unsigned cpus, size_t n, unsigned most)
{
  if (cpus < 2 || chunks_of(n) < TWEAK_MIN_CHUNKS) return 0;
  return std::min(std::min<unsigned>(most, TWEAK_MAX_WORKERS), cpus - 1);
}

void tweaked_cbc(const TweakedCipher &c, uint8_t *p, size_t n, const uint8_t *iv, unsigned workers)
{
  uint8_t prev[256], tw[256];
  memcpy(prev, iv, c.block);
  workers = std::min<unsigned>(workers, TWEAK_MAX_WORKERS);
  if (workers > 0 && chunks_of(n) > 1) {
    TweakRing *ring = nullptr;
    try {
      ring = new TweakRing(c, n, workers);
    } catch (const std::bad_alloc &) {
      ring = nullptr;  // no memory for the ring: the tweaks are computed here, as without workers
    }
    if (ring) {
      for (uint64_t k = 0; k < ring->chunks; k++) {
        const size_t at = (size_t)k * TWEAK_CHUNK;
        c.run(c.cipher, p + at, std::min<size_t>(TWEAK_CHUNK, n - at) / c.block, ring->take(k), prev);
        ring->used(k);
      }
      delete ring;
      return;
    }
  }
  for (size_t b = 0; b + c.block <= n; b += c.block) {
    c.tweaks(c.cipher, b / c.block, 1, tw);
    c.run(c.cipher, p + b, 1, tw, prev);
  }
  wipe(tw, sizeof tw);
}
