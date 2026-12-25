// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Andy van Wezel
//
// libFuzzer entry for the code that reads what others made: the e-mail text and the container of both
// formats, and the phrase (TESTING.md section 1). The first byte chooses the case, and for the two round
// trips also the format. AddressSanitizer and UndefinedBehaviorSanitizer watch every run, and a round
// trip that gives other data is a trap.
//
// Built with SILLYDES_FUZZ_CONTROL it reads one byte past the data when that starts with a b: the
// fuzzer must find that, or its silence on the real build means nothing.

#include <cstring>
#include <new>

#include "armor.h"
#include "container.h"
#include "keys.h"
#include "text.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
  if (n < 1) return 0;
  const uint8_t sel = d[0];
  const Format format = (sel / 5) % 2 ? FORMAT_530 : FORMAT_520;
  d++;
  n--;
#ifdef SILLYDES_FUZZ_CONTROL
  if (n >= 1 && d[0] == 'b') {
    Buf in(d, d + n);
    const volatile uint8_t *p = in.data();
    (void)p[n];
  }
#endif
  try {
    switch (sel % 5) {
      case 0: {
        // E-mail text of either format, and the container in it, which must be of the format that its
        // lines name.
        Buf in(d, d + n);
        Format tagged = FORMAT_520;
        Buf o = low2high(in, "x", &tagged);
        KeyInput k;
        unseal(o, k, &tagged);
        break;
      }
      case 1: {
        // A container of either format; the magic says which.
        Buf in(d, d + n);
        KeyInput k;
        unseal(in, k);
        break;
      }
      case 2: {
        SecretBuf s(d, d + n);
        canonical_phrase(s);
        break;
      }
      case 3: {
        Buf in(d, d + n);
        Buf a = high2low(in, format);
        Format tagged = format == FORMAT_520 ? FORMAT_530 : FORMAT_520;
        Buf b = low2high(a, "x", &tagged);
        if (b != in || tagged != format) __builtin_trap();
        break;
      }
      case 4: {
        // With a key file: a phrase would run Argon2 with 2 GiB. The key bytes 07 are no weak DES key.
        Buf in(d, d + n), c(in);
        KeyInput k;
        memset(k.key, 7, sizeof k.key);
        seal(c, k, format, KEYFILE_KDF);
        unseal(c, k);
        if (c != in) __builtin_trap();
        break;
      }
    }
  } catch (const ExitError &) {
  } catch (const std::bad_alloc &) {
  }
  return 0;
}
