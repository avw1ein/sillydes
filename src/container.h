// SPDX-License-Identifier: MIT
// Copyright (c) 1993-1994, 2026 Andy van Wezel

#pragma once

#include "common.h"
#include "keys.h"

// Pads, encrypts and authenticates `data` in place into a complete container of the given format.
void seal(Buf &data, const KeyInput &keys, Format format, const KdfParams &kdf);

// Verifies and decrypts a container in place; its magic says which format it is. Exits with error 13
// on any mismatch: a magic of no format, or of another format than `tagged`, which is the format that
// the tag lines of an e-mail text named (null for a container that did not come out of one).
void unseal(Buf &data, const KeyInput &keys, const Format *tagged = nullptr);
