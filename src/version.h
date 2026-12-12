// SPDX-License-Identifier: MIT
// Copyright (c) 1993-1994, 2026 Andy van Wezel

#pragma once

// The program. Changes with every release.
#define PACKAGE_VERSION "5.3.4"

// The file formats, each named after the release that introduced it. The name of a format is hashed
// into its keys and written in its e-mail tags, and its magic starts every container, so changing
// either one makes the existing files of that format unreadable. Change the two together, and only
// when the bytes on disk or their meaning change; the files in test/format-* must keep decrypting
// until then. The rules that turn a typed phrase into bytes (canonical_phrase in text.h, with the
// tables in unicode_tables.h) are part of every format too: they decide which keys a phrase gives.
// A magic is 'S' 'D', then the major version of the format and its minor*16+patch.
//
// Format 5.2.0: eight DES layers on a 2048-bit block.
#define FORMAT_NAME_520 "SillyDES 5.2.0"
static const char MAGIC_520[4] = { 'S', 'D', 5, 0x20 };
// Format 5.3.0: AES-128 layers on a 512-bit block.
#define FORMAT_NAME_530 "SillyDES 5.3.0"
static const char MAGIC_530[4] = { 'S', 'D', 5, 0x30 };

// The name from which the code of format 5.2.0 builds its labels (keys.cpp, sillydes_cipher.cpp).
#define FORMAT_NAME FORMAT_NAME_520
