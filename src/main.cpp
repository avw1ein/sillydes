// SPDX-License-Identifier: MIT
// Copyright (c) 1993-1994, 2026 Andy van Wezel
//
// SillyDES - Linux command line port of the DOS program GPG by Andy van Wezel (1993 - 1994),
// ported and updated 2026.
//
// Build: cmake --preset default && cmake --build --preset default
//
// The file format differs from the MS DOS original and is not compatible with it.

#include <cctype>
#include <new>
#include <string>
#include <vector>

#include "armor.h"
#include "common.h"
#include "container.h"
#include "keys.h"
#include "platform.h"

namespace {

struct Args {
  bool encrypt = true;
  bool binary = true;  // false: e-mail (armored) text
  bool usephrase = false;
  bool requirelock = false;
  bool aes = false, des = false;  // the format to write; neither: SILLYDES_DES=1, else DEFAULT_FORMAT
  bool argon2i = false, argon2id = false;  // the phrase KDF; neither: the variables, else DEFAULT_KDF
  bool allowweak = false;
  std::string in, out, keyfile;
};

// The word that asks for a format when encrypting.
const char *word_of(Format format)
{
  return format == FORMAT_520 ? "des" : "aes";
}

void usage()
{
  const std::string unasked = word_of(DEFAULT_FORMAT);
  write_message(MSG_OUT,
    "SillyDES " PACKAGE_VERSION " Copyright (C) by Andy van Wezel 1993 - 1994, 2026 - 2027\n\n"
    "Usage: sillydes act=e|d|em|dm in=infile out=outfile phrase|key=keyfile [aes|des]\n"
    "                [argon2i|argon2id] [requirelock] [allowweak]\n"
    " e            Encryption.\n"
    " d            Decryption.\n"
    " em           Encryption to e-mail message.\n"
    " dm           Decryption from e-mail message.\n"
    " infile       Data to be en/decrypted.\n"
    " outfile      Result of en/decryption.\n"
    " keyfile      Contains the eight keys.\n"
    " phrase       Prompt for a phrase (20 to 1000 characters, 2 GiB of memory).\n"
    " aes, des     Optional, when encrypting: the format to write. aes is format 5.3.0 (AES-128\n"
    "              layers), des (or SILLYDES_DES=1) is format 5.2.0 (DES layers). Without a word\n"
    "              or the variable: " + unasked + ". Decryption needs no word: the file says which it is.\n"
    " argon2i, argon2id\n"
    "              Optional, when encrypting with phrase: how the phrase becomes keys. Argon2i\n"
    "              (the default; SILLYDES_ARGON2I=1) is for a machine shared with untrusted code,\n"
    "              Argon2id (SILLYDES_ARGON2ID=1) is about four times faster. A word goes before\n"
    "              a variable. Decryption needs no word.\n"
    " requirelock  Optional, with phrase: stop (error 15) if the 2 GiB cannot be locked in RAM.\n"
    " allowweak    FOR RESEARCH ONLY, never for real data. Optional, when encrypting with des (or\n"
    "              SILLYDES_ALLOW_WEAK=1): accept weak DES keys, from a keyfile or a phrase\n"
    "              (error 16 otherwise). Decryption accepts them without it.\n\n"
    "*SillyDES encrypts textfiles or executables in one of two formats. Format 5.2.0 performs\n"
    " a DES8 encryption with 2048-bit whitening: the block size grows to 2048 bits and eight\n"
    " 64-bit keys feed every layer. Format 5.3.0 has AES-128 layers on a 512-bit block.\n"
    " Output is authenticated (HMAC-SHA-512).\n"
    "*SillyDES is free software released under the MIT License (see the LICENSE file),\n"
    " and provided as is. Andy van Wezel makes no claims and offers no warranties\n"
    " of any sort with SillyDES.\n"
    "*The Unicode tables that bring a phrase into its canonical form are derived from\n"
    " the Unicode Character Database, Copyright (c) 1991-2026 Unicode, Inc., and are\n"
    " released under the Unicode License v3 (see the LICENSE.Unicode file).\n");
}

// argv[0] is the program name; the arguments are UTF-8 (the platform's entry point converts them).
Args parse_args(const std::vector<std::string> &argv)
{
  Args a;
  int bewerking = -1;  // 1 = encrypt, 2 = decrypt, 0 = invalid

  // The program, the four that every run needs, and at most one word of each of the four optional kinds.
  if (argv.size() < 5 || argv.size() > 9) errorexit(3);

  for (size_t i = 1; i < argv.size(); i++) {
    const std::string &arg = argv[i];
    size_t eq = arg.find('=');
    std::string name = arg.substr(0, eq == std::string::npos ? arg.size() : eq + 1);
    std::string val = eq == std::string::npos ? "" : arg.substr(eq + 1);
    for (char &c : name) c = (char)tolower((unsigned char)c);

    if (name == "act=") {
      if (bewerking != -1) { errarg = "act="; errorexit(9); }
      for (char &c : val) c = (char)tolower((unsigned char)c);
      bewerking = 0;
      if (val == "e")  { bewerking = 1; a.binary = true; }
      if (val == "d")  { bewerking = 2; a.binary = true; }
      if (val == "em") { bewerking = 1; a.binary = false; }
      if (val == "dm") { bewerking = 2; a.binary = false; }
    } else if (name == "in=") {
      if (!a.in.empty()) { errarg = "in="; errorexit(9); }
      a.in = val;
    } else if (name == "out=") {
      if (!a.out.empty()) { errarg = "out="; errorexit(9); }
      a.out = val;
    } else if (name == "key=") {
      if (!a.keyfile.empty()) { errarg = "key="; errorexit(9); }
      a.keyfile = val;
    } else if (name == "requirelock") {
      if (a.requirelock) { errarg = "requirelock"; errorexit(9); }
      a.requirelock = true;
    } else if (name == "aes") {
      if (a.aes) { errarg = "aes"; errorexit(9); }
      a.aes = true;
    } else if (name == "des") {
      if (a.des) { errarg = "des"; errorexit(9); }
      a.des = true;
    } else if (name == "argon2i") {
      if (a.argon2i) { errarg = "argon2i"; errorexit(9); }
      a.argon2i = true;
    } else if (name == "argon2id") {
      if (a.argon2id) { errarg = "argon2id"; errorexit(9); }
      a.argon2id = true;
    } else if (name == "allowweak") {
      if (a.allowweak) { errarg = "allowweak"; errorexit(9); }
      a.allowweak = true;
    } else if (name == "phrase") {
      if (a.usephrase) { errarg = "phrase"; errorexit(9); }
      a.usephrase = true;
    } else {
      errarg = arg;
      errorexit(4);
    }
  }

  if (bewerking == -1) { errarg = "act="; errorexit(10); }
  if (bewerking == 0)  { errarg = "act="; errorexit(4); }
  if (a.in.empty())    { errarg = "in="; errorexit(10); }
  if (a.out.empty())   { errarg = "out="; errorexit(10); }
  if (a.keyfile.empty() && !a.usephrase) { errarg = "phrase;key="; errorexit(10); }
  // The keys come from the phrase or from the key file, never from both: with both given only the phrase
  // would be used, and the key file would look like a second factor that it is not.
  if (!a.keyfile.empty() && a.usephrase) { errarg = "phrase;key="; errorexit(9); }
  a.encrypt = bewerking == 1;
  // Two words that ask for different things: the format, or the phrase KDF, is given twice.
  if (a.aes && a.des) { errarg = "aes;des"; errorexit(9); }
  if (a.argon2i && a.argon2id) { errarg = "argon2i;argon2id"; errorexit(9); }
  // Argon2i and Argon2id are ways to derive keys from a phrase; asked for on encryption without one it is a mistake, not a no-op.
  if (a.encrypt && (a.argon2i || a.argon2id) && !a.usephrase) { errarg = "phrase"; errorexit(10); }
  return a;
}

// Not inlined into main: everything run() keeps on the stack (and what its callees were inlined
// into it) must lie below main's frame, because scrub_stack wipes below main and cannot reach main's own frame.
SILLYDES_NOINLINE int run(const std::vector<std::string> &argv)
{
  if (argv.size() == 1) { usage(); return 3; }
  Args args = parse_args(argv);

  // What encryption writes. A word goes before a variable, and of the two KDF variables Argon2i goes
  // first. Decryption follows the file: its magic or its tag lines for the format, its header for the KDF.
  const Format format = args.des ? FORMAT_520 : args.aes ? FORMAT_530 : des_requested() ? FORMAT_520 : DEFAULT_FORMAT;
  KdfParams kdf = KEYFILE_KDF;
  if (args.usephrase)
    kdf = args.argon2i ? ARGON2I_KDF : args.argon2id ? ARGON2ID_KDF : argon2i_requested() ? ARGON2I_KDF : argon2id_requested() ? ARGON2ID_KDF : DEFAULT_KDF;
  // Weak keys are a matter of DES; the word asked for on encryption in another format is a mistake, not a no-op.
  if (args.encrypt && args.allowweak && format != FORMAT_520) { errarg = "des"; errorexit(10); }

  KeyInput keys;
  keys.usephrase = args.usephrase;
  keys.require_lock = args.requirelock || lock_required();
  keys.allow_weak = args.allowweak || weak_keys_allowed();
  if (args.usephrase) keys.phrase = getphrase(args.encrypt);

  if (args.in == args.out || same_file(args.in, args.out) ||
      (!args.keyfile.empty() && same_file(args.keyfile, args.out))) errorexit(6);

  if (!args.keyfile.empty()) {
    readkeyfile(args.keyfile, keys.key);
    // A warning, not an error: the keys are read and the run goes on.
    if (readable_by_others(args.keyfile))
      write_message(MSG_ERR, "WARNING: other users can read the key file: " + args.keyfile + "\n");
  }

  Buf d = readfile(args.in);
  if (args.encrypt) {
    seal(d, keys, format, kdf);
    if (!args.binary) d = high2low(d, format);
  } else if (args.binary) {
    unseal(d, keys);
  } else {
    // The tag lines of an e-mail text name a format, and the container inside must be of that format.
    Format tagged = FORMAT_520;
    d = low2high(d, args.in, &tagged);
    unseal(d, keys, &tagged);
  }
  writefile(args.out, d);
  return 0;
}

}  // namespace

// Every failure is an exception that ends up here, so the destructors of the keys, the cipher and
// the data buffer have run and wiped before the process exits. Windows has no UTF-8 arguments:
// wmain gets UTF-16, which utf8_args converts, and then calls run() the same way.
#ifdef _WIN32
int wmain(int argc, wchar_t *argv[])
#else
int main(int argc, char *argv[])
#endif
{
  harden_process();
  lock_stack();
  int rc;
  try {
#ifdef _WIN32
    std::vector<std::string> args;
    if (!utf8_args(argc, argv, args)) { errarg = "argument"; errorexit(4); }
    rc = run(args);
#else
    rc = run(std::vector<std::string>(argv, argv + argc));
#endif
  } catch (const ExitError &e) {
    rc = e.code;
  } catch (const std::bad_alloc &) {
    report_error(7);
    rc = 7;
  } catch (...) {
    report_error(7);
    rc = 7;
  }
  scrub_stack();
  exit_process(rc);
}
