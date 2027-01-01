# SillyDES 5.4.0

Copyright (C) by Andy van Wezel, 1993 - 1994, 2026 - 2027.
Released under the MIT License (see [LICENSE](LICENSE)).

## Contents

- [Introduction](#introduction)
- [History](#history)
- [Ethics](#ethics)

1. [Quick start](#1-quick-start)
2. [Why use SillyDES?](#2-why-use-sillydes)
3. [How does it work?](#3-how-does-it-work)
4. [The encryption scheme](#4-the-encryption-scheme)
5. [How to use SillyDES with e-mail software](#5-how-to-use-sillydes-with-e-mail-software)
6. [How to use SillyDES normal style](#6-how-to-use-sillydes-normal-style)
7. [Keys](#7-keys)
8. [Intramural security](#8-intramural-security)
9. [Error levels](#9-error-levels)
10. [Disclaimer](#10-disclaimer)

What changed in each release is in [CHANGELOG.md](CHANGELOG.md). See also [VISUALIZATION.md](VISUALIZATION.md) for diagrams of one block going through the cipher of format 5.3.0 and [VISUALIZATION-5.2.0.md](VISUALIZATION-5.2.0.md) for those of format 5.2.0, [STRUCTURE.md](STRUCTURE.md) for the code layout, [TESTING.md](TESTING.md) for the tests and the CI, and [SECURITY.md](SECURITY.md) for the threat model and how to report a problem. All of it is also one book, a PDF that stands alone, reads from start to end and comes with every release; [doc/README.md](doc/README.md) says how it is made.

The security reasoning is in three documents: [ANALYSIS.md](ANALYSIS.md) for format 5.3.0 (AES-128 layers), [ANALYSIS-5.2.0.md](ANALYSIS-5.2.0.md) for format 5.2.0 (DES layers), with the same section numbers in both, and [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md) for what holds for both formats. The analysis of both formats was last done by Claude Fable 5.2 (Anthropic), working from the source code and from measurements that can be repeated (section 14 of ANALYSIS.md and of ANALYSIS-5.2.0.md); it is not an independent human review.

---

## Introduction

**THIS IS A HOBBY PROJECT**

SillyDES gives you a way to protect your data, whether you keep it at home or send it throughout the world. The program provides two sorts of output, High-ASCII and Low-ASCII. You can use the first for security at home. The second one is aimed at e-mail. SillyDES was originally released as GPG, a DOS program (1993 - 1994).

It runs on Linux, macOS and Windows, on x86-64 and arm64, and a file made on one of them opens on all the others, with a key file or with a phrase typed in any language: the same phrase gives the same keys on every system. Section 1 shows how to get and build it on your system.

The program reads and writes two file formats, and both are fully supported. Format 5.3.0 is built on AES-128, the Advanced Encryption Standard with a 128-bit key, and is what encryption writes unless you ask for the other. Format 5.2.0 is built on the Data Encryption Standard (DES), the cipher that gives the program its name. Decryption needs no choice: a file says which format it is. See section 2 for the reasoning behind both choices.

Every cryptographic algorithm in SillyDES is implemented in this repository from its published standard; the program links no cryptographic library. DES follows FIPS 46-3, AES-128 FIPS 197, SHA-512 FIPS 180-4, HMAC RFC 2104, BLAKE2b RFC 7693, Argon2i and Argon2id RFC 9106, and the CRC-32 is the IEEE 802.3 polynomial used by zlib. Each implementation is checked against the test vectors of its standard by the tests (`ctest`). AES-128 is implemented twice, with the same bytes as the result: as bitsliced code that runs on every CPU, and with the AES instructions of the CPU (AES-NI on x86-64, the ARMv8 Cryptography Extensions on arm64), which the program uses when the CPU it runs on has them. So is SHA-512: as portable code, and with the SHA-512 instructions of x86-64 and arm64. The one piece of outside material is data: the Unicode tables behind the canonical form of a phrase (section 7), generated from the Unicode Character Database into a source file; the normalisation itself is implemented here too, from Unicode Standard Annex #15, and passes the complete conformance file of that standard. Only the composition of these pieces is SillyDES's own: the block expansion and the eight-layer DES construction of format 5.2.0, and the quarter shuffle and the seven-layer AES-128 construction of format 5.3.0, both described in section 4.

Features:

- Two file formats, both read and written: format 5.3.0 (AES-128 layers), the default on encryption, and format 5.2.0 (DES layers).
- Format 5.3.0: AES-128 seven times over on a 512-bit block, with 512-bit whitening before every layer and after the last.
- Format 5.2.0: DES eight times over, with 2048-bit whitening between layers.
- A tweak per block that is as wide as the block (512 or 2048 bits), so every block is encrypted by its own instance of the cipher.
- HMAC-SHA-512 authentication (512-bit key and tag), checked before decryption.
- CRC-32 check on e-mail output.
- Key phrase (Argon2i, or Argon2id on request, 2 GiB of memory, salted) or key file; one key file serves both formats.
- One phrase gives the same keys on every system, however it was typed (Unicode NFKC).
- Constant-time AES-128 and DES: no key- or data-dependent memory access or branch during encryption. The same holds for the phrase on its way to the key derivation.
- Linux, macOS and Windows (x86-64 and arm64), the same two file formats: files made on one system open on every other.
- Self-contained: AES-128, DES, SHA-512, HMAC, BLAKE2b, Argon2i, Argon2id and CRC-32 are implemented from their standards, with no external cryptographic library.
- Easy to use.
- Expensive to guess: every guess at a phrase costs 2 GiB of memory and about 7.5 seconds, or about 2 seconds for a file made with Argon2id. Encryption itself is slow, about 150 MB/s in format 5.3.0 and about 15 MB/s in format 5.2.0 (section 2.5).

---

## History

The first experiments with block expansion, the idea this project is built around, date from the early nineties, when the USA lifted the export embargo on DES and AES did not exist yet. I worked it out on my own at the time; related ideas have been explored by others before and since, and I make no claim to priority. Big Blue (IBM) placed an example implementation of DES into the public domain. I found it on Fidonet. My first program was called Lowkeyed. Lowkeyed used a homebrew DES3 variant based on block expansion. To transport ciphertext in e-mails, I added a translation to low-ASCII. Hence the name Lowkeyed. This translation was common in those days, since e-mail attachments only came later. Then came the General Privacy Guard, GPG. GPG used six layers of DES. I kept developing the project in my head, but didn't make updates for a long time. GPG is nowadays a synonym for GnuPG and not General Privacy Guard. So here comes Odette! Odette is an ode to Tchaikovsky's *Swan Lake*. At least, that's what I was thinking. The name Odette is already quite overloaded. So instead I settled on SillyDES!

---

## Ethics

Technology does not choose its users. Strong encryption protects people, and it can also shield people who do harm. That tension is why this section exists.

If the estimates in [ANALYSIS.md](ANALYSIS.md), [ANALYSIS-5.2.0.md](ANALYSIS-5.2.0.md) and [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md) hold, opening a SillyDES file of either format without the key costs at least as much as breaking AES-256 when the file was made with a key file of random keys; with a phrase, the phrase sets the limit (section 7). That strength comes from the 512-bit key of HMAC-SHA-512 and from giving every block its own instance of the cipher, not from the AES-128 or the DES layers alone; these are estimates, not a review. Strength was the goal from the first version on, and for a long time I was not comfortable publishing a tool like this as a private person. With quantum computers on the horizon and encryption increasingly seen as a matter of human rights, I came to see it differently and decided to finish it and put it out.

---

## 1. Quick start

SillyDES has no dependencies. It needs only a C++11 compiler and CMake; it uses nothing beyond the C++ standard library and the system headers, which is why GitHub's dependency graph finds no manifest file. It is for 64-bit systems: Linux (x86-64, arm64), macOS (arm64, Intel) and Windows 10 or later (x86-64, arm64).

### Get the program

**Download.** The [releases](https://github.com/avw1ein/sillydes/releases) after 5.2.0 carry a binary for each system: `sillydes-X.Y.Z-linux-x86_64`, `-linux-arm64`, `-macos-universal`, `-windows-x86_64.exe` and `-windows-arm64.exe`, with `SHA256SUMS`, an SBOM and an attestation for each; release 5.2.0 itself is a Linux x86-64 binary only. From release 5.3.2 on, a release also carries the book, `sillydes-X.Y.Z-book.pdf`: everything that these documents say, as one PDF. The Windows binaries are not signed with a certificate and the macOS binary is signed ad hoc and not notarized, so SmartScreen and Gatekeeper may warn about a downloaded copy; [SECURITY.md](SECURITY.md) says how to check a download. The Linux binaries are static: they run on any 64-bit Linux, whatever its C library. Or build it yourself, which takes a minute.

**Build.** On every system the steps are the same three: configure, build, test (the tests need 2 GiB of free memory and take about two minutes). The details differ:

*Linux*

```sh
# needs g++ or clang++, cmake (3.21 or newer for the presets) and ninja (the presets use Ninja); use your distribution's packages
cmake --preset default
cmake --build --preset default
ctest --preset default
```

The program is `build/default/sillydes`. It uses the C and C++ libraries of your system; add `-DSILLYDES_STATIC=ON` to the first command to link them in (a static PIE that needs nothing from the system, which is how the released Linux binaries are made; it needs the static C and C++ libraries, which the compiler packages usually bring). Copy it to a directory in your `PATH`, or run it as `./build/default/sillydes`.

*macOS*

```sh
xcode-select --install          # Apple clang, once
brew install cmake ninja        # or the installers from cmake.org and ninja-build.org; the presets use Ninja
cmake --preset default          # for this Mac only
cmake --preset universal        # instead: one file for arm64 and Intel (macOS 11 or later)
cmake --build --preset default  # or: --preset universal
ctest --preset default
```

The program is `build/default/sillydes` (`build/universal/sillydes`). The build is signed with the hardened runtime, ad hoc, by the build itself. A copy you built is not quarantined; a downloaded one is, and Gatekeeper may refuse it until you remove the quarantine (`xattr -d com.apple.quarantine sillydes-...`) or build it yourself.

*Windows*

Install Visual Studio or the Build Tools for Visual Studio with the workload "Desktop development with C++" (it includes CMake), or MSYS2 with its UCRT64 gcc, cmake and ninja. In PowerShell or `cmd`:

```bat
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

The program is `build\Release\sillydes.exe`. With MSYS2 (UCRT64 shell) use `cmake -S . -B build -G Ninja`, then `cmake --build build` and `ctest --test-dir build`; the program is `build/sillydes.exe`. Both are linked statically: no DLL needs to go with the program. The presets are for Unix-like shells; the commands above are what the project's tests on Windows run. On Linux, the preset `mingw-x86_64` compiles and links the Windows program with MinGW-w64 (`g++-mingw-w64-x86-64`) without running it.

*AES and SHA-512 instructions, threads*

On every system the build holds two implementations of AES-128: bitsliced code for every CPU, and code for the AES instructions of the CPU (AES-NI on x86-64, the ARMv8 Cryptography Extensions on arm64). The program decides when it runs: it uses the instructions when the CPU has them and the bitsliced code otherwise. The files are the same either way. Add `-DSILLYDES_HW_AES=OFF` to the configure command to build the bitsliced code only.

SHA-512 makes the keys, the whitening, the tweaks and the tag, and has two implementations as well: portable code for every CPU, and code with the SHA-512 instructions that newer CPUs have (on x86-64 Intel's Arrow Lake and Lunar Lake, for example, and no Mac with an Intel CPU; on arm64 Apple silicon and many server CPUs). The program asks the CPU when it runs and uses the portable code where the instructions are not there. To build the code for x86-64 takes GCC 14, Clang 17 or a Visual Studio that has the intrinsics; with an older compiler, and with MinGW, the build has the portable SHA-512 only. `-DSILLYDES_SHA512=OFF` leaves the code for the instructions out.

For a file of 256 KiB or more the program computes the tweaks (section 4) on more threads, ahead of the encryption or decryption: up to three in format 5.3.0 and one in format 5.2.0, at least one fewer than the CPUs it may use; on one CPU it runs alone. The files are the same whatever runs.

**Systems and tests.** Every push is built and tested on all of these systems by the [build workflow](.github/workflows/build.yml), on GitHub's own runners: the unit tests, the end-to-end tests with the real program (a phrase typed into a terminal included), a search of the exited process's memory for secrets, and a check that files of both formats made on every system open on every other. A runner is a server image, not your computer, so what depends on your setup (your terminal, your shell profile, a machine with less than 2 GiB free) is not covered. [TESTING.md](TESTING.md) says what is tested and what is not.

### First run

The examples in this file use a Unix shell (Linux, macOS). **On Windows** use PowerShell or `cmd`, and write `sillydes.exe` (or `.\sillydes.exe` in PowerShell) for `./sillydes` and `type` for `cat`:

```bat
sillydes.exe act=dm in=hello.sdes out=hello.txt key=sample.key
type hello.txt
```

A file name with spaces needs quotes, as for any program. Section 7 has what PowerShell 5.1 and `cmd` do to a phrase that is piped in.

For a quick e-mail-style demonstration:

```sh
./sillydes act=dm in=hello.sdes out=hello.txt key=sample.key
cat hello.txt
```

`hello.txt`, `hello.sdes` and `sample.key` are ASCII files. `hello.sdes` is a message of format 5.2.0; the program reads that from the message, so the command names no format. On Linux and macOS a run with `sample.key` usually prints `WARNING: other users can read the key file: sample.key`: the file is public and has the mode of any other file of a checkout (section 7).

For a quick demonstration in normal style, encrypt and decrypt a file:

```sh
./sillydes act=e in=myfile out=myfile.sdes key=sample.key
./sillydes act=d in=myfile.sdes out=myfile.out key=sample.key
```

The first command writes format 5.3.0 (AES-128 layers). To write format 5.2.0 (DES layers), add the word `des`; the command that decrypts is the same for both:

```sh
./sillydes act=e in=myfile out=myfile.sdes key=sample.key des
./sillydes act=d in=myfile.sdes out=myfile.out key=sample.key
```

To see how to make a key file:

```sh
cat sample.key
```

To get help:

```sh
./sillydes
```

### The command line

```
sillydes act=e|d|em|dm in=infile out=outfile phrase|key=keyfile [aes|des]
         [argon2i|argon2id] [requirelock] [allowweak]
```

Every run needs the first four: what to do (`act=e` encrypts, `act=d` decrypts, `act=em` and `act=dm` do the same in e-mail style, sections 5 and 6), the input file, the output file, and `phrase` or `key=` with a key file (section 7). The other four are optional words. The arguments may stand in any order, and each may be given once.

| Word | Variable in the environment | Used when | What it does |
|---|---|---|---|
| `aes` | | encrypting | Writes format 5.3.0 (AES-128 layers). This is also what is written without a word. |
| `des` | `SILLYDES_DES=1` | encrypting | Writes format 5.2.0 (DES layers). |
| `argon2i` | `SILLYDES_ARGON2I=1` | encrypting with `phrase` | Derives the keys from the phrase with Argon2i (2 GiB, 6 passes, 4 lanes). This is also what happens without a word (section 7). |
| `argon2id` | `SILLYDES_ARGON2ID=1` | encrypting with `phrase` | Derives the keys with Argon2id (2 GiB, 1 pass, 4 lanes), which is about four times faster (section 7). |
| `requirelock` | `SILLYDES_REQUIRE_LOCK=1` | with `phrase`, both ways | Stops with error 15 if the 2 GiB of the phrase derivation cannot be locked in RAM (section 8). |
| `allowweak` | `SILLYDES_ALLOW_WEAK=1` | encrypting with `des` | For research only, never for real data: accepts weak DES keys (section 7). |

- A variable counts when its value is exactly `1`.
- A word goes before a variable: `aes` writes format 5.3.0 when `SILLYDES_DES=1` is set, and `argon2id` gives Argon2id when `SILLYDES_ARGON2I=1` is set. When both `SILLYDES_ARGON2I=1` and `SILLYDES_ARGON2ID=1` are set and no word is given, Argon2i is used.
- For `requirelock` and `allowweak` the word or the variable is enough.
- `aes` together with `des`, or `argon2i` together with `argon2id`, is error 9.
- `phrase` together with `key=` is error 9: the keys come from the phrase or from the key file, and a key file next to a phrase would not be used.
- `argon2i` or `argon2id` when encrypting with `key=` is error 10: there is no phrase. The two variables are ignored with `key=`.
- `allowweak` when encrypting in format 5.3.0, that is without `des` and without `SILLYDES_DES=1`, is error 10: weak keys are a matter of DES. The variable `SILLYDES_ALLOW_WEAK=1` is ignored there.
- Decryption needs none of the words. The file says which format it is and, for a phrase, which Argon2 variant made its keys; `aes`, `des`, `argon2i`, `argon2id` and `allowweak` given when decrypting change nothing.

Section 9 lists the error levels.

### The file formats

A file format has its own version, which changes less often than the program's. A format is named after the release that introduced it, and later releases keep reading and writing it under that name (the [changelog](CHANGELOG.md) says for each release what it does with the formats). That is why an e-mail message starts with `*BEGIN SillyDES 5.2.0 message` or `*BEGIN SillyDES 5.3.0 message` whichever release made it. The program reads and writes two formats:

| | Format 5.3.0 | Format 5.2.0 |
|---|---|---|
| Cipher | 7 layers of AES-128 on a 512-bit block | 8 layers of DES on a 2048-bit block |
| Written | when nothing asks for the other, and with the word `aes` | with the word `des`, or with `SILLYDES_DES=1` in the environment |
| Read | without a word | without a word |
| A binary file starts with | the bytes `S`, `D`, 5, 48 | the bytes `S`, `D`, 5, 32 |
| An e-mail message starts with | `*BEGIN SillyDES 5.3.0 message` | `*BEGIN SillyDES 5.2.0 message` |
| Read by | release 5.3.0 and later | release 5.2.0 and later; a phrase file made with Argon2i by release 5.2.2 and later |
| Smallest file | 216 bytes | 600 bytes |

Both formats are fully supported, with a key file and with a phrase, in normal style and in e-mail style, and the same key file and the same phrase work for both. Format 5.2.0 is bit for bit what release 5.2.0 introduced. Neither format changes: a change to the bytes of a file or to their meaning is a format with a name of its own. Releases 5.2.0 to 5.2.7 stop with error 13 on a file of format 5.3.0, and with error 8 on an e-mail message of that format.

The two formats turn a typed phrase into keys by the same rules (section 7). These rules are the one thing in which format 5.2.0 differs from 5.1.0. They make a phrase give the same keys on every system, so that a file made on Linux opens on macOS and Windows and the other way round, and they are meant to stay as they are.

Files in formats older than 5.2.0 cannot be read, and releases before 5.2.0 read neither format. To keep a file of format 5.1.0, decrypt it with release 5.1.1 and encrypt it again; key files stay valid. Files made by the program under its former name, Odette, up to and including Odette 5.1.0, cannot be read either.

---

## 2. Why use SillyDES?

### 2.1 In short

What you get, with a key file of random keys, in either format:

- **A 512-bit key.** The best approach known is to try every key: about 2^512 guesses, or about 2^256 steps on a quantum computer (Grover's algorithm). For AES-256 the figures are 2^256 and 2^128.
- **Authentication.** A file that was changed, damaged or opened with the wrong key is refused before anything is decrypted.
- **Expensive guessing.** One guess at a key file takes about 25 times as long as a guess at an AES-256 key in format 5.3.0 and about 30 times as long in format 5.2.0; one guess at a phrase takes 2 GiB of memory and about 7.5 seconds, or about 2 seconds when the file was made with Argon2id (section 2.5).

What you pay:

- **Speed.** About 150 MB/s in format 5.3.0 and 110 MB/s on one core, where AES-256 is 16 to 84 times faster on the same computer, and about 15 MB/s in format 5.2.0, where it is 120 to 620 times faster.
- **Review.** SillyDES is a hobby project, and nobody else has reviewed either construction. The figures above are those of the best attacks known: no attack on either format is known that does better than trying every key. How far they are proven is in [ANALYSIS.md](ANALYSIS.md), sections 5.9 to 5.11: for format 5.3.0 the proofs reach the full key length for authentication but not for secrecy, and format 5.2.0 rests on cost estimates.

If you need a standard, reviewed cipher, use AES-256. Its 2^128 against a quantum computer is already beyond any foreseeable machine. Format 5.3.0 has AES-128 in its layers, and that does not make it AES: the standard cipher is one step of it, and the construction around that step is SillyDES's own. [ANALYSIS.md](ANALYSIS.md), section 10.4, puts the attacks on AES-256-GCM beside those on format 5.3.0, each with its work, data and memory.

Which format to write is your choice. Format 5.3.0 is what the program writes when nothing asks for the other: it is about four times as fast, its files are smaller (88 bytes of header and 1 to 64 bytes of padding, where format 5.2.0 has 280 and 1 to 256), and the theory sets a higher ceiling for its layers on their own (section 2.4). Format 5.2.0 is the DES construction that the project is named after, and its files open in releases before 5.3.0 as well (section 1 says in which). The strength of a file, the figures above, is the same for both.

### 2.2 Where the strength comes from

Two things carry it:

- **HMAC-SHA-512 under all 512 key bits.** From the 64 key bytes and the random salt of a file, HMAC-SHA-512 makes the whitening between the layers, a tweak for every block and the key of the authentication tag, and in format 5.3.0 the seven AES keys as well. Each of them depends on every key bit, so no part of the key can be tested on its own: a guess needs all 512 bits and is checked on the tag. The figure 2^512 is the key length of HMAC-SHA-512.
- **One cipher instance per block.** The tweak, the random salt and the random IV give every block of every file its own instance of the cipher, so an attacker never gets two blocks of one instance to compare. This is a limit on data, not on computing, and it is the one that no budget moves. An attacker can add machines to try more keys. A block of an instance is made by your machine only, and it makes one ([ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 2.1). The stated strength depends on this rule, which is why no option switches the randomness off (section 4).

### 2.3 Why AES-128, why DES, and what is done about the known downsides of DES

**Format 5.3.0: AES-128.** AES (FIPS 197) is the standard block cipher of today, and modern CPUs have instructions for it. AES-128 has a 128-bit key and a 128-bit block, where DES has 56 and 64 bits, and those two figures set the ceiling for what layers of a cipher can be shown to reach on their own: 128 + 128 = 256 bits for AES-128, 56 + 64 = 120 bits for DES (section 2.4). The layer cipher is AES-128 and not AES-256 because the key expansion of AES-256 has only 7 rounds for a key of 256 bits, where that of AES-128 has 10 rounds for 128 bits; it is a compromise for the hardware of the late 1990s ([ANALYSIS.md](ANALYSIS.md), section 11).

The construction around AES-128 follows the same plan as the one around DES. A whitening sits on each side of every AES step, so no input or output of an AES step is ever visible. Every cipher instance encrypts one block. AES-128 runs on the AES instructions of the CPU, or as bitsliced code where the CPU has none: no memory access and no branch depends on the key or the data. The program refuses no AES key: the keys that section 7 calls weak are a matter of DES.

**Format 5.2.0: DES.** DES has been studied for almost fifty years, so its downsides are known precisely, and because of them no standard approves DES any more: FIPS 46-3 was withdrawn in 2005, and NIST disallows triple DES for encryption after 2023. Format 5.2.0 is built so that each of these downsides is mitigated:

| Known downside of DES | What SillyDES does about it |
|---|---|
| 56-bit key: a key search takes days on rented hardware | No input or output of a DES step is ever visible, because a whitening sits on each side of it, so a single DES key cannot be searched on its own. A guess is tested with all 512 bits or not at all. |
| 64-bit block: after about 2^32 blocks (32 GiB) under one key, repeated blocks appear and leak data (the Sweet32 attack on triple DES) | A block of 2048 bits, and every block has its own tweak, so equal pieces of ciphertext say nothing. |
| Differential and linear cryptanalysis: 2^47 chosen or 2^43 known blocks under one key | Every cipher instance encrypts one block. |
| Meet-in-the-middle on a cascade: eight DES layers without the whitening would fall at about 2^224 operations | The whitening between the layers is made from all key bits, so no half of the key can be tested on its own. |
| Weak and semi-weak keys | Refused when encrypting (section 7); the whitening keeps one layer from undoing another. |
| Complementation: complementing key and block complements the output, which halves a key search | Complementing the key changes every whitening and tweak, so a search gains nothing. |
| Timing leaks of DES in software through table lookups | DES is bitsliced: no memory access and no branch depends on the key or the data. |

DES is also not a group: two DES encryptions in a row are in general not one DES encryption under a third key, so eight layers do not collapse into fewer.

This does not make SillyDES an approved cipher in either format. Nothing built on DES can be. AES-128 is approved, the seven layers that format 5.3.0 builds from it are not. Neither construction has had an outside review. [ANALYSIS-5.2.0.md](ANALYSIS-5.2.0.md), section 11, lists what is known about DES and what each property means here; [ANALYSIS.md](ANALYSIS.md), section 11, does that for AES-128.

### 2.4 What the layers add

The 2^512 comes from HMAC-SHA-512, not from AES-128 or DES. The layers, eight of DES with the block expansion in format 5.2.0 and seven of AES-128 with the quarter shuffle in format 5.3.0, still do three things (section 5.7 of [ANALYSIS-5.2.0.md](ANALYSIS-5.2.0.md) and of [ANALYSIS.md](ANALYSIS.md)):

- **They are necessary.** The tweak is XORed in before and after the layers; with nothing between, the two would cancel and leave the plaintext.
- **They are a second line of defence.** This is a fallback, not the strength of a SillyDES file, which is that of section 2.1. It is about the layers used on their own as an ordinary block cipher, with one key for many blocks. SillyDES never uses the layers that way, but if a tweak were ever used twice, the data would still be behind that cipher. An attack on it costs data and memory as well as computing: blocks that your machine would have to encrypt under that one tweak, all of them kept for the count. A quantum computer lowers the computing and leaves the number of blocks as it is.
  - *Format 5.2.0.* The cheapest attack found on the eight DES layers takes about 2^120 DES operations and 2^45 chosen blocks, 8 PiB, which is the most that the theory of DES cascades allows ([ANALYSIS-5.2.0.md](ANALYSIS-5.2.0.md), sections 6.2 and 12).
  - *Format 5.3.0.* No construction from AES-128 can be proven beyond 2^256 AES evaluations, and the cheapest attack found on the seven AES-128 layers needs 2^442.8 chosen blocks and more work than the search for the 512-bit key ([ANALYSIS.md](ANALYSIS.md), sections 6.2 and 12.4).
- **They keep the HMAC values out of sight.** Someone who knows the plaintext still never sees a whitening or a tweak, only what the layers make of them, so an attack on HMAC-SHA-512 that needs its outputs has nothing to start from. The one HMAC value that can be seen is the tag at the end of a file. The published attacks on HMAC-SHA-512 that cost less than trying every key give neither the key nor the content of a file. The ones that forge a tag need about 2^256 blocks of tagged messages under one key, with messages of the attacker's choice among them, and a file gives one tag, on a message that nobody can choose ([ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 5).

The two parts cover each other: the tweak keeps the layers from ever seeing two related blocks, and the layers keep the tweak from ever being seen.

### 2.5 What "slow" means

| | Cost | Who pays |
|---|---|---|
| Encrypting and decrypting | about 150 MB/s in format 5.3.0 and about 15 MB/s in format 5.2.0; AES has its own instructions in modern CPUs, DES has none | you. An attacker never runs the cipher, because a guess is checked on the tag |
| One guess at a key file | the tag check of the smallest file: on a CPU with SHA-512 instructions about 0.31 microseconds in format 5.3.0, 25 times an AES-256 guess, and about 0.38 microseconds in format 5.2.0, 30 times (section 5.4 of ANALYSIS.md and of ANALYSIS-5.2.0.md) | the attacker, a little: about 5 bits on top of the 512 (4.6 in format 5.3.0) |
| One guess at a phrase | Argon2 with 2 GiB of memory, for every guess: about 7.5 seconds with Argon2i, which is the default, and about 2 seconds with Argon2id | the attacker, a lot. It is what protects a phrase, which holds far fewer bits than a key file (section 7) |

Measured on an Intel Core Ultra 7 265 (20 cores, with AES and SHA-512 instructions) under Linux with program 5.4.0, built with GCC 14 as the Linux release is. On one core the program starts no threads; on all cores threads compute the tweaks ahead:

| | Format 5.3.0 | Format 5.2.0 |
|---|---|---|
| 1 MiB with a key file, each way | 0.01 s | 0.08 s |
| 16 MiB with a key file, each way, all cores | 0.11 s, about 150 MB/s | 1.10 s, about 15 MB/s |
| The same on one core | 0.15 s, about 110 MB/s | 1.13 s, about 14.8 MB/s |
| The same with the portable SHA-512 (`-DSILLYDES_SHA512=OFF`), as on a CPU without the instructions, all cores and one core | 0.14 s and 0.25 s | 1.12 s and 1.24 s |
| The same with the bitsliced AES code (`-DSILLYDES_HW_AES=OFF`), all cores | 0.71 s to encrypt, 0.83 s to decrypt | no AES |
| A phrase, default (Argon2i, 2 GiB, 6 passes, 4 lanes) | adds about 7.5 s | the same |
| A phrase with `argon2id` (2 GiB, 1 pass, 4 lanes) | adds about 1.8 s | the same |
| Peak memory with a phrase | 2.0 GiB | 2.0 GiB |
| File for a message of 1 byte | 216 bytes = 88 header + 64 block + 64 tag | 600 bytes = 280 + 256 + 64 |
| One key guess (the tag check of the smallest file) against an AES-256 trial of 12.5 ns, on a CPU with SHA-512 instructions | 0.31 µs, 25 times | 0.38 µs, 30 times |

The program flushes the output to the disk before the run ends. That is not in these times and depends on the drive: on this machine, with ext4 on an NVMe drive, it adds about 10 ms to a run of 1 MiB and about 16 ms to one of 16 MiB.

### 2.6 Limits

The figures in this section are those of the best attacks known, from [ANALYSIS.md](ANALYSIS.md), [ANALYSIS-5.2.0.md](ANALYSIS-5.2.0.md) and [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), and neither construction has been reviewed by others. How far they are proven for format 5.3.0 is in ANALYSIS.md, sections 5.9 to 5.11; format 5.2.0 rests on cost estimates. They hold for a key file of random keys; with a phrase, the phrase sets the strength (section 7). The figures for the AES-128 layers on their own model AES-128 as a random permutation.

---

## 3. How does it work?

Encryption is done in independent steps. Besides the cipher steps, which run DES or AES-128 over every word of a wide block, there are keyless mixing steps, which carry what one word holds into the other words: the block expansion in format 5.2.0 and the quarter shuffle in format 5.3.0. The two formats follow the same plan and differ in the cipher, the width of the block and the mixing:

| | Format 5.3.0 | Format 5.2.0 |
|---|---|---|
| Block | 512 bits: four words of 128 bits | 2048 bits: 32 words of 64 bits |
| Cipher steps | 7, each AES-128 under one key on all four words | 8, each DES under one key on all 32 words |
| Mixing steps | 6, the quarter shuffle, between the cipher steps | 8, the block expansion, before each cipher step |
| Whitening | 8 values of 512 bits | 9 values of 2048 bits |
| Tweak of a block | 512 bits | 2048 bits |
| Keys of the cipher steps | seven 128-bit keys, made for every file from the 512 key bits and the salt | the eight 64-bit keys of the key file or of the phrase |

**Format 5.2.0.** Besides the DES steps there are block expansion steps. The block expansion steps widen the block to 2048 bits and spread every input bit over the whole block. They are keyless, so they do not add key strength.

Total encryption is performed on 2048-bit blocks. Standard DES uses 64-bit blocks and has a key space of 2^56. SillyDES uses eight 64-bit keys, 2^512 values in all (see section 2).

**Format 5.3.0.** Total encryption is performed on 512-bit blocks: four words of 128 bits, the block of AES, which together are as long as one HMAC-SHA-512 output. Each AES step encrypts the four words with AES-128 under the key of that step. The quarter shuffle between two AES steps cuts every word into four pieces of 32 bits; a word keeps one piece and gets one from each of the other three words, so after it every word holds a part of all four. It is keyless, like the block expansion.

The key is the same 512 bits as in format 5.2.0: the eight lines of a key file, or what the phrase derivation gives. HMAC-SHA-512 makes the seven AES keys from all 512 bits and the random salt of the file, so two files encrypted with the same key file share no AES key.

**Both formats.** Two more ingredients tie the cipher steps together. Before each cipher step, and once more after the last one, the whole block is XORed with a *whitening* value as wide as the block. The whitening values, nine in format 5.2.0 and eight in format 5.3.0, are fixed for one file: they are computed with HMAC-SHA-512 from all key bits and the file's random salt. This means every bit of the key influences every step, including the eight parity bits per key that DES itself ignores, and two files encrypted with the same keys still use different whitening.

On top of that, every block gets its own *tweak*, again an HMAC-SHA-512 of the keys, the salt and the block number. The tweak is XORed into the block before the steps of section 4 and into the result afterwards. So no two blocks, within one file or across files, are ever encrypted by the same permutation, which is what rules out the usual block-matching attacks on a large file and is what the strength of the cipher depends on (section 2). The blocks are also chained (CBC) and the whole output is protected by an HMAC-SHA-512 tag, so a changed file is rejected rather than decrypted to garbage.

On completion of encryption, the result can be translated into Low-ASCII (e-mail style) using the following characters:

```
0123456789:; ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz
```

This makes the output file about 133% of the size of the input file. Very small files will grow more. Start and end lines are added, and also a newline (LF) after every 60th character.

---

## 4. The encryption scheme

Sections 4.1 and 4.2 give the steps that one block goes through in each format; section 4.3 gives what is written to the file.

### 4.1 Format 5.2.0 (DES layers)

Encryption is performed in sixteen steps.

Block expansion swaps the upper 4 bits of a byte in the first half block with the lower 4 bits of the corresponding byte in the second half block. Thus, to decrypt the first half block, you must include the second half block as well, and vice versa.

DES is not a group: two DES encryptions in a row are in general not one DES encryption under a third key, so the layers do not collapse into fewer. Block expansion also feeds new data into each 64-bit block before the next encryption.

```
Step  0: Rounding the file size up to a multiple of 256 bytes.
         The missing bytes are filled up with random information
         from the system random generator; the last byte holds
         the masked length. Every 256-byte block is then XORed
         with the previous ciphertext block (a random 256-byte
         IV for the first one) and with a 2048-bit tweak that is
         unique to that block, and goes through steps 1-16. The
         same tweak is XORed into the result. This is Cipher
         Block Chaining (CBC) around the whole cipher, with a
         different cipher instance for every block.
Step  1: Block expansion 2048 bits.
Step  2: Whitening 1, DES encryption with key1.
Step  3: Block expansion 128 bits.
Step  4: Whitening 2, DES encryption with key2.
Step  5: Block expansion 256 bits.
Step  6: Whitening 3, DES encryption with key3.
Step  7: Block expansion 512 bits.
Step  8: Whitening 4, DES encryption with key4.
Step  9: Block expansion 1024 bits.
Step 10: Whitening 5, DES encryption with key5.
Step 11: Block expansion 2048 bits.
Step 12: Whitening 6, DES encryption with key6.
Step 13: Block expansion 128 bits.
Step 14: Whitening 7, DES encryption with key7.
Step 15: Block expansion 256 bits.
Step 16: Whitening 8, DES encryption with key8, then a final
         whitening 9.
```

Each whitening is 2048 bits and is made from all eight keys and the salt with HMAC-SHA-512, so every bit of every key matters, including the bits that DES itself ignores, and two files made with the same key file share no whitening. The tweak of step 0 is made the same way from the keys, the salt and the block number. [VISUALIZATION-5.2.0.md](VISUALIZATION-5.2.0.md) draws these sixteen steps byte by byte.

### 4.2 Format 5.3.0 (AES-128 layers)

Encryption is performed in thirteen steps.

The block is 64 bytes: four words of 16 bytes, and a word is four pieces of 4 bytes (bytes 0 to 3, 4 to 7, 8 to 11 and 12 to 15 of the word, each one column of the AES state). The quarter shuffle moves piece p of word w to piece p of word w XOR p, for p and w from 0 to 3. Piece 0 stays where it is; piece 1 changes places between words 0 and 1 and between words 2 and 3, piece 2 between words 0 and 2 and between 1 and 3, piece 3 between words 0 and 3 and between 1 and 2. Every word keeps one piece and gets one from each of the other three words. Thus, to decrypt one word, you must include the other three words as well. The quarter shuffle is its own inverse.

An AES step is AES-128 as FIPS 197 defines it, encrypting each of the four words under the key of that step. There is a quarter shuffle between the AES steps, none before the first and none after the last.

```
Step  0: Rounding the file size up to a multiple of 64 bytes.
         The missing bytes (1 to 64) are filled up with random
         information from the system random generator; the last
         byte holds the masked length. Every 64-byte block is
         then XORed with the previous ciphertext block (a random
         64-byte IV for the first one) and with a 512-bit tweak
         that is unique to that block, and goes through steps
         1-13. The same tweak is XORed into the result. This is
         Cipher Block Chaining (CBC) around the whole cipher,
         with a different cipher instance for every block.
Step  1: Whitening 1, AES-128 encryption with key1.
Step  2: Quarter shuffle.
Step  3: Whitening 2, AES-128 encryption with key2.
Step  4: Quarter shuffle.
Step  5: Whitening 3, AES-128 encryption with key3.
Step  6: Quarter shuffle.
Step  7: Whitening 4, AES-128 encryption with key4.
Step  8: Quarter shuffle.
Step  9: Whitening 5, AES-128 encryption with key5.
Step 10: Quarter shuffle.
Step 11: Whitening 6, AES-128 encryption with key6.
Step 12: Quarter shuffle.
Step 13: Whitening 7, AES-128 encryption with key7, then a final
         whitening 8.
```

Every key of a file is made with HMAC-SHA-512 from K and the salt. K is 64 bytes: the eight keys of the key file in their order, or 64 bytes that Argon2 makes from the phrase and the salt. Each key has a label of its own, which starts with the name of the format:

| Key | How it is made |
|---|---|
| AES key of step n (n = 1 to 7) | the first 16 bytes of HMAC-SHA-512 under K of `SillyDES 5.3.0 aes`, the salt and the byte n - 1 |
| Mask key, 64 bytes | HMAC-SHA-512 under K of `SillyDES 5.3.0 mask` and the salt |
| MAC key, 64 bytes | HMAC-SHA-512 under K of `SillyDES 5.3.0 mac` and the salt |
| Mask of the length byte | the first byte of HMAC-SHA-512 under K of `SillyDES 5.3.0 pad` and the salt |
| Whitening n (n = 1 to 8), 64 bytes | HMAC-SHA-512 under the mask key of `SillyDES 5.3.0 white` and the byte n - 1 |
| Tweak of a block, 64 bytes | HMAC-SHA-512 under the mask key of `SillyDES 5.3.0 tweak` and the number of the block as 8 bytes, most significant first; the first block is number 0 |

So every bit of K and every bit of the salt matters to every key, whitening and tweak, and two files made with the same key file share none of them. The last byte of the padding holds the number of data bytes in the last block (0 to 63) in its low six bits and two random bits above them, XORed with the mask of the length byte. [VISUALIZATION.md](VISUALIZATION.md) draws these thirteen steps and the way from the key file or the phrase to the keys.

### 4.3 The file

The output consists of: a 4-byte header (S, D, 5, and then 48 for format 5.3.0 or 32 for format 5.2.0: the file format's major version, then minor times 16 plus patch), the phrase hashing parameters (4 bytes: log2 of the memory in KiB, the passes, the lanes, and which Argon2 variant, 0 for Argon2id and 1 for Argon2i), the salt (16 bytes), the IV (one block: 64 bytes in format 5.3.0, 256 bytes in format 5.2.0), the encrypted blocks, and a 64-byte HMAC-SHA-512 tag over all of it. The MAC key is 512 bits, taken from the same keys or phrase as the keys of the cipher. Decryption reads the format from the first four bytes. It checks the tag before it decrypts anything and stops with error 13 if the tag does not match.

| | Format 5.3.0 | Format 5.2.0 |
|---|---|---|
| Before the encrypted blocks | 88 bytes = 4 + 4 + 16 + 64 | 280 bytes = 4 + 4 + 16 + 256 |
| Block | 64 bytes | 256 bytes |
| Padding | 1 to 64 bytes | 1 to 256 bytes |
| Tag | 64 bytes | 64 bytes |
| File for a message of 1 byte | 216 bytes | 600 bytes |

With a key file no phrase is hashed, and the four parameter bytes are 21, 1, 4, 0. With a phrase they are 21, 6, 4, 1 for Argon2i and 21, 1, 4, 0 for Argon2id.

The salt and the IV come from the system random generator on every encryption; there is no option to choose or repeat them, and the program stops with error 14 if the generator fails. Encrypting the same file twice therefore gives two unrelated outputs. This is deliberate: it is what guarantees that no two blocks, in one file or across files, are ever encrypted by the same cipher instance.

---

## 5. How to use SillyDES with e-mail software

Encrypt whatever you like to transmit, using the `act=em` option. Copy the result into a message, and send the message. The recipient must export the message into a file, and decrypt that file using the `act=dm` option. SillyDES can search for the code in the file, since the code is encapsulated by identification lines.

```sh
./sillydes act=em in=letter.txt out=letter.sdes key=my.key
./sillydes act=dm in=letter.sdes out=letter.txt key=my.key
```

`act=em` writes format 5.3.0; with the word `des` on the command line, or with `SILLYDES_DES=1` in the environment, it writes format 5.2.0, for example for a recipient whose release is older than 5.3.0. The identification lines name the format: `*BEGIN SillyDES 5.3.0 message` and `*END SillyDES 5.3.0 message`, or the same with 5.2.0. `act=dm` reads both and needs no word: the lines say which format the code is. If the lines name one format and the code between them is of the other, decryption stops with error 13. With `phrase` in the place of `key=`, the words `argon2i` and `argon2id` work as in normal style (section 7).

SillyDES always writes the message with LF line endings, on every system. It reads it back however a mail program or an editor on another system saved it: with CR LF or CR line endings, with a byte order mark, as UTF-16 (with its byte order mark; this is what Windows PowerShell 5.1 writes with `>`), and with other text before and after it.

---

## 6. How to use SillyDES normal style

Encrypt using the `act=e` option, and decrypt using the `act=d` option. `act=e` writes format 5.3.0; with the word `des` on the command line, or with `SILLYDES_DES=1` in the environment, it writes format 5.2.0. `act=d` reads both and needs no word: the first four bytes of the file say which format it is.

```sh
./sillydes act=e in=myfile out=myfile.sdes key=my.key          # format 5.3.0 (AES-128 layers)
./sillydes act=e in=myfile out=myfile.sdes key=my.key des      # format 5.2.0 (DES layers)
./sillydes act=e in=myfile out=myfile.sdes phrase              # a phrase, through Argon2i
./sillydes act=e in=myfile out=myfile.sdes phrase argon2id     # a phrase, through Argon2id
./sillydes act=d in=myfile.sdes out=myfile.out key=my.key      # either format
./sillydes act=d in=myfile.sdes out=myfile.out phrase          # either format, either Argon2 variant
```

The output file now contains High-ASCII and should be treated as binary data. Your own data is never translated either: a text file with CR LF line endings decrypts to exactly that file on every system, Windows included (the program opens files as bytes there, not as text). File names are given to the system as they are, never normalised; a name may hold any character the system allows.

---

## 7. Keys

There are two sorts of keys: a key file with eight random keys, or a phrase from which the keys are derived. Both work with both formats. Everything that matters about choosing and handling them is in this section.

### Key file

```sh
key=sample.key
```

Examine the file `sample.key` to see how to construct a key file. It's an ASCII file with eight 64-bit keys in hexadecimal: eight lines of 16 hexadecimal digits, 64 bytes in all. There is one key file format, and the same key file serves both file formats. Format 5.2.0 uses the eight keys as the keys of its eight DES layers, and all 512 bits for the whitening, the tweak and the tag. Format 5.3.0 uses the 64 bytes as one 512-bit key of HMAC-SHA-512, from which the AES keys and every other key of a file are made (section 4.2). Its lines may end in LF, CR LF or CR, and it may start with a byte order mark or be UTF-16 with one, as some editors and shells on other systems write it. A key file written by Windows PowerShell 5.1 with `>` is UTF-16 with a byte order mark, which the program reads; so is one from PowerShell 7 (UTF-8) or a Windows editor.

Fill it with random values; eight random keys give the cipher its full 512 bits, and keys typed by hand have far fewer. On Linux and macOS this command makes a key file from `/dev/urandom`:

```sh
(umask 077; od -An -v -tx1 -N64 /dev/urandom | tr -d ' \n' | fold -w16 | tr a-f A-F > my.key)
```

`od` reads 64 random bytes and prints them as 128 hexadecimal digits, `tr -d` takes the spaces and line ends out, `fold` cuts the digits into eight lines of 16, and the last `tr` makes the letters capitals (the program takes both). `umask 077` gives the new file mode 0600, so that only you can read it, and the parentheses keep the mask of your shell as it is. The file has this form (an example of the form, not a key to use):

```text
5C16DFEC3D0C4E57
313C6151FF58E489
5FECDC2CC6AE39ED
8BABF833B6FB709B
94544958ADDEF927
7BD8552C51CF1C43
B07240EB2AA460FC
6EE1FF126768CD44
```

Give every key file a name of its own: the command replaces a file `my.key` that is already there, and the files encrypted with the old keys cannot be opened after that; a file that is replaced also keeps its old mode. On Windows, take 128 random hexadecimal digits from a password manager and write them as eight lines of 16. In format 5.2.0 a random key file holds a weak DES key (below) with a chance of about 2^-45; encryption then stops with level 16, and a new key file is the answer.

Keep the key file where only you can read it, and keep a copy in a safe place: without it the files cannot be opened.

On Linux and macOS the program warns when the mode of the key file lets other users read it (the read bit of the group or of all others):

```text
WARNING: other users can read the key file: my.key
```

It is a warning on the error stream, not an error: the run goes on and the level at its end is the same. `chmod 600 my.key` makes the file yours alone; if others may have read it, make a new key file and encrypt with that. The warning follows the mode that the system reports for the file, not that of its folder, and a file system without such modes (FAT, some network mounts) can report a file as readable by all whatever you do. On Windows, who may read a file is in its access list, which the program does not examine, so there is no warning.

**Weak keys.** This concerns format 5.2.0 only. AES-128 has no keys that the program refuses, so encrypting in format 5.3.0 has no such check, also when the key file holds one of the keys below. DES has keys that behave badly because their round keys repeat: 4 weak keys (one round key; encrypting twice gives back the plaintext), 12 semi-weak keys (two round keys; six pairs that undo each other) and 240 keys with only four different round keys, each used four times, among them the 48 "possibly weak" keys of the published lists. The program refuses all 256 (an exhaustive search of the DES key schedule finds no other key with four or fewer round keys). DES ignores the lowest bit of every byte, so each of them has 256 spellings, and the program ignores those bits too. Encrypting in format 5.2.0 with a key file in which one of the eight keys is such a key stops with level 16 before anything is written; the message does not say which key it was. The same check applies to the eight keys that a phrase gives, after the key derivation: the chance is about 2^-45 per file, and since every run uses a new salt the answer is to run again. **`allowweak` is for research only** (studying the cipher with weak keys, test vectors, reproducing an old file) and must never be used for data you want to protect. To use it, put the word `allowweak` on the command line (in any position, at most once) or set `SILLYDES_ALLOW_WEAK=1` in the environment (exactly `1`; either one is enough), with a key file or a phrase. The word belongs to `des`: when encrypting in format 5.3.0 it is error 10, and the variable is ignored there. Decrypting never checks: a file that was made with a weak key before this check existed, or with `allowweak`, opens without either. The whitening between the layers and the tweak depend on all 512 key bits, so a weak key does not make the cipher collapse ([ANALYSIS-5.2.0.md](ANALYSIS-5.2.0.md) section 5.3), but a key like that is never a good choice.

**NEVER use `sample.key` for real data.** It is published together with this program, so anyone can decrypt what you encrypt with it. It is meant for the demonstration in section 1 only.

### Phrase

Put `phrase` on the command line instead of `key=` (and, if you want the program to refuse to run when the 2 GiB table could be swapped out, `requirelock` after it; section 8). The program prompts for a phrase of 20 to 1000 characters. The keys are derived with Argon2 (RFC 9106), a slow function that needs 2 GiB of memory, and a random salt, so the same phrase gives different keys for every file and every guess costs an attacker that memory as well. This is the same in both formats. If the machine cannot provide 2 GiB, the program stops with error 7 rather than running with less (section 9 says how each system decides that). The time that the derivation takes passes again when a file is opened.

**Argon2i and Argon2id.** The program has two variants of Argon2, and a file says in its header which one made its keys:

- **Argon2i** with 2 GiB of memory, 6 passes and 4 lanes. It is the default, in both formats. The word `argon2i` on the command line when you encrypt, or `SILLYDES_ARGON2I=1` in the environment, asks for it by name.
- **Argon2id** with 2 GiB of memory, 1 pass and 4 lanes. It is about four times faster. To use it, put the word `argon2id` on the command line when you encrypt, or set `SILLYDES_ARGON2ID=1` in the environment (exactly `1`).

A word goes before a variable, and when both variables are set and no word is given, Argon2i is used. `argon2i` together with `argon2id` is error 9.

Deriving the keys with Argon2id takes about 2 seconds on Linux and on a Mac with Apple silicon and 3 to 6 seconds on the other systems that have been measured (Windows, an Intel Mac). Argon2i takes about four times as long: 7.5 seconds against 1.8 on a recent Linux PC.

Argon2id reads memory at places that depend on the phrase during most of its run, and on a machine where other, untrusted code runs at the same time on the same processor (a shared server, a virtual machine on shared hardware, a CI runner, a workstation with other users) such a program can watch the processor cache and use what it sees to test guesses of the phrase. Argon2i addresses memory independently of the phrase from beginning to end, so there is nothing to watch; the price is the longer run, and less resistance to attacks that trade time for memory, which the extra passes make up for (RFC 9106 section 7). Argon2id is what RFC 9106 recommends, and on a machine that only you use, where no such program runs, `argon2id` saves the time. Argon2i does not help against whoever controls the machine itself (the administrator, the hypervisor), who can read the phrase and the table from memory. Before Argon2 the phrase is brought into its canonical form (below), and that is done in the same steps and with the same memory accesses for every phrase of one length, whatever its characters: such a program can learn how long the phrase is and nothing else about it ([ANALYSIS-COMMON.md](ANALYSIS-COMMON.md) section 8).

Which variant a file uses is written in its header and is checked with the rest of it, so opening a file takes no word and no variable (a word or a variable given when decrypting is ignored). The header is read before the file can be checked, so the program runs a phrase only through the two derivations above, the ones that encryption writes: a file whose header asks for anything else (less memory, other passes or lanes) is error 13, and the phrase is not used for it. A file can name either of the two, and a file made with `argon2id` is opened with Argon2id. A file of format 5.2.0 whose keys were made with Argon2i opens in release 5.2.2 and later; releases 5.2.0 and 5.2.1 stop with error 13 on it, and they open a file of format 5.2.0 made with `argon2id`. With `key=` there is no phrase to derive keys from: `argon2i` and `argon2id` are error 10 when encrypting, the variables are ignored.

On a terminal the phrase is read with the echo off and, when encrypting, asked twice; from a pipe or a file it is read as it comes, and in a Windows console as Unicode text. If the echo of the terminal cannot be switched off, the program reads nothing and stops with error 10.

Before the keys are derived, the phrase is brought into one canonical form, so that the same phrase gives the same keys whatever system, keyboard, terminal or pipe it comes from:

- The line ending (LF or CR LF) and trailing spaces are not part of the phrase. Leading spaces are.
- The phrase must be valid UTF-8 and must not hold a control character, such as a tab or what an arrow key sends. Otherwise it is refused, for encryption and for decryption alike, before anything is derived: on a terminal the program asks again, otherwise it stops with error 10.
- Characters that can be entered in more than one way become one (Unicode normalisation form NFKC, Unicode 18.0.0): an accented letter typed as one character or as a letter followed by its accent, full-width and half-width forms, no-break and other spaces, ligatures.
- Invisible characters are removed: zero width spaces and joiners, soft hyphens, direction marks, variation selectors, a byte order mark.
- The phrase must hold at least 20 and at most 1000 characters, counted after all this, as characters and not as bytes. A phrase with fewer or with more is refused in the same way as one that is not valid UTF-8. So is a line of more than 16000 bytes, whatever it holds: that is 16 bytes for every character a phrase may have.

What stays different: upper and lower case, and characters that only look alike, such as straight and curly quotes, a hyphen and a dash, or a Latin and a Cyrillic letter. When a phrase is piped in, the pipe must carry UTF-8; a shell that converts the phrase to another character set before SillyDES sees it gives another phrase, and SillyDES cannot tell. A phrase of random printable ASCII characters avoids all of this.

Where a phrase is piped in, the pipe decides whether it arrives intact:

- **Linux and macOS:** a UTF-8 terminal and shell pipe UTF-8, which is what the program wants.
- **Windows PowerShell 5.1** (`powershell.exe`) pipes ASCII to a program by default, so every other character becomes a `?` and the program derives the keys of another phrase, with no error. Such a file does not open with the real phrase. Set `$OutputEncoding = New-Object System.Text.UTF8Encoding $false` first, or use PowerShell 7 (`pwsh`), which pipes UTF-8. Typing the phrase at the prompt avoids the problem, and so does a phrase of ASCII only.
- **Windows `cmd.exe`** pipes in the code page of the console: run `chcp 65001` first. Under another code page the bytes are not valid UTF-8 and the program refuses the phrase with error 10, so there is no wrong key, only an error.
- **Windows terminals:** the console is supported (tested through a pseudo-console, which Windows Terminal uses as well). A terminal that presents standard input as a plain pipe (for example mintty without a pseudo-console) shows the phrase as it is typed and does not ask twice; the keys are still right.
- In a Windows console, Ctrl+Z at the start of a line ends the input, as Ctrl+D does in a Unix terminal; either gives error 10 when no phrase was typed.

Characters assigned in Unicode after version 18.0.0 are not folded, and the folding stays as it is for the whole of formats 5.2.0 and 5.3.0.

**The phrase is the weak point of the system, because a person chooses it.** The cipher cannot be stronger than the phrase, and a phrase a person can remember follows the patterns of a language, which is exactly what a guessing program tries first: ordinary text carries only 1 to 1.5 bits per character, so a 20-character sentence is worth 20 to 30 bits and even a long one stays far below the cipher. Typing errors, reuse of a phrase from elsewhere, and writing it down where it can be found are the other usual ways a phrase fails, and no cipher fixes them.

**So: let a password manager generate a random string, store it there, and use that as the phrase.** The 20-character minimum is sized for such random input. How long the string must be depends on the characters it draws from:

| Target | Printable ASCII (95 characters) | Letters and digits (62) | Hexadecimal (16) | Diceware words (7776) |
|---|---|---|---|---|
| 128 bits | 20 | 22 | 32 | 10 |
| 256 bits | 39 | 43 | 64 | 20 |
| 512 bits (the cipher's ceiling) | 78 | 86 | 128 | 40 |

The 1000 characters that a phrase may hold are several times what any row of this table asks for.

Against a quantum computer the effective strength of a phrase halves (Grover's algorithm): for 128 bits of post-quantum security take the 256-bit row, for the cipher's full post-quantum level the 512-bit row. Details are in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 8. If you must rely on memory alone, use a long sentence that exists nowhere else, and treat it as the weaker option it is.

### Handling

- Don't send keys or phrases through insecure channels.
- Don't use the same key or phrase for everything.
- Don't write your keys on your keyboard, and don't pipe a phrase in from a shell command line that ends up in your history.
- Don't share your keys with others, unless they need them.

---

## 8. Intramural security

This kind of security is not trivial because, for example, original files won't be destroyed. If you work on a computer connected to a LAN or WAN, it's also possible for someone else to peek at your computer. SillyDES keeps your data in a single buffer that is encrypted or decrypted in place and wiped after writing, and erases keys and the phrase from memory when it is done with them, also when it stops with an error. It reads the phrase and the key file without stdio, so no library buffer keeps a copy. It asks the system to keep the keys, the text of the key file, the phrase and the working variables of the cipher in RAM, the tweaks that threads compute ahead for a large file and the stacks of those threads included, and the 2 GiB of the phrase derivation as well when the system allows it. Your data is not locked, because it can be as large as the file, and without enough locked memory the system can still swap any of this to disk; encrypted swap is the remedy, and hibernation (suspend to disk) writes all of RAM to disk whatever a program locked, so do not hibernate while you work with secrets, or encrypt the disk. The DES layers are bitsliced, and the AES-128 layers run on the AES instructions of the CPU or, where the CPU has none, as bitsliced code, so their running time and memory access pattern do not depend on the key or the data; the Argon2id phrase derivation reads memory at data-dependent addresses after its first half pass, which Argon2i, the default, does not; see the remark in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 8.

What the program does about crash dumps and other processes differs per system. All of it is best effort: a failing call is ignored and the program carries on, and none of it is a boundary against an administrator or root, who can read any process.

| | Linux | macOS | Windows |
|---|---|---|---|
| Core and crash dumps | `RLIMIT_CORE` is 0; the process is marked non-dumpable; blocks of 64 KiB and more are excluded from dumps | `RLIMIT_CORE` is 0 | the error dialog of a crash is switched off; the 2 GiB table, the locked pages and the stack window are registered with Windows Error Reporting as excluded from dumps (not verified: no call reads that back) |
| A debugger of the same user | refused (non-dumpable) | refused (`PT_DENY_ATTACH`; not verified, see below), and the build is signed with the hardened runtime and without `get-task-allow` | refused: the access list of the process gives its owner only the right to query, wait for and end it, none to read or write its memory; an administrator, and any process that has the debug privilege enabled, still gets in |
| Code from outside | - | the hardened runtime refuses injected libraries and code that is not signed in | the process allows no code generated at run time, no extension points (hooks, AppInit DLLs), no images from network shares and no child process |
| The 2 GiB table (phrase mode) | a `memfd_secret` mapping (Linux 5.14 and later) when `RLIMIT_MEMLOCK` is at least 2 GiB or the process has `CAP_IPC_LOCK`: never swapped, no hibernation while it exists, and out of the kernel's own view of memory, so that not even root can read it through `/proc/<pid>/mem` or `ptrace`; otherwise `mlock`, as far as the limit allows, and swappable when it does not | `mlock`, as far as the system allows | `VirtualLock`, after raising the working set when needed |
| Keys and phrase kept in RAM | `mlock`, as far as `RLIMIT_MEMLOCK` (`ulimit -l`) allows | `mlock`, as far as the system allows | `VirtualLock`, after raising the working set when needed |
| Key file that others can read | a warning when the mode of the file lets the group or all others read it; the run goes on | as on Linux | no warning: the access list of the file is not examined |
| Files written | written to a file next to the output that has no name while it is written (mode 0600), gets the name `.sillydes.tmp.XXXXXX` when it is complete and its data is flushed to the disk, and replaces the output right after: a failed write leaves an existing output unchanged, and an existing file's mode, owner and hard links are not kept; a run that ends while it writes, whatever ends it (Ctrl+C, a closed terminal, `kill -9`), leaves no file behind; on a file system that has no files without a name, or without `/proc`, the temporary file carries its name from the start: a run that a signal ends while it writes (Ctrl+C, a closed terminal, a limit on the size of a file or on CPU time) takes it with it, and `kill -9` leaves it; a symbolic link as output is refused; a device such as `/dev/null` or a FIFO as output is written to directly, and the FIFO must be yours or root's (error 2 otherwise); the key file as output is error 6 | there are no files without a name: the temporary file carries its name (mode 0600) from the start, a run that a signal ends while it writes takes it with it and `kill -9` leaves it; its data is flushed through the cache of the drive as well (`F_FULLFSYNC`), where the file system has that, before it replaces the output; the rest as on Linux | written to a temporary file next to the output and moved over it when it is complete and its data is flushed to the disk; until then the temporary file is marked to be deleted with its last handle, so that a run that is ended while it writes (Ctrl+C, a closed console) leaves none (not verified, see below); a new file inherits the access list of its folder (deliberately: an encrypted file is made to be shared, and a list of the owner alone would also keep out the backup and virus scanners that run as the system, which is why the program does not set one); for files that only you may read, restrict the output folder once, for example `icacls <folder> /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F"`, and every new file in it inherits that; a link as output is refused |

The word `requirelock` on the command line (in any position, at most once), or `SILLYDES_REQUIRE_LOCK=1` in the environment, turns a table that could not be locked in RAM into an error; it concerns phrase mode only, which is where the 2 GiB table is, and either one is enough: the program stops with level 15 before it writes anything. Without it a table that cannot be locked is used anyway, and encrypted swap is the remedy. An ordinary user has an `ulimit -l` far below 2 GiB, so the setting is mostly for machines where the limit was raised on purpose (`ulimit -l unlimited` as root, `LimitMEMLOCK=infinity` in a service, `setcap cap_ipc_lock+ep` on the program); on Windows and macOS it asks for `VirtualLock` and `mlock` to succeed.

The tests read the access list and the mitigation policies back from the running Windows process, and the limits and the hardened-runtime signature on Linux and macOS. That a debugger cannot attach on macOS is not verified: the test machines refuse every debugger, so there is nothing to compare with. That Windows removes the temporary file of a run that is ended while it writes is not verified either: no test ends the program at that moment. Security software may slow the 2 GiB derivation. Nothing here protects against malware that runs as you.

---

## 9. Error levels

The program ends with one of seventeen levels: 0 when all went well, and 1 to 16 for an error. You can use these in a shell script or in a parent program.

| Level | Meaning |
|------:|---------|
| 0 | Normal program termination. |
| 1 | Unable to read from a certain file. |
| 2 | Unable to write to a certain file; also a symbolic link as output, and a FIFO as output that belongs to another user. |
| 3 | Wrong number of parameters. |
| 4 | Wrong option. |
| 5 | Faulty key file. |
| 6 | Input file and output file must differ. |
| 7 | Not enough memory; phrase mode needs 2 GiB free (see below). |
| 8 | Can't find beginning of code. |
| 9 | Duplicate argument on command line; also `aes` together with `des`, `argon2i` together with `argon2id`, and `phrase` together with `key=`. |
| 10 | Argument missing on command line (also `argon2i` or `argon2id` when encrypting with `key=`, where there is no phrase, and `allowweak` when encrypting without `des` or `SILLYDES_DES=1`, where there are no DES keys), or no usable phrase (too short, too long, not valid UTF-8, or with a control character; also when the input ends before a phrase was typed, and when the echo of the terminal cannot be switched off). |
| 11 | Can't find end of code. |
| 12 | CRC error, e-mail style only. |
| 13 | Authentication failed: wrong key, or data damaged or altered, or not a file of format 5.2.0 or 5.3.0; also a file whose header asks for another phrase derivation than the two that encryption writes; in e-mail style also when the lines around the code name one format and the code is of the other. |
| 14 | System random generator failed. |
| 15 | The 2 GiB table could not be locked in RAM, and `requirelock` or `SILLYDES_REQUIRE_LOCK=1` is given (section 8). |
| 16 | One of the eight DES keys (from the key file or from the phrase) is weak, and neither `allowweak` nor `SILLYDES_ALLOW_WEAK=1` (both for research only) is given; encryption in format 5.2.0 only (section 7). |

**Level 7** is decided before the memory is taken, from what is free and from the limits set on the process: on Linux the `MemAvailable` of the kernel and the `ulimit -v` and `-d` limits; on Windows the smaller of the free physical memory, the free commit limit and the memory limit of a job object the program runs in; on macOS the free, inactive and purgeable pages, which is an estimate (a heavily loaded Mac may report too little although macOS would have swapped; then error 7 is a false alarm, and closing something helps). The program never runs with less and never lets the system kill it for lack of memory. Level 4 on Windows also covers an argument that is not valid UTF-16.

---

## 10. Disclaimer

SillyDES encrypts text files or executables in one of two formats. Format 5.2.0 performs a DES8 encryption (works on 2048-bit blocks). Format 5.3.0 performs an encryption with seven AES-128 layers (works on 512-bit blocks). Intramural security is not trivial.

The Data Encryption Standard (DES) was issued by the U.S. National Bureau of Standards. The Advanced Encryption Standard (AES) was issued by the U.S. National Institute of Standards and Technology.

SillyDES is free of charge, and provided as is. Andy van Wezel makes no claims and offers no warranties of any sort with SillyDES. Andy van Wezel also assumes no responsibility for any sort of damage resulting from apparent or actual use of SillyDES. The user accepts all responsibility for the use and distribution of the program. In some countries there are laws concerning encryption.

SillyDES is released under the MIT License; see the [LICENSE](LICENSE) file for the full terms. You may use, copy, modify, merge, publish, distribute, sublicense and sell copies of it, provided the copyright and permission notice are kept in all copies or substantial portions of the software.

The tables in `src/unicode_tables.h`, which the program uses to bring a phrase into its canonical form, are derived from the Unicode Character Database and come under the Unicode License v3; see [LICENSE.Unicode](LICENSE.Unicode).
