# Release history {#ch:release-history}

This appendix is the changelog of the project: all notable changes to SillyDES, release by release,
newest first. Every release is a section, and within it the changes stand under what they are:
additions, changes, fixes, security, tests and documentation. The entry of a release is written before the
release is tagged, and the release workflow publishes the section of the tag's version as the text
of the GitHub Release.

Every release says whether the **file format** changed, because that decides whether files written
by one release can be read by another. A format is named after the release that introduced it. The
program reads and writes two: format 5.3.0 (AES-128 layers), which encryption writes by default,
and format 5.2.0 (DES layers); @sec:rd-1-the-file-formats sets the two side by side.

The introduction tells how the scheme was made in iterations and names this history as their trace
(@sec:intro-making). The formats can be followed here from one to the next: format 5.1.0 in
@sec:cl-5-1-0, format 5.2.0 in @sec:cl-5-2-0 and format 5.3.0 in @sec:cl-5-3-0. An entry under
*Documentation* is about text that this book holds, and it refers to the chapter or the section
where that text stands; where an entry is about a file of the repository as a file, it names the
file.

## Unreleased {#sec:cl-unreleased}

Nothing has been added after release 5.4.0.

## Version 5.4.0 (2027-01-01) {#sec:cl-5-4-0}

**File format: unchanged (5.2.0 and 5.3.0).** Every release from 5.3.0 on reads and writes the same two formats,
and opens the files of this one.

### Added {-}

- **SHA-512 uses the SHA-512 instructions of the CPU** where it has them: on x86-64 (Linux, and Windows with MSVC)
  and on arm64 (Linux, macOS on Apple silicon, and Windows). The program asks the CPU when it runs; on a CPU without
  them it uses the portable code, and the files are the same.
- **Threads compute the tweaks of a large file ahead**, when it is encrypted and when it is decrypted: for a file of
  256 KiB or more up to three threads in format 5.3.0 and one in format 5.2.0, and none on one CPU. Each thread has
  a stack of its own, locked as far as the system allows, that it wipes before it ends; it switches DIT on (arm64)
  and gets the access list of the main thread (Windows). The files are the same with any number of threads.
- **The CMake options `SILLYDES_SHA512`, `SILLYDES_SHA512_REQUIRED` and `SILLYDES_TSAN`**: the first set to OFF builds
  the portable SHA-512 only, the second stops a build whose compiler cannot make the code for the instructions, the
  third builds with ThreadSanitizer.

### Changed {-}

- **Speed**, on an Intel Core Ultra 7 265 with AES and SHA-512 instructions: 16 MiB with a key file take 0.11 s in
  format 5.3.0 (about 150 MB/s) and 1.10 s in format 5.2.0 (about 15 MB/s), and on one core 0.15 s and 1.13 s;
  release 5.3.7 takes 0.31 s and 1.32 s there (@sec:rd-2-5).
- **The padding of SHA-512 is written in one step** and not byte by byte, which makes short messages, the tweaks
  among them, faster on every CPU.
- **The Linux binaries are built with GCC 14 on Ubuntu 24.04**, and carry its C library, glibc 2.39. GCC 14 and the
  assembler of that system know the SHA-512 instructions of x86-64. Building from source takes any C++11 compiler;
  one without the instructions builds the portable SHA-512.

### Tests {-}

- **Both codes of SHA-512**: against each other on random states and blocks, at every fill of the last block against
  an independent implementation, in the constant-time tests, and on CPUs without the instructions that QEMU presents
  (the build `old-cpu` of `tools/check_local.sh`); a check that the program holds the instructions in that code only.
- **The threads**: CBC with 0 to 7 of them against a plain CBC in both formats, round trips of 300000 bytes and of
  1 MiB, files of 1 MiB in the exchange between the systems, a residue scan of a file of 1 MiB that also looks for
  tweaks, `ct_valgrind` with threads, and the whole suite under ThreadSanitizer (the build `tsan` and the job of that
  name).

### Documentation {-}

- **The cost of a key guess is that of a CPU with SHA-512 instructions**, the fastest that was measured: 25 times an
  AES-256 trial in format 5.3.0 and 30 times in format 5.2.0, about 5 bits on a classical key search
  (`tools/guess_cost.cpp`; [@sec:a53-5-4; @sec:a52-5-4]). The level of both formats, 2^512 guesses
  at a key file, does not depend on it.
- **The build of the book** stops on a reference that would be printed as `??`, as a range from a chapter to a
  section is; the two ends of a range are both chapters or both sections.

## Version 5.3.7 (2026-12-26) {#sec:cl-5-3-7}

**File format: unchanged (5.2.0 and 5.3.0).**

### Added {-}

- **A warning about a key file that other users can read**, on Linux and macOS: the program names the
  file on stderr and goes on, with the same exit code. On Windows the access list of the file is not
  examined and there is no warning.
- **A fuzzer for the parsers**, `test/fuzz_parsers.cpp`, with `-DSILLYDES_FUZZ=ON` (Clang on Linux):
  libFuzzer with both sanitizers over the e-mail text and the container of both formats and the phrase
  (@sec:te-1). `tools/check_local.sh` runs it for a minute as its build `fuzz`.
- **The workflow `book`** checks that this book is in step with the documents and builds it on a push of
  a branch that changes the documents, the manuscript or the version, when the repository variable
  `CI_BOOK` is not `false`; the PDF is the artifact `book` of the run.
- **Every release carries this book, new or that of an earlier release.** With `CI_BOOK` unset or `true`,
  the release workflow checks that the book is in step with the documents, builds it from the tagged
  commit and attaches it as `sillydes-X.Y.Z-book.pdf`, with its SHA-256 in `SHA256SUMS` and an
  attestation of its build provenance; it stops when the PDF title or the title page does not name the
  version. With `CI_BOOK` false, the release carries the book of the latest earlier release that has one,
  unchanged and under its own name, after checking its attestation, and its notes say so.

### Changed {-}

- **The output is flushed to the disk before it replaces the target**, on Linux and macOS with the
  directory after it, so that a power failure right after a run does not leave an empty or partial file
  under the name of the output. An output that cannot be flushed is error 2, and the target stays as it
  is. A device or a FIFO as output is written to as it is.
- **The PDF of this book is not part of the repository**: `doc/SillyDES.pdf` is removed, the workflows
  build the book, and `doc/book/build.sh pdf` writes `build/book/SillyDES.pdf` (the target `book` writes
  `book/SillyDES.pdf` in its build directory).
- The notes of a release say what the binaries are: the Linux binaries static PIEs, the Windows binaries
  with their C++ runtime, the macOS binary universal and signed ad hoc with the hardened runtime.

### Analysis {-}

- **The bound with ideal primitives** (@sec:a53-5-10). In a model that takes HMAC-SHA-512 for a keyed
  random function and AES-128 for an ideal cipher, against an attacker without a quantum computer, a file
  that the key holder did not make is accepted with a probability that reaches 1 only at about $2^{512}$
  evaluations of HMAC-SHA-512, with no factor of the number of files, and the confidentiality holds up to
  about $2^{253}$ evaluations of AES-128 divided by the number of blocks in all, $2^{223}$ for 64 GiB of
  files. From HMAC-SHA-512 as a PRF for many keys at once the integrity reaches about $2^{511}$, if the key
  search is the best attack on it.
- **More than one key file** (@sec:a53-5-11): the same terms for any number of key files, with the
  evaluations of HMAC-SHA-512 at about $2^{511.4}$ for $2^{64}$ files in all.
- **AES-256-GCM beside format 5.3.0** (@sec:a53-10-4): the attacks on both, each with its work, data and
  memory, and the bounds for many keys of both.
- @Sec:a53-13, item 8: not more than about $2^{62}$ files under one key file, since the proofs of the
  confidentiality end near $2^{62.6}$ files.
- **Two scripts check the bounds.** `tools/bound_figures.py` computes the figures of
  [@sec:a53-5-9; @sec:a53-5-10; @sec:a53-5-11; @sec:a53-10-4] with exact arithmetic, and sets the union
  bounds of @sec:a53-5-11 beside the exact distribution in 1272 cases; `tools/toy_format.py` runs the
  worlds of the derivations of [@sec:a53-5-10; @sec:a53-5-11] at toy sizes, with attacks beside the terms.
  Both need Python 3 and nothing else, run by hand and are not part of the test suite.

### Documentation {-}

- **What is proven** ([@sec:rd-2-1; @sec:rd-2-6; @sec:se-what-sillydes-is-meant-to-protect]): the figures
  are those of the best attacks known, and how far they are proven for format 5.3.0 is in
  [@sec:a53-5-9; @sec:a53-5-10; @sec:a53-5-11]; format 5.2.0 rests on cost estimates. @Sec:rd-2-4 gives
  the attacks on the layers on their own in one sentence for each format, and both chapters refer to
  @sec:a53-10-4 for AES-256-GCM. The introduction of this book says the same.
- **A command that makes a key file with eight random keys** on Linux and macOS (@sec:rd-7-key-file).
- **This book**: a heading that introduces a table or a diagram, or a paragraph in bold that does so, goes
  to the next page with it when they do not fit on the rest of the page.

## Version 5.3.6 (2026-12-19) {#sec:cl-5-3-6}

**File format: unchanged (5.2.0 and 5.3.0).** The program is unchanged; this is the analysis, the build,
the tests and the workflows.

### Analysis {-}

- **A first attempt to work towards a formal proof for format 5.3.0** (@sec:a53-5-9). It does not change
  the heuristic bounds. Two programs compute its figures (`tools/ladder_values.cpp`,
  `tools/ladder_tables.cpp`); they run under the target `check_ladder` (`-DSILLYDES_ANALYSIS_TOOLS=ON`),
  next to `check_analysis` and `check_design`, and are not part of a normal build.

### Build and tests {-}

- **Local check list in one command.** `tools/check_local.sh` runs every build of the local check list
  (@sec:te-1) at once, each with its own directory under `build/`: gcc and clang, the portable AES,
  static, the sanitizers, Debug, the constant-time builds at `-O0`, `-O2` and `-O3` with both compilers,
  the Unicode and analysis checks, the timing test last and alone, and the cross builds below. The test
  runs that derive keys from a phrase wait for memory, 2.5 GiB each.
- **Cross builds as presets:** `arm64` (Linux arm64, tests under QEMU user mode), `s390x` (big endian under
  QEMU: the unit tests and the files of both formats exchanged with the build `ci`) and `mingw-x86_64` (the
  Windows code compiled and linked with MinGW-w64), with their toolchain files in `cmake/`. All presets
  build with Ninja.
- `ct_timing` runs alone in its build (`RUN_SERIAL`); a cross build reads the arm64 binary with the
  objdump of the target in `ct_branches` and the hardening test; a sanitizer build and a cross build
  leave out `ct_valgrind`.

### Workflows {-}

- **One run for one piece of code.** A push that changes only documents or the book starts no workflow,
  a tag starts only the release, and pull requests start nothing. `build` and `constant-time` record the
  fingerprint of the code that passed them (`tools/ci_record.sh`) and skip their jobs for that code
  later, as after the merge of a branch that passed; the release publishes only code that `build`
  passed. A newer push of a branch cancels the run of the one before (@sec:te-7).
- **`CI_MACOS`.** The repository variable switches the macOS jobs of `build`, `constant-time` and
  `release` (unset: they run); a run started by hand can override it. A release without macOS has four
  binaries and four SBOMs besides the book, and its notes say so.
- `build` runs the universal macOS build on both Macs (two macOS jobs instead of four), the static Linux
  builds on Ubuntu 22.04 as the release does, the s390x build with the preset `s390x`, and every Linux
  job on a pinned label; the macOS sanitizers are in `constant-time`, which also starts on `src/kdf.*`
  and `CMakePresets.json`. The release opens the files of every binary with every other before it
  publishes them (`interop`).
- GitHub Copilot and Claude Code read the same instructions and skills: `CLAUDE.md` imports
  `.github/copilot-instructions.md`, and `.claude/skills/` links to the skills in `.github/skills/`. The
  runner monitor watches every run of a hand-off with one loop.

## Version 5.3.5 (2026-12-13) {#sec:cl-5-3-5}

**File format: unchanged (5.2.0 and 5.3.0).**

### Changed {-}

- **Linux: the output has no name while it is written.** The file is made without a name in the
  directory of the output (`O_TMPFILE`), gets the name `.sillydes.tmp.XXXXXX` when it is complete and
  replaces the output right after, so a run that is ended while it writes, by `kill -9` as well, leaves no
  file with plaintext behind. On a file system without such files, without `/proc`, and on macOS, the
  temporary file has its name from the start and a signal that ends the run removes it. A test kills the
  program at the moment it starts to write.
- **`tools/gen_sbom.sh`** leaves a user name and a token in the URL of the remote out of the SBOM.
- **`tools/fetch_ucd.sh`** gives a downloaded file its name only when its SHA-256 is right.

### Tests {-}

- The timing test of the `constant-time` workflow runs on macOS Intel and Windows arm64 as well, so on
  every system that the release has a binary for: Linux x86-64 and arm64, macOS arm64 and Intel, Windows
  x64 and arm64 (@sec:te-5).

## Version 5.3.4 (2026-12-12) {#sec:cl-5-3-4}

**File format: unchanged (5.2.0 and 5.3.0).**

### Fixed {-}

- **The Linux arm64 release binary starts on CPUs with BTI** (ARMv8.5 and later, such as Graviton 3 and 4
  and Neoverse N2, V1 and V2). In 5.2.3 to 5.3.3 the arm64 build linked with `-z force-bti`, which marked
  the static binary as protected by BTI although the static C library of the release runner (Ubuntu 22.04)
  has no BTI, so that such a CPU stopped it at startup with an illegal instruction; the build links without
  it. The linker sets the BTI marker where every part of the program has BTI, and the `hardening` test
  requires the marker exactly when a probe program linked by the same toolchain gets it
  (@sec:st-11-3). The arm64 release binary has PAC and BTI landing pads in its own code and no BTI
  marker; the other four binaries are unchanged.
- The release procedure runs the arm64 binary of the dry run under `qemu-aarch64 -cpu max`, which
  enforces BTI as such a CPU does (@sec:st-10).

## Version 5.3.3 (2026-12-10) {#sec:cl-5-3-3}

**File format: unchanged (5.2.0 and 5.3.0).** The canonical form of a phrase is the bytes that 5.3.2
makes of it, from the same Unicode tables, so a phrase gives the same keys.

### Changed {-}

- **The canonical form of a phrase is computed in constant time.** No branch, no memory address and
  no division depends on the characters of the phrase: every Unicode table is read from its first
  entry to its last for every character, a choice is made with a mask, and the order comes from a
  sort whose comparisons are fixed. An observer of the time or of the processor cache on a shared
  machine can learn the length of the line, the length of the canonical form and that a phrase was
  refused, and nothing about its characters. The work is about 15 microseconds for every byte of the
  line: 2 ms for a line of 100 bytes. The file formats and the Unicode tables are unchanged.
- **A phrase holds 20 to 1000 characters**, counted in its canonical form, for encryption and for
  decryption. A phrase with more is refused with "Phrase too long.": asked again on a terminal,
  error 10 otherwise, before the keys are derived. So is a line of more than 16000 bytes. The 1000
  characters are several times what the 512 bits of the keys can take in. The prompt and the usage
  text say "20 to 1000 characters".
- On a Windows console the typed line becomes UTF-8 without a branch on what was typed, and on every
  system the repeated phrase is compared with the first in constant time.
- The release workflow attaches this book to every release as `sillydes-X.Y.Z-book.pdf`: the file
  `doc/SillyDES.pdf` of the tagged commit, with its SHA-256 in `SHA256SUMS` and an attestation of its
  build provenance. It stops when the PDF title or the title page of the book does not name the
  version of the tag. @Sec:se-verifying-a-download says how to check the file.

### Added {-}

- `test/text_reference.cpp`, the normaliser written the plain way, as the oracle of the tests: the
  unit tests and `check_unicode` compare what the normaliser of the program gives with it, for the
  conformance file of Unicode, for every code point and for random strings and lines.
- Constant-time checks of the canonical form of a phrase and of the UTF-8 of a console line: Valgrind
  with a secret phrase, the timing test, and a rule of the branch report that the normaliser holds no
  division instruction. The `constant-time` workflow also runs on changes to `src/text.*` and
  `src/unicode_tables.h`.
- The residue scan of the exited process looks for the forms that the normalisation holds a phrase
  in, next to its bytes, with a phrase of 1000 characters.

## Version 5.3.2 (2026-12-05) {#sec:cl-5-3-2}

**File format: unchanged (5.2.0 and 5.3.0).** Files written by 5.3.1 and by 5.3.2 open in each other,
with a key file or a phrase. The program is that of 5.3.1 with its own version number; this release
has the book and documentation.

The book is attached to this release as `sillydes-5.3.2-book.pdf`. It is the file `doc/SillyDES.pdf`
of the tag, which `git hash-object sillydes-5.3.2-book.pdf` and `git rev-parse v5.3.2:doc/SillyDES.pdf`
show (the same hash); it was attached after the release was published, so it is in neither
`SHA256SUMS` nor an attestation.

### Documentation {-}

- The analysis gives every attack with its three costs, work, data and memory.
  @Sec:ac-2-1 says who supplies each of them: work and
  memory are the attacker's, and data is made by the key holder's machine only. It gives the rates
  on the measured CPU and says what a quantum computer changes: it lowers the work of a guess and
  not the number of texts, and searching stored data in superposition needs a quantum memory.
  [@Sec:a53-5-7; @sec:a53-6-2; @sec:a53-10-3] have the figures of format 5.3.0 and
  [@sec:a52-5-7; @sec:a52-6-2; @sec:a52-10-3] those of format 5.2.0, with a column for memory.
- [@Sec:a53-3; @sec:a53-6-2] say how the quarter shuffle works between two
  layers and why a layer is worth a factor of $2^{188}$ in the texts of a count. @Sec:a53-14 describes
  the programs of the design study and says which of its figures are derived, which are counted in
  scaled models and which rest on an assumption.
- New: this book, `doc/SillyDES.pdf` in the repository. It holds everything that the documents of
  the repository say as one PDF that stands alone and reads from start to end: the program, the
  scheme, the security reasoning, the code and the tests, with the release history, the licences
  and the literature as appendices. Its introduction sets out the three costs of an attack
  (@sec:intro-costs) and says how the project was made (@sec:intro-making). The text is a
  manuscript of its own in `doc/book`, a chapter to a file, and is set in two stages, with pandoc
  and with LuaLaTeX. With `-DSILLYDES_BOOK=ON` the target `book` builds the PDF and the target
  `book_check` lists the sections of the documents that changed since they were carried into the
  book. [@Sec:st-9; @sec:maint-documents] say what a maintainer does; the file `doc/README.md` of
  the repository has the build and the conventions, and the skill
  `.github/skills/update-book/SKILL.md` the same for AI assistants.
- @Sec:ac-8 gives the best known attack on Argon2id with one pass, which is what the program runs
  for the word `argon2id`: the time-area product falls by a factor of about 2.1 (RFC 9106
  section 7.2).
- The openings of the chapters of the analysis and of the pictures name the formats and no version
  of the program.

## Version 5.3.1 (2026-12-03) {#sec:cl-5-3-1}

**File format: unchanged (5.2.0 and 5.3.0).** Both formats are read and written as before, and files
written by 5.3.0 and by 5.3.1 open in each other, with a key file or a phrase. The one difference in
reading: a file whose KDF bytes are not one of the two sets that encryption writes is error 13.

### Security {-}

- Decryption with a phrase runs only the two key derivations that encryption writes: Argon2i with
  2 GiB, 6 passes and 4 lanes, and Argon2id with 2 GiB, 1 pass and 4 lanes. The header of a file is
  read before its tag can be checked, and a header that names other parameters is error 13 before the
  phrase is used, so a file cannot make the phrase of whoever opens it go through a small table.
  Every file that a release wrote in format 5.2.0 or 5.3.0, with a phrase or with a key file, carries
  one of the two sets and opens.
- A run that is ended while it writes its output leaves no temporary file, which after a decryption
  would hold plaintext. On Linux and macOS a handler for SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGXFSZ
  and SIGXCPU removes the file and lets the signal take its default action; on Windows the file is
  marked to be deleted with its last handle until it is complete.
- A FIFO as output must belong to the user or to root (Linux, macOS): another user's FIFO under the
  name of the output, in a folder that others can write, is error 2 and gets nothing. A device such
  as `/dev/null` is written to directly.
- `phrase` together with `key=` is error 9, before the phrase is asked. The keys come from the phrase
  or from the key file, and a key file next to a phrase would not be used.
- The text of the key file is read into memory that is locked in RAM and wiped, like the phrase.
- If the echo of the terminal cannot be switched off, the program reads no phrase and stops with
  error 10.
- The destructor of the key material of format 5.2.0 wipes the mask of the length byte with the
  keys.

### Changed {-}

- The SBOM names AES-128 and Argon2i among the implementations, lists the AES S-box circuits of
  Boyar and Peralta as compiled-in material next to the Unicode data, and on Windows lists the
  runtime of the compiler, which is linked into the binary.
- The release workflow hands the version to its steps through the environment.
- `.gitignore` covers the names of the temporary output files.

### Tests {-}

- Unit tests: the two sets of KDF bytes that a file may carry, and containers of both formats sealed
  with a table of 1 MiB, which `unseal` refuses with nothing touched and opens with the switch for
  tests (`KeyInput::any_kdf`).
- End-to-end tests: a phrase file with a table of 1 MiB is error 13 in the program, in both formats
  and both variants; `phrase` together with `key=`; a decryption that the limit on the size of a
  file ends with a signal leaves no temporary file (Linux, macOS); a FIFO of the user's own gets the
  plaintext, and the same FIFO given to another user is refused with nothing written into it, where
  the account that runs the tests can change an owner.
- The residue scan of a phrase file of format 5.3.0 runs on a file that the program made, with the
  2 GiB table.

## Version 5.3.0 (2026-12-01) {#sec:cl-5-3-0}

**File format: 5.3.0 added; 5.2.0 unchanged.** The program reads and writes two formats. Format
5.3.0 (AES-128 layers) is what encryption writes unless the word `des` or `SILLYDES_DES=1` asks for
format 5.2.0 (DES layers), which stays bit for bit the format of release 5.2.0 and stays read and
written. Decryption needs no word: the file says which format it is. Files of format 5.3.0 open in
5.3.0; releases 5.2.0 to 5.2.7 stop on them with error 13, and with error 8 on their e-mail text.
Files of format 5.2.0 written by 5.2.7 and by 5.3.0 open in each other, with a key file or a phrase.
One thing differs in what a 5.2.0 file made by 5.3.0 looks like: a phrase goes through Argon2i unless
`argon2id` asks for Argon2id, so the KDF variant byte in the header of a phrase file is that of
Argon2i by default. Releases from 5.2.2 on open such a file; 5.2.0 and 5.2.1 stop on it with error
13 and open one made with `argon2id`. Key files stay valid, and one key file serves both formats.

### Added {-}

- **Format 5.3.0**, with AES-128 in the place of DES. Its core is seven AES-128 layers on a 512-bit
  block of four 128-bit words, one AES key for a layer, with a 512-bit whitening before every layer
  and after the last, and the quarter shuffle between the layers: a word is four pieces of 4 bytes,
  the columns of its AES state, and piece p of word w goes to piece p of word w XOR p. Around the core
  stands the scheme of format 5.2.0: CBC with a per-block XEX tweak, a random salt and IV for every
  file, an HMAC-SHA-512 tag that is checked before anything is decrypted, and Argon2 for a phrase.
  The file has an 88-byte header (the magic `S`, `D`, 5, 48, the four KDF bytes, the salt of 16 bytes
  and an IV of 64 bytes), blocks of 64 bytes with 1 to 64 bytes of padding, and a 64-byte tag: 216
  bytes for a message of one byte, where format 5.2.0 has 600. The e-mail text starts with
  `*BEGIN SillyDES 5.3.0 message`. The format is frozen: a change to it is a format with a name and a
  magic of its own. @Sec:rd-4 describes it, with the outline in @sec:rd-3.
- The keys of format 5.3.0. K is the 64 bytes of the key file, or 64 bytes of Argon2 output for a
  phrase. The seven AES keys, the mask key (which keys the whitening and the tweak), the MAC key and
  the mask of the length byte are each HMAC-SHA-512 under K of a label of their own and the salt, so
  every one of them depends on all 512 key bits and no two files share one. The key file is the one of
  format 5.2.0: eight lines of 16 hexadecimal digits. AES-128 has no key that the program refuses.
- AES-128 (FIPS 197), implemented in this repository in two ways that give the same bytes: bitsliced
  code without a memory access or a branch on the key or the data, for every CPU, and code for the AES
  instructions of the CPU (AES-NI on x86-64, the ARMv8 Cryptography Extensions on arm64; on Linux,
  macOS and Windows). The program takes the instructions when the CPU it runs on has them. The CMake
  option `SILLYDES_HW_AES` (default `ON`) builds the code for the instructions; `OFF` builds the
  bitsliced code only.
- The command-line words `aes` and `des` when encrypting: `aes` writes format 5.3.0, `des` (or
  `SILLYDES_DES=1` in the environment, exactly `1`) writes format 5.2.0. A word goes before the
  variable, and `aes` together with `des` is error 9.
- The command-line word `argon2id` (or `SILLYDES_ARGON2ID=1`, exactly `1`) when encrypting with
  `phrase`: Argon2id with 2 GiB, 1 pass and 4 lanes. A word goes before a variable; when
  `SILLYDES_ARGON2I=1` and `SILLYDES_ARGON2ID=1` are both set and no word is given, Argon2i is used.
  `argon2i` together with `argon2id` is error 9, and `argon2id` with `key=` when encrypting is error
  10, as `argon2i` is.
- The command line takes one word of each of four optional kinds after the four that every run needs:
  `aes` or `des`, `argon2i` or `argon2id`, `requirelock`, `allowweak`.
- `test/format-5.3.0/` holds files of format 5.3.0 that every release must keep decrypting, next to
  `test/format-5.2.0/`, which is untouched.
- Analysis tools. `tools/aes_structure.cpp` measures the structure of the AES core on the cipher of
  the program and runs under the target `check_analysis` (`-DSILLYDES_ANALYSIS_TOOLS=ON`) next to the
  tools for format 5.2.0. `tools/guess_cost.cpp` (`-DSILLYDES_GUESS_COST=ON`) times the tag check of
  the smallest file in both formats against an AES-256 trial: 25 times as long in format 5.3.0 and
  30 times in format 5.2.0. The design study behind the choice of the core, `tools/mix_*.cpp`
  with `tools/mix_study.h`, compares three keyless mixings on a block of four 128-bit words for 2 to
  10 layers and runs under the target `check_design`. None of them is part of a normal build.

### Changed {-}

- Encryption writes format 5.3.0 when neither a word nor `SILLYDES_DES=1` asks for a format.
- A phrase goes through Argon2i (2 GiB, 6 passes, 4 lanes) unless `argon2id` or `SILLYDES_ARGON2ID=1`
  asks for Argon2id, in both formats. Argon2i addresses the 2 GiB table independently of the phrase;
  it takes about four times as long as Argon2id (7.5 s against 1.8 s on one Linux PC), when
  encrypting and again when the file is opened. The word `argon2i` and `SILLYDES_ARGON2I=1` ask for
  the default by name. Decryption reads the variant from the header and needs no word.
- `allowweak` belongs to `des`. The check for weak DES keys (error 16) is a check of format 5.2.0;
  the word `allowweak` when encrypting in format 5.3.0 is error 10, and `SILLYDES_ALLOW_WEAK=1` is
  ignored there.
- Error 13 is also what a file gets whose first four bytes are the magic of neither format, and an
  e-mail text whose lines name one format while the container between them is of the other. Its
  message names both formats.
- The usage text describes both formats, the words and the variables.
- The SBOM names both file formats.

### Tests {-}

- Unit tests of AES-128: both S-box circuits on all 256 bytes, the vectors of FIPS 197 and of
  SP 800-38A, the bitsliced code against the AES instructions on random keys and blocks, and
  decryption as the inverse of encryption.
- Unit tests of format 5.3.0: known answers for the keys, one core block, the tweak, three blocks in
  CBC and the quarter shuffle; the padding; every key bit and every salt bit changes every key; what
  the destructors of the cipher and of the key material leave; cut and damaged containers. The known
  answers pin the format.
- End-to-end tests run in both formats: round trips around the block sizes of both, the words and
  the variables with every combination that is an error, a wrong key and a wrong phrase, and the
  e-mail text of both formats with lines and containers that disagree.
- Fixtures of format 5.3.0 in `test/format-5.3.0/`: `hello.bin` (key file), `hello-phrase.sdes` and
  `hello-utf8-phrase.sdes` (Argon2i) and `hello-argon2id-phrase.sdes`. The fixtures of format 5.2.0
  and `hello.sdes` are unchanged, and the tests decrypt them next to those of format 5.3.0.
- Constant-time checks cover AES-128 (key schedule and layer, bitsliced and with the AES
  instructions), the key derivation of format 5.3.0 from a key file and from a phrase, the whitening,
  one core block, the quarter shuffle, CBC with the padding, and sealing and opening a container. The
  branch report covers `Aes128`, `SillyAesCipher`, `quarter_shuffle` and `pad64`, and the
  `constant-time` workflow also runs on changes to `src/aes*` and `src/sillyaes_cipher.*`.
- The residue scan of the exited process runs in both formats. For format 5.3.0 it looks for what is
  derived for one file: AES keys, their round keys in the form of the bitsliced code and of the AES
  instructions, the mask key and its keyed HMAC state, the MAC key, whitening values, the tweak of the
  first block, and with a phrase the 64 bytes of Argon2 output.
- Interchange between the systems is tested in both formats: the seven builds of the `build`
  workflow and the big-endian build make files of format 5.3.0 and of format 5.2.0 and open those of
  all the others, and the check insists on the format of each file.
- The job `portable-aes` of the `build` workflow builds with `-DSILLYDES_HW_AES=OFF` and runs the
  whole suite, so the bitsliced AES-128 is tested end to end on runners whose CPUs all have the AES
  instructions.

### Documentation {-}

- The analysis is divided in three. @Ch:aes-core treats format 5.3.0 and its AES core,
  @ch:des-core format 5.2.0 and its DES core, with the same numbering of the sections
  in both, and [@ch:attacker; @ch:argument] treat what holds for both formats: the attacker
  models, the argument for whitening and tweak from all key bits, key search, HMAC-SHA-512, the mode,
  the phrase and Argon2, and the references, which stand in @sec:ac-11.
- What the analysis finds for format 5.3.0: a file costs about $2^{512}$ operations to open without the
  key, $2^{256}$ on a quantum computer, as in format 5.2.0; that is the key length of HMAC-SHA-512. For
  the seven AES-128 layers on their own, with one key for many blocks, the design study, which models
  AES-128 as a random permutation, found nothing below the $2^{512}$ texts that exist except key recovery
  through the last layer, with $2^{442.8}$ chosen texts and a guess of 640 bits. The theory of cascades
  sets the ceiling of what can be proven for AES-128 at 256 bits, against 120 for DES. These are the
  cheapest attacks found on a construction that nobody has reviewed, not lower bounds.
- @Sec:a53-11 treats AES-128 as the layer cipher and says why it is AES-128 and not
  AES-256: the key expansion of AES-256 has only 7 rounds for a key of 256 bits, where that of AES-128
  has 10 rounds for 128 bits.
- The pictures are two chapters: @ch:pictures-530 for format 5.3.0 and
  @ch:pictures-520 for format 5.2.0.
- The description of the program and of the scheme ([@part:program; @part:scheme]), of what is
  protected (@ch:threat-model), of the implementation (@part:implementation) and of the tests
  (@ch:testing) covers both formats. @Sec:rd-1 has the
  command line with every word and variable and a table of the two formats, @sec:rd-2 says why the
  layer cipher is AES-128 and gives the measured speeds and sizes of both formats, and @sec:rd-4 gives
  the steps and the key derivation of format 5.3.0.

## Version 5.2.7 (2026-11-28) {#sec:cl-5-2-7}

**File format: unchanged (5.2.0).** Files written by 5.2.6 and by 5.2.7 open in each other, with a
key file or a phrase. The program is that of 5.2.6 with its own version number; this release has
documentation.

### Documentation {-}

- @Sec:ac-5 lists the published attacks on HMAC-SHA-512, generic ones and
  those on SHA-512 itself, with what each costs and needs, and sets them against what a file gives an
  attacker: one tag per file, on a message that nobody can choose. The cheapest one that reaches the
  content of a file is the key search of @sec:ac-4. @Sec:rd-2-4 refers to it.
- @Sec:ac-11 lists the papers, books and standards that the analysis cites, with the
  sections that cite them, and in @sec:ac-11-3 the four statements that name no work, with what is known of
  each: quantum claw finding, the DES key search of 1999, the DES keys with few round keys, and
  Welch's t-test.
- The file `ANALYSIS.md` of the repository, which holds the text of @ch:aes-core, opens with a table
  of contents that links to every section and subsection.
- In @ch:aes-core every citation, from @sec:a53-1 to @sec:a53-14, links to its entry in @sec:ac-11.
- @Ch:des-core has DES itself and the theory of randomised cascades as [@sec:a52-11; @sec:a52-12], followed by the
  recommendations (@sec:a52-13) and the experiments (@sec:a52-14). The references to them in the rest
  of the text, in the build and in the analysis tools follow.

## Version 5.2.6 (2026-11-27) {#sec:cl-5-2-6}

**File format: unchanged (5.2.0).** Files written by 5.2.5 and by 5.2.6 open in each other, with a
key file or a phrase. The program is that of 5.2.5 with its own version number; this release has
documentation.

### Documentation {-}

- @Sec:rd-2-6 names the limits of what a user gets: estimates without outside review, valid
  for a key file of random keys. @Sec:rd-2-4 says that the $2^{120}$ of the DES layers on their own is the
  cheapest attack found on them and not the strength of a file.

## Version 5.2.5 (2026-11-27) {#sec:cl-5-2-5}

**File format: unchanged (5.2.0).** Files written by 5.2.4 and by 5.2.5 open in each other, with a
key file or a phrase. The program differs from 5.2.4 in its usage text only; this release also has
documentation and a benchmark tool.

### Changed {-}

- The usage text credits the Unicode Character Database next to the MIT License: the tables for the
  canonical form of a phrase come from it, Copyright (c) 1991-2026 Unicode, Inc., under the Unicode
  License v3 (`LICENSE.Unicode`, the text of which is in @sec:licence-unicode).

### Documentation {-}

- @Ch:des-core gives the time of one key guess: the tag check of the smallest file takes
  about 30 times as long as an AES-256 trial, about 5 bits on a classical key search
  ([@sec:a52-1; @sec:a52-5-4; @sec:a52-10-3]). The new tool `tools/guess_cost.cpp` (`-DSILLYDES_GUESS_COST=ON`, target
  `guess_cost`; x86-64 with AES-NI and the OpenSSL 3 development files of the system) measures it.
- @Sec:rd-2 is written for a first reading: what you get and what you pay, where the strength
  comes from, the known downsides of DES with what SillyDES does about each, what the DES layers add,
  and which costs fall on the user and which on an attacker. The list of features in
  @sec:rd-introduction, the section on ethics in the preface and @sec:rd-4 say the same: guessing is expensive, encryption is slow, the comparison with AES-256 holds
  for a key file of random keys, and DES is not a group.

## Version 5.2.4 (2026-11-26) {#sec:cl-5-2-4}

**File format: unchanged (5.2.0).** Files written by 5.2.3 and by 5.2.4 open in each other, with a
key file or a phrase. The program is that of 5.2.3 with its own version number; this release has
documentation and a third analysis tool.

### Documentation {-}

- @Ch:des-core says what the nibble swaps are worth to the core on its own: the amount and
  the kind of data that an attacker needs of one instance, not computing time or memory
  ([@sec:a52-1; @sec:a52-5-7; @sec:a52-12-3]). That data is a number of blocks under one instance, not the size of a file: a file of any size
  gives each instance one block.
- The figures for the eight DES layers on their own, with one key for many blocks, are: told from a random
  permutation with about $2^{45}$ chosen blocks, and key recovery with about $2^{45}$ chosen blocks and about $2^{120}$
  DES operations for each layer, about $2^{63}$ on a quantum computer. That is below AES-128 and out of reach in
  practice. The last layer and the swap before it map two words onto two words, so two blocks that agree in
  two ciphertext words show which first-layer guess is right ([@sec:a52-6-2; @sec:rd-2]).
  The program never uses the layers this way, and nothing in the program or the file format changes.
- @Sec:a52-12-4 treats the wide block and the limit of $2^{120}$ DES operations that the theory of
  cascades sets: no construction from DES passes it, no other theory found gives a wide block more, and
  the best attack found on the layers costs about that much.
- The analysis check (`-DSILLYDES_ANALYSIS_TOOLS=ON`, target `check_analysis`) has a third program,
  `tools/core_scale.cpp`, and new measurements in the other two (@ch:testing).
- @Sec:st-10 and `.github/copilot-instructions.md` hold the rule for all
  documents of the project: they state what is known, and a figure is replaced in every place that names it.
- `PORTPLAN.md` is deleted; @ch:testing does not refer to it.

## Version 5.2.3 (2026-11-25) {#sec:cl-5-2-3}

**File format: unchanged (5.2.0).** Files written by 5.2.2 and by 5.2.3 open in each other, with a
key file or a phrase. The program changes in how it writes its output and how it protects the prompt;
this release also has documentation and two tools.

### Security {-}

- The output is written to a temporary file next to the target (mode 0600, `O_EXCL` or `CREATE_NEW`) and renamed
  over it when complete. A failed write leaves an existing output unchanged and no partial plaintext behind;
  plaintext is no longer written into an existing file with loose permissions or into a hard link. An existing file's
  mode, owner and links are not kept, and write permission on the folder is needed. A FIFO, a device, a console
  or a pipe as output is still written directly.
- The key file as output is error 6.
- A signal at the phrase prompt (SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGTSTP; Ctrl+C on a Windows console) restores the
  terminal echo and discards the part of the phrase typed so far, so that it does not reach the next program.
- Windows: the access lists of the process and of its main thread have an OWNER RIGHTS entry that grants
  `READ_CONTROL` only, so the owner cannot rewrite them; the MSVC build searches only System32 for its DLLs
  (`/DEPENDENTLOADFLAG:0x800`).
- Linux arm64 links with `-z force-bti`; the hardening check requires the marker, `readelf` and `objdump`.
- Phrase mode takes the cgroup v2 memory limit into account (error 7 instead of a kill), a read error at the prompt
  is error 10, and an input too large to hold is error 7 instead of an abort.
- Release workflow: the tagged commit must be on `main`; the publish job downloads the five artifacts by name and
  verifies the build provenance and SBOM attestation of each file before it creates the release.
- `.gitignore` covers key files (except `sample.key`), `hello.txt` and `*.out`.

### Added {-}

- @Ch:des-core covers DES itself (@sec:a52-11) and the theory of key-length extension by
  randomised cascades, from Gazi and Tessaro (EUROCRYPT 2012) onwards (@sec:a52-12). What it finds:
  - a file costs about $2^{512}$ operations to open without the key, $2^{256}$ on a quantum computer. This is
    the key length of HMAC-SHA-512, which makes the whitening, the tweak and the authentication key;
  - the eight DES layers on their own, with one key for many blocks, are below AES-128 (about
    $2^{120}$ DES operations with $2^{45}$ chosen blocks, about $2^{63}$ on a quantum computer). The program never
    uses them that way: the tweak and the random salt and IV give every block its own instance of the
    cipher, and that rule is what the strength depends on;
  - a cascade of DES cannot be proven stronger than about $2^{120}$ DES operations, however long it is.
- `tools/core_structure.cpp` and `tools/core_model.cpp`, the measurements behind
  @sec:a52-6-2, with the CMake option `SILLYDES_ANALYSIS_TOOLS`, the target `check_analysis` and the test
  `analysis_check`. They are not part of a normal build.

### Changed {-}

- @Sec:rd-2, @sec:rd-3, @ch:threat-model and @part:implementation say where the strength comes from and that
  the cipher core must not be used without the tweak or with a fixed salt or IV.
- The fourth byte of the container header is 0x20 (32) in format 5.2.0; @sec:rd-4 and the
  diagram in @sec:st-6-1 give that value.

## Version 5.2.2 (2026-11-24) {#sec:cl-5-2-2}

**File format: unchanged (5.2.0).** Files written by 5.2.1 and by 5.2.2 open in each other, with a
key file or a phrase, except an Argon2i file (new in this release), which 5.2.1 refuses with error 13.

### Added {-}

- Linux: the 2 GiB Argon2id table is a `memfd_secret` mapping when the kernel has one (5.14 and later)
  and `RLIMIT_MEMLOCK` or `CAP_IPC_LOCK` allows its size: it is never swapped, blocks hibernation while
  it exists and is out of the kernel's own view of memory. Otherwise nothing changes (`mlock` as far as
  the limit allows).
- The command-line word `requirelock` (or `SILLYDES_REQUIRE_LOCK=1` in the environment): the program
  stops with the new error level 15, before it writes anything, if the 2 GiB table could not be locked
  in RAM. The command line may now have a sixth word; five words work as before.
- Argon2i for the phrase, for a machine that shares its processor with code you do not trust: the
  command-line word `argon2i` (or `SILLYDES_ARGON2I=1`, exactly `1`) when encrypting with `phrase`.
  Argon2i addresses the 2 GiB table independently of the phrase, so a cache observer learns nothing
  from the key derivation, where Argon2id reads memory at phrase-dependent places
  ([@sec:rd-7; @sec:ac-8]). It uses 6 passes, 2 GiB and 4 lanes and takes about four times as long (7.5 s
  against 1.8 s on one Linux PC). Argon2id stays the default. Decryption needs neither word nor
  variable: the variant is header byte 7, which was reserved and zero, so no file changes. A key file
  has no Argon2i: the word is error 10 with `key=` when encrypting, the variable is ignored. The command
  line may now have a seventh word. A release before this one stops with error 13 on an Argon2i file.
- Weak DES keys: encrypting with eight keys of which one has at most four different round keys (the 4 weak,
  12 semi-weak and 240 other keys, which include the 48 published "possibly weak" keys; parity bits
  ignored) stops with the new error level 16, before anything is written. It applies to a key file and to
  the keys that a phrase gives (a retry has a new salt). The command-line word `allowweak` or
  `SILLYDES_ALLOW_WEAK=1` (exactly `1`) allows them, **for research only, never for real data**. Decryption never checks, so files made
  with such a key still open. The command line may now have an eighth word.
- Windows on arm64: the data-independent timing mode (DIT) is switched on in the process, as on Linux and
  macOS. Windows has no way to ask whether the CPU has it, so the program tries the instruction and ignores
  a refusal. The hardening test reads the bit back on the runner.

### Changed {-}

- CI: the Windows and macOS runner labels are pinned (`windows-2025-vs2026`, `macos-26`) instead of
  `windows-latest` and `macos-latest`, in the build, constant-time and release workflows; the procedure for
  changing one is in @sec:te-7. No workflow runs on a schedule at present.

## Version 5.2.1 (2026-11-22) {#sec:cl-5-2-1}

**File format: unchanged (5.2.0).** Files written by 5.2.0 and by 5.2.1 open in each other, with a
key file or a phrase, and the e-mail text still starts with `*BEGIN SillyDES 5.2.0 message`.

SillyDES now runs on Linux, macOS and Windows, on x86-64 and arm64, and a file made on any of them
opens on all the others. This is the first release with binaries for all of these systems (Linux
x86-64 and arm64 as static executables that need no library of the system, macOS as one universal
file, Windows x86-64 and arm64), each with an SBOM and attestations, and with hardening of the
process and of the build on every system. The macOS binary is signed ad hoc and not notarized, and
the Windows binaries are not signed with a certificate.

### Added {-}

- A CMake build (`cmake --preset default`, see @sec:rd-1-get-the-program), tested with gcc and clang by the
  `build` workflow. The program is unchanged by it. It replaces the Makefile, which is gone: the
  tests, the SBOM, the regeneration of the S-box header and of the Unicode tables, and the release
  workflow all use CMake now (the targets `sbom`, `regenerate_sbox`, `regenerate_unicode` and
  `check_unicode`). The program built for a release now has the build hardening of the CMake build
  (the same list the Makefile had).
- Windows (`src/platform_win32.cpp`, `wmain`; x86-64 and arm64, MSVC and MinGW-w64) and macOS
  (arm64 and Intel), built and tested by the `build` workflow on GitHub's runners, together with a
  native arm64 Linux runner and AddressSanitizer and UndefinedBehaviorSanitizer runs. Files are
  opened as bytes on Windows, arguments and file names are Unicode, and a phrase is read from the
  console as Unicode.
- Memory hygiene on Windows and macOS, as on Linux: pages that hold keys, phrase and plaintext are
  locked in RAM (on Windows the working set is raised first, which `VirtualLock` needs), the
  stack window is locked, secret blocks are kept out of Windows Error Reporting dumps, and on macOS
  a debugger cannot attach (`PT_DENY_ATTACH`). Error 7 (not enough memory) also honours the memory
  limit of a Windows job object.
- macOS: the program is signed with the hardened runtime and without entitlements (ad hoc by
  default; `SILLYDES_CODESIGN_IDENTITY` takes a real identity), and a universal build
  (`cmake --preset universal`, arm64 and x86_64) is built and tested on both runner types. The
  `hardening` test checks every slice for PIE and the stack protector and the signature for the
  runtime flag and the absence of `get-task-allow`. Notarization is not done.
- Interchange is tested between all systems: the `build` workflow makes files with each build (Linux
  x64 and arm64, macOS arm64 and Intel, Windows MSVC, MinGW and arm64), binary and armored, with a
  key file, an ASCII phrase and a non-ASCII phrase, and every build opens the files of all the
  others; on Windows also files made through PowerShell 5.1, PowerShell 7 and `cmd.exe`. The
  workflow also builds and tests on Windows arm64, and runs the unit tests of an s390x build
  (big endian) under QEMU and opens its files on x86-64.
- Windows process hardening: the access control list of the process leaves the owner no right to
  read or write its memory (a debugger or dump tool of the same user is refused; an administrator
  with SeDebugPrivilege is not stopped), and the process allows no code generated at run time, no
  extension points, no images from network shares and no child process. The unit tests read all of
  it back from the OS. The end-to-end tests search the memory of the finished process for
  keys, phrases and plaintext on Windows and macOS too, and found none.
- Releases after 5.2.0 also carry a build provenance attestation: which workflow, commit and
  runner built the binary. `gh attestation verify <binary> --repo avw1ein/sillydes` checks it;
  the SBOM attestation is checked with `--predicate-type https://cyclonedx.org/bom` added.
- The release workflow builds, tests and publishes five binaries: Linux x86-64 and arm64 (static
  PIEs: they need no library of the system and run on any 64-bit Linux), macOS
  (one universal file, arm64 and x86-64), and Windows x86-64 and arm64, each with a CycloneDX SBOM
  and a build provenance and an SBOM attestation, and one `SHA256SUMS`. The Windows binaries are
  not signed with a certificate and the macOS binary is not notarized. Started by hand, the
  workflow is a dry run that publishes nothing. `tools/gen_sbom.sh` now runs on macOS and Windows
  too.
- Linux: `-DSILLYDES_STATIC=ON` links the program as a static PIE, which needs no library of the system.
  The released Linux binaries are built that way, and the `linux-static` job tests that very binary
  (the hardening test checks that it has no interpreter and needs no library). The SBOM of a static
  binary lists the archives of the C and C++ runtime that went into it.
- `SECURITY.md`: how to report a problem, what the program is meant to protect, what it does not,
  what has not been verified, and how to verify a download. Its text is in
  [@ch:threat-model; @ch:reporting].

### Changed {-}

- Internal: the end-to-end tests type the phrase into a terminal (a pseudo-terminal on Linux and
  macOS, a pseudo-console on Windows), including a character outside the BMP, and on Windows run
  the program from Windows PowerShell 5.1, PowerShell 7 and cmd.exe to see what their pipes and
  `>` hand to it.
- Internal: the residue scanner of the end-to-end tests is one source for every system
  (`test/residue_core.cpp`), run through a test build of the program (`sillydes_scan`) and, on
  Linux, also preloaded into the real binary.
- Internal: everything that needs an operating system moved into one platform layer
  (`src/platform.h`), a first step towards other systems. Messages, files and the phrase prompt
  behave as before; the usage text and every error message are unchanged.
- The binary is linked with `-z relro -z now` on every compiler (every symbol is bound at load
  time, the relocations are read-only); Ubuntu's gcc already did this, clang did not.
- Build hardening on every compiler and system: stack protector, stack clash protection, control-flow
  markers (IBT and shadow stack on x86-64, BTI and pointer authentication on arm64), fortified C
  library calls, PIE and a non-executable stack on Linux; ASLR, DEP and control flow guard on
  Windows. A test checks the finished binary for them.
- Internal: the end-to-end tests are a C++ program (`test/test_e2e.cpp`) instead of a shell script,
  so that they run on Windows and macOS as well as Linux; they test the same things, and more byte
  for byte on every system (a phrase with a byte order mark and CR LF, file names outside ASCII,
  links).
- Constant-time checks: a Valgrind test (secrets marked uninitialised), a branch report of the
  disassembly and a statistical timing test, run by the new `constant-time` workflow on x86-64 and
  arm64 Linux, macOS and Windows.
- Security: the MAC comparison and the hexadecimal decoding of a key file no longer branch on secret
  bytes, and on arm64 CPUs with the feature the data-independent timing mode (DIT) is switched on.

### Fixed {-}

- Plaintext could be left on the stack after the program had wiped it. glibc copies data through
  the vector registers (on AVX-512 machines it does this with 512 bytes of the decrypted buffer),
  and code that runs after the wipe, here the dynamic linker resolving a symbol of a library at
  exit, saves those registers on the stack. The program now ends with `_exit` straight after
  wiping its stack, so no such code runs. The residue test of the CI found it, with clang, on
  runners that have AVX-512.
- A damaged e-mail text no longer slips through on some systems: the CRC on the END line must be
  exactly the 32-bit number that was written (before, a number $2^{32}$ larger was accepted on Linux),
  and the character count is read as a 64-bit number everywhere. Texts the program wrote are
  read as before.
- Sizes computed from the size of a file are checked for overflow.

### Documentation {-}

- @Part:program says per system what is supported and how it is tested, what the program does about
  dumps, debuggers and locked memory on Linux, macOS and Windows (a table in @sec:rd-8, with what
  is not verified), how error 7 is decided on each system, and what PowerShell 5.1, PowerShell 7
  and `cmd.exe` hand to the program as a phrase. The analysis and @part:implementation follow, and
  the analysis lists the cross-system results and the time of the key derivation per system
  (@sec:a52-14).
- @Sec:rd-1 and the introduction (@sec:rd-introduction) say that SillyDES runs on Linux, macOS and
  Windows, with the way to download or build it, and to run it, per system. New: `TESTING.md`, the
  text of @ch:testing (tests, CI, the
  rules for writing a test, findings, what cannot be verified), [@sec:st-11; @sec:st-12]
  (the platform layer, per-system pitfalls, memory, process and build hardening), and a
  `runner-driven-development` skill for working with CI runners.

## Version 5.2.0 (2026-11-21) {#sec:cl-5-2-0}

**File format: new (5.2.0).** Files from earlier releases cannot be read, and files in the new
format cannot be read by earlier releases. To keep a file of format 5.1.0, decrypt it with release
5.1.1 and encrypt it again. Key files stay valid.

### Changed {-}

- **One phrase now gives the same keys on every system.** Before the keys are derived, a phrase is
  brought into one canonical form: its line ending and trailing spaces are dropped, characters
  that can be entered in more than one way are folded to one (Unicode NFKC, version 18.0.0:
  accents typed as separate characters, full-width and half-width forms, the kinds of space,
  ligatures), and invisible characters are removed. These rules are part of the file format, which
  is why the format is new. They are meant to stay as they are when the program comes to Windows
  and macOS.
- A phrase that is not valid UTF-8, or that holds a control character such as a tab or what an
  arrow key sends, is refused for encryption and for decryption, before the keys are derived.
  Until now such a phrase was accepted and the file could be hard to open again.
- The minimum of 20 characters for a phrase is counted in characters, no longer in bytes.

### Added {-}

- Key files and e-mail text made on other systems are read as they are: with CR LF or CR line
  endings, with a byte order mark, and as UTF-16 with a byte order mark. E-mail text is still
  written with LF only.
- `.gitattributes`, so that a checkout that converts line endings leaves the fixtures and the key
  file alone.
- The Unicode normalisation is implemented in this repository and passes the complete conformance
  file of Unicode 18.0.0 (`make unicode-check`). Its tables are generated from the Unicode
  Character Database, which comes under the Unicode License v3 (`LICENSE.Unicode`); the SBOM
  lists the data.

## Version 5.1.1 (2026-11-21) {#sec:cl-5-1-1}

**File format: unchanged (5.1.0).** Files written by 5.1.0 and 5.1.1 can be read by both.

### Security {-}

- Secrets no longer stay behind in memory. Keys, phrases, the Argon2id working memory and the
  plaintext now live in buffers that are wiped before they are released. Small secrets sit in
  locked pages, large buffers have their own mapping, and both are excluded from core dumps.
- The phrase is read without stdio, and the stack is scrubbed before `main` returns.
- New tests search the exited process for the key, the phrase and the plaintext after
  encryption, decryption and a failed authentication.

### Added {-}

- A CycloneDX SBOM (`make sbom`), published with every release.
- Releases are built by CI when a version tag is pushed. Each release has the Linux binary
  `sillydes-X.Y.Z-linux-x86_64`, its SBOM, `SHA256SUMS` and an attestation of the SBOM to the binary
  (`gh attestation verify <binary> --repo avw1ein/sillydes --predicate-type https://cyclonedx.org/bom`).
- The program version and the file format version are now separate (`src/version.h`), and
  `test/format-5.1.0/` holds fixtures that every release must still be able to decrypt.

### Documentation {-}

- The documentation states that the program has no dependencies, that every algorithm is
  implemented from its standard, and how to make a release. The changelog was added, the file
  `CHANGELOG.md` whose text this appendix is.

## Version 5.1.0 (2026-11-14) {#sec:cl-5-1-0}

**File format: new (5.1.0).** Files from earlier releases cannot be read, and 5.1.0 files cannot be
read by earlier releases.

### Changed {-}

- The program is now called **SillyDES** (formerly Odette) and its files start with `SD` instead
  of `OD`.
- Phrase mode uses **Argon2id** instead of scrypt.

## Version 5.03 (2026-11-01) {#sec:cl-5-03}

### Changed {-}

- Constant-time bitsliced DES; every generated S-box circuit is tested against the FIPS 46 tables.
- The user's data is kept in one buffer, processed in place and wiped after use.
