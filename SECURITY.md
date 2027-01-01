# Security policy

## Reporting a problem

Open an issue at <https://github.com/avw1ein/sillydes/issues>, with `Security:` at the start of
the title. GitHub's private vulnerability reporting is not switched on for this repository, so
what you write is public: give what is needed to understand and reproduce the problem (the
system, the version, the command, a file that shows it), and leave out anything that is a real
secret. If a flaw would put people's files at risk before it is fixed, say only that you have a
report and what it concerns, and ask in the issue how to hand it over.

SillyDES is a one-person project with no independent review. Expect a reply, not a service level.

## What is supported

The latest release and `main`. The program reads and writes two file formats, and both are
supported: format 5.3.0 (AES-128 layers), which every release since 5.3.0 reads and writes and which
is what encryption writes unless `des` or `SILLYDES_DES=1` asks for the other, and format 5.2.0 (DES
layers), which every release since 5.2.0 reads and writes. Decryption needs no word: a file says
which format it is. Neither format changes: a change to the bytes of a file or to their meaning is a
format with a name of its own, announced in the [changelog](CHANGELOG.md), so a security fix that
needs one will say so.

## What SillyDES is meant to protect

A file at rest, against someone who gets the encrypted file and has no key: in format 5.3.0
512-bit blocks of seven AES-128 layers, in format 5.2.0 2048-bit blocks of eight DES layers, in
both with a whitening and a per-block tweak, HMAC-SHA-512 over everything (checked before anything
is decrypted), and, in phrase mode, Argon2i (or Argon2id on request) with 2 GiB of memory and a
random salt. [ANALYSIS.md](ANALYSIS.md) for format 5.3.0, [ANALYSIS-5.2.0.md](ANALYSIS-5.2.0.md)
for format 5.2.0 and [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md) for what holds for both give the
reasoning and the measurements. **The strength figures are those of the best attacks known. Neither
construction has been reviewed by others, and neither is a standard.** How far the figures are
proven differs between the formats:

- *Format 5.3.0.* [ANALYSIS.md](ANALYSIS.md) proves the authentication from HMAC-SHA-512 as a
  pseudorandom function alone to about 2^479 for 2^32 files (section 5.9), and to about 2^512, the
  full key length, in a model that takes HMAC-SHA-512 for a random function and AES-128 for an ideal
  cipher, against an attacker without a quantum computer: for any number of files, and to 2^511.4
  for 2^64 files of any number of key files (sections 5.10 and 5.11). The secrecy is proven to about
  2^253 evaluations of AES-128 divided by the number of 64-byte blocks of all files, 2^223 for
  64 GiB of files, in the ideal-cipher model, and no construction from AES-128 can be proven beyond
  2^256 (section 12.4). The proof of the secrecy ends near 2^62.6 files under one key file
  (section 13), and nobody else has checked the proofs.
- *Format 5.2.0.* The figures are estimates of cost ([ANALYSIS-5.2.0.md](ANALYSIS-5.2.0.md)).

The strength rests on two things, in both formats: HMAC-SHA-512 with a 512-bit key, which makes the
whitening, the tweak and the authentication key (and in format 5.3.0 the AES keys), and a tweak,
salt and IV that are never used twice, so that every block has its own instance of the cipher. The
eight DES layers without them are below AES-128 (ANALYSIS-5.2.0.md, section 6.2). For the seven
AES-128 layers without them the design study, which models AES-128 as a random permutation, found
nothing below the 2^512 texts that exist except key recovery through the last layer, with 2^442.8
chosen texts and a guess of 640 bits, which is more work than the search for the 512-bit key
(ANALYSIS.md, section 6.2); these are the cheapest attacks found, not lower bounds. The program
draws the salt and the IV itself for every file and has no option to fix them; code that reuses the
cipher core of either format without the tweak, or with a fixed salt or IV, is outside what is
described here.

If you need a reviewed cipher, use AES-256-GCM or ChaCha20-Poly1305 from a reviewed library.
Format 5.3.0 has AES-128 in its layers, and that does not make it one: the construction around
AES-128 is SillyDES's own. [ANALYSIS.md](ANALYSIS.md), section 10.4, puts the attacks on AES-256-GCM
beside those on format 5.3.0, each with its work, data and memory.

## What it does not protect against

- **A weak phrase.** The phrase is chosen by a person and is the weak point; the cipher cannot be
  stronger than it. Use a random string from a password manager, or a key file with eight random
  keys (README, section 7).
- **Weak DES keys that you allowed.** The program refuses weak and semi-weak DES keys, and the other
  keys with at most four round keys, when encrypting in format 5.2.0. `allowweak` and `SILLYDES_ALLOW_WEAK=1` switch that
  off and are for research only: never use them for data you want to protect (README, section 7).
  Format 5.3.0 has no DES keys and no such check.
- **Someone who can run code as you, or as an administrator or root.** That person can read the
  process's memory, the file you typed the phrase into, the plaintext before and after. The
  measures against debuggers and dumps (README, section 8) are mitigations, not boundaries; on
  Windows an administrator, and any process with the debug privilege enabled, still gets in.
- **Swap and hibernation.** Keys and the phrase are locked in RAM as far as the system allows, but
  the 2 GiB table and your data usually cannot be, and a hibernation file holds all of RAM. Use
  encrypted swap or an encrypted disk, and do not hibernate while you work with secrets. Where the
  limit allows 2 GiB on Linux the table is a `memfd_secret` mapping, which is never swapped and
  blocks hibernation while it exists; `requirelock` on the command line, or `SILLYDES_REQUIRE_LOCK=1`, makes the program stop (error 15)
  when it cannot lock the table.
- **Timing and cache observation on a shared machine.** The DES layers, the AES-128 layers (the
  bitsliced code and the AES instructions of the CPU), SHA-512 (the portable code and the SHA-512 instructions), the MAC compare, the key file decoding and
  the canonical form of a phrase (the UTF-8 check, the Unicode normalisation, the count of its
  characters) are free of secret-dependent branches and addresses (checked with Valgrind, a
  disassembly report and a timing test; measured, not proved). Of a phrase such an observer can
  learn the length of the line it was typed as, the length of its canonical form and whether it was
  refused, and nothing about its characters. Argon2id reads memory at
  data-dependent addresses in its second half, by design (RFC 9106). A local observer on the same
  machine could use that to test phrase guesses offline. Argon2i addresses memory independently of
  the phrase, and it
  is what the program derives the keys of a phrase with unless `argon2id` on the command line or
  `SILLYDES_ARGON2ID=1` asks for Argon2id. If other, untrusted code runs on the processor you encrypt
  on (a shared server, a virtual machine on shared hardware, a CI runner), encrypt without those.
  What the terminal, the console and the keyboard driver do with a phrase while it is typed is
  outside the program. Argon2i takes about four times as long as Argon2id, and it is no
  defence against a host that can read the process's memory. Opening a file needs no option: its
  header says which of the two derivations made its keys, and the program runs that one. It runs no
  other: a header that asks for less memory, or for other passes or lanes than encryption writes,
  is error 13 before the phrase is used, so a file cannot choose a cheap derivation for your phrase.
  A file can name either of the two, so a file made with `argon2id` is opened with Argon2id; open a
  file that someone else gave you on a machine where no untrusted code runs if this is your concern.
- **Look-alike phrases.** Different characters that look alike (straight and curly quotes, a Latin
  and a Cyrillic letter) give different keys, and a shell that changes the encoding of a phrase
  before the program sees it (Windows PowerShell 5.1 turns every non-ASCII character into `?`)
  gives keys of another phrase, with no error. A random ASCII phrase avoids both.
- **Deletion.** The original file stays where it is.

## What has not been verified

No part of SillyDES has been reviewed by anyone outside the project. That holds for format 5.3.0
as it does for format 5.2.0: the AES-128 code (bitsliced, and with the AES instructions of the CPU), the SHA-512 code (portable, and with the SHA-512 instructions of x86-64 and arm64), the threads that compute the tweaks ahead,
the seven layers with the quarter shuffle, the key derivation of the format and the format itself
are this project's own work, like the DES code and the DES construction. The tests check the AES-128
code against the vectors of FIPS 197 and SP 800-38A and the two implementations of AES-128 and of SHA-512 against each other, the cipher with and without threads against each other, and the keys, the cipher and the files of the format against known answers; they do not show that
the construction is sound. Nobody else has checked the proofs for format 5.3.0 in ANALYSIS.md,
sections 5.9 to 5.11; two scripts in [tools/](tools/) check their figures and run their derivations
at toy sizes, which is evidence for them, not a proof.

Named, because a test machine cannot show them (details in [TESTING.md](TESTING.md), section 8):

- that the Windows Error Reporting exclusion keeps a block out of a crash dump;
- that `PT_DENY_ATTACH` stops a debugger on macOS (the test machines refuse every debugger);
- that `VirtualLock` of the 2 GiB table succeeds on a small machine (it fails silently);
- the `memfd_secret` mapping of the 2 GiB table itself: the test machines have a lock limit far below 2 GiB, so only the fallback and a 2 MiB mapping are exercised there;
- error 7 on macOS under a memory limit, and the macOS free-memory estimate on a loaded Mac;
- real older Windows 10 builds, your own terminal emulator and PowerShell profile, Gatekeeper on a
  downloaded macOS binary;
- on Windows: that `/DEPENDENTLOADFLAG:0x800` keeps `bcrypt.dll` from being loaded from the program's folder (it is a
  linker flag of the MSVC build; a MinGW build has none, so keep the program in a folder only you can write), that the
  access lists with the OWNER RIGHTS entry hold against a process of the same user, that the console handler
  restores the echo after Ctrl+C, the replacement of the output through a temporary file, and that the
  temporary file is gone when the program is ended while it writes;
- that the program stops with error 10 when the echo of a terminal cannot be switched off: the terminals of the
  tests never refuse it;
- what MSVC and Apple clang make of the code that brings a phrase into its canonical form: Valgrind, which
  sees every branch, runs on Linux only, and on Windows and macOS a timing test is the only check;
- that BTI is enforced on Linux arm64 where the file carries the marker (QEMU enforces it, as an arm64 CPU with BTI
  does; whether the kernel maps the program `PROT_BTI` is not observed). The marker is in the file when every part of
  the program has BTI: in a build over a C library built for BTI, and not in the release binary, whose static C library
  (that of Ubuntu 24.04) has none;
- the data-independent timing mode on Windows on arm64: it is switched on by trying the instruction (Windows reports no
  feature bit) and the runner's CPU, which has it, shows the bit set; a Windows arm64 CPU without the feature has not been
  seen, where the program is meant to skip the mode silently;
- the program on a CPU without AES instructions: every test machine has them. The bitsliced AES-128 code is tested in
  every build, and a build without the code for the instructions (`-DSILLYDES_HW_AES=OFF`) runs the whole suite on it;
  that a normal build takes the bitsliced code and the portable SHA-512 on a CPU without the instructions is seen on
  CPUs that QEMU presents, not on a real one;
- the SHA-512 instructions of x86-64 under Valgrind, which does not know them: that this code has no branch and no
  address that depends on a secret rests on its source, on the disassembly report, in which its only branches count
  rounds and blocks, and on the timing test on a CPU that has the instructions;
- the SHA-512 instructions of x86-64 under Windows: the code is compiled there, and whether it runs depends on the
  CPU of the runner, which the output of the unit tests says.

## Verifying a download

Every release carries `SHA256SUMS`, a CycloneDX SBOM for each binary, and two attestations for each
binary, made by the release workflow in a job of its own from the binary that the build job built and
tested: its build provenance (which workflow and commit made it, on a runner hosted by GitHub) and its
SBOM. `SHA256SUMS` lies in the release next to the binaries: it shows that a download is undamaged, and
whoever can replace a binary there can replace the sums with it. That a binary is the one the workflow
built from the tagged commit is what the attestations show. The book, `sillydes-V-book.pdf`, is in
`SHA256SUMS` as well and has one attestation, its build provenance
(`gh attestation verify sillydes-V-book.pdf --repo avw1ein/sillydes`), from the first release after 5.3.2
on. V is the release whose workflow attested it; a release made without a new book (the repository
variable `CI_BOOK`) carries the book of an earlier release, unchanged, with the attestation of that
release, and its notes say so. The book of 5.3.2 was attached after that release was published and is the
file `doc/SillyDES.pdf` of its tag (`git rev-parse v5.3.2:doc/SillyDES.pdf` and
`git hash-object sillydes-5.3.2-book.pdf` give the same hash).

```sh
sha256sum -c SHA256SUMS
gh attestation verify sillydes-X.Y.Z-linux-x86_64 --repo avw1ein/sillydes
gh attestation verify sillydes-X.Y.Z-linux-x86_64 --repo avw1ein/sillydes --predicate-type https://cyclonedx.org/bom
```

The Windows binaries are not signed with a certificate and the macOS binary is not notarized, so
SmartScreen and Gatekeeper may warn about a downloaded copy; the checks above are what replaces
that. Releases up to 5.2.0 are Linux x86-64 only and have the SBOM attestation only. A release made
while the macOS jobs of the workflows are switched off (the repository variable `CI_MACOS`) has no macOS
binary and says so in its notes; its other binaries, their SBOMs, the book and `SHA256SUMS` are as
above. The release workflow publishes only code whose every build and test passed the build workflow
first ([TESTING.md](TESTING.md) section 7), and it opens the files of every binary with every other
before it publishes them.

## Supply chain

SillyDES links no library other than the C and C++ runtime of the system, and that is linked into every released binary (a static PIE on Linux, the static runtime on Windows; on macOS the system libraries `libSystem` and `libc++` are used, as Apple requires);
every algorithm is implemented in this repository from its published standard. The Unicode tables
are generated from the Unicode Character Database, whose data files are checked against stored
SHA-256 sums (`tools/fetch_ucd.sh`) and whose result is compared with the committed header in CI.
The GitHub actions the workflows use are pinned to commit hashes.
