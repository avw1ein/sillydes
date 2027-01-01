# Getting started {#sec:rd-1}

The introduction said what SillyDES is. This chapter leads from there to a first encrypted file: how to get the program, as a download or built from its source, a first run with the sample key file of the project, the whole command line, and the two file formats that the program reads and writes. The two chapters after it complete the user's part of the book: @sec:rd-7 is about keys, and @ch:using is about the use of the program for files and for e-mail.

SillyDES has no dependencies. It needs only a C++11 compiler and CMake; it uses nothing beyond the C++ standard library and the system headers, which is why GitHub's dependency graph finds no manifest file. It is for 64-bit systems: Linux (x86-64, arm64), macOS (arm64, Intel) and Windows 10 or later (x86-64, arm64).

## Get the program {#sec:rd-1-get-the-program}

**Download.** The releases of SillyDES are at <https://github.com/avw1ein/sillydes/releases>. Those after 5.2.0 carry a binary for each system: `sillydes-X.Y.Z-linux-x86_64`, `-linux-arm64`, `-macos-universal`, `-windows-x86_64.exe` and `-windows-arm64.exe`, with `SHA256SUMS`, an SBOM and an attestation for each; release 5.2.0 itself is a Linux x86-64 binary only. From release 5.3.2 on, a release also carries this book, `sillydes-X.Y.Z-book.pdf`. The Windows binaries are not signed with a certificate and the macOS binary is signed ad hoc and not notarized, so SmartScreen and Gatekeeper may warn about a downloaded copy; @sec:se-verifying-a-download says how to check a download. The Linux binaries are static: they run on any 64-bit Linux, whatever its C library. Or build it yourself, which takes a minute.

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

For a file of 256 KiB or more the program computes the tweaks (@sec:a53-9) on more threads, ahead of the encryption or decryption: up to three in format 5.3.0 and one in format 5.2.0, at least one fewer than the CPUs it may use; on one CPU it runs alone. The files are the same whatever runs.

**Systems and tests.** Every push is built and tested on all of these systems by the build workflow (`.github/workflows/build.yml`), on GitHub's own runners: the unit tests, the end-to-end tests with the real program (a phrase typed into a terminal included), a search of the exited process's memory for secrets, and a check that files of both formats made on every system open on every other. A runner is a server image, not your computer, so what depends on your setup (your terminal, your shell profile, a machine with less than 2 GiB free) is not covered. @ch:testing says what is tested and what is not.

## First run {#sec:rd-1-first-run}

The program is run from a command line. The examples in this part of the book use a Unix shell (Linux, macOS). **On Windows** use PowerShell or `cmd`, and write `sillydes.exe` (or `.\sillydes.exe` in PowerShell) for `./sillydes` and `type` for `cat`:

```bat
sillydes.exe act=dm in=hello.sdes out=hello.txt key=sample.key
type hello.txt
```

A file name with spaces needs quotes, as for any program. @Sec:rd-7-phrase has what PowerShell 5.1 and `cmd` do to a phrase that is piped in.

For a quick e-mail-style demonstration:

```sh
./sillydes act=dm in=hello.sdes out=hello.txt key=sample.key
cat hello.txt
```

`hello.txt`, `hello.sdes` and `sample.key` are ASCII files. `hello.sdes` is a message of format 5.2.0; the program reads that from the message, so the command names no format. On Linux and macOS a run with `sample.key` usually prints `WARNING: other users can read the key file: sample.key`: the file is public and has the mode of any other file of a checkout (@sec:rd-7-key-file).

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

## The command line {#sec:rd-1-the-command-line}

The first run used some of the arguments of the program. This is the whole command line:

```
sillydes act=e|d|em|dm in=infile out=outfile phrase|key=keyfile [aes|des]
         [argon2i|argon2id] [requirelock] [allowweak]
```

Every run needs the first four: what to do (`act=e` encrypts, `act=d` decrypts, `act=em` and `act=dm` do the same in e-mail style, [@sec:rd-5; @sec:rd-6]), the input file, the output file, and `phrase` or `key=` with a key file (@sec:rd-7). The other four are optional words. The arguments may stand in any order, and each may be given once.

| Word | Variable in the environment | Used when | What it does |
|---|---|---|---|
| `aes` | | encrypting | Writes format 5.3.0 (AES-128 layers). This is also what is written without a word. |
| `des` | `SILLYDES_DES=1` | encrypting | Writes format 5.2.0 (DES layers). |
| `argon2i` | `SILLYDES_ARGON2I=1` | encrypting with `phrase` | Derives the keys from the phrase with Argon2i (2 GiB, 6 passes, 4 lanes). This is also what happens without a word (@sec:rd-7-phrase). |
| `argon2id` | `SILLYDES_ARGON2ID=1` | encrypting with `phrase` | Derives the keys with Argon2id (2 GiB, 1 pass, 4 lanes), which is about four times faster (@sec:rd-7-phrase). |
| `requirelock` | `SILLYDES_REQUIRE_LOCK=1` | with `phrase`, both ways | Stops with error 15 if the 2 GiB of the phrase derivation cannot be locked in RAM (@sec:rd-8). |
| `allowweak` | `SILLYDES_ALLOW_WEAK=1` | encrypting with `des` | For research only, never for real data: accepts weak DES keys (@sec:rd-7-key-file). |

- A variable counts when its value is exactly `1`.
- A word goes before a variable: `aes` writes format 5.3.0 when `SILLYDES_DES=1` is set, and `argon2id` gives Argon2id when `SILLYDES_ARGON2I=1` is set. When both `SILLYDES_ARGON2I=1` and `SILLYDES_ARGON2ID=1` are set and no word is given, Argon2i is used.
- For `requirelock` and `allowweak` the word or the variable is enough.
- `aes` together with `des`, or `argon2i` together with `argon2id`, is error 9.
- `phrase` together with `key=` is error 9: the keys come from the phrase or from the key file, and a key file next to a phrase would not be used.
- `argon2i` or `argon2id` when encrypting with `key=` is error 10: there is no phrase. The two variables are ignored with `key=`.
- `allowweak` when encrypting in format 5.3.0, that is without `des` and without `SILLYDES_DES=1`, is error 10: weak keys are a matter of DES. The variable `SILLYDES_ALLOW_WEAK=1` is ignored there.
- Decryption needs none of the words. The file says which format it is and, for a phrase, which Argon2 variant made its keys; `aes`, `des`, `argon2i`, `argon2id` and `allowweak` given when decrypting change nothing.

@Sec:rd-9 lists the error levels.

## The file formats {#sec:rd-1-the-file-formats}

A file format has its own version, which changes less often than the program's. A format is named after the release that introduced it, and later releases keep reading and writing it under that name (the release history in @ch:release-history says for each release what it does with the formats). That is why an e-mail message starts with `*BEGIN SillyDES 5.2.0 message` or `*BEGIN SillyDES 5.3.0 message` whichever release made it. The program reads and writes two formats:

::: whole

| | Format 5.3.0 | Format 5.2.0 |
|---|---|---|
| Cipher | 7 layers of AES-128 on a 512-bit block | 8 layers of DES on a 2048-bit block |
| Written | when nothing asks for the other, and with the word `aes` | with the word `des`, or with `SILLYDES_DES=1` in the environment |
| Read | without a word | without a word |
| A binary file starts with | the bytes `S`, `D`, 5, 48 | the bytes `S`, `D`, 5, 32 |
| An e-mail message starts with | `*BEGIN SillyDES 5.3.0 message` | `*BEGIN SillyDES 5.2.0 message` |
| Read by | release 5.3.0 and later | release 5.2.0 and later; a phrase file made with Argon2i by release 5.2.2 and later |
| Smallest file | 216 bytes | 600 bytes |

:::

Both formats are fully supported, with a key file and with a phrase, in normal style and in e-mail style, and the same key file and the same phrase work for both. Format 5.2.0 is bit for bit what release 5.2.0 introduced. Neither format changes: a change to the bytes of a file or to their meaning is a format with a name of its own. Releases 5.2.0 to 5.2.7 stop with error 13 on a file of format 5.3.0, and with error 8 on an e-mail message of that format.

The two formats turn a typed phrase into keys by the same rules (@sec:rd-7-phrase). These rules are the one thing in which format 5.2.0 differs from 5.1.0. They make a phrase give the same keys on every system, so that a file made on Linux opens on macOS and Windows and the other way round, and they are meant to stay as they are.

Files in formats older than 5.2.0 cannot be read, and releases before 5.2.0 read neither format. To keep a file of format 5.1.0, decrypt it with release 5.1.1 and encrypt it again; key files stay valid. Files made by the program under its former name, Odette, up to and including Odette 5.1.0, cannot be read either.
