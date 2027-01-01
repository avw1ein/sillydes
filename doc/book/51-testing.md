# Tests, verification and CI {#ch:testing}

The parts before this one say what the program promises (@part:program and @ch:threat-model), give the cryptographic reasoning ([@ch:attacker; @ch:argument] for what holds for both formats, @ch:aes-core for format 5.3.0 with its AES-128 layers and @ch:des-core for format 5.2.0 with its DES layers), and describe the layout of the code (@part:implementation). This part has one chapter, and it says what is tested, how, why each test is built the way it is, and what the tests cannot show.

The program reads and writes both formats, and the tests run both: what is said below of a test holds for both formats unless one is named. Everything is built and tested on the local machine first: Linux on x86-64 natively, Linux on arm64 and on s390x (big endian) as cross builds under QEMU user mode, and the Windows code compiled and linked with MinGW-w64; `tools/check_local.sh` runs all of it at once. Then the GitHub workflows run it on Linux, macOS and Windows runners of both architectures (@sec:te-7); Windows and macOS code runs only there, and the macOS code is compiled there too, since the local machine has no macOS SDK.

The chapter begins with what runs, the tests, the local check list and the jobs of the continuous integration (@sec:te-1), and with the rules for writing a test (@sec:te-2). Four sections follow on particular tests: the memory residue scan (@sec:te-3), the tests with a terminal and with the Windows shells (@sec:te-4), the verification of constant time (@sec:te-5) and the interchange of files between the systems (@sec:te-6). @Sec:te-7 is about the results that GitHub's runners give, how to read them, and who starts and watches a run: a person, or for an AI assistant the runner monitor. @Sec:te-8 lists what the tests cannot show.

Everything here was learned the hard way; the rules for writing a test (@sec:te-2) and the findings that shaped the program (in @sec:te-3) are the
part to read before changing a test, a platform file or a workflow.

## What runs {#sec:te-1}

The tests are built and run with these commands:

```sh
tools/check_local.sh                                                            # every build of the local check list, at once
cmake --preset ci && cmake --build --preset ci && ctest --preset ci             # Linux x86-64
cmake --preset arm64 && cmake --build --preset arm64 && ctest --preset arm64    # Linux arm64: cross build, tests under QEMU
cmake --preset s390x && cmake --build --preset s390x && ctest --preset s390x    # big endian: after ci, tests under QEMU
cmake --preset mingw-x86_64 && cmake --build --preset mingw-x86_64              # Windows x86-64: compiled and linked only
cmake --preset universal && cmake --build --preset universal && ctest --preset universal   # on a Mac: arm64 and x86-64 in one file
cmake -S . -B build -DSILLYDES_WERROR=ON && cmake --build build --config Release \
  && ctest --test-dir build -C Release --output-on-failure                  # Windows
```

The presets build with Ninja on every thread of the machine. The arm64 preset needs the cross compiler and
QEMU user mode (Debian and Ubuntu: `g++-aarch64-linux-gnu`, `qemu-user` and `qemu-user-binfmt`); its test
preset sets `QEMU_LD_PREFIX=/usr/aarch64-linux-gnu`. On an arm64 Linux machine the preset `ci` builds and
tests natively, with everything that x86-64 has. The s390x preset needs `g++-s390x-linux-gnu` and the same
QEMU, and the `ci` build, whose program it exchanges files with (`SILLYDES_INTEROP_PEER`). The MinGW preset
needs `g++-mingw-w64-x86-64`; nothing of it runs here (there is no Wine in the check), so the Windows tests
run on the runners only. The tests of `ci` need 2 GiB of free memory and take about two minutes (125 s on an
Intel Core Ultra 7 265 under Linux, nearly all of it `e2e`, which runs the 2 GiB key derivation of a phrase
more than twenty times); `ctest --parallel 4` runs the tests of a build side by side. `-V` (the presets do
it) puts every `ok:`, `info:` and `skipped:` line in the log.

Each test is given with its source and with what it proves.

- **`primitives`**, in `test/test_primitives.cpp`. Known answers of every algorithm (RFC 7693, FIPS 180-4, RFC 4231, RFC 9106 and the reference implementation's vectors, FIPS 46, FIPS 197 with SP 800-38A, and CRC-32); every S-box circuit on all its inputs (DES against the FIPS 46 tables, AES and its inverse against the S-box computed from its definition); the portable AES code against the AES instructions of the CPU on random keys and blocks, and the portable SHA-512 against the SHA-512 instructions on 10,000 random states with 1 to 8 random blocks, where the build and the CPU have them (with `SILLYDES_EXPECT_SHA512=1` it fails when the program does not use the latter); SHA-512 of the messages of 0 to 256 bytes, so that the padding is checked at every fill of the last block, against Python's `hashlib`; in both formats CBC with the tweaks computed ahead by 0 to 7 threads against a plain CBC, and the number of threads for a file; the properties of the cipher of each format (equal blocks, every key, salt and tweak, diffusion both ways, identical layer keys). For format 5.3.0: known answers of the keys, one core block, the tweak, three blocks in CBC and the quarter shuffle, which come from an independent implementation (@sec:te-2); the quarter shuffle against its definition; `pad64`; the container with a key file and with a phrase; that a changed bit of the key file or of the salt changes every derived key; what the destructors of `Aes128`, `SillyAesCipher` and `KeyMaterial530` leave. For both formats together: the table of the formats and the magics, `seal` writing the format it is told and `unseal` reading it from the magic, error 13 with nothing decrypted for a crossed, damaged or cut container, for KDF bytes out of range and for KDF bytes that encryption does not write (a table of 1 MiB), and the e-mail text of both. Then the KDF bounds and the two sets of KDF bytes that a file may carry, errors as exceptions, the key file parser, buffer growth, memory locking, `scrub_stack`, `decode_text` and the phrase canonical form (also the hash of the Unicode tables), the normaliser of the program against the plain one of the tests (`test/text_reference.cpp`), every Hangul syllable, the sort of the normaliser and the bounds of its layout, the UTF-8 of UTF-16 code units, the longest phrase and the longest line, `available_memory`, and, last, `harden_process` read back from the operating system.
- **`e2e`**, in `test/test_e2e.cpp`. The real binary, on every system the same way: golden files of both formats (`test/format-5.2.0/` with `hello.sdes`, and `test/format-5.3.0/`), round trips in both formats with sizes around the block of each and of 300000 bytes and 1 MiB and 17 bytes, whose tweaks threads compute ahead, phrase mode, the words and variables that choose the phrase KDF and the format (what is written when nothing asks, what goes before what, which combinations are an error, the usage text), weak DES keys, `phrase` together with `key=`, a file whose KDF bytes are not those that encryption writes, and for each format wrong keys, a wrong phrase, tampering, repeated blocks and files of another version; key files and e-mail text in other encodings, phrases piped and typed another way, refused phrases, bytes that are not translated, file names outside ASCII, the same file under other spellings, the warning about a key file that other users can read (modes 0644 and 0640 in both formats, and none for 0600; skipped on Windows, which has no file modes), the output through a temporary file (links, a failed run, a run that a signal ends while it writes, and one that is killed at the moment it starts to write) and into a FIFO (the user's own, and one of another user), a phrase typed into a terminal, PowerShell and `cmd` (Windows), the ASCII-and-LF rule for the sources, and the memory residue scan.
- **`hardening`**, in `cmake/check_hardening.cmake`. The finished binary carries its build hardening: ELF (PIE, non-executable stack, RELRO, BIND_NOW, stack protector, IBT and SHSTK, or `bti` and `paciasp` in the code with the BTI marker exactly when a probe program of the same toolchain gets it), PE (ASLR, high-entropy ASLR, DEP, control flow guard with MSVC), Mach-O (every slice PIE with stack protector, valid signature with the hardened runtime flag and without `get-task-allow`, the architectures asked for).
- **`ct_valgrind`, `ct_valgrind_detects_a_leak`**, in `test/ct_valgrind.cpp`. Linux, needs `valgrind`: with secrets marked uninitialised, no branch and no memory address depends on them in DES, AES-128 (key schedule and layer, both directions), SHA-512 (the portable code, and the instructions where Valgrind presents them), HMAC, BLAKE2b, the MAC compare, `hex_digit`, `has_weak_key`, and in both formats key derivation from a key file and from a phrase through Argon2i, the cipher in CBC mode, also with two threads that compute the tweaks ahead, padding, what `unseal` does, and `seal`; nor on the phrase in its canonical form (`phrase_scan`: the UTF-8 check, the normalisation, the count of its characters) and in the UTF-8 of a line of a Windows console (`utf16_to_utf8`); a deliberate leak must be caught (@sec:te-5).
- **`ct_branches`**, in `tools/ct_branches.sh`. Linux: the conditional branches per function of the binary, as a report (DES, `Aes128` and the code for the AES instructions, the hashes and the code for the SHA-512 instructions, the cipher classes of both formats with their ring of tweaks, `quarter_shuffle`, the padding, the key derivation, the phrase normaliser); `hex_digit` must have none, no function of the phrase normaliser may hold a division instruction, and the SHA-512 instructions may stand in the code made for them only.
- **`ct_timing`**, in `test/ct_timing.cpp`. Option `-DSILLYDES_TIMING_TESTS=ON`: a dudect-style Welch t-test of the same primitives (AES-128 and the compression of SHA-512 with the portable code and with the instructions of the CPU), of one core block and the key derivation of format 5.3.0, of the canonical form of a phrase (a line of ASCII against one of other scripts and against the one that grows the most) and the UTF-8 of a console line, and of `unseal` with a wrong tag in both formats; a deliberate early-exit compare must be detected.
- **`unicode_check`**, in `test/unicode_conformance.cpp`. Option `-DSILLYDES_REGENERATE_UNICODE=<dir>` after `tools/fetch_ucd.sh <dir>`: the committed tables are what the generator makes of the data files, and the complete `NormalizationTest.txt` passes through the program's own normaliser, with every result equal to that of the plain normaliser of the tests, for the file, for every code point and for 20000 random strings and 20000 random lines (about three minutes on a desktop PC, seven to nine on a runner).
- **`fuzz_parsers`, `fuzz_parsers_detects_a_fault`**, in `test/fuzz_parsers.cpp`. Option `-DSILLYDES_FUZZ=ON`, Clang on Linux: libFuzzer with AddressSanitizer and UndefinedBehaviorSanitizer runs for 60 seconds over the code that reads what others made: `low2high`, `unseal` and `canonical_phrase` on random bytes, and in each format the round trips through `high2low` and `low2high` and through `seal` and `unseal`, which must give the data back (and the e-mail text its format). It starts from `hello.sdes`, the files of `test/format-5.2.0/` and `test/format-5.3.0/`, a phrase and a short text for each round trip and format, and keeps the inputs that reach new code in the build directory for the next run. The control, the same with a read one byte past the data, must be found.
- **`analysis_check`**, in `tools/core_structure.cpp`, `tools/core_model.cpp`, `tools/core_scale.cpp`, `tools/aes_structure.cpp`. Option `-DSILLYDES_ANALYSIS_TOOLS=ON` (target `check_analysis`): the measurements on the bare cores of both formats. They test the analysis, not the program. Format 5.2.0, behind [@sec:a52-6-2; @sec:a52-12-4]: `core_structure` follows two texts through the real DES layers and must see the two halves of a word on separate branches up to the input of layer 6, with a pair that must not show it as control; it must also see that two texts which agree in the words p and p ^ 2 at the input of layer 6 agree in exactly those two ciphertext words; and its walk must equal `encrypt_block`. `core_model` enumerates a whole structure in a model with 16-bit words and must find the predicted rates of equal words and of pairs of texts that agree in two ciphertext words, with random texts as control; it tries every guess of a small keyed first layer, and repeats the guesses with a part of the layer cipher's table known and more texts. `core_scale` counts the pairs that agree in two ciphertext words with 24-bit and 32-bit words and must find the same law. Format 5.3.0, behind @sec:a53-6-2: `aes_structure` follows texts through the seven layers with the project's `Aes128`, its own copy of the quarter shuffle and its own whitening, on 400 random instances for each fact. A pair made with the key of layer 0 and one word of the first whitening block, whose outputs of layer 0 differ in one piece, must differ at the input of layers 0 to 6 in 1 1 4 4 4 4 4 words and 4 1 4 16 16 16 16 pieces; two texts whose outputs of layer 5 agree in piece p of word v ^ p for every p, and nowhere else, must agree in the ciphertext word v only; two words of a layer with equal AES inputs must have equal outputs. Each has a control that must not show it, the walk must equal `encrypt_block`, and `decrypt_block` must give the plaintext back. About twenty seconds and about 300 MB of memory, nearly all for the tools of format 5.2.0 (`aes_structure` takes a tenth of a second); the figures are the same on every system.
- **`check_design` (a target, not a test)**, in `tools/mix_chain.cpp`, `tools/mix_shared.cpp`, `tools/mix_integral.cpp`, `tools/mix_linear.cpp`, `tools/mix_keys.cpp`, `tools/mix_model.cpp`, with `tools/mix_study.h`. Option `-DSILLYDES_ANALYSIS_TOOLS=ON`, then `cmake --build <dir> --target check_design`: the design study for format 5.3.0, run in the order of the list. It compares three keyless mixings between the layers (the nibble swap of format 5.2.0 on words, the quarter shuffle, an XOR of words) on a block of four words for 2 to 10 layers, with every layer cipher call modelled as a random permutation; no AES and no code of the program is used. `mix_chain` derives the exact chain for two texts and from it the data to tell the core from a random permutation, key recovery through the first and the last layer and the linear approximations with equal masks, and prints the bounds of the cascade theory; `mix_shared` has the exact chain for the XOR word mix with one permutation for a layer; `mix_integral` runs integral structures; `mix_linear` and `mix_keys` count the linear approximations and the key recovery in scaled models; `mix_model` counts the rates of the chain with words of 4, 8 and 12 bits. Each one fails when a result is not the figure written down in its `main` or leaves its range. About three and a half minutes, most of it `mix_model`, `mix_integral` and `mix_linear`. Not part of `check_analysis`, and neither of the two runs in CI.
- **`check_ladder` (a target, not a test)**, in `tools/ladder_values.cpp`, `tools/ladder_tables.cpp`. Option `-DSILLYDES_ANALYSIS_TOOLS=ON`, then `cmake --build <dir> --target check_ladder`: the figures of the first attempt at a formal proof for format 5.3.0 in @sec:a53-5-9, which says what each program computes and checks. Each one fails when a figure is not the one written down in its `main` or leaves its range. About three quarters of a minute. Not part of `check_analysis`, and it does not run in CI.
- **`bound_figures.py`, `toy_format.py` (scripts, not tests)**, in `tools/bound_figures.py`, `tools/toy_format.py`. Python 3 and nothing else, by hand: `python3 tools/bound_figures.py` (about 3 seconds) and `python3 tools/toy_format.py` (about 20 seconds). The first computes the figures of the bounds for format 5.3.0 in [@sec:a53-5-9; @sec:a53-5-10; @sec:a53-5-11; @sec:a53-10-4] with exact arithmetic, the second runs the worlds of the derivations of [@sec:a53-5-10; @sec:a53-5-11] at toy sizes; @sec:a53-5-11 says what each script checks. Each one ends with exit code 1 when a check fails. They test the analysis, not the program, and do not run in CI.
- **interop**, in `test_e2e --interop-make/--interop-check`. Files of both formats made by every system's build open on every other: locally x86-64 and arm64, and s390x and x86-64 (the test `interop` of the preset `s390x`, `cmake/interop_test.cmake`); on the runners Linux, macOS and Windows on both architectures, and s390x (@sec:te-6).

The local check list. Each line is one build in a directory of its own under `build/`; all of them must
pass before a commit that touches the code, the build or the tests, and before a release. A skipped part
must be one that the list of expected skips below names for that build.

`tools/check_local.sh` runs the whole list at once, as one pipeline per build
(configure, build, test), and prints one line per build with its result, its time and its log
(`build/check/<build>.log`); its exit code is 0 only if every build passed. The compile jobs are shared out
over the threads of the machine (`--jobs`). A run of `e2e`, of the QEMU builds and of the interop derives keys
from phrases, 2 GiB of Argon2 each, so such a test run waits for a memory token: there are as many as the
free memory holds at 2.5 GiB each (`--mem-gib`). The build `tsan` takes four, because ThreadSanitizer keeps a
shadow of the memory that the program uses. The timing test runs last and alone. `--only ci,arm64`
runs some builds, `--list` names them, `--no-timing` leaves the timing test out. Measured on the local
machine (an Intel Core Ultra 7 265, 20 threads, 22 GiB free, program 5.4.0): the 27 builds in 749 s, whose own times
add up to 6789 s; the `arm64` build under QEMU (729 s, its `e2e` the longest test) sets the time, and the timing test
adds 20 s at the end. A build
directory that an older CMake run made with another generator is deleted once (`rm -rf build/<dir>`): the
presets use Ninja.

- **`ci`, g++**: `cmake --preset ci && cmake --build --preset ci && ctest --preset ci`, and the target `sbom`. The whole suite, warnings are errors.
- **`clang`, clang++**: `cmake --preset ci -B build/clang -DCMAKE_CXX_COMPILER=clang++ && cmake --build build/clang && ctest --test-dir build/clang --output-on-failure -V`. The other compiler.
- **`portable`**: `cmake --preset ci -B build/portable -DSILLYDES_HW_AES=OFF -DSILLYDES_SHA512=OFF`, build, `ctest`. The build without the code for the AES and the SHA-512 instructions: the bitsliced AES and the portable SHA-512 run the whole suite, end to end and under the residue scan.
- **`static`**: `cmake --preset ci -B build/static -DSILLYDES_STATIC=ON`, build, `ctest`. The program as it is released, a static PIE; the preloaded scan is left out.
- **`static-g++-14`**: `cmake --preset ci -B build/static-g++-14 -DCMAKE_CXX_COMPILER=g++-14 -DSILLYDES_STATIC=ON`, build, `ctest`. The same with the compiler of the Linux release (Debian and Ubuntu: `g++-14`).
- **`arm64`**: `cmake --preset arm64 && cmake --build --preset arm64 && ctest --preset arm64`, and the target `sbom`. The arm64 build under QEMU user mode, with `ct_branches` reading the arm64 code with the objdump of the target.
- **`arm64-static`**: `cmake --preset arm64 -B build/arm64-static -DSILLYDES_STATIC=ON`, build, `QEMU_LD_PREFIX=/usr/aarch64-linux-gnu ctest`. The arm64 release binary.
- **`s390x`**: `cmake --preset s390x && cmake --build --preset s390x && ctest --preset s390x` (after `ci`). Big endian: `primitives`, and the files of both formats made by this build and by `ci` opened by both (the test `interop`).
- **`mingw-x86_64`**: `cmake --preset mingw-x86_64 && cmake --build --preset mingw-x86_64`, and the hardening check of `sillydes.exe`. The Windows code compiled and linked with warnings as errors; nothing runs.
- **`sanitize`**: `cmake --preset ci -B build/sanitize -DSILLYDES_SANITIZE=ON`, build, `ctest`. AddressSanitizer and UndefinedBehaviorSanitizer over the whole `e2e`, without the residue scan and the address-space limit; Valgrind does not run a sanitized binary, so `ct_valgrind` is not built.
- **`tsan`**: `cmake --preset ci -B build/tsan -DSILLYDES_TSAN=ON`, build, `ctest`. ThreadSanitizer over the threads that compute tweaks ahead: the unit tests (0 to 7 threads) and the program in the whole `e2e`, without the residue scan and the address-space limit; `ct_valgrind` is not built.
- **`fuzz`, clang++**: `cmake --preset ci -B build/fuzz -DCMAKE_CXX_COMPILER=clang++ -DSILLYDES_FUZZ=ON -DSILLYDES_BUILD_TESTS=OFF`, build, `ctest -R fuzz_parsers`. `fuzz_parsers` and its control, a minute each; no workflow runs it.
- **`debug`**: `cmake --preset debug && cmake --build --preset debug && ctest --preset debug`. The Debug build: no optimisation, warnings are errors, no `_FORTIFY_SOURCE`.
- **`ct-*` (nine)**: `for cxx in g++ g++-14 clang++; do for o in 0 2 3; do d=build/ct-$cxx-O$o; cmake --preset ci -B $d -DCMAKE_CXX_COMPILER=$cxx -DSILLYDES_OPT_LEVEL=$o && cmake --build $d && ctest --test-dir $d -L constant-time --output-on-failure -V; done; done`. `ct_valgrind` and `ct_branches` with the three compilers at `-O0`, `-O2` and `-O3` (@sec:te-5).
- **`unicode`**: `tools/fetch_ucd.sh build/ucd && cmake --preset ci -B build/unicode -DSILLYDES_REGENERATE_UNICODE=$PWD/build/ucd`, build, `ctest -R unicode_check`. `check_unicode`: needs the network once, for the files of unicode.org.
- **`analysis`**: `cmake --preset ci -B build/analysis -DSILLYDES_ANALYSIS_TOOLS=ON`, build, `ctest -R analysis_check`. The measurements behind the analysis of both cores.
- **`interop`**: the builds `ci` and `arm64` make their files in `build/interop`, and each opens all of them. Section 6, x86-64 and arm64.
- **`old-cpu`**: the programs of `ci` and `arm64` on CPUs that QEMU presents without the SHA-512 instructions: Nehalem (which has no AES instructions either), Haswell and Cortex-A72. Each says that it uses the portable SHA-512, passes `primitives` and opens `hello.sdes`.
- **`timing`**: `cmake --preset ci -B build/timing -DSILLYDES_TIMING_TESTS=ON -DSILLYDES_TIMING_SCALE=10`, build, `ctest -R ct_timing`. `ct_timing` at scale 10, last and alone, on an otherwise idle machine.

Not in the list, by hand when the change touches them: the target `regenerate_sbox`
(`-DSILLYDES_REGENERATE_SBOX=ON`) must change nothing, `check_design` (above) when the design study
changes, `check_ladder` (above) when @sec:a53-5-9 changes, and the two scripts
`bound_figures.py` and `toy_format.py` (above) when [@sec:a53-5-9; @sec:a53-5-10; @sec:a53-5-11; @sec:a53-10-4] change.

The expected skips. A `skipped:` line that is not in this list is a fault of the machine or of the test,
and is looked into before a commit:

- **`ci`, `clang`, `debug`, `static`, `static-g++-14`, native**: the same file in another case, on a case-sensitive file system (the default on Linux), and a FIFO of another user when the account cannot give a file away; otherwise none, unless the lock limit is below 1 MiB (memory locking tests), the kernel has no `memfd_secret` or refuses it (`secret_map`), the CPU has no AES instructions, or the build or the CPU has no SHA-512 instructions (the comparison of the two codes of SHA-512). `static` leaves out the preloaded scan (the scan binary scans).
- **`portable`**: those of `ci`, and the comparisons of the two AES implementations and of the two codes of SHA-512.
- **`sanitize`**: those of `ci`, the residue scan, error 7 with too little memory, the stack scrub test and the locking tests; `ct_valgrind` is not built.
- **`tsan`**: those of `sanitize`.
- **`fuzz`**: only `fuzz_parsers` and `fuzz_parsers_detects_a_fault` are built and run.
- **`arm64`, `arm64-static` under QEMU**: those of `ci`, and error 7 with too little memory, `secret_map` and a kill while the output is written (QEMU has no seccomp filter); the preloaded scan, `ct_valgrind` and `ct_timing` are left out.
- **`s390x` under QEMU**: `secret_map`, the comparisons of the two AES implementations and of the two codes of SHA-512 (the build has the portable code only); only `primitives` and `interop` run.
- **`mingw-x86_64`**: nothing runs: the Windows code is compiled and linked, and its hardening is read.

CI (`.github/workflows/build.yml`, `.github/workflows/constant-time.yml`,
`.github/workflows/unicode.yml`, `.github/workflows/release.yml`) runs the same
builds on the runners, and `.github/workflows/book.yml` checks that this book is in step with the
documents and builds it. `build` starts on a push of a branch that changes more than documents, and by hand
(`gh workflow run build.yml`); its first job, `gate`, skips the others for code that passed before, and
its last, `record`, records the code that passed (@sec:te-7). A macOS job runs only with macOS
(`CI_MACOS`, @sec:te-7):

| Job | Where | Notes |
|---|---|---|
| `cmake` | ubuntu-24.04, g++-14 and clang++ | the SBOM target, the SBOM artifact, interop files |
| `linux-arm64` | ubuntu-24.04-arm | the whole suite natively, residue scan included |
| `portable-aes` | ubuntu-24.04 | `-DSILLYDES_HW_AES=OFF -DSILLYDES_SHA512=OFF`: the build without the code for the AES and the SHA-512 instructions of the CPU. Every runner has AES instructions, so this job is where the portable bitsliced AES runs the whole suite on a runner, end to end and under the residue scan |
| `linux-static` | ubuntu-24.04, ubuntu-24.04-arm | `-DSILLYDES_STATIC=ON` with `g++-14`, on the images of the release: the program as it is released, a static PIE; the whole suite on it, except the preloaded scan (it needs the dynamic loader; the scan binary does the same search). The test programs stay dynamic |
| `sanitize` | ubuntu-24.04 | AddressSanitizer and UndefinedBehaviorSanitizer over the whole `e2e`, without the preload scan and the address-space limit (on macOS: `sanitize-macos` of `constant-time`) |
| `tsan` | ubuntu-24.04 | ThreadSanitizer over the unit tests and the whole `e2e`, as the local build `tsan`; it sets `vm.mmap_rnd_bits` to 28, which ThreadSanitizer needs there |
| `big-endian` | ubuntu-24.04 | the preset `s390x`, run under QEMU user mode: the unit tests, and files made there and on x86-64 open on the other |
| `macos` | macos-26 (arm64), macos-15-intel; the preset `universal` | the universal binary of the release runs its own slice on each runner, so both slices are tested natively |
| `windows-msvc` | windows-2025-vs2026, windows-11-arm | `/W4 /WX`, static runtime |
| `windows-mingw` | windows-2025-vs2026, MSYS2 UCRT64 | static; MINGW64 is deprecated by MSYS2 |
| `interop` | all seven builds (five without macOS) | @sec:te-6, files of both formats |
| `constant-time` (workflow) | on a push of a branch that changes its code (@sec:te-5 has the paths), by hand (no schedule at present) | 22 jobs: the gate, `valgrind` on x86-64 and arm64, g++-14 and clang++, `-O0`, `-O2`, `-O3`, and once on ubuntu-26.04-arm, whose Valgrind knows the SHA-512 instructions of arm64; `timing` on Linux x86-64 and arm64, macOS arm64 and Intel, and Windows x64 and arm64 at scale 10; `sanitize-macos` on macos-26; the record (19 without macOS) |
| `unicode` (workflow) | on a push of a branch that changes the tables and what they depend on | downloads the data from unicode.org, checks it against stored SHA-256 sums; a separate workflow so that an outage of unicode.org cannot turn `build` red |
| `book` (workflow) | ubuntu-24.04; on a push of a branch that changes a document, `doc/`, `src/version.h` or the licences, by hand | the check that this book is in step with the documents and its build, the PDF as the artifact `book`; nothing when `CI_BOOK` is `false` (@sec:te-7) |
| `release` (workflow) | on a version tag; by hand it is a dry run | five targets (four without macOS), each with the whole suite, and the interop between them; only for code that `build` passed; this book, new or that of an earlier release (`CI_BOOK`); see the release procedure in @sec:maint-release and, for AI assistants, the make-release skill (`.github/skills/make-release/SKILL.md`) |

## Rules for writing a test {#sec:te-2}

These come from defects that cost a runner cycle each.

- **A skip is never silent.** A part that cannot run prints `skipped: <why>`; CI runs with `-V` so the
  line is in the log. A test must also fail loudly when its precondition is missing, not pass.
- **Every detector has a control.** A scanner or a harness is shown something it must find before its
  silence is believed: the residue scanner finds a mark that is there (a shell that holds it, a plain
  copy on the heap, one in the dead stack), `ct_valgrind` must catch a deliberate leak, `ct_timing` an
  early-exit compare, the fuzzer a read past the end of its input, the terminal harness must get the usage
  text back, the table hash must fail on a changed composition pair.
- **Test sources are ASCII.** Non-ASCII text is built from code points (`utf8({...})`, `B({...})`), and a
  test checks that `src`, `tools`, `test`, `cmake` and the build files are ASCII with LF line endings,
  so that every compiler and every checkout sees the same bytes (labels in them are hashed into keys).
- **Bytes come from C++, not from CMake.** `file(WRITE)` is text mode on Windows (`\n` becomes CR LF),
  so byte-exact inputs (a phrase with a BOM and CR LF, CR, LF, 0x1A and NUL in data) are written by
  `test_e2e.cpp` or are committed fixtures. `.gitattributes` keeps fixtures and `*.sdes` untouched.
- **Take expected values from an independent source** (Python's `unicodedata`, a separate armor
  implementation, the RFCs), never from the code under test. The known answers of format 5.3.0 (keys,
  core block, tweak, CBC, quarter shuffle) were computed by an implementation of the format as it is
  written down that shares no code with the program: Python's `hmac` and `hashlib` and the AES of its
  `cryptography` library. The tests of the quarter shuffle and the tool `aes_structure` use their own
  copy of the shuffle, written from the definition. The canonical form of a phrase has two sources:
  the conformance file of Unicode and Python's `unicodedata` for the cases with a stored answer, and
  for every other input the plain normaliser in `test/text_reference.cpp`, which
  computes the canonical form with binary searches, an insertion sort and branches, shares no code
  with `src/text.cpp` and is itself run against the conformance file. A convenient "fix" such as stripping a
  trailing CR is a format change: settle everything that touches the bytes of a phrase before a release.
- **A known answer of a format pins the format.** The stored answers of both formats and the files in
  `test/format-5.2.0/` and `test/format-5.3.0/` are never updated to make a test pass: a failure there
  means that a format has changed (@sec:st-10).
- **Both formats, or say which.** A test of the container, the cipher, the residue or the interchange
  runs in format 5.2.0 and in format 5.3.0 (`block_tests` takes the shape of a format: its word, its name,
  header, block and the word of its layer cipher). A test that needs one format asks for it with `des` or
  `aes` and does not rely on what is written when nothing asks; a test of what is written when nothing
  asks says so.
- **A phrase test that is not about the KDF asks for `argon2id`.** Argon2i, which a phrase goes through
  when nothing asks, takes about four times as long, and every run is 2 GiB.
- **Tamper by XOR**, so that the byte always changes; a test that writes a constant sometimes writes
  what is already there.
- **Timing tests read one shared buffer.** Both classes must see the same memory layout: two arrays
  differ in alignment and aliasing, and that alone gave |t| = 16 (Windows, `ct_equal`) and |t| = 17
  (arm64, `unseal`). Prepare the class's input untimed, in one buffer, and time only the call.
- **Do not hard-code what the compiler decides.** The `scrub_stack` test depends on the frame layout:
  it allows 16 bytes on POSIX (the alignment padding of the live frame) and 80 on Windows (the 32 bytes
  of home space of the callees live in that frame). Any change to `scrub_stack` or the frames above it
  must be followed by that test, and by the residue test several times (@sec:te-3).
- **Pin every downloaded input by hash**, and keep unversioned inputs (the Unicode licence text, whose
  URL changes with the year) in the repository. `writefile` makes fixtures with mode 0600: set 0644
  before committing them.
- **Sanitizers turn `mlock` into a no-op and reserve address space**, so the locking tests, the stack
  layout test, the address-space limit and the preload scan are skipped under them. They also report
  a `memcmp` of zero bytes through a null pointer, which an empty buffer hands over: test the length first.
- **What a destructor leaves is tested on two objects.** Two objects made with different keys are built
  in static room with placement `new`, must differ, and must be the same bytes after their destructors
  have run. A destructor wipes with `wipe()`: the compiler drops a plain store to an object whose life
  ends there, and this test is what shows it (the mask of the length byte in `KeyMaterial` and in `KeyMaterial530`).
- **Derived secrets are shown to be the right ones before a scan may find none.** What the program
  derives for one file depends on the salt of that file, so a mark for the residue scan is derived by the
  test from the container, with the code of the program, and must open the container (its tag, its first
  block) before the scan runs (@sec:te-3).
- **A container with a small table is for the code of the program, not for the program.** The program
  opens a file only when its KDF bytes are one of the two sets that encryption writes, both with 2 GiB.
  A test that seals with a table of 1 MiB opens the container in its own process with
  `KeyInput::any_kdf`, and a test that runs the program on a phrase file lets the program make the file.
- **A FIFO in a test has its reader first.** Opening a FIFO for writing waits for a reader, so the test
  opens the reading end without blocking before it runs the program (`make_fifo`), and reads what
  arrived afterwards. The owner of a file can be changed only by root: `give_to_other_user` tries it
  directly and then through `sudo -n`, and the test says so when neither works.
- **Give a new experiment a timeout and diagnostics on stderr.** A hung test holds a runner until the job
  timeout, and ctest loses what the test had on stdout when it kills it: use `ctest --timeout 240` while
  the experiment is new, and `fprintf(stderr, ...)`. Remove both when it works.
- **Compiler-specific flags must not leak.** Apple clang reports Linux-only flags as unused arguments,
  which `-Werror` makes errors; MSVC `/W4` finds conversions gcc and clang do not
  (`/wd4456` is set for the test targets only, where blocks reuse names on purpose);
  `PT_ATTACH` is deprecated (`-Werror`) and `strtol` is 32-bit on Windows. See @sec:st-11.
- **A CMake custom command that carries a list needs `VERBATIM`**, or the shell cuts it at the semicolons.

## The memory residue scan {#sec:te-3}

Question: after the program has ended, does a key, the phrase or the plaintext survive anywhere in its
memory? `test/residue_core.cpp` searches every writable region of the process at the
moment it exits: `/proc/self/maps` on Linux, `VirtualQuery` on Windows (committed private memory, not
mapped files or guard pages), `mach_vm_region` on macOS. The marks (key text, key bytes, the longest
phrase and the forms that the normalisation holds it in, the plaintext, and for format 5.3.0
the keys that are derived for one container) are XOR-masked in the
environment and parsed at start-up in a static initialiser, so the scan does not disturb the dead stack.
It is run after encryption, after decryption and after a failed authentication.

What is looked for, and in which format (`residue_with` in `test/test_e2e.cpp`; a run of the
scanner takes at most 16 marks):

| Marks | Runs | Format |
|---|---|---|
| The first key of the key file in use, as text and as bytes; the plaintext | encryption, decryption, decryption with another key file (error 13) | both |
| What format 5.3.0 derives for one container (below), round keys included; 16 bytes of the key file; the plaintext | decryption with the key file; decryption of the same container with its tag changed (error 13: the keys are derived before the tag is looked at) | 5.3.0 |
| The same without the round keys; the first and the last 16 of the 64 bytes K that Argon2 makes of the phrase; the start of the phrase; the plaintext | decryption with a phrase | 5.3.0 |
| 16 bytes from the start, from the ASCII half and from the other half of a random phrase of 1000 characters, half of them of four bytes; the plaintext | encryption, decryption, decryption with a wrong phrase | 5.2.0 |
| Four ASCII characters of that phrase as the normalisation holds them: in the slots of their bytes and as cells of bytes | the same three runs | 5.2.0 |
| Two of them as cells of the first sort and of the composition; two characters of four bytes in their slots | the same three runs | 5.2.0 |
| The Japanese part of the non-ASCII phrase as UTF-8 and its first two characters in the slots of their first bytes; the plaintext | encryption with the phrase typed another way, decryption | 5.3.0 |
| For a file of 1 MiB, whose tweaks threads compute ahead: the first key of the key file and the plaintext; for decryption also the first and the last 32 bytes of the tweaks of blocks 0 and 1, of a block in the middle and of the last block | encryption and decryption with the key file | both |

A key file or a phrase is known before the program runs. What format 5.3.0 makes of it for one file is
not, because the salt is in every key. Those marks are therefore made for decryption. The test reads the
salt from the container and derives, with the code of the program (`derive_keys_530`, `Hmac512`, `Aes128`):
the AES keys of the first and the last layer, the mask key and the HMAC state keyed with it, the MAC key,
the whitening blocks before the first layer and after the last, the tweak of block 0, and pieces of the
round keys of the first layer cut from an `Aes128` object, in the form of the portable code and, where the
build and the CPU have the AES instructions, in their form too.

Before the scan may find none of them the
test shows that they are the keys of that container: its tag must be the HMAC under the MAC key, and its
first block must open to the plaintext with the AES keys, the whitening and the tweak, layer by layer.

The container of the phrase case is made by the program, with `argon2id`. The test derives the 64 bytes
that Argon2 makes of the phrase and the salt once, with the 2 GiB that the program takes, and from them
the keys as from the 64 bytes of a key file.

Two ways in, sharing the same core:

- the **scan binary** `sillydes_scan` (every system): the program's sources built with
  `SILLYDES_RESIDUE_SCAN`, whose `exit_process` calls `residue_scan_at_exit()` first, so the search runs
  exactly where the program would end, after `scrub_stack`. That `#ifdef` is the only test hook in the
  program, one per platform file, and it is absent from the real binary;
- the **preloaded library** `residue_scan.so` (Linux): `LD_PRELOAD` into the real binary, hooking only
  `_exit` and a constructor. Linux runs both, which ties the new scanner to the old one. A static build (`-DSILLYDES_STATIC=ON`) has no loader to preload into, so there only the scan binary runs; it found nothing on the static glibc either.

Controls (the test fails unless they are found): the preload scanner is shown a shell that holds the mark;
the scan binary keeps a plain copy of the mark on the heap (`SCAN_CONTROL=heap`) and in the frame of the
scan function in the dead stack (`SCAN_CONTROL=stack`; the pointer is `volatile` so it is not optimised
away).

**The scanner runs on the very stack it inspects.** It moves its own frames 96 KiB down (`alloca`),
ignores hits inside its own zone (shown separately), and snapshots a hit before printing, or it reports
its own data as residue. Check any scanner against an injected leak (a 400-byte and a 30 KB stack array:
found without the scrub, gone with it) before believing green or red. For the marks of format 5.3.0 the
injected leak was a build with a deliberate heap copy of the cipher and of the key material: the test
fails on it, and the scan names the AES keys, the mask key, its HMAC state, the MAC key, the whitening
and the round keys, with the portable code and with the AES instructions.

The normalisation holds a phrase in forms that are not its bytes: its code points in the slots of
their first bytes, the cells of the first sort, the cells after the composition and the cells of the
bytes (`src/text.cpp`; @sec:st-7-1). The test computes the marks of these
forms from the phrase and from the layout of a cell, so they change when the layout does. Their
injected leak was a build that keeps a plain heap copy of each form: the scan then finds each of the
five marks of the long phrase, and the mark of the non-ASCII phrase in both ways of typing it. A
first attempt at that build found nothing, because the compiler had removed the copies that nothing
used: the copy of a control is kept through a `volatile` pointer.

Findings that shaped the program:

- **Vector registers keep plaintext, and code that runs after the wipe can save them on the stack.** CI
  found a whole decrypted 512-byte buffer on the stack after a key file decryption, only with clang and
  only on runners whose CPU has AVX-512 (about two of three clang runs; never elsewhere).
  `GLIBC_TUNABLES=glibc.cpu.hwcaps=-AVX512F,...` and `LD_BIND_NOW=1` made it go away. The reading that fits:
  glibc's EVEX `memmove` copies through `zmm16` and up, `vzeroupper` does not clear those, and at exit a
  lazily bound symbol of a system library (libstdc++ is not linked with `-z now`) ran the dynamic
  linker's resolver, which saves all vector registers on the stack, after `scrub_stack` had cleaned the
  zone. Why gcc did not show it was not established. Fix: `exit_process` is `_exit`, straight after
  the scrub, so no exit-time code runs. The same holds on every system: whatever runs after the scrub
  (a signal handler, a loader) may spill registers; end the process directly, and expect NEON and AVX
  to hold secrets in the same way.
- A scan can only show this on a CPU with the wide registers. The runner pool mixes machines (AMD EPYC
  7763, 9V74, 9V45; Intel Xeon 8370C, 8573C, 6975P-C all appeared), so read the CPU model in the log and
  **rerun the job several times** after any change near `scrub_stack`, `exit_process`, the allocators or
  the vector-heavy code.
- The first alarm of this kind turned out to be the harness: failures that alternate on one commit mean
  the harness first (here the test read two numbers from the scanner's output, and the scanner printed
  its own data). A stack window is needed on every system (Windows: `_alloca` and `SecureZeroMemory`).
- On the runners no key, phrase or plaintext remained on any system: Windows (MSVC, MinGW, arm64) and
  macOS (arm64, Intel) as on Linux. That holds for the keys that format 5.3.0 derives as well, with the
  AES instructions of the CPU on all seven systems and with the portable code in the job `portable-aes`.

## The terminal, PowerShell and cmd tests {#sec:te-4}

`run_on_terminal` in `test/test_os.h` runs the program with a terminal for standard input and
output, as a person would: a pseudo-terminal on POSIX (`posix_openpt`, `setsid` plus `TIOCSCTTY`, typing
only once the echo is off), ConPTY on Windows (`CreatePseudoConsole`, looked up at run time). `test_e2e`
types the non-ASCII phrase of the fixtures (Latin, Greek, Japanese and U+1D11E, a surrogate pair) twice
for an encryption and checks the exit code, that nothing is echoed, that the file opens with the same
phrase piped and the other way round, that a short phrase and a repetition that differs are asked again,
and that Ctrl+D (POSIX) or Ctrl+Z and Enter (Windows) is error 10 and leaves no output file. It also
checks the harness: the program's usage text must come back.

ConPTY pitfalls: start the child with `STARTF_USESTDHANDLES` and three `INVALID_HANDLE_VALUE`, or it keeps
the runner's redirected handles and sees no console (stdin reads nothing, exit code 10); answer the
console's cursor position query (`ESC [ 6 n`, with `ESC [ 1;1 R`); match prompts on one word, since the
console renders spaces its own way.

What the Windows shells hand over (asserted only where @sec:rd-7 promises it):

- Windows PowerShell 5.1 pipes ASCII, so every other character is `?` and the keys are those of another
  phrase, with no error. With `$OutputEncoding = New-Object System.Text.UTF8Encoding $false` it is right
  (asserted); PowerShell 7 is right by default (asserted).
- `>` in 5.1 writes a key file as UTF-16 with a byte order mark; the program reads it (asserted, also for
  PowerShell 7, which writes UTF-8).
- `cmd.exe` pipes in the code page of the console. With `chcp 65001` the keys are right; after
  `chcp 437` the program refuses the phrase with error 10, so there is an error and no wrong key.
  `cmd` scripts need backslash paths (`/` starts an option).
- mintty without ConPTY presents standard input as a pipe: the phrase is echoed and not confirmed.
  Not testable on a runner.

## Constant-time verification {#sec:te-5}

What is checked and how is in the list of the tests in @sec:te-1; the design is in @sec:st-12 and the
results in @sec:ac-8. Things to know:

- Valgrind marks the return value of the program as undefined if it is derived from a secret (the
  control); results are declassified before use. Argon2i with a secret phrase (a 1 MiB table) is
  covered; the same test with Argon2id was reported by Valgrind when tried by hand. Out of scope by
  design: Argon2id (data-dependent addressing), and `unseal` as a whole (its tag
  branch, and `unpad256` and `unpad64`, depend on public outcomes), so its pieces are run instead.
- **The canonical form of a phrase in `ct_valgrind`.** `canonical_phrase` branches on what may be
  known, the fault and the length of the canonical form, so the test runs `phrase_scan`, which is all
  of it but those branches, and makes public only the faults, the length and the output. Eight lines,
  each secret from its first byte to its last: ASCII; Latin, Greek, Japanese and a character outside the
  BMP; marks out of their order, a blocked mark, U+FDFA, Hangul as syllables and as jamo, full-width and
  half-width forms, invisible characters, spaces and a CR at the end; a line that is not UTF-8; one
  with a control character; a short one; one of 1001 characters; and one with the compositions of the
  stored cases. The answer is compared with that of a run without secrets. `utf16_to_utf8` runs with a
  secret line of pairs, halves of pairs and code units of one, two and three bytes.
- **What the compiler makes of a mask.** gcc at -O2 made a conditional jump of a choice between two
  64-bit values whose 32-bit mask was narrowed to one bit and widened again, and Valgrind reported it.
  The mask is widened by a shift (`sel64` in
  `src/text.cpp`). gcc at -O2 also computed a public address from two values that both
  depend on the secret and cancel, which Valgrind reports as well: a loop counter compared with a
  secret length. The comparison is a mask that is gathered while the table is read. Run
  `ctest -L constant-time` with both compilers at `-DSILLYDES_OPT_LEVEL=0`, `2` and `3` before a change
  to that file goes to a runner.
- **A division by two is a division instruction for one compiler.** clang for arm64 without
  optimisation made `udiv` of the two places where the sort halved a step; gcc, and clang for x86-64,
  shift. The steps depend on the number of elements alone, but the branch report allows no division
  in the code for a phrase, so the sort halves with a shift. The report of an arm64 build can be had
  on an x86-64 machine: build with `-DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR=aarch64` and
  `aarch64-linux-gnu-g++`, or `clang++` with `-DCMAKE_CXX_FLAGS=--target=aarch64-linux-gnu`, at the three
  levels, and run `OBJDUMP=aarch64-linux-gnu-objdump tools/ct_branches.sh <binary>`.
- **The canonical form in `ct_timing`.** Three lines of 24 bytes through `phrase_scan`: ASCII, eight
  characters of other scripts, and eight times U+FDFA, which becomes 144 code points. A call takes
  about half a millisecond, so the samples are fewer than for the other tests.
- **Format 5.3.0 in `ct_valgrind`.** The AES key schedule and the layer in both directions, with a secret
  key and secret data: the portable code always, and the glue around the AES instructions of the CPU
  where the build and the CPU have them (key and block are those of FIPS 197 appendix C.1, so the answer
  is checked too). `derive_keys_530` from a secret key file, and from a secret phrase through Argon2i.
  The whitening and the round keys that `SillyAesCipher` makes of those keys, `pad64` with the secret
  mask, CBC over secret plaintext, one core block there and back, and the quarter shuffle on secret
  data. What `unseal` does with the ciphertext: the tag compare, the decryption, and `unpad64` once the
  mask is declassified. The whole `seal` with a secret key file and secret plaintext. Format 5.2.0 has
  the corresponding steps with `derive_keys`, `SillyDesCipher`, `pad256` and `unpad256`; its `seal` runs with
  `allow_weak` set, because `seal` branches on the verdict of `has_weak_key`, which is run on its own.
- **Format 5.3.0 in `ct_timing`.** `Aes128::setkey` with a zero key or a random key and `Aes128::layer`
  on zero or random data in both directions, each with the portable code and with the AES instructions;
  one block of zeros or of random data through the core of `SillyAesCipher`, both directions;
  `derive_keys_530` of a zero or a random key file; and `unseal` of a container whose tag is wrong in
  the first or in the last byte, in both formats. Valgrind does not see what the CPU does inside an AES
  instruction; this test is what runs them.
- **The SHA-512 instructions.** `ct_valgrind` runs the compression with a secret state and secret blocks on the
  portable code, and on the instructions where the CPU that Valgrind presents has them; an `info:` line says which.
  That is the case on arm64 with Valgrind 3.26 or later (the job on `ubuntu-26.04-arm`), and never on x86-64, where
  the report of `ct_branches` and `ct_timing` on a CPU with the instructions are the checks. `ct_branches` also fails
  when one of the instructions stands outside the functions whose name has `sha512_` in it, where a CPU without them
  would come to it, and when a build that has the code holds none.
- **The threads in `ct_valgrind`.** In both formats two threads compute the tweaks of more than three chunks of secret
  plaintext ahead, when it is encrypted and when it is decrypted.
- The branch report cannot tell a loop over a public length from a branch on a secret, so only
  `hex_digit` is enforced. Read the report when a compiler changes. `tools/ct_branches.sh`
  lists the functions whose names hold `Des`, `Aes128`, `aes_hw`, `Sha512`, `sha512_`, `Hmac512`, `TweakRing`, `tweaked_cbc`, `tweaks_of`, `crypt_run`, `tweak_workers`, `Blake2b`,
  `blake2b_long`, `ct_equal`, `hex_digit`, `has_weak_key`, `SillyDesCipher`, `SillyAesCipher`,
  `quarter_shuffle`, `pad256`, `pad64`, `derive_keys` or `length_mask`, and the functions of the phrase
  normaliser; a function with secrets that is added under another name has to be added to that list.
  For the functions of the normaliser (the list `NO_DIVISION` of the script) a division instruction
  is a failure: a division takes a time that depends on its operands on many CPUs, and Valgrind does
  not see that. The control is the rest of the binary, in which the script must see a division.
- The timing test passes if |t| < 10 in any of 3 rounds (noise passes in some round; a leak does not),
  after dropping the slowest 5 %. At scale 10 all |t| were below 5 on Linux x86-64 and arm64, macOS arm64 and
  Intel, and Windows x64 and arm64, the tests of AES-128 and of format 5.3.0 among them, and those of
  the canonical form of a phrase and of the UTF-8 of a console line below 3.1.
- The `constant-time` workflow (`.github/workflows/constant-time.yml`) starts on a push of a branch
  that changes `src/des*`, `src/aes*`, `src/sha512*`, `src/tweak_ring.*`, `src/platform*`, `src/blake2b.*`, `src/kdf.*`, `src/common.*`,
  `src/keys.*`, `src/container.*`, `src/sillyaes_cipher.*`, `src/sillydes_cipher.*`, `src/text.*`,
  `src/unicode_tables.h`, `test/ct_*`, `tools/ct_branches.sh`, `CMakeLists.txt`, `CMakePresets.json`,
  `cmake/**` or the workflow itself, and skips its jobs for code that passed it before (@sec:te-7). A
  change to another file that handles secrets does not start it: run it by hand
  (`gh workflow run constant-time.yml --ref <branch>`; an AI assistant names it in the brief of the
  runner monitor, @sec:te-7), and add a new source file with secrets to the path list of the workflow.
  The same checks run locally first (`tools/check_local.sh`: the nine `ct-*` builds and the timing test,
  @sec:te-1). Besides the Valgrind and timing jobs it runs the sanitizer build on `macos-26`
  (`sanitize-macos`), which needs a Mac and so runs only when this code changes.
- Valgrind does not run on current macOS, and Windows has only the timing test. BlaMka's 32x32 to 64
  multiply is covered only by the timing test, which does not exercise Argon2id. MSVC AddressSanitizer
  was tried and dropped: the link fails on a missing `clang_rt.asan_*_runtime_thunk` library on the
  `windows-2025-vs2026` image.

## Interop between systems {#sec:te-6}

`test_e2e <binary> <source root> --interop-make <dir> <label>` writes files with this build;
`--interop-check <dir> <label>,<label>,...` opens every file in `<dir>` and compares it with the text it
was made from, failing on a file that does not open, a file that is not in the format of its case, a name
it does not know and a missing file. The
`build` workflow runs the first in each build job and uploads the files and the binaries, then runs the
second in one job per system (seven builds: Linux x86-64 and arm64, macOS arm64 and Intel, Windows MSVC,
MinGW and arm64), so all 7 x 7 combinations are opened (5 x 5 without macOS). The release workflow does
the same with its five binaries, the universal macOS binary on both Macs. Locally,
`tools/check_local.sh` does it for the builds `ci` and `arm64` (its build `interop`).

Cases, twelve for every build, so that files of both formats travel. Eight are made without a format word,
which is format 5.3.0: binary and armored, each with the key file `sample.key` (a Windows checkout turns
it into CR LF: also a test), binary with the key file and a text of 1 MiB and 17 bytes, whose tweaks threads
compute ahead where the machine has more than one CPU, an ASCII phrase and the non-ASCII phrase, and armored with the same text
typed another way (BOM, decomposed accents, no-break space, full-width and half-width forms; it must open
with the NFC form). Four are made with the word `des`, which is format 5.2.0: binary and armored with the
key file, binary with the text of 1 MiB, and armored with the non-ASCII phrase.

The check insists on the format of every file before it
opens it: a binary file must begin with the magic of its case and an armored one must hold the BEGIN line
of its case, so a build that writes another format than it is asked for fails here.

The phrase files are
made with `argon2id`, which takes a quarter of the time, except the binary file with the ASCII phrase,
which is made with what the program does when nothing asks, Argon2i; decryption follows the header. The
text has all 256 byte values and all three line endings.

Windows adds five cases, in format 5.3.0: a key
file written by Windows PowerShell 5.1 with `>`, the phrase piped by Windows PowerShell 5.1 (UTF-8
`$OutputEncoding`), a key file written by PowerShell 7, the phrase piped by PowerShell 7 and by `cmd.exe`
after `chcp 65001`. The MinGW files are made in a `pwsh` step: the MSYS2 shell has no PowerShell 7 in its
search path.

Big endian: the preset `s390x` (locally, and in the job `big-endian` of `build`) runs the unit tests (all
known answers of both formats, the table hash, the normaliser) and its test `interop`
(`cmake/interop_test.cmake`) opens the twelve files made on s390x with the x86-64
build `ci` and the other way round. The program has no code for AES or SHA-512 instructions on that CPU, so it runs there on
the portable code. `test_e2e` is not run there, because QEMU does not limit the address
space of a child and the residue scan reads little-endian marks. The preset `arm64` runs the whole suite
under QEMU in the same way (@sec:te-1 has the skips).

## Reading and using the runner results {#sec:te-7}

Every result is a local one first (@sec:te-1). Windows and macOS code can only be run on GitHub's runners
(no Wine or osxcross is used as a test, here or in CI); Linux on arm64 and on s390x runs locally under QEMU
user mode and natively or under QEMU on the runners. The loop is described in the runner-driven-development
skill, a file of the repository (`.github/skills/runner-driven-development/SKILL.md`); @sec:st-10 names the
other files that are written down for AI assistants.

**One run for one piece of code.** A push that changes only documents (`*.md`, `.github/skills/`,
`.claude/`, `doc/`, `LICENSE`) starts no workflow but `book.yml`, and a tag starts only `release.yml`. A run of
`.github/workflows/build.yml` or `.github/workflows/constant-time.yml` whose jobs
all pass leaves a record, an artifact named after the workflow and the fingerprint of the code
(`tools/ci_record.sh`: the SHA-256 of every file of the commit but the documents, kept
90 days). Its first job, `gate`, looks for that record; a run for code that passed before, as
after the fast-forward merge into `main` of a branch that passed, skips its other jobs and has no logs to
read: the logs of the run that passed are those of that code. A run started by hand runs everything.
`release.yml` publishes only code with the record of `build.yml`. So code goes to a branch first, and to
`main` by a merge after the branch passed.

**With or without macOS.** The macOS jobs (in `build.yml` the macOS builds and their two interop runners,
in `constant-time.yml` the timing test on both Macs and `sanitize-macos`, in `release.yml` the macOS binary)
run when the repository variable `CI_MACOS` is unset or anything but `false`; the input `macos` of a run
started by hand overrides it, and the summary of the job `gate` (or `prepare`) says which it was. The gate
decides once, so a rerun keeps the decision. A run without macOS leaves the record `build-nomacos` or
`constant-time-nomacos`, and its logs say nothing about macOS: macOS code (`__APPLE__`, the platform layer,
the presets `universal` and `ci` on a Mac) needs a run with macOS, and so does a release with a macOS binary,
which asks for the record of such a run. A release without macOS has four binaries and four SBOMs besides
the book, and its notes say so.

**With or without a new book.** This book (`book.yml`, and the job `book` of `release.yml`) is built when
the repository variable `CI_BOOK` is unset or anything but `false`; a run started by hand follows it too.
The summary of the run says which, and gives the title and the number of pages of the PDF, which the run
keeps as its artifact `book`. Its build stops on a manuscript that is not in step with the documents, a
reference without a target, a link to a file or a diagram without its figure; it runs no test of the
program. A release with `CI_BOOK` false carries the book of the latest earlier release that has one, after
checking its attestation, and its notes say so.

Facts about the runners:

- **Who starts and watches a run.** A person does it as they like. An AI assistant splits the work, and
  the skill has the rules and the commands: the model that writes the code commits locally and reads a
  report, and a subagent on a small model (Claude Haiku), the runner monitor, pushes, starts, watches
  and restarts the runs. Most of the time of a run is waiting, and none of the waiting needs the model
  that writes the code. Where this section says push, wait, rerun or start by hand, that is the monitor
  for an AI assistant.
- A runner is a server image, not a user's machine: small default `mlock` and working-set limits, no
  desktop session, security software that may slow the 2 GiB test.
- The CPU differs between runs of one job (@sec:te-3), so a pass proves little for CPU-dependent code.
  Compare variants inside one job.
- `gh run rerun` and then `gh api repos/avw1ein/sillydes/actions/runs/<id>/attempts/N --jq .conclusion`
  for each attempt: `gh run view` shows a stale attempt right after a rerun.
- **Runner labels.** Every label is pinned, never `*-latest` for a build: `ubuntu-24.04`, `ubuntu-24.04-arm`,
  `macos-26` (arm64), `macos-15-intel`, `windows-2025-vs2026` and `windows-11-arm` for `build.yml` and
  `constant-time.yml`, `ubuntu-24.04` for `unicode.yml` and the book, and the same six labels for the release
  builds, whose static Linux binaries carry the glibc of Ubuntu 24.04; `ubuntu-26.04-arm` for the one job of
  `constant-time.yml` whose Valgrind knows the SHA-512 instructions of arm64; `ubuntu-latest` for the jobs that build nothing (the gates,
  the records and the jobs of `release.yml` that only check, attest or publish). The Windows and macOS
  labels were pinned to the image that the floating label pointed to (`windows-latest` was
  `windows-2025-vs2026`, `macos-latest` was `macos-26`, an arm64 image). The Linux jobs name their
  compiler: `g++-14`, which those images have next to their default GCC 13 and whose assembler knows the SHA-512
  instructions of x86-64, and `clang++`. The release builds with `g++-14`. The images are rebuilt weekly with newer tools inside the
  same label; a push of code is what shows such a change, since there is no nightly run at present.
- **Changing a runner label** (when `actions/runner-images` announces that a label moves or that an
  image is deprecated, which its Announcement issues and releases say ahead of time, and when
  a run fails on one system only): 1. look at what the label runs now (`gh run view --job <id>
  --log | grep -A3 "Runner Image"` gives `Image:` and the OS version); 2. on a branch `ci/runner-<label>`
  change the label in every workflow (`grep -rn "<old label>" .github/workflows`) and in the tables of this
  chapter; 3. push, wait for the whole `build` workflow and rerun it twice (@sec:te-3 on
  CPU-dependent results; the macOS and Windows timings of the key derivation below move with the image,
  so compare with them before calling a slowdown a bug); 4. start `release.yml` by hand on the branch
  (`gh workflow run release.yml --ref <branch>`, a dry run) because it builds on the same labels;
  5. fast-forward `main` and read the run on `main`.

  A label that goes away does not fail: the job waits
  for a runner that never comes. The same happens when the hosted pool is short of capacity (macOS
  arm64 on 2026-11-24 and on 2026-12-02: the job was cancelled after 15 and after 17 minutes, with the
  annotation "not acquired by Runner of type hosted"; on the second day three macOS arm64 jobs of one run
  waited 21 minutes while its other jobs had finished, and in another run `sanitize (macos-26)` was
  cancelled after 15 minutes without a step while the other 22 jobs succeeded, which ends the run as
  `failure`); rerun the failed jobs (`gh run rerun <id> --failed`) before looking for a cause.

  The rule
  of the runner monitor has both cases: when a run has had no job in progress for ten minutes, cancel
  it and rerun what did not run; when a run is completed and every job that did not succeed was
  cancelled without a step and with that annotation, rerun those jobs; at most twice for one run in
  all, and then report.
- Public repositories have free runners; the `build` workflow has 23 jobs with macOS (four of them on
  macOS runners: the two universal builds and their two interop runners) and 19 without; the whole matrix
  took about twenty minutes (17 and 23 minutes in two runs of the matrix with seven macOS jobs). The macOS arm64 jobs wait for one another when the pool is short, and the macOS
  Intel runner is the slowest in the interop step. The runners are free; the turns of a model that
  watches them are not, which is why the watching is the monitor's.
- **A workflow refreshes the package lists before it installs a package.** The lists in a runner image
  are those of the day the image was made, and `apt-get install` of a package that the archive has
  replaced since then ends in `404 Not Found`: ten of the twelve `valgrind` jobs of one run stopped
  there, on `libc6-dbg`, before anything was built. `constant-time` runs `sudo apt-get update` first,
  as the job `big-endian` of `build` does for its cross compiler.
- A run that a push starts can appear minutes after the push (five and a half minutes on 2026-12-02).
  A run started by hand in that time is a second run of the 23 jobs, four of them on macOS, in the
  same queue: one run for one workflow and one commit. A newer push of a branch cancels the run of the
  one before (`concurrency`); every run of `main` runs to its end.
- Measured on the runners: `available_memory()` 13 to 14 GiB (Windows, Linux arm64), 3.0 GiB (macOS arm64),
  9.7 GiB (macOS Intel). An encryption with a phrase, which is the key derivation and little else, takes
  with Argon2id (2 GiB, t = 1, p = 4) and with Argon2i (2 GiB, t = 6, p = 4, what a phrase goes through when
  nothing asks): 2.1 s and 9.5 s on Linux arm64, 2.6 s and 10.7 s on Linux x86-64, 2.6 s and 11.1 s on
  MinGW, 2.8 s and 13.4 s on MSVC, 3.0 s and 14.6 s on macOS Intel (a three-core virtual machine), 2.1 s
  and 18.3 s on macOS arm64, 4.7 s and 21.8 s on Windows arm64 (the `build` run on commit 4390013). The
  interop step logs both for every system.
- The `primitives` test logs which AES code the program uses on the machine and what one pass of a layer
  over data in memory does there. In the same run the AES instructions were in use on all seven systems,
  at 5.2 to 9.8 GB/s, with the portable code at 95 to 155 MB/s next to them; the job `portable-aes` ran
  the portable code, at 178 MB/s. It also logs how fast the compression of SHA-512 is with the portable code and with
  the SHA-512 instructions and which of them the program uses (on the local machine 627 and 5530 MB/s), and how many
  CPUs the process may use with the number of threads that compute the tweaks of a file of 1 MiB ahead.

## What the tests cannot show {#sec:te-8}

What follows is named in the release notes when it ships; none of it can be shown on a runner:

- that the Windows Error Reporting exclusion keeps a block out of a crash dump (no call reads the
  registrations back);
- that `PT_DENY_ATTACH` stops a debugger: an experiment attached to a hardened child and to an ordinary one,
  and the ordinary one was refused too (a debugger of the same user gets in nowhere on a runner), so it
  proved nothing and the attach to the hardened one did not return an answer; it was removed;
- that `VirtualLock` of the 2 GiB arena succeeds on a small machine (it fails silently, like `mlock`);
- that Windows removes the temporary file of an output when the program is ended while it writes (the mark
  on its handle that deletes it with the last handle): no test ends the program at that moment. On Linux
  and macOS the limit on the size of a file ends it with a signal, and the test looks for the file. On
  Linux a seccomp filter kills the program at the moment it starts to write (no handler runs, as with
  SIGKILL) and the test looks for the file; QEMU user mode has no such filter, so the arm64 and s390x
  runs under QEMU skip that part;
- that no input breaks a parser: `fuzz_parsers` runs for a minute on inputs of at most 4096 bytes, and its
  inputs do not go through the Argon2 of a phrase;
- that the output survives a power failure: no test cuts the power. That the data is flushed before the file
  gets its name and replaces the target is seen by hand, with `strace -e trace=fsync,linkat,rename`;
- that the program stops with error 10 when the echo of a terminal cannot be switched off: the
  pseudo-terminals of the tests never refuse it;
- error 7 on macOS: `setrlimit` of `RLIMIT_AS` and `RLIMIT_DATA` fails with `EINVAL` for a limit below the
  address space already mapped, so no child can be limited (the program reads both limits and would
  refuse). Windows tests it with a job object; Linux with `RLIMIT_AS`. QEMU does not enforce it;
- the macOS free-memory estimate (free, inactive and purgeable pages) on a loaded Mac;
- real older Windows 10 builds, a user's terminal emulator, mintty, real PowerShell profiles, macOS
  Gatekeeper and notarization on a user's machine;
- what MSVC and Apple clang make of the masks of the phrase normaliser: Valgrind, which sees every
  branch, runs on Linux only, with gcc and clang. On Windows and macOS the timing test is the only
  check of that code, and the UTF-8 of a console line is Windows code that Valgrind sees in a Linux
  build of the same source;
- the SHA-512 instructions of x86-64 on a system where no machine of the checks has them: the local machine runs them
  under Linux, and the `info:` line of `primitives` says whether a runner does;
- the choice of the portable AES on a CPU without the AES instructions: every runner has them, so
  `cpu_has_aes()` has answered no on no runner in a build that has the other code. The portable code itself
  is tested everywhere (the unit tests set a key for it by hand, and the job `portable-aes` builds without
  the other); the build `old-cpu` shows the choice on a CPU
  that QEMU presents (Nehalem), not on a real one;
- the code for the AES instructions on a Windows arm64 CPU other than the one of the runner (Cobalt 100);
- that the figures of the design study hold for the cipher. `check_design` derives the chain for two texts
  exactly when every word of every layer is an independent random permutation, and counts in models with
  words of 4, 8 and 12 bits that the quarter shuffle keeps to it when one permutation serves the four
  words of a layer, as one AES key does in the cipher. For words of 128 bits, and for AES in the place of
  a random permutation, that is an assumption (@sec:a53-14-2);
- the data-independent timing mode (DIT) on a Windows arm64 CPU that does not have it: the program tries
  the instruction under SEH and should get an illegal-instruction exception that it ignores, but the only
  runner (Cobalt 100) has the feature. Where it has it, `check_hardening` reads the bit back, and
  `SILLYDES_EXPECT_DIT=1` (set in the `windows-arm64` job) makes a missing bit a failure.
