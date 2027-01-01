# Platforms and hardening {#ch:platforms}

The two chapters before this one describe how the program is organised (@ch:structure) and how the cipher, the file formats and the phrase are programmed (@ch:code). This chapter describes what differs between the systems that the program runs on, and how its memory, its process and its build are hardened.

@Sec:st-11 is about the platforms. It gives the decisions that stay, then what each part of the platform layer does on Linux, on macOS and on Windows, and then the facts and pitfalls of each system that the code keeps to. @Sec:st-12 is about the hardening: the memory that holds secrets, the stack, the process, the flags of the build and constant time. How all of it is tested is in @ch:testing.

## Platforms {#sec:st-11}

This section has three parts: the decisions about the platforms (@sec:st-11-1), the platform layer function by function and system by system (@sec:st-11-2), and what was found on each system (@sec:st-11-3).

### Decisions that stay {#sec:st-11-1}

The table gives the decisions, one topic to a row.

| Topic | Decision |
|---|---|
| Build system | CMake only (3.16; the presets need 3.21). C++11, extensions off, 64-bit only (`static_assert(sizeof(void *) == 8)` and a CMake error), `-O2` and no `-DNDEBUG` |
| Targets | Linux x86-64 and arm64 (gcc, clang), macOS arm64 and x86-64 (Apple clang, one universal file possible), Windows x86-64 and arm64 (MSVC) and x86-64 (MinGW-w64, MSYS2 UCRT64) |
| Operating system code | Only in `src/platform.h` with `platform_posix.cpp` and `platform_win32.cpp`. No other source file includes an OS header or stdio; every message goes through `write_message`. `main` takes its arguments as a `std::vector<std::string>` of UTF-8 (`run`), so a `wmain` only converts and calls it |
| Text | UTF-8 inside the program: phrase, file names, messages. Windows uses wide-character (W) functions only, never the ANSI or OEM code page, and never `SetConsoleOutputCP` (it changes the user's console for the rest of the session). The program never calls `setlocale`, so `tolower`, `strtoull` and `snprintf` behave the same everywhere. MSVC builds with `/utf-8` |
| Data | Bytes. Plaintext and the binary container are never translated: a CR LF text file decrypts to the same CR LF file on every system. Windows opens with `CreateFileW`, so no text mode exists |
| Text the program writes | The armor, with LF only, the same on every system (equal containers give equal text) |
| Text the program reads | Key file, armor and phrase are accepted with every line ending and in the common encodings ([@sec:st-7; @sec:st-6-3]) |
| File names | Never normalised: Linux passes the bytes, macOS and Windows hand the name to the system as given |
| Phrase | One canonical form, part of the file format (@sec:st-7-1). Anything that changes the bytes of a phrase is a format change |
| File formats | 5.2.0 and 5.3.0, each byte-identical on every system. `test/format-5.2.0/*`, `test/format-5.3.0/*` and `hello.sdes` must decrypt everywhere |
| AES-128 | One portable implementation, bitsliced and constant-time, on every system and CPU. Next to it the AES instructions of the CPU, in a build that has the code for them (`SILLYDES_HW_AES`, ON by default) and on a CPU that has them: AES-NI on x86-64 and the ARMv8 Cryptography Extensions on arm64, on Linux, macOS and Windows. Which one runs is decided when the program runs, at every `Aes128::setkey`; both give the same bytes, so a file does not depend on it |
| SHA-512 | One portable implementation on every architecture. Next to it, in a build that has it (`SILLYDES_SHA512`, ON by default), the code with the SHA-512 instructions: on x86-64 (Linux, and Windows with MSVC) and on arm64 (Linux, macOS and Windows), used where `cpu_has_sha512` says that the CPU has them. The choice is made once, at the first compression; both give the same state, so a file does not depend on it |
| Threads | The main thread runs the program. For a file of 256 KiB or more, up to three more threads in format 5.3.0 and one in format 5.2.0 compute the tweaks of the cipher ahead of the chain: at least one fewer than the CPUs that the process may use, none on one CPU. The bytes of a file do not depend on them, and if the system gives fewer threads, or none, the main thread computes the rest (@sec:st-5-3) |
| Where it is verified | Everything that is not Linux runs only on GitHub's runners, real Windows and macOS (@ch:testing); nothing counts until a runner has produced it |
| KDF side channel | Argon2i, what a phrase goes through when nothing asks, addresses its memory independently of the phrase. Argon2id (`argon2id`) takes about a quarter of the time, and its data-dependent addressing is documented (@sec:ac-8) |

### What the platform layer does per system {#sec:st-11-2}

The platform layer is `src/platform.h` with `platform_posix.cpp` and `platform_win32.cpp` (@sec:st-11-1). The table has a row for each of its functions or groups of functions, and a column for each system.

| Function | Linux | macOS | Windows |
|---|---|---|---|
| `secure_zero` (backs `wipe`) | `explicit_bzero` | `memset_s` (needs `__STDC_WANT_LIB_EXT1__` before the first include) | `SecureZeroMemory` |
| `os_random` | `getrandom` | `getentropy`, at most 256 bytes at a time | `BCryptGenRandom` (the system preferred generator) |
| Files | POSIX, `O_CLOEXEC`; output through a file without a name in the target's folder (`O_TMPFILE`, mode 0600), which `close_file` flushes to the disk (`fsync`; a failure is error 2, but for `EINVAL`, the answer of a file system that cannot flush) and then gives the name `.sillydes.tmp.XXXXXX` (`linkat` through `/proc/self/fd`, or with `AT_EMPTY_PATH`), and which `commit_output` makes the target (`rename`, then `fsync` of the directory, best effort), so that a process that is ended while it writes, by SIGKILL as well, leaves no file; where `O_TMPFILE` or `/proc` is not there, through `mkstemp` of that name and `rename`; a link or directory as target is refused, a target that is no regular file is opened directly when it is a device (`/dev/null`) or a FIFO that belongs to the caller or to root (looked at with `lstat` before the open, which waits for a reader, and with `fstat` after it); while the temporary file has its name, a handler for SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGXFSZ and SIGXCPU removes it and lets the signal take its default action (a signal that is ignored or caught already is left alone) | through `mkstemp` and `rename` only (no `O_TMPFILE`), so the temporary file has its name from the start; the same flush (`F_FULLFSYNC`, or `fsync` where the file system does not have it); the rest as on Linux | `CreateFileW`, binary; output through a random name in the target's folder (`CREATE_NEW`) and `MoveFileExW(MOVEFILE_REPLACE_EXISTING)`, after `FlushFileBuffers` in `close_file`; from its creation until `close_file` the temporary file carries the mark that deletes it with its last handle (`SetFileInformationByHandle`, `FileDispositionInfo`), so that the system removes it when the process is ended while it writes; a link is refused by looking at the handle (`FILE_FLAG_OPEN_REPARSE_POINT`), a console or pipe is opened directly; a new file inherits the access list of its folder |
| `same_file` | `st_dev` and `st_ino` | the same | `GetFileInformationByHandle` (volume serial and file index); `st_ino` is 0 on Windows |
| `readable_by_others` | `stat`: a regular file with the read bit of the group or of others | as on Linux | false: the access control list is not examined |
| `cpu_has_aes` | x86-64: CPUID leaf 1, ECX bit 25 (`__get_cpuid`). arm64: the kernel's word, bit 3 of `getauxval(AT_HWCAP)` | x86-64: the same. arm64: `sysctlbyname("hw.optional.arm.FEAT_AES")`; a system that does not know the name counts as having the instructions, which every arm64 Mac has | x86-64: `__cpuid` with MSVC, `__get_cpuid` with MinGW. arm64: `IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE)` |
| `cpu_has_sha512` | x86-64: the same CPU and system support for the 256-bit registers as AVX2, and CPUID leaf 7, subleaf 1, EAX bit 0. arm64: `HWCAP` bit 21 | arm64: `sysctl hw.optional.arm.FEAT_SHA512`, or `hw.optional.armv8_2_sha512` where the system does not know that name | x86-64: `IsProcessorFeaturePresent(40)` (AVX2) and the same CPUID bit (`__cpuidex`). arm64: `IsProcessorFeaturePresent(65)`, `PF_ARM_SHA512_INSTRUCTIONS_AVAILABLE`; a Windows that does not know it answers no |
| `usable_cpus` | the CPUs of `sched_getaffinity` | `sysconf(_SC_NPROCESSORS_ONLN)` | the bits of `GetProcessAffinityMask` |
| `start_thread`, `join_thread` | `pthread_create` on a stack of 256 KiB that the layer maps itself, with a guard page below it, `MADV_DONTDUMP` and `mlock` best effort (glibc keeps the stacks of ended threads for the next ones); the thread switches on DIT (arm64), runs, and wipes its stack below its first frame before it ends; `join_thread` joins it and unmaps the stack | as on Linux, without `MADV_DONTDUMP` | `CreateThread` with 1 MiB reserved, suspended until it has the access list of the main thread; the thread switches on DIT (arm64), locks a window of its stack (`lock_stack`), runs, and wipes the window (`scrub_stack`) before it ends; `join_thread` waits for it and closes the handle |
| `pause_cpu`, `yield_thread`, `nap_thread` | `pause` (x86-64) or `yield` (arm64); `sched_yield`; `nanosleep` of 50 µs | as on Linux | `_mm_pause` or `__yield`; `SwitchToThread`; `Sleep(1)` |
| `available_memory` | `MemAvailable`, and the `RLIMIT_AS` and `RLIMIT_DATA` limits | free, inactive and purgeable pages from `host_statistics64` (an estimate), and the limits | the smaller of free physical memory, the free commit limit and the memory limit of the job object the process is in |
| `harden_process` | `RLIMIT_CORE` 0, `PR_SET_DUMPABLE` 0, DIT on arm64 | `RLIMIT_CORE` 0, `PT_DENY_ATTACH`, DIT on arm64; the binary is signed with the hardened runtime | restrictive access list on the own process, four mitigation policies, no crash dialog, DIT on arm64 by trying the instruction (@sec:st-12) |
| Secret memory | `mmap`, `mlock`, `MADV_DONTDUMP` | `mmap`, `mlock` (no `MADV_DONTDUMP`; core dumps being off covers it) | `VirtualAlloc`, `VirtualLock` after raising the working set, `WerRegisterExcludedMemoryBlock` |
| `secret_map` | `memfd_secret` (5.14 and later) when `RLIMIT_MEMLOCK` or `CAP_IPC_LOCK` allows the size; a SIGBUS handler around the first touch of every page; null otherwise | null (no such mapping) | null |
| `lock_required`, `argon2i_requested`, `argon2id_requested`, `des_requested`, `weak_keys_allowed` | `getenv` of `SILLYDES_REQUIRE_LOCK`, `SILLYDES_ARGON2I`, `SILLYDES_ARGON2ID`, `SILLYDES_DES`, `SILLYDES_ALLOW_WEAK`; true for exactly `1` | the same | `GetEnvironmentVariableW`, true for exactly `1` |
| `lock_stack`, `scrub_stack` | `alloca` window of 256 KiB (halved under a small limit) | the same | `_alloca`, the same window |
| `read_secret_line` | `termios` without echo (restored by a destructor, and by a handler for SIGINT, SIGTERM, SIGHUP, SIGQUIT and SIGTSTP that also flushes the typed input; echo goes off again after SIGCONT; a signal that is ignored or caught already is left alone), `read(2)` to LF or end of input, of which 16002 bytes at most are kept; nothing is read when the echo cannot be switched off | the same | console: no echo (nothing is read when `SetConsoleMode` refuses), `ReadConsoleW` into a locked, wiped buffer of as many code units as bytes are kept, UTF-16 to UTF-8 by `utf16_to_utf8` (constant time; an unpaired surrogate is refused), a line that starts with Ctrl+Z is the end of the input; pipe or file: `ReadFile`, bytes as they are, 16002 at most kept |
| Arguments | the bytes | the bytes | `wmain` (MinGW: `-municode`), converted to UTF-8; an unpaired surrogate is error 4. Not `CommandLineToArgvW`, which pulls in shell32 |
| `write_message` | bytes to stdout and stderr | the same | `WriteConsoleW` when the handle is a console, UTF-8 bytes when redirected |

### Facts and pitfalls per system {#sec:st-11-3}

Everything below was found on a runner; the code keeps to it.

**All systems.** `long` is 32 bits on Windows: look for `long`, `unsigned long`, `strtol` and shifts wherever
text is parsed (the CRC of the armor END line was accepted as 2^32 + n on Linux and clamped on Windows; it
is `strtoll`, and counts are `uint64_t` with `PRIu64`). Sizes computed from the size of a file go through
`checked_add` and `checked_mul`. `__builtin_popcount` and `__builtin_ctz` are not portable.

**The AES instructions.** The code for them is one file for an architecture, `src/aes_x86.cpp` and
`src/aes_arm.cpp`, and the compiler flag for the instructions is set on that file only, so that
no other code of the program can come to hold an instruction that a CPU may lack; `aes_x86.cpp` uses SSE2,
which every x86-64 CPU has, and nothing else besides. The flags, from `CMakeLists.txt`:

| File | GCC and Clang (Linux, MinGW) | Apple clang | MSVC |
|---|---|---|---|
| `aes_x86.cpp` | `-maes` | `-Xarch_x86_64 -maes`, so that in a universal build only the x86-64 half gets it | none: the intrinsics need no flag |
| `aes_arm.cpp` | `-march=armv8-a+aes`, or `-march=armv8-a+crypto` for a compiler with which the AES intrinsics do not compile under the first. The build finds out by compiling them: GCC before 12 takes `+aes` as a flag and has the AES intrinsics of `arm_neon.h` under `+crypto` | none: the instructions are in its baseline for arm64 | none: the instructions are in its baseline for arm64 |

CMake asks the compiler which architecture it targets (`__x86_64__` or `_M_X64`, `__aarch64__` or `_M_ARM64`)
and not `CMAKE_SYSTEM_PROCESSOR`, which names the machine of the build. A universal macOS build compiles
both files for both architectures; each is empty for the architecture that is not its own. `aes.cpp` gets
the definition `SILLYDES_HW_AES` and then calls the code only when `cpu_has_aes()` (@sec:st-11-2) says that
the CPU has the instructions. Every runner has them, so the job `portable-aes` builds with
`-DSILLYDES_HW_AES=OFF` to run the whole suite on the portable code, and the unit tests run the portable
code next to the instructions in every build (@sec:te-1). The Windows arm64 code
can only be run on its runner.

**The SHA-512 instructions.** `sha512_compress` in `sha512.cpp` is the compression function on whole blocks, and
everything that hashes with SHA-512 goes through it. It has the portable code, and with the option
`SILLYDES_SHA512` the code of `sha512_x86.cpp` (VSHA512RNDS2, VSHA512MSG1, VSHA512MSG2, on the 256-bit registers)
or `sha512_arm.cpp` (SHA512H, SHA512H2, SHA512SU0, SHA512SU1). Both files follow the rule of the AES files: a flag
of their own, and no header of the program with inline functions. `ct_branches` fails on Linux when the program
holds one of the instructions outside these functions, or none at all in a build that has the code.

| File | GCC and Clang (Linux) | Apple clang | MSVC |
|---|---|---|---|
| `sha512_x86.cpp` | `-mavx2 -msha512` (GCC 14, Clang 17) | not in the build: no Mac with an Intel CPU has the instructions | none: the intrinsics need no flag |
| `sha512_arm.cpp` | `-march=armv8.2-a+sha3`, the group in which the compilers have the SHA-512 instructions | `-Xarch_arm64 -march=armv8.2-a+sha3` | none: the intrinsics need no flag |

A MinGW build has the portable SHA-512 only: GCC for Windows does not align the stack for the 256-bit registers.

**Threads.** The threads that compute tweaks ahead (@sec:st-5-3) are made by the platform layer (`start_thread`), so
that each has a stack that is locked best effort, excluded from dumps where the system allows it, and wiped by the
thread itself before it ends. The thread sets DIT on arm64 (the bit belongs to the thread), and on Windows it gets
the access list of the main thread before it runs. The build with `SILLYDES_TSAN` runs the tests, the end-to-end
test among them, under ThreadSanitizer; on Ubuntu 24.04 ThreadSanitizer needs `vm.mmap_rnd_bits` at 28, which the
job `tsan` of `build.yml` sets.

**Windows.**
- Link `bcrypt` and `advapi32` (and `psapi` for the tests that read the working set); `_WIN32_WINNT` is
  0x0A00. MSVC and MinGW link the C and C++ runtime statically (`/MT`, `-static`), so no DLL travels with
  the program.
- Functions that older systems lack (`CreatePseudoConsole`, `SetProcessMitigationPolicy`,
  `WerRegisterExcludedMemoryBlock`) are looked up at run time; the pointer is made with `memcpy` from the
  `FARPROC`, which keeps MSVC (C4054) and gcc (`-Wcast-function-type`) quiet.
- `VirtualLock` is limited by the minimum working set: on `ERROR_WORKING_SET_QUOTA` the minimum and maximum
  are raised by the size plus 256 KiB (`SetProcessWorkingSetSize`, allowed for a user, commits nothing) and
  the lock is tried again. The arena is `VirtualAlloc(MEM_COMMIT)`: a failed commit is `bad_alloc`, error 7.
- A job object with a process memory limit is how `RLIMIT_AS` is imitated, in the test harness
  (assigned while the child is suspended) and in `available_memory`.
- The stack base comes from `VirtualQuery` (`AllocationBase`): `GetCurrentThreadStackLimits` is not declared
  by the MSYS2 headers. The x64 home space of the callees (32 bytes) lives in the frame of `scrub_stack`
  and is not wiped, which is why its test allows 80 bytes there.
- The runner's token has SeDebugPrivilege enabled, which bypasses the access list of the process: a check
  of it must disable the privilege in the checking process first.
- MSVC `/W4` reports conversions (`int` to `char`, `uint32_t` to `uint8_t`) that gcc and clang do not;
  `sscanf` and `getenv` need `_CRT_SECURE_NO_WARNINGS` in the test code.
- MSYS2's MINGW64 is deprecated: use UCRT64.
- DIT on Windows arm64: no feature bit (`IsProcessorFeaturePresent`), the ID register cannot be read from user
  mode and its copy in the registry (`CP 4020`) said "absent" on the runner's virtual machine while the CPU has
  it, so `enable_dit` in `platform_win32.cpp` tries `msr dit, #1` (`__emit`, MSVC arm64 only) under SEH and
  ignores an illegal-instruction exception. The bit is read back in `check_hardening` (`_ReadStatusReg`).
  Measured on `windows-11-arm`: set, and still set after sleeps and with every core busy; a new thread starts with it clear, so `start_thread` sets it for every thread.
- Windows PowerShell 5.1 and `cmd.exe` change a piped phrase before the program sees it
  ([@sec:rd-7; @sec:te-4]).

**macOS.**
- `RLIMIT_AS` and `RLIMIT_DATA` cannot be lowered below the mapped address space (`EINVAL`), so error 7
  cannot be tested there. `available_memory()` is an estimate: about 3 GiB on an arm64 runner and 10 GiB on
  an Intel one, and a loaded Mac can get a false error 7 (a decision: the check stays strict).
- The program is signed after the link (`codesign --force --options runtime`, ad hoc unless
  `SILLYDES_CODESIGN_IDENTITY` names one, which adds the secure timestamp) and with no entitlements, so no
  `get-task-allow`. `otool` and `nm` look at the host's slice of a universal file unless `-arch all` is given.
- `PT_ATTACH` is deprecated (an error under `-Werror`; `PT_ATTACHEXC`). Fortify level is 2. clang reports
  Linux-only flags as unused arguments, which `-Werror` turns into errors, so those flags are set on Linux only.
- A universal build is the preset `universal` (`arm64;x86_64`, deployment target 11.0); each runner type
  runs its own slice natively.

**Linux.** The GNU property note carries the BTI marker only if every input has it, and a CPU with BTI stops a
program with the marker at the first indirect branch into code without landing pads. So arm64 never links with
`-z force-bti`: a static build over a C library built without BTI (Ubuntu 24.04, the release runners) has no marker.
`cmake/harden.cmake` links a small probe program as the program is linked (static or not) and sets
`SILLYDES_BTI` to whether it gets the marker; the hardening check requires the marker exactly when
`SILLYDES_BTI` is ON, and `bti` and `paciasp` in the code always.

Release binaries
are static PIEs (`-DSILLYDES_STATIC=ON`, linked with `-static-pie`): the C and C++ libraries are in the file, so the
program runs on any 64-bit Linux whatever its C library, and there is no loader, no lazy binding and no
library search at run time. They are built on Ubuntu 24.04 with GCC 14, and carry the glibc of that system, 2.39.

Details:
CMake puts `-pie` after the link options, and `-pie` after `-static-pie` makes a dynamic executable, so the
flag is passed with the libraries; only `sillydes` and the scan binary are static (Valgrind and the
preloaded residue scan need the dynamic loader, so the test programs stay dynamic and the preload scan is
left out of a static build); the `hardening` test checks that a static build has no interpreter and needs
no library; the SBOM lists the static archives that went in (package, version, SHA-256).

## Memory, process and build hardening {#sec:st-12}

This section describes how the program keeps secrets from leaving the process, and how that is checked. What it does per system
for a user is in @sec:rd-8; the threat model is in @ch:threat-model.

**Containers.** `Buf` is `std::vector<uint8_t, SecureAllocator>`: it wipes the whole block on release, and
blocks of 64 KiB and more get their own mapping (excluded from dumps). `SecretBuf` uses `LockedAllocator`:
private pages, locked best effort, excluded from dumps, wiped and unmapped on release; it holds the phrase,
the hash inputs and the derived keys. Neither is a `std::string`, whose short-string buffer lives inside the
object and cannot be wiped. The Argon2 table is a `SecureAllocator` vector that is locked when the limit
allows it and then zeroed.

**Errors unwind.** `errorexit` reports and throws `ExitError{code}`; `main` runs everything in one `try` and
returns the code (`bad_alloc` is error 7). Never call `exit` on an error path: it skips the destructors that wipe
keys, cipher state and data. Only `main` and the tests catch `ExitError`.

**No stdio for secrets.** The phrase is read straight into a `SecretBuf` and the key file through the same
wiped buffer; no library buffer keeps a copy. `decode_text` works in place for the same reason.

**The stack.** `lock_stack` touches and locks a 256 KiB window below `main` (halved down to 16 KiB under a
small limit), which covers every local of the program (keys, the eight DES key schedules of about 24 KiB
together or the seven AES key schedules of about 7 KiB, whitenings, pad states, hash blocks), and is never
unlocked. `scrub_stack` wipes the same window before
`main` returns, because which temporaries and spilled registers a compiler leaves behind cannot be audited
from the source. Then `exit_process` ends the process with `_exit`: the vector registers can still hold
plaintext (glibc copies through them) and exit-time code, such as the dynamic linker's resolver for a lazily
bound symbol, would save them on the stack after the wipe (@sec:te-3 has the
finding). A change near `scrub_stack` is followed by the residue test, several times.

**The secrets of format 5.3.0.** What exists for one container, and where it ends:

| Secret | Held in | Wiped by |
|---|---|---|
| K: the 64 bytes of the key file, or of Argon2 for a phrase | `KeyInput::key`; a local of `derive_keys_530`; the `SecretBuf` that `argon2` returns | `~KeyInput`; `wipe` before `derive_keys_530` returns; `wipe` and the allocator of the `SecretBuf` |
| The seven AES keys, the mask key, the MAC key, the mask of the length byte | `KeyMaterial530` | `~KeyMaterial530`, every member with `wipe` |
| The round keys of a layer: bit masks (portable code), or the round keys of the cipher and of its inverse (AES instructions) | `Aes128` | `~Aes128`, all three arrays, also the ones that are not in use; `setkey` wipes them before it sets a key, and wipes the expanded key it worked from |
| The eight whitening blocks | `SillyAesCipher::white_` | `~SillyAesCipher` |
| The HMAC states keyed with K, with the mask key and with the MAC key | `Hmac512`, two `Sha512` each | `~Sha512` |
| The tweak of a block; the bit planes and temporaries of a layer | locals of `tweaked_cbc` and `Aes128::layer` | `wipe` before the function returns |
| The tweaks that threads compute ahead for a file of 256 KiB or more; what such a thread leaves on its stack | the ring of `tweaked_cbc`, in locked memory; the stack of the thread | `locked_free`; the thread, before it ends (@sec:st-11-3) |
| The padding that `unpad64` removes | the data buffer | `wipe` in `unpad64` |

`test_primitives` checks what the destructors of `Aes128`, `SillyAesCipher` and `KeyMaterial530` leave: two
objects made with different keys must be the same bytes afterwards. The residue scan looks for these values
in the finished process (@sec:te-3).

**Best effort, silent.** Locking limits differ by system and distribution (macOS and Windows have small
defaults; Windows needs a larger working set first). Every hardening call may fail and is then ignored; the
tests skip below a limit. What cannot be locked (the data buffer, the 2 GiB table without a large limit)
can be swapped (`requirelock` or `SILLYDES_REQUIRE_LOCK=1` makes the table an error, level 15): encrypted swap is the remedy, and hibernation writes all of RAM whatever was locked.

**Process hardening** (@sec:rd-8 has the table): Linux and macOS set `RLIMIT_CORE` to 0;
Linux clears the dumpable flag, macOS calls `PT_DENY_ATTACH` and is signed with the hardened runtime. Windows
replaces the access lists of the process and of its main thread (and `start_thread` that of every other thread) by one entry that gives the owner only
`PROCESS_QUERY_LIMITED_INFORMATION`, `PROCESS_TERMINATE` and `SYNCHRONIZE` (thread: the matching thread rights), plus an OWNER
RIGHTS entry that grants `READ_CONTROL` only (so a debugger or dump tool of the same user cannot read it, and
the owner cannot rewrite the list), sets the mitigation policies for dynamic code, extension points (AppInit DLLs,
global hooks), remote images and child processes, switches off the crash dialog, and registers secret blocks
with Windows Error Reporting as excluded from dumps.

The strict handle check (an exception on an invalid
handle) is left out on purpose: the program closes each handle once, so the gain is
small and a crash is worse than a failed call. An administrator, root and (on Windows) the debug privilege
are not stopped; this is a mitigation, not a boundary. A user-only access list on output files was
decided against: they inherit the folder's list, as every program's files do.

**Build hardening** (`cmake/harden.cmake`; every flag is tried first and left out if the
compiler does not know it; `SILLYDES_HARDEN=OFF` turns it off). Linux: `-fstack-protector-strong`,
`-fstack-clash-protection`, `-fcf-protection=full` (x86-64) or `-mbranch-protection=standard` (arm64: PAC, and
the BTI marker where every input has it; never `-z force-bti`),
`-D_FORTIFY_SOURCE=3` (not in Debug, not with the sanitizers), PIE, `-z relro -z now -z noexecstack`.
macOS: stack protector, fortify 2, PIE by default, the signature. MinGW: stack protector, `--dynamicbase
--nxcompat --high-entropy-va`. MSVC: `/GS /sdl /guard:cf /Qspectre`, `/DYNAMICBASE /HIGHENTROPYVA
/NXCOMPAT /GUARD:CF /CETCOMPAT`. The `hardening` test reads the finished binary
(`cmake/check_hardening.cmake`), so a flag that was passed but did nothing fails.

**Constant time.** `value_barrier` (an empty asm on GCC and clang, a volatile read on MSVC) keeps the
compiler from turning masks into branches in `Des::setkey`, `ct_equal` (the MAC compare), `has_weak_key` and the
key file's hexadecimal decoding (`hex_digit`, branch-free, tested for every byte value). On arm64 CPUs that have it,
the data-independent timing mode (DIT) is switched on in `harden_process` for the main thread and in `start_thread` for every other:
`getauxval` on Linux, `sysctl hw.optional.arm.FEAT_DIT` on macOS, and on Windows arm64 (which has no way to ask) by trying the instruction under SEH.

The DES layers are bitsliced, with no
secret-dependent address or branch. So are the AES layers in the portable code, key expansion included: the
S-box and its inverse are circuits, and the quarter shuffle moves bytes between fixed places. The code for the AES instructions of the CPU has no table and no branch on key or data to begin with. SHA-512, in the portable code and with the SHA-512 instructions, is additions, XORs, rotations by fixed amounts and Boolean functions. The canonical form of a phrase is made with full
scans of the Unicode tables, masks and a sort whose comparisons are fixed (@sec:st-7-1), and so is the UTF-8 of a
line of a Windows console. Argon2i addresses
its memory independently of the phrase; Argon2id is not
constant-time, by design (@sec:ac-8). Verified for both formats with
Valgrind, a branch report and a timing test (@sec:te-5): measured, not proved.
