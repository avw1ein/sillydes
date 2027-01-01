# The structure of the program {#ch:structure}

The parts before this one describe the program as its user sees it (@part:program), the encryption scheme (@part:scheme) and the reasoning about its security (@part:security). This part describes the code, and this chapter opens it: it describes how the program is built and how data moves through it.

The chapter goes from the whole to the parts. @Sec:st-1 gives the overview: what a run does, the units of the code with their files, and the standard that each algorithm is implemented from. @Sec:st-2 has the layers and which unit calls which, and @sec:st-3 the classes, the structs and the free functions. @Sec:st-4 follows a run from the arguments to the output, and then one encryption and one decryption step by step. The chapters that follow stay with the code: @ch:code has the cipher, the file formats, the phrase and the error handling as they are programmed, @ch:platforms what differs between the systems and how the program is hardened, and @ch:maintaining the build and the notes for maintainers.

What this part leaves out is elsewhere in the book. For the cryptographic reasoning see @ch:aes-core (format 5.3.0), @ch:des-core (format 5.2.0) and [@ch:attacker; @ch:argument] (what holds for both formats); for usage see @part:program; for diagrams of one block passing through the cipher see @ch:pictures-530 (format 5.3.0) and @ch:pictures-520 (format 5.2.0); for the tests, the CI and what they cannot show see @ch:testing; for the threat model see @ch:threat-model, and for how to report a problem @ch:reporting.

## Overview {#sec:st-1}

SillyDES is a single-process command line tool written in C++11 for Linux, macOS and Windows (64-bit, x86-64 and arm64), with no third-party dependencies. Everything that differs between the systems is in one platform layer ([@sec:st-2; @sec:st-11]). It reads one input file completely into memory, transforms it, and writes one output file. There is no daemon, network access, or persistent state.

The program reads and writes two file formats, each named after the release that introduced it. Format 5.2.0 (DES layers) has eight DES layers on a block of 2048 bits; format 5.3.0 (AES-128 layers) has seven AES-128 layers on a block of 512 bits. Around the core both are the same scheme: CBC with a per-block tweak, a random salt and IV, HMAC-SHA-512 for the whitening, the tweak and the tag, and Argon2 for a phrase. Encryption writes format 5.3.0 unless the word `des` or `SILLYDES_DES=1` asks for format 5.2.0; decryption needs no word, because the file says which format it is (@sec:st-4-1).

A run is one command line. The table under it has the four actions and the steps of each.

```
sillydes act=e|d|em|dm in=FILE out=FILE key=KEYFILE | phrase [aes|des] [argon2i|argon2id] [requirelock] [allowweak]
```

| `act=` | Meaning | Steps |
|---|---|---|
| `e` | Encrypt, binary output | read, `seal`, write |
| `d` | Decrypt, binary input | read, `unseal`, write |
| `em` | Encrypt, e-mail text output | read, `seal`, `high2low`, write |
| `dm` | Decrypt, e-mail text input | read, `low2high`, `unseal`, write |

The code is split into small units, each with one job. Source files are in `src/`; the build is described in `CMakeLists.txt` and `CMakePresets.json`.

| Unit | Files | Responsibility |
|---|---|---|
| Entry point | `src/main.cpp` | Argument parsing (the arguments arrive as UTF-8 strings), orchestration, `bad_alloc` handling |
| Platform | `src/platform.h`, `src/platform_posix.cpp` (Linux, macOS), `src/platform_win32.cpp` (Windows) | Everything that needs an operating system and nothing else does: file calls, system random generator, same-file test, available memory, whether the CPU has the AES and the SHA-512 instructions (`cpu_has_aes`, `cpu_has_sha512`), the number of CPUs the process may use (`usable_cpus`), threads with a stack of their own (`start_thread`, `join_thread`), the environment variables that choose a format or a KDF (`des_requested`, `argon2i_requested`, `argon2id_requested`), process hardening, memory and stack locking, the wiping allocators' back end, messages, the phrase prompt without echo. No other file includes an OS header. Memory locking is `mlock` on Linux and macOS; on Windows it is `VirtualLock` after the working set has been raised, and secret blocks are registered with the Windows Error Reporting exclusion list so that crash dumps leave them out; macOS also refuses debuggers (`PT_DENY_ATTACH`); on Windows the access control list of the process keeps the owner's other processes from reading its memory and mitigation policies forbid dynamic code, extension points, remote images and child processes |
| Common | `src/common.h`, `src/common.cpp` | `Buf` and `SecretBuf` types with wiping allocators, the table of the formats (`Format`, `FormatInfo`, `format_info`, `format_of_magic`), the format and the KDF that are written when nothing asks (`DEFAULT_FORMAT`, `DEFAULT_KDF`), error messages and exits, `readfile` and `writefile`, size arithmetic that cannot wrap around |
| Versions | `src/version.h` | Program version; name and magic of each file format |
| Keys | `src/keys.h`, `src/keys.cpp` | Key file parser, phrase prompt, KDF parameter check, key derivation of both formats (`derive_keys`, `derive_keys_530`), the test for weak DES keys |
| Container | `src/container.h`, `src/container.cpp` | `seal` and `unseal`: the container of both formats, MAC, order of operations; which format goes with which keys and cipher |
| Cipher of format 5.2.0 | `src/sillydes_cipher.h`, `src/sillydes_cipher.cpp` | The 2048-bit wide-block cipher (eight DES layers, nibble swaps), tweak, CBC, padding |
| Cipher of format 5.3.0 | `src/sillyaes_cipher.h`, `src/sillyaes_cipher.cpp` | The 512-bit wide-block cipher (seven AES-128 layers, the quarter shuffle), tweak, CBC, padding |
| CBC with a tweak | `src/tweak_ring.h`, `src/tweak_ring.cpp` | The chain of both formats (`tweaked_cbc`), and the threads that compute the tweaks of a large file ahead of it (`tweak_workers`, @sec:st-5-3) |
| DES | `src/des.h`, `src/des.cpp`, `src/des_sbox_ct.h` | Single DES, bitsliced over the 32 words of a block, constant-time; the S-box circuits are generated by `tools/gen_des_sbox.cpp` |
| AES | `src/aes.h`, `src/aes.cpp`, `src/aes_sbox_ct.h`; `src/aes_hw.h`, `src/aes_x86.cpp`, `src/aes_arm.cpp` | AES-128, encryption and decryption, on the four words of a block. Two implementations that give the same bytes: a portable one, bitsliced and constant-time, with the S-box and its inverse as circuits; and one with the AES instructions of the CPU (AES-NI on x86-64, the ARMv8 Cryptography Extensions on arm64), used where the build and the CPU have them |
| Hashes | `src/sha512.h`, `src/blake2b.h` (+ `.cpp`); `src/sha512_simd.h`, `src/sha512_x86.cpp`, `src/sha512_arm.cpp` | SHA-512 with HMAC, whose compression function is portable code or, where the build and the CPU have them, the SHA-512 instructions of x86-64 or arm64, with the same result; BLAKE2b (RFC 7693) with Argon2's variable-length hash $H'$ |
| KDF | `src/kdf.h`, `src/kdf.cpp` | Argon2i and Argon2id (RFC 9106) and the memory check that precedes them |
| Armor | `src/armor.h`, `src/armor.cpp`, `src/crc32.h`, `src/crc32.cpp` | Binary to text conversion for e-mail, with CRC-32 |
| Text | `src/text.h`, `src/text.cpp`, `src/unicode_tables.h` | The canonical form of a phrase (UTF-8 check, Unicode normalisation, removal of invisible characters, at most 1000 characters), computed in constant time; the UTF-8 of a line of a Windows console; decoding of a key file or e-mail text that comes from another system. The tables are generated by `tools/gen_unicode.cpp` |
| Tests | `test/test_primitives.cpp`, `test/test_e2e.cpp`, `test/unicode_conformance.cpp`, `test/text_reference.cpp`, `test/ct_valgrind.cpp`, `test/ct_timing.cpp`, `tools/ct_branches.sh`, `test/fuzz_parsers.cpp` | Unit tests of primitives, end-to-end shell tests, the Unicode conformance check, the plain normaliser that the one of the program is compared with, the constant-time checks (Valgrind with secrets marked uninitialised, a statistical timing test, a branch report of the disassembly; run by the constant-time (`.github/workflows/constant-time.yml`) workflow), and the fuzzer of the code that reads the e-mail text, the container and the phrase |

Every cryptographic algorithm is implemented here from its standard; no cryptographic library is linked. The same holds for the Unicode normalisation of a phrase. The normative document for each one, and what it is checked against (by `test_primitives` unless stated otherwise):

| Algorithm | Standard | Implementation | Tested against |
|---|---|---|---|
| DES | FIPS 46-3 | `src/des.cpp`; S-boxes generated from the FIPS 46 tables into `src/des_sbox_ct.h` | FIPS 46 / SP 800-17 vectors; all 64 inputs of every S-box |
| AES-128 | FIPS 197 | `src/aes.cpp`; the S-box and its inverse as the circuits of Boyar and Peralta, written out gate for gate in `src/aes_sbox_ct.h`; the AES instructions in `src/aes_x86.cpp` and `src/aes_arm.cpp` | FIPS 197 appendix B and C.1 and SP 800-38A F.1.1, both directions; both circuits on all 256 bytes against the S-box computed from its definition; the portable code against the AES instructions on random keys and blocks |
| SHA-512 | FIPS 180-4 | `src/sha512.cpp`; the SHA-512 instructions in `src/sha512_x86.cpp` and `src/sha512_arm.cpp` | FIPS 180-4 vectors; the messages of 0 to 256 bytes against Python `hashlib`; the portable code against the instructions on random states and blocks |
| HMAC | RFC 2104 (FIPS 198-1) | `src/sha512.cpp` | RFC 4231 vectors |
| BLAKE2b | RFC 7693 | `src/blake2b.cpp` | RFC 7693 vectors, cross-checked with Python `hashlib` |
| Argon2i, Argon2id, $H'$ | RFC 9106 (version 0x13) | `src/kdf.cpp`, `src/blake2b.cpp` | RFC 9106 vectors and the reference implementation's vectors |
| CRC-32 | IEEE 802.3, as in zlib | `src/crc32.cpp` | Standard check value of `"123456789"` |
| Normalisation (NFKC) | Unicode Standard Annex #15, Unicode 18.0.0 | `src/text.cpp`; tables generated from the Unicode Character Database into `src/unicode_tables.h` | The complete `NormalizationTest.txt` of that version (`make unicode-check`); a fixed subset in `test_primitives`; in both, the plain normaliser of the tests (`test/text_reference.cpp`) |

## Layers and module dependencies {#sec:st-2}

The program is layered. Higher layers call lower ones; nothing calls upward.

In words: `main` drives everything. It asks `keys` for key input, `container` for sealing or unsealing, `armor` for text conversion, `common` for file I/O and the platform layer for the environment variables. `container` combines `keys` (key derivation) with the cipher of the format, `sillydes_cipher` for format 5.2.0 or `sillyaes_cipher` for format 5.3.0, and `sha512` (the MAC). `sillydes_cipher` uses `des` and `sillyaes_cipher` uses `aes` for the permutation layers, and both use `sha512` (HMAC) to generate whitening and tweaks and `tweak_ring` for the chain; `tweak_ring` uses the platform layer for the threads that compute the tweaks of a large file ahead, and `container` asks it how many CPUs the process may use (`usable_cpus`). `aes` has its S-box circuits in `aes_sbox_ct.h`, calls the code for the AES instructions of the CPU (`aes_x86.cpp` or `aes_arm.cpp`, declared in `aes_hw.h`) where the build has it, and asks the platform layer (`cpu_has_aes`) whether the CPU has them; `sha512` does the same with the code for the SHA-512 instructions (`sha512_x86.cpp` or `sha512_arm.cpp`, declared in `sha512_simd.h`) and `cpu_has_sha512`. `keys` uses `kdf` (Argon2i and Argon2id) for phrases, and `kdf` uses `blake2b`. `keys` and `armor` use `text` for what comes from outside as text: the phrase, the key file and the e-mail message. The platform layer is below everything else: `common`, `keys`, `kdf`, `aes`, `sha512`, `tweak_ring`, `container` and `main` call it, and it calls nothing of the program.

The three diagrams that follow show these dependencies. An arrow goes from the unit that calls to the unit that is called, and a unit that more than one diagram needs is drawn in each. The first has `main` and the units for the key input and for the e-mail text: `keys` with `kdf` and `blake2b`, `armor` with `crc32`, and `text`. What `container` calls is in the second.

```mermaid
flowchart TD
    main["main.cpp<br/>CLI and orchestration"]
    armor["armor<br/>high2low / low2high"]
    crc["crc32<br/>Crc32"]
    container["container<br/>seal / unseal"]
    keys["keys<br/>readkeyfile, getphrase,<br/>derive_keys, kdf_ok"]
    kdf["kdf<br/>argon2 (id, i)"]
    blake2b["blake2b<br/>Blake2b, blake2b_long"]
    text["text<br/>canonical_phrase, decode_text"]

    main --> armor
    main --> container
    main --> keys
    armor --> crc
    armor --> text
    keys --> text
    keys --> kdf
    kdf --> blake2b
```

The second has `container` and what it combines: `keys`, the cipher of each format with its layer cipher, and `sha512`. Under `aes` is the code for the AES instructions of the CPU.

```mermaid
flowchart TD
    container["container<br/>seal / unseal"]
    keys["keys<br/>readkeyfile, getphrase,<br/>derive_keys, kdf_ok"]
    cipher["sillydes_cipher<br/>SillyDesCipher, pad256<br/>(format 5.2.0)"]
    aescipher["sillyaes_cipher<br/>SillyAesCipher, quarter_shuffle, pad64<br/>(format 5.3.0)"]
    des["des<br/>Des"]
    aes["aes<br/>Aes128"]
        aeshw["aes_x86, aes_arm<br/>the AES instructions of the CPU"]
    ring["tweak_ring<br/>tweaked_cbc, tweak_workers"]
    sha512ins["sha512_x86, sha512_arm<br/>the SHA-512 instructions of the CPU"]
    sha512["sha512<br/>Sha512, Hmac512"]

    container --> keys
    container --> cipher
    container --> aescipher
    container --> sha512
    keys --> sha512
    cipher --> des
    cipher --> sha512
    aescipher --> aes
    aescipher --> sha512
    aes --> aeshw
    cipher --> ring
    aescipher --> ring
    sha512 --> sha512ins
```

The third has the arrows to `common` and to the platform layer. `common` is used by almost everything and is omitted from some arrows below for readability.

```mermaid
flowchart LR
    main["main.cpp<br/>CLI and orchestration"]
    container["container<br/>seal / unseal"]
    keys["keys<br/>readkeyfile, getphrase,<br/>derive_keys, kdf_ok"]
    cipher["sillydes_cipher<br/>SillyDesCipher, pad256<br/>(format 5.2.0)"]
    aescipher["sillyaes_cipher<br/>SillyAesCipher, quarter_shuffle, pad64<br/>(format 5.3.0)"]
    aes["aes<br/>Aes128"]
    kdf["kdf<br/>argon2 (id, i)"]
    text["text<br/>canonical_phrase, decode_text"]
    common["common<br/>Buf, SecretBuf, the formats, file I/O,<br/>randbytes, errorexit"]
    platform["platform<br/>files, random numbers, memory, hardening,<br/>cpu_has_aes, cpu_has_sha512, threads,<br/>environment variables"]

    main --> common
    main --> platform
    aes --> platform
    sha512 --> platform
    ring --> platform
    kdf --> platform
    container --> common
    cipher --> common
    aescipher --> common
    keys --> common
    keys --> platform
    text --> common
    common --> platform
```

## Class and data model {#sec:st-3}

Most units are free functions; the stateful parts are small classes and structs.

In words: each format has its cipher class. `SillyDesCipher` is the cipher of format 5.2.0. At construction it expands the eight DES keys (one `Des` each), computes nine 256-byte whitening blocks and stores an `Hmac512` object keyed with all key bytes, which is later used to compute the per-block tweak.

`SillyAesCipher` is the cipher of format 5.3.0. At construction it expands the seven AES keys (one `Aes128` each), keys an `Hmac512` object with the mask key and computes eight 64-byte whitening blocks with it; the same object later computes the per-block tweak. An `Aes128` keeps the round keys of the code that runs and no others: as bit masks over the four words for the portable code, or as the round keys of FIPS 197 and of the equivalent inverse cipher for the AES instructions of the CPU.

`KeyInput` carries what the user supplied (a phrase, or the eight keys of a key file, 64 bytes); `KeyMaterial` (format 5.2.0) and `KeyMaterial530` (format 5.3.0) are what is left after derivation (the cipher keys, in format 5.3.0 the mask key, the MAC key and a length mask). `KdfParams` are the Argon2 parameters and the variant (Argon2id or Argon2i), stored in the file header. `Format` names a format, and `FormatInfo` is what the container needs to know about it.

The class diagram is in three parts. The first has the cipher class of each format and the classes that it is made of.

```mermaid
classDiagram
    class SillyDesCipher {
        -Des des_[8]
        -uint8 white_[9][256]
        -Hmac512 tweakmac_
        -uint8 salt_[16]
        +SillyDesCipher(key, salt)
        +encrypt_block(b) void
        +decrypt_block(b) void
        +tweak(index, out) void
        +cbc_encrypt(p, n, iv, workers) void
        +cbc_decrypt(p, n, iv, workers) void
    }
    class Des {
        -uint32 ks_[16][48]
        +setkey(key) void
        +layer(b256, encrypt) void
        +block(block, encrypt) void
    }
    class SillyAesCipher {
        -Aes128 aes_[7]
        -uint8 white_[8][64]
        -Hmac512 maskmac_
        +SillyAesCipher(aeskey, maskkey)
        +encrypt_block(b) void
        +decrypt_block(b) void
        +tweak(index, out) void
        +cbc_encrypt(p, n, iv, workers) void
        +cbc_decrypt(p, n, iv, workers) void
    }
    class Aes128 {
        -uint64 ks_[11][8]
        -uint8 rk_[11][16]
        -uint8 dk_[11][16]
        -bool hardware_
        +setkey(key) void
        +setkey(key, hardware) void
        +layer(b64, encrypt) void
        +block(block, encrypt) void
        +hardware_available() bool$
    }
    class Sha512 {
        +uint64 h[8]
        +uint8 buf[128]
        +update(p, n) void
        +final(out) void
    }
    class Hmac512 {
        +Sha512 inner
        +Sha512 outer
        +mac(msg, n, out) void
    }

    SillyDesCipher *-- "8" Des
    SillyDesCipher *-- Hmac512
    SillyAesCipher *-- "7" Aes128
    SillyAesCipher *-- Hmac512
    Hmac512 *-- "2" Sha512
```

The second has `KeyInput`, `KdfParams` and the two structs of key material: what is derived from what, by which function, and which members go into which cipher. The two cipher classes are drawn by name only; their members are in the first part.

```mermaid
classDiagram
    class KeyInput {
        +bool usephrase
        +bool require_lock
        +bool allow_weak
        +SecretBuf phrase
        +uint8 key[8][8]
    }
    class KeyMaterial {
        +uint8 key[8][8]
        +uint8 mackey[64]
        +uint8 lenmask
    }
    class KeyMaterial530 {
        +uint8 aeskey[7][16]
        +uint8 maskkey[64]
        +uint8 mackey[64]
        +uint8 lenmask
    }
    class KdfParams {
        +uint32 logm
        +uint32 t
        +uint32 p
        +uint32 variant
    }
    class SillyDesCipher
    class SillyAesCipher

    KeyInput ..> KeyMaterial : derive_keys
    KeyMaterial <.. KdfParams : derive_keys
    KeyMaterial ..> SillyDesCipher : key
    KeyInput ..> KeyMaterial530 : derive_keys_530
    KeyMaterial530 <.. KdfParams : derive_keys_530
    KeyMaterial530 ..> SillyAesCipher : aeskey, maskkey
```

The third has the three classes that the diagram relates to no other.

```mermaid
classDiagram
    class Blake2b {
        +uint64 h[8]
        +uint8 buf[128]
        +size_t outlen
        +update(p, n) void
        +final(out) void
    }
    class Crc32 {
        -uint32 reg_
        +update(b) void
        +value() uint32
    }
    class FormatInfo {
        +char* name
        +char* magic
        +size_t block_len
        +size_t iv_len
        +size_t hdr_len
    }
```

The formats. `enum Format` in `src/common.h` has `FORMAT_520` and `FORMAT_530`, and `format_info(format)` gives the `FormatInfo` of one, a row of the table `FORMATS` in `src/common.cpp`. `format_of_magic` says which format the first four bytes of a container are the magic of, or that they are the magic of none.

::: whole

| | `FORMAT_520` | `FORMAT_530` |
|---|---|---|
| `name` (hashed into the keys, written in the e-mail tags) | `FORMAT_NAME_520`, `"SillyDES 5.2.0"` | `FORMAT_NAME_530`, `"SillyDES 5.3.0"` |
| `magic` | `MAGIC_520`: `S D 05 20` | `MAGIC_530`: `S D 05 30` |
| `block_len` | 256 | 64 |
| `iv_len` (one block; at most `MAX_IV_LEN`) | 256 | 64 |
| `hdr_len` (magic, four KDF bytes, salt, IV) | 280 | 88 |
| Layers of the core | `NL` = 8, DES | `AES_LAYERS` = 7, AES-128 |

:::

Three constants of `src/common.h` say what encryption writes when nothing asks: `DEFAULT_FORMAT` is `FORMAT_530`; `DEFAULT_KDF` is `ARGON2I_KDF`, what a phrase goes through; `KEYFILE_KDF` is `ARGON2ID_KDF`, the four KDF bytes of a container made with a key file, for which no KDF runs (@sec:st-6-1).

`src/container.cpp` ties a format to its keys and its cipher with two small structs that have the same members. `Scheme520` holds a `KeyMaterial` from `derive_keys`, refuses weak DES keys in `check_keys`, encrypts with `pad256` and `SillyDesCipher` and unpads with `unpad256`. `Scheme530` holds a `KeyMaterial530` from `derive_keys_530`, has an empty `check_keys` (AES-128 has no key that is refused), encrypts with `pad64` and `SillyAesCipher` and unpads with `unpad64`. The container around them is written once, as the templates `seal_as<Scheme>` and `unseal_as<Scheme>`, which take every length from the `FormatInfo`; `seal` and `unseal` are a `switch` on the format that calls the template with the scheme of that format.

Free functions by unit:

| Unit | Functions |
|---|---|
| common | `Buf` and `SecretBuf` with their wiping allocators, `format_info`, `format_of_magic`, `readfile`, `readsecretfile`, `writefile`, `randbytes`, `wipe`, `ct_equal`, `value_barrier`, `checked_add`, `checked_mul`, `errorexit` and `ExitError`; global `errarg` names the file or argument the next error message refers to |
| platform (`platform_posix.cpp` for Linux and macOS, `platform_win32.cpp` for Windows) | `secure_zero`, `os_random`, `open_input`, `read_input`, `open_output`, `write_output`, `close_file`, `same_file`, `readable_by_others`, `available_memory`, `cpu_has_aes`, `cpu_has_sha512`, `usable_cpus`, `harden_process`, `exit_process`, `lock_memory`, `secret_map`, `lock_stack`, `scrub_stack`, `start_thread`, `join_thread`, `pause_cpu`, `yield_thread`, `nap_thread`, `secure_alloc`, `locked_alloc` (and their `free`), `write_message`, `stdin_is_terminal`, `read_secret_line`, and one function for each environment variable: `lock_required`, `argon2i_requested`, `argon2id_requested`, `des_requested`, `weak_keys_allowed` |
| keys | `readkeyfile`, `getphrase(confirm)`, `kdf_ok`, `kdf_written`, `derive_keys`, `derive_keys_530`, `has_weak_key`, `hex_digit` |
| container | `seal`, `unseal` |
| sillydes_cipher | `pad256`, `unpad256` |
| sillyaes_cipher | `quarter_shuffle`, `pad64`, `unpad64` |
| tweak_ring | `tweaked_cbc`, `tweak_workers` |
| aes | `aes_sbox`, `aes_inv_sbox` (the circuits of `aes_sbox_ct.h`); `aes_hw_encrypt`, `aes_hw_decrypt`, `aes_hw_inverse_keys` (`aes_hw.h`, in `aes_x86.cpp` and `aes_arm.cpp`) |
| kdf | `argon2` (`argon2id` is the same with the variant fixed) |
| blake2b | `blake2b_long` |
| armor | `high2low`, `low2high` |

## Program flow {#sec:st-4}

This section follows the program as it runs: first the top level, from the arguments to the output, and then `seal` and `unseal`, each as a sequence of calls.

### Top level {#sec:st-4-1}

`main` first calls `harden_process`, which sets the core-file limit to zero and clears the dumpable flag, so a crash leaves no core file and other processes of the same user cannot attach a debugger or read the process memory, and then `lock_stack`, which locks a window of stack in RAM; when everything has returned it calls `scrub_stack`, which wipes the same window, so that temporaries and spilled registers the compiler left behind are gone too, and then `exit_process`, which ends the process with `_exit`: the vector registers can still hold plaintext (glibc copies through them), and exit-time code, such as the dynamic linker resolving a library symbol, would save them on the stack after the wipe.

(These are functions of the platform layer, `src/platform.h`; the Linux versions are described here. On macOS `harden_process` sets the core-file limit and calls `ptrace(PT_DENY_ATTACH)`, and the build is signed with the hardened runtime. On Windows `wmain` converts the arguments to UTF-8 and calls `run`; `harden_process` replaces the access list of the process by one that leaves the owner no right to read its memory, sets four process mitigation policies and switches off the crash dialog, and `lock_stack`, the locking of pages, the exclusion from crash dumps and the memory check use `VirtualLock`, the working-set size, Windows Error Reporting and the job-object limit. @Sec:rd-8 has the table.)

`main` runs everything else inside one `try` block (see @sec:st-8). It then parses the arguments: the four that every run needs (`act=`, `in=`, `out=`, and `key=` or `phrase`) and at most one word of each of the four optional kinds (the format, `aes` or `des`; the phrase KDF, `argon2i` or `argon2id`; `requirelock`; `allowweak`), so four to eight in all. Any other count is error 3, an unknown option error 4, a duplicate error 9 and a missing argument error 10; two words of one kind that ask for different things (`aes` with `des`, `argon2i` with `argon2id`) are error 9 too, and so is `phrase` together with `key=`, where the key file would not be used; a KDF word when encrypting with a key file is error 10.

It then decides what an encryption writes (below), obtains key input, rejects an input that is the same file as the output (`same_file`: by name, and by device and inode on Linux, so links and other spellings count too), reads the key file, warns on stderr when its mode lets other users read it (`readable_by_others`; the run goes on and the exit code is unchanged), reads the input and runs the selected pipeline. Output is written last and only if everything before it succeeded.

The flow is drawn in two diagrams. Each has two columns and is read down the left column and then down the right one: the decision at the foot of a column is the decision at the head of the next. The first diagram goes from the start to the test whether the input and the output are the same file.

```mermaid
flowchart TD
    start(["start"]) --> noargs{"no arguments?"}
    noargs -- yes --> usage["print usage, exit 3"]
    noargs -- no --> parse["parse_args<br/>exit 3, 4, 9 or 10 on error"]
    parse --> choose["format and KDF to write<br/>exit 10: allowweak when encrypting<br/>in another format than 5.2.0"]
    choose --> usephrase1{"phrase option?"}
    usephrase{"phrase option?"} -- yes --> getphrase["getphrase(confirm = encrypting)"]
    usephrase -- no --> same
    getphrase --> same{"in and out are<br/>the same file?"}
    same -- yes --> e6["exit 6"]
    same -- no --> haskey{"key= given?"}
```

The second goes from the key file to the end of the run.

```mermaid
flowchart TD
    haskey{"key= given?"} -- yes --> readkey["readkeyfile, exit 5 if faulty<br/>warning if others can read it"]
    haskey -- no --> read
    readkey --> read["readfile(in), exit 1 on error"]
    read --> enc1{"encrypting?"}
    enc{"encrypting?"} -- yes --> seal["seal"]
    seal --> emE{"e-mail style?"}
    emE -- yes --> h2l["high2low"]
    emE -- no --> write
    h2l --> write
    enc -- no --> emD{"e-mail style?"}
    emD -- yes --> l2h["low2high<br/>exit 8, 11 or 12 on error"]
    emD -- no --> unseal
    l2h --> unseal["unseal<br/>exit 13 on any failure"]
    unseal --> write["writefile(out), exit 2 on error"]
    write --> done(["exit 0"])
```

What an encryption writes is decided in `run` before anything is asked or read. The first line that applies counts: a word goes before a variable, and a variable counts only when its value is exactly `1`.

| | In this order |
|---|---|
| Format | the word `des`: format 5.2.0; the word `aes`: format 5.3.0; `SILLYDES_DES=1` (`des_requested` of the platform layer): format 5.2.0; otherwise `DEFAULT_FORMAT`, which is format 5.3.0 |
| Phrase KDF | the word `argon2i`: `ARGON2I_KDF`; the word `argon2id`: `ARGON2ID_KDF`; `SILLYDES_ARGON2I=1` (`argon2i_requested`): `ARGON2I_KDF`; `SILLYDES_ARGON2ID=1` (`argon2id_requested`): `ARGON2ID_KDF`; otherwise `DEFAULT_KDF`, which is Argon2i. With a key file no KDF runs: the variables are ignored and the four KDF bytes of the container are `KEYFILE_KDF` |

`allowweak` belongs to format 5.2.0, the one with DES keys. When encrypting in another format the word is error 10, with `des` named as what is missing; `SILLYDES_ALLOW_WEAK=1` is no error there, it has nothing to act on.

Decryption follows the file and needs none of these words; one that is given is checked for duplicates and contradictions like any other and then ignored, and so are the variables. A binary container says its format in its magic: `unseal` looks it up with `format_of_magic`, and a magic of no format is error 13. An e-mail text says it a second time: `low2high` reports the format that its BEGIN and END lines name, `run` passes that to `unseal` as `tagged`, and a container whose magic is of another format than its tag lines is error 13. The KDF variant and its parameters come from header bytes 4 to 7, which must be one of the two sets that encryption writes (@sec:st-6-1).

Out-of-memory (`std::bad_alloc`) anywhere between reading and writing is caught in `main` and reported as error 7. In phrase mode `argon2` checks beforehand, with `available_memory()` of the platform layer, that the machine has the memory that the KDF parameters ask for (2 GiB for what the program writes) and exits with error 7 itself, because Linux would otherwise grant the allocation and kill the process later; Windows commits the arena at once, and macOS only estimates what is free.

### Encryption sequence {#sec:st-4-2}

In words: `seal` is given the format and the KDF parameters. It draws a random 16-byte salt and a random IV of one block (256 bytes in format 5.2.0, 64 bytes in format 5.3.0), derives the key material (for a phrase through Argon2; for a key file through HMAC-SHA-512, @sec:st-5-1), builds the cipher of the format, pads the plaintext to a multiple of the block, encrypts in CBC mode, assembles the header, ciphertext and finally appends an HMAC-SHA-512 tag over everything before it (encrypt-then-MAC). The steps and their order are the same for both formats (`seal_as` in `container.cpp`); what differs is named in the diagrams.

The sequence is drawn in two diagrams. The first goes from the call of `seal` to the keys of the container.

```mermaid
sequenceDiagram
    participant M as main
    participant C as container<br/>(seal)
    participant R as common<br/>(randbytes)
    participant K as keys<br/>(derive_keys,<br/>derive_keys_530)

    M->>C: seal(data, keys,<br/>format, kdf)
    C->>R: randbytes(salt, 16)
    C->>R: randbytes(iv, one block)
    Note over C: exit 14 if salt<br/>or IV is all zero
    C->>K: derive_keys (5.2.0) or<br/>derive_keys_530 (5.3.0)<br/>with keys, salt, kdf
    K-->>C: KeyMaterial (key, mackey, lenmask)<br/>or KeyMaterial530 (aeskey,<br/>maskkey, mackey, lenmask)
    Note over C: 5.2.0 only,<br/>exit 16 if a DES<br/>key is weak and<br/>allow_weak is<br/>not set
```

The salt and the IV are drawn inside `seal` and nowhere else; no interface lets a caller supply them, and `seal` exits with error 14 if the random source fails or returns an all-zero value. This is an invariant of the design, not a convenience: the cipher's security argument needs every block to be encrypted by a permutation instance that is never used again, and the fresh salt is what separates the instances of one file from those of every other file (see @sec:ac-6-1).

The second diagram goes on from the keys to the finished container.

```mermaid
sequenceDiagram
    participant M as main
    participant C as container<br/>(seal)
    participant O as SillyDesCipher or<br/>SillyAesCipher
    participant H as Hmac512

    C->>C: reserve room for header,<br/>padding and tag
    C->>O: construct(key, salt) in 5.2.0,<br/>construct(aeskey, maskkey)<br/>in 5.3.0
    Note over O: 5.2.0 has 8 key<br/>schedules and 9<br/>whitening blocks<br/>(36 HMACs)
    Note over O: 5.3.0 has 7 key<br/>schedules and 8<br/>whitening blocks<br/>(8 HMACs)
    C->>O: pad256 or pad64(data, lenmask)<br/>then cbc_encrypt(data, iv),<br/>both in place
    loop each block i
        O->>O: tweak(i), XOR chain and tweak,<br/>encrypt_block, XOR tweak
    end
    C->>C: insert header (magic, kdf<br/>params, salt, iv) in front
    C->>H: mac(header and ciphertext) with mackey
    H-->>C: 64-byte tag
    C->>C: append tag
    C-->>M: data holds the container
```

### Decryption sequence {#sec:st-4-3}

In words: `unseal` first reads the format from the magic number (@sec:st-4-1), then validates the size against the header and the block of that format and checks the KDF parameters against hard limits, because those bytes are not yet authenticated. It derives the keys of the format, recomputes the HMAC over the whole file except the tag and compares it in constant time. Only if the tag matches does it decrypt. Every failure before decryption gives the same error 13, so an attacker learns nothing about which check failed.

The sequence is drawn in two diagrams. The first has everything up to the comparison of the tag.

```mermaid
sequenceDiagram
    participant M as main
    participant U as container<br/>(unseal)
    participant K as keys<br/>(derive_keys,<br/>derive_keys_530)
    participant H as Hmac512

    M->>U: unseal(data, keys, tagged)
    U->>U: format_of_magic gives the format,<br/>which must be the tagged one<br/>if there is one
    U->>U: check size (header, at least one block,<br/>a multiple of the block, tag)
    U->>U: kdf_written(params from header)
    alt any check fails
        U-->>M: exit 13
    end
    U->>K: derive_keys (5.2.0) or<br/>derive_keys_530 (5.3.0)<br/>with keys, salt, kdf
    K-->>U: KeyMaterial or<br/>KeyMaterial530
    U->>H: mac(data without tag)
    H-->>U: expected tag
    U->>U: constant-time compare<br/>with stored tag
    alt tag differs
        U-->>M: exit 13
    end
```

The second has what follows when the tag matches.

```mermaid
sequenceDiagram
    participant M as main
    participant U as container<br/>(unseal)
    participant O as SillyDesCipher or<br/>SillyAesCipher

    U->>O: construct(key, salt) in 5.2.0,<br/>construct(aeskey, maskkey) in 5.3.0
    U->>O: cbc_decrypt(ciphertext part<br/>of data, iv), in place
    U->>U: slide plaintext over the header,<br/>wipe stale tail and tag
    U->>U: unpad256 or unpad64(data, lenmask),<br/>wiping the padding
    U-->>M: data holds the plaintext
```
