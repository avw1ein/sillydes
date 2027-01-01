# SillyDES 5.4.0: software structure and flow

This document describes how the program is built and how data moves through it. For the cryptographic reasoning see [ANALYSIS.md](ANALYSIS.md) (format 5.3.0), [ANALYSIS-5.2.0.md](ANALYSIS-5.2.0.md) (format 5.2.0) and [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md) (what holds for both formats); for usage see [README.md](README.md); for diagrams of one block passing through the cipher see [VISUALIZATION.md](VISUALIZATION.md) (format 5.3.0) and [VISUALIZATION-5.2.0.md](VISUALIZATION-5.2.0.md) (format 5.2.0); for the tests, the CI and what they cannot show see [TESTING.md](TESTING.md); for the threat model and how to report a problem see [SECURITY.md](SECURITY.md).

## 1. Overview

SillyDES is a single-process command line tool written in C++11 for Linux, macOS and Windows (64-bit, x86-64 and arm64), with no third-party dependencies. Everything that differs between the systems is in one platform layer (sections 2 and 11). It reads one input file completely into memory, transforms it, and writes one output file. There is no daemon, network access, or persistent state.

The program reads and writes two file formats, each named after the release that introduced it. Format 5.2.0 (DES layers) has eight DES layers on a block of 2048 bits; format 5.3.0 (AES-128 layers) has seven AES-128 layers on a block of 512 bits. Around the core both are the same scheme: CBC with a per-block tweak, a random salt and IV, HMAC-SHA-512 for the whitening, the tweak and the tag, and Argon2 for a phrase. Encryption writes format 5.3.0 unless the word `des` or `SILLYDES_DES=1` asks for format 5.2.0; decryption needs no word, because the file says which format it is (section 4.1).

```
sillydes act=e|d|em|dm in=FILE out=FILE key=KEYFILE | phrase [aes|des] [argon2i|argon2id] [requirelock] [allowweak]
```

| `act=` | Meaning | Steps |
|---|---|---|
| `e` | Encrypt, binary output | read, `seal`, write |
| `d` | Decrypt, binary input | read, `unseal`, write |
| `em` | Encrypt, e-mail text output | read, `seal`, `high2low`, write |
| `dm` | Decrypt, e-mail text input | read, `low2high`, `unseal`, write |

The code is split into small units, each with one job. Source files are in [src/](src/); the build is described in [CMakeLists.txt](CMakeLists.txt) and [CMakePresets.json](CMakePresets.json).

| Unit | Files | Responsibility |
|---|---|---|
| Entry point | [main.cpp](src/main.cpp) | Argument parsing (the arguments arrive as UTF-8 strings), orchestration, `bad_alloc` handling |
| Platform | [platform.h](src/platform.h), [platform_posix.cpp](src/platform_posix.cpp) (Linux, macOS), [platform_win32.cpp](src/platform_win32.cpp) (Windows) | Everything that needs an operating system and nothing else does: file calls, system random generator, same-file test, available memory, whether the CPU has the AES and the SHA-512 instructions (`cpu_has_aes`, `cpu_has_sha512`), the number of CPUs the process may use (`usable_cpus`), threads with a stack of their own (`start_thread`, `join_thread`), the environment variables that choose a format or a KDF (`des_requested`, `argon2i_requested`, `argon2id_requested`), process hardening, memory and stack locking, the wiping allocators' back end, messages, the phrase prompt without echo. No other file includes an OS header. Memory locking is `mlock` on Linux and macOS; on Windows it is `VirtualLock` after the working set has been raised, and secret blocks are registered with the Windows Error Reporting exclusion list so that crash dumps leave them out; macOS also refuses debuggers (`PT_DENY_ATTACH`); on Windows the access control list of the process keeps the owner's other processes from reading its memory and mitigation policies forbid dynamic code, extension points, remote images and child processes |
| Common | [common.h](src/common.h), [common.cpp](src/common.cpp) | `Buf` and `SecretBuf` types with wiping allocators, the table of the formats (`Format`, `FormatInfo`, `format_info`, `format_of_magic`), the format and the KDF that are written when nothing asks (`DEFAULT_FORMAT`, `DEFAULT_KDF`), error messages and exits, `readfile` and `writefile`, size arithmetic that cannot wrap around |
| Versions | [version.h](src/version.h) | Program version; name and magic of each file format |
| Keys | [keys.h](src/keys.h), [keys.cpp](src/keys.cpp) | Key file parser, phrase prompt, KDF parameter check, key derivation of both formats (`derive_keys`, `derive_keys_530`), the test for weak DES keys |
| Container | [container.h](src/container.h), [container.cpp](src/container.cpp) | `seal` and `unseal`: the container of both formats, MAC, order of operations; which format goes with which keys and cipher |
| Cipher of format 5.2.0 | [sillydes_cipher.h](src/sillydes_cipher.h), [sillydes_cipher.cpp](src/sillydes_cipher.cpp) | The 2048-bit wide-block cipher (eight DES layers, nibble swaps), tweak, CBC, padding |
| Cipher of format 5.3.0 | [sillyaes_cipher.h](src/sillyaes_cipher.h), [sillyaes_cipher.cpp](src/sillyaes_cipher.cpp) | The 512-bit wide-block cipher (seven AES-128 layers, the quarter shuffle), tweak, CBC, padding |
| CBC with a tweak | [tweak_ring.h](src/tweak_ring.h), [tweak_ring.cpp](src/tweak_ring.cpp) | The chain of both formats (`tweaked_cbc`), and the threads that compute the tweaks of a large file ahead of it (`tweak_workers`, section 5.3) |
| DES | [des.h](src/des.h), [des.cpp](src/des.cpp), [des_sbox_ct.h](src/des_sbox_ct.h) | Single DES, bitsliced over the 32 words of a block, constant-time; the S-box circuits are generated by [tools/gen_des_sbox.cpp](tools/gen_des_sbox.cpp) |
| AES | [aes.h](src/aes.h), [aes.cpp](src/aes.cpp), [aes_sbox_ct.h](src/aes_sbox_ct.h); [aes_hw.h](src/aes_hw.h), [aes_x86.cpp](src/aes_x86.cpp), [aes_arm.cpp](src/aes_arm.cpp) | AES-128, encryption and decryption, on the four words of a block. Two implementations that give the same bytes: a portable one, bitsliced and constant-time, with the S-box and its inverse as circuits; and one with the AES instructions of the CPU (AES-NI on x86-64, the ARMv8 Cryptography Extensions on arm64), used where the build and the CPU have them |
| Hashes | [sha512.h](src/sha512.h), [blake2b.h](src/blake2b.h) (+ `.cpp`); [sha512_simd.h](src/sha512_simd.h), [sha512_x86.cpp](src/sha512_x86.cpp), [sha512_arm.cpp](src/sha512_arm.cpp) | SHA-512 with HMAC, whose compression function is portable code or, where the build and the CPU have them, the SHA-512 instructions of x86-64 or arm64, with the same result; BLAKE2b (RFC 7693) with Argon2's variable-length hash $H'$ |
| KDF | [kdf.h](src/kdf.h), [kdf.cpp](src/kdf.cpp) | Argon2i and Argon2id (RFC 9106) and the memory check that precedes them |
| Armor | [armor.h](src/armor.h), [armor.cpp](src/armor.cpp), [crc32.h](src/crc32.h), [crc32.cpp](src/crc32.cpp) | Binary to text conversion for e-mail, with CRC-32 |
| Text | [text.h](src/text.h), [text.cpp](src/text.cpp), [unicode_tables.h](src/unicode_tables.h) | The canonical form of a phrase (UTF-8 check, Unicode normalisation, removal of invisible characters, at most 1000 characters), computed in constant time; the UTF-8 of a line of a Windows console; decoding of a key file or e-mail text that comes from another system. The tables are generated by [tools/gen_unicode.cpp](tools/gen_unicode.cpp) |
| Tests | [test_primitives.cpp](test/test_primitives.cpp), [test_e2e.cpp](test/test_e2e.cpp), [unicode_conformance.cpp](test/unicode_conformance.cpp), [text_reference.cpp](test/text_reference.cpp), [ct_valgrind.cpp](test/ct_valgrind.cpp), [ct_timing.cpp](test/ct_timing.cpp), [ct_branches.sh](tools/ct_branches.sh), [fuzz_parsers.cpp](test/fuzz_parsers.cpp) | Unit tests of primitives, end-to-end shell tests, the Unicode conformance check, the plain normaliser that the one of the program is compared with, the constant-time checks (Valgrind with secrets marked uninitialised, a statistical timing test, a branch report of the disassembly; run by the [constant-time](.github/workflows/constant-time.yml) workflow), and the fuzzer of the code that reads the e-mail text, the container and the phrase |

Every cryptographic algorithm is implemented here from its standard; no cryptographic library is linked. The same holds for the Unicode normalisation of a phrase. The normative document for each one, and what it is checked against (by `test_primitives` unless stated otherwise):

| Algorithm | Standard | Implementation | Tested against |
|---|---|---|---|
| DES | FIPS 46-3 | [des.cpp](src/des.cpp); S-boxes generated from the FIPS 46 tables into [des_sbox_ct.h](src/des_sbox_ct.h) | FIPS 46 / SP 800-17 vectors; all 64 inputs of every S-box |
| AES-128 | FIPS 197 | [aes.cpp](src/aes.cpp); the S-box and its inverse as the circuits of Boyar and Peralta, written out gate for gate in [aes_sbox_ct.h](src/aes_sbox_ct.h); the AES instructions in [aes_x86.cpp](src/aes_x86.cpp) and [aes_arm.cpp](src/aes_arm.cpp) | FIPS 197 appendix B and C.1 and SP 800-38A F.1.1, both directions; both circuits on all 256 bytes against the S-box computed from its definition; the portable code against the AES instructions on random keys and blocks |
| SHA-512 | FIPS 180-4 | [sha512.cpp](src/sha512.cpp); the SHA-512 instructions in [sha512_x86.cpp](src/sha512_x86.cpp) and [sha512_arm.cpp](src/sha512_arm.cpp) | FIPS 180-4 vectors; the messages of 0 to 256 bytes against Python `hashlib`; the portable code against the instructions on random states and blocks |
| HMAC | RFC 2104 (FIPS 198-1) | [sha512.cpp](src/sha512.cpp) | RFC 4231 vectors |
| BLAKE2b | RFC 7693 | [blake2b.cpp](src/blake2b.cpp) | RFC 7693 vectors, cross-checked with Python `hashlib` |
| Argon2i, Argon2id, $H'$ | RFC 9106 (version 0x13) | [kdf.cpp](src/kdf.cpp), [blake2b.cpp](src/blake2b.cpp) | RFC 9106 vectors and the reference implementation's vectors |
| CRC-32 | IEEE 802.3, as in zlib | [crc32.cpp](src/crc32.cpp) | Standard check value of `"123456789"` |
| Normalisation (NFKC) | Unicode Standard Annex #15, Unicode 18.0.0 | [text.cpp](src/text.cpp); tables generated from the Unicode Character Database into [unicode_tables.h](src/unicode_tables.h) | The complete `NormalizationTest.txt` of that version (`make unicode-check`); a fixed subset in `test_primitives`; in both, the plain normaliser of the tests ([text_reference.cpp](test/text_reference.cpp)) |

## 2. Layers and module dependencies

The program is layered. Higher layers call lower ones; nothing calls upward. `common` is used by almost everything and is omitted from some arrows below for readability.

In words: `main` drives everything. It asks `keys` for key input, `container` for sealing or unsealing, `armor` for text conversion, `common` for file I/O and the platform layer for the environment variables. `container` combines `keys` (key derivation) with the cipher of the format, `sillydes_cipher` for format 5.2.0 or `sillyaes_cipher` for format 5.3.0, and `sha512` (the MAC). `sillydes_cipher` uses `des` and `sillyaes_cipher` uses `aes` for the permutation layers, and both use `sha512` (HMAC) to generate whitening and tweaks and `tweak_ring` for the chain; `tweak_ring` uses the platform layer for the threads that compute the tweaks of a large file ahead, and `container` asks it how many CPUs the process may use (`usable_cpus`). `aes` has its S-box circuits in `aes_sbox_ct.h`, calls the code for the AES instructions of the CPU (`aes_x86.cpp` or `aes_arm.cpp`, declared in `aes_hw.h`) where the build has it, and asks the platform layer (`cpu_has_aes`) whether the CPU has them; `sha512` does the same with the code for the SHA-512 instructions (`sha512_x86.cpp` or `sha512_arm.cpp`, declared in `sha512_simd.h`) and `cpu_has_sha512`. `keys` uses `kdf` (Argon2i and Argon2id) for phrases, and `kdf` uses `blake2b`. `keys` and `armor` use `text` for what comes from outside as text: the phrase, the key file and the e-mail message. The platform layer is below everything else: `common`, `keys`, `kdf`, `aes`, `sha512`, `tweak_ring`, `container` and `main` call it, and it calls nothing of the program.

```mermaid
flowchart TD
    main["main.cpp<br/>CLI and orchestration"]
    armor["armor<br/>high2low / low2high"]
    crc["crc32<br/>Crc32"]
    container["container<br/>seal / unseal"]
    keys["keys<br/>readkeyfile, getphrase,<br/>derive_keys, kdf_ok"]
    cipher["sillydes_cipher<br/>SillyDesCipher, pad256<br/>(format 5.2.0)"]
    aescipher["sillyaes_cipher<br/>SillyAesCipher, quarter_shuffle, pad64<br/>(format 5.3.0)"]
    des["des<br/>Des"]
    aes["aes<br/>Aes128"]
        aeshw["aes_x86, aes_arm<br/>the AES instructions of the CPU"]
    ring["tweak_ring<br/>tweaked_cbc, tweak_workers"]
    sha512ins["sha512_x86, sha512_arm<br/>the SHA-512 instructions of the CPU"]
    kdf["kdf<br/>argon2 (id, i)"]
    blake2b["blake2b<br/>Blake2b, blake2b_long"]
    sha512["sha512<br/>Sha512, Hmac512"]
    text["text<br/>canonical_phrase, decode_text"]
    common["common<br/>Buf, SecretBuf, the formats, file I/O,<br/>randbytes, errorexit"]
    platform["platform<br/>files, random numbers, memory, hardening,<br/>cpu_has_aes, cpu_has_sha512, threads,<br/>environment variables"]

    main --> armor
    main --> container
    main --> keys
    main --> common
    main --> platform
    armor --> crc
    armor --> text
    keys --> text
    container --> keys
    container --> cipher
    container --> aescipher
    container --> sha512
    keys --> kdf
    keys --> sha512
    cipher --> des
    cipher --> sha512
    aescipher --> aes
    aescipher --> sha512
    aes --> aeshw
    cipher --> ring
    aescipher --> ring
    sha512 --> sha512ins
    aes --> platform
    sha512 --> platform
    ring --> platform
    kdf --> blake2b
    kdf --> platform
    container --> common
    cipher --> common
    aescipher --> common
    keys --> common
    keys --> platform
    text --> common
    common --> platform
```

## 3. Class and data model

Most units are free functions; the stateful parts are small classes and structs.

In words: each format has its cipher class. `SillyDesCipher` is the cipher of format 5.2.0. At construction it expands the eight DES keys (one `Des` each), computes nine 256-byte whitening blocks and stores an `Hmac512` object keyed with all key bytes, which is later used to compute the per-block tweak. `SillyAesCipher` is the cipher of format 5.3.0. At construction it expands the seven AES keys (one `Aes128` each), keys an `Hmac512` object with the mask key and computes eight 64-byte whitening blocks with it; the same object later computes the per-block tweak. An `Aes128` keeps the round keys of the code that runs and no others: as bit masks over the four words for the portable code, or as the round keys of FIPS 197 and of the equivalent inverse cipher for the AES instructions of the CPU. `KeyInput` carries what the user supplied (a phrase, or the eight keys of a key file, 64 bytes); `KeyMaterial` (format 5.2.0) and `KeyMaterial530` (format 5.3.0) are what is left after derivation (the cipher keys, in format 5.3.0 the mask key, the MAC key and a length mask). `KdfParams` are the Argon2 parameters and the variant (Argon2id or Argon2i), stored in the file header. `Format` names a format, and `FormatInfo` is what the container needs to know about it.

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
    class FormatInfo {
        +char* name
        +char* magic
        +size_t block_len
        +size_t iv_len
        +size_t hdr_len
    }

    SillyDesCipher *-- "8" Des
    SillyDesCipher *-- Hmac512
    SillyAesCipher *-- "7" Aes128
    SillyAesCipher *-- Hmac512
    Hmac512 *-- "2" Sha512
    KeyInput ..> KeyMaterial : derive_keys
    KdfParams ..> KeyMaterial : derive_keys
    KeyMaterial ..> SillyDesCipher : key
    KeyInput ..> KeyMaterial530 : derive_keys_530
    KdfParams ..> KeyMaterial530 : derive_keys_530
    KeyMaterial530 ..> SillyAesCipher : aeskey, maskkey
```

The formats. `enum Format` in [common.h](src/common.h) has `FORMAT_520` and `FORMAT_530`, and `format_info(format)` gives the `FormatInfo` of one, a row of the table `FORMATS` in [common.cpp](src/common.cpp). `format_of_magic` says which format the first four bytes of a container are the magic of, or that they are the magic of none.

| | `FORMAT_520` | `FORMAT_530` |
|---|---|---|
| `name` (hashed into the keys, written in the e-mail tags) | `FORMAT_NAME_520`, `"SillyDES 5.2.0"` | `FORMAT_NAME_530`, `"SillyDES 5.3.0"` |
| `magic` | `MAGIC_520`: `S D 05 20` | `MAGIC_530`: `S D 05 30` |
| `block_len` | 256 | 64 |
| `iv_len` (one block; at most `MAX_IV_LEN`) | 256 | 64 |
| `hdr_len` (magic, four KDF bytes, salt, IV) | 280 | 88 |
| Layers of the core | `NL` = 8, DES | `AES_LAYERS` = 7, AES-128 |

Three constants of [common.h](src/common.h) say what encryption writes when nothing asks: `DEFAULT_FORMAT` is `FORMAT_530`; `DEFAULT_KDF` is `ARGON2I_KDF`, what a phrase goes through; `KEYFILE_KDF` is `ARGON2ID_KDF`, the four KDF bytes of a container made with a key file, for which no KDF runs (section 6.1).

[container.cpp](src/container.cpp) ties a format to its keys and its cipher with two small structs that have the same members. `Scheme520` holds a `KeyMaterial` from `derive_keys`, refuses weak DES keys in `check_keys`, encrypts with `pad256` and `SillyDesCipher` and unpads with `unpad256`. `Scheme530` holds a `KeyMaterial530` from `derive_keys_530`, has an empty `check_keys` (AES-128 has no key that is refused), encrypts with `pad64` and `SillyAesCipher` and unpads with `unpad64`. The container around them is written once, as the templates `seal_as<Scheme>` and `unseal_as<Scheme>`, which take every length from the `FormatInfo`; `seal` and `unseal` are a `switch` on the format that calls the template with the scheme of that format.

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

## 4. Program flow

### 4.1 Top level

`main` first calls `harden_process`, which sets the core-file limit to zero and clears the dumpable flag, so a crash leaves no core file and other processes of the same user cannot attach a debugger or read the process memory, and then `lock_stack`, which locks a window of stack in RAM; when everything has returned it calls `scrub_stack`, which wipes the same window, so that temporaries and spilled registers the compiler left behind are gone too, and then `exit_process`, which ends the process with `_exit`: the vector registers can still hold plaintext (glibc copies through them), and exit-time code, such as the dynamic linker resolving a library symbol, would save them on the stack after the wipe. (These are functions of the platform layer, [platform.h](src/platform.h); the Linux versions are described here. On macOS `harden_process` sets the core-file limit and calls `ptrace(PT_DENY_ATTACH)`, and the build is signed with the hardened runtime. On Windows `wmain` converts the arguments to UTF-8 and calls `run`; `harden_process` replaces the access list of the process by one that leaves the owner no right to read its memory, sets four process mitigation policies and switches off the crash dialog, and `lock_stack`, the locking of pages, the exclusion from crash dumps and the memory check use `VirtualLock`, the working-set size, Windows Error Reporting and the job-object limit. README section 8 has the table.) It runs everything else inside one `try` block (see section 8). It then parses the arguments: the four that every run needs (`act=`, `in=`, `out=`, and `key=` or `phrase`) and at most one word of each of the four optional kinds (the format, `aes` or `des`; the phrase KDF, `argon2i` or `argon2id`; `requirelock`; `allowweak`), so four to eight in all. Any other count is error 3, an unknown option error 4, a duplicate error 9 and a missing argument error 10; two words of one kind that ask for different things (`aes` with `des`, `argon2i` with `argon2id`) are error 9 too, and so is `phrase` together with `key=`, where the key file would not be used; a KDF word when encrypting with a key file is error 10. It then decides what an encryption writes (below), obtains key input, rejects an input that is the same file as the output (`same_file`: by name, and by device and inode on Linux, so links and other spellings count too), reads the key file, warns on stderr when its mode lets other users read it (`readable_by_others`; the run goes on and the exit code is unchanged), reads the input and runs the selected pipeline. Output is written last and only if everything before it succeeded.

```mermaid
flowchart TD
    start(["start"]) --> noargs{"no arguments?"}
    noargs -- yes --> usage["print usage, exit 3"]
    noargs -- no --> parse["parse_args<br/>exit 3, 4, 9 or 10 on error"]
    parse --> choose["format and KDF to write<br/>exit 10: allowweak when encrypting<br/>in another format than 5.2.0"]
    choose --> usephrase{"phrase option?"}
    usephrase -- yes --> getphrase["getphrase(confirm = encrypting)"]
    usephrase -- no --> same
    getphrase --> same{"in and out are<br/>the same file?"}
    same -- yes --> e6["exit 6"]
    same -- no --> haskey{"key= given?"}
    haskey -- yes --> readkey["readkeyfile, exit 5 if faulty<br/>warning if others can read it"]
    haskey -- no --> read
    readkey --> read["readfile(in), exit 1 on error"]
    read --> enc{"encrypting?"}
    enc -- yes --> seal["seal"]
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

Decryption follows the file and needs none of these words; one that is given is checked for duplicates and contradictions like any other and then ignored, and so are the variables. A binary container says its format in its magic: `unseal` looks it up with `format_of_magic`, and a magic of no format is error 13. An e-mail text says it a second time: `low2high` reports the format that its BEGIN and END lines name, `run` passes that to `unseal` as `tagged`, and a container whose magic is of another format than its tag lines is error 13. The KDF variant and its parameters come from header bytes 4 to 7, which must be one of the two sets that encryption writes (section 6.1).

Out-of-memory (`std::bad_alloc`) anywhere between reading and writing is caught in `main` and reported as error 7. In phrase mode `argon2` checks beforehand, with `available_memory()` of the platform layer, that the machine has the memory that the KDF parameters ask for (2 GiB for what the program writes) and exits with error 7 itself, because Linux would otherwise grant the allocation and kill the process later; Windows commits the arena at once, and macOS only estimates what is free.

### 4.2 Encryption sequence

In words: `seal` is given the format and the KDF parameters. It draws a random 16-byte salt and a random IV of one block (256 bytes in format 5.2.0, 64 bytes in format 5.3.0), derives the key material (for a phrase through Argon2; for a key file through HMAC-SHA-512, section 5.1), builds the cipher of the format, pads the plaintext to a multiple of the block, encrypts in CBC mode, assembles the header, ciphertext and finally appends an HMAC-SHA-512 tag over everything before it (encrypt-then-MAC). The steps and their order are the same for both formats (`seal_as` in `container.cpp`); what differs is named in the diagram.

The salt and the IV are drawn inside `seal` and nowhere else; no interface lets a caller supply them, and `seal` exits with error 14 if the random source fails or returns an all-zero value. This is an invariant of the design, not a convenience: the cipher's security argument needs every block to be encrypted by a permutation instance that is never used again, and the fresh salt is what separates the instances of one file from those of every other file (see [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 6.1).

```mermaid
sequenceDiagram
    participant M as main
    participant C as container (seal)
    participant R as common (randbytes)
    participant K as keys (derive_keys, derive_keys_530)
    participant O as SillyDesCipher or SillyAesCipher
    participant H as Hmac512

    M->>C: seal(data, keys, format, kdf)
    C->>R: randbytes(salt, 16)
    C->>R: randbytes(iv, one block)
    Note over C: exit 14 if salt or IV is all zero
    C->>K: derive_keys (5.2.0) or derive_keys_530 (5.3.0) with keys, salt, kdf
    K-->>C: KeyMaterial (key, mackey, lenmask) or KeyMaterial530 (aeskey, maskkey, mackey, lenmask)
    Note over C: 5.2.0 only, exit 16 if a DES key is weak and allow_weak is not set
    C->>C: reserve room for header, padding and tag
    C->>O: construct(key, salt) in 5.2.0, construct(aeskey, maskkey) in 5.3.0
    Note over O: 5.2.0 has 8 key schedules and 9 whitening blocks (36 HMACs)
    Note over O: 5.3.0 has 7 key schedules and 8 whitening blocks (8 HMACs)
    C->>O: pad256 or pad64(data, lenmask) then cbc_encrypt(data, iv), both in place
    loop each block i
        O->>O: tweak(i), XOR chain and tweak, encrypt_block, XOR tweak
    end
    C->>C: insert header (magic, kdf params, salt, iv) in front
    C->>H: mac(header and ciphertext) with mackey
    H-->>C: 64-byte tag
    C->>C: append tag
    C-->>M: data holds the container
```

### 4.3 Decryption sequence

In words: `unseal` first reads the format from the magic number (section 4.1), then validates the size against the header and the block of that format and checks the KDF parameters against hard limits, because those bytes are not yet authenticated. It derives the keys of the format, recomputes the HMAC over the whole file except the tag and compares it in constant time. Only if the tag matches does it decrypt. Every failure before decryption gives the same error 13, so an attacker learns nothing about which check failed.

```mermaid
sequenceDiagram
    participant M as main
    participant U as container (unseal)
    participant K as keys (derive_keys, derive_keys_530)
    participant H as Hmac512
    participant O as SillyDesCipher or SillyAesCipher

    M->>U: unseal(data, keys, tagged)
    U->>U: format_of_magic gives the format, which must be the tagged one if there is one
    U->>U: check size (header, at least one block, a multiple of the block, tag)
    U->>U: kdf_written(params from header)
    alt any check fails
        U-->>M: exit 13
    end
    U->>K: derive_keys (5.2.0) or derive_keys_530 (5.3.0) with keys, salt, kdf
    K-->>U: KeyMaterial or KeyMaterial530
    U->>H: mac(data without tag)
    H-->>U: expected tag
    U->>U: constant-time compare with stored tag
    alt tag differs
        U-->>M: exit 13
    end
    U->>O: construct(key, salt) in 5.2.0, construct(aeskey, maskkey) in 5.3.0
    U->>O: cbc_decrypt(ciphertext part of data, iv), in place
    U->>U: slide plaintext over the header, wipe stale tail and tag
    U->>U: unpad256 or unpad64(data, lenmask), wiping the padding
    U-->>M: data holds the plaintext
```

## 5. The cipher in detail

Both formats have the same four parts: the keys of one container, a wide block that goes through the layers of the core, CBC with a tweak around the core, and the padding. Each part below describes format 5.2.0 (DES layers) first and format 5.3.0 (AES-128 layers) second.

### 5.1 Key derivation

Format 5.2.0, `derive_keys`:

```mermaid
flowchart TD
    in{"KeyInput"} -- phrase --> sc["argon2(variant, phrase, salt, m, t, p)<br/>output 128 bytes"]
    in -- key file --> kf["8 keys, 64 bytes, from the file"]
    sc --> k1["first 64 bytes: key"]
    sc --> k2["last 64 bytes: mackey"]
    kf --> k3["key = the 64 bytes"]
    kf --> hm["mackey = HMAC-SHA-512 keyed with key over label 'SillyDES 5.2.0 mac'"]
    k1 --> lm["lenmask = XOR over key bytes"]
    k3 --> lm
```

Format 5.3.0, `derive_keys_530`. K is the 64 bytes of the key file, or 64 bytes of Argon2 output for a phrase; from K on the two cases are the same. Every key is HMAC-SHA-512 under K of a label of its own and the salt, so the keys are outputs of one PRF at different inputs:

```mermaid
flowchart TD
    in{"KeyInput"} -- phrase --> sc["argon2(variant, phrase, salt, m, t, p)<br/>output 64 bytes"]
    in -- key file --> kf["8 keys, 64 bytes, from the file"]
    sc --> K["K, 64 bytes"]
    kf --> K
    K --> ak["aeskey[l] = first 16 bytes of HMAC(K, 'SillyDES 5.3.0 aes' + salt + l)<br/>l = 0 to 6, one byte"]
    K --> mk["maskkey = HMAC(K, 'SillyDES 5.3.0 mask' + salt)"]
    K --> ck["mackey = HMAC(K, 'SillyDES 5.3.0 mac' + salt)"]
    K --> lm["lenmask = first byte of HMAC(K, 'SillyDES 5.3.0 pad' + salt)"]
```

The phrase arrives here in its canonical form (section 7.1), with 20 to 1000 characters; its bytes are the Argon2 password (section 7.2). In format 5.2.0 with a key file the salt does not feed key derivation but still feeds the whitening and tweaks, so two files made with the same key file share nothing. In format 5.3.0 the salt is in every key, with a key file as with a phrase, which is why its cipher is not given the salt; the mask key keys the whitening and the tweak. K and the HMAC outputs that are not kept are wiped before `derive_keys_530` returns.

### 5.2 One block

**Format 5.2.0: 256 bytes, 32 words of 8 bytes.** `SillyDesCipher::encrypt_block` applies a keyless nibble permutation first, then eight rounds of: XOR with a 256-byte whitening block, DES on each of the 32 eight-byte words with that layer's key, and a nibble swap whose group size cycles 16, 32, 64, 128, 256, 16, 32 bytes. A ninth whitening block is XORed at the end. The nibble swaps spread every bit across the whole 2048-bit block. Whitening block *j* is four HMAC-SHA-512 outputs, keyed with all 64 key bytes, over the label `SillyDES 5.2.0 white`, the salt, *j* and a counter.

The DES pass is one call to `Des::layer`, which is bitsliced: the 32 words are transposed into 64 `uint32_t` values, one per DES bit position, with one word per lane, so the same key runs over all 32 words at once. The S-boxes are boolean circuits (algebraic normal form of the FIPS 46 tables, generated into [des_sbox_ct.h](src/des_sbox_ct.h) by the target `regenerate_sbox`), the permutations are index renamings with constant indices, and the subkey bits are stored as all-ones or all-zeros lane masks. Nothing in the pass reads memory at a key- or data-dependent address or branches on key or data. `Des::block` runs one word through the same path and exists for the known-answer tests.

```mermaid
flowchart TD
    b["256-byte block"] --> p0["swap_nibbles 256"]
    p0 --> loop
    subgraph loop ["for layer l = 0 to 7"]
        x["XOR white[l]"] --> d["bitsliced DES with key l over all 32 words"]
        d --> s{"l less than 7?"}
        s -- yes --> sw["swap_groups, group = 16 shl (l mod 5) bytes"]
    end
    loop --> xf["XOR white[8]"]
    xf --> out["output block"]
```

**Format 5.3.0: 64 bytes, four words of 16 bytes.** `SillyAesCipher::encrypt_block` runs `AES_LAYERS` = 7 rounds of: XOR with a 64-byte whitening block, AES-128 on each of the four 16-byte words with that layer's key, and, between the layers, the quarter shuffle. An eighth whitening block is XORed at the end. There is no mixing before the first layer and none after the last. Whitening block *j* (0 to 7) is one HMAC-SHA-512 output under the mask key, over the label `SillyDES 5.3.0 white` and the byte *j*; a block is as long as one HMAC-SHA-512 output.

The quarter shuffle (`quarter_shuffle`) has no key. A word is 16 bytes in four pieces of 4 bytes; piece *p* is bytes 4*p* to 4*p*+3 of the word, one column of its AES state. Piece *p* of word *w* goes to piece *p* of word *w* XOR *p*. So every word keeps its piece 0 and gets one piece from each of the other three words, and the shuffle is its own inverse. `decrypt_block` runs the same steps backwards.

The AES pass is one call to `Aes128::layer`, which runs one key over the four words. The class has two implementations that give the same bytes:

- The portable code is bitsliced over 64 lanes, one for each byte of the block: the state is eight 64-bit values, one for each bit of a byte, and every step of a round works on all 64 bytes at once. The S-box and its inverse are circuits of AND, XOR and XNOR gates, 113 and 121 gates, those of Boyar and Peralta, written out in [aes_sbox_ct.h](src/aes_sbox_ct.h) gate for gate from the published listings. The key expansion sends its bytes through the same S-box circuit, and the round key bits are stored as masks over the four words. Nothing reads memory at a key- or data-dependent address or branches on key or data, and there is no table.
- The code for the AES instructions of the CPU is in [aes_x86.cpp](src/aes_x86.cpp) (AES-NI, x86-64) and [aes_arm.cpp](src/aes_arm.cpp) (the ARMv8 Cryptography Extensions, arm64), behind [aes_hw.h](src/aes_hw.h). It takes the round keys of FIPS 197 for encryption and those of the equivalent inverse cipher for decryption.

`Aes128::setkey` chooses: the instructions where `Aes128::hardware_available()` says that the build has that code (the CMake option `SILLYDES_HW_AES`, section 9) and that the CPU has the instructions (`cpu_has_aes` of the platform layer, section 11.2), the portable code otherwise. The choice is made when the program runs, and only the round keys of the code that runs are kept. `setkey(key, hardware)` lets a test make the choice, and `Aes128::block` runs one word through the same path for the known-answer tests.

The layer cipher is AES-128 and not AES-256: the key expansion of AES-256 has 7 rounds for a key of 256 bits, where that of AES-128 has 10 rounds for 128 bits ([ANALYSIS.md](ANALYSIS.md), section 11).

```mermaid
flowchart TD
    b["64-byte block, four 16-byte words"] --> loop
    subgraph loop ["for layer l = 0 to 6"]
        x["XOR white[l]"] --> d["AES-128 with key l on each of the four words"]
        d --> s{"l less than 6?"}
        s -- yes --> sw["quarter_shuffle: piece p of word w<br/>to piece p of word w XOR p"]
    end
    loop --> xf["XOR white[7]"]
    xf --> out["output block"]
```

### 5.3 CBC with tweak

The mode is the same in both formats. For block *i*: `work = plain[i] XOR previous_ciphertext XOR tweak(i)`, then `encrypt_block`, then `XOR tweak(i)`, giving ciphertext *i*. The first "previous" value is the random IV. The tweak is as long as a block and differs for every block index, so every block uses its own permutation. Decryption reverses the steps and uses the previous ciphertext block as chain value. The tweak is wiped when the last block is done.

- Format 5.2.0: the tweak is 256 bytes, four outputs of HMAC-SHA-512 keyed with all 64 key bytes, over the label `SillyDES 5.2.0 tweak`, the salt, the block number and a counter.
- Format 5.3.0: the tweak is 64 bytes, one output of HMAC-SHA-512 under the mask key, over the label `SillyDES 5.3.0 tweak` and the block number as 8 bytes, most significant first. The salt is in the mask key.

The tweaks depend on the keys and the number of the block, not on the data, so they can be computed before the blocks that use them; the chain of encryption cannot, because every block needs the one before. So threads compute the tweaks of a large file ahead, when it is encrypted and when it is decrypted. `tweaked_cbc` in [tweak_ring.cpp](src/tweak_ring.cpp) is the chain of both formats; `cbc_encrypt` and `cbc_decrypt` of either cipher call it with the number of threads, which `seal` and `unseal` get from `tweak_workers(usable_cpus(), n, TWEAK_WORKERS)`:

- A chunk is the tweaks of 16 KiB of data: 256 blocks of format 5.3.0 or 64 of format 5.2.0. A file of fewer than 16 chunks (256 KiB) gets no threads, and neither does a process that may use one CPU; otherwise one CPU stays for the chain and the others compute tweaks, at most `TWEAK_WORKERS` of the cipher: three in format 5.3.0, where a tweak without SHA-512 instructions takes about twice as long as the core, and one in format 5.2.0, where a tweak is a small part of the time of a block.
- Without threads the caller computes the tweak of one block after the other.
- With threads there is a ring of `2 * threads + 2` slots of a chunk each in locked memory (`locked_alloc`). Each chunk is claimed once, by a thread or by the chain, through an atomic counter. A thread claims chunk *k* only when the chain has used chunk *k* minus the number of slots, so that its slot is free, fills it and marks it ready. The chain takes the chunks in order: one that nobody has claimed it computes itself, so it waits only for a chunk that a thread is computing, never for a thread that has not started or that sleeps. The ring therefore cannot stall, whatever number of threads the system gives, none included. A thread that waits pauses the CPU 64 times, then gives up its time slice, and a thread that is far ahead of the chain sleeps for short times after that. After the last chunk the threads are joined and the ring is wiped (`locked_free`).
- The bytes of a file are the same for every number of threads; `test_primitives` checks 0 to 7 threads in both formats against a plain CBC written in the test, block by block with `tweak` and `encrypt_block`.

### 5.4 Padding

`pad256` (format 5.2.0) appends random bytes so the length becomes a multiple of 256, with at least one byte of padding. The last byte stores the number of real bytes in the final block (0 to 255) XORed with `lenmask`.

`pad64` (format 5.3.0) appends random bytes so the length becomes a multiple of 64, with at least one byte of padding. The last byte stores the number of real bytes in the final block (0 to 63) in its low six bits and two random bits above them, XORed with `lenmask`.

`unpad256` and `unpad64` are only called after authentication has succeeded; they wipe the bytes they remove. All four work in place on the caller's buffer.

## 6. File formats

### 6.1 Binary container

A container has the same parts in both formats. The block of the cipher differs, and with it the IV (one block), the header and the padding:

```mermaid
flowchart LR
    A["magic<br/>4 bytes<br/>S D 5 0x20<br/>or S D 5 0x30"] --> B["KDF params<br/>4 bytes<br/>logm t p variant"] --> C["salt<br/>16 bytes"] --> D["IV<br/>one block:<br/>256 or 64 bytes"] --> E["ciphertext<br/>n blocks"] --> F["HMAC tag<br/>64 bytes"]
```

| Part | Format 5.2.0 | Format 5.3.0 | Notes |
|---|---|---|---|
| Magic | `S D 05 20` | `S D 05 30` | `S`, `D`, the major version of the format, minor·16+patch |
| KDF parameters | 4 bytes | 4 bytes | `logm`, `t`, `p`, variant |
| Salt | 16 bytes | 16 bytes | random, drawn in `seal` |
| IV | 256 bytes | 64 bytes | random, one block |
| Header in all | 280 bytes | 88 bytes | `FormatInfo::hdr_len` |
| Ciphertext | a multiple of 256, at least 256 | a multiple of 64, at least 64 | CBC output; the padding is 1 to 256 or 1 to 64 bytes |
| Tag | 64 bytes | 64 bytes | HMAC-SHA-512 over header and ciphertext |
| Smallest container | 600 bytes | 216 bytes | header, one block, tag |

`unseal` takes the format from the magic and every length from the `FormatInfo` of that format; a size that does not fit (no room for header, one block and tag, or a body that is no multiple of the block) is error 13.

The KDF parameters of a container are checked before use, in both formats and also in a container made with a key file: `unseal` takes the four bytes only when they are one of the two sets that encryption writes (`kdf_written`: `ARGON2I_KDF` or `ARGON2ID_KDF`), and anything else is error 13. The header is read before the tag can be checked, so this is what keeps a file from choosing a small table or a single pass for the phrase of whoever opens it. `kdf_ok` is the bound of the derivation code itself: `logm` (log2 of the Argon2 memory in KiB) 10 to 21, lanes `p` 1 to 8, so at most 2 GiB of memory, and the variant byte (header byte 7): 0 is Argon2id with passes `t` 1 to 4, 1 is Argon2i with `t` 3 to 8, anything else is rejected. Only a test reaches that range, with `KeyInput::any_kdf`, to seal and open containers with a table of 1 MiB. `seal` writes the parameters that `main` passes to it. With a phrase that is `DEFAULT_KDF`, which is `ARGON2I_KDF` (`logm=21, t=6, p=4, variant=1`: 2 GiB, six passes, four lanes), unless the word `argon2id` or `SILLYDES_ARGON2ID=1` asks for `ARGON2ID_KDF` (`logm=21, t=1, p=4, variant=0`: 2 GiB, one pass, four lanes; RFC 9106's first recommendation); section 4.1 has the order of the words and the variables. With a key file it is `KEYFILE_KDF`, the bytes of `ARGON2ID_KDF`: no KDF runs for a key file and nothing reads them, but the tag covers them and `kdf_written` must accept them. Decryption reads the variant from the header and needs no word. `argon2` in `kdf.cpp` is one implementation for both variants: Argon2i is the data-independent addressing of the first half pass applied to every pass, with the type 1 in the address blocks and in the initial hash.

### 6.2 E-mail (armored) format

`high2low` appends a `0xFF` end marker, encodes the bytes with a 64-character alphabet (`0-9 : ;`, `A-Z`, `a-z`), inserts a newline at regular intervals, and wraps the result in a BEGIN line (N is the count of encoded characters) and an END line that name the format of the container:

| | Format 5.2.0 | Format 5.3.0 |
|---|---|---|
| BEGIN line | `*BEGIN SillyDES 5.2.0 message, valid char: N` | `*BEGIN SillyDES 5.3.0 message, valid char: N` |
| END line | `*END SillyDES 5.2.0 message, CRC: C` | `*END SillyDES 5.3.0 message, CRC: C` |

The encoding between the lines is the same for both formats. The newline is LF on every system, so equal containers give equal text. `low2high` first undoes the encoding another system may have given the text (`decode_text`: a UTF-8 byte order mark is removed, UTF-16 with a byte order mark becomes bytes), scans for the first BEGIN line of either format, which decides the format of the text, decodes exactly N valid characters while ignoring everything else (whitespace, line breaks, quoting damage), finds the END line of the same format (an END line of the other format is no END line: error 11), checks the CRC-32 and removes the end marker. It reports the format to its caller, and `unseal` refuses (error 13) a container whose magic is of another format than the tag lines named. A line may end in LF, CR LF or CR. The BEGIN line must start at the beginning of a line, and the END line is looked for where the body ends and then at the beginning of every line after it, so a message whose tag lines are quoted or indented is not found (error 8 for the BEGIN line, error 11 for the END line). The CRC only catches transmission damage; authenticity comes from the HMAC checked afterwards in `unseal`.

### 6.3 Key file

One format of key file serves both file formats. Eight keys of 16 hexadecimal digits, one per line, the first word of the line; the rest of the line is a comment. Empty lines and lines that start with `;` are skipped, spaces and tabs before a key are allowed, and what follows the eighth key is not read. `readkeyfile` passes the file through `decode_text` first and takes LF, CR LF and CR as line endings, so a key file saved by an editor or a shell on another system gives the same keys. The text is read by `readsecretfile` into a `SecretBuf`, the locked and wiped buffer that also holds the phrase. Anything else is error 5, which names the file and never its contents.

The eight keys are 64 bytes. Format 5.2.0 takes them as the eight DES keys of its layers, and all 64 bits of each also feed the whitening and the tweak, the parity bits included. Format 5.3.0 takes the 64 bytes as K, the key of the HMAC-SHA-512 that derives every key of a container (section 5.1), so all 512 bits count there as well.

In format 5.2.0 `seal` refuses (error 16), after the keys are derived and before anything is encrypted, a set of eight keys in which one is weak in the wide sense: at most four different round keys. The round keys are rotations of the halves C and D that PC-1 makes of the 56 key bits, so that is the case exactly when both halves repeat with a period that divides 4 (`has_weak_key` in `keys.cpp` tests `h == rotl28(h, 4)` for both). That is 16 x 16 = 256 settings of the key bits, times 256 parity settings: the 4 weak keys (one round key), the 12 semi-weak keys (two) and 240 keys with four round keys, among them the 48 "possibly weak" keys of the published list. An exhaustive search over all 2^28 values of each half (the partition of the 16 rounds by equal PC-2 bits, combined) finds no other key with four or fewer round keys. The test is branch-free and has no index on the key; only its verdict is used, and `seal` branches on it, which is why `ct_valgrind` runs `seal` with `allow_weak` set and `has_weak_key` on its own. It sees the keys of a phrase too (`KeyMaterial::key`, after Argon2). `unseal` does not check, so files that were made with such a key still open. Allowing weak keys is for research only, and is documented as such in the usage text, the README and the message of error 16. `main` sets `allow_weak` from the word `allowweak` or from `SILLYDES_ALLOW_WEAK=1` (`weak_keys_allowed` of the platform layer, exactly `1`, as for the other variables). Format 5.3.0 has no such check: AES-128 has no key that is refused, `Scheme530::check_keys` is empty, and the word `allowweak` when encrypting in that format is error 10 (section 4.1).

## 7. Phrase input

```mermaid
stateDiagram-v2
    [*] --> Prompt
    Prompt --> Eof : end of input
    Eof --> [*] : exit 10
    Prompt --> Refused : no canonical form
    Refused --> Prompt : terminal
    Refused --> [*] : piped input, exit 10
    Prompt --> Confirm : valid, encrypting on a terminal
    Prompt --> Accepted : valid, otherwise
    Confirm --> Prompt : phrases differ
    Confirm --> Accepted : phrases equal
    Accepted --> [*] : canonical form returned
```

Echo is switched off on a terminal, and switched back on by a destructor however the prompt is left; if it cannot be switched off, `read_secret_line` reads nothing and the program stops with error 10. The phrase is read by `read_secret_line` of the platform layer into a `SecretBuf` that is reserved once for all that is kept of a line, 16002 bytes, so no stdio buffer holds a copy and the buffer never grows: what a line has beyond that is read and not kept, and `canonical_phrase` refuses the line as too long (section 7.1). It is read with `read(2)`, one byte at a time, on Linux and macOS, and on Windows with `ReadConsoleW` on a console (UTF-16, of which as many code units are kept as bytes of a line, made UTF-8 by `utf16_to_utf8` of [text.cpp](src/text.cpp) without a branch on what was typed; an unpaired surrogate is refused; a line that starts with Ctrl+Z is the end of the input) and with `ReadFile` on a pipe or a file, where the bytes are taken as they come, which is why a PowerShell 5.1 pipe of ASCII (every other character a `?`) cannot be told from the real phrase. Piped input is read once and never confirmed. The confirmation compares canonical forms: their lengths, and then their bytes with `ct_equal`.

### 7.1 The canonical form of a phrase

What a terminal or a pipe delivers for one typed phrase differs between systems, keyboards and shells. `canonical_phrase` in [text.cpp](src/text.cpp) turns the line that was read into the bytes that are hashed, in these steps, the same ones for encryption and decryption:

| Step | What | If it fails |
|---|---|---|
| 1 | Remove one trailing CR | |
| 2 | The bytes must be well-formed UTF-8: shortest form, no surrogates, at most U+10FFFF | refused |
| 3 | No control character (U+0000-001F, U+007F-009F), so no tab and no escape sequence of an arrow key | refused |
| 4 | Normalise: compatibility decomposition, removal of the code points with the property Default_Ignorable_Code_Point, canonical ordering, canonical composition. This is NFKC of the text without its invisible characters | |
| 5 | Remove trailing spaces | |
| 6 | At least 20 and at most 1000 code points must be left | refused |

Step 4 makes one phrase of an accent typed as a separate character, of full-width and half-width forms, of no-break and other spaces and of ligatures, and removes zero width characters, soft hyphens, direction marks, variation selectors and a byte order mark. Leading spaces, case and look-alike characters are left as they are. A line of more than 16000 bytes, a CR at its end not counted, is refused as too long before step 1 and without being looked at: that is 16 bytes for each of the 1000 code points, and a code point of the canonical form needs at most 12 when it is typed in its parts (`test_primitives` computes that from the tables). A refused phrase is asked again on a terminal and is error 10 otherwise; that happens before the key derivation, so an unusable phrase never costs the 2 GiB of Argon2 and never ends in error 13.

**These rules are part of the file format**: they decide which keys a phrase gives. So are the tables in [unicode_tables.h](src/unicode_tables.h), which [tools/gen_unicode.cpp](tools/gen_unicode.cpp) makes from the Unicode Character Database, version 18.0.0: 5982 decompositions, 422 ranges of combining classes, 961 composition pairs and 17 ranges of ignorable code points; Hangul syllables are computed. Characters that a later Unicode version adds pass through unchanged. `test_primitives` compares a SHA-512 of the tables with a stored value, so that tables of another version cannot slip in under the same format name.

**The canonical form is computed in constant time.** No branch, no memory address and no division depends on the characters of the phrase, and every loop runs to a bound that follows from the number of bytes of the line. `phrase_scan` in [text.cpp](src/text.cpp) does steps 1 to 6 in this way:

- The UTF-8 check and the decoding are one pass with its state in masks. A code point is put in the slot of its first byte; the slots of its other bytes hold nothing.
- Decomposition: every slot is compared with all 5982 entries of the table, and a Hangul syllable is taken apart with multiplications where the definition divides. What slot $i$ becomes goes to the cells from $6i$ on. Six cells for every byte are enough: the longest decomposition has 18 code points and replaces the three bytes of U+FDFA, and a code point of two or of four bytes becomes at most three.
- Every cell is compared with all 17 ranges of ignorable code points and all 422 ranges of combining classes.
- Canonical ordering is one sort of all cells, by the number of the starter before them, their class and their place. The sort is the merge exchange of Knuth (*The Art of Computer Programming*, volume 3, algorithm 5.2.2M): which cells are compared depends on their number alone, and two cells change places through a mask.
- Composition is one pass. The starter is kept in a variable while marks may still join it and is written when the next starter comes, with the place where it stood; every pair is compared with all 961 pairs of the table and with the arithmetic of Hangul.
- Every code point becomes four cells of one byte of UTF-8, and a second sort brings the bytes into their order and next to each other. One pass from the end drops the trailing spaces and counts the bytes and the code points.

A choice between two values is made with a mask (`sel`), never with a branch, and `value_barrier` stands where a mask is made, so that the compiler cannot turn it back into one. `canonical_phrase` is `phrase_scan` and the branches on what it found: whether the phrase can be used, and how long its canonical form is. So what an observer of the time or of the cache can learn of a phrase is the number of bytes of the line, the number of bytes of its canonical form, which is the length of what Argon2 is given, and the refusal. `normalize`, by which the tests reach step 4, is the same code with 18 cells for a code point.

A cell is a 64-bit word (the code point in 21 bits, its place in 17, its class in 8, the number of its starter in 17) and a byte cell a 32-bit word. They are in vectors with `LockedAllocator` like the phrase itself, so they are locked, wiped and unmapped when released, and the arrays on the stack that hold a decomposition are wiped before they are left. When the canonical form is made, the phrase is given a buffer of its own size, and the larger ones of the reader and of the normalisation are wiped and released before the keys are derived. The work is about 15 microseconds for every byte of the line on a recent Linux PC, 1.8 ms for a line of 100 bytes and 0.24 s for the longest line, and the memory is 172 bytes for every byte of the line, 17 KB and 2.8 MB for the same two.

### 7.2 From the phrase to the keys

The bytes of the canonical phrase are the password of Argon2 (RFC 9106, version 0x13; `argon2` in [kdf.cpp](src/kdf.cpp)), and the salt is the 16-byte salt of the container. The output is 128 bytes in format 5.2.0 (the DES keys and the MAC key) and 64 bytes in format 5.3.0 (K, from which every key follows as it does with a key file; section 5.1).

| Parameters | Variant byte | Memory | Passes | Lanes | Written when |
|---|---|---|---|---|---|
| `ARGON2I_KDF`, which is `DEFAULT_KDF` | 1, Argon2i | 2 GiB (`logm` 21) | 6 | 4 | nothing asks; the word `argon2i`; `SILLYDES_ARGON2I=1` |
| `ARGON2ID_KDF` | 0, Argon2id | 2 GiB (`logm` 21) | 1 | 4 | the word `argon2id`; `SILLYDES_ARGON2ID=1` |

The default is the same for both formats. Argon2i addresses its memory independently of the phrase in every pass, which is what a machine shared with untrusted code needs, and takes more passes to hold the same ground against time-memory trade-offs (RFC 9106, section 7.2). Argon2id does so only in the first half of the first pass ([ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 8). Measured on an Intel Core Ultra 7 265 under Linux, on one core, with the build of the `ci` preset: a phrase adds about 7.5 s to a run with Argon2i and about 1.8 s with Argon2id, in either format, and the peak memory is 2.0 GiB.

The choice is made when encrypting (section 4.1) and written in header bytes 4 to 7, which the tag covers. Decryption runs what the header says, which must be one of the two sets that encryption writes (`kdf_written`, section 6.1). Before the table is allocated `argon2` checks that the machine has the memory (error 7), and with `requirelock` or `SILLYDES_REQUIRE_LOCK=1` a table that cannot be locked in RAM is error 15 (section 12).

## 8. Error handling

All failures end in `errorexit(code)`, which prints a message to stderr and throws `ExitError{code}`; `main` catches it, and `bad_alloc` (reported as error 7), and returns the code. There is no `exit` call on an error path, because `exit` would skip the destructors that wipe the keys, the cipher state and the data buffer. Nothing else uses exceptions, and nothing may catch `ExitError` except `main` and the tests. The global `errarg` carries the file name or argument for the message. Key-file errors name only the file.

| Code | Raised by | Meaning |
|---|---|---|
| 1 | `readfile`, `readkeyfile` | cannot read (open failure, directory, read error) |
| 2 | `writefile` | cannot write (also refuses symlinks, and a FIFO that belongs to another user; the output is a temporary file with mode 0600 that replaces the target only when it is complete and flushed to the disk, and is removed on every failure and when the program is ended while it writes; on Linux it has no name until it is complete, and on Windows it carries the mark that deletes it, so the system frees it when the process is ended) |
| 3, 4, 9, 10 | `parse_args`, `run`, `getphrase` | 3: fewer than four or more than eight arguments (none at all prints the usage text). 4: an invalid option or value of `act=`. 9: a duplicate, or two words that ask for different things (`aes` with `des`, `argon2i` with `argon2id`, `phrase` with `key=`). 10: a missing argument; `argon2i` or `argon2id` when encrypting with a key file; `allowweak` when encrypting in another format than 5.2.0; a phrase that is refused, the end of the input at the prompt, or a terminal whose echo cannot be switched off |
| 5 | `readkeyfile` | faulty key file |
| 6 | `main` | input and output are the same file |
| 7 | `argon2`, `main` | out of memory: the machine has less than 2 GiB available for the KDF, or an allocation failed |
| 8, 11, 12 | `low2high` | no BEGIN line of either format; no END line of the format that the BEGIN line names, or a short body; CRC mismatch |
| 13 | `unseal` | authentication failed, bad header, wrong key or altered data; KDF bytes that encryption does not write; the magic of no format, or of another format than the tag lines of the e-mail text named |
| 14 | `randbytes`, `seal` | system random generator failed or returned an all-zero salt or IV |
| 15 | `argon2` | the table could not be locked in RAM and `requirelock` or `SILLYDES_REQUIRE_LOCK=1` is given (`KeyInput::require_lock`) |
| 16 | `seal`, format 5.2.0 only | one of the eight keys (key file or phrase) has at most four different DES round keys (weak, semi-weak and the like) and neither `allowweak` nor `SILLYDES_ALLOW_WEAK=1` (research only) is given (`KeyInput::allow_weak`) |

## 9. Build and test structure

This section describes how the build is put together. What the tests prove, how the CI is arranged, the rules for writing a test and what the tests cannot show are in [TESTING.md](TESTING.md).

[CMakeLists.txt](CMakeLists.txt) is the only build: the units except `main.cpp` as the library `sillydes_core`, `sillydes`, `test_primitives`, `test_e2e`, the scan binary `sillydes_scan` and (Linux) `residue_scan`, with C++11 and no compiler extensions, for 64-bit targets only. `CMakePresets.json` has `default`, `ci` (warnings are errors, the local check and what CI runs), `universal` (macOS, arm64 and x86_64 in one file), `debug`, and the cross builds of the local check list: `arm64` (Linux arm64, tests under QEMU user mode), `s390x` (big endian under QEMU, a test build only: `SILLYDES_BIG_ENDIAN_TEST`, with `primitives` and the test `interop` against the build `ci`, [cmake/interop_test.cmake](cmake/interop_test.cmake)) and `mingw-x86_64` (the Windows code compiled and linked with MinGW-w64; nothing runs), each with its toolchain file in [cmake/](cmake/); all of them build with Ninja, and [tools/check_local.sh](tools/check_local.sh) runs every build of the local check list at once ([TESTING.md](TESTING.md) section 1); on macOS a post-build step signs `sillydes` with the hardened runtime and no entitlements (`SILLYDES_CODESIGN`, `SILLYDES_CODESIGN_IDENTITY`), and the `hardening` test checks the signature and every architecture; `cmake --preset ci && cmake --build --preset ci && ctest --preset ci` builds and tests the program, with gcc and clang. CTest runs `test_primitives`, `test_e2e` and `hardening`, on every OS. `test_e2e --interop-make` and `--interop-check` (not part of CTest) are what the `interop` job of the `build` workflow uses: each build makes files for the others and opens theirs. `-DSILLYDES_REGENERATE_SBOX=ON` adds the target `regenerate_sbox`, which builds [tools/gen_des_sbox.cpp](tools/gen_des_sbox.cpp) and rewrites [src/des_sbox_ct.h](src/des_sbox_ct.h); the generated header is committed, so a normal build does not need it. `SILLYDES_HW_AES` (ON by default) adds the code for the AES instructions of the CPU to the library: [src/aes_x86.cpp](src/aes_x86.cpp) or [src/aes_arm.cpp](src/aes_arm.cpp), whichever the compiler's target is, with the compiler flag for those instructions on that file only (section 11.3), and the definition `SILLYDES_HW_AES` on `aes.cpp`. `-DSILLYDES_HW_AES=OFF` builds the portable AES only. `SILLYDES_SHA512` (ON by default) does the same for the SHA-512 instructions with `src/sha512_x86.cpp` and `src/sha512_arm.cpp` and a definition on `sha512.cpp` for the file that the build has (`SILLYDES_SHA512_X86` or `SILLYDES_SHA512_ARM`; a universal macOS build has the arm64 file only, and its x86-64 half the portable code), after a small program has shown that the compiler has the intrinsics; `SILLYDES_SHA512_REQUIRED` stops the configure step when it has not, and the workflows set it. The job `portable-aes` of the `build` workflow runs the whole suite on a build with both OFF. On Linux and macOS the library links the threads of the system (`Threads::Threads`). `SILLYDES_TSAN` builds with ThreadSanitizer (GCC or Clang on Linux, not with `SILLYDES_SANITIZE`), for the threads that compute tweaks ahead; like a sanitized build it has no `_FORTIFY_SOURCE`, no residue scan, no address-space limit and no `ct_valgrind`. `-DSILLYDES_REGENERATE_UNICODE=dir` adds `regenerate_unicode`, `check_unicode` and the test `unicode_check`, for [src/unicode_tables.h](src/unicode_tables.h) and [tools/gen_unicode.cpp](tools/gen_unicode.cpp): `dir` holds the Unicode data files, which [tools/fetch_ucd.sh](tools/fetch_ucd.sh) downloads and checks against stored SHA-256 sums, and the notice comes from [LICENSE.Unicode](LICENSE.Unicode); the tables belong to the file format, so `regenerate_unicode` is only for a new format. `check_unicode` confirms that the committed tables are exactly what the generator makes of those files and runs [test/unicode_conformance.cpp](test/unicode_conformance.cpp) on the conformance file of that Unicode version; the [unicode](.github/workflows/unicode.yml) workflow does this whenever one of the files involved changes. The target `sbom` (Linux only) runs [tools/gen_sbom.sh](tools/gen_sbom.sh) on the built binary and writes `sillydes.cdx.json` into the build directory, a CycloneDX 1.5 SBOM with the binary's SHA-256, the shared libraries `ldd` reports (one component per distribution package, with version, purl and file hashes), the Unicode data and the AES S-box circuits that are compiled in, the names of the file formats, the compiler and the source commit; it is generated rather than committed because it holds the hash of the binary. Hardening flags (stack protector, stack clash protection, control-flow markers, fortified libc calls, PIE, relro and now, a non-executable stack; ASLR, DEP and control flow guard on Windows) come from [cmake/harden.cmake](cmake/harden.cmake); the CTest test `hardening` ([cmake/check_hardening.cmake](cmake/check_hardening.cmake)) reads the finished binary for them, and `-DSILLYDES_SANITIZE=ON` builds with AddressSanitizer and UndefinedBehaviorSanitizer. `-DSILLYDES_FUZZ=ON` (Clang on Linux, not in a cross build) adds the fuzzer `fuzz_parsers` and its control `fuzz_control`, compiled from the sources of the library with libFuzzer and both sanitizers, and the tests `fuzz_parsers` and `fuzz_parsers_detects_a_fault`; `-DSILLYDES_BUILD_TESTS=OFF` leaves the other tests out. The `build` workflow builds on Linux (gcc and clang, x86-64 and arm64), Windows and macOS.

```mermaid
flowchart LR
    src["src/*.cpp<br/>all but main"] --> core["sillydes_core<br/>library"]
    main["src/main.cpp"] --> sillydes["sillydes<br/>CLI binary"]
    core --> sillydes
    core --> tp["test_primitives"]
    tpsrc["test/test_primitives.cpp"] --> tp
    sillydes --> shtest["test_e2e<br/>end-to-end tests"]
    tp --> ctest["ctest"]
    shtest --> ctest
```

- `test_primitives` checks BLAKE2b (RFC 7693 and hashlib cross-checks), Argon2's $H'$, SHA-512, HMAC (RFC 4231), Argon2i and Argon2id (RFC 9106 and the reference implementation's vectors), DES, AES-128 (FIPS 197 and SP 800-38A) and CRC-32 against published vectors, checks the KDF header bounds, checks every generated DES S-box circuit on all 64 inputs against the FIPS 46 tables and both AES S-box circuits on all 256 bytes against the S-box computed from its definition, checks that the bitsliced DES layer equals 32 single-word calls with independent lanes and the AES layer four single-word calls with independent words, checks that the portable AES code and the AES instructions of the CPU give the same bytes, and the portable SHA-512 and the SHA-512 instructions as well (a loud skip where the build or the CPU has none), compares CBC with the tweaks computed ahead by 0 to 7 threads with a plain CBC in both formats, pins one core block of format 5.2.0 with a fixed key and salt to a stored answer, and checks cipher properties: equal blocks give unrelated ciphertext, every key bit matters, salt and block index change the tweak, one changed input bit or word changes every output word in both directions, eight identical DES keys still give distinct layers, two `seal` calls on the same input share neither salt, IV nor ciphertext, and a phrase-mode container with non-default KDF parameters opens again. For format 5.3.0 it pins the keys that `derive_keys_530` makes of a fixed key file and salt, one core block, the tweak of two block indices, three blocks in CBC and the quarter shuffle to answers computed by an independent implementation (Python's `hmac` and `hashlib` with the AES of its `cryptography` library), and checks the quarter shuffle against its definition, `pad64` and `unpad64`, the container with a key file and with a phrase, the same cipher properties as above (with seven identical AES keys), that a changed bit of the key file or of the salt changes every derived key, and that the destructors of `Aes128`, `SillyAesCipher` and `KeyMaterial530` leave nothing that depends on a key. For the two formats together it checks the table of the formats and the magics, that `seal` writes the format it is told and `unseal` takes it from the magic, that a container with the magic of the other format, of no format, cut short or under the tag lines of the other format is error 13 with nothing decrypted, and the e-mail text of both formats. It also checks that errors are `ExitError` exceptions, the key file parser (comments, tabs, a missing final newline, and every kind of faulty key file), that `Buf` and `SecretBuf` keep their contents while they grow across the page and 64 KiB thresholds, and, where `RLIMIT_MEMLOCK` allows (it skips otherwise, and under sanitizers, which turn `mlock` into a no-op), that `scrub_stack` clears a pattern that a returned function left on the stack (with a control that skips the test where the frames do not line up), that `lock_stack` and `SecretBuf` lock memory, `SecretBuf` unlocks it when freed and `lock_memory` past the limit locks nothing. For text from other systems it checks `decode_text`, that one key file gives the same keys with LF, CR LF and CR line endings, with a byte order mark and as UTF-16 in either byte order, that e-mail text in the same variants and inside a mail message decodes, that the e-mail text of a fixed input is a stored answer without a CR, a table of normalisation cases (ordering, blocked composition, exclusions, singletons, full-width forms, Hangul, characters outside the BMP, invisible characters between a letter and its accent), which phrases are refused and for what reason, which spellings give the same canonical phrase, that the normaliser of the program gives what the plain one in [text_reference.cpp](test/text_reference.cpp) gives (for every code point with a decomposition, every composition pair, strings of code points, and lines with wrong bytes, cuts and control characters), every Hangul syllable, the sort of the normaliser on every input of zeros and ones up to 12 elements, the bounds that its layout rests on, the UTF-8 of UTF-16 code units, the longest phrase and the longest line, and the hash of the Unicode tables.
- `-DSILLYDES_ANALYSIS_TOOLS=ON` adds three targets for the tools in [tools/](tools/) that the analysis of the bare cores and the first attempt at a formal proof for format 5.3.0 rest on. They test the analysis, not the program, and are not part of a normal build or of `ctest` without the option.
  - `check_analysis`, which the test `analysis_check` runs, holds the measurements on the cores of both formats. For format 5.2.0: `core_structure`, `core_model` and `core_scale`, the measurements behind [ANALYSIS-5.2.0.md](ANALYSIS-5.2.0.md) sections 6.2 and 12.4. `core_structure` links `sillydes_core` and uses `Des`, `Hmac512` and `SillyDesCipher` through their public interfaces; `core_model` and `core_scale` stand alone. A change to the layers, the swaps or the whitening in [sillydes_cipher.cpp](src/sillydes_cipher.cpp) makes `core_structure` fail. For format 5.3.0: [aes_structure.cpp](tools/aes_structure.cpp), the structure facts behind [ANALYSIS.md](ANALYSIS.md) section 6.2. It links `sillydes_core` and follows texts through the seven layers with the project's `Aes128`, its own copy of the quarter shuffle written from the definition and its own whitening from `Hmac512`: what a pair made with the first layer's key and one whitening word looks like at the input of every layer, which ciphertext words agree for two texts that agree in chosen pieces of the output of layer 5 (so that a guess through the last layer is the key of layer 6 and all of the last whitening block, 640 bits), and that one key serves the four words of a layer; each fact has a control, and the walk must equal `SillyAesCipher::encrypt_block`, with `decrypt_block` giving the plaintext back. A change to the layers, the quarter shuffle or the whitening in [sillyaes_cipher.cpp](src/sillyaes_cipher.cpp) makes it fail. A failure of either tool is the sign that the analysis of that format has to be redone.
  - `check_design` (a target, not a test; about three and a half minutes) runs the design study for format 5.3.0, the comparison of three keyless mixings between the AES layers (the nibble swap of format 5.2.0 on words, the quarter shuffle, an XOR of words) for 2 to 10 layers on a block of four words: `mix_chain` (the exact chain for two texts, the data to tell the core from a random permutation, key recovery through the first and the last layer, the bounds of the cascade theory), `mix_shared` (the XOR word mix with one permutation for a layer), `mix_integral` (integral structures), `mix_linear` (linear approximations with equal masks), `mix_keys` (key recovery, counted) and `mix_model` (the rates counted in scaled models with words of 4, 8 and 12 bits), in that order. They share [mix_study.h](tools/mix_study.h), model the layer cipher as a random permutation, need no AES and do not link `sillydes_core`. Each one checks its results, against the figures written down in its `main` or against a range, and ends with exit code 1 when a check fails. The results are in [ANALYSIS.md](ANALYSIS.md), sections 6 and 14.
  - `check_ladder` (a target, not a test; about three quarters of a minute) runs `ladder_values` and `ladder_tables`, the two programs of the first attempt at a formal proof for format 5.3.0; [ANALYSIS.md](ANALYSIS.md) section 5.9 says what they compute. The first shares [mix_study.h](tools/mix_study.h) with the design study and the second stands alone; neither needs AES and neither links `sillydes_core`. Each checks its figures against those written down in its `main` or against a range and ends with exit code 1 when a check fails.
- `guess_cost` in [tools/](tools/) (only with `-DSILLYDES_GUESS_COST=ON`, target `guess_cost`, not a test) measures the time of one key guess in both formats, behind sections 5.4 and 10.3 of [ANALYSIS.md](ANALYSIS.md) (format 5.3.0) and of [ANALYSIS-5.2.0.md](ANALYSIS-5.2.0.md) (format 5.2.0): the tag check of the smallest file of each format, with OpenSSL's SHA-512 and, where the build and the CPU have them, with the SHA-512 instructions, against an AES-256 trial. It takes the sizes from `format_info`. It needs x86-64 with AES-NI and links the system's OpenSSL 3, which the program never uses; the build looks for it with `find_package(OpenSSL)` and does not bring it along. It links `sillydes_core` to check its tag check against `Hmac512` and its AES against OpenSSL, and stops with exit code 1 when either differs. Timings depend on the machine; run it on one core.
- Two scripts in [tools/](tools/), [bound_figures.py](tools/bound_figures.py) and [toy_format.py](tools/toy_format.py), check the bounds of the proofs for format 5.3.0, behind sections 5.9 to 5.11 and 10.4 of [ANALYSIS.md](ANALYSIS.md): the first computes their figures with exact arithmetic, the second runs the worlds of the derivations of sections 5.10 and 5.11 at toy sizes. They need Python 3 and nothing else, are neither a target of the build nor a test, and run by hand; each ends with exit code 1 when a check fails.
- `unicode_conformance` (not part of `ctest`, because it needs a file that is not in the repository) runs the complete `NormalizationTest.txt`: every line must give its NFKC column from each of its five columns, every code point the file does not list must be left alone, and the folding of a phrase must give one result for the five columns of a line, hold no ignorable code point and do nothing when applied twice, for every line and every single code point. Every result is compared with that of the plain normaliser in [text_reference.cpp](test/text_reference.cpp), and so are the canonical forms of phrases made of the lines, of 20000 random strings of code points and of 20000 random lines with wrong bytes, cuts and control characters.
- `-DSILLYDES_BOOK=ON` adds two targets for the book: everything that these documents say, as one PDF that stands alone and names no other document, set from a manuscript of its own in [doc/book/](doc/book/), a chapter to a file. `book` builds it into `book/SillyDES.pdf` of the build directory in two stages: pandoc with [filter.lua](doc/book/filter.lua) turns the chapters into one LaTeX file, and LuaLaTeX sets that file with the layout of [book.tex](doc/book/book.tex). It needs pandoc and LuaLaTeX, and for a diagram that changed the Mermaid command line; the workflows build the book for a push and a release, so this is never part of a normal build. `book_check` needs none of them: it lists the sections of the documents whose text changed since it was carried into the book. Both run [doc/book/build.sh](doc/book/build.sh). [doc/README.md](doc/README.md) has the build, the conventions of the manuscript and how the book is kept in step with the documents.
- `test_e2e` runs the real binary, on every OS the same way (a small program that starts `sillydes` with arguments and input and checks exit code, output and files; the operating system comes in through [test_os.h](test/test_os.h) only): decryption of the files of both formats (`hello.sdes` and [test/format-5.2.0/](test/format-5.2.0/), and [test/format-5.3.0/](test/format-5.3.0/); in each format one is made with a phrase of Latin, Greek and Japanese text and a character outside the BMP, and both Argon2 variants occur), round trips in all four modes for sizes around the block of each format and of 300000 bytes and 1 MiB and 17 bytes, whose tweaks threads compute ahead, in both formats, phrase mode (2 GiB), the words and variables that choose the format and the phrase KDF (what is written when nothing asks, what goes before what, which combinations are an error, and that decryption needs none of them), refusal of a short phrase and of phrase mode under a 1.5 GB address-space limit, wrong-key and corrupted-input failures, and for each format truncation and block-edit detection, out-of-range KDF parameters, rejection of files of another format version, repeated plaintext blocks, fresh salt per encryption and container size, key files and e-mail text with CR LF, CR, a byte order mark and as UTF-16, a phrase piped with a byte order mark, trailing spaces and CR LF, the non-ASCII phrase typed in another way (decomposed, full-width and half-width forms, other spaces, invisible characters), refusal before the key derivation of a phrase that is not UTF-8, holds a control character or is too long (1001 characters, a line of more than 16000 bytes, and what follows such a line is not taken for the phrase), data with CR, LF, 0x1A and NUL bytes, file names outside ASCII (also in a redirected message), the phrase typed into a terminal (pty, or ConPTY on Windows: echo off, a character outside the BMP, retries after a phrase that is too short, too long or repeated wrongly, the end of input) and, on Windows, what Windows PowerShell 5.1, PowerShell 7 and cmd.exe pipe and write, that the sources are ASCII with LF line endings, and memory residue: a scanner (the program's own scan build `sillydes_scan` on every system, a library preloaded into the real binary on Linux) searches the finished process for the key text, the key bytes, the phrase (the longest, 1000 characters of which half have four bytes) and the plaintext, after encryption, after decryption and after a failed authentication, for the phrase also the forms that the normalisation holds it in (its code points in the slots of their bytes, the cells of the two sorts, the cells of the bytes), and for format 5.3.0 also what is derived for one container (AES keys and round keys, the mask key, the MAC key, whitening, a tweak, and the 64 key bytes that Argon2 makes of a phrase); a positive control shows that the scanner finds a mark that is there.
- `fuzz_parsers` (with `-DSILLYDES_FUZZ=ON`) is a libFuzzer entry whose first byte chooses the code it feeds: the e-mail text and then the container, the container alone, the phrase, a round trip through the e-mail text, or a round trip through a container with a key file; for the two round trips the same byte chooses format 5.2.0 or 5.3.0, and the others take the format from what they read. An `ExitError` is an answer; a report of a sanitizer, or other data after a round trip, fails the test.

## 10. Design notes for maintainers

- **Order of operations is security-relevant.** Encrypt-then-MAC, with the MAC verified before any decryption or unpadding. Header fields are untrusted until the tag is verified, and the KDF bytes decide what the phrase of whoever opens the file goes through, so they must be one of the two sets that encryption writes (`kdf_written`). `kdf_ok` is the wider bound of the derivation code, which only the tests reach, with `KeyInput::any_kdf`.
- **Two versions.** [version.h](src/version.h) holds them. `PACKAGE_VERSION` is the program's version and changes with every release; the code uses it only in the usage banner, and the titles of the documents repeat it by hand. Every file format has a name and a magic there, `FORMAT_NAME_520` with `MAGIC_520` and `FORMAT_NAME_530` with `MAGIC_530`; a format is named after the release that introduced it and keeps that name in every later release. `FORMAT_NAME` is the name from which the code of format 5.2.0 builds its labels. A patch release never adds a format and never changes one.
- **File format.** A format on disk is defined by its row in the table of the formats in [common.cpp](src/common.cpp) (the lengths of block, IV and header), its magic (byte 2 the format's major version, byte 3 minor·16+patch) and its name, which is hashed into the keys through the labels (`"SillyDES 5.2.0 white"`, `"... tweak"` and `"... mac"` in format 5.2.0; `"SillyDES 5.3.0 aes"`, `"... mask"`, `"... mac"`, `"... pad"`, `"... white"` and `"... tweak"` in format 5.3.0) and written in the e-mail tags; changing any of them breaks the existing files of that format. The meaning of the four KDF parameter bytes is part of a format too, which is why the change from scrypt to Argon2id started a new format; so are the cipher, the key derivation, the padding, what the MAC covers, the e-mail encoding, and the canonical form of a phrase with its Unicode tables (section 7.1), which is why format 5.2.0 exists: it made the phrase rules the same for every system.
- **A format change is a new format, next to the others.** A change to anything in the item above does not alter a format that exists. It is a new format with a name and a magic of its own, added next to the older ones, which stay readable and writable: a `FORMAT_NAME_N` and a `MAGIC_N` in [version.h](src/version.h), a value of `enum Format` and a row in the table of the formats, the two loops over the formats (`format_of_magic` in `common.cpp`, `low2high` in `armor.cpp`), a scheme and a `case` in `seal` and in `unseal` ([container.cpp](src/container.cpp)), a word in [main.cpp](src/main.cpp), the text of error 13, and fixtures of its own. Format 5.2.0 (DES layers) stays bit for bit what it is. Format 5.3.0 (AES-128 layers) is frozen: a change to it needs a new format name and magic. Which format encryption writes when nothing asks is a decision of its own, `DEFAULT_FORMAT` in [common.h](src/common.h); it changes no file that exists.
- **Format fixtures.** `hello.sdes` and the files in [test/format-5.2.0/](test/format-5.2.0/) are files of format 5.2.0, the files in [test/format-5.3.0/](test/format-5.3.0/) were written when format 5.3.0 was frozen, and `test_e2e` decrypts all of them. Never regenerate them: a release that fails that test has changed a format, whatever its notes say. A new format gets a directory of its own, `test/format-N/`, with files written in that format; the files of the other formats stay as they are.
- **Text from outside.** A phrase goes through `canonical_phrase` and nowhere else into the KDF; a key file and an e-mail text go through `decode_text`. Data files never do: they are bytes. What the program writes as text has LF line endings on every system. The sources are ASCII with LF line endings ([.gitattributes](.gitattributes) keeps a checkout from changing that, and the fixtures from being converted), which `test_e2e` checks, because the labels in them are hashed into the keys. `setlocale` is never called.
- **Unicode tables.** Never regenerate [unicode_tables.h](src/unicode_tables.h) from another Unicode version under the same format name: some phrases would give other keys. `test_primitives` fails on changed tables. The tables are part of every format that exists; other tables are for a new format only.
- **Randomisation is mandatory.** Salt and IV are drawn in `seal` only, in both formats. Do not add a deterministic mode or a caller-supplied salt or IV, and do not use `encrypt_block` of either cipher without the tweak: the argument for both formats is that every block has a permutation instance of its own, used once (section 4.2 and [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), sections 3 and 6.1). The eight DES layers of format 5.2.0 are below AES-128 when many blocks go through one instance, and the scheme is strong because none does ([ANALYSIS-5.2.0.md](ANALYSIS-5.2.0.md), sections 6.2 and 13). For the seven AES-128 layers of format 5.3.0 the figures for one instance are the cheapest attacks found on a construction that nobody has reviewed, not lower bounds ([ANALYSIS.md](ANALYSIS.md), sections 6.2 and 13).
- **Memory model.** Whole files are held in memory, in one buffer: `readfile` reads a regular file straight into a buffer of its size with unbuffered `read`, `seal` and `unseal` transform that buffer in place, and `writefile` writes it with unbuffered `write`. No second copy of the plaintext is made, in the heap or in stdio. `Buf` is a `std::vector` with `SecureAllocator`, which wipes every block before it is released, so a buffer that grows, shrinks or is destroyed leaves no copy; blocks of 64 KiB and more get their own mapping, excluded from core dumps. Argon2 allocates 2 GiB in phrase mode, after checking that the machine has it.
- **No global state** other than `errarg`; the DES tables are compile-time constants indexed only by loop counters, the AES code has no table, and the table of the formats is a constant.
- **The documents say what is known now.** Every document, the analysis documents, the chapters of the book in [doc/book/](doc/book/) and every section of the changelog included, gives the current figures and findings and says nothing about what an earlier text said: no "earlier revisions", "was given as", "is now", "no longer", "corrected", "superseded" or "reassessed", and no section that lists how the conclusions changed. When a figure or a finding changes, replace it in every place that names it, the sections of released versions in [CHANGELOG.md](CHANGELOG.md) included, so that the text reads as if it had always said so. The changelog says what a release contains and what it changes in the program and its files. Where a measurement comes from (which release, which tool) is a fact and stays, in section 14 of [ANALYSIS.md](ANALYSIS.md) and of [ANALYSIS-5.2.0.md](ANALYSIS-5.2.0.md). The same rule is written down for AI assistants in [.github/copilot-instructions.md](.github/copilot-instructions.md); keep the two in step.
- **The book follows the documents.** The book says what these documents say, in an order for reading from start to end, and its text is a manuscript of its own ([doc/book/](doc/book/)). A change to a document is made in the chapter that holds that section as well: every section of a document has a label in the book, `doc/book/build.sh check` (the target `book_check`) lists the sections that changed and the label of each, and `doc/book/build.sh sync` records them as carried over. Then `doc/book/build.sh pdf` (the target `book`) builds the PDF to look at, and the chapters, `sources.tsv` and the figures are committed with the documents; the PDF is not committed. The workflow [book.yml](.github/workflows/book.yml) checks that the book is in step and builds it on a push of a branch that changes the documents, the manuscript or the version, and the release builds it from the tagged commit; the repository variable `CI_BOOK` (unset: true) switches both, and a release with `CI_BOOK` false carries the book of the latest earlier release that has one ([doc/README.md](doc/README.md)). The book names no Markdown document and has no link to a file; its build stops on one. The same is written down for AI assistants in [.github/copilot-instructions.md](.github/copilot-instructions.md) and in [.github/skills/update-book/SKILL.md](.github/skills/update-book/SKILL.md), and for maintainers in [doc/README.md](doc/README.md).
- **Constant time.** `Des` and the portable code of `Aes128` must stay free of key- or data-dependent memory addresses and branches, the key expansion of AES included, which uses the S-box circuit and no table; secrets are compared with `ct_equal`, hexadecimal key digits are decoded without branches (`hex_digit` in `keys.cpp`), and `value_barrier` keeps the compiler from turning masks back into branches. Edit the DES S-boxes only through [tools/gen_des_sbox.cpp](tools/gen_des_sbox.cpp) and the target `regenerate_sbox`. The AES S-box circuits in [aes_sbox_ct.h](src/aes_sbox_ct.h) have no generator: they are the published listings gate for gate, and `test_primitives` checks both on all 256 bytes. The code for the AES instructions of the CPU stays in its two files, and so does that for the SHA-512 instructions, the only ones compiled with the flag for those instructions (section 11.3). The canonical form of a phrase is computed in constant time as well (section 7.1). In `phrase_scan`, `utf16_to_utf8` and what they call in [text.cpp](src/text.cpp), nothing that comes from the phrase is the condition of an `if`, a `?:`, an `&&` or an `||`, the bound of a loop or an index; there is no `/` and no `%` at all, also where both operands are public, because a compiler may make a division instruction of it; a table is read from its first entry to its last; a mask that chooses between two 64-bit values is widened by a shift and not narrowed to one bit, of which gcc makes a conditional jump; and a count is kept by subtracting a mask, not by adding one bit of it. `ct_valgrind` runs this code with a secret phrase, and `ct_branches` fails on a division instruction in it. [test/text_reference.cpp](test/text_reference.cpp) is the plain normaliser that the tests compare with; it changes only together with a new format.
- **Secrets are wiped.** `KeyInput`, `KeyMaterial`, `KeyMaterial530`, `Des`, `Aes128`, `SillyDesCipher`, `SillyAesCipher`, `Blake2b` and `Sha512` zeroise their key material, schedules, whitening and HMAC pad states in their destructors with `wipe` (which is `explicit_bzero` on Linux); the key-file parser, the phrase confirmation copy and the Argon2 intermediates (including the 2 GiB table) are wiped before they go out of scope. A destructor uses `wipe` and never a plain store, which the compiler drops for an object whose life ends there. The per-block tweak, the ring of tweaks that threads compute ahead (`locked_free`), the stack of each of those threads (by the thread, before it ends), the bitsliced state inside `Des::layer` and `Aes128::layer`, the round keys that `Aes128::setkey` expands before it keeps them in the form of the code that runs, the 64 bytes K inside `derive_keys_530` and the padding removed by `unpad256` and `unpad64` are wiped as well (section 12 has the list for format 5.3.0), and `main` wipes the data buffer after writing it. The one buffer that holds the user's data is therefore the only place where plaintext exists, and only for as long as it is needed. Keep new code holding key material or plaintext inside one of these types, or wipe it explicitly.
- **Secrets are kept out of stdio and `std::string`.** The phrase is a `SecretBuf` (a vector with `LockedAllocator`: private pages, `mlock`ed best effort, excluded from dumps, wiped and unmapped when freed) read byte by byte with `read(2)`; the key file is read by `readsecretfile` into a `SecretBuf` as well. A `std::string` keeps short contents inside the object, where no allocator can wipe it, and `getchar` and `fopen` leave copies in library buffers, so none of them may hold a secret. [test/residue_core.cpp](test/residue_core.cpp), run by `test_e2e` (through the scan build `sillydes_scan`, whose `exit_process` calls it, and on Linux also preloaded into the real binary), searches the finished process for the phrase, the key and the plaintext, and the test fails if any is left.
- **Making a release.** A release is a version tag; [release.yml](.github/workflows/release.yml) does the rest. In order:
  1. Decide whether the release adds a file format. Usually it does not, and then the names and the magics in [version.h](src/version.h), `DEFAULT_FORMAT` and every fixture stay as they are (see *Two versions* and *File format* above). If it does, the format comes next to the ones that exist, with a name, a magic and fixtures under `test/format-N/` of its own (see *A format change is a new format* above).
  2. Set `PACKAGE_VERSION` in [version.h](src/version.h) and update the document titles that carry the program version (line 1 of [README.md](README.md), of this file, of [TESTING.md](TESTING.md) and of the analysis and picture documents that name the program version there; `head -n 1 *.md` shows them), and set the release that the usage-text check of `test_e2e` expects in the banner. Leave every place that names a *format* (the key labels, the e-mail tags, what the README says about the formats, the fixtures, a document that is about one format). Add a `## [X.Y.Z] - date` section to [CHANGELOG.md](CHANGELOG.md), starting with whether the file format changed, and fix the compare links at its end; the workflow publishes that section as the text of the GitHub Release and stops if it is missing.
  3. Run the whole local check list of [TESTING.md](TESTING.md) section 1 from a clean tree: `rm -rf build`, then `tools/check_local.sh`, which also makes the SBOM of the build `ci`. Bring the book in step: carry the changelog section of the release and every other change that `doc/book/build.sh check` lists into the chapters, run `doc/book/build.sh sync` and `doc/book/build.sh pdf`, and look at the title page of `build/book/SillyDES.pdf`, which takes the version from `PACKAGE_VERSION`.
  4. Do steps 2 and 3 on a branch, commit there, push the branch and wait until the `build` workflow has passed it (and `constant-time`, `unicode` and `book` when it started them). Then merge it into `main` as a fast-forward (`git push origin <branch>:main`): the run of `main` finds the record of the code that passed ([tools/ci_record.sh](tools/ci_record.sh)) and skips its jobs. A dry run of the release workflow (`gh workflow run release.yml --ref <branch>`), which builds, tests and makes the SBOMs on all five targets and publishes nothing, is needed only when `release.yml` or a build command of the release changed since the last release: `build.yml` has the five release builds with the same commands. Run the arm64 binary of its artifacts under `qemu-aarch64 -cpu max`, which enforces BTI as an arm64 CPU with BTI does; the CPU of the arm64 runner may have none. Whether the release has a macOS binary is the repository variable `CI_MACOS` (unset: it has); a release with one needs a run of `build` with its macOS jobs. Whether it has a new book is the repository variable `CI_BOOK` (unset: it has); without a new one it carries the book of the latest earlier release that has one.
  5. Tag the commit on `main` `vX.Y.Z` and push the tag: `git tag vX.Y.Z && git push origin vX.Y.Z`. The tag must equal `v` plus `PACKAGE_VERSION`; the workflow stops at its first step if it does not. Only tags of the form `v<number>.<number>.<number>` trigger it.
  6. The workflow ([release.yml](.github/workflows/release.yml)) checks that the tagged commit is on `main` and that `build.yml` passed its code, checks the tag and the changelog, builds and tests on five targets (Linux x86-64 and arm64 as static PIEs, built with `-DSILLYDES_STATIC=ON` and GCC 14 on Ubuntu 24.04, so that they need no library of the system; macOS as one universal file; Windows x86-64 and arm64), opens the files of both formats of every binary with every other on the runner of each (the macOS binary on an arm64 and an Intel Mac), generates a CycloneDX SBOM for each binary ([tools/gen_sbom.sh](tools/gen_sbom.sh), which runs in bash on all three systems), attests the build provenance and the SBOM of each binary, builds the book from the tagged commit after checking that it is in step with the documents and attests it (or carries the book of an earlier release, after checking its attestation), and creates the GitHub Release with the changelog section as its notes, a line that the Windows and macOS binaries are not signed, and `sillydes-X.Y.Z-linux-x86_64`, `-linux-arm64`, `-macos-universal`, `-windows-x86_64.exe` and `-windows-arm64.exe`, an `.cdx.json` for each, the book `sillydes-X.Y.Z-book.pdf` (whose PDF title and title page must name the version) and `SHA256SUMS` over all of them; without the macOS binary and its SBOM when `CI_MACOS` is `false` at the tag, and with the book of the earlier release under its own name when `CI_BOOK` is `false`, and the notes then say so. Check the release page afterwards, and verify downloads with `sha256sum -c SHA256SUMS` and `gh attestation verify sillydes-X.Y.Z-linux-x86_64 --repo avw1ein/sillydes`, which checks the build provenance; add `--predicate-type https://cyclonedx.org/bom` to check the SBOM attestation. Releases up to 5.2.0 are Linux x86-64 only and have the SBOM attestation only.

  The same procedure, with the checks and the extra steps of a release that adds a format, is written down for AI assistants in [.github/skills/make-release/SKILL.md](.github/skills/make-release/SKILL.md); keep the two in step. An AI assistant does not push, start or watch a run itself in steps 4 to 6: the model that writes the code commits and tags locally, and a subagent on a small model, the runner monitor of [.github/skills/runner-driven-development/SKILL.md](.github/skills/runner-driven-development/SKILL.md), pushes, starts the dry run, watches the runs and reports ([TESTING.md](TESTING.md), section 7).

  Never move or reuse a published tag: a pushed tag is not run again, and users may already have its files. If a run fails before the last step, nothing was published, so fix the cause and re-run the failed workflow; if a bad release did go out, delete the release and the tag and publish the next patch version instead. Each SBOM holds the hash of its CI-built binary and is attached to the release; it is never committed. The tag `v5.1.0` already exists from before the workflow, so it will not trigger it; the first release with all five binaries and the build provenance attestation is 5.2.1.

## 11. Platforms

### 11.1 Decisions that stay

| Topic | Decision |
|---|---|
| Build system | CMake only (3.16; the presets need 3.21). C++11, extensions off, 64-bit only (`static_assert(sizeof(void *) == 8)` and a CMake error), `-O2` and no `-DNDEBUG` |
| Targets | Linux x86-64 and arm64 (gcc, clang), macOS arm64 and x86-64 (Apple clang, one universal file possible), Windows x86-64 and arm64 (MSVC) and x86-64 (MinGW-w64, MSYS2 UCRT64) |
| Operating system code | Only in [platform.h](src/platform.h) with `platform_posix.cpp` and `platform_win32.cpp`. No other source file includes an OS header or stdio; every message goes through `write_message`. `main` takes its arguments as a `std::vector<std::string>` of UTF-8 (`run`), so a `wmain` only converts and calls it |
| Text | UTF-8 inside the program: phrase, file names, messages. Windows uses wide-character (W) functions only, never the ANSI or OEM code page, and never `SetConsoleOutputCP` (it changes the user's console for the rest of the session). The program never calls `setlocale`, so `tolower`, `strtoull` and `snprintf` behave the same everywhere. MSVC builds with `/utf-8` |
| Data | Bytes. Plaintext and the binary container are never translated: a CR LF text file decrypts to the same CR LF file on every system. Windows opens with `CreateFileW`, so no text mode exists |
| Text the program writes | The armor, with LF only, the same on every system (equal containers give equal text) |
| Text the program reads | Key file, armor and phrase are accepted with every line ending and in the common encodings (section 7 and 6.3) |
| File names | Never normalised: Linux passes the bytes, macOS and Windows hand the name to the system as given |
| Phrase | One canonical form, part of the file format (section 7.1). Anything that changes the bytes of a phrase is a format change |
| File formats | 5.2.0 and 5.3.0, each byte-identical on every system. `test/format-5.2.0/*`, `test/format-5.3.0/*` and `hello.sdes` must decrypt everywhere |
| AES-128 | One portable implementation, bitsliced and constant-time, on every system and CPU. Next to it the AES instructions of the CPU, in a build that has the code for them (`SILLYDES_HW_AES`, ON by default) and on a CPU that has them: AES-NI on x86-64 and the ARMv8 Cryptography Extensions on arm64, on Linux, macOS and Windows. Which one runs is decided when the program runs, at every `Aes128::setkey`; both give the same bytes, so a file does not depend on it |
| SHA-512 | One portable implementation on every architecture. Next to it, in a build that has it (`SILLYDES_SHA512`, ON by default), the code with the SHA-512 instructions: on x86-64 (Linux, and Windows with MSVC) and on arm64 (Linux, macOS and Windows), used where `cpu_has_sha512` says that the CPU has them. The choice is made once, at the first compression; both give the same state, so a file does not depend on it |
| Threads | The main thread runs the program. For a file of 256 KiB or more, up to three more threads in format 5.3.0 and one in format 5.2.0 compute the tweaks of the cipher ahead of the chain: at least one fewer than the CPUs that the process may use, none on one CPU. The bytes of a file do not depend on them, and if the system gives fewer threads, or none, the main thread computes the rest (section 5.3) |
| Where it is verified | Everything that is not Linux runs only on GitHub's runners, real Windows and macOS ([TESTING.md](TESTING.md)); nothing counts until a runner has produced it |
| KDF side channel | Argon2i, what a phrase goes through when nothing asks, addresses its memory independently of the phrase. Argon2id (`argon2id`) takes about a quarter of the time, and its data-dependent addressing is documented ([ANALYSIS-COMMON.md](ANALYSIS-COMMON.md) section 8) |

### 11.2 What the platform layer does per system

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
| `harden_process` | `RLIMIT_CORE` 0, `PR_SET_DUMPABLE` 0, DIT on arm64 | `RLIMIT_CORE` 0, `PT_DENY_ATTACH`, DIT on arm64; the binary is signed with the hardened runtime | restrictive access list on the own process, four mitigation policies, no crash dialog, DIT on arm64 by trying the instruction (section 12) |
| Secret memory | `mmap`, `mlock`, `MADV_DONTDUMP` | `mmap`, `mlock` (no `MADV_DONTDUMP`; core dumps being off covers it) | `VirtualAlloc`, `VirtualLock` after raising the working set, `WerRegisterExcludedMemoryBlock` |
| `secret_map` | `memfd_secret` (5.14 and later) when `RLIMIT_MEMLOCK` or `CAP_IPC_LOCK` allows the size; a SIGBUS handler around the first touch of every page; null otherwise | null (no such mapping) | null |
| `lock_required`, `argon2i_requested`, `argon2id_requested`, `des_requested`, `weak_keys_allowed` | `getenv` of `SILLYDES_REQUIRE_LOCK`, `SILLYDES_ARGON2I`, `SILLYDES_ARGON2ID`, `SILLYDES_DES`, `SILLYDES_ALLOW_WEAK`; true for exactly `1` | the same | `GetEnvironmentVariableW`, true for exactly `1` |
| `lock_stack`, `scrub_stack` | `alloca` window of 256 KiB (halved under a small limit) | the same | `_alloca`, the same window |
| `read_secret_line` | `termios` without echo (restored by a destructor, and by a handler for SIGINT, SIGTERM, SIGHUP, SIGQUIT and SIGTSTP that also flushes the typed input; echo goes off again after SIGCONT; a signal that is ignored or caught already is left alone), `read(2)` to LF or end of input, of which 16002 bytes at most are kept; nothing is read when the echo cannot be switched off | the same | console: no echo (nothing is read when `SetConsoleMode` refuses), `ReadConsoleW` into a locked, wiped buffer of as many code units as bytes are kept, UTF-16 to UTF-8 by `utf16_to_utf8` (constant time; an unpaired surrogate is refused), a line that starts with Ctrl+Z is the end of the input; pipe or file: `ReadFile`, bytes as they are, 16002 at most kept |
| Arguments | the bytes | the bytes | `wmain` (MinGW: `-municode`), converted to UTF-8; an unpaired surrogate is error 4. Not `CommandLineToArgvW`, which pulls in shell32 |
| `write_message` | bytes to stdout and stderr | the same | `WriteConsoleW` when the handle is a console, UTF-8 bytes when redirected |

### 11.3 Facts and pitfalls per system

Everything below was found on a runner; the code keeps to it.

**All systems.** `long` is 32 bits on Windows: look for `long`, `unsigned long`, `strtol` and shifts wherever
text is parsed (the CRC of the armor END line was accepted as 2^32 + n on Linux and clamped on Windows; it
is `strtoll`, and counts are `uint64_t` with `PRIu64`). Sizes computed from the size of a file go through
`checked_add` and `checked_mul`. `__builtin_popcount` and `__builtin_ctz` are not portable.

**The AES instructions.** The code for them is one file for an architecture, [aes_x86.cpp](src/aes_x86.cpp) and
[aes_arm.cpp](src/aes_arm.cpp), and the compiler flag for the instructions is set on that file only, so that
no other code of the program can come to hold an instruction that a CPU may lack; `aes_x86.cpp` uses SSE2,
which every x86-64 CPU has, and nothing else besides. The flags, from [CMakeLists.txt](CMakeLists.txt):

| File | GCC and Clang (Linux, MinGW) | Apple clang | MSVC |
|---|---|---|---|
| `aes_x86.cpp` | `-maes` | `-Xarch_x86_64 -maes`, so that in a universal build only the x86-64 half gets it | none: the intrinsics need no flag |
| `aes_arm.cpp` | `-march=armv8-a+aes`, or `-march=armv8-a+crypto` for a compiler with which the AES intrinsics do not compile under the first. The build finds out by compiling them: GCC before 12 takes `+aes` as a flag and has the AES intrinsics of `arm_neon.h` under `+crypto` | none: the instructions are in its baseline for arm64 | none: the instructions are in its baseline for arm64 |

CMake asks the compiler which architecture it targets (`__x86_64__` or `_M_X64`, `__aarch64__` or `_M_ARM64`)
and not `CMAKE_SYSTEM_PROCESSOR`, which names the machine of the build. A universal macOS build compiles
both files for both architectures; each is empty for the architecture that is not its own. `aes.cpp` gets
the definition `SILLYDES_HW_AES` and then calls the code only when `cpu_has_aes()` (section 11.2) says that
the CPU has the instructions. Every runner has them, so the job `portable-aes` builds with
`-DSILLYDES_HW_AES=OFF` to run the whole suite on the portable code, and the unit tests run the portable
code next to the instructions in every build ([TESTING.md](TESTING.md) section 1). The Windows arm64 code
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

**Threads.** The threads that compute tweaks ahead (section 5.3) are made by the platform layer (`start_thread`), so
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
- Windows PowerShell 5.1 and `cmd.exe` change a piped phrase before the program sees it (README section 7,
  [TESTING.md](TESTING.md) section 4).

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
[cmake/harden.cmake](cmake/harden.cmake) links a small probe program as the program is linked (static or not)
and sets `SILLYDES_BTI` to whether it gets the marker; the hardening check requires the marker exactly when
`SILLYDES_BTI` is ON, and `bti` and `paciasp` in the code always. Release binaries
are static PIEs (`-DSILLYDES_STATIC=ON`, linked with `-static-pie`): the C and C++ libraries are in the file, so the
program runs on any 64-bit Linux whatever its C library, and there is no loader, no lazy binding and no
library search at run time. They are built on Ubuntu 24.04 with GCC 14, and carry the glibc of that system, 2.39. Details:
CMake puts `-pie` after the link options, and `-pie` after `-static-pie` makes a dynamic executable, so the
flag is passed with the libraries; only `sillydes` and the scan binary are static (Valgrind and the
preloaded residue scan need the dynamic loader, so the test programs stay dynamic and the preload scan is
left out of a static build); the `hardening` test checks that a static build has no interpreter and needs
no library; the SBOM lists the static archives that went in (package, version, SHA-256).

## 12. Memory, process and build hardening

How the program keeps secrets from leaving the process, and how that is checked. What it does per system
for a user is in the README, section 8; the threat model is in [SECURITY.md](SECURITY.md).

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
bound symbol, would save them on the stack after the wipe ([TESTING.md](TESTING.md) section 3 has the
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
| The tweaks that threads compute ahead for a file of 256 KiB or more; what such a thread leaves on its stack | the ring of `tweaked_cbc`, in locked memory; the stack of the thread | `locked_free`; the thread, before it ends (section 11.3) |
| The padding that `unpad64` removes | the data buffer | `wipe` in `unpad64` |

`test_primitives` checks what the destructors of `Aes128`, `SillyAesCipher` and `KeyMaterial530` leave: two
objects made with different keys must be the same bytes afterwards. The residue scan looks for these values
in the finished process ([TESTING.md](TESTING.md) section 3).

**Best effort, silent.** Locking limits differ by system and distribution (macOS and Windows have small
defaults; Windows needs a larger working set first). Every hardening call may fail and is then ignored; the
tests skip below a limit. What cannot be locked (the data buffer, the 2 GiB table without a large limit)
can be swapped (`requirelock` or `SILLYDES_REQUIRE_LOCK=1` makes the table an error, level 15): encrypted swap is the remedy, and hibernation writes all of RAM whatever was locked.

**Process hardening** ([README](README.md) section 8 has the table): Linux and macOS set `RLIMIT_CORE` to 0;
Linux clears the dumpable flag, macOS calls `PT_DENY_ATTACH` and is signed with the hardened runtime. Windows
replaces the access lists of the process and of its main thread (and `start_thread` that of every other thread) by one entry that gives the owner only
`PROCESS_QUERY_LIMITED_INFORMATION`, `PROCESS_TERMINATE` and `SYNCHRONIZE` (thread: the matching thread rights), plus an OWNER
RIGHTS entry that grants `READ_CONTROL` only (so a debugger or dump tool of the same user cannot read it, and
the owner cannot rewrite the list), sets the mitigation policies for dynamic code, extension points (AppInit DLLs,
global hooks), remote images and child processes, switches off the crash dialog, and registers secret blocks
with Windows Error Reporting as excluded from dumps. The strict handle check (an exception on an invalid
handle) is left out on purpose: the program closes each handle once, so the gain is
small and a crash is worse than a failed call. An administrator, root and (on Windows) the debug privilege
are not stopped; this is a mitigation, not a boundary. A user-only access list on output files was
decided against: they inherit the folder's list, as every program's files do.

**Build hardening** ([cmake/harden.cmake](cmake/harden.cmake); every flag is tried first and left out if the
compiler does not know it; `SILLYDES_HARDEN=OFF` turns it off). Linux: `-fstack-protector-strong`,
`-fstack-clash-protection`, `-fcf-protection=full` (x86-64) or `-mbranch-protection=standard` (arm64: PAC, and
the BTI marker where every input has it; never `-z force-bti`),
`-D_FORTIFY_SOURCE=3` (not in Debug, not with the sanitizers), PIE, `-z relro -z now -z noexecstack`.
macOS: stack protector, fortify 2, PIE by default, the signature. MinGW: stack protector, `--dynamicbase
--nxcompat --high-entropy-va`. MSVC: `/GS /sdl /guard:cf /Qspectre`, `/DYNAMICBASE /HIGHENTROPYVA
/NXCOMPAT /GUARD:CF /CETCOMPAT`. The `hardening` test reads the finished binary
([cmake/check_hardening.cmake](cmake/check_hardening.cmake)), so a flag that was passed but did nothing fails.

**Constant time.** `value_barrier` (an empty asm on GCC and clang, a volatile read on MSVC) keeps the
compiler from turning masks into branches in `Des::setkey`, `ct_equal` (the MAC compare), `has_weak_key` and the
key file's hexadecimal decoding (`hex_digit`, branch-free, tested for every byte value). On arm64 CPUs that have it,
the data-independent timing mode (DIT) is switched on in `harden_process` for the main thread and in `start_thread` for every other:
`getauxval` on Linux, `sysctl hw.optional.arm.FEAT_DIT` on macOS, and on Windows arm64 (which has no way to ask) by trying the instruction under SEH. The DES layers are bitsliced, with no
secret-dependent address or branch. So are the AES layers in the portable code, key expansion included: the
S-box and its inverse are circuits, and the quarter shuffle moves bytes between fixed places. The code for the AES instructions of the CPU has no table and no branch on key or data to begin with. SHA-512, in the portable code and with the SHA-512 instructions, is additions, XORs, rotations by fixed amounts and Boolean functions. The canonical form of a phrase is made with full
scans of the Unicode tables, masks and a sort whose comparisons are fixed (section 7.1), and so is the UTF-8 of a
line of a Windows console. Argon2i addresses
its memory independently of the phrase; Argon2id is not
constant-time, by design ([ANALYSIS-COMMON.md](ANALYSIS-COMMON.md) section 8). Verified for both formats with
Valgrind, a branch report and a timing test ([TESTING.md](TESTING.md) section 5): measured, not proved.
