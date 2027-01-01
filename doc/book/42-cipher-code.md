# The cipher, the files and the phrase in the code {#ch:code}

@Ch:structure described how the program is organised: its units, its classes and the flow of a run. This chapter goes into what those units do. The scheme itself was described in @sec:rd-4 in words and in [@ch:pictures-530; @ch:pictures-520] in pictures; here it is shown as it is programmed, with the names of the functions, the classes and the constants.

@Sec:st-5 is the cipher: the derivation of the keys of a container, one block on its way through the core, CBC with the tweak, and the padding. @Sec:st-6 has the files: the binary container, the e-mail text and the key file. @Sec:st-7 follows a phrase from the prompt through its canonical form to the keys. @Sec:st-8 says how a failure ends the program and lists the error codes with the functions that raise them.

## The cipher in detail {#sec:st-5}

Both formats have the same four parts: the keys of one container, a wide block that goes through the layers of the core, CBC with a tweak around the core, and the padding. Each part below describes format 5.2.0 (DES layers) first and format 5.3.0 (AES-128 layers) second.

### Key derivation {#sec:st-5-1}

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

The phrase arrives here in its canonical form (@sec:st-7-1), with 20 to 1000 characters; its bytes are the Argon2 password (@sec:st-7-2). In format 5.2.0 with a key file the salt does not feed key derivation but still feeds the whitening and tweaks, so two files made with the same key file share nothing. In format 5.3.0 the salt is in every key, with a key file as with a phrase, which is why its cipher is not given the salt; the mask key keys the whitening and the tweak. K and the HMAC outputs that are not kept are wiped before `derive_keys_530` returns.

### One block {#sec:st-5-2}

**Format 5.2.0: 256 bytes, 32 words of 8 bytes.** `SillyDesCipher::encrypt_block` applies a keyless nibble permutation first, then eight rounds of: XOR with a 256-byte whitening block, DES on each of the 32 eight-byte words with that layer's key, and a nibble swap whose group size cycles 16, 32, 64, 128, 256, 16, 32 bytes. A ninth whitening block is XORed at the end. The nibble swaps spread every bit across the whole 2048-bit block. Whitening block *j* is four HMAC-SHA-512 outputs, keyed with all 64 key bytes, over the label `SillyDES 5.2.0 white`, the salt, *j* and a counter.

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

The DES pass is one call to `Des::layer`, which is bitsliced: the 32 words are transposed into 64 `uint32_t` values, one per DES bit position, with one word per lane, so the same key runs over all 32 words at once. The S-boxes are boolean circuits (algebraic normal form of the FIPS 46 tables, generated into `src/des_sbox_ct.h` by the target `regenerate_sbox`), the permutations are index renamings with constant indices, and the subkey bits are stored as all-ones or all-zeros lane masks. Nothing in the pass reads memory at a key- or data-dependent address or branches on key or data. `Des::block` runs one word through the same path and exists for the known-answer tests.

**Format 5.3.0: 64 bytes, four words of 16 bytes.** `SillyAesCipher::encrypt_block` runs `AES_LAYERS` = 7 rounds of: XOR with a 64-byte whitening block, AES-128 on each of the four 16-byte words with that layer's key, and, between the layers, the quarter shuffle. An eighth whitening block is XORed at the end. There is no mixing before the first layer and none after the last. Whitening block *j* (0 to 7) is one HMAC-SHA-512 output under the mask key, over the label `SillyDES 5.3.0 white` and the byte *j*; a block is as long as one HMAC-SHA-512 output.

The quarter shuffle (`quarter_shuffle`) has no key. A word is 16 bytes in four pieces of 4 bytes; piece *p* is bytes 4*p* to 4*p*+3 of the word, one column of its AES state. Piece *p* of word *w* goes to piece *p* of word *w* XOR *p*. So every word keeps its piece 0 and gets one piece from each of the other three words, and the shuffle is its own inverse. `decrypt_block` runs the same steps backwards.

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

The AES pass is one call to `Aes128::layer`, which runs one key over the four words. The class has two implementations that give the same bytes:

- The portable code is bitsliced over 64 lanes, one for each byte of the block: the state is eight 64-bit values, one for each bit of a byte, and every step of a round works on all 64 bytes at once. The S-box and its inverse are circuits of AND, XOR and XNOR gates, 113 and 121 gates, those of Boyar and Peralta, written out in `src/aes_sbox_ct.h` gate for gate from the published listings. The key expansion sends its bytes through the same S-box circuit, and the round key bits are stored as masks over the four words. Nothing reads memory at a key- or data-dependent address or branches on key or data, and there is no table.
- The code for the AES instructions of the CPU is in `src/aes_x86.cpp` (AES-NI, x86-64) and `src/aes_arm.cpp` (the ARMv8 Cryptography Extensions, arm64), behind `src/aes_hw.h`. It takes the round keys of FIPS 197 for encryption and those of the equivalent inverse cipher for decryption.

`Aes128::setkey` chooses: the instructions where `Aes128::hardware_available()` says that the build has that code (the CMake option `SILLYDES_HW_AES`, @sec:st-9) and that the CPU has the instructions (`cpu_has_aes` of the platform layer, @sec:st-11-2), the portable code otherwise. The choice is made when the program runs, and only the round keys of the code that runs are kept. `setkey(key, hardware)` lets a test make the choice, and `Aes128::block` runs one word through the same path for the known-answer tests.

The layer cipher is AES-128 and not AES-256: the key expansion of AES-256 has 7 rounds for a key of 256 bits, where that of AES-128 has 10 rounds for 128 bits (@sec:a53-11-5).

### CBC with tweak {#sec:st-5-3}

The mode is the same in both formats. For block *i*: `work = plain[i] XOR previous_ciphertext XOR tweak(i)`, then `encrypt_block`, then `XOR tweak(i)`, giving ciphertext *i*. The first "previous" value is the random IV. The tweak is as long as a block and differs for every block index, so every block uses its own permutation. Decryption reverses the steps and uses the previous ciphertext block as chain value. The tweak is wiped when the last block is done.

- Format 5.2.0: the tweak is 256 bytes, four outputs of HMAC-SHA-512 keyed with all 64 key bytes, over the label `SillyDES 5.2.0 tweak`, the salt, the block number and a counter.
- Format 5.3.0: the tweak is 64 bytes, one output of HMAC-SHA-512 under the mask key, over the label `SillyDES 5.3.0 tweak` and the block number as 8 bytes, most significant first. The salt is in the mask key.

The tweaks depend on the keys and the number of the block, not on the data, so they can be computed before the blocks that use them; the chain of encryption cannot, because every block needs the one before. So threads compute the tweaks of a large file ahead, when it is encrypted and when it is decrypted. `tweaked_cbc` in `src/tweak_ring.cpp` is the chain of both formats; `cbc_encrypt` and `cbc_decrypt` of either cipher call it with the number of threads, which `seal` and `unseal` get from `tweak_workers(usable_cpus(), n, TWEAK_WORKERS)`:

- A chunk is the tweaks of 16 KiB of data: 256 blocks of format 5.3.0 or 64 of format 5.2.0. A file of fewer than 16 chunks (256 KiB) gets no threads, and neither does a process that may use one CPU; otherwise one CPU stays for the chain and the others compute tweaks, at most `TWEAK_WORKERS` of the cipher: three in format 5.3.0, where a tweak without SHA-512 instructions takes about twice as long as the core, and one in format 5.2.0, where a tweak is a small part of the time of a block.
- Without threads the caller computes the tweak of one block after the other.
- With threads there is a ring of `2 * threads + 2` slots of a chunk each in locked memory (`locked_alloc`). Each chunk is claimed once, by a thread or by the chain, through an atomic counter. A thread claims chunk *k* only when the chain has used chunk *k* minus the number of slots, so that its slot is free, fills it and marks it ready. The chain takes the chunks in order: one that nobody has claimed it computes itself, so it waits only for a chunk that a thread is computing, never for a thread that has not started or that sleeps. The ring therefore cannot stall, whatever number of threads the system gives, none included. A thread that waits pauses the CPU 64 times, then gives up its time slice, and a thread that is far ahead of the chain sleeps for short times after that. After the last chunk the threads are joined and the ring is wiped (`locked_free`).
- The bytes of a file are the same for every number of threads; `test_primitives` checks 0 to 7 threads in both formats against a plain CBC written in the test, block by block with `tweak` and `encrypt_block`.

### Padding {#sec:st-5-4}

`pad256` (format 5.2.0) appends random bytes so the length becomes a multiple of 256, with at least one byte of padding. The last byte stores the number of real bytes in the final block (0 to 255) XORed with `lenmask`.

`pad64` (format 5.3.0) appends random bytes so the length becomes a multiple of 64, with at least one byte of padding. The last byte stores the number of real bytes in the final block (0 to 63) in its low six bits and two random bits above them, XORed with `lenmask`.

`unpad256` and `unpad64` are only called after authentication has succeeded; they wipe the bytes they remove. All four work in place on the caller's buffer.

## File formats {#sec:st-6}

This section has the three kinds of file: the binary container that `seal` makes, the e-mail text that `high2low` makes of a container, and the key file.

### Binary container {#sec:st-6-1}

A container has the same parts in both formats. The block of the cipher differs, and with it the IV (one block), the header and the padding:

```mermaid
flowchart LR
    A["magic<br/>4 bytes<br/>S D 5 0x20<br/>or S D 5 0x30"] --> B["KDF params<br/>4 bytes<br/>logm t p variant"] --> C["salt<br/>16 bytes"] --> D["IV<br/>one block:<br/>256 or 64 bytes"]
    D2["IV<br/>one block:<br/>256 or 64 bytes"] --> E["ciphertext<br/>n blocks"] --> F["HMAC tag<br/>64 bytes"]
```

The parts are drawn in two rows, in the order of the file. The first row is the header; the IV, which ends it, is drawn again at the start of the second row.

::: whole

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

:::

`unseal` takes the format from the magic and every length from the `FormatInfo` of that format; a size that does not fit (no room for header, one block and tag, or a body that is no multiple of the block) is error 13.

The KDF parameters of a container are checked before use, in both formats and also in a container made with a key file: `unseal` takes the four bytes only when they are one of the two sets that encryption writes (`kdf_written`: `ARGON2I_KDF` or `ARGON2ID_KDF`), and anything else is error 13. The header is read before the tag can be checked, so this is what keeps a file from choosing a small table or a single pass for the phrase of whoever opens it.

`kdf_ok` is the bound of the derivation code itself: `logm` (log2 of the Argon2 memory in KiB) 10 to 21, lanes `p` 1 to 8, so at most 2 GiB of memory, and the variant byte (header byte 7): 0 is Argon2id with passes `t` 1 to 4, 1 is Argon2i with `t` 3 to 8, anything else is rejected. Only a test reaches that range, with `KeyInput::any_kdf`, to seal and open containers with a table of 1 MiB.

`seal` writes the parameters that `main` passes to it. With a phrase that is `DEFAULT_KDF`, which is `ARGON2I_KDF` (`logm=21, t=6, p=4, variant=1`: 2 GiB, six passes, four lanes), unless the word `argon2id` or `SILLYDES_ARGON2ID=1` asks for `ARGON2ID_KDF` (`logm=21, t=1, p=4, variant=0`: 2 GiB, one pass, four lanes; RFC 9106's first recommendation); @sec:st-4-1 has the order of the words and the variables. With a key file it is `KEYFILE_KDF`, the bytes of `ARGON2ID_KDF`: no KDF runs for a key file and nothing reads them, but the tag covers them and `kdf_written` must accept them. Decryption reads the variant from the header and needs no word.

`argon2` in `kdf.cpp` is one implementation for both variants: Argon2i is the data-independent addressing of the first half pass applied to every pass, with the type 1 in the address blocks and in the initial hash.

### E-mail (armored) format {#sec:st-6-2}

`high2low` appends a `0xFF` end marker, encodes the bytes with a 64-character alphabet (`0-9 : ;`, `A-Z`, `a-z`), inserts a newline at regular intervals, and wraps the result in a BEGIN line (N is the count of encoded characters) and an END line that name the format of the container:

::: whole

| | Format 5.2.0 | Format 5.3.0 |
|---|---|---|
| BEGIN line | `*BEGIN SillyDES 5.2.0 message, valid char: N` | `*BEGIN SillyDES 5.3.0 message, valid char: N` |
| END line | `*END SillyDES 5.2.0 message, CRC: C` | `*END SillyDES 5.3.0 message, CRC: C` |

:::

The encoding between the lines is the same for both formats. The newline is LF on every system, so equal containers give equal text.

`low2high` first undoes the encoding another system may have given the text (`decode_text`: a UTF-8 byte order mark is removed, UTF-16 with a byte order mark becomes bytes), scans for the first BEGIN line of either format, which decides the format of the text, decodes exactly N valid characters while ignoring everything else (whitespace, line breaks, quoting damage), finds the END line of the same format (an END line of the other format is no END line: error 11), checks the CRC-32 and removes the end marker. It reports the format to its caller, and `unseal` refuses (error 13) a container whose magic is of another format than the tag lines named.

A line may end in LF, CR LF or CR. The BEGIN line must start at the beginning of a line, and the END line is looked for where the body ends and then at the beginning of every line after it, so a message whose tag lines are quoted or indented is not found (error 8 for the BEGIN line, error 11 for the END line). The CRC only catches transmission damage; authenticity comes from the HMAC checked afterwards in `unseal`.

### Key file {#sec:st-6-3}

One format of key file serves both file formats. Eight keys of 16 hexadecimal digits, one per line, the first word of the line; the rest of the line is a comment. Empty lines and lines that start with `;` are skipped, spaces and tabs before a key are allowed, and what follows the eighth key is not read. `readkeyfile` passes the file through `decode_text` first and takes LF, CR LF and CR as line endings, so a key file saved by an editor or a shell on another system gives the same keys. The text is read by `readsecretfile` into a `SecretBuf`, the locked and wiped buffer that also holds the phrase. Anything else is error 5, which names the file and never its contents.

The eight keys are 64 bytes. Format 5.2.0 takes them as the eight DES keys of its layers, and all 64 bits of each also feed the whitening and the tweak, the parity bits included. Format 5.3.0 takes the 64 bytes as K, the key of the HMAC-SHA-512 that derives every key of a container (@sec:st-5-1), so all 512 bits count there as well.

In format 5.2.0 `seal` refuses (error 16), after the keys are derived and before anything is encrypted, a set of eight keys in which one is weak in the wide sense: at most four different round keys. The round keys are rotations of the halves C and D that PC-1 makes of the 56 key bits, so that is the case exactly when both halves repeat with a period that divides 4 (`has_weak_key` in `keys.cpp` tests `h == rotl28(h, 4)` for both). That is 16 x 16 = 256 settings of the key bits, times 256 parity settings: the 4 weak keys (one round key), the 12 semi-weak keys (two) and 240 keys with four round keys, among them the 48 "possibly weak" keys of the published list. An exhaustive search over all 2^28 values of each half (the partition of the 16 rounds by equal PC-2 bits, combined) finds no other key with four or fewer round keys.

The test is branch-free and has no index on the key; only its verdict is used, and `seal` branches on it, which is why `ct_valgrind` runs `seal` with `allow_weak` set and `has_weak_key` on its own. It sees the keys of a phrase too (`KeyMaterial::key`, after Argon2). `unseal` does not check, so files that were made with such a key still open.

Allowing weak keys is for research only, and is documented as such in the usage text, in @sec:rd-7-key-file and in the message of error 16. `main` sets `allow_weak` from the word `allowweak` or from `SILLYDES_ALLOW_WEAK=1` (`weak_keys_allowed` of the platform layer, exactly `1`, as for the other variables).

Format 5.3.0 has no such check: AES-128 has no key that is refused, `Scheme530::check_keys` is empty, and the word `allowweak` when encrypting in that format is error 10 (@sec:st-4-1).

## Phrase input {#sec:st-7}

The phrase prompt is `getphrase` of the unit `keys` (@sec:st-3). The diagram shows the states that it goes through and how it ends.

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

Echo is switched off on a terminal, and switched back on by a destructor however the prompt is left; if it cannot be switched off, `read_secret_line` reads nothing and the program stops with error 10.

The phrase is read by `read_secret_line` of the platform layer into a `SecretBuf` that is reserved once for all that is kept of a line, 16002 bytes, so no stdio buffer holds a copy and the buffer never grows: what a line has beyond that is read and not kept, and `canonical_phrase` refuses the line as too long (@sec:st-7-1). It is read with `read(2)`, one byte at a time, on Linux and macOS, and on Windows with `ReadConsoleW` on a console (UTF-16, of which as many code units are kept as bytes of a line, made UTF-8 by `utf16_to_utf8` of `src/text.cpp` without a branch on what was typed; an unpaired surrogate is refused; a line that starts with Ctrl+Z is the end of the input) and with `ReadFile` on a pipe or a file, where the bytes are taken as they come, which is why a PowerShell 5.1 pipe of ASCII (every other character a `?`) cannot be told from the real phrase.

Piped input is read once and never confirmed. The confirmation compares canonical forms: their lengths, and then their bytes with `ct_equal`.

### The canonical form of a phrase {#sec:st-7-1}

What a terminal or a pipe delivers for one typed phrase differs between systems, keyboards and shells. `canonical_phrase` in `src/text.cpp` turns the line that was read into the bytes that are hashed, in these steps, the same ones for encryption and decryption:

| Step | What | If it fails |
|---|---|---|
| 1 | Remove one trailing CR | |
| 2 | The bytes must be well-formed UTF-8: shortest form, no surrogates, at most U+10FFFF | refused |
| 3 | No control character (U+0000-001F, U+007F-009F), so no tab and no escape sequence of an arrow key | refused |
| 4 | Normalise: compatibility decomposition, removal of the code points with the property Default_Ignorable_Code_Point, canonical ordering, canonical composition. This is NFKC of the text without its invisible characters | |
| 5 | Remove trailing spaces | |
| 6 | At least 20 and at most 1000 code points must be left | refused |

Step 4 makes one phrase of an accent typed as a separate character, of full-width and half-width forms, of no-break and other spaces and of ligatures, and removes zero width characters, soft hyphens, direction marks, variation selectors and a byte order mark. Leading spaces, case and look-alike characters are left as they are. A line of more than 16000 bytes, a CR at its end not counted, is refused as too long before step 1 and without being looked at: that is 16 bytes for each of the 1000 code points, and a code point of the canonical form needs at most 12 when it is typed in its parts (`test_primitives` computes that from the tables). A refused phrase is asked again on a terminal and is error 10 otherwise; that happens before the key derivation, so an unusable phrase never costs the 2 GiB of Argon2 and never ends in error 13.

**These rules are part of the file format**: they decide which keys a phrase gives. So are the tables in `src/unicode_tables.h`, which `tools/gen_unicode.cpp` makes from the Unicode Character Database, version 18.0.0: 5982 decompositions, 422 ranges of combining classes, 961 composition pairs and 17 ranges of ignorable code points; Hangul syllables are computed. Characters that a later Unicode version adds pass through unchanged. `test_primitives` compares a SHA-512 of the tables with a stored value, so that tables of another version cannot slip in under the same format name.

**The canonical form is computed in constant time.** No branch, no memory address and no division depends on the characters of the phrase, and every loop runs to a bound that follows from the number of bytes of the line. `phrase_scan` in `src/text.cpp` does steps 1 to 6 in this way:

- The UTF-8 check and the decoding are one pass with its state in masks. A code point is put in the slot of its first byte; the slots of its other bytes hold nothing.
- Decomposition: every slot is compared with all 5982 entries of the table, and a Hangul syllable is taken apart with multiplications where the definition divides. What slot $i$ becomes goes to the cells from $6i$ on. Six cells for every byte are enough: the longest decomposition has 18 code points and replaces the three bytes of U+FDFA, and a code point of two or of four bytes becomes at most three.
- Every cell is compared with all 17 ranges of ignorable code points and all 422 ranges of combining classes.
- Canonical ordering is one sort of all cells, by the number of the starter before them, their class and their place. The sort is the merge exchange of [Knuth](#ref-knuth-1998) (algorithm 5.2.2M): which cells are compared depends on their number alone, and two cells change places through a mask.
- Composition is one pass. The starter is kept in a variable while marks may still join it and is written when the next starter comes, with the place where it stood; every pair is compared with all 961 pairs of the table and with the arithmetic of Hangul.
- Every code point becomes four cells of one byte of UTF-8, and a second sort brings the bytes into their order and next to each other. One pass from the end drops the trailing spaces and counts the bytes and the code points.

A choice between two values is made with a mask (`sel`), never with a branch, and `value_barrier` stands where a mask is made, so that the compiler cannot turn it back into one. `canonical_phrase` is `phrase_scan` and the branches on what it found: whether the phrase can be used, and how long its canonical form is. So what an observer of the time or of the cache can learn of a phrase is the number of bytes of the line, the number of bytes of its canonical form, which is the length of what Argon2 is given, and the refusal. `normalize`, by which the tests reach step 4, is the same code with 18 cells for a code point.

A cell is a 64-bit word (the code point in 21 bits, its place in 17, its class in 8, the number of its starter in 17) and a byte cell a 32-bit word. They are in vectors with `LockedAllocator` like the phrase itself, so they are locked, wiped and unmapped when released, and the arrays on the stack that hold a decomposition are wiped before they are left. When the canonical form is made, the phrase is given a buffer of its own size, and the larger ones of the reader and of the normalisation are wiped and released before the keys are derived. The work is about 15 microseconds for every byte of the line on a recent Linux PC, 1.8 ms for a line of 100 bytes and 0.24 s for the longest line, and the memory is 172 bytes for every byte of the line, 17 KB and 2.8 MB for the same two.

### From the phrase to the keys {#sec:st-7-2}

The bytes of the canonical phrase are the password of Argon2 (RFC 9106, version 0x13; `argon2` in `src/kdf.cpp`), and the salt is the 16-byte salt of the container. The output is 128 bytes in format 5.2.0 (the DES keys and the MAC key) and 64 bytes in format 5.3.0 (K, from which every key follows as it does with a key file; @sec:st-5-1).

::: whole

| Parameters | Variant byte | Memory | Passes | Lanes | Written when |
|---|---|---|---|---|---|
| `ARGON2I_KDF`, which is `DEFAULT_KDF` | 1, Argon2i | 2 GiB (`logm` 21) | 6 | 4 | nothing asks; the word `argon2i`; `SILLYDES_ARGON2I=1` |
| `ARGON2ID_KDF` | 0, Argon2id | 2 GiB (`logm` 21) | 1 | 4 | the word `argon2id`; `SILLYDES_ARGON2ID=1` |

:::

The default is the same for both formats. Argon2i addresses its memory independently of the phrase in every pass, which is what a machine shared with untrusted code needs, and takes more passes to hold the same ground against time-memory trade-offs (RFC 9106, section 7.2). Argon2id does so only in the first half of the first pass (@sec:ac-8). Measured on an Intel Core Ultra 7 265 under Linux, on one core, with the build of the `ci` preset: a phrase adds about 7.5 s to a run with Argon2i and about 1.8 s with Argon2id, in either format, and the peak memory is 2.0 GiB.

The choice is made when encrypting (@sec:st-4-1) and written in header bytes 4 to 7, which the tag covers. Decryption runs what the header says, which must be one of the two sets that encryption writes (`kdf_written`, @sec:st-6-1). Before the table is allocated `argon2` checks that the machine has the memory (error 7), and with `requirelock` or `SILLYDES_REQUIRE_LOCK=1` a table that cannot be locked in RAM is error 15 (@sec:st-12).

## Error handling {#sec:st-8}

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
