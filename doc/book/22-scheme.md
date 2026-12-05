# The encryption scheme {#sec:rd-4}

@Sec:rd-2 gave the reasons for the scheme. This chapter gives the scheme itself, in words. It starts with an outline, @sec:rd-3: the plan that the two formats share, and where they differ. [@Sec:rd-4-1; @sec:rd-4-2] give the steps that one block goes through in each format; @sec:rd-4-3 gives what is written to the file.

The two chapters that follow show the same steps in pictures, @ch:pictures-530 for format 5.3.0 and @ch:pictures-520 for format 5.2.0. The analysis of the scheme is in @part:security.

## The scheme in outline {#sec:rd-3}

Encryption is done in independent steps. Besides the cipher steps, which run DES or AES-128 over every word of a wide block, there are keyless mixing steps, which carry what one word holds into the other words: the block expansion in format 5.2.0 and the quarter shuffle in format 5.3.0. The two formats follow the same plan and differ in the cipher, the width of the block and the mixing:

::: whole

| | Format 5.3.0 | Format 5.2.0 |
|---|---|---|
| Block | 512 bits: four words of 128 bits | 2048 bits: 32 words of 64 bits |
| Cipher steps | 7, each AES-128 under one key on all four words | 8, each DES under one key on all 32 words |
| Mixing steps | 6, the quarter shuffle, between the cipher steps | 8, the block expansion, before each cipher step |
| Whitening | 8 values of 512 bits | 9 values of 2048 bits |
| Tweak of a block | 512 bits | 2048 bits |
| Keys of the cipher steps | seven 128-bit keys, made for every file from the 512 key bits and the salt | the eight 64-bit keys of the key file or of the phrase |

:::

**Format 5.2.0.** Besides the DES steps there are block expansion steps. The block expansion steps widen the block to 2048 bits and spread every input bit over the whole block. They are keyless, so they do not add key strength.

Total encryption is performed on 2048-bit blocks. Standard DES uses 64-bit blocks and has a key space of $2^{56}$. SillyDES uses eight 64-bit keys, $2^{512}$ values in all (see @sec:rd-2).

**Format 5.3.0.** Total encryption is performed on 512-bit blocks: four words of 128 bits, the block of AES, which together are as long as one HMAC-SHA-512 output. Each AES step encrypts the four words with AES-128 under the key of that step. The quarter shuffle between two AES steps cuts every word into four pieces of 32 bits; a word keeps one piece and gets one from each of the other three words, so after it every word holds a part of all four. It is keyless, like the block expansion.

The key is the same 512 bits as in format 5.2.0: the eight lines of a key file, or what the phrase derivation gives. HMAC-SHA-512 makes the seven AES keys from all 512 bits and the random salt of the file, so two files encrypted with the same key file share no AES key.

**Both formats.** Two more ingredients tie the cipher steps together. Before each cipher step, and once more after the last one, the whole block is XORed with a *whitening* value as wide as the block. The whitening values, nine in format 5.2.0 and eight in format 5.3.0, are fixed for one file: they are computed with HMAC-SHA-512 from all key bits and the file's random salt. This means every bit of the key influences every step, including the eight parity bits per key that DES itself ignores, and two files encrypted with the same keys still use different whitening.

On top of that, every block gets its own *tweak*, again an HMAC-SHA-512 of the keys, the salt and the block number. The tweak is XORed into the block before the steps of [@sec:rd-4-1; @sec:rd-4-2] and into the result afterwards. So no two blocks, within one file or across files, are ever encrypted by the same permutation, which is what rules out the usual block-matching attacks on a large file and is what the strength of the cipher depends on (@sec:rd-2-2). The blocks are also chained (CBC) and the whole output is protected by an HMAC-SHA-512 tag, so a changed file is rejected rather than decrypted to garbage.

On completion of encryption, the result can be translated into Low-ASCII (e-mail style) using the following characters:

```
0123456789:; ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz
```

This makes the output file about 133% of the size of the input file. Very small files will grow more. Start and end lines are added, and also a newline (LF) after every 60th character.

## Format 5.2.0 (DES layers) {#sec:rd-4-1}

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

Each whitening is 2048 bits and is made from all eight keys and the salt with HMAC-SHA-512, so every bit of every key matters, including the bits that DES itself ignores, and two files made with the same key file share no whitening. The tweak of step 0 is made the same way from the keys, the salt and the block number. @ch:pictures-520 draws these sixteen steps byte by byte.

## Format 5.3.0 (AES-128 layers) {#sec:rd-4-2}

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

::: whole

| Key | How it is made |
|---|---|
| AES key of step n (n = 1 to 7) | the first 16 bytes of HMAC-SHA-512 under K of `SillyDES 5.3.0 aes`, the salt and the byte n - 1 |
| Mask key, 64 bytes | HMAC-SHA-512 under K of `SillyDES 5.3.0 mask` and the salt |
| MAC key, 64 bytes | HMAC-SHA-512 under K of `SillyDES 5.3.0 mac` and the salt |
| Mask of the length byte | the first byte of HMAC-SHA-512 under K of `SillyDES 5.3.0 pad` and the salt |
| Whitening n (n = 1 to 8), 64 bytes | HMAC-SHA-512 under the mask key of `SillyDES 5.3.0 white` and the byte n - 1 |
| Tweak of a block, 64 bytes | HMAC-SHA-512 under the mask key of `SillyDES 5.3.0 tweak` and the number of the block as 8 bytes, most significant first; the first block is number 0 |

:::

So every bit of K and every bit of the salt matters to every key, whitening and tweak, and two files made with the same key file share none of them. The last byte of the padding holds the number of data bytes in the last block (0 to 63) in its low six bits and two random bits above them, XORed with the mask of the length byte. @ch:pictures-530 draws these thirteen steps and the way from the key file or the phrase to the keys.

## The file {#sec:rd-4-3}

The output consists of: a 4-byte header (S, D, 5, and then 48 for format 5.3.0 or 32 for format 5.2.0: the file format's major version, then minor times 16 plus patch), the phrase hashing parameters (4 bytes: log2 of the memory in KiB, the passes, the lanes, and which Argon2 variant, 0 for Argon2id and 1 for Argon2i), the salt (16 bytes), the IV (one block: 64 bytes in format 5.3.0, 256 bytes in format 5.2.0), the encrypted blocks, and a 64-byte HMAC-SHA-512 tag over all of it. The MAC key is 512 bits, taken from the same keys or phrase as the keys of the cipher. Decryption reads the format from the first four bytes. It checks the tag before it decrypts anything and stops with error 13 if the tag does not match.

::: whole

| | Format 5.3.0 | Format 5.2.0 |
|---|---|---|
| Before the encrypted blocks | 88 bytes = 4 + 4 + 16 + 64 | 280 bytes = 4 + 4 + 16 + 256 |
| Block | 64 bytes | 256 bytes |
| Padding | 1 to 64 bytes | 1 to 256 bytes |
| Tag | 64 bytes | 64 bytes |
| File for a message of 1 byte | 216 bytes | 600 bytes |

:::

With a key file no phrase is hashed, and the four parameter bytes are 21, 1, 4, 0. With a phrase they are 21, 6, 4, 1 for Argon2i and 21, 1, 4, 0 for Argon2id.

The salt and the IV come from the system random generator on every encryption; there is no option to choose or repeat them, and the program stops with error 14 if the generator fails. Encrypting the same file twice therefore gives two unrelated outputs. This is deliberate: it is what guarantees that no two blocks, in one file or across files, are ever encrypted by the same cipher instance.
