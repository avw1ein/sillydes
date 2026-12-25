# Why it is built this way {#sec:rd-2}

@Part:program showed what the program does for its user. This part describes the encryption scheme behind it, and it starts with the reasons. This chapter says what a file gets from the scheme and what that costs, where the strength comes from, why the layers are AES-128 in one format and DES in the other, what the layers add, what the slowness of the program means and who pays for it, and within which limits all of this holds.

The introduction set out the three costs of an attack: work, data and memory (@sec:intro-costs). This chapter relies on them. The steps of the scheme follow in @sec:rd-4, and the analysis behind the figures of this chapter is in @part:security.

## In short {#sec:rd-2-1}

What you get, with a key file of random keys, in either format:

- **A 512-bit key.** The best approach known is to try every key: about $2^{512}$ guesses, or about $2^{256}$ steps on a quantum computer (Grover's algorithm). For AES-256 the figures are $2^{256}$ and $2^{128}$.
- **Authentication.** A file that was changed, damaged or opened with the wrong key is refused before anything is decrypted.
- **Expensive guessing.** One guess at a key file takes about 94 times as long as a guess at an AES-256 key in format 5.3.0 and about 120 times as long in format 5.2.0; one guess at a phrase takes 2 GiB of memory and about 7.5 seconds, or about 2 seconds when the file was made with Argon2id (@sec:rd-2-5).

What you pay:

- **Speed.** About 54 MB/s in format 5.3.0, 33 to 170 times slower than AES-256 on the same computer, and about 14 MB/s in format 5.2.0, 100 to 700 times slower.
- **Review.** SillyDES is a hobby project. Its figures are estimates from the analysis in @part:security, not proofs, and nobody else has reviewed either construction. Besides these heuristic bounds, the analysis has a first attempt to work towards a formal proof for format 5.3.0 (@sec:a53-5-9), which does not change them.

If you need a standard, reviewed cipher, use AES-256. Its $2^{128}$ against a quantum computer is already beyond any foreseeable machine. Format 5.3.0 has AES-128 in its layers, and that does not make it AES: the standard cipher is one step of it, and the construction around that step is SillyDES's own.

Which format to write is your choice. Format 5.3.0 is what the program writes when nothing asks for the other: it is about four times as fast, its files are smaller (88 bytes of header and 1 to 64 bytes of padding, where format 5.2.0 has 280 and 1 to 256), and the theory sets a higher ceiling for its layers on their own (@sec:rd-2-4). Format 5.2.0 is the DES construction that the project is named after, and its files open in releases before 5.3.0 as well (@sec:rd-1-the-file-formats says in which). The strength of a file, the figures above, is the same for both.

## Where the strength comes from {#sec:rd-2-2}

Two things carry it:

- **HMAC-SHA-512 under all 512 key bits.** From the 64 key bytes and the random salt of a file, HMAC-SHA-512 makes the whitening between the layers, a tweak for every block and the key of the authentication tag, and in format 5.3.0 the seven AES keys as well. Each of them depends on every key bit, so no part of the key can be tested on its own: a guess needs all 512 bits and is checked on the tag. The figure $2^{512}$ is the key length of HMAC-SHA-512.
- **One cipher instance per block.** The tweak, the random salt and the random IV give every block of every file its own instance of the cipher, so an attacker never gets two blocks of one instance to compare. This is a limit on data, not on computing, and it is the one that no budget moves. An attacker can add machines to try more keys. A block of an instance is made by your machine only, and it makes one (@sec:ac-2-1). The stated strength depends on this rule, which is why no option switches the randomness off (@sec:rd-4-3).

## Why AES-128 and why DES {#sec:rd-2-3}

**Format 5.3.0: AES-128.** AES (FIPS 197) is the standard block cipher of today, and modern CPUs have instructions for it. AES-128 has a 128-bit key and a 128-bit block, where DES has 56 and 64 bits, and those two figures set the ceiling for what layers of a cipher can be shown to reach on their own: 128 + 128 = 256 bits for AES-128, 56 + 64 = 120 bits for DES (@sec:rd-2-4). The layer cipher is AES-128 and not AES-256 because the key expansion of AES-256 has only 7 rounds for a key of 256 bits, where that of AES-128 has 10 rounds for 128 bits; it is a compromise for the hardware of the late 1990s (@sec:a53-11).

The construction around AES-128 follows the same plan as the one around DES. A whitening sits on each side of every AES step, so no input or output of an AES step is ever visible. Every cipher instance encrypts one block. AES-128 runs on the AES instructions of the CPU, or as bitsliced code where the CPU has none: no memory access and no branch depends on the key or the data. The program refuses no AES key: the keys that @sec:rd-7-key-file calls weak are a matter of DES.

**Format 5.2.0: DES.** DES has been studied for almost fifty years, so its downsides are known precisely, and because of them no standard approves DES any more: FIPS 46-3 was withdrawn in 2005, and NIST disallows triple DES for encryption after 2023. Format 5.2.0 is built so that each of these downsides is mitigated:

| Known downside of DES | What SillyDES does about it |
|---|---|
| 56-bit key: a key search takes days on rented hardware | No input or output of a DES step is ever visible, because a whitening sits on each side of it, so a single DES key cannot be searched on its own. A guess is tested with all 512 bits or not at all. |
| 64-bit block: after about $2^{32}$ blocks (32 GiB) under one key, repeated blocks appear and leak data (the Sweet32 attack on triple DES) | A block of 2048 bits, and every block has its own tweak, so equal pieces of ciphertext say nothing. |
| Differential and linear cryptanalysis: $2^{47}$ chosen or $2^{43}$ known blocks under one key | Every cipher instance encrypts one block. |
| Meet-in-the-middle on a cascade: eight DES layers without the whitening would fall at about $2^{224}$ operations | The whitening between the layers is made from all key bits, so no half of the key can be tested on its own. |
| Weak and semi-weak keys | Refused when encrypting (@sec:rd-7-key-file); the whitening keeps one layer from undoing another. |
| Complementation: complementing key and block complements the output, which halves a key search | Complementing the key changes every whitening and tweak, so a search gains nothing. |
| Timing leaks of DES in software through table lookups | DES is bitsliced: no memory access and no branch depends on the key or the data. |

DES is also not a group: two DES encryptions in a row are in general not one DES encryption under a third key, so eight layers do not collapse into fewer.

This does not make SillyDES an approved cipher in either format. Nothing built on DES can be. AES-128 is approved, the seven layers that format 5.3.0 builds from it are not. Neither construction has had an outside review. @Sec:a52-11 lists what is known about DES and what each property means here; @sec:a53-11 does that for AES-128.

## What the layers add {#sec:rd-2-4}

The $2^{512}$ comes from HMAC-SHA-512, not from AES-128 or DES. The layers, eight of DES with the block expansion in format 5.2.0 and seven of AES-128 with the quarter shuffle in format 5.3.0, still do three things ([@sec:a52-5-7; @sec:a53-5-7]):

- **They are necessary.** The tweak is XORed in before and after the layers; with nothing between, the two would cancel and leave the plaintext.
- **They are a second line of defence.** This is a fallback, not the strength of a SillyDES file, which is that of @sec:rd-2-1. It is about the layers used on their own as an ordinary block cipher, with one key for many blocks. SillyDES never uses the layers that way, but if a tweak were ever used twice, the data would still be behind that cipher. An attack on it costs data and memory as well as computing: blocks that your machine would have to encrypt under that one tweak, all of them kept for the count. A quantum computer lowers the computing and leaves the number of blocks as it is.
  - *Format 5.2.0.* The eight DES layers with the block expansion take about $2^{120}$ DES operations and $2^{45}$ chosen blocks to break, about $2^{63}$ on a quantum computer with the same $2^{45}$ blocks (@sec:a52-6-2); that is the cheapest attack found on them. The blocks are 8 PiB, about 20 years of the program on one core. It is more than triple DES ($2^{112}$) and less than AES-128 ($2^{128}$), and it is the most that the theory of DES cascades allows (@sec:a52-12): 56 key bits and 64 block bits make 120, which is what tabulating DES costs.
  - *Format 5.3.0.* For AES-128 the same theory sets the ceiling at 128 + 128 = 256 bits: $2^{256}$ AES evaluations tabulate AES-128, and no construction from AES-128 can be proven beyond that (@sec:a53-12-4). The design study of the seven layers with the quarter shuffle models AES-128 as a random permutation and counts over pairs of texts. It found nothing below the $2^{512}$ texts that exist: telling the layers from a random permutation would take about $2^{619}$ chosen texts of one instance, and key recovery through the first layer about $2^{599.5}$. The one figure below $2^{512}$ texts is key recovery through the last layer, $2^{442.8}$ chosen texts with a guess of 640 bits, which is more work than the search for the 512-bit key (@sec:a53-6-2). These are the cheapest attacks found on a construction that nobody has reviewed, not lower bounds.
- **They keep the HMAC values out of sight.** Someone who knows the plaintext still never sees a whitening or a tweak, only what the layers make of them, so an attack on HMAC-SHA-512 that needs its outputs has nothing to start from. The one HMAC value that can be seen is the tag at the end of a file. The published attacks on HMAC-SHA-512 that cost less than trying every key give neither the key nor the content of a file. The ones that forge a tag need about $2^{256}$ blocks of tagged messages under one key, with messages of the attacker's choice among them, and a file gives one tag, on a message that nobody can choose (@sec:ac-5).

The two parts cover each other: the tweak keeps the layers from ever seeing two related blocks, and the layers keep the tweak from ever being seen.

## What "slow" means {#sec:rd-2-5}

The first table says what takes time in SillyDES and who pays for it. The second gives the measurements.

| | Cost | Who pays |
|---|---|---|
| Encrypting and decrypting | about 54 MB/s in format 5.3.0 and about 14 MB/s in format 5.2.0; AES has its own instructions in modern CPUs, DES has none | you. An attacker never runs the cipher, because a guess is checked on the tag |
| One guess at a key file | the tag check of the smallest file: about 1.2 microseconds in format 5.3.0, 94 times an AES-256 guess, and about 1.5 microseconds in format 5.2.0, about 120 times ([@sec:a53-5-4; @sec:a52-5-4]) | the attacker, a little: about 7 bits on top of the 512 (6.6 in format 5.3.0) |
| One guess at a phrase | Argon2 with 2 GiB of memory, for every guess: about 7.5 seconds with Argon2i, which is the default, and about 2 seconds with Argon2id | the attacker, a lot. It is what protects a phrase, which holds far fewer bits than a key file (@sec:rd-7-phrase) |

Measured on an Intel Core Ultra 7 265 under Linux, on one core, with program 5.3.0 as the `ci` preset builds it:

| | Format 5.3.0 | Format 5.2.0 |
|---|---|---|
| 1 MiB with a key file, each way | 0.03 s | 0.08 s |
| 16 MiB with a key file, each way | 0.31 s, about 54 MB/s (0.90 s with the bitsliced AES code, `-DSILLYDES_HW_AES=OFF`) | 1.19 s, about 14 MB/s |
| A phrase, default (Argon2i, 2 GiB, 6 passes, 4 lanes) | adds about 7.5 s | the same |
| A phrase with `argon2id` (2 GiB, 1 pass, 4 lanes) | adds about 1.8 s | the same |
| Peak memory with a phrase | 2.0 GiB | 2.0 GiB |
| File for a message of 1 byte | 216 bytes = 88 header + 64 block + 64 tag | 600 bytes = 280 + 256 + 64 |
| One key guess (the tag check of the smallest file) against an AES-256 trial of 12.6 ns | 1.18 µs, 94 times | 1.48 µs, about 120 times |

The program flushes the output to the disk before the run ends. That is not in these times and depends on the drive: on this machine, with ext4 on an NVMe drive, it adds about 10 ms to a run of 1 MiB and about 16 ms to one of 16 MiB.

## Limits {#sec:rd-2-6}

The figures in this chapter are estimates from the analysis in @part:security, not proofs, and neither construction has been reviewed by others. They hold for a key file of random keys; with a phrase, the phrase sets the strength (@sec:rd-7-phrase). The figures for the AES-128 layers on their own model AES-128 as a random permutation.
