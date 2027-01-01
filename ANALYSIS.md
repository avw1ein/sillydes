# Mathematical analysis of SillyDES 5.4.0

This analyses format 5.3.0, which SillyDES writes unless format 5.2.0 is asked for: the scheme with its core of AES-128 layers and, in section 11, AES-128 itself. Format 5.2.0, with a core of DES layers, is analysed under the same section numbers in [ANALYSIS-5.2.0.md](ANALYSIS-5.2.0.md). What holds for both formats is in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md): the attacker models, the argument for whitening and tweak, key search, HMAC-SHA-512, the mode, the phrase, the theory of randomised cascades and the list of the literature cited. The sections here that it covers give the figures of this format and refer to it. In sections 2 to 10, 13 and 14 AES-128 is treated as a keyed random permutation on 128-bit words; section 11 says what is known about the real cipher, where that assumption is used, and why the layer cipher is AES-128 and not AES-256. Section 12 relates the core to the theory of key-length extension by randomised cascades ([Gaži and Tessaro, 2012](ANALYSIS-COMMON.md#ref-gazi-tessaro-2012), and the work that followed). Everything below refers to the current code in [src/](src/) (the cipher is in [src/sillyaes_cipher.cpp](src/sillyaes_cipher.cpp)). Items marked **(measured)** were checked against the built binary or a model run (section 14). Classical and quantum attackers are treated side by side: each attack is costed classically first and then in the quantum models of [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 2. An attack is costed in three things, work, data and memory, and only the first of them is a number of operations ([ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 2.1). Section 5.9 reduces the format to HMAC-SHA-512 and one statement about the core, and proves that statement in two models. Section 5.10 bounds the format in a model that takes HMAC-SHA-512 for a keyed random function and AES-128 for an ideal cipher, against an attacker without a quantum computer: there a file that the key holder did not make is accepted with a probability that reaches 1 only at about $2^{512}$ evaluations of HMAC-SHA-512, with no factor of the number of files, and the confidentiality holds up to about $2^{253}/\sigma$ evaluations of AES-128 for $\sigma$ blocks in all, $2^{223}$ for 64 GiB of files. Section 5.11 shows the same for many key files, with no factor of their number: $2^{511.4}$ for $2^{64}$ files in all. Claims about key-search cost are heuristic arguments about a custom construction that nobody has reviewed, and nobody else has checked the proofs.

## Contents

1. [Summary](#1-summary)
2. [Model](#2-model)
3. [The quarter shuffle](#3-the-quarter-shuffle)
4. [Diffusion](#4-diffusion)
5. [Key space and generic attacks](#5-key-space-and-generic-attacks)
    - [5.1 Cascade without whitening](#51-cascade-without-whitening)
    - [5.2 Whitening and tweak derived from all key bits](#52-whitening-and-tweak-derived-from-all-key-bits)
    - [5.3 AES-specific properties](#53-aes-specific-properties)
    - [5.4 Quantum key search](#54-quantum-key-search)
    - [5.5 What this does not show](#55-what-this-does-not-show)
    - [5.6 Other bounds](#56-other-bounds)
    - [5.7 What the AES core contributes](#57-what-the-aes-core-contributes)
    - [5.8 Attacks on HMAC-SHA-512](#58-attacks-on-hmac-sha-512)
    - [5.9 Towards a formal proof: a first attempt](#59-towards-a-formal-proof-a-first-attempt)
    - [5.10 The bound with ideal primitives](#510-the-bound-with-ideal-primitives)
    - [5.11 More than one key file](#511-more-than-one-key-file)
6. [Differential, linear, slide and period-finding attacks](#6-differential-linear-slide-and-period-finding-attacks)
    - [6.1 Why the tweak closes the door](#61-why-the-tweak-closes-the-door)
    - [6.2 The core without the tweak: pieces of a word](#62-the-core-without-the-tweak-pieces-of-a-word)
    - [6.3 The core without the tweak: linear approximations](#63-the-core-without-the-tweak-linear-approximations)
    - [6.4 Slide and related-key attacks](#64-slide-and-related-key-attacks)
    - [6.5 Simon-type attacks on the whitening and the tweak](#65-simon-type-attacks-on-the-whitening-and-the-tweak)
    - [6.6 The mode under superposition queries](#66-the-mode-under-superposition-queries)
    - [6.7 Summary and a design remark](#67-summary-and-a-design-remark)
7. [Equal plaintext blocks](#7-equal-plaintext-blocks)
8. [Mode properties and key derivation](#8-mode-properties-and-key-derivation)
9. [The per-block tweak: design rationale](#9-the-per-block-tweak-design-rationale)
10. [Comparison with AES-256](#10-comparison-with-aes-256)
    - [10.1 What is compared](#101-what-is-compared)
    - [10.2 Parameters](#102-parameters)
    - [10.3 Security levels and speed](#103-security-levels-and-speed)
    - [10.4 Beside AES-256-GCM: work, data and memory](#104-beside-aes-256-gcm-work-data-and-memory)
11. [AES-128 itself](#11-aes-128-itself)
    - [11.1 The cipher and this implementation](#111-the-cipher-and-this-implementation)
    - [11.2 What is known about AES-128](#112-what-is-known-about-aes-128)
    - [11.3 How each property meets this scheme](#113-how-each-property-meets-this-scheme)
    - [11.4 What the scheme needs from AES-128](#114-what-the-scheme-needs-from-aes-128)
    - [11.5 Why AES-128 and not AES-256](#115-why-aes-128-and-not-aes-256)
12. [Randomised cascades: Gaži and Tessaro, and what the theory says here](#12-randomised-cascades-gaži-and-tessaro-and-what-the-theory-says-here)
    - [12.1 The figures for AES-128](#121-the-figures-for-aes-128)
    - [12.2 The core of format 5.3.0 as a randomised cascade](#122-the-core-of-format-530-as-a-randomised-cascade)
    - [12.3 What follows for this scheme](#123-what-follows-for-this-scheme)
    - [12.4 The wide block and the ceiling](#124-the-wide-block-and-the-ceiling)
13. [Recommendations](#13-recommendations)
14. [Experiments run](#14-experiments-run)
    - [14.1 The design study: how the figures are obtained](#141-the-design-study-how-the-figures-are-obtained)
    - [14.2 What is derived, what is counted and what is assumed](#142-what-is-derived-what-is-counted-and-what-is-assumed)
    - [14.3 Results](#143-results)
15. [References](#15-references)

## 1. Summary

| Property | Result |
|---|---|
| Block width | 512 bits (4 AES words); one plaintext bit reaches every word after 2 layers, and one output word depends on every plaintext word after 2 layers, in both directions **(structure measured with the project's AES and cipher class)** |
| Layers | 7 AES-128 layers, 28 AES operations per 64-byte block |
| Keys | $K$, 64 bytes. Seven AES keys, a mask key and a MAC key are each HMAC-SHA-512 under $K$ of a label of their own and the salt; the mask key gives the 512-bit whitening and the per-block tweak |
| Per-block tweak | XEX: a secret 512-bit mask, a PRF of key, salt and block index, XORed before and after the cipher. Every block is encrypted by its own permutation instance, used once |
| What the security rests on | HMAC-SHA-512 as a pseudorandom function under the 64 key bytes. Under that assumption a file shows an attacker only $G(y)\oplus y$ at secret random points $y$, one per block, and choosing the plaintext does not change that (section 5.2) |
| Generic key search | about $2^{512}$ classically, $2^{256}$ Grover iterations: the key length of HMAC-SHA-512, from which every key of the format is derived. A guess is tested on the tag without running the cipher. The AES layers add nothing provable to this figure (sections 5.2, 5.4 and 12) |
| What is proven | Integrity: from HMAC-SHA-512 as a PRF alone about $2^{479}$ for $2^{32}$ files; with HMAC-SHA-512 as a keyed random function and AES-128 as an ideal cipher about $2^{512}$ evaluations of HMAC-SHA-512, with no factor of the number of files, and $2^{512}/\nu$ for any number of key files, $2^{511.4}$ for $2^{64}$ files in all. Confidentiality: about $2^{253}/\sigma$ evaluations of AES-128 for $\sigma$ blocks in all, $2^{223}$ for 64 GiB of files, in the ideal-cipher model; no proof here reaches the $2^{512}$ of the key search. The models with ideal primitives are for an attacker without a quantum computer, and nobody else has checked the derivations (sections 5.9 to 5.11) |
| Same cascade without whitening | $2^{512}$ time from the 4\|3 split, which is the cost of the search for $K$; about $2^{341}$ with [quantum claw finding](ANALYSIS-COMMON.md#ref-claw-finding) |
| Bare core: one fixed instance that an attacker may query | Bounded by the theory at $2^{256}$ AES evaluations, which tabulate AES-128; no attack was found below that. In the design study, with AES-128 modelled as a random permutation, a count over pairs of texts tells the core from a random permutation only with more than the $2^{512}$ texts that exist ($2^{619}$), key recovery through the first layer takes $2^{599.5}$ texts, and key recovery through the last layer $2^{442.8}$ chosen texts with a guess of 640 bits, which is more work than the search for $K$. Integral structures end after 3 layers. These are the cheapest attacks found on a construction that nobody has reviewed, not lower bounds (section 6.2) **(structure measured with the real AES, rates derived and counted in scaled models)** |
| The same attacks on the deployed scheme | need many texts under one permutation instance; the tweak and the fresh salt and IV provide one. Slide and Simon-type attacks find no structure (sections 6.4 and 6.5). Linear approximations with equal input and output masks pass through the tweak, with an expected square of the correlation at the level of a random permutation, $2^{-512}$ (section 6.3) |
| What an attack costs besides work | **Data and memory** ([ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 2.1). The key search is the one attack that needs neither: one block, the tag and about 1 KB. Every other attack found needs texts of one instance. Only the key holder's machine makes such texts, and the format makes one for an instance. On the bare core the lowest data figure is $2^{442.8}$ chosen texts, all of them kept in memory for the count, where one core makes $2^{46.8}$ texts in a year. A quantum computer takes the square root of the guessing and leaves the number of texts as it is (section 6.2) |
| What the AES core contributes | Not the 512-bit level. It is necessary, since without it the tweak cancels; it is a second line of defence should a mask ever repeat; and it keeps every whitening and tweak value out of sight, so that HMAC-SHA-512 cannot be attacked through known outputs (section 5.7) |
| Chaining | CBC around all layers with a random 64-byte IV, inside the tweak |
| Randomisation | Salt, IV and padding are random and drawn inside the sealing routine only, with error 14 if the generator fails: equal messages give unrelated ciphertexts **(measured)**; two files made with one key file share no key of a layer, no whitening, no tweak and no MAC key |
| Integrity | HMAC-SHA-512 (512-bit key, 512-bit tag) over header and ciphertext, verified before decryption; $2^{256}$ Grover iterations for the MAC key or a forgery. The published classical forgery attacks on HMAC need tagged messages of about $2^{256}$ SHA-512 blocks or more under one MAC key, with messages of the attacker's choice among them; the format gives every file a MAC key of its own and one tag, on a message that nobody can choose (section 5.8) |
| Passphrase | Argon2i (2 GiB, 6 passes, 4 lanes), which gives a cache observer nothing, or with `argon2id` Argon2id (2 GiB, 1 pass, 4 lanes, [RFC 9106](ANALYSIS-COMMON.md#ref-rfc-9106) first recommendation); random salt; strength is the phrase entropy, halved by Grover |
| 128-bit word collisions | occur at the random rate (about $2^{63.5}$ blocks) and carry no information, because the tweak masks every ciphertext word with a block-specific secret (section 8) |
| Speed | 1 MiB in 0.01 s each way; 16 MiB in 0.11 s each way, about 150 MB/s, with the AES and SHA-512 instructions of the CPU and threads that compute the tweaks ahead, in 0.15 s on one core, about 110 MB/s, and in 0.71 s with the portable AES code; a phrase adds 7.5 s with Argon2i and 1.8 s with Argon2id **(measured)** |
| AES-128 itself | 128-bit key, 128-bit block, 10 rounds. The published attacks on the full cipher gain less than a factor of four on exhaustive search, and the analytic attacks reach 7 of the 10 rounds. No input or output of an AES word is ever visible here. AES-128 is not the source of the key length of the scheme (section 11) |
| Why not AES-256 | The key expansion of AES-256 has only 7 rounds for its 256 key bits, where AES-128 has 10 for 128 bits; it is a compromise for the hardware of the late 1990s (section 11.5) |
| Key-length extension theory | In the ideal-cipher model a cascade of AES-128 with whitening can be proven secure up to at most $2^{256}$ AES evaluations, whatever its length and key size ([Gaži and Tessaro 2012](ANALYSIS-COMMON.md#ref-gazi-tessaro-2012) and later work). The theory supports whitening between the layers and locates the $2^{512}$ figure with HMAC, not with the cascade (section 12). The wide block does not move that ceiling, and the design study found no attack on the bare core below it (section 12.4) |
| Against AES-256 | about $2^{256}$ quantum for key search and MAC against $2^{128}$ for AES-256, heuristic, unreviewed and owed to HMAC-SHA-512; for the block cipher on its own the theory allows no more than the $2^{256}$ of AES-256, and nothing below it was found; one key guess takes about 25 times as long as an AES-256 trial (section 5.4); 16 to 84 times slower on one core (section 10); the attacks on AES-256-GCM beside those on this format, with their work, data and memory, and the bounds for many keys of both, in section 10.4 |

The argument has two parts, and it is worth keeping them apart. The key-search bound is a statement about HMAC-SHA-512: the keys of the layers, whitening, tweak and MAC key are pseudorandom functions of **all** 512 key bits, so nothing an attacker computes can be checked against a part of the key. The resistance to structural attacks is a statement about use: no permutation instance is ever used for more than one block, so attacks that need many texts of one instance have no data to work on. The first part is a figure of work, which an attacker raises with every machine he adds. The second is a figure of data, which no machine of his raises: a text of an instance is made by the key holder's machine, and it makes one ([ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 2.1). The AES layers with the quarter shuffle sit between the two. They are not the source of the 512-bit level, and no construction from AES-128 can be shown to hold more than $2^{256}$ AES evaluations (section 12). They are not decoration either: without them the tweak would cancel, they are a cipher in their own right on which this analysis found no attack below that ceiling, and they keep every HMAC output out of an attacker's sight (section 5.7). Both parts hold for a quantum attacker as well as a classical one.

## 2. Model

Let $A_k$ be AES-128 under the key $k$ applied to each of the four 16-byte words of a 64-byte block, and let $M$ be the keyless quarter shuffle (section 3). The seven keys $k_0,\dots,k_6$ and eight whitening blocks $W_0,\dots,W_7$ (each 512 bits) define the wide block cipher $G$:

$$s_0 = u,\qquad s_{l+1} = M\big(A_{k_l}(s_l \oplus W_l)\big)\ (l<6),\qquad G(u) = A_{k_6}(s_6\oplus W_6)\oplus W_7 .$$

The shuffle stands between the layers: there is none before the first layer and none after the last. $K$ is the 64 bytes of the key file, or 64 bytes of the output of Argon2 for a phrase. With $\mathrm{H}_X$ for HMAC-SHA-512 under the key $X$ and the 16-byte salt from the file header, the keys are

$$k_l = \mathrm{H}_K\big(\text{"SillyDES 5.3.0 aes"}\,\|\,\text{salt}\,\|\,l\big)_{0..15},\qquad
K_{mask} = \mathrm{H}_K\big(\text{"SillyDES 5.3.0 mask"}\,\|\,\text{salt}\big),\qquad
K_{mac} = \mathrm{H}_K\big(\text{"SillyDES 5.3.0 mac"}\,\|\,\text{salt}\big),$$

with $l$ one byte and $k_l$ the first 16 bytes of the output, and whitening and tweak are

$$W_j = \mathrm{H}_{K_{mask}}\big(\text{"SillyDES 5.3.0 white"}\,\|\,j\big),\qquad
\Delta_i = \mathrm{H}_{K_{mask}}\big(\text{"SillyDES 5.3.0 tweak"}\,\|\,i\big),$$

one 64-byte output each, $j$ one byte and $i$ the 8-byte big-endian block index. The mask of the length byte of the padding is the first byte of $\mathrm{H}_K(\text{"SillyDES 5.3.0 pad"}\,\|\,\text{salt})$. A file costs 10 [HMAC](ANALYSIS-COMMON.md#ref-rfc-2104) calls under $K$ and 8 under $K_{mask}$ for the whitening; the tweak costs one call per block, with the HMAC pad states computed once.

The message is encrypted in CBC mode around $G$, and each block is wrapped in its tweak (the XEX construction). For padded plaintext blocks $m_i$:

$$u_i = m_i \oplus c_{i-1},\qquad c_i = G(u_i \oplus \Delta_i)\oplus\Delta_i,\qquad c_{-1} = \mathrm{IV}$$

Decryption is $m_i = G^{-1}(c_i\oplus\Delta_i)\oplus\Delta_i\oplus c_{i-1}$. Writing $G_i(x) = G(x\oplus\Delta_i)\oplus\Delta_i$, the scheme is plain CBC over a family of permutations $G_0, G_1, \dots$ of which each member encrypts exactly one block.

The file is `SD\x05\x30 | log2 m, t, p, v | salt | IV | c_0 ... c_n | tag`: an 88-byte header (format version bytes major and minor·16+patch; $m$ the Argon2 memory in KiB, $t$ the passes, $p$ the lanes, $v$ the variant: 0 Argon2id, 1 Argon2i; 16 bytes of salt; 64 bytes of IV), the blocks, and $\text{tag}=\mathrm{HMAC\text{-}SHA\text{-}512}(K_{mac},\ \text{everything before it})$, 64 bytes. Salt and IV are drawn from the system random generator inside the sealing routine on every encryption; no interface accepts them from a caller, and the program stops with error 14 if the generator fails or returns an all-zero value.

Key material by mode:

| | Key-file mode | Phrase mode |
|---|---|---|
| $K$ | the 64 bytes of the file | 64 bytes of the output of Argon2 |
| $k_0,\dots,k_6$, $K_{mask}$, $K_{mac}$ | HMAC-SHA-512 under $K$, as above | the same |
| Salt | input to every key under $K$ | input to Argon2 and to every key under $K$ |
| Varies per file | salt, hence every $k_l$, $K_{mask}$, $K_{mac}$, all $W_j$ and $\Delta_i$, and IV | salt, hence $K$ and everything derived from it, and IV |

The labels under $K$ share the prefix `SillyDES 5.3.0 ` and differ in the word after it (`aes`, `mask`, `mac`, `pad`), and the two labels under $K_{mask}$ differ in the same way (`white`, `tweak`), so every key and every mask is a domain-separated output of a PRF. The name of the format is in every label: the same key file gives format 5.2.0 and format 5.3.0 unrelated keys.

```mermaid
flowchart LR
    m["m_i (64 B)"] --> X1(("XOR"))
    C["c_(i-1) or IV"] --> X1
    T["Delta_i"] --> X1
    X1 --> L["7 x ( XOR W_l, AES-128 k_l, M between layers )"]
    L --> WF["XOR W_7"]
    WF --> X2(("XOR"))
    T --> X2
    X2 --> CI["c_i"]
    CI -.-> C
```

The attacker models (classical, Q1 and Q2) and the terms **bare core** and **deployed scheme** are those of [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 2.

## 3. The quarter shuffle

A word is 16 bytes in four pieces of 4 bytes: piece $p$ is the bytes $4p$ to $4p+3$ of the word, which is column $p$ of its AES state ([FIPS 197](ANALYSIS-COMMON.md#ref-fips-197) fills the state column by column). The shuffle $M$ sends piece $p$ of word $w$ to piece $p$ of word $w\oplus p$:

| Word after $M$ | Piece 0 from word | Piece 1 from word | Piece 2 from word | Piece 3 from word |
|---|---|---|---|---|
| 0 | 0 | 1 | 2 | 3 |
| 1 | 1 | 0 | 3 | 2 |
| 2 | 2 | 3 | 0 | 1 |
| 3 | 3 | 2 | 1 | 0 |

Properties, checked on random blocks against this definition **(measured)**:

- **Byte permutation:** $M$ is linear over $\mathrm{GF}(2)$ and has no key. An attacker can apply or invert it freely.
- **Involution:** $M^2 = \mathrm{id}$.
- **Piece-preserving:** a piece keeps its place inside the word; only the word changes. Piece 0 stays where it is.
- **One piece from every word:** every word after $M$ holds one piece of each of the four words before it, and every word before $M$ gives one piece to each of the four words after it. Three quarters of every word move, one quarter to each of the other three words.
- **Columns:** the pieces are the columns of the AES state. The first round of the next layer moves the four bytes of a column to four different columns (ShiftRows) and mixes every column (MixColumns), so after one AES round every column of every word holds bytes that came from all four words.

**In the code.** `quarter_shuffle` in [src/sillyaes_cipher.cpp](src/sillyaes_cipher.cpp) exchanges piece $p$ between the words $w$ and $w\oplus p$ for $p = 1, 2, 3$: six exchanges of 4 bytes, which move 48 of the 64 bytes of a block. It has no key and no table, and nothing in it depends on the data.

**Between two layers.** The AES of a layer and the whitening work on every word by itself (section 2). Without the shuffle a word would keep its own 128 bits from the first layer to the last, and the block would be four ciphers side by side (section 5.7). With it, word $v$ at the input of layer $l+1$ is column 0 of word $v$, column 1 of word $v\oplus 1$, column 2 of word $v\oplus 2$ and column 3 of word $v\oplus 3$ of the output of layer $l$, with a whitening word XORed on: every AES call of a layer takes a quarter of its input from each of the four AES calls of the layer before, and gives a quarter of its output to each of the four AES calls of the layer after.

**The piece is the unit.** A word goes on to the next layer in four pieces of 32 bits that go four different ways. Two texts have the same input to an AES call of the next layer only when they agree in all four pieces that it receives, and two different outputs of an AES call agree in a given piece with probability about $2^{-32}$. Everything that an attacker with many texts of one instance can count is made of such coincidences. Section 6.2 counts them: one layer is worth a factor of $2^{94}$ in what sets the core apart from a random permutation, and $2^{188}$ in the texts that a count needs.

The same step stands after each of the layers 0 to 5. The design study compared this mixing with two others before it was chosen; section 6.7 has the comparison.

## 4. Diffusion

Modelling each AES layer as fully mixing its word, the word-level cones are:

| After layer | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
|---|---|---|---|---|---|---|---|
| Words reached by one plaintext bit | 1 | 4 | 4 | 4 | 4 | 4 | 4 |
| Words reached by one ciphertext bit (inverse layers 7 to 1) | 1 | 4 | 4 | 4 | 4 | 4 | 4 |
| Plaintext words that one output word of the layer depends on | 1 | 4 | 4 | 4 | 4 | 4 | 4 |

- The counts are the same for every start bit, because the shuffle treats the four words alike.
- The third row starts at 1 because no shuffle precedes the first layer: an input word of $A_{k_0}$ is one plaintext word.
- A single bit reaches the whole block at layer 2, and every output word depends on the whole plaintext at layer 2. Measured on the cipher itself with two texts whose inputs differ in one word: they differ in 1, 4, 4, 4, 4, 4, 4 words at the input of the layers 0 to 6 **(measured, section 14)**.
- **Reach is not mixing.** These counts say which words a bit can influence, not how well. A word passes to the next layer in four pieces of 32 bits that go four different ways, and a piece of 32 bits is equal for two texts with probability about $2^{-32}$. Section 6.2 counts what such coincidences give an attacker who has many texts of one instance: it is this count, not the reach, that sets the number of layers at seven.
- $c_i$ depends on $m_0,\dots,m_i$ and the IV. A change in $m_i$ changes about half of the bits of $c_i$, and since $c_i$ is the next chaining value, every later block changes too.

## 5. Key space and generic attacks

### 5.1 Cascade without whitening

With public permutations between the layers, a meet-in-the-middle split works: guess the keys of the first half from the plaintext side and of the second half from the ciphertext side. For $r$ layers the time is about $2^{128\lceil r/2\rceil}$. For $r=7$ that is $2^{512}$, with a table of $2^{384}$ entries: as much time as the search for the 512 bits of $K$ from which the seven keys are derived.

A quantum attacker does better: [claw finding](ANALYSIS-COMMON.md#ref-claw-finding) replaces the classical meet-in-the-middle and costs about the $2/3$ power of it, if a large quantum memory exists, which puts the seven-layer cascade without whitening near $2^{341}$. Grover on $K$ takes $2^{256}$ iterations (section 5.4), so for this format the split of a plain cascade is not the cheaper way. The whitening is there for another reason: without it every AES word would be seen from one side, and the theory of key-length extension wants it between the calls (section 12).

### 5.2 Whitening and tweak derived from all key bits

The security argument of the scheme is in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 3. Under the assumption that HMAC-SHA-512 is a pseudorandom function, a file shows an attacker only $F(y) = G(y)\oplus y$ at secret uniform points $y$ that are each used once; the complete leak is the set of linear approximations of $G$ with the same mask on both sides; and no guess of fewer than 512 key bits can be tested. For this format:

- **Sizes.** Every $W_j$ and every $\Delta_i$ is a 512-bit string, an output of HMAC under the mask key, which is an output of HMAC under $K$. A file of $n$ blocks makes 10 queries under $K$ and $8 + n$ under the mask key.
- **The leak.** For the seven AES layers the equal-mask correlations are estimated at the level of a random permutation of 512 bits, an expected square of $2^{-512}$ (section 6.3).
- **Key search.** Brute force over $K$ costs about $2^{512}$, or Grover over $K$ for a quantum attacker (section 5.4). The figure is the key length of HMAC-SHA-512. It is not a product of seven AES keys: the 896 bits of the AES keys are outputs of HMAC under the 512 bits of $K$.
- **Separate keys.** $K$ keys HMAC-SHA-512 and nothing else. AES gets outputs of HMAC under $K$, and whitening, tweak and tag are computed under two further outputs. No key bytes are used by two primitives, and a key of one use says nothing about the key of another under the PRF assumption.
- **The core under many texts.** With many texts of one fixed instance the argument does not apply, and what the core holds by itself is a matter of section 6.2. The figure of $2^{512}$ rests on the tweak and on the randomisation, not on the core.

### 5.3 AES-specific properties

- **Key bits.** AES-128 uses all 128 bits of a key, and all 512 bits of $K$ enter every derived key. A changed bit of the 64 key bytes or of the salt changes every AES key, the mask key and the MAC key **(measured)**.
- **Complementation.** AES has no complementation property, so a guess of a layer key with a whitening word (section 6.2) has no cases that fall together.
- **Weak keys.** No weak or semi-weak keys of AES-128 are known. The program has no key check for this format, and `allowweak`, which belongs to format 5.2.0, is an error when a file of this format is written (error 10).
- **Equal layer keys.** The seven AES keys are outputs of HMAC at seven different inputs, so two layers have the same key with probability $2^{-128}$ for each of the 21 pairs. No key file can bring it about, because the bytes of the key file are not the keys of the layers. Even with seven equal keys the whitening differs from layer to layer and the layers are seven different maps **(measured on the cipher class)**.
- **Equivalent keys.** Two keys $K \ne K'$ give the same cipher for a salt only if the seven AES keys agree and the mask keys agree, or all eight $W_j$ and every $\Delta_i$ collide without that; for a PRF the first has probability about $2^{-1408}$.

### 5.4 Quantum key search

With no partial-key test (section 5.2), the quantum generic attack is Grover over the whole key:

| | AES-256 | SillyDES 5.3.0, key file | Hypothetical 512-bit cipher |
|---|---|---|---|
| Key bits | 256 | 512, all of them the key of HMAC-SHA-512 | 512 |
| Grover iterations | $2^{128}$ | $2^{256}$ | $2^{256}$ |
| Cost per iteration | one AES-256 circuit | the tag check: HMAC-SHA-512 for the MAC key and over the file, 9 SHA-512 compressions for the smallest file. The cipher is not needed; through it the test would cost 28 AES-128 circuits with seven key expansions and 17 HMAC-SHA-512 computations | one circuit |

**Time per guess.** A guess costs more here than against AES-256. On the CPU of section 14, one tag check of the smallest file (216 bytes) with the SHA-512 instructions of the CPU takes 0.31 µs, and one AES-256 trial, key expansion and one block with AES-NI, takes 12.5 ns: 25 times, or about $2^{4.6}$ **(measured)**. Without those instructions, with OpenSSL's SHA-512, the tag check takes 1.16 µs, 93 times an AES-256 trial, but an attacker chooses a CPU that has them. The tag covers the whole file, so the check of a longer file takes longer. For a classical search this adds about 5 bits: $2^{512}$ guesses at $2^{4.6}$ AES trials each against $2^{256}$ AES trials. Neither test needs memory to speak of, about 1 KB for SHA-512 and 240 bytes of round keys for AES. In phrase mode the time per guess is set by Argon2 (section 8).

AES-256 key search is [NIST](ANALYSIS-COMMON.md#ref-nist-pqc)'s reference for its highest post-quantum category (category 5). The MAC key and the tag are 512-bit quantities as well. Where the quantum bound of the whole scheme lies is in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 4: about $2^{256}$ in key-file mode, and in phrase mode the entropy of the phrase, halved by Grover (section 8).

### 5.5 What this does not show

- It is a heuristic about cost, not a proof. Under the PRF assumption the argument of section 5.2 is close to a reduction. Section 5.9 is a first attempt to write it out, sections 5.10 and 5.11 bound the format in a model with ideal primitives, and nobody else has checked them.
- The key length comes from HMAC-SHA-512, and the AES layers add nothing provable to it. Under the same assumption, HMAC-SHA-512 output XORed onto the data would be as secure and faster. The difference lies outside that assumption: such a stream would hand every HMAC output to an attacker with known plaintext and would have nothing behind it if a mask were repeated, and this scheme does neither (section 5.7).
- For the core on its own there is a ceiling and no proof. No construction from AES-128 can be shown to hold more than $2^{256}$ AES evaluations (section 12), and that the design study found no attack below that figure is the result of one search, with AES-128 modelled as a random permutation (section 6.2). Nothing here supports using the core without the tweak and the random salt and IV.
- In phrase mode the real limit is the phrase entropy (section 8).
- The construction is custom and unreviewed. A standard cipher such as AES-256 would give a 256-bit bound with reviewed security.

### 5.6 Other bounds

- **Unicity:** one known 64-byte block gives 512 bits of constraint against 512 key bits, so one block comes close to identifying the key and two do.
- **Known pairs:** in CBC the attacker knows $u_i = m_i\oplus c_{i-1}$, but the input of $G$ is $u_i\oplus\Delta_i$ and its output is $c_i\oplus\Delta_i$, both unknown. Each known plaintext block is therefore a known pair of $G_i$, a permutation instance that encrypts nothing else. There are no known pairs of $G$ itself.

### 5.7 What the AES core contributes

Sections 5.2 and 12 say what the seven AES layers with the quarter shuffle are not: they are not the source of the 512-bit level. That is half of the picture. The core is not decoration either. Three things can be said for it, each with its limit, and one thing cannot.

**1. The core is necessary.** The tweak is XORed in before and after the core. With nothing between, the two XORs cancel and the plaintext comes out (section 9). This shows that the scheme needs a core, and no more: for this purpose alone, any permutation $G$ for which $G(y)\oplus y$ looks random would serve (section 5.2).

**2. The core is a cipher in its own right, and the quarter shuffle is what makes one cipher of four.** This analysis found no attack on the core without the tweak that costs less than the search for $K$; what bounds it is the theory, which lets no construction from AES-128 be proven beyond $2^{256}$ AES evaluations (section 12.4). For comparison:

| Cipher | Best known key recovery | Data |
|---|---|---|
| AES-128 | $2^{128}$; $2^{64}$ Grover iterations | a few known blocks |
| The core without the tweak | none found below the search for $K$, $2^{512}$ and $2^{256}$ Grover iterations; the ceiling of the theory is $2^{256}$ AES evaluations | the cheapest key recovery found that needs fewer than the $2^{512}$ texts that exist takes $2^{442.8}$ chosen blocks under one mask and a guess of 640 bits |
| AES-256 | $2^{256}$; $2^{128}$ Grover iterations | a few known blocks |

What the quarter shuffle and the whitening add to AES-128 to get there:

- a block of 512 bits, so the limit of $2^{64}$ blocks that a 128-bit block imposes is gone;
- every ciphertext word depends on every plaintext word after two layers (section 4);
- a layer key can only be tested together with whitening words, at least 256 bits at a time through the first layer and 640 bits through the last, because no input or output of an AES word is visible (section 11.3);
- an attack needs texts chosen in structures, and more of them than exist for every count that the design study made but one (section 6.2).

**What the shuffle itself is worth is data.** The third item is the work of the whitening; the other three are the work of the shuffle. $A_k$ and the XORs act on every 128-bit word by itself (section 2), so without the shuffle the core would be 4 separate 128-bit ciphers side by side. For one fixed instance:

| | Without the shuffle | With the shuffle |
|---|---|---|
| Told from a random permutation of 512 bits | with two chosen texts: change one plaintext word and only one ciphertext word changes | by counts over pairs of texts, with more than the $2^{512}$ texts that exist (section 6.2) |
| Reading without the key | every known word is a dictionary entry for its place, and an equal ciphertext word shows an equal plaintext word | only a whole equal block shows an equal block; no way to read anything else without the key was found |
| Key recovery | one word is an XOR-cascade of seven AES calls, with the bounds of section 12.1 | through the first layer $2^{599.5}$ texts, through the last layer $2^{442.8}$ chosen texts and a guess of 640 bits (section 6.2) |

- **Data is a cost of its own.** It is not work under another name ([ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 2.1). Work is made by the attacker's machines, as many as he has. A text of one instance is made by the key holder's machine and by no other. Against AES-128 and AES-256 the data column of the first table reads "a few known blocks": their whole cost is work. Against this core every attack found other than the search for $K$ begins with $2^{442.8}$ chosen texts or more, where one core makes $2^{46.8}$ in a year (section 6.2).
- **Memory.** A count over pairs keeps its texts until it is done, so the memory of each of these attacks is its data (section 6.2).
- **Computing time.** The shuffle is not shown to raise it. The theory sets the same ceiling of $2^{256}$ AES evaluations for every construction from AES-128, with a shuffle or without (section 12.4).
- **Limits.** The left column follows from the definition and was not measured. The right column gives the cheapest attacks found in a model that takes AES-128 for a random permutation, not lower bounds. All of it concerns one fixed instance, and the data is a number of blocks that pass through that instance, not the size of a file: in the deployed scheme a file of any size gives each instance one block. There, under the assumption of section 5.2, every word of every block has its own mask and a key guess is tested on the tag (section 5.4), so the shuffle adds nothing that an attacker has to pay for.

The consequence is a second line of defence. If a mask were ever used twice, through a fault in an implementation or through a repeated salt after about $2^{64}$ files (section 13, item 8), the data would not lie open: it would be behind this cipher. The limits of the statement:

- The figures of section 6.2 are the cost of the cheapest attacks found here, upper bounds on what the core holds. They are not a proof that nothing cheaper exists, and nobody else has looked.
- Whatever the core holds, the theory puts it at no more than $2^{256}$ AES evaluations, not at $2^{512}$.
- A repeated mask also makes equal inputs give equal outputs, which shows that two blocks are equal even when it shows nothing else.

**3. The core hides the HMAC outputs.** An attacker with known plaintext sees $c_i\oplus x_i = G(y_i)\oplus y_i$ with $y_i = x_i\oplus\Delta_i$. To learn $\Delta_i$ he would have to find $y_i$, which means inverting $y\mapsto G(y)\oplus y$ for a $G$ whose keys and whitening he does not have. The whitening values are inside the core and are not visible either, and the AES keys and the mask key are used as keys. So no output of HMAC-SHA-512 under $K$ or under the mask key ever reaches the attacker: he sees only what the AES layers make of them. Compare the two simpler constructions:

- HMAC output XORed onto the data: every known plaintext byte gives a byte of HMAC output.
- A linear map in place of the AES layers: $c_i\oplus x_i = (G\oplus\mathrm{id})\,y_i$ can be solved for $y_i$, and then $\Delta_i = y_i\oplus x_i$ is known.

In this scheme an attack on HMAC-SHA-512 that starts from known outputs has nothing to start from; it would first have to get through the AES layers with one text per instance. The limits of the statement:

- Under the PRF assumption of section 5.2 this adds nothing, because that assumption already allows the attacker to see outputs. It matters only if HMAC-SHA-512 has a property that needs known outputs to be used, and none is known (section 5.8). HMAC-SHA-512 and AES-128 are both far better studied than the construction that joins them here.
- It is an observation about what is visible, not a proof.
- The tag is a visible HMAC output, but under the MAC key and not under $K$. The MAC key is itself an HMAC output under $K$ that is used as a key and never shown, and every file has its own.

**What cannot be said.** That seven AES-128 keys or the wide block make the 512-bit key space, or the $2^{512}$ level. The 896 bits of the AES keys are outputs of a 512-bit key, and the size of a key space is not the cost of searching it: no cascade of AES-128 can be shown secure beyond $2^{256}$ AES evaluations (section 12), and a guess of the key is tested on the tag without the core (section 5.4).

**Taken together.** The masks see to it that the core never gets two related blocks. The core sees to it that no mask is ever visible, so that the scheme does not lean on HMAC-SHA-512 in its most exposed form, and it stands behind the masks as a cipher should one of them ever repeat. The 512-bit key length is carried by HMAC-SHA-512; the AES core with the quarter shuffle turns it into a cipher in which neither a mask nor any input or output of an AES word can be seen.

### 5.8 Attacks on HMAC-SHA-512

What the scheme gives an attacker of HMAC-SHA-512 to work with, the published attacks on it and what each of them needs are in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 5. For this format:

- Under $K$ a file makes ten calls, with inputs of 34 and 35 bytes: seven for the AES keys and one each for the mask key, the MAC key and the mask of the length byte. None of their outputs is visible: nine are used as keys, and the last masks a byte inside the encrypted block.
- Under the mask key a file of $n$ blocks makes $8 + n$ calls, with inputs of 21 and 28 bytes. Whitening and tweak stay inside the core (section 5.7). The salt enters the mask key, so a mask key serves one file.
- Under $K_{mac}$ there is one call for a file, on header and ciphertext: 152 bytes or more, which begin with 640 random bits. Its output is the tag. The salt enters the MAC key, so a MAC key tags one file, with a key file as with a phrase.
- The cheapest published attack on HMAC-SHA-512 that reaches the content of a file is the key search of section 5.4: $2^{512}$ guesses, or $2^{256}$ Grover iterations.

### 5.9 Towards a formal proof: a first attempt

Sections 5.2 and 5.4 give the heuristic bound of this analysis: the cheapest attack known is the search for the 512 bits of $K$, about $2^{512}$ classically and $2^{256}$ Grover iterations. This section is a first attempt to work towards a more formal proof. It writes the argument of sections 5.2 and 5.7 out as bounds on the advantage of an attacker and derives them, as far as the methods known to this analysis reach.

**It does not invalidate the heuristic bound of $2^{512}$.** A bound in this section is a level up to which security is proven in a stated model. Where it lies below $2^{512}$, that is the reach of the method of proof and not an attack: no attack below $2^{512}$ follows from it, and the heuristic bound remains the figure of this analysis. The derivations are a first attempt, and nobody else has checked them.

The section is for a key file that writes this format: $K$ is 512 uniform bits, and the salt, the IV and the padding of every file come from a generator whose output is uniform. The statements are a ladder of four rungs. The first reduces the whole format to HMAC-SHA-512 and to one statement about the core. The second and the third prove that statement, in two models. The fourth is the design study, which proves nothing and searches for attacks.

| Rung | What is proven | Model | Level |
|---|---|---|---|
| 1. The mode | Confidentiality and integrity of the format, from HMAC-SHA-512 as a pseudorandom function and one statement about the core | standard | integrity about $2^{479}$ for $2^{32}$ files and as many forged ones, without the core; confidentiality as far as the statement about the core holds |
| 2. The core from AES-128 | The statement of rung 1, from AES-128 as a pseudorandom permutation at inputs that nobody chooses | standard | the search for an AES-128 key in a game that hands out inputs and outputs of AES-128, which a file does not; no proof of this kind goes further, for any construction from AES-128 |
| 3. The core in the ideal-cipher model | The same statement for all files at once, against an attacker who queries AES-128 itself | ideal cipher | about $2^{253}/\sigma$ AES evaluations for $\sigma$ blocks in all: $2^{223}$ for 64 GiB, above $2^{200}$ up to 512 PiB; the ceiling of the model is $2^{256}$ (section 12.4) |
| 4. The seven layers with the shuffle | nothing; no attack was found below $2^{512}$ | one search in a model of random permutations | the counts of section 6.2, $2^{442.8}$ texts and up **(derived, counted)** |

The rungs are not alternatives. Rung 1 holds whatever the core is; rungs 2 and 3 are two proofs of its last term, each in its own model; rung 4 is what is known beyond them. Sections 5.10 and 5.11 bound the whole format once more, in a model that takes both primitives for ideal ones: there the integrity reaches the $2^{512}$ of the key search, and the confidentiality the level of rung 3. For the confidentiality nothing proven here reaches the heuristic bound of $2^{512}$. Where the proofs stop, and why no method known goes further, is the subject of section 12.

**The model of the confidentiality.** Rung 2 assumes the least: that AES-128 under a key nobody knows cannot be told from a random permutation. That assumption fails for an attacker who searches the 128 bits of the key, so nothing derived from it reaches beyond that search, whatever is built from AES-128 and however many layers it has. In rung 2 the search is made in a game that hands the attacker inputs of AES-128 under one key with their outputs, and a file never shows such a pair. The level of rung 2 is therefore the reach of the method and not a property of the format. Keys longer than the key of the cipher are proven in the ideal-cipher model: whitening as in DESX, the randomised cascades of section 12 and the ceiling of $2^{256}$ are all results in it. The confidentiality that this attempt proves is that of rung 3, about $2^{223}$ evaluations of AES-128 for 64 GiB of files. It holds against attacks that use AES-128 as a black box; what is known of AES-128 itself is in section 11.

**The assumptions as advantages.** A distinguisher puts queries to an object and answers 0 or 1. Its advantage is the difference between the probability of the answer 1 in the two cases named.

- *HMAC-SHA-512 as a PRF.* $\mathrm{Adv}^{\mathrm{H}}(Q, t)$ is the largest advantage, over the distinguishers that run in time $t$ and put up to $Q$ messages, between HMAC-SHA-512 under a uniform key of 512 bits and a random function from messages to 512 bits. What is known of it is in section 5.8 and in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 5.
- *AES-128 as a permutation at random inputs.* $\mathrm{Adv}^{\mathrm{E}}(Q, t)$ is the largest advantage, over the distinguishers that run in time $t$ and get up to $Q$ pairs $(y, P(y))$ at inputs $y$ that are uniform, independent and not of their choice, between AES-128 under a uniform key and a random permutation of the 128-bit words. A distinguisher that may choose its $Q$ inputs can draw them, so this is at most the advantage against AES-128 as a pseudorandom permutation with $Q$ chosen inputs and no query to the inverse (section 11.4).
- *The core at random points.* $\mathrm{Adv}^{\mathrm{F}}(n, t)$ is the largest advantage, over the distinguishers that run in time $t$, between the $n$ values $F(y_1),\dots,F(y_n)$ of $F(y) = G(y)\oplus y$ at uniform points $y_i$ that the distinguisher does not see, with uniform AES keys and uniform whitening, and $n$ uniform strings of 512 bits. This is the statement that rungs 2 and 3 prove; rung 1 takes it as given.

**The attacker.** $A$ runs in time $t$ and has two kinds of queries. It chooses each of them after the answers to those before it, and at the end it answers 0 or 1.

| Query | $A$ gives | $A$ gets | Number |
|---|---|---|---|
| Encryption | a message | a file of this format | $q$ files, with $\sigma$ blocks in all and at most $n$ blocks in one file |
| Decryption | a file that no encryption query returned | the message, or the error | $q_d$ files, of either format |

**The two worlds.** In the real world `seal` and `unseal` answer under $K$. In the ideal world an encryption query for a message of $b$ bytes gets a header as `seal` writes it, with a fresh salt and IV, and after it $64(\lfloor b/64\rfloor + 2)$ uniform bytes in the place of the blocks and the tag; every decryption query gets the error. A run that draws an all-zero salt or IV ends in error 14 in both worlds ([src/container.cpp](src/container.cpp)). $\mathrm{Adv}(A)$ is the probability that $A$ answers 1 in the real world minus that probability in the ideal world.

A small $\mathrm{Adv}(A)$ is two properties at once:

- **Confidentiality.** The files show the number of blocks of a message and nothing else of it, to an attacker who chooses messages and submits files.
- **Integrity.** No file that `seal` did not make is accepted, in either format.

The two properties, and the order of this format, encryption and then a MAC over the ciphertext, are the subject of [Bellare and Namprempre](ANALYSIS-COMMON.md#ref-bellare-namprempre-2000), known here by its bibliographic record. The derivation below uses no result of that paper.

**Rung 1: the bound for the mode.** With $t'$ for $t$ and the time to answer the queries of $A$, that is to encrypt the $\sigma$ blocks and to compute the tags of the files submitted:

$$\mathrm{Adv}(A)\;\le\;\mathrm{Adv}^{\mathrm{H}}\big(10(q+q_d)+1,\,t'\big) + (q+q_d+1)\,\mathrm{Adv}^{\mathrm{H}}\big(1+q_d,\,t'\big) + \frac{q_d}{2^{512}} + q\,\mathrm{Adv}^{\mathrm{H}}\big(8+n,\,t'\big) + q\,\mathrm{Adv}^{\mathrm{F}}(n,\,t') + \frac{q(q-1)}{2^{129}} .$$

**The derivation.** Six worlds lead from the real one, world 0, to the ideal one, world 5. Each step replaces one thing, and its cost is one term of the bound:

| Step | What is replaced | By what | Cost |
|---|---|---|---|
| 1 | HMAC-SHA-512 under $K$ | a random function $\rho$ | $\mathrm{Adv}^{\mathrm{H}}(10(q+q_d)+1, t')$ |
| 2 | HMAC-SHA-512 under the MAC key of every salt, and under the MAC key of format 5.2.0 | a random function $\mu_s$ for every salt $s$, and $\mu_{520}$ | $(q+q_d+1)\,\mathrm{Adv}^{\mathrm{H}}(1+q_d, t')$ |
| 3 | the answer to every decryption query | the error | $q_d/2^{512}$ |
| 4 | HMAC-SHA-512 under the mask key of every file | a random function for every file | $q\,\mathrm{Adv}^{\mathrm{H}}(8+n, t')$ |
| 5 | the values $F(y_i)$ of the blocks of every file | 512 uniform bits each | $q\,\mathrm{Adv}^{\mathrm{F}}(n, t')$ |
| all | the runs in which two files draw one salt | left out | $q(q-1)/2^{129}$ |

- **A salt drawn twice.** Let $S$ be the event that two of the $q$ encryption queries draw the same salt. `seal` draws the salt from the generator, and it depends on nothing else, so in every world a pair of files shares a salt with probability $2^{-128}$ and $\Pr[S]\le q(q-1)/2^{129}$. Let $P_i$ be the probability that in world $i$ the attacker answers 1 and $S$ does not happen. The probability of the answer 1 is at most $P_0 + \Pr[S]$ in world 0 and at least $P_5$ in world 5, so $\mathrm{Adv}(A)\le (P_0 - P_5) + \Pr[S]$, and step $i$ bounds $P_{i-1} - P_i$. Every distinguisher below runs $A$ once, answers its queries, and answers 1 when $A$ does and $S$ has not happened.
- **A submitted file that is accepted.** The games answer 1 as soon as a submitted file is accepted. That leaves world 5 as it is, where every decryption query gets the error, and in the worlds before it the answer 1 can only become more likely, which is the direction the bound needs. It is what lets a distinguisher answer the queries of $A$ without $K$: a submitted file of format 5.2.0 is decrypted with the bytes of $K$ themselves and not with an output of the function that the distinguisher is given, and under this rule no submitted file is ever decrypted. Step 3 bounds the probability that the rule fires.
- **Step 1: the keys of a file.** The distinguisher answers the queries by the code of `seal` and `unseal`, with the function it is given in the place of HMAC-SHA-512 under $K$. A file of this format takes ten messages, seven for the AES keys and one each for the mask key, the MAC key and the mask of the length byte, every one of them with the salt of the file. A submitted file of format 5.2.0 takes one more message, the label `SillyDES 5.2.0 mac` without a salt, and $K$ meets no other primitive before a tag verifies: at most $10(q+q_d)+1$ messages in all. The messages of one salt differ from each other and from those of every other salt: of the four, the two of 35 bytes (`aes`, with the number of the layer after the salt, and `mask`) and the two of 34 (`mac` and `pad`) differ in the byte after the name of the format, the pairs of unequal length differ in their length, the messages of one label differ in the salt, and all of them differ from the 18 bytes of the label of format 5.2.0 ([src/keys.cpp](src/keys.cpp), `derive_keys_530` and `derive_keys`). In world 1 the seven AES keys, the mask key, the MAC key and the mask of a salt are therefore uniform, and independent of each other and of those of every other salt.
- **Step 2: the MAC keys.** At most $q+q_d$ salts occur, in the files made and in the files of this format submitted, and the files of format 5.2.0 submitted share one MAC key, which carries no salt. Without $S$ the MAC key of a salt makes one tag, and it checks at most $q_d$ submitted files: at most $1+q_d$ messages, and at most $q_d$ for $\mu_{520}$. The functions are replaced one key at a time, in the order in which the keys occur. The distinguisher for a key uses random functions for the keys before it, the function it is given for this one, and HMAC-SHA-512 under keys that it draws for those after it. Each of the at most $q+q_d+1$ replacements costs at most $\mathrm{Adv}^{\mathrm{H}}(1+q_d, t')$.
- **Step 3: no submitted file is accepted.** The body of a file is the file without its tag: the header, which holds the salt, and the blocks. In world 2 the tag of a body $x$ under the salt $s$ is $\mu_s(x)$, or $\mu_{520}(x)$ for a file of format 5.2.0, and `unseal` compares the tag before it decrypts and before the key material of the cipher is used ([src/container.cpp](src/container.cpp), `unseal_as`), so a submitted file whose tag is not that of its body gets the error and nothing else. Take a submitted file with the body $x$ and the tag $\tau$. If an encryption query has returned the body $x$, it returned it with the tag of $x$, and $\tau$ is another value, since the file is none that was returned: the answer is the error. If not, nothing that $A$ has seen in world 3 before this query depends on the value of the function at $x$, so $\tau$ is that value with probability $2^{-512}$. Worlds 2 and 3 run alike until a submitted file carries the tag of its body, which in world 3 happens to one of the $q_d$ files with probability at most $q_d/2^{512}$.
- **Step 4: the mask keys.** From world 3 on, a submitted file meets no key material of the cipher. The mask keys that are used are those of the $q$ files made, whose salts differ without $S$. A file puts $8 + n_f$ messages to HMAC-SHA-512 under its mask key: the label `white` with the number of a whitening block, eight of them, and the label `tweak` with the number of a block, which differ from each other in length and in those numbers ([src/sillyaes_cipher.cpp](src/sillyaes_cipher.cpp)). The functions are replaced one file at a time, as in step 2, each at a cost of at most $\mathrm{Adv}^{\mathrm{H}}(8+n, t')$. In world 4 the eight whitening blocks and the tweak of every block of every file are uniform and independent of each other and of every key.
- **Step 5: the blocks.** In world 4 the tweak $\Delta_i$ of a block is uniform, used for this block only, and independent of the chained input $x_i = m_i\oplus c_{i-1}$, which is made from the message, the IV and the blocks before. So $y_i = x_i\oplus\Delta_i$ is uniform and independent of $x_i$ and of everything made before it, whatever message $A$ chose, and $c_i = G(y_i)\oplus\Delta_i = x_i\oplus F(y_i)$ with $F(y) = G(y)\oplus y$. A file is therefore made alike by drawing a uniform $y_i$ for every block and computing $c_i = x_i \oplus F(y_i)$, without a tweak. No file is decrypted, so the core runs in the forward direction only, under keys and whitening that without $S$ are uniform and independent from file to file. The values are replaced one file at a time: the distinguisher for a file takes the $n_f$ values it is given for this file, uniform strings for the files before it, and the core under keys and whitening that it draws for the files after it. Each replacement costs at most $\mathrm{Adv}^{\mathrm{F}}(n, t')$.
- **World 5 is the ideal world.** A block is $c_i = m_i\oplus c_{i-1}\oplus v_i$ with 512 uniform bits $v_i$ that are used for nothing else, so it is uniform whatever the message, the padding, the mask of the length byte, the IV and the blocks before it are. The tag of a file is the value of $\mu_s$ at one message, for a salt that no other file has, so it is uniform and independent of everything else. Every decryption query gets the error.

**What rung 1 says.**

- **An attacker on the format is an attacker on HMAC-SHA-512 or on the core.** Four of the six terms are advantages, three of them against HMAC-SHA-512 as a pseudorandom function and one against the core at points that nobody sees. The two numbers are a guessed tag, $q_d/2^{512}$, and a salt drawn twice, about $q^2/2^{129}$: $2^{-65}$ for $2^{32}$ files (section 13, item 8); the bounds of sections 5.10 and 5.11 have no such term.
- **Integrity does not rest on the cipher at all.** Steps 1 to 3 are the integrity of a file, in both formats, and neither the core nor the number of blocks of a file is in them. If the search for a key is the best attack on HMAC-SHA-512, with an advantage of about $t/2^{512}$ for the work $t$, the terms of steps 1 and 2 come to about $(q + q_d + 2)\,t/2^{512}$, which for $2^{32}$ files and as many submitted reaches 1 at a work of about $2^{479}$. The difference from the $2^{512}$ of section 5.4 is the search for one of many keys at once, which the replacement of one key at a time charges for every key; in this format a guess of a MAC key is tested on one file at a time, because the message that is tagged holds the salt of its file, and that count is not part of the reduction. Section 5.10 makes it, in a model that takes HMAC-SHA-512 for a keyed random function: there the integrity reaches about $2^{512}$ with no factor of the number of files, and from HMAC-SHA-512 as a PRF for many keys at once about $2^{511}$, if the key search is the best attack on it.
- **The core is asked for one thing.** The bound asks of the core that the values $F(y_i)$ at points nobody sees cannot be told from uniform strings. It does not ask that $G$ is a pseudorandom permutation, that it holds under chosen inputs, or that $y\mapsto G(y)\oplus y$ cannot be inverted. That last property is what keeps the whitening and the tweak out of sight (section 5.7, item 3); under this bound a tweak that became known would show nothing of another tweak or of a key.
- **Nothing is decrypted.** From world 3 on no submitted file reaches the cipher, so the core is never run backwards and no input of it is ever chosen. The standard use of a block cipher asks more, and the XEX proof asks for a strong pseudorandom permutation in both directions ([ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 3).
- **A file of format 5.2.0 under the same key file.** `unseal` picks the scheme from the magic of the file, so a submitted file of format 5.2.0 is answered under $K$ as well. Its MAC key is an output of HMAC under $K$ at a label of its own, and its tag is checked before the DES layers, which use the bytes of $K$ themselves, are reached. That is why steps 1 to 3 hold for files of both formats, and why the bound is for a key file that **writes** this format: a key file that also writes format 5.2.0 gives the bytes of $K$ to DES, and step 1 fails.
- **A quantum computer with classical queries (Q1).** Every distinguisher runs $A$ once, from start to end, and answers classical queries, and the two numbers hold for any attacker. The bound therefore holds for an attacker with a quantum computer, with $\mathrm{Adv}^{\mathrm{H}}$ and $\mathrm{Adv}^{\mathrm{F}}$ taken over distinguishers with a quantum computer and classical queries.

**Rung 2: the core from AES-128.** With $t''$ for $t$ and the time to run six layers for $n$ blocks:

$$\mathrm{Adv}^{\mathrm{F}}(n, t)\;\le\;\mathrm{Adv}^{\mathrm{E}}(4n,\,t'') + \frac{4n(4n-1)}{2^{128}} .$$

One layer carries the proof, and the other six are not used.

- **The inputs of the first layer are uniform.** The core XORs $W_0$ onto the block and sends each of the four words through AES under $k_0$ (section 2). The points $y_i$ are uniform and independent, so the $4n$ words of $y_i\oplus W_0$ are uniform and independent, and the distinguisher of $\mathrm{Adv}^{\mathrm{E}}$ needs no input of its own choosing: given $4n$ pairs $(y, P(y))$ at uniform inputs, it draws $W_0$, takes the inputs as the words of $y_i\oplus W_0$, and draws $k_1,\dots,k_6$ and $W_1,\dots,W_7$ itself. Replacing AES-128 under $k_0$ by a random permutation $\pi$ therefore costs at most $\mathrm{Adv}^{\mathrm{E}}(4n, t'')$.
- **The outputs of the first layer are uniform.** $\pi$ can be drawn value by value: at an input it has not had, it takes a uniform value among those it has not taken. Replace those values by uniform words. The two differ only when two of the $4n$ inputs are equal or two of the $4n$ uniform words are equal, which happens with probability at most $4n(4n-1)/2^{128}$.
- **The other six layers are a bijection.** Behind the first layer every block is a uniform, independent 512-bit value, and what follows it is one bijection of the block, whatever the keys and the whitening are. So $G(y_i)$ is uniform and independent of $y_i$, and $F(y_i) = G(y_i)\oplus y_i$ is a uniform string.

**What rung 2 says.**

- **In the standard model the proof stops at the key of AES-128.** The term $q\,\mathrm{Adv}^{\mathrm{F}}(n, t')$ of rung 1 becomes $q\,\mathrm{Adv}^{\mathrm{E}}(4n, t'')$ and $q$ times the birthday term. In the game of $\mathrm{Adv}^{\mathrm{E}}$ the distinguisher is handed inputs of AES-128 under one key with their outputs, and the search for that key wins it with an advantage of about $t/2^{128}$ for the work $t$; with the factor $q$ of the replacement one file at a time, the first term reaches 1 at about $2^{128}/q$, and against one key $2^{64}$ Grover iterations suffice. A file hands out no such pair: the whitening and the tweak hide every input of the first layer, and the six layers behind it hide its outputs. The figure is the reach of the method, the same for every construction from AES-128, and not an attack on the format; what a file shows of AES-128 is counted in rung 3.
- **The term of the blocks is the birthday bound of the 128-bit word.** It is $2^{-64}$ for a file of $2^{30}$ blocks, 64 GiB. It comes from the mode and the width of a word, not from AES-128: it stands with a random permutation in its place. Two blocks whose words agree at the input of one layer agree at its output, so behind one layer two blocks share a word of $F$ about twice as often as uniform strings do.
- **No count found reaches that term.** Behind the seven layers with the quarter shuffle the shared words come at the rate of uniform strings. Let the excess be the rate at which two blocks agree, divided by that of uniform strings, less 1; uniform strings have 0, and one layer has about 1. For the chain of the design study (section 14.1) with words of 128 bits the excess of a word is $2^0$ behind one layer and $2^{-96}$ behind two, and falls by a factor of $2^{94}$ for every layer after that, to $2^{-566}$ behind seven. The excess of the whole block falls in the same way, from $2^{3.8}$ behind one layer, until it meets that of a random permutation of 512 bits, $2^{-512}$: behind seven layers it stands $2^{-563}$ above that, and behind six it is $2^{-469}$. Without a mixing between the layers the excess of a word stays at about 1 however many layers there are. The figures are those of the chain and are counted in scaled models with words of 4 and 8 bits, with a permutation of its own for every layer and word and with one permutation for a layer **(derived, counted, model;** [ladder_values.cpp](tools/ladder_values.cpp)**)**. What the quarter shuffle does here is what section 5.7 says of it: it joins the four words, and that is what brings the visible values to the rate of a random permutation of the whole block.

**Rung 3: the core in the ideal-cipher model.** Here AES-128 is a family of independent uniform permutations, one for every key, and the attacker may query it at any key and input and in both directions. The attacker is also granted the whitening blocks $W_0,\dots,W_7$ of every file, so that only the seven keys of a file are unknown. The steps of rung 1 run as they are, with the queries to AES-128 answered by the distinguishers from a table that they fill as the queries come, and step 5 replaces the values of all files at once. With $q_e$ queries to AES-128 and its inverse, the term $q\,\mathrm{Adv}^{\mathrm{F}}(n, t')$ of rung 1 becomes

$$\frac{8\sigma\,q_e}{2^{256}} + \frac{4\sigma(4n-1)}{2^{128}} + \frac{q(7q-1)}{2^{128}} .$$

The derivation is that of rung 2 with the queries counted. In the ideal world the first layer of every file gives fresh uniform outputs at its $4n_f$ inputs, and these do not enter the table of AES-128. The files are then uniform and independent of AES-128: the other six layers are a bijection as in rung 2, and the hidden point $y_i$ of a block is used at the input of the first layer, which leaves no trace, and once more in $F(y_i) = G(y_i)\oplus y_i$, where it masks $G(y_i)$. The two worlds run alike unless one of three things happens, each measured in the ideal world, where the keys of the first layers, their inputs and their outputs are independent of what the attacker has seen:

- in a file of $n_f$ blocks, two of the $4n_f$ inputs or two of the $4n_f$ outputs of the first layer are equal: at most $4n_f(4n_f-1)/2^{128}$, the term of rung 2, and at most $4\sigma(4n-1)/2^{128}$ over all files;
- the key of the first layer of a file is one of the other $7q-1$ keys, of its own file or of another, so that another layer uses the same permutation: at most $q(7q-1)/2^{128}$;
- one of the $q_e$ queries is made under the key of the first layer of a file and meets that layer: its input is one of the $4n_f$ inputs or its answer one of the $4n_f$ outputs, or the other way round for a query to the inverse. A query is under the key of a given file with probability $2^{-128}$ and then meets its first layer with probability at most $8n_f/2^{128}$: at most $8\sigma\,q_e/2^{256}$ in all.

Given none of the three, the outputs of the first layers are fresh uniform words, and the files are those of the ideal world.

**What rung 3 says.**

- **The confidentiality proven here.** The first term reaches 1 at about $2^{253}/\sigma$ AES evaluations: $2^{223}$ for 64 GiB of files, $2^{209}$ for 1 PiB, and above $2^{200}$ up to $2^{53}$ blocks, 512 PiB. The other two terms are $2^{-64}$ for a file of 64 GiB and about $2^{-61}$ for $2^{32}$ files.
- **It is the bound of one whitened layer.** The 128 bits of the key of the first layer and the 128 bits of its input, which the whitening and the tweak hide, make the 256 of the bound, and the data lowers it in proportion: the first term is the figure that [Kilian and Rogaway](ANALYSIS-COMMON.md#ref-kilian-rogaway-1996) give a single call with whitening, $\kappa + n - 1 - \lg m$ bits for $m$ texts, with the $4\sigma$ words of the first layer as the texts (section 12.4). The other six layers are not used, and the bound would be the same with one layer.
- **Generic attacks.** The ideal cipher has no structure, so the bound covers the attacks that use AES-128 as a black box. What is known of AES-128 itself is in section 11, and no input or output of an AES word is ever visible in this format.

**The ceiling, and what is expected of the seven layers.** The bound does not improve with the number of layers, and no proof here makes it do so. What the layers are worth against an attacker whose table of AES-128 is partial can be counted, and it is counted here; it is not a proof. With $q_e = \alpha\,2^{256}$ queries the attacker can tabulate whole keys, spread the queries over all pairs of a key and an input, or mix the two: tabulate a share $f$ of the keys at a share $g$ of their inputs, with $fg = \alpha$. Counting only the blocks whose whole path lies in the attacker's table, for one file of $n$ blocks:

| What the attacker tabulates | With the quarter shuffle | Without a mixing |
|---|---|---|
| a share $\alpha$ of the keys, whole | all seven keys of the file with probability $\alpha^7$, and then the core costs nothing | the same $\alpha^7$ |
| a share $\alpha$ of all pairs of a key and an input | a block needs the entry of every word at every layer, 28 of them: about $n\,\alpha^{28}$ | a word needs the 7 entries on its own path: about $4n\,\alpha^{7}$ |
| a share $f$ of the keys at a share $g$ of their inputs, at the best $f$ and $g$ | about $n^{1/4}\alpha^7$, at $g = n^{-1/28}$ | $4n\,\alpha^7$, at every $f$ and $g$ |
| where that reaches 1, for a file of 64 GiB | about $2^{254.9}$ queries | about $2^{251.4}$ queries |

Against whole keys the shuffle is worth nothing, because the four words of a layer share one AES key: that is the ceiling of section 12.4, and $\alpha = 1$ is the $2^{256}$ evaluations that tabulate AES-128. Against the best mix it is worth a factor of $4n^{3/4}$, $2^{24.5}$ for a file of 64 GiB, which moves the point where the count reaches 1 by 3.5 bits. Over many files the counts add up: for 64 GiB in all, with the shuffle, from $2^{254.9}$ queries for one file to $2^{251.7}$ for files of one block, where whole keys are the best of the three; without a mixing $4\sigma\alpha^7$, $2^{251.4}$ however the data is split. Between the proven $2^{223}$ and these figures lies what the six layers that the proof does not use are expected to add. The counts assume that only a whole path counts, and the computation below shows how far that assumption carries.

**What is not proven.** That the seven layers give more than the one layer of the bound. The reasons are named here so that the gap is not mistaken for a result:

- The published bound for a cascade, $q_c\,q_e^{\,r}\ll 2^{r(\kappa+n)}$ of [Gaži, Lee, Seurin, Steinberger and Tessaro](ANALYSIS-COMMON.md#ref-gazi-lee-2015), is for one word with inputs and outputs that the attacker sees and may choose (section 12.1). Here the attacker sees $G(y)\oplus y$ at points that stay hidden and are not chosen, and the block is four words joined by the shuffle, which no bound of the theory covers (section 12.3, item 4).
- A proof that counts the layers after the first has to bound what the attacker learns from paths that the table covers in part. Leaving those paths out is not sound: an entry that was not queried is not uniform, because it cannot take an output that the queries under the same key have taken, so a path that leaves the table still says something about the block. In the models below this shows as a distance above that of the whole paths.
- The figures of the table above are expectations with a computation behind them, of the same standing as the design study (section 14.2), not theorems.

**What the computation shows.** [ladder_tables.cpp](tools/ladder_tables.cpp) takes the model of this rung down to a size at which every point can be followed exactly: one word of 12 bits, or two words of 4 or 6 bits joined by the quarter shuffle of the cipher on two words, with a share $\beta$ of every table and the whitening known to the attacker. For every point it computes the law of $F(y)$ exactly and from it the distance from uniform, which is the advantage of the best test of one block **(counted, model)**:

- **Every layer counts.** With one word the share $\lambda$ of the points whose whole path lies in the known entries is $\beta^R$ for $R$ layers, and the distance is $\lambda e^{-\lambda}$ to within a hundredth of it: with half of the table known, 0.302, 0.191, 0.106, 0.056, 0.028, 0.014 and 0.0071 for 1 to 7 layers, against 0.301, 0.190, 0.106, 0.056, 0.028, 0.014 and 0.0071. With a quarter of the table known the two agree as far as the word of 12 bits can show, down to a distance of about $2\cdot 10^{-4}$.
- **The shuffle counts.** With two words a whole path needs the entries of both words at every layer, and $\lambda$ is $\beta^{2R}$ with the shuffle and without it. With half of every table known the distance behind seven layers is 0.0021 with the shuffle and 0.023 without it: without a mixing each word is a cascade of its own, and what the attacker has of one word is not spoilt by what is missing of the other. The distance of the two words with no mixing stands further above that of the shuffle with every layer, and more than twice as high from four layers on.
- **With two words the whole paths are not all.** With words of 6 bits and half of every table known, $\lambda e^{-\lambda}$ is 0.059, 0.016, 0.0042, 0.0011, 0.00034 and 0.00012 behind two to seven layers, for the share $\lambda$ that the program finds, and the distance with the shuffle is 0.11, 0.044, 0.020, 0.0097, 0.0046 and 0.0021: from twice as much behind two layers to 17 times behind seven. What stands above the whole paths falls by about half with every layer, and it falls as the word grows: with half of every table known it is 0.060 at 4 bits and 0.028 at 6 bits behind three layers, and 0.0060 and 0.0020 behind seven, a factor of two to three for two bits of the word. Where it comes from is not derived here, and two sizes of the word do not show how it behaves at 128 bits. The counts of the table above leave it out.

**Rung 4: the design study.** Sections 6.2, 6.3 and 12.4 search for attacks on the bare core with AES-128 taken for a random permutation, and section 14 says how. They prove nothing: their figures are the cheapest attacks found, upper bounds on what the core holds. The cheapest key recovery that needs fewer than the $2^{512}$ texts that exist takes $2^{442.8}$ chosen texts of one instance and a guess of 640 bits, which is more work than the search for $K$, and every figure of the study is above the ceiling of $2^{256}$ AES evaluations. What a proof of this rung would need is a bound on the trails of the seven layers across the shuffle, a minimum number of active S-boxes or the like; no such bound is derived here.

**What this first attempt reaches, in one table.** Integrity for $2^{32}$ files and as many forged ones; confidentiality for $\sigma$ blocks in all, where 64 GiB of files are $\sigma = 2^{30}$:

| | The heuristic bound of this analysis | Proven in this attempt, and in which model |
|---|---|---|
| Integrity | $2^{512}$, $2^{256}$ Grover iterations (sections 5.4 and 5.8) | about $2^{479}$, from HMAC-SHA-512 alone, in the standard model (rung 1); about $2^{512}$ evaluations of HMAC-SHA-512, with no factor of the number of files, with HMAC-SHA-512 as a keyed random function (section 5.10), and $2^{512}/\nu$ for any number of key files (section 5.11) |
| Confidentiality | $2^{512}$, $2^{256}$ Grover iterations (sections 5.2 and 5.4) | about $2^{253}/\sigma$ AES evaluations, $2^{223}$ for 64 GiB, in the ideal-cipher model (rungs 1 and 3, and section 5.10 without granting the whitening), where counts of the seven layers expect $2^{252}$ to $2^{255}$ for 64 GiB, below the ceiling of $2^{256}$ of that model; in the standard model no further than the search for an AES-128 key, as for every construction from AES-128 (rung 2) |
| The bare core | no attack found below $2^{512}$; the cheapest found needs $2^{442.8}$ chosen texts of one instance (sections 6.2 and 12.4) | nothing above the ceiling of $2^{256}$ |

For the confidentiality the heuristic bound of $2^{512}$ is a statement about computing time, and no method known to this analysis can prove it: the ceiling of $2^{256}$ holds for every construction from AES-128 (section 12.4), and a proof from HMAC-SHA-512 alone would have to treat the core as nothing at all, which is the bound of rung 1 with $\mathrm{Adv}^{\mathrm{F}}$ left standing. That the proofs of the confidentiality stop below it does not lower it. For the integrity section 5.10 proves it, in a model that takes HMAC-SHA-512 for a keyed random function.

**What this first attempt does not cover.**

- **A phrase.** There $K$ is an output of Argon2 over the phrase and the salt, and it is unknown only as far as the phrase is. A bound for that mode needs a model of Argon2 and a count of the guesses of the phrase (section 8).
- **More than one key file.** The bound is for one $K$. Section 5.11 bounds many key files in the model of section 5.10.
- **A key file that also writes format 5.2.0.** The bound is for one $K$ that keys HMAC-SHA-512 and nothing else.
- **A file of about $2^{62}$ blocks or more** ($2^{68}$ bytes), where the term of the words of rungs 2 and 3 reaches 1. No file of that size exists; for 64 GiB the term is $2^{-64}$.
- **About $2^{64}$ files or more.** There the term of the salts is about $1/2$ or more, and a salt drawn twice is to be expected (section 5.2). The bounds of sections 5.10 and 5.11 have no such term; their confidentiality ends near $2^{62.6}$ files (section 13, item 8).
- **Superposition queries (Q2)** (sections 6.5 and 6.6).
- **AES-128 in superposition in rung 3.** The bound of rung 3 counts evaluations of AES-128 made one at a time. An attacker with a quantum computer can evaluate AES-128 in superposition, and the ideal-cipher bound says nothing about such an attacker. Rungs 1 and 2 hold as long as the queries to the format are classical (Q1).
- **What is outside the two worlds.** A generator whose output is not uniform, side channels, and an implementation that does not compute what section 2 says.
- **Review.** Nobody else has checked the derivations.

**The programs of this attempt.** Two programs in [tools/](tools/) compute the figures of rungs 2 and 3 with the models of the design study (section 14.1). They are built with `cmake -S . -B build -DSILLYDES_ANALYSIS_TOOLS=ON` and run with `cmake --build build --target check_ladder`, in about three quarters of a minute. They are not part of `check_analysis` and do not run in CI. Each stops with an error when a figure leaves its range, and the figures are the same on every system.

| Program | What it does | Its checks and controls |
|---|---|---|
| [ladder_values.cpp](tools/ladder_values.cpp) | Rung 2: how often two blocks of $F(y) = G(y)\oplus y$ at random points agree in a word and in the whole block, behind 1 to 8 layers. It derives both rates from the chain, in whole numbers, for words of 4, 8 and 128 bits, and counts them in scaled models of 4 and 8 bits: every pair of the 65536 points of the small model, every pair of about $2^{20}$ random points of the other | the counts with a permutation for every layer and word must be those of the chain, and those with one permutation for a layer the same, to within 5 standard errors; with no mixing between the layers the excess of a word must stay at that of one layer; with the quarter shuffle it must fall with every layer; the figures for 128 bits are the ones written down in the program |
| [ladder_tables.cpp](tools/ladder_tables.cpp) | Rung 3: what a part of the table of the layer cipher shows of one block. One word of 12 bits, or two words of 4 or 6 bits with the quarter shuffle of the cipher on two words or with no mixing, a share $\beta$ of every table and the whitening known to the attacker. For every point of the block it follows the law of $F(y)$ through the layers exactly, and gives the distance of the law from uniform, the share of the points whose whole path lies in the known entries, and what the distance would be if only whole paths counted | the law must add up to 1 at every number of layers; the share of whole paths must be $\beta^R$ for one word and $\beta^{2R}$ for two, to within 5 standard errors; with one word the distance must be the figure of the whole paths; with the quarter shuffle it must fall with every layer, and with no mixing it must stand further above that of the shuffle with every layer and twice as high from four layers on; what stands above the whole paths must be smaller with words of 6 bits than with words of 4 |

What the figures of the programs are:

- **Derived.** The excesses for words of 128 bits are values of the chain and exact in its model: for a word $2^{0}$, $2^{-96}$, $2^{-190}$, $2^{-284}$, $2^{-378}$, $2^{-472}$, $2^{-566}$ and $2^{-660}$ behind 1 to 8 layers, and for the block a fall by the same factor from $2^{3.8}$ to the $2^{-512}$ of a random permutation of 512 bits, which it reaches at seven layers.
- **Counted.** With one permutation for a layer and words of 4 bits, the excess of a word is 0.999, 0.0656, 0.0204, 0.00599, 0.00186, 0.00067, 0.000206 and 0.000074 behind 1 to 8 layers, against the chain's 0.9998, 0.0664, 0.0194, 0.00598, 0.00191, 0.00062, 0.000205 and 0.000068, and 0.98 to 1.00 at every number of layers with no mixing. With words of 8 bits it is 0.986, 0.01186, 0.00059 and 0.0000308 behind 1 to 4 layers against the chain's 1.000, 0.01176, 0.00058 and 0.0000296; from 5 layers on the chain is below the standard error of the count. A count shows an excess only while it stands above its standard error: that of a word reaches all 8 layers at 4 bits and 4 layers at 8 bits, and that of the block 6 layers. The laws of rung 3 are exact; what limits them is the size of the block, because a share of the points far below the $1/N$ of a word of $N$ values cannot be told from the uniform law, which shows from 5 layers on with a quarter of the table known.
- **Assumed.** That the models show what the layers do at the size of the cipher. The programs compute rates and laws for words of 4 to 12 bits, where the cipher has 128, with random permutations and no AES of any size, and the counts of rung 3 for seven layers assume that only a whole path counts. None of the counts is a bound.

### 5.10 The bound with ideal primitives

Rung 1 of section 5.9 replaces one key at a time, and each replacement costs the advantage against one key, which includes a search for that key with all of the work: that is where its factors $q+q_d+1$ and $q$ come from, and why its integrity stops at about $2^{479}$ for $2^{32}$ files. This section counts the search itself. It does so in a model in which both primitives are ideal. There a file that `seal` did not make is accepted with a probability that reaches 1 at about $2^{512}$ evaluations of HMAC-SHA-512, with no factor of the number of files, and the terms of the evaluations of AES-128 reach 1 at about $2^{253}/\sigma$ for $\sigma$ blocks in all, the level of rung 3, which here holds without granting the attacker the whitening. Rung 1 leaves out the runs in which two files draw one salt; in this model they are counted, at a cost of $2^{-124}$ for $2^{64}$ blocks in all. The section is for a key file that writes this format, as section 5.9 is, and for an attacker without a quantum computer.

**The model.**

- *HMAC-SHA-512 as a keyed random function.* $R$ maps a key of 64 bytes and a message to 512 bits, every value uniform and independent of all the others (a keyed random oracle). The format takes $R(X, M)$ wherever section 2 has $\mathrm{H}_X(M)$, and the attacker can evaluate $R$ at any key and message, as it can compute HMAC-SHA-512. [Dodis, Ristenpart, Steinberger and Tessaro](ANALYSIS-COMMON.md#ref-dodis-2012) show that HMAC on a Merkle-Damgård hash function such as SHA-512, with keys of one fixed length shorter than its block, is indifferentiable from such a function if its compression function is ideal, up to a term below $13c^2/2^{512}$ for $c$ evaluations of the compression function in all. By the composition theorem of indifferentiability ([Maurer, Renner and Holenstein](ANALYSIS-COMMON.md#ref-maurer-2004)), a bound proven with $R$ then holds for HMAC up to that term, in a game with one attacker in one stage, as this one is; [Ristenpart, Shacham and Shrimpton](ANALYSIS-COMMON.md#ref-ristenpart-2011) prove it with concrete terms for such games and show that it fails for games of more than one stage. Every key of HMAC in this format has 64 bytes, against a block of 128. The term reaches 1 at about $2^{254}$ evaluations, so from an ideal compression function the bound of this section holds up to about $2^{254}$; its $2^{512}$ takes HMAC-SHA-512 itself for the random function. HMAC-SHA-512 is not one: the generic attacks of section 5.8 tell it from one with about $2^{256}$ computations and tags on chosen messages under one key, and this format makes one tag under a key, on a message that nobody chooses.
- *AES-128 as an ideal cipher.* $E$ gives every key of 128 bits its own permutation of the 128-bit words, uniform and independent of those of the other keys, and the attacker can evaluate $E$ and its inverse under any key. It is the model of rung 3. AES-128 is not an ideal cipher (section 11). The AES keys of this format are parts of values of $R$ at different messages, and no two of them stand in a known relation.

**The attacker.** $A$ has the queries of section 5.9: $q$ files made, with $\sigma$ blocks in all and at most $n$ in one file, and $q_d$ files submitted, of either format. Besides, it makes $q_h$ evaluations of $R$ and $q_e$ of $E$ or its inverse. Of the evaluations of $R$, $q_K$ are at messages of 18, 34 or 35 bytes, $q_{mask}$ at messages of 21 or 28 bytes and $q_{mac}$ at messages of 152 bytes or more, so $q_K + q_{mask} + q_{mac}\le q_h$. Its running time does not enter: the bound holds for every attacker with these numbers. The two worlds are those of section 5.9, with $R$ and $E$ in both; in the ideal world they have nothing to do with the files.

**The bound.**

$$\mathrm{Adv}(A)\;\le\;\frac{q_K+q_{mac}+q_d}{2^{512}} + \frac{8\sigma\,q_e}{2^{256}} + \frac{q\,q_{mask}\,q_e}{2^{640}} + \frac{4\sigma(4n-1)}{2^{128}} + \frac{16\sigma(\sigma-1)}{2^{256}} + \frac{q(7q-1)}{2^{128}} .$$

The first term is the integrity, and the cipher is not in it. The second and the third are what the evaluations of AES-128 count. The second is that of rung 3: an evaluation meets one of the $4\sigma$ words of the first layers with probability at most $8\sigma/2^{256}$, since the key of a first layer and its inputs are secret. The third is for an attacker that has also guessed a mask key, and with it the whitening and the tweaks of a salt: it is the product of two guesses, of 512 and of 128 bits. The last three are the words of the first layers and the AES keys.

**The derivation.** Five worlds lead from the real one, world 0, to the ideal one, world 4. A function that only the format uses is one that $A$ cannot evaluate. If two worlds run alike until an event happens, the probabilities of the answer 1 in them differ by at most the probability of that event, and each step bounds that probability:

| Step | What is replaced | By what | Cost |
|---|---|---|---|
| 1 | $R$ under $K$, at the messages of the keys of a salt and at the label of format 5.2.0 | a random function $\rho$ that only the format uses | $q_K/2^{512}$ |
| 2 | $R$ under the MAC key of every salt, at the bodies of this format that hold the salt, and under the MAC key of format 5.2.0, at the bodies of that format | a random function $\mu_s$ for every salt $s$, and $\mu_{520}$, that only the format uses | $q_{mac}/2^{512}$ |
| 3 | the answer to every decryption query | the error | $q_d/2^{512}$ |
| 4 | the outputs of the first layer of every block, and the tag of every file | fresh uniform words, and 512 uniform bits | $8\sigma q_e/2^{256} + q\,q_{mask}q_e/2^{640} + 4\sigma(4n-1)/2^{128} + 16\sigma(\sigma-1)/2^{256} + q(7q-1)/2^{128}$ |

- **A salt drawn twice.** Unlike rung 1, the derivation does not leave out the runs in which two files draw one salt. Two such files have the same seven AES keys, mask key and MAC key in every world, since $R$ and $\rho$ are functions, and so the same whitening and tweaks. Steps 1 to 3 do not need the salts to differ, and step 4 counts what a shared salt changes. The games answer 1 as soon as a submitted file is accepted, as in section 5.9, so no submitted file is ever decrypted and the bytes of $K$ never reach the DES layers of format 5.2.0. With $P_i$ the probability that $A$ answers 1 in world $i$, $\mathrm{Adv}(A)\le P_0 - P_4$, and step $i$ bounds $P_{i-1} - P_i$.
- **Step 1: $K$.** The format evaluates $R$ under $K$ at the ten messages of a salt, of 34 or 35 bytes, and, for a submitted file of format 5.2.0, at its label of 18 bytes. Its other messages have other lengths: 21 or 28 bytes under a mask key, and under a MAC key a body of 152 bytes or more, since `unseal` refuses a file with less than one block before it computes the tag ([src/container.cpp](src/container.cpp)); a body of format 5.2.0 has 536 bytes or more. World 1 takes $\rho$ for the values under $K$ at messages of 18, 34 or 35 bytes. Worlds 0 and 1 run alike until $A$ evaluates $R$ under $K$ at such a message. In world 1 nothing uses $K$, so $A$ chooses its keys knowing nothing of it, and the event has a probability of at most $q_K/2^{512}$.
- **Step 2: the MAC keys.** In world 1 the MAC key of a salt $s$ is a value of $\rho$, and the format evaluates $R$ under it at the bodies of this format that hold $s$ at bytes 8 to 23: those of the files that it makes with $s$, and those of the files submitted with $s$. The MAC key of format 5.2.0 is the value of $\rho$ at its label, and the format evaluates $R$ under it at the bodies of the files of that format that are submitted. A body names its MAC key: by its magic, and in this format by its salt as well. World 2 takes $\mu_s$ and $\mu_{520}$ for these values. Worlds 1 and 2 run alike until $A$ evaluates $R$ at a message $x$ of 152 bytes or more under the MAC key that $x$ names. An evaluation can meet that one key only, and in world 2 nothing uses it, so the event has a probability of at most $q_{mac}/2^{512}$. By the lengths of the messages, an evaluation counts in step 1 or in step 2, and not in both.
- **Step 3: no submitted file is accepted.** As step 3 of section 5.9, with $\mu_s$ and $\mu_{520}$ functions that only the format uses: at most $q_d/2^{512}$.
- **Step 4: the first layer and the tags.** In world 3 nothing is decrypted, and the key $k_0$ of the first layer of a salt serves the first layers of the files made with that salt, and nothing else of the format unless it is one of the other AES keys. $E$ under $k_0$ can be drawn value by value: at an input that it has not had, it takes a uniform value among those that it has not taken. World 4 gives each of the four words at the output of the first layer of every block a fresh uniform value, which it does not enter in the table of $E$; computes the rest of the core from them as world 3 does, through the shuffle, the layers 1 to 6 under $E$ and the whitening $W_1,\dots,W_7$; and gives every file 512 uniform bits as its tag. With $B_s$ for that rest of the core with the salt $s$, which for any keys and whitening is a bijection of the 512-bit blocks, a block of world 4 is $c_i = B_s(o_i)\oplus\Delta_i$, where $o_i$ is the four fresh words. World 3 takes the same words for the outputs of the first layer, and the same 512 bits for the value of $\mu_s$ at the body of the file, which give the same block and the same tag, and the two worlds run alike unless one of four events happens. In world 4 the blocks are uniform and independent of $R$, $\rho$ and $E$, since $o_i$ is uniform and used for nothing else, so each event is measured as well in the ideal world, with $o_i = B_s^{-1}(c_i\oplus\Delta_i)$:
    - *Equal words of the first layer within a file.* The input $y_i = x_i\oplus\Delta_i$ of a block after the first is uniform and independent of the inputs before it, whatever the tweaks are, because $x_i = m_i\oplus c_{i-1}$ and $c_{i-1}$ is uniform; that of the first block is uniform by the IV. So the four words of $y_i\oplus W_0$ are uniform and independent of each other and of the words before them, and the outputs are fresh uniform words. In a file of $n_f$ blocks two of the $4n_f$ inputs, or two of the $4n_f$ outputs, are equal with probability at most $4n_f(4n_f-1)/2^{128}$, the term of rungs 2 and 3, and over all files at most $4\sigma(4n-1)/2^{128}$.
    - *Equal words of the first layer between two files with one salt.* Such files have one $k_0$ and one $W_0$. Take two files of $n'$ and $n''$ blocks, the second made after the first. The salt and the IV of the second, and its blocks, are drawn in its query, after $A$ has chosen its message. Its salt is that of the first file with probability $2^{-128}$. Each of its $4n''$ input words is then one of the $4n'$ input words of the first file with probability at most $4n'/2^{128}$, by its IV or by the block before it, and each of its output words one of the $4n'$ outputs with probability at most $4n'/2^{128}$. With the salt, that is at most $32n'n''/2^{256}$ for the two files, and $16\sigma(\sigma-1)/2^{256}$ over all pairs, since every file has a block. Two files with one salt and one body would have one tag in world 3 and two independent ones in world 4; but their first blocks would be equal, with one $\Delta_0$ and one $B_s$, so their first outputs $o_0$ would be equal, an event of this kind.
    - *The key of a first layer is one of the other AES keys.* The AES keys of the at most $q$ salts of the files made are the first 16 bytes of values of $\rho$ at different messages, at most $7q$ of them. The key $k_0$ of a salt is one of the other $7q-1$, of its own salt or of another, with probability at most $(7q-1)/2^{128}$, and another layer then uses the permutation of that first layer: at most $q(7q-1)/2^{128}$ over all salts.
    - *An evaluation of $A$ that meets a first layer.* It is under the key $k_0$ of a salt, and its input is one of the input words of the first layer of a file with that salt or its output one of the output words, or the other way round for an evaluation of the inverse, whether the file is made before it or after. In the ideal world nothing that $A$ sees depends on $\rho$, so the key $k_0$ and the mask key of a salt are uniform and independent of what $A$ sees; and $W_0$ and the tweaks of the salt, values of $R$ under its mask key, are so as well unless $A$ evaluates $R$ under that key. An evaluation with the input $a$ and the output $b$, whichever of the two $A$ chose, meets word $w$ of block $i$ only if its key is $k_0$ and $a$ is word $w$ of $x_i\oplus\Delta_i\oplus W_0$, or $b$ is word $w$ of $B_s^{-1}(c_i\oplus\Delta_i)$. There are two cases:
        - *$A$ never evaluates $R$ under the mask key of the salt at a message of 21 or 28 bytes.* Then $\Delta_i$ and $W_0$ are uniform whatever $A$ sees, and independent of $k_0$ and of $B_s$, which come from other values of $\rho$ and of $R$. So $x_i\oplus\Delta_i\oplus W_0$ and $c_i\oplus\Delta_i$ are uniform, and given its key the evaluation meets word $w$ of block $i$ with probability at most $2\cdot 2^{-128}$; the key is $k_0$ with probability $2^{-128}$. Over the $4\sigma$ words and the $q_e$ evaluations: at most $8\sigma q_e/2^{256}$.
        - *$A$ evaluates $R$ under the mask key of a salt at a message of 21 or 28 bytes, and $E$ under the key $k_0$ of the same salt.* The two keys are values of $\rho$ at two messages, uniform and independent of each other and of what $A$ sees. $A$ evaluates $R$ at messages of 21 or 28 bytes under at most $q_{mask}$ keys and $E$ under at most $q_e$ keys: at most $q_{mask}q_e/2^{640}$ for a salt, and $q\,q_{mask}q_e/2^{640}$ for the at most $q$ salts of the files made.

      Together, at most $8\sigma q_e/2^{256} + q\,q_{mask}q_e/2^{640}$.
- **World 4 is the ideal world.** Given $R$, $\rho$ and $E$, a block $c_i = B_s(o_i)\oplus\Delta_i$ is uniform, since $o_i$ is uniform and used for nothing else and $B_s$ is a bijection, whatever the message, the padding, the mask of the length byte, the IV and the tweak are, also where two files have one salt. The tag of a file is 512 uniform bits. Every decryption query gets the error. The format still evaluates $R$ under the mask keys and $E$ in the layers after the first, and the files are uniform and independent of those values, so $R$ and $E$ have nothing to do with the files.

**What the bound says.**

- **Integrity: about $2^{512}$ evaluations of HMAC-SHA-512, with no factor of the number of files.** By steps 1 to 3, a file that `seal` did not make is accepted with probability at most $(q_K+q_{mac}+q_d)/2^{512}$, in either format, for any number of files and of blocks, whether or not two files have one salt. It reaches 1 at about $2^{512}$ evaluations of $R$ at the messages of the keys and of the tags: the key search of section 5.4, which does not run the cipher, as a bound, where rung 1 proves about $2^{479}$ for $2^{32}$ files.
- **Confidentiality: about $2^{253}/\sigma$ evaluations of AES-128.** The terms of the evaluations of $E$ are $8\sigma q_e/2^{256}$ and $q\,q_{mask}q_e/2^{640}$. The first is the term of rung 3, the bound of one whitened layer: it reaches 1 at about $2^{253}/\sigma$ evaluations, $2^{223}$ for 64 GiB of files and above $2^{200}$ up to 512 PiB, below the ceiling of $2^{256}$ of the model (section 12.4). Here it holds without granting the attacker the whitening, and with the files of one salt counted. The second is a count of two guesses together, of a mask key of 512 bits and of an AES key of 128: it reaches 1 at $q_{mask}q_e = 2^{640}/q$, $2^{608}$ for $2^{32}$ files.
- **Why there is no factor $q$.** A guess of a key is tested on one key, or on about one, by three properties of the format:
    - the messages under $K$ have 18, 34 or 35 bytes, those under a mask key 21 or 28, and those under a MAC key 152 or more, so an evaluation of $R$ is a guess at $K$, at a mask key or at a MAC key, and not at two of them;
    - every message under a MAC key names its key, by its magic and its salt, so a guess of a MAC key is tested on the files of one salt;
    - the inputs of the first layer are uniform, by the IV and the chaining, and secret, by the tweak and the whitening, so an evaluation of AES-128 is tested on about one word of one file.
- **The whitening and the tweak keep the bound above the key of AES-128.** An attacker that knew $W_0$ and the tweaks of a file would know the inputs of its first layer, and an evaluation of AES-128 under a guessed key at such an input would meet a word with probability $2^{-128}$: the search for one AES-128 key, $2^{128}$ evaluations. In the format they are values of HMAC-SHA-512 under the mask key, and the bound charges the search for that key together with the search for $k_0$, the term $q\,q_{mask}q_e/2^{640}$. Rung 3 grants the whitening and keeps the tweak secret, which gives the same first term.
- **The count is reached at toy sizes, and the term of the mask keys is not.** [tools/toy_format.py](tools/toy_format.py) runs three attackers in world 4, with three layers of two words, keys of 8 bits, words of 6 bits, two files of two blocks and 16 evaluations of $E$. One that is told the input of a word of a first layer meets a first layer in 0.069 of the runs, where $q_e/2^{8}$ is 0.0625: the search for the AES key. One that is not told it and evaluates $R$ nowhere meets a first layer in 0.014 of the runs, where the first term for blocks of two words of 6 bits, $2\cdot 2\sigma\,q_e/2^{6+8}$, is 0.016. One that also makes 16 guesses of a mask key has evaluated $R$ under the mask key and $E$ under the key of the first layer of one salt in 0.0080 of the runs, where the count $q\,q_{mask}q_e/2^{16}$ is 0.0078, and meets a first layer of such a salt in 0.0014.
- **The number of files is limited by the keys of AES-128.** The bound has no term of the salts: files with one salt cost $16\sigma(\sigma-1)/2^{256}$, $2^{-124}$ for $2^{64}$ blocks in all. Of the other terms of the files and the blocks, $q(7q-1)/2^{128}$, a key of a first layer equal to another of the AES keys, reaches 1 at about $2^{62.6}$ files, whatever their size; and $4\sigma(4n-1)/2^{128}$, the birthday bound of the 128-bit word within each file, where the blocks of all files times those of the largest come to about $2^{124}$, as for one file of $2^{62}$ blocks.
- **A model in the place of assumptions.** The bound holds for every attacker with these numbers of evaluations, whatever its running time, since in the model there is nothing else to break. It rests on the model instead: an attack on the format below the bound has to use a property of HMAC-SHA-512 or of AES-128 that a random function or an ideal cipher does not have. Rungs 1 and 2 of section 5.9 rest on assumptions about the functions themselves.

**The same count from HMAC-SHA-512 as a PRF.** The model of this section takes HMAC-SHA-512 for a random function. With AES-128 alone taken for an ideal cipher, the count of step 4 follows from HMAC-SHA-512 as a PRF, and the integrity without the factor of the number of files from HMAC-SHA-512 as a PRF for many keys at once. Let $\mathrm{Adv}^{\mathrm{H}}_u(Q, t)$ be $\mathrm{Adv}^{\mathrm{H}}(Q, t)$ of section 5.9 with $u$ functions in the place of one: the distinguisher puts up to $Q$ messages in all, each to a function of its choice and no message to two of them, and the functions are HMAC-SHA-512 under $u$ independent uniform keys of 512 bits, or $u$ independent random functions. For the attacker of section 5.9 with $q_e$ evaluations of $E$ or its inverse besides, and with $t'$ for $t$ and the time to answer its queries and its evaluations:

$$\mathrm{Adv}(A)\;\le\;\mathrm{Adv}^{\mathrm{H}}\big(10(q+q_d)+1,\,t'\big) + \mathrm{Adv}^{\mathrm{H}}_{q+q_d+1}\big(q+q_d,\,t'\big) + \frac{q_d}{2^{512}} + q\,\mathrm{Adv}^{\mathrm{H}}\big(8+n,\,t'\big) + \frac{8\sigma\,q_e}{2^{256}} + \frac{4\sigma(4n-1)}{2^{128}} + \frac{16\sigma(\sigma-1)}{2^{256}} + \frac{q(7q-1)}{2^{128}} .$$

- **Step 1** is step 1 of rung 1, with a distinguisher that draws $E$ value by value, as the evaluations of $A$ and the layers need it. No run is left out: files with one salt share their keys, as in this section.
- **Step 2: the MAC keys at once.** The distinguisher is given $q+q_d+1$ functions and takes one for every salt, in the order in which the salts occur, and one for format 5.2.0. To the function of a salt it puts the bodies of this format with that salt, made or submitted, and to the last one the bodies of format 5.2.0 submitted: at most $q+q_d$ messages in all. A body names its function by its magic and its salt, so no message goes to two functions. With HMAC-SHA-512 under uniform keys this is the world after step 1, and with random functions a world in which functions $\mu_s$ and $\mu_{520}$ that only the format uses make the tags.
- **Step 3** is that of this section.
- **Step 4: the mask keys.** Every salt puts the same messages to its mask key, the labels `white` and `tweak` with their numbers, so the mask keys are replaced one salt at a time, as in step 4 of rung 1: for the at most $q$ salts of the files made, each at a cost of at most $\mathrm{Adv}^{\mathrm{H}}(8+n, t')$. The whitening and the tweaks of a salt are then values of a function that only the format uses.
- **Step 5** is step 4 of this section, in which $A$ now evaluates nothing under a mask key: its second case falls away.

What it says: replacing the functions one at a time bounds $\mathrm{Adv}^{\mathrm{H}}_u$ by $u$ times the advantage for one, which is the factor of rung 1. How far below that it lies is a property of HMAC-SHA-512 and not of the reduction. [Backendal, Bellare, Günther and Scarlata](ANALYSIS-COMMON.md#ref-backendal-2023) reduce the advantage against HMAC for many keys, with no factor of their number, to three advantages against the compression function of SHA-512: as a PRF keyed by its chaining value, as a PRF keyed by its message block, and as a PRF keyed by its message block under related keys, those that the two pads of HMAC make of one key (their Theorem 10). Each of the three is for many keys at once, in a game in which one input may be put under every key, and no result known here bounds them. If the search for a key is the best attack, each of the two advantages of the integrity is about $t/2^{512}$, since a body names one MAC key and a guess is tested against one MAC key at a time, and together they are about $2t/2^{512}$: 1 at a work of about $2^{511}$, with no factor of the number of files, where rung 1 has about $2^{479}$ for $2^{32}$ files. The term of the mask keys, about $q\,t/2^{512}$, reaches 1 at $2^{480}$ for $2^{32}$ files, and the confidentiality is that of the term $8\sigma q_e/2^{256}$, as in rung 3. The count of the evaluations of $E$ is of classical evaluations, as in the rest of this section.

**What the bound does not cover.**

- **A quantum computer.** An attacker with one evaluates $R$ and $E$ in superposition, as Grover's algorithm does, and the counts of this section are of classical evaluations. For such an attacker with classical queries (Q1) rungs 1 and 2 of section 5.9 hold, and the key search of section 5.4 takes $2^{256}$ iterations.
- **The functions themselves.** The model replaces them. From an ideal compression function of SHA-512, the result of Dodis et al. carries the bound only to about $2^{254}$ evaluations of that function, and an ideal cipher has no related keys and no structure, which AES-128 has (section 11).
- **Files near the limits of the keys and the words.** From about $2^{62.6}$ files, or about $2^{62}$ blocks in one file, a term of the bound is 1 or more and the bound says nothing of the confidentiality (section 13, item 8). Its integrity terms hold by themselves.
- **What section 5.9 does not cover:** a phrase, a key file that also writes format 5.2.0, superposition queries (Q2), and what is outside the two worlds. More than one key file is the subject of section 5.11.
- **Review.** Nobody else has checked the derivation.

### 5.11 More than one key file

Sections 5.9 and 5.10 are for one key file. This section bounds the files of many key files at once, in the model of section 5.10 and against an attacker without a quantum computer. The terms of the evaluations of HMAC-SHA-512 reach 1 at about $2^{512}/\nu$ evaluations for any number of key files, where $\nu$, a bound on the expected largest number of key files that make files with one salt, is at most $1+2^{-65}$ for $2^{32}$ files in all, about 1.5 for $2^{64}$, and at most 34.04 below $2^{128}$; the terms of the evaluations of AES-128 are those of section 5.10. It is the setting of the bounds for many users of AES-256-GCM ([Bellare and Tackmann](ANALYSIS-COMMON.md#ref-bellare-tackmann-2016), [Hoang, Tessaro and Thiruvengadam](ANALYSIS-COMMON.md#ref-hoang-2018)), which section 10.4 puts beside it.

**The attacker.** There are $u$ key files that write this format, whose keys $K_1,\dots,K_u$ are 512 uniform bits each and independent of each other. $A$ has the queries of section 5.10, and each query names a key file: $q$ files made in all, with $\sigma$ blocks in all and at most $n$ in one file, and $q_d$ files submitted, of either format, none of them to a key file that returned it. A file submitted to a key file is *foreign* if it is of format 5.2.0, or if that key file has made no file with its salt before; $q_f$ of the files submitted are foreign. $A$ makes the evaluations of section 5.10: $q_K$ of $R$ at messages of 18, 34 or 35 bytes, $q_{mask}$ at messages of 21 or 28 bytes and $q_{mac}$ at messages of 152 bytes or more, and $q_e$ of $E$ or its inverse. As in section 5.10, its running time does not enter. In the real world `seal` and `unseal` answer under the key of the key file named, and the games answer 1 as soon as a submitted file is accepted. In the ideal world every file made is a header and uniform bytes, as in section 5.9, and every file submitted gets the error.

**The bound.**

$$\mathrm{Adv}(A)\;\le\;\frac{\nu\,(q_K+q_{mac})+q_d}{2^{512}} + \frac{q_f}{2^{497}} + \frac{1}{2^{514}} + \frac{u(u-1)}{2^{513}} + \frac{8\sigma\,q_e}{2^{256}} + \frac{q\,q_{mask}\,q_e}{2^{640}} + \frac{4\sigma(4n-1)}{2^{128}} + \frac{16\sigma(\sigma-1)}{2^{256}} + \frac{q(7q-1)}{2^{128}} ,$$

with

$$\nu \;=\; \sum_{t=1}^{u}\min\Big\{1,\;\frac{q^{t}}{t!\,2^{128(t-1)}}\Big\} .$$

The factor $\nu$ is at least the expected largest number of key files that make a file with one salt (the derivation below). It is 1 for one key file and at most $u$. For many key files it depends on the number of files in all, as below with rounded figures, and below $2^{128}$ files it is at most 34.04, since $34!$ is below $2^{128}$ and $35!$ above it:

| Files in all | $2^{32}$ | $2^{64}$ | $2^{80}$ | $2^{96}$ | $2^{112}$ | below $2^{128}$ |
|---|---|---|---|---|---|---|
| $\nu$ | $1+2^{-65}$ | 1.5 | 2.0 | 3.04 | 7.0 | at most 34.04 |
| $2^{512}/\nu$ | $2^{512.0}$ | $2^{511.4}$ | $2^{511.0}$ | $2^{510.4}$ | $2^{509.2}$ | at least $2^{506.9}$ |

The figures for $2^{64}$ files and more are those of the integrity: from about $2^{62.6}$ files in all on, the last term of the bound exceeds 1 (section 5.10), and the terms of steps 1 to 3, which are the integrity, hold by themselves.

For one key file the bound is that of section 5.10 plus $q_f/2^{497} + 2^{-514}$, so section 5.10 is the sharper one. There the keys of every salt are replaced, also those of a salt that the key file does not make, and the MAC key of format 5.2.0 as well, and a file submitted with such a salt, or of format 5.2.0, costs $2^{-512}$ in step 3. With many key files that replacement would make an evaluation of $R$ under a guess a test of every key file, since a file with any salt, and a file of format 5.2.0, can be submitted to every one of them; this section replaces the keys of the salts that a key file makes and no others, and counts what any other file submitted can do.

**The derivation.** Three worlds lead from the real one, world 0, to the ideal one, world 4. Steps 1 to 3 of section 5.10 become one step, from world 0 to a world 3 in which every file submitted gets the error, and step 4 is that of section 5.10. A key file $j$ and a salt $s$ with which it makes a file, at any point of the run, are an *instance* $(j,s)$; the files of an instance share their keys, as the files with one salt do in section 5.10.

| Step | What is replaced | By what | Cost |
|---|---|---|---|
| 1 to 3 | $R$ under $K_j$ at the ten messages of the salt of every instance $(j,s)$; $R$ under the MAC key of every instance, at the bodies of this format that hold its salt; the answer to every file submitted | a random function $\rho_j$ for every key file and a random function $\mu_{j,s}$ for every instance, which only the format uses; the error, with a check of the file at the end of the run | $\big(\nu(q_K+q_{mac})+q_d\big)/2^{512} + q_f/2^{497} + 2^{-514} + u(u-1)/2^{513}$, and a share of $16\sigma(\sigma-1)/2^{256}$ |
| 4 | the outputs of the first layer of every block, and the tag of every file | fresh uniform words, and 512 uniform bits | $8\sigma q_e/2^{256} + q\,q_{mask}q_e/2^{640} + 4\sigma(4n-1)/2^{128} + q(7q-1)/2^{128}$, and the rest of $16\sigma(\sigma-1)/2^{256}$ |

- **Salts drawn twice.** The derivation leaves out no run. Files of one key file with one salt share their keys, as in section 5.10; files of two key files with one salt have keys from two keys $K_j$. Let $M$ be the largest number of key files that make a file with one salt. $M\ge t$ needs $t$ files with one salt, and $t$ given files have one salt with probability $2^{-128(t-1)}$, since a salt is drawn independent of everything before it. So $\Pr[M\ge t]\le\binom{q}{t}/2^{128(t-1)}\le q^t/\big(t!\,2^{128(t-1)}\big)$, and since $M\le u$, the expected value $\mathrm{E}[M] = \sum_{t\ge 1}\Pr[M\ge t]$ is at most $\nu$. With $P_i$ the probability that $A$ answers 1 in world $i$, $\mathrm{Adv}(A)\le P_0 - P_4$, as in section 5.10.
- **Steps 1 to 3: the keys, the tags and the files submitted.** World 3 takes $\rho_j(M)$ in the place of $R(K_j, M)$ at the ten messages $M$ of the salt of every instance $(j,s)$, and $\mu_{j,s}(x)$ in the place of $R$ under the MAC key of the instance at every body $x$ of this format that holds $s$. It answers every file submitted with the error, and checks the file at the end of the run, when it is known which salts each key file makes: a file of this format submitted to key file $j$ with a salt $s$ that $j$ makes, before or after, by $\mu_{j,s}$; any other as `unseal` checks it, by $R(R(K_j, M_x), x)$ with $M_x$ the message of `mac` with the salt of $x$, or the label of format 5.2.0, where a MAC key that is that of an instance with the salt of a body $x$ of this format stands for its function $\mu$. The checks change nothing that $A$ sees. In world 3 nothing that $A$ sees depends on a key $K_j$, on the MAC key of an instance, or on a value of $\mu_{j,s}$ other than the tags of the files of the instance, and a value of $R$ at a message of 18, 34 or 35 bytes, or of 152 bytes or more, that $A$ has not evaluated is uniform, whatever $A$ has seen. Worlds 0 and 3 run alike, and the check of every file submitted decides in world 3 as `unseal` does in world 0, unless one of six events happens, each bounded in world 3:
    - *$A$ evaluates $R$ under $K_j$ at a message of 34 or 35 bytes with a salt that key file $j$ makes,* before or after it makes it. The keys are uniform and independent of what $A$ sees, and at most $M$ key files make the salt of the message: at most $M/2^{512}$ for an evaluation, and with $\mathrm{E}[M]\le\nu$ at most $\nu q_K/2^{512}$ for all of them.
    - *$A$ evaluates $R$ under the MAC key of an instance, at a body of this format that holds its salt:* at most $M/2^{512}$ for an evaluation, in the same way, and $\nu q_{mac}/2^{512}$ for all of them. By the lengths of the messages, an evaluation counts in this event or in the one before, and not in both.
    - *Two key files have one key:* at most $u(u-1)/2^{513}$. World 3 would then take values of $R$ under that key from two functions, or from one function and from $R$; the count of the first event also takes the key of a key file independent of the others.
    - *Two key files that make one salt have one MAC key for it.* Their tags would then be values of one function, which world 3 takes from two. The two MAC keys are values of two functions $\rho_j$, equal with probability $2^{-512}$, and two files have one salt with probability $2^{-128}$: at most $q(q-1)/2^{641}$ over the pairs of files of two key files. For such a pair that is less than its share of $16\sigma(\sigma-1)/2^{256}$, which step 4 needs for the pairs of files of one key file only.
    - *A file of this format submitted to a key file that makes its salt passes its check,* whether the key file makes the salt before or after: at most $q_d/2^{512}$, as in step 3 of section 5.10. A body that the instance has made before has another tag in the file, since the file is none that the key file returned, and any other value of $\mu_{j,s}$ is one that $A$ had not seen when it chose the tag.
    - *A file submitted to a key file that never makes its salt, or a file of format 5.2.0, passes its check.* The file is foreign. Let it have the body $x$ and the tag $\tau$, let it be submitted to key file $j$, let $M_x$ be the message under $K_j$ that gives its MAC key, and let $m'$ key files make the salt $s$ of $x$, with $m' = 0$ for a file of format 5.2.0. Let $w$ be the number of keys at which $A$ has evaluated $R$ at $x$ with the value $\tau$, and $c$ the number of keys at which $A$ has evaluated $R$ at $M_x$ with the value one of those $w$ keys. In world 3, $K_j$ and the MAC keys of the $m'$ instances with $s$ are uniform and independent of what $A$ has seen, and three cases make up the probability:
        - $K_j$ is one of the $c$ keys: $c/2^{512}$.
        - $K_j$ is another key at which $A$ has evaluated $R$ at $M_x$. The MAC key is then the value that $A$ got, and the file passes only if that value is the MAC key of one of the $m'$ instances, or if a value of $R$ at $x$ that $A$ has not evaluated is $\tau$: at most $(m'+1)/2^{512}$ over all such keys.
        - $K_j$ is a key at which $A$ has not evaluated $R$ at $M_x$. The MAC key is then uniform: one of the $w$ keys with probability $w/2^{512}$, the MAC key of one of the $m'$ instances with probability $m'/2^{512}$, and otherwise the tag is a value of $R$ that $A$ has not seen, $\tau$ with probability $2^{-512}$.

      Together, at most $(c+w+2+2m')/2^{512}$ for the file. Let $m$ be the largest number of evaluations of $A$ at one message of 18 or 34 bytes, or of 152 bytes or more, that give one value. Then $w\le m$ and $c\le m\,w\le m^2$. Every such evaluation gives a uniform value, so $t$ evaluations at one message give one value with probability at most $2^{-512(t-1)}$, and $m\ge 171$ has a probability of at most $\binom{q_K+q_{mac}}{171}\,2^{-512\cdot 170}\le 2^{512}/171!$, which is below $2^{-514}$, for $q_K+q_{mac}\le 2^{512}$; above that the first term of the bound exceeds 1. With $m\le 170$ and $m'\le M$, a foreign file passes with probability at most $(29072+2M)/2^{512}$, and the $q_f$ of them with at most $q_f(29072+2\nu)/2^{512}$, which is below $q_f/2^{497.1}$ since $\nu\le 34.04$: at most $q_f/2^{497} + 2^{-514}$ with the runs in which $m\ge 171$.
- **Step 4: the first layer and the tags.** As step 4 of section 5.10, over the $q$ files of all key files, with an instance in the place of a salt. The AES keys of the files of an instance $(j,s)$ are parts of the values of $\rho_j$ at the messages of `aes` with $s$, so the AES keys of two instances are parts of values of two functions, or of one function at different messages: uniform and independent. The key of a first layer is one of the other AES keys with probability at most $(7q-1)/2^{128}$, as there, for at most $q$ instances; the first layers of two instances use two permutations unless it is. Two files of one instance have one key file and one salt, and the count of section 5.10 for two files with one salt holds for them, within the share of the pairs of files of one key file in $16\sigma(\sigma-1)/2^{256}$. Equal words within a file, and an evaluation of $A$ that meets a first layer, are counted as there, with both cases of the evaluation: the mask key and the key $k_0$ of an instance are values of $\rho_j$ at two messages, uniform and independent of each other and of what $A$ sees, and there are at most $q$ instances.
- **World 4 is the ideal world,** as in section 5.10.

**A check at toy sizes.** [tools/toy_format.py](tools/toy_format.py) runs the format with keys of 8 bits, three layers of two words of 4 bits with the quarter shuffle of two words between them, three salts and four key files, against an attacker that makes files with every key file; submits the files of one key file to another, altered files, files of format 5.2.0 and files built from the keys of a guess; and evaluates $R$ and $E$. In 1500 runs, almost all of them with files that share a salt within a key file and between key files, most of them with a file of format 5.2.0 submitted, and 878 with a key file that makes the salt of a foreign file submitted to it before, worlds 0 and 3 run alike, checks included, in every run without one of the six events: 164 runs differ, all of them with an event, and the 1290 runs without an event are alike. With keys of 12 bits and words of 10 bits, and an attacker that also takes keys and words of the first layers from the run, worlds 3 and 4 run alike in every run without an event of step 4: 822 of 1500 runs differ, all of them with an event, and the 661 runs without an event are alike. A world 3 with one function for every salt, and step 4 without the event of two files of one instance, fail that check. That shows the lists of events complete at those sizes; what the events cost is the count above.

**What the bound says.**

- **About $2^{512}/\nu$ for the evaluations of HMAC-SHA-512, for any number of key files.** The terms of the evaluations of $R$ are $\nu(q_K+q_{mac})/2^{512}$. They reach 1 at about $2^{512}/\nu$ evaluations of $R$ at the messages of the keys and of the tags: $2^{512}$ for $2^{32}$ files in all, $2^{511.4}$ for $2^{64}$, and at least $2^{506.9}$ below $2^{128}$, whatever the number of key files. The number of key files enters one term, $u(u-1)/2^{513}$, two key files with one key: $2^{-385}$ for $2^{64}$ key files. The factor $\nu$ grows with the number of files in all, and more key files do not raise it above the values of the table. The terms of the evaluations of AES-128 are those of section 5.10, with $\sigma$ and $q$ the blocks and the files of all key files: about $2^{253}/\sigma$.
- **Why there is no factor $u$.** An evaluation of $R$ under a guess counts against the key files that make the salt of its message, and a foreign file tests a guess against one key file:
    - every message of this format under $K$ holds a salt, and $R$ under $K_j$ is replaced at the salts that key file $j$ makes and at no others, so an evaluation of $R$ under a guess at such a message is a guess at the keys of the key files that make its salt, at most $M$ of them;
    - every message of this format under a MAC key holds the salt of its file, so a guess of a MAC key is a guess at the MAC keys of the instances of one salt;
    - a file submitted is checked under the key of the key file that it is submitted to, so a foreign file, of either format, tests a guess against that key file and no other.

  Where every user encrypts one message under one nonce, as the attacker of Bellare and Tackmann can arrange, one evaluation tests a guess of a GCM key against all users at once (section 10.4).
- **The factor $\nu$ is a count, and no attack known here gains it.** At a salt that $M$ key files make, a guess at a message with the salt is a guess at $M$ keys and meets one of them with probability $M/2^{512}$, as the derivation counts. A test of the guess needs a value of each of the $M$ key files, though: the tag of one of its files, over a body with the IV of that file, or a block of one of its files. A search at that salt therefore takes $M+1$ evaluations for a guess and reaches about $M q_h/\big((M+1)\,2^{512}\big)$, below $q_h/2^{512}$, the term of one key file. [tools/toy_format.py](tools/toy_format.py) runs that search with keys of 12 bits, eight key files and seven salts, where $\nu$ is 3.64: its guesses meet a key at the rate that the derivation counts, and its advantage is 0.08, against 0.13 for $q_h/2^{12}$ and 0.49 for $\nu q_h/2^{12}$.
- **A foreign file tests about one guess.** The term $q_f/2^{497}$ comes from the largest value of $c+w+2+2m'$, $29072+2M$ with $m\le 170$: the keys at which the attacker's evaluations reach the tag of the file, and values that it cannot see, two for every key file that makes the salt of the file and two more. For $q_h\le 2^{256}$, $m\le 2$ except with a probability below $2^{-258}$, and the term is $(8+2\nu)\,q_f/2^{512} + 2^{-258}$ instead: about $11\,q_f/2^{512}$ for $2^{64}$ files in all. In [tools/toy_format.py](tools/toy_format.py), with keys of 8 bits, a foreign file with a body of its own and the tag that the attacker's evaluations of $R$ at that body give most often passes with a probability of 0.019, where the count is 0.061, and a file of format 5.2.0 made in the same way also with 0.019, where the count is 0.036. A file submitted is judged by the key holder's program, so the $q_f$ files are data, not work.
- **No term of the salts.** The bound has no term for files that share a salt, within a key file or between key files, and none for a key file that makes the salt of a foreign file submitted to it before. Files with one salt cost the term $16\sigma(\sigma-1)/2^{256}$ of section 5.10, $2^{-124}$ for $2^{64}$ blocks in all, and the factor $\nu$. As in section 5.10, the confidentiality is limited by the AES keys, at about $2^{62.6}$ files of all key files together.
- **Integrity rests on HMAC-SHA-512 alone.** By steps 1 to 3, a key file accepts a file that it did not make with probability at most $\big(\nu(q_K+q_{mac})+q_d\big)/2^{512} + q_f/2^{497} + 2^{-514} + u(u-1)/2^{513} + q(q-1)/2^{641}$, in either format, for any number of key files, files and blocks, whether or not files share salts.

**What the bound does not cover.**

- **What section 5.10 does not cover:** a quantum computer, the functions themselves, files near the limits of the keys and the words, a phrase, a key file that also writes format 5.2.0, superposition queries, and what is outside the two worlds.
- **Key files that are not uniform and independent,** such as key files made from one another or from a source with too little entropy.
- **Review.** Nobody else has checked the derivation.

**The scripts of sections 5.10 and 5.11.** Two scripts in [tools/](tools/) check the figures and the derivations of sections 5.9 to 5.11. They need Python 3 and nothing else, take no argument and run by hand, `tools/bound_figures.py` in about 3 seconds and `tools/toy_format.py` in about 20. They are not part of the test suite and do not run in CI. Each ends with exit code 1 when a check fails, and the runs of the second have fixed seeds.

| Script | What it does | Its checks |
|---|---|---|
| [bound_figures.py](tools/bound_figures.py) | Computes with exact arithmetic the figures of sections 5.9 to 5.11, and those of section 10.4 that come from the bounds: the levels of rungs 1 and 3, the lengths of the messages that sort the evaluations of HMAC-SHA-512, the numbers of files and of blocks at which the terms of section 5.10 reach 1, the values of $\nu$ and the constants of the count for a foreign file | every figure must be the one in the text; the probability of $t$ equal draws must be at most $\binom{q}{t}N^{-(t-1)}$, and the expected largest number of equal draws at most $\nu$, against their exact distribution for 4 to 1024 values and up to 128 draws, in all 1272 cases |
| [toy_format.py](tools/toy_format.py) | Runs the format of section 5.10 with small numbers in the place of 512 and 128: keys of 8 or 12 bits, three layers of two words of 4 to 10 bits with the quarter shuffle of two words between them, three or seven salts and four to eight key files. The randomness of a run is drawn from a seed, so that two worlds of a derivation run on the same randomness | worlds 0 and 3 of section 5.11, and worlds 3 and 4, must run alike in every run without an event of their lists, and a world 3 with one function for every salt must not; the frequency of each event must stay below its count; a key search at a salt of several key files must stay below $q_h/2^k$, and a foreign file of either format below its count; three attackers of an evaluation of AES-128 must meet a first layer at the rates of section 5.10 |

What the scripts show at small sizes is evidence for the derivations, not a proof of them.

## 6. Differential, linear, slide and period-finding attacks

This section treats the structural attacks: first why the deployed scheme gives them nothing to work with, then how the bare core would fare without that protection, classically and with a quantum computer. The published quantum results used are listed in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 6.

### 6.1 Why the tweak closes the door

Every block is encrypted by its own permutation instance, and an attacker knows neither the input nor the output difference of $G$ for any two blocks, in one file or across files. The one exception is a linear approximation with the same mask on both sides (section 6.3). This rests on a salt and an IV that are fresh for every encryption, which the sealing routine enforces. The argument is in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 6.1.

The remainder of this section asks how the core $G$ would fare **if the tweak and the randomisation were not there**, that is, if the attacker could query one fixed instance of $G$ at will. It is the question that the mixing step and the number of layers were chosen by, in a design study whose programs are in [tools/](tools/) (section 14).

### 6.2 The core without the tweak: pieces of a word

XOR with the chaining value or with $W_l$ does not change differences, so for an attacker who compares texts of one instance the core is a network of 28 secret 128-bit permutations, $x\mapsto A_{k_l}(x\oplus W_l[w])$ for layer $l$ and word $w$, joined by a public shuffle that moves three quarters of each word to the other three words. The four permutations of a layer have the AES key in common and differ in their whitening word.

**The model.** The design study takes every one of the 28 word permutations for an independent random permutation, which uses nothing of AES-128 but its sizes. For two texts the set of words in which they differ is then a Markov chain through the layers, and the study computes it exactly, in whole numbers ([mix_chain.cpp](tools/mix_chain.cpp)). What one AES key for the four words of a layer changes is counted in scaled models (below).

**Structure.** A structure is a set of plaintexts that differ only in one word; it has up to $2^{128}$ members. Structures of two, three and four words have up to $2^{256}$, $2^{384}$ and $2^{512}$.

**How a difference travels.** Two texts of a structure of one word differ in one word at the input of layer 0 and in that word behind it. The shuffle sends the four pieces of the word to the four words of layer 1, and a piece of 32 bits is equal for the two texts with probability about $2^{-32}$. A word of the next layer is equal for the two texts exactly when all four pieces that it receives are equal. Behind layer 1 a pair of texts therefore differs in all four words unless pieces coincide, and from then on a word falls out of the difference only when all four of its pieces coincide, which the whitening and the AES of every layer make a matter of chance. Measured on the cipher itself: two texts whose outputs of layer 0 differ in one piece differ at the input of the layers 0 to 6 in 1, 1, 4, 4, 4, 4, 4 words and in 4, 1, 4, 16, 16, 16, 16 pieces; two texts whose outputs of layer 0 differ in all four pieces differ in 1, 4, 4, 4, 4, 4, 4 words and 4, 4, 16, 16, 16, 16, 16 pieces **(measured with the project's AES and cipher class, section 14)**.

**What a layer is worth.** Two texts that differ in all four words agree in a given word behind the next shuffle when four pieces from four words coincide, with probability about $2^{-128}$. That is the rate of a random permutation: such a pair leaves nothing to count. What a count can follow from layer to layer is a pair whose difference stays in one word. For that, three of the four pieces of the output of the word must be equal for the two texts, $2^{-96}$ for each of the four pieces that may be the one that differs, $2^{-94}$ for a layer. Every further layer takes this factor off what sets the core apart from a random permutation. The chain shows it in two places. The largest equal-mask square falls by $2^{94}$ a layer until it reaches the level of a random permutation (the last column of the table below). And from six layers on the data of the distinguisher, which goes with the square of that factor, grows by $2^{188}$ a layer **(derived, section 14.2)**.

**What a count over pairs can show.** The attacker sees which ciphertext words of two texts differ. For every one of the 15 sets of words the chain gives the probability $p$ that exactly these words differ, and a random permutation of 512 bits gives $q$. A count over $T$ pairs differs from what a random permutation gives by one standard deviation when $T$ times the sum of $(p-q)^2/\max(p,q)$ over the sets is 1; the texts that give so many pairs are the data of the distinguisher. A decision between the core and a random permutation with fewer than one error in ten takes about 64 times the pairs: 3 bits more texts inside one structure, 6 bits more over many structures **(counted, model)**.

| Layers | Distinguisher, structures of 1 word | Distinguisher, the best of 2 to 4 words | First layer: texts / AES calls | Last layer: texts | Largest equal-mask square |
|---|---|---|---|---|---|
| 2 | 15.5 | 31.5 | | | $-224$ |
| 3 | 61.6 | 93.5 | 64.2 / 257.7 | 21.4 | $-318$ |
| 4 | 125.3 | 187.5 | 128.2 / 257.6 | 67.5 | $-412$ |
| 5 | 249.0 | 306.0 | 254.2 / 257.2 | 189.6 | $-506$ |
| 6 | 431.0 | 431.0 | 411.5 / 411.5 | 318.8 | $-512$ |
| **7** | **(619)** | **(619)** | **(599.5) / 599.5** | **442.8** | $\mathbf{-512}$ |
| 8 | (807) | (807) | (787.5) / 787.5 | (630.8) | $-512$ |

The figures are binary logarithms: of the chosen texts of one fixed instance in the columns of the distinguisher and of the key recoveries, of the AES calls after the stroke, and of the largest expected square of the correlation of a linear approximation with the same mask on both sides in the last column, where $-512$ is the level of a random permutation (section 6.3). Brackets mean more than the $2^{512}$ texts that exist. Encryption and decryption give the same figures. From six layers on every further layer multiplies the data of the distinguisher by about $2^{188}$.

**What follows for one fixed instance.**

- **Seven layers are not told from a random permutation by pairs of texts.** The count would need about $2^{619}$ chosen texts with structures of one word and no fewer with larger structures, and $2^{512}$ texts exist. With six layers it takes $2^{431}$, with five $2^{249}$, with four $2^{125.3}$.
- **Integral structures end after three layers.** A structure that holds every value of one, two or three words shows a property of its ciphertexts (a word that is constant, or in which every value occurs an even number of times) for a core of up to 2 layers, and a zero sum at the input of the last layer for a core of up to 3 layers; a structure over one piece shows less. This is the kind of structure that the Square attack uses inside AES ([Daemen, Knudsen and Rijmen](ANALYSIS-COMMON.md#ref-daemen-knudsen-rijmen-1997)). It needs no probability and holds for every key, and from 4 layers on nothing of it is left **(counted for every key and structure tried, in scaled models)**.
- **Key recovery through the first layer.** A guess of $k_0$ and $W_0[w]$, 256 bits, gives the output of word $w$ of layer 0 for every text of a structure, and with it which pieces two texts share behind layer 0. Texts made with the right guess whose outputs of layer 0 differ in one piece differ in one word at the input of layer 1 **(measured, above)**. The pairs of texts that show a rare set of differing ciphertext words are listed without any key. With up to five layers almost every listed pair shares a piece under the right guess and few do under a wrong one, so a handful of listed pairs is enough: $2^{254.2}$ texts and $2^{257.2}$ AES calls for five layers, which is what tabulating AES-128 costs (section 12.4). From six layers on the listed pairs are not marked by a shared piece (one in $2^{30}$ of them has one), and the attack needs $2^{411.5}$ texts for six layers and $2^{599.5}$ for seven, more than exist. In scaled models with all guesses tried, the right guess is the best one for 3, 4 and 5 layers: 44, 61 and 79 listed pairs under it against 26, 32 and 52 under the best wrong guess **(counted, models)**.
- **Key recovery through the last layer.** The ciphertext word $v$ is $A_{k_6}$ of the four pieces $p$ of the words $v\oplus p$ of the output of layer 5, with $W_6[v]$ before and $W_7[v]$ behind. Two texts whose outputs of layer 5 agree in exactly those four pieces agree in exactly the ciphertext word $v$, and two texts whose outputs of layer 5 agree in one whole word agree in no ciphertext word **(measured with the project's AES and cipher class, section 14)**. A word of the output of layer 5 is therefore seen through all four ciphertext words and through nothing less: rebuilding it takes a guess of $k_6$ and of all four words of $W_7$, 640 bits. Under the right guess the rebuilt word is equal for two texts as often as a ciphertext word of a core of six layers, and the count shows it with $2^{442.8}$ chosen texts in structures of three words. A guess of 640 bits is more work than the search for the 512 bits of $K$. In scaled models the right guess stands out for 4 and 5 layers **(counted, models)**.
- **One key for a layer.** Two words of one text whose inputs to the AES of a layer are equal have equal outputs of that layer, because the four words of a layer share the key **(measured, section 14)**. For given words and a given layer that happens with probability $2^{-128}$. The scaled models with one permutation for a layer contain this effect, and their counts are those of the chain: to within a quarter of a bit of data with words of 8 and 12 bits and to within one bit with words of 4 bits, as far as the counts reach, which is 8 layers at 4 bits, 5 at 8 bits and 4 at 12 bits **(counted, models)**. Beyond that the independence of the four words of a layer is an assumption (section 14.2).

**Three costs, side by side.** The table gives the data, the memory and the work of every attack ([ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 2.1). For every attack on this core but the search for $K$, the data and the memory stand in the way before the work does.

| Setting | Data | Memory | Work | For comparison |
|---|---|---|---|---|
| Bare core, classical, distinguisher by pairs of texts | $2^{619}$ chosen texts of one instance in the model; $2^{512}$ exist | the texts | not less than the texts | $2^{431}$ texts for six layers |
| Bare core, classical, key recovery through the first layer | $2^{599.5}$ texts in the model; $2^{512}$ exist | the texts | $2^{599.5}$ AES calls | $2^{257.2}$ AES calls for five layers |
| Bare core, classical, key recovery through the last layer | $2^{442.8}$ chosen texts of one instance | the texts, $2^{448.8}$ bytes | above $2^{640}$ | $2^{512}$ for the search over $K$; $2^{256}$ for AES-256 |
| Bare core, ideal-cipher model | a few texts | a table of AES-128, $2^{256}$ entries | $2^{256}$ AES evaluations and unlimited computing (section 12.4) | a limit on what can be proven, not an attack |
| Bare core, quantum computer, classical data (Q1) | the texts of the classical rows: $2^{442.8}$ for the one attack that has them | the texts, within reach of every iteration | about $2^{320}$ Grover iterations over the guess of 640 bits, each a count over the texts (an estimate) | $2^{256}$ iterations for Grover on $K$; $2^{64}$ for AES-128, $2^{128}$ for AES-256 |
| Bare core, superposition queries (Q2) | not worked out | not worked out | not worked out | |
| Deployed scheme, any model | one text per instance | about 1 KB | $2^{256}$ (Grover on $K$) | |

- **Data model.** The texts are chosen but not adaptive: a structure is fixed in advance. They must all go through one instance of $G$.
- **What the data costs.** The texts are made by the key holder's machine and by nothing else. One core runs the core of this format on $2^{46.8}$ blocks in a year (0.25 µs a block, section 14.3), which is $2^{52.8}$ bytes. $2^{64}$ chosen texts are $2^{17.2}$ such years and 1 ZiB. The $2^{128}$ texts of one whole structure of one word are $2^{81.2}$ years. The lowest data figure of the table, $2^{442.8}$, is $2^{396}$ such years, and the two others are more texts than exist. An attacker with any amount of computing still has to be given the texts.
- **What the memory costs.** The counts work on pairs. The programs of the study find the pairs by sorting the ciphertexts on the words that must be equal, so every text is kept until the count is done: the memory of each of these attacks is its data. The one row with little data, the ceiling of the theory, has a table of $2^{256}$ entries instead.
- **Quantum computer.** A quantum computer lowers the work of a guess and not the number of texts ([ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 2.1). With classical data the counts need the texts of the classical rows, and the two that need more texts than exist stay where they are. Grover over the guess of 640 bits of the last layer is about $2^{320}$ iterations, each of them a count over $2^{442.8}$ texts, which have to be in a memory that the computation can address. That is above the $2^{256}$ iterations of Grover on $K$, which needs one block and no memory to speak of. The figure of $2^{320}$ is an estimate from the classical figures, and no program counts it.
- **Assumptions.** The word permutations are taken to be random, and independent except where a model with one permutation for a layer was counted. The study looks at pairs of texts, at integral structures, at linear approximations with equal masks and at the two key recoveries above. It uses no property of AES-128 and does not ask what the rounds of AES and the shuffle of its columns might have in common. A structure that this search did not think of is not excluded by it.
- **Deployed scheme.** A structure of one word needs texts whose inputs to the core agree in 384 chosen bits. The input of block $i$ is $x_i\oplus\Delta_i$ with a secret uniform $\Delta_i$ that is used once (section 5.2), so two blocks agree there with probability $2^{-384}$, in one file or across files. Every count above has one text per instance to work with; none of them starts. If an implementation ever fixed the salt and the IV (deterministic encryption), the first blocks of all files would be texts of one fixed permutation of $m_0$, and the rows of the table above would apply to them.

With one key and many blocks, the way a block cipher is normally used, the search made here found nothing on the bare core that is cheaper than the search for its key, and the theory allows it no more than the $2^{256}$ of AES-256 (section 12.4). That is what makes the core a second line of defence (section 5.7). These are the cheapest attacks found in one study of a custom construction; it does not claim that there are no cheaper ones.

### 6.3 The core without the tweak: linear approximations

A linear trail needs at least one active AES word in every layer. By the bound that AES was designed to (the wide trail strategy: at least 25 active S-boxes in any four rounds, and a correlation of at most $2^{-3}$ for an S-box; [Daemen and Rijmen](ANALYSIS-COMMON.md#ref-daemen-rijmen-2002), cited from memory) a trail through eight rounds of AES has a correlation of at most $2^{-150}$, so a single trail through seven AES words is below $2^{-1050}$. The correlation of an approximation is the sum over all trails with its masks, and a bound on single trails does not bound that sum. The design study therefore counts in the model of section 6.2: with random word permutations the expected square of the correlation of an approximation is the probability that the chain takes the words of the input mask to the words of the output mask, divided by $2^{128}-1$ for every word of the output mask. For the approximations with the same mask on both sides the largest expected square is $2^{-412}$ for four layers, $2^{-506}$ for five, and $2^{-512}$, the level of a random permutation of 512 bits, from six layers on; the sum over all masks exceeds that of a random permutation by $2^{-563}$ for seven layers. In a model with 4-bit words, in which the correlations of all 65535 masks of an instance are computed from the whole codebook, the mean squares are those of the chain for 2 to 8 layers, with one permutation for a layer as with independent ones **(counted, model, section 14)**.

- **Quantum.** [Kaplan et al.](ANALYSIS-COMMON.md#ref-kaplan-2016-linear) give a Q2 linear distinguisher with about $\varepsilon^{-1}$ queries for a correlation $\varepsilon$, against $\varepsilon^{-2}$ classically, by amplitude estimation; nothing in Q1. With $\varepsilon = 2^{-256}$ it needs about $2^{256}$ superposition queries to one instance.
- **Deployed scheme.** This is the one kind of attack that the tweak does not remove. For an approximation of $G$ with input mask $\alpha$ and output mask $\beta$, the quantity $\alpha\cdot x_i\oplus\beta\cdot c_i$, which the attacker can compute, has the bias of the approximation with the sign $(-1)^{(\alpha\oplus\beta)\cdot\Delta_i}$. For $\alpha\ne\beta$ that sign is a fresh random bit for every block and the bias averages out. For $\alpha = \beta$ the tweak cancels: the bias is the same for every block of a file, with a sign fixed by that file's $W_0$ and $W_7$. These equal-mask approximations are exactly the leak that section 5.2 identifies. With an expected square of $2^{-512}$ it takes about $2^{512}$ blocks of one file to see one, and a file is limited by RAM. The leak is that of a random permutation and of no practical size.

### 6.4 Slide and related-key attacks

Every slide attack, classical or quantum, needs self-similarity: the cipher must be $F_k^r$ for some keyed round $F_k$ that repeats with the same key, or with keys that differ in a known way (complementation slide, sliding with a twist). The Simon-based slide of [Kaplan et al.](ANALYSIS-COMMON.md#ref-kaplan-2016-period) and all the variants of [Bonnetain et al.](ANALYSIS-COMMON.md#ref-bonnetain-2019-slide) are quantizations of that requirement; cycle finding needs the same thing.

Layer $l$ of $G$ is $x \mapsto M\big(A_{k_l}(x\oplus W_l)\big)$ for the layers 0 to 5, and the last layer has no shuffle. The first six layers have one shape, so everything rests on their keys and whitening being different:

- The layer keys $k_l$ are HMAC outputs whose input contains the number of the layer ([src/keys.cpp](src/keys.cpp)). $k_l = k_{l'}$ has probability $2^{-128}$ for a pair of layers, and no key file can bring it about.
- The whitening blocks $W_l$ are HMAC outputs whose input contains the layer index $j$ ([src/sillyaes_cipher.cpp](src/sillyaes_cipher.cpp)). $W_l = W_{l'}$ would need a 512-bit PRF collision, probability about $2^{-512}$ per pair of layers. With seven identical AES keys the cipher class still gives seven distinct layer functions **(measured)**. No related-key or twisted relation between two whitening blocks exists either, since they are unrelated PRF outputs.
- The last layer differs from the others: no shuffle follows it and $W_7$ does. Even with identical keys and whitening the cipher would be six equal rounds and a seventh of another shape.
- AES has no complementation property, so there is no complementation slide.
- The slide-with-FX attacks of [Bonnetain et al.](ANALYSIS-COMMON.md#ref-bonnetain-2019-slide) strip an outer whitening by Simon and slide the inner cipher; the inner cipher here is not self-similar, so there is nothing to slide after stripping.
- Every block has its own tweak on top of all this, so the deployed scheme has even less self-similarity than the bare core.
- Related keys are outside the threat model, and they find nothing to hold on to: the keys of the layers are outputs of a PRF, so two keys $K$ in any relation give unrelated AES keys and masks. The published related-key attacks on AES are on AES-192 and AES-256; none is known on the full AES-128 (section 11.2).

Conclusion: there is no slide structure to exploit or to quantize. This holds for the bare core and a fortiori for the deployed scheme. The number of the layer in the labels of the keys and of the whitening is the element that guarantees it.

### 6.5 Simon-type attacks on the whitening and the tweak

The period-finding attacks on XOR masks (Even-Mansour, the FX construction with Grover and Simon, the offline variant, the tweak as XEX, period finding on the mode) and the shape that each of them needs are in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 6.2. For the bare core of this format the inner cipher of the FX attack is $A_{k_6}\circ(\oplus W_6)\circ M\circ\cdots\circ(\oplus W_1)\circ M\circ A_{k_0}$, which contains the six inner whitening blocks. They are PRF outputs under the mask key, which depends on all 512 bits of $K$, so the search is over $K$: $2^{256}$ Grover iterations, the generic figure. Guessing only the 896 bits of the AES keys is a larger search and does not give a periodic function. None of the Simon-type attacks obtains a function with a hidden period that is cheaper to find than $K$. This is an argument about shapes, not a proof of qPRP security of $G$.

### 6.6 The mode under superposition queries

[ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 6.3, sets the scheme against the published results on CBC and XTS under superposition queries. Every query meets a fresh family of permutations, and the IV is random and 512 bits wide. What the Q2 security of the deployed scheme rests on is that $G_i$ behaves as a strong pseudorandom permutation under a single superposition query. That has not been shown for this core. What the design study says about many classical queries to one instance is in section 6.2; it says nothing about superposition queries.

### 6.7 Summary and a design remark

| Attack | Bare core, classical | Bare core, quantum | Deployed scheme | Limiting factor |
|---|---|---|---|---|
| Pairs of texts in structures (6.2) | distinguisher $2^{619}$ texts in the model, more than exist | the same texts (Q1) | not applicable | needs texts of one instance that agree in 384 input bits or more |
| Integral structures (6.2) | up to 3 layers | not worked out | not applicable | seven layers |
| Key recovery through the first layer (6.2) | $2^{599.5}$ texts, more than exist | the same texts (Q1) | not applicable | from six layers on the pairs are not marked by a shared piece |
| Key recovery through the last layer (6.2) | $2^{442.8}$ texts, a guess of 640 bits | the same texts and about $2^{320}$ Grover iterations (Q1, an estimate): above Grover on $K$ | not applicable | a word of the output of layer 5 is seen through all four ciphertext words |
| Linear (6.3) | $2^{512}$ texts | $2^{256}$ Q2 queries | equal masks only: $2^{512}$ blocks of one file | the correlations are those of a random permutation |
| Slide, all variants (6.4) | no self-similarity | no self-similarity | not applicable | the number of the layer in every key and whitening block |
| Simon on whitening or tweak (6.5) | — | reduces to Grover on $K$, $2^{256}$ | $2^{256}$ | inner whitening between nonlinear layers |
| Mode-level Q2 (6.6) | — | not applicable | one query per instance | fresh salt and IV per encryption |
| Tabulating AES-128 (12.4) | $2^{256}$ AES evaluations, in the ideal-cipher model | — | not applicable | the ceiling of the theory |
| Generic key search | $2^{512}$ | $2^{256}$ (Grover) | $2^{256}$ | 512-bit HMAC key |

**Why this mixing and seven layers.** The design study compared three keyless mixings on a block of four 128-bit words, for 2 to 10 layers: the nibble swap of format 5.2.0 carried over to words of 128 bits (two pieces of 64 bits; every swap joins a word with one other word), the quarter shuffle (four pieces of 32 bits; every word gets a piece of every word), and an XOR word mix that moves no pieces but XORs whole words. The data of the distinguisher by pairs of texts, as in the table of section 6.2:

| Layers | Nibble swap | Quarter shuffle | XOR word mix, one AES key for a layer |
|---|---|---|---|
| 4 | 62.4 | 125.3 | 246.6 |
| 5 | 94.7 | 249.0 | 496.4 |
| 6 | 126.1 | 431.0 | (748.6) |
| 7 | 246.3 | **(619)** | (999.2) |
| 8 | 254.0 | (807) | (1250.9) |
| 9 | 494.2 | (995) | (1501.8) |
| 10 | 506.0 | (1183) | (1753.2) |

- **The nibble swap** keeps the two halves of a word apart for several layers, as it does in format 5.2.0, and lets a key recovery at the ceiling of the theory ($2^{257}$ to $2^{259}$ AES calls) through with at most $2^{128}$ texts for up to six layers. It takes nine layers to put every figure of the study above $2^{256}$ texts.
- **The quarter shuffle** does that with six layers, and with seven every count over pairs needs more texts than exist. Seven layers cost 28 AES calls for 64 bytes, 0.4375 for a byte.
- **The XOR word mix** needs the fewest layers by this count, and it is the one mixing for which one AES key for a layer changes the figures: it XORs whole words, so equal values of the layer cipher in different words meet. Its counts with one permutation for a layer are far from those with independent permutations, its integral structures reach one layer further than with independent permutations, and with three layers a guess of the first layer is confirmed by pairs that all have one difference behind it. Its figures rest on a second, more intricate chain ([mix_shared.cpp](tools/mix_shared.cpp)). It was not chosen.

None of this changes the bound of the deployed scheme, which is $2^{512}$ classically and $2^{256}$ against a quantum computer because the tweak and the randomisation deny the attacker a second text of any instance. The randomisation is enforced in code (section 6.1) rather than left to convention, and it is what the stated level depends on. Behind it the core is a second line of defence (section 5.7).

All figures in this section are heuristic counts and cost models on a custom construction, with AES-128 taken for a random permutation, not proofs.

## 7. Equal plaintext blocks

Why the chaining XOR stands at the input of the whole core, and why the tweak makes the chaining a second line, is in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 7.

**Measured.** The unit test in [test/test_primitives.cpp](test/test_primitives.cpp) encrypts blocks $A,B,A$ and asserts that blocks 0 and 2 differ in at least 192 of 512 bits and share no 16-byte word; feeds the same value to the core at block index 0 and 1 and asserts the outputs are unrelated; asserts that two tweak values are unrelated, for a change in every byte of the block index; asserts that a changed bit of any AES key or of the mask key changes the first ciphertext block, and that a changed bit of the 64 key bytes or of the salt changes every derived key; and seals the same plaintext twice and asserts that the two containers share neither salt, IV nor first block.

## 8. Mode properties and key derivation

The properties that the two formats share (determinism, integrity, oracles, denial of service, error propagation, memory hygiene), the derivation of the keys from a phrase and the constant-time verification are in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 8. The rows of this format:

| Property | Result |
|---|---|
| Repeated blocks | Nine identical blocks give nine distinct blocks **(measured)**. |
| Padding | 1 to 64 bytes: random fill, and a last byte that holds the number of data bytes of the last block (0 to 63) in its low six bits and two random bits above them, XORed with a key-derived mask. The output is $64(\lfloor n/64\rfloor + 1)$ bytes plus 152 bytes of header and tag; a 1-byte message gives a 216-byte file **(measured)**. |
| Timing of the cipher | AES-128 is either the AES instructions of the CPU (AES-NI on x86-64, the ARMv8 Cryptography Extensions on arm64), chosen when a key is set, or the project's bitsliced code ([src/aes.cpp](src/aes.cpp)): the S-box is a boolean circuit, every array index is a compile-time or loop constant, and no branch depends on key or data. Both give the same bytes **(measured)**. Encryption and decryption time depends only on the file size. |
| Full-block collisions | Would need about $2^{256}$ blocks, and the tweak masks even that leak. |
| Word collisions | Occur at the random rate and carry no information; see below. |
| Key material from a phrase | Argon2 yields the 64 bytes $K$; everything else is derived from $K$ as with a key file. |
| Cost | 28 AES-128 operations, 1 HMAC-SHA-512 call (2 SHA-512 compressions with the pad states precomputed) and 11 XORs of 64 bytes per block. |

**Word collisions.** The last layer is, per word position $w$, a fixed permutation of the state followed by the block's mask: $c_i[w] = A_{k_6}(s_6^{(i)}[w] \oplus W_6[w]) \oplus W_7[w]\oplus\Delta_i[w]$. Two ciphertext words at the same position in blocks $i \ne j$ are equal exactly when

$$A_{k_6}(x_i)\oplus A_{k_6}(x_j) = \Delta_i[w]\oplus\Delta_j[w],$$

and the right-hand side is an unknown PRF output, different for every pair of blocks. The event therefore says nothing about the internal states; in particular it does not say that they are equal. With $n$ blocks there are about $4\,n^2/2^{129}$ such coincidences, the first one expected near $n\approx 2^{63.5}$ blocks, exactly the rate for a random 512-bit permutation, and a random permutation is indistinguishable from this on that evidence. Collisions between different positions $w\ne w'$ involve $W_7[w]\oplus W_7[w']$ as well and are equally uninformative. From the plaintext side, the attacker knows $u_i$ but not $u_i\oplus\Delta_i$, so he cannot even tell when two blocks present equal input words to $A_{k_0}$.

## 9. The per-block tweak: design rationale

The choices behind the tweak (the same secret mask on both sides, independent masks, the salt in tweak and whitening, domain separation, the chaining kept, the masks derived from the same key as the layers) are in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 9. For this format:

- **The masks.** $\Delta_i$ has 512 bits, one output of HMAC-SHA-512, and takes one HMAC call for a block.
- **The salt.** It does not stand in the input of whitening and tweak. It stands in the mask key under which both are computed, and in every other key.
- **The labels.** `SillyDES 5.3.0 white` and `SillyDES 5.3.0 tweak` under the mask key; `aes`, `mask`, `mac` and `pad` after the same name under $K$.
- **Cost.** About two fifths of the time of the cipher on one core with the AES and SHA-512 instructions of the CPU: the tweak of a block takes 0.17 µs and the seven layers of the core 0.25 µs **(measured)**. With the portable SHA-512 a tweak takes 0.47 µs, about twice as long as the core. The tweaks depend on the mask key and the number of the block and not on the data, so threads compute them ahead where the machine has more than one CPU, and the core then sets the speed.

## 10. Comparison with AES-256

### 10.1 What is compared

- **"AES-512" does not exist.** AES has a 128-bit block and 128, 192 or 256-bit keys; the original Rijndael design stops at 256 bits for both. The comparison is with AES-256 (as AES-256-GCM, or CBC plus HMAC-SHA256). A hypothetical cipher with a 512-bit key is used where the key size matters (section 5.4).
- Both schemes are purely symmetric, so [Shor's algorithm](ANALYSIS-COMMON.md#ref-shor-1997) applies to neither, and both are limited by the phrase entropy when the key comes from a passphrase (section 8).
- This format is built from AES-128, and the comparison says nothing against AES-256 used in the ordinary way. Why its layers are AES-128 all the same is in section 11.5.

### 10.2 Parameters

| | AES-256 | SillyDES 5.3.0 |
|---|---|---|
| Block size | 128 bits | 512 bits (128-bit AES words inside) |
| Key material | 32 bytes | 64 bytes, from which seven AES keys, a mask key and a MAC key are derived for every file |
| Birthday limit on observed data | $2^{64}$ blocks, in practice kept well below | $2^{256}$ blocks, and the tweak masks even that leak (section 8) |
| Hash used | SHA-256 in HMAC | HMAC-SHA-512 for the keys, the tag, the whitening and the tweak; BLAKE2b only inside Argon2 |
| Side channels | AES-NI is constant-time | the same instructions where the CPU has them, and else bitsliced AES with no key- or data-dependent memory access or branch; a phrase is brought into its canonical form in constant time; Argon2i for a phrase addresses its memory independently of the phrase, Argon2id does not (section 8) |
| Hardware support | AES-NI | AES-NI and the ARMv8 Cryptography Extensions for the layers; the SHA-512 instructions of x86-64 and arm64 for the keys, the tweaks and the tag |
| Review | standardised ([FIPS 197](ANALYSIS-COMMON.md#ref-fips-197)), decades of analysis | AES-128 as standardised; the construction around it custom, unreviewed, estimates only |

### 10.3 Security levels and speed

| Criterion | AES-256-GCM or AES-256-CBC + HMAC-SHA256 | SillyDES 5.3.0, key file |
|---|---|---|
| Classical key search | $2^{256}$ | $2^{512}$, the key length of HMAC-SHA-512 (heuristic, section 5.2) |
| Time for one classical key guess on this CPU | 12.5 ns, key expansion and one block with AES-NI **(measured)** | 0.31 µs with SHA-512 instructions, the tag check of a 216-byte file, 25 times as long (section 5.4) **(measured)** |
| Quantum key search (Q1) | $2^{128}$ iterations | $2^{256}$ for the cipher and for the MAC (heuristic, section 5.4) |
| Overall quantum level | about $2^{128}$ (limited by the 128-bit tag or 256-bit MAC key) | about $2^{256}$ (heuristic) |
| Data and memory of the cheapest attack | a few known blocks; no memory to speak of | one block and the tag; about 1 KB. Every attack other than the key search needs more than one text of an instance, and the format makes one (section 6.1) |
| The block cipher on its own: one key, many blocks, no per-block mask | $2^{256}$ classically, $2^{128}$ quantum, with a few known blocks; no attack on the full cipher in a usable model | no more than $2^{256}$ AES evaluations can be proven for it, and no attack below that was found; the attacks found that are not a search for $K$ need $2^{442.8}$ chosen texts or more (section 6.2). The scheme never uses the core this way |
| What the level rests on | the block cipher | HMAC-SHA-512 as a PRF, and a mask that is never used twice; behind them the AES core as a second line (section 5.7) |
| Superposition queries (Q2) | not secure; assumed not to exist | one query per instance; rests on never reusing an instance (section 6.6) |
| Throughput on this CPU | 1.8 GB/s (CBC), 9.2 GB/s (GCM) **(measured)** | about 110 MB/s on one core **(measured)**, roughly 16 to 84 times slower; about 150 MB/s with the threads that compute the tweaks ahead |

AES-256 already reaches the highest [NIST post-quantum category](ANALYSIS-COMMON.md#ref-nist-pqc), $2^{128}$. With the 512-bit key and the HMAC-SHA-512 MAC, this scheme's modelled quantum cost is $2^{256}$ in key-file mode, twice the exponent. AES has no 512-bit key, and a cascade of AES-256 would not supply one, since [quantum claw finding](ANALYSIS-COMMON.md#ref-claw-finding) attacks cascades (section 5.1).

Three things qualify that margin. It is a cost model for a custom, unreviewed construction. It comes from HMAC-SHA-512 and not from AES: the scheme reaches its level because every key is derived from 512 bits through HMAC and because it never gives the core two texts under one mask. What the core adds is a second line of defence and the hiding of the HMAC outputs (section 5.7). And a $2^{128}$ level is already out of reach for any foreseeable quantum computer, so the extra margin has little practical value, while the scheme is one to two orders of magnitude slower.

### 10.4 Beside AES-256-GCM: work, data and memory

AES-256-GCM ([SP 800-38D](ANALYSIS-COMMON.md#ref-sp-800-38d)) is the standard construction that [SECURITY.md](SECURITY.md) names for whoever needs a reviewed one. This section puts the attacks on it beside those on this format, each with its work, its data and its memory: first where this format asks more of an attacker, then where the two stand level, then where AES-256-GCM gives more, and last the bounds for many keys. What is said of GCM is checked against the text of SP 800-38D, of [Len, Grubbs and Ristenpart](ANALYSIS-COMMON.md#ref-len-2021), of sections 5.2 and 5.3 of [Kaplan et al.](ANALYSIS-COMMON.md#ref-kaplan-2016-period), and of the theorems of [Bellare and Tackmann](ANALYSIS-COMMON.md#ref-bellare-tackmann-2016) and of [Hoang, Tessaro and Thiruvengadam](ANALYSIS-COMMON.md#ref-hoang-2018) that are named; what is derived for this section is in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 11.3.

**AES-256-GCM as a file format.** One key $K$ of 256 bits encrypts every file, as one key file does here. With $E_K$ for AES-256 under $K$, a file has:

- an IV of 96 bits, drawn at random and written in the file;
- the blocks $c_i = m_i\oplus E_K(\mathrm{IV}\,\|\,i+2)$, with the number as 32 bits: counter mode, without padding;
- a tag of 128 bits, $E_K(\mathrm{IV}\,\|\,1)\oplus\mathrm{GHASH}_H(c)$, where GHASH is a polynomial in the hash subkey $H = E_K(0^{128})$ whose coefficients are the blocks of the ciphertext and a block with its length.

The standard limits a file to $2^{39}-256$ bits, $2^{32}-2$ blocks, just under 64 GiB (its section 5.2.1.1), and a key with random IVs to $2^{32}$ files, so that an IV comes twice with a probability of at most $2^{-32}$ (its sections 8 and 8.3). Three differences decide the rows below:

| | AES-256-GCM | SillyDES 5.3.0 |
|---|---|---|
| Keys | one AES key for all files | seven AES-128 keys, a mask key and a MAC key for every file, from $K$ and the salt (section 2) |
| Inputs of AES | the IV and the number of the block: known to everyone | the words of $y_i\oplus W_0$ and of the states between the layers: uniform and secret (sections 5.6 and 5.9) |
| Tag | 128 bits: a polynomial in $H$, which comes from the AES key and serves every file | 512 bits: HMAC-SHA-512 under the MAC key of the file |

**Where this format asks more of an attacker.**

| Attack | On | Work | Data | Memory |
|---|---|---|---|---|
| Key search | AES-256-GCM | $2^{256}$ guesses; $2^{128}$ Grover iterations | one file with a few known blocks | the round keys |
| | SillyDES 5.3.0 | $2^{512}$ guesses, each 25 times as long as a guess of AES-256; $2^{256}$ Grover iterations (sections 5.2 and 5.4) | one file | about 1 KB |
| An IV or a salt drawn twice | AES-256-GCM | negligible: the XOR of the two ciphertexts is the XOR of the two plaintexts, and the two files are likely to give $H$, with which a valid tag is computed for any ciphertext under that IV (SP 800-38D, appendix A) | **two files of one key with the same 96-bit IV: a probability of $2^{-33}$ for $2^{32}$ files, an even chance near $2^{48}$ files** | negligible |
| | SillyDES 5.3.0 | no attack known below the key search: the two files share their keys, whitening and tweaks, which gives each instance of the core two texts, where the cheapest key recovery of the design study needs $2^{442.8}$ chosen texts of one instance (sections 5.7 and 6.2) | two files of one key file with the same 128-bit salt: a probability of $2^{-65}$ for $2^{32}$ files, an even chance near $2^{64}$ files | negligible |
| Count of equal blocks: it tells files from random data and gives no key | AES-256-GCM | a sort | **about $2^{64}$ known blocks under one key, in all its files together** | the blocks, 256 EiB |
| | SillyDES 5.3.0 | no count known here: words of the blocks agree at the rate of a random permutation of 512 bits and say nothing of the states, and behind the seven layers the words of $c_i\oplus x_i$ agree at the rate of uniform strings (sections 5.9 and 8) | the blocks of two files do not add up | — |
| A forged file, made by changing a file | AES-256-GCM | about $2^{128}/n$ tries with a file of $n$ blocks, $2^{96}$ with the longest: a try is accepted with a probability of about $n/2^{128}$, and an accepted try leaks information about $H$ and raises the probability of the next (SP 800-38D, appendix B) | one file of the key; every try is judged by the key holder's program | negligible |
| | SillyDES 5.3.0 | $2^{512}$ tries, whatever the length of the file; an accepted try shows nothing of a key (section 5.10) | every try is judged by the key holder's program | none |
| One file that $k$ keys accept | AES-256-GCM | about $k^2$ operations: for $2^{16}$ keys under thirty minutes on a desktop computer ([Len, Grubbs and Ristenpart](ANALYSIS-COMMON.md#ref-len-2021)) | none: the file is computed from the $k$ keys | about $k$ blocks, 1 MiB for $2^{16}$ keys |
| | SillyDES 5.3.0 | for two keys a collision of SHA-512: about $2^{256}$ by the birthday bound of an output of 512 bits | none | not worked out here |
| Superposition queries (Q2) | AES-256-GCM | Simon's algorithm | **$O(n)$ queries, $n = 128$, with an empty message and associated data in superposition, each under a random IV of its own**; they give $H$ and with it forgeries ([Kaplan et al.](ANALYSIS-COMMON.md#ref-kaplan-2016-period)) | the qubits of the circuit |
| | SillyDES 5.3.0 | no attack of this kind is known here (sections 6.5 and 6.6) | a query meets a fresh salt and so fresh keys; the tag is HMAC-SHA-512 under the MAC key of one file, and telling HMAC from a random function takes about $2^{171}$ quantum queries under one key ([ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 5) | — |

- **Key search.** The key of AES-256-GCM has 256 bits, and $K$ here has 512, the key of HMAC-SHA-512, and a guess is tested by the tag of a file (section 5.4). It is the cheapest attack known on both, and for this format it is not proven: the proofs of sections 5.10 and 5.11 reach it for the integrity, in a model that takes both primitives for ideal ones, and not for the confidentiality (below).
- **An IV or a salt drawn twice.** Both formats draw the value at random, and neither can rule out a repeat. The rows differ in its probability, by the 32 bits that a salt is longer than an IV, and in what a repeat gives. In AES-256-GCM it gives the XOR of two plaintexts and, likely, the key of the tags. Here it gives two files with the same keys, whitening and tweaks: two texts of each instance of the core, which stands behind the masks as a second line (section 5.7), and two tags under one MAC key, from which no attack known here gains a plaintext or a key. The bound of section 5.10 counts such files: $16\sigma(\sigma-1)/2^{256}$, $2^{-124}$ for $2^{64}$ blocks in all.
- **Blocks add up under one key, and not across keys.** Under one AES key no two pads $E_K(\mathrm{IV}\,\|\,i)$ are equal, and among $\sigma$ uniform blocks about $\sigma^2/2^{129}$ equal pairs are expected, so the count has an advantage of about $\sigma^2/2^{129}$ for $\sigma$ known blocks in all files of the key, and of 0.39 at $2^{64}$ blocks; SP 800-38D names $2^{64}$ blocks as a reasonable limit for a key (its appendix B). For $2^{32}$ files of 16 MiB, $2^{20}$ blocks of AES each, the advantage is about $2^{-25}$. Here every file has keys of its own and the blocks have 512 bits; the bound of section 5.10 has the term $4\sigma(4n-1)/2^{128}$ of the words of the first layer within each file, and no count known here reaches it.
- **One file for many keys.** The tag of GCM is linear in the blocks of the ciphertext, so a ciphertext with the same valid tag under $k$ keys is the solution of $k$ linear equations. Its use is against a key that comes from a list, such as a phrase, when the key holder shows whether a submitted file was accepted: one submitted file tests $k$ entries of the list, and a key among $m\cdot k$ is found in roughly $m + \log k$ submitted files ([Len, Grubbs and Ristenpart](ANALYSIS-COMMON.md#ref-len-2021)). In this format a file that two keys $K\ne K'$ accept gives a collision of SHA-512. The two MAC keys are $\mathrm{H}_K$ and $\mathrm{H}_{K'}$ at one message, and the two tags are HMAC-SHA-512 under the two MAC keys at one message. HMAC puts a key of 64 bytes, XORed with a fixed pad, at the head of the first block of its inner hash and of its outer hash ([src/sha512.cpp](src/sha512.cpp)). If the MAC keys are equal, the outer hashes under $K$ and $K'$ have different first blocks and the same value; if they differ, the outer hashes of the tag do. Short of such a collision a submitted file tests one key, and one phrase: two phrases that give one $K$ with the salt of the file are a collision of the 512-bit output of Argon2. This is no help to an attacker who has a file of the key holder: with it a guess is tested without the key holder, in both formats (section 5.4).
- **Known pairs of AES.** Every known block of plaintext of a GCM file is a known pair of AES-256, the input $\mathrm{IV}\,\|\,i$ and the output $m\oplus c$, and all files of a key give pairs under that key. A file of this format gives no pair of AES-128 and none of the core (section 5.6), so this difference changes what an attacker has.
- **Superposition queries** are the model Q2, which no stored file offers ([ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 2).

**Where the two stand level.**

| | AES-256-GCM | SillyDES 5.3.0 |
|---|---|---|
| A file with a wrong tag | the output is FAIL and no plaintext (SP 800-38D, section 7.2) | error 13 before anything is decrypted (section 5.9, step 3) |
| A key from a phrase | the phrase and the function that makes a key of it set the level; both are outside the mode | the phrase and Argon2 set the level (section 8) |

**Where AES-256-GCM gives more.**

| | AES-256-GCM | SillyDES 5.3.0 |
|---|---|---|
| What the argument assumes | one thing: AES-256 under one key cannot be told from a random permutation at inputs that the attacker knows | two things: HMAC-SHA-512 as a PRF, which is what the expansion of HKDF assumes ([RFC 5869](ANALYSIS-COMMON.md#ref-rfc-5869)) and what the proofs cited in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 5, derive from its compression function; and AES-128, as a permutation at random inputs that nobody chooses, which asks less of it than a pseudorandom permutation, or as an ideal cipher (section 5.9). An attack on HMAC-SHA-512 as a PRF is an attack on this format and not on AES-256-GCM |
| Confidentiality: the work at which the terms of the primitives in the bound reach 1, if the key search is the best attack on each primitive | about $2^{256}$: AES-256 is replaced once, under its one key | in the standard model about $2^{128}/q$ for $q$ files: AES-128 is replaced for every file, in a game that hands out pairs of AES-128, which a file does not (section 5.9, rung 2); in the ideal-cipher model about $2^{253}/\sigma$ evaluations of AES-128 for $\sigma$ blocks in all, $2^{223}$ for 64 GiB of files (sections 5.9 and 5.10). That is what the methods of proof give for a construction from AES-128 (section 12.4), and no attack at that level is known; the cheapest attack known is the search for $K$ |
| Review | a recommendation of NIST, with requirements for implementations that are validated (SP 800-38D, section 9), and proofs in the literature ([McGrew and Viega](ANALYSIS-COMMON.md#ref-mcgrew-viega-2004); [Iwata, Ohashi and Minematsu](ANALYSIS-COMMON.md#ref-iwata-2012)), known here by their bibliographic records | nobody else has checked the analysis (section 13) |
| Speed on the CPU of section 14 | 9.2 GB/s **(measured)** | about 110 MB/s on one core, 84 times as slow **(measured)**; 150 MB/s with the threads that compute the tweaks ahead |

**AES-256-GCM with a key for every file.** A format can derive the AES key of a file from $K$ and a random salt, as this format derives its keys, and run GCM under that key. That is not the mode of SP 800-38D alone, and what follows is derived here from the rows above. Four of them change:

- the blocks of two files do not add up;
- an IV comes twice under one key only in two files with the same salt;
- a superposition query meets a fresh $H$;
- an argument of the kind of section 5.9 has a replacement for every file, and so the factor of the number of files, and it rests on the function that derives the keys as a PRF, as this format rests on HMAC-SHA-512. Of the bounds for many keys with an ideal cipher (below), that of Bellare and Tackmann keeps the factor, and that of Hoang, Tessaro and Thiruvengadam has in its place the number of keys that share a nonce, plus 128, up to $2^{126}$ evaluations of AES; how the function that derives the keys enters them is not worked out here.

The others stay as they are: the key search, what an IV used twice under one key gives, the tag of 128 bits with its probability of $n/2^{128}$ for a try, one file for many keys, and the known pairs of AES.

**Many keys, in a model with an ideal cipher.** The rows above are for one key. [Bellare and Tackmann](ANALYSIS-COMMON.md#ref-bellare-tackmann-2016) and [Hoang, Tessaro and Thiruvengadam](ANALYSIS-COMMON.md#ref-hoang-2018) bound GCM for $u$ users with a uniform key each, against an attacker who makes $p$ evaluations of the block cipher, which they take for an ideal cipher; GCM has nothing in the place of HMAC-SHA-512. Section 5.11 bounds this format for $u$ key files, with $q_e$ evaluations of AES-128 as an ideal cipher and $q_h$ of HMAC-SHA-512 as a keyed random function. For AES-256, with a key of 256 bits and a block of 128:

| | AES-256-GCM: Bellare and Tackmann, Theorem 6.2 | AES-256-GCM: Hoang, Tessaro and Thiruvengadam, Theorem 3.1 | SillyDES 5.3.0: section 5.11 |
|---|---|---|---|
| Taken for ideal | AES-256 | AES-256 | AES-128 and HMAC-SHA-512 |
| Nonces | chosen by the attacker, each once for a user | chosen by the attacker, with at most $d$ users encrypting under one nonce | a salt and an IV that `seal` draws for every file |
| The terms of the evaluations | $u\,p/2^{256}$ | $(d+128)\,p/2^{256}$, and $2pq/2^{384}$ for $q$ messages encrypted and checked | $\nu(q_K+q_{mac})/2^{512}$ for HMAC-SHA-512, with $\nu$ at most $u$ and about 1.5 for $2^{64}$ files in all; $8\sigma q_e/2^{256} + q\,q_{mask}q_e/2^{640}$ for AES-128 |
| Proven for | any $p$ | $p\le 2^{126}$, a hypothesis of the theorem | any $q_h$ and $q_e$ |
| Where those terms reach 1 | at $2^{256}/u$ evaluations: $2^{224}$ for $2^{32}$ users | not within $p\le 2^{126}$: there they are at most about $(d+128)/2^{130}$ | for HMAC-SHA-512 at about $2^{512}/\nu$ evaluations, for any number of key files: $2^{511.4}$ for $2^{64}$ files in all, at least $2^{506.9}$ below $2^{128}$; for AES-128 at about $2^{253}/\sigma$, $2^{223}$ for 64 GiB of files in all |
| An attack that reaches the terms | every user encrypts one message under one nonce, and one evaluation tests a guess against all $u$ keys: about $2^{256}/u$ evaluations find one key (their section 1) | the same attack on the $d$ users of one nonce reaches $d\,p/2^{256}$ (their section 3.2); they name none for $128\,p/2^{256}$, which comes from their bound of 128 on the number of blocks with one value | for HMAC-SHA-512 the search for $K$, on one key file at a time; none known here gains $\nu$, since a guess at a salt of several key files needs a test for each of them (section 5.11). For AES-128 none known here: the counts of section 5.9 expect a table of AES-128 to tell 64 GiB of files from random data at $2^{252}$ to $2^{255}$ evaluations |
| The terms of the blocks | for every user, about the square of the blocks that it encrypts and checks, over $2^{129}$ | $\big(\sigma(2B+195) + 192\,qB\big)/2^{128}$, for $\sigma$ blocks in all, at most $B$ encrypted under one key and $q$ messages encrypted and checked; an attack reaches about $\sigma B/2^{131}$ (their section 3.2) | $4\sigma(4n-1)/2^{128} + 16\sigma(\sigma-1)/2^{256}$, for $\sigma$ blocks of 512 bits in all and at most $n$ in a file: every file has keys of its own, so in the place of $B$ stand the $n$ blocks of a file; and $q(7q-1)/2^{128}$ for the AES keys of $q$ files, 1 at about $2^{62.6}$ files |

- **For one key the levels differ in the primitive.** With $u = 1$ the term of Bellare and Tackmann is $p/2^{256}$, the search for the key of AES-256. Section 5.10 has $(q_K+q_{mac}+q_d)/2^{512}$ for HMAC-SHA-512, which reaches 1 at the search for $K$, and $8\sigma q_e/2^{256}$ for AES-128, which reaches 1 at about $2^{253}/\sigma$, below $2^{256}$ for any amount of data: the ceiling of a construction from AES-128 (section 12.4).
- **For many keys the proofs differ more than the formats.** The factor $u$ of Bellare and Tackmann is reached by an attack where the users encrypt under one nonce, which their attacker can arrange; the random IVs of the file format of this section do not give it. Hoang, Tessaro and Thiruvengadam have in its place $d$, the number of users of one nonce, which is small where the attacker does not choose the nonces (their section 6), and their theorem holds up to $2^{126}$ evaluations. Section 5.11 has neither limit, in a model that takes HMAC-SHA-512 for a keyed random function as well. In the place of $u$ or $d$ it has $\nu$, the counterpart of $d$ for salts that `seal` draws: a bound on the expected largest number of key files that make files with one salt, about 1.5 for $2^{64}$ files in all and at most 34.04 below $2^{128}$, which no attack known here gains (section 5.11). Against AES-256-GCM with random IVs and many keys, the attacks known here gain over the key search no more than the number of keys that share an IV.
- **The blocks.** Hoang, Tessaro and Thiruvengadam show that the term of the blocks falls as a key encrypts fewer blocks, and that an attack reaches it: in their words, "re-keying only improves multi-user security". This format makes the keys of every file anew, so its $B$ is one file.

**Taken together.**

- **The cheapest attack known asks more here.** It is the search for the key in both: $2^{512}$ guesses, or $2^{256}$ Grover iterations, against $2^{256}$ and $2^{128}$ for AES-256-GCM, with one file. For this format that figure is not proven, and the $2^{128}$ of AES-256 is already out of reach of any foreseeable quantum computer (section 10.3).
- **Below that, both are limited by data, and this format puts the data further away.** A repeated salt has a probability of $2^{-65}$ where a repeated IV has $2^{-33}$, for $2^{32}$ files, and no attack known here gains from it, where a repeated IV gives the XOR of two plaintexts and forgeries. Equal blocks tell the files of one GCM key from random data at about $2^{64}$ blocks; here no such count is known. A forged file takes $2^{512}$ tries, where a changed GCM file of $n$ blocks takes about $2^{128}/n$. A file is accepted under one key, short of a collision of SHA-512.
- **The price is review, speed, a second assumption and, from the assumptions, a proof of a lower level of confidentiality.** AES-256-GCM rests on AES-256 alone, it is a standard whose proofs are published, and on the CPU of section 14 it is 84 times as fast on one core. This format rests on HMAC-SHA-512 as a PRF and on AES-128, and its argument is that of this document. Its integrity is proven to about $2^{479}$ for $2^{32}$ files from HMAC-SHA-512 alone, and to about $2^{512}$ with HMAC-SHA-512 as a random function (sections 5.9 and 5.10); its confidentiality to about $2^{253}/\sigma$ evaluations of AES-128 in the ideal-cipher model, $2^{223}$ for 64 GiB, where AES-256-GCM has about $2^{256}$.
- **Many keys.** Section 5.11 proves about $2^{512}/\nu$ for the evaluations of HMAC-SHA-512, $2^{511.4}$ for $2^{64}$ files in all, and the $2^{253}/\sigma$ of AES-128, with no factor of the number of key files, in a model that takes both primitives for ideal ones. The bounds for many keys of AES-256-GCM take AES-256 alone for an ideal cipher; they have a factor of the number of keys, which an attack reaches when the users share a nonce, or they hold up to $2^{126}$ evaluations.

## 11. AES-128 itself

Sections 2 to 10, 13 and 14 treat AES-128 as a random permutation per key. This section says what is known about the real cipher, how each known property meets the scheme, what the scheme actually needs from it, and why it is AES-128 and not AES-256. The results quoted are the standard ones of the open literature and are cited from memory, not checked against the papers; what is said of the key expansion in section 11.5 was checked against the text of the standard.

### 11.1 The cipher and this implementation

AES ([FIPS 197](ANALYSIS-COMMON.md#ref-fips-197), 2001) is the cipher Rijndael of Joan Daemen and Vincent Rijmen with a block of 128 bits, chosen in 2000 in an open competition. AES-128 has a 128-bit key and 10 rounds on a state of 4 by 4 bytes. A round replaces every byte by the S-box (the inverse in the field of 256 elements followed by an affine map), rotates the rows of the state by 0 to 3 places (ShiftRows), multiplies every column by a fixed matrix over that field (MixColumns; left out in the last round) and XORs a round key. The key expansion makes the 11 round keys of 128 bits from the key, each from the one before it through four S-boxes and a round constant ([Daemen and Rijmen](ANALYSIS-COMMON.md#ref-daemen-rijmen-2002)).

[src/aes.cpp](src/aes.cpp) is this cipher and nothing else: no round, table or schedule was changed, so the published analysis applies as it stands. It is the project's own code, bitsliced over the 64 bytes of a block (the technique that [Biham](ANALYSIS-COMMON.md#ref-biham-1997) introduced for DES; [Käsper and Schwabe](ANALYSIS-COMMON.md#ref-kasper-schwabe-2009) describe a bitsliced AES that resists timing attacks), with the S-box and its inverse as boolean circuits of [Boyar and Peralta](ANALYSIS-COMMON.md#ref-boyar-peralta-2010), 113 gates for the S-box, and with the key expansion through the same circuit. Where the CPU has AES instructions and the build has the code for them ([src/aes_x86.cpp](src/aes_x86.cpp), [src/aes_arm.cpp](src/aes_arm.cpp); the CMake option `SILLYDES_HW_AES`), they are used instead, chosen when a key is set. Both circuits are checked on all 256 bytes against the S-box computed from its definition, the cipher against the vectors of [FIPS 197](ANALYSIS-COMMON.md#ref-fips-197) and [SP 800-38A](ANALYSIS-COMMON.md#ref-sp-800-38a), and the portable code against the instructions of the CPU on random keys and blocks (section 14).

### 11.2 What is known about AES-128

| Property or attack | Result |
|---|---|
| Exhaustive key search | $2^{128}$ keys; out of reach |
| Bicliques | the full AES-128 in about $2^{126.1}$ computations with $2^{88}$ chosen texts ([Bogdanov, Khovratovich and Rechberger, 2011](ANALYSIS-COMMON.md#ref-bogdanov-2011)): exhaustive search with a saving of less than a factor of four. AES-256 in $2^{254.4}$ |
| Reduced rounds, one key | 7 of the 10 rounds, in about $2^{99}$ time, data and memory ([Derbez, Fouque and Jean, 2013](ANALYSIS-COMMON.md#ref-derbez-2013)); 9 of the 14 rounds of AES-256 |
| Differential and linear cryptanalysis | The cipher was designed against both (the wide trail strategy): any four rounds have at least 25 active S-boxes, which puts a differential trail over four rounds below $2^{-150}$ and the correlation of a linear trail below $2^{-75}$ ([Daemen and Rijmen](ANALYSIS-COMMON.md#ref-daemen-rijmen-2002)) |
| Integral (Square) attack | 6 rounds in the first analysis by the designers ([Daemen, Knudsen and Rijmen, 1997](ANALYSIS-COMMON.md#ref-daemen-knudsen-rijmen-1997), on the predecessor Square); improved to 7 rounds of AES-128 and to 8 rounds of AES-192 and AES-256 ([Ferguson et al., 2000](ANALYSIS-COMMON.md#ref-ferguson-2000)) |
| Related keys | No attack on the full AES-128. The full AES-192 and AES-256 are attacked with related keys, AES-256 in $2^{99.5}$ time and data ([Biryukov and Khovratovich, 2009](ANALYSIS-COMMON.md#ref-biryukov-khovratovich-2009)); section 11.5 |
| Complementation, weak keys | no complementation property; no weak keys known |
| Group structure | The round functions of Rijndael generate the alternating group ([Wernsdorf, 2002](ANALYSIS-COMMON.md#ref-wernsdorf-2002)): AES is not a group, and two encryptions in a row are in general not one encryption under a third key |
| Block length | 128 bits: in the usual modes collisions between blocks appear after about $2^{64}$ blocks |
| Quantum | [Grover's algorithm](ANALYSIS-COMMON.md#ref-grover-1996) finds an AES-128 key in about $2^{64}$ iterations ([Grassl, Langenberg, Roetteler and Steinwandt, 2016](ANALYSIS-COMMON.md#ref-grassl-2016), count the gates and qubits of the circuit). No quantum attack on the structure of the full AES beyond the generic ones is known to me |
| Software side channels | An implementation with S-box tables leaks the key through the cache ([Osvik, Shamir and Tromer, 2006](ANALYSIS-COMMON.md#ref-osvik-2006)). That is a property of such code, not of the cipher |
| Status | [FIPS 197](ANALYSIS-COMMON.md#ref-fips-197) is in force and AES-128 is an approved algorithm. Key search on AES-128 defines the first of the [NIST post-quantum categories](ANALYSIS-COMMON.md#ref-nist-pqc) |

In a quarter of a century of public analysis no attack on the 10 rounds has been found that gains more than a factor of four on a key search. What AES-128 lacks for a scheme with a 512-bit key is length, of key and of block, not internal strength.

### 11.3 How each property meets this scheme

| AES-128 property | In the bare core | In the deployed scheme |
|---|---|---|
| 128-bit key | A single AES word could be searched in $2^{128}$ if its input and output were visible. They never are: a whitening word stands on each side, so a layer key is guessed together with at least one of them, 256 bits, and through the last layer with four, 640 bits (section 6.2) | no guess can be tested without all of $K$ (section 5.2) |
| 128-bit block | A piece of a word has 32 bits, and 32 bits coincide at a rate of $2^{-32}$; seven layers put what that gives a count over pairs of texts above the $2^{512}$ texts that exist (section 6.2) | hidden by the tweak; equal ciphertext words occur at the random rate and say nothing (section 8) |
| No complementation, no weak keys | nothing to guard against, and the program has no key check for this format (section 5.3) | same |
| Differential and linear properties | not used by any attack found. The model takes a whitened AES word for a random permutation; trails through full AES words are far below what a count could use (section 6.3) | the equal-mask approximations are the only statistic of the core that the scheme exposes, at the level of a random permutation |
| Not a group | seven layers do not collapse into fewer | same |
| Key expansion | no exposure: the seven layer keys are outputs of a PRF, not related to one another | same |
| Last round without MixColumns, columns as pieces | The shuffle moves whole columns of the output state of an AES word. The first round of the next layer spreads every column over all four columns (section 3). The study models AES as a random permutation and does not look at this joint (section 6.2) | not applicable |
| Table lookups in software | none: the implementation is bitsliced or uses the AES instructions of the CPU, and has no key- or data-dependent branch or address (section 8) | same |

### 11.4 What the scheme needs from AES-128

- **Deployed scheme.** Only that the seven layers do not cancel against the tweak: $G(y)\oplus y$ at a secret random $y$ must look random (section 5.2). Every known attack on AES needs input and output of an AES word, or many texts under one key, and the scheme provides neither. AES-128 is not the source of the 512-bit level: a much simpler permutation in place of the seven layers would satisfy this one requirement as well. It would not give what section 5.7 lists besides: a linear map, for one, would let an attacker with known plaintext compute every mask, and would be no defence at all if a mask were repeated.
- **Bare core.** That the 28 whitened AES words behave as random permutations, independent from layer to layer. The real AES-128 is believed to be good enough for that. The counts of section 6.2 are generic: they would be the same for any 128-bit block cipher in the same network.
- **What AES-128 gives.** Speed where the CPU has AES instructions, a 128-bit word, which with the quarter shuffle puts the counts over pieces of a word out of reach, long public study, and a standard that is in force.

### 11.5 Why AES-128 and not AES-256

AES-256 was not chosen for the layers, and the reason is its key expansion. [FIPS 197](ANALYSIS-COMMON.md#ref-fips-197) (section 5.2, Key Expansion) expands a key of $N_k$ words of 32 bits to one round key for every round and one more, and a round of the expansion makes $N_k$ new words from the $N_k$ words before them with one round constant:

| | AES-128 | AES-256 |
|---|---|---|
| Key | 128 bits, $N_k = 4$ | 256 bits, $N_k = 8$ |
| Rounds of the cipher | 10 | 14 |
| Round keys | 11 | 15 |
| Rounds of the key expansion | 10, with the round constants 01 to 36 | 7, with the round constants 01 to 40; the last one is cut short after one round key |
| Round keys made by a round of the expansion | one | two |
| S-box steps in a round of the expansion | one | two, the second without rotation and without a round constant |

In the words of the standard, AES-128 calls a distinct round constant in the generation of each of its 10 round keys, and AES-256 calls the first seven of the same constants. AES-128 expands its key by one round for every round of the cipher, and every round key is a nonlinear function of the one before it. AES-256 has only 7 rounds of expansion for twice the key bits: the first two round keys are the key itself, and after that one round of expansion serves two rounds of the cipher. The key expansion that [tools/guess_cost.cpp](tools/guess_cost.cpp) times has these seven rounds and is checked against OpenSSL **(measured)**.

This is a compromise for the hardware of the late 1990s. Rijndael was designed to be cheap on the processors of its time, 8-bit smart cards with little memory among them, and its key expansion is one that such a card can compute on the fly; the number of rounds was set by the same economy, at six more than the number of words of the key, so that the 256-bit key gets four rounds more than the 128-bit key ([Daemen and Rijmen](ANALYSIS-COMMON.md#ref-daemen-rijmen-2002), cited from memory).

What is known to follow from it:

- The related-key attacks on the full AES-192 and AES-256 work through the slow spread of a difference in this key expansion: AES-256 in $2^{99.5}$ time and data under four related keys ([Biryukov and Khovratovich, 2009](ANALYSIS-COMMON.md#ref-biryukov-khovratovich-2009)), and with related keys up to 10 of the 14 rounds at a cost that can be carried out ([Biryukov, Dunkelman, Keller, Khovratovich and Shamir, 2010](ANALYSIS-COMMON.md#ref-biryukov-2010)). No related-key attack on the full AES-128 is known.
- With one key the analytic attacks reach 7 of the 10 rounds of AES-128 and 9 of the 14 rounds of AES-256 ([Derbez, Fouque and Jean, 2013](ANALYSIS-COMMON.md#ref-derbez-2013)): three rounds are left in the one case and five in the other.
- None of the related-key attacks applies to keys that are independent outputs of a PRF, which the keys of the layers are here, and with such keys AES-256 stands at its $2^{256}$. The choice is one of design, not a finding that AES-256 is broken: a layer cipher whose key expansion keeps pace with its rounds was preferred to one with the longer key.

What AES-256 would have changed in this scheme:

- **The ceiling of the bare core.** $\kappa + n$ would be $256 + 128 = 384$ bits instead of 256 (section 12).
- **The deployed scheme.** Nothing: its key length is that of HMAC-SHA-512, 512 bits, with either layer cipher (section 5.2).
- **The cost.** 14 rounds for a layer instead of 10.

## 12. Randomised cascades: Gaži and Tessaro, and what the theory says here

Key-length extension asks how to build a cipher with a long key from a block cipher with a short one. [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 10, gives the theory of randomised cascades that began with [Gaži and Tessaro](ANALYSIS-COMMON.md#ref-gazi-tessaro-2012): the model, the double XOR-cascade with its proof and the matching attack, and the work that followed. This section has the figures for AES-128, where $\kappa = n = 128$, and says what the theory means for this core.

### 12.1 The figures for AES-128

In bits (the logarithm of the number of AES queries):

| Construction | AES calls | Proven | Best attack |
|---|---|---|---|
| AES-128 | 1 | 128 | 128 |
| 2XOR ([Gaži and Tessaro](ANALYSIS-COMMON.md#ref-gazi-tessaro-2012)) | 2 | 192 | 192 |
| XOR-cascade of length 3 | 3 | 213.3 | 213.3 |
| XOR-cascade of length 4 | 4 | 224 | 224 |
| XOR-cascade of length 7, whole codebook | 7 | 237.7 | 237.7 |
| XOR-cascade of length 7, $2^{64}$ texts | 7 | 246.9 | 246.9 |
| Any construction from AES-128 | any | at most 256 | 256 |

The rows for the XOR-cascades are the formula of [Gaži, Lee, Seurin, Steinberger and Tessaro](ANALYSIS-COMMON.md#ref-gazi-lee-2015), $q_c\,q_e^{\,r} = 2^{r(\kappa+n)}$, with $\kappa = n = 128$; [mix_chain.cpp](tools/mix_chain.cpp) prints them for the lengths 2 to 10 next to the other bounds of the theory. A plain cascade of length 7 without whitening is attacked with $2^{224}$ queries ([Gaži](ANALYSIS-COMMON.md#ref-gazi-2013)). The papers differ in detail (how many whitening keys there are, and whether the calls use related or independent keys), so the rows show the order of magnitude and are not a statement about one exact construction.

### 12.2 The core of format 5.3.0 as a randomised cascade

Follow one 128-bit word through the core and ignore, for a moment, that the shuffle exchanges three quarters of it with other words. It passes seven AES calls with a 128-bit whitening word XORed before each and one after the last:

$$x \;\mapsto\; A_{k_6}\big(\cdots A_{k_1}(A_{k_0}(x\oplus W_0[w])\oplus W_1[w])\cdots\oplus W_6[w]\big)\oplus W_7[w].$$

That is an XOR-cascade of length 7, with the whitening between the calls, where the theory says it must be, and at both ends. In this sense the core is a member of the family that [Gaži and Tessaro](ANALYSIS-COMMON.md#ref-gazi-tessaro-2012) founded. It differs from their construction in four ways:

| | 2XOR and its successors | Core of format 5.3.0 |
|---|---|---|
| Block | $n = 128$ bits, one word | 512 bits: 4 such words, coupled by the shuffle |
| Keys | one cipher key, the others derived from it; one or a few whitening keys | seven AES keys and eight whitening blocks of 512 bits, all derived from the same 512 bits by HMAC |
| Cipher | ideal | AES-128 |
| Use | one key, up to $2^{128}$ texts | in the deployed scheme, one text per instance |

### 12.3 What follows for this scheme

1. **The theory supports the whitening.** The proven level of an XOR-cascade is above that of any plain cascade of the same length, and the whitening has to stand between the calls, which it does.

2. **The theory caps the cascade at 256 bits.** No arrangement of AES-128 calls, of any length and with any amount of whitening key, is secure beyond $2^{256}$ AES evaluations in this model, because that many evaluations tabulate AES-128. The 4096 bits of whitening and the 896 bits of AES keys of the core do not move that ceiling. The $2^{512}$ of this scheme can therefore not be a result of key-length extension of AES-128, and it is not: it is the key length of HMAC-SHA-512 (section 5.2). Anything above 256 bits is a statement about computing time or about another primitive, which these proofs do not cover.

3. **The theory explains why data matters.** With the whole codebook of a word, $2^{128}$ texts, a word-wise cascade of length 7 stands at 237.7 bits. By the [bound](ANALYSIS-COMMON.md#ref-gazi-lee-2015) $q_c\,q_e^{\,7}\ll 2^{1792}$ it stands at 246.9 bits against $2^{64}$ texts and at the ceiling of 256 against a single text. Data and work are traded here at a fixed rate, in a bound that is proven: $2^7$ times fewer texts cost the attacker twice the AES evaluations. The deployed scheme gives one text per instance, the most favourable end of that scale.

4. **The theory does not cover the shuffle, and the shuffle does not lift the core above the ceiling.** The proofs are for one 128-bit word, and the counts of section 6.2 work on the coupling between words, which the model above ignores. 512 bits of block and seven layers bought diffusion and data (section 5.7), not key length. Section 12.4 looks at the ceiling itself and at what the design study found next to it.

5. **Efficiency.** [Gaži and Tessaro](ANALYSIS-COMMON.md#ref-gazi-tessaro-2012) reach 192 bits with two AES calls per word. This core spends seven calls per word for a level that the theory caps at 256 bits. If the aim were an AES-based cipher with a proof and a 128-bit block, 2XOR or an XOR-cascade of length 3 or 4 would give more per call. What the seven layers are for is the wide block: they are what it takes to put the counts over pairs of texts above the texts that exist (section 6.7).

6. **Quantum attackers.** The papers above are classical, except the last, which does not treat cascades with whitening inside. What is known for whitening against quantum attackers is in section 6.5: outer whitening keys are stripped by [Simon's algorithm](ANALYSIS-COMMON.md#ref-simon-1997) when superposition queries are available. For this scheme the quantum figure is again Grover on the HMAC key.

### 12.4 The wide block and the ceiling

The shuffle makes one block of 512 bits out of 4 words. Whether that lifts the core above the $2^{256}$ of the theory is a question with the same three sides as for format 5.2.0: the ceiling itself, other theory, and the attacks found, counted the way the theory counts. The papers named here were checked against their abstracts, and the condition on the linear layer and the bound for DESX against the text of the papers.

**The ceiling.** $2^{256}$ evaluations are all of AES-128: every key on every block. An attacker who has made them can compute any construction from AES-128 by himself for any candidate key, and the model does not charge him for computing. The construction is then fixed by its key alone, and a few texts single that key out. Nothing in this argument depends on the width of the block, on a shuffle or on how words are joined, so no arrangement of AES calls moves the ceiling. It is a limit on what can be proven and not an attack: it needs a table of $2^{256}$ entries and unlimited computing.

**Other theory.**

- *Wide blocks from small boxes.* [Dodis, Katz, Steinberger, Thiruvengadam and Zhang](ANALYSIS-COMMON.md#ref-dodis-2017) and [Cogliati, Dodis, Katz, Lee, Steinberger, Thiruvengadam and Zhang](ANALYSIS-COMMON.md#ref-cogliati-2018) prove networks of public $n$-bit boxes with secret round keys and linear layers between them secure as wide block ciphers, up to $2^{2n/3}$ queries, when the linear layers have no zero entry, that is when every word of a layer reaches every word of the next. The quarter shuffle gives every word a piece of every word, but it is a permutation of pieces and not a linear map of whole words over the field of $2^{128}$ elements, so these theorems do not apply to it as it stands. Their bounds count texts and box evaluations against the size of one box, $2^{128}$ here whatever the width of the block. They say nothing about key length.
- *Domain extension.* [Coron, Dodis, Mandal and Seurin](ANALYSIS-COMMON.md#ref-coron-2010) build a cipher of $2n$ bits from an ideal cipher of $n$ bits with three Feistel rounds. The argument of the ceiling holds for it as for every construction.
- *One whitened call.* [Kilian and Rogaway](ANALYSIS-COMMON.md#ref-kilian-rogaway-1996) give a single call with whitening on both sides an effective key length of $\kappa + n - 1 - \lg m$ bits against an attacker with $m$ texts: data lowers the number of evaluations in proportion. The first layer of the core behaves in this way as long as the attack through it exists at all (below).
- *Bounded memory.* [Tessaro and Thiruvengadam](ANALYSIS-COMMON.md#ref-tessaro-thiruvengadam-2018): the ceiling rests on a table of $2^{256}$ entries, so an attacker with limited memory is the one setting found in which more could be proven at all. Nothing of the kind exists for whitened cascades or for wide blocks.

None of these gives the core more than the cascade theory does.

**The attacks of section 6.2, counted in AES evaluations.** The key recovery through the first layer is the one attack of the study that comes down to the ceiling, and it does so for the cores with few layers:

| Layers | Chosen texts | AES calls |
|---|---|---|
| 3 | $2^{64.2}$ | $2^{257.7}$ |
| 4 | $2^{128.2}$ | $2^{257.6}$ |
| 5 | $2^{254.2}$ | $2^{257.2}$ |
| 6 | $2^{411.5}$ | $2^{411.5}$ |
| **7** | **$2^{599.5}$, more than exist** | **$2^{599.5}$** |

For three to five layers the guess of 256 bits is dropped after a few pairs, and the work is that of trying every guess, about $2^{257}$ AES calls: the ceiling. An attacker whose table of the layer cipher holds one block in $f$ needs $f$ times the texts; in the scaled model with three layers the right guess stands out with the whole table and 1024 texts, with a quarter of it and 4096 texts, and with a sixteenth and 16384 texts (77, 87 and 71 listed pairs against 36, 41 and 40 for the best wrong guess; the control, a sixteenth of the table with 1024 texts, shows 1 against 1) **(counted, model)**. From six layers on the listed pairs do not mark the right guess, every guess has to go through $2^{154.5}$ or more of them, and the attack is far above the ceiling.

**What follows.** The shuffle does not move the bound. No construction from AES-128 passes $2^{256}$ in this model, and no other theory found gives a wide block more. For the core with seven layers the study found no attack that comes down to it: the lowest figure known for the bare core is the ceiling itself, which is a statement about proofs, and below the $2^{512}$ texts that exist the one key recovery found needs a guess of 640 bits. What the shuffle buys is the kind and the amount of data that an attacker needs (section 5.7), and the deployed scheme gives him one text per instance.

In one sentence: the work of [Gaži and Tessaro](ANALYSIS-COMMON.md#ref-gazi-tessaro-2012) shows that the core is the right kind of construction for extending the key of AES-128, and at the same time that no such construction can be the reason for a 512-bit claim. In this scheme that claim rests on HMAC-SHA-512 and on never using a mask twice.

## 13. Recommendations

1. **Get the construction reviewed**, or use a standard cipher, before relying on it. The bounds in sections 5 and 6 come from cost models and heuristic counting, and that applies to the classical and the quantum figures alike. The proofs of sections 5.9 to 5.11 reach the $2^{512}$ of the key search for the integrity, in a model with ideal primitives, and about $2^{253}/\sigma$ evaluations of AES-128 for the confidentiality; nobody else has checked them. The figures for the bare core are the cheapest attacks that one study found in a model that takes AES-128 for a random permutation, and another reader may find cheaper ones. AES-256 gives a reviewed $2^{128}$ post-quantum level, which is already beyond any foreseeable quantum computer (section 10).
2. **Keep the data-at-rest threat model.** The counts on the bare core need chosen plaintexts under one permutation instance (section 6.2), and the tweak denies that; encrypting a file offers no such oracle and no superposition oracle either. The same assumption about superposition queries is made for AES-GCM.
3. **Use a key file or a random phrase from a password manager.** In phrase mode the limit is the phrase entropy, not the cipher, and Grover halves it (section 8). The 20-character minimum assumes random characters; English text needs about 100 characters for the same 128 bits and 170 to 250 for the 256 bits that $2^{128}$ quantum security needs.
4. **Keep the tweak and the random salt and IV mandatory. The stated level depends on them.** The scheme reaches its bound because no permutation instance is ever used twice. The core behind the masks is a second line of defence, not a substitute for them (section 5.7). The sealing routine enforces this (section 6.1) and the unit tests check it. Do not add a variant that fixes the salt or the IV, for deterministic output or for deduplication.
5. **The format is frozen.** The seven layers, the quarter shuffle, the labels and the sizes are what the files in [test/format-5.3.0/](test/format-5.3.0/) pin. A change to any of them is another cipher with a file format, a name and a magic of its own, and with an analysis of its own.
6. **Describe the strength as what it is.** The key length is that of HMAC-SHA-512, and the AES layers add nothing provable to it (sections 5.2 and 12). Statements that seven AES-128 keys or the 512-bit block give 512 bits should be avoided in the documentation. What can be said of the AES core with the quarter shuffle is that it is necessary, that it is a second line of defence on which no attack below the ceiling of the theory was found, and that it hides the HMAC outputs (section 5.7).
7. **Keep the keys separate.** $K$ keys HMAC only, and every other key is an output of HMAC at an input of its own (section 5.2). A later format should not give key bytes to two primitives.
8. **Do not count on more than about $2^{62}$ files under one key file.** The proofs of the confidentiality end near $2^{62.6}$ files, where the key of a first layer is likely to equal one of the other AES-128 keys (section 5.10), and near $2^{64}$ files a repeated 128-bit salt is expected (section 5.2). No realistic use comes near either.

## 14. Experiments run

The figures of the design study (sections 6.2, 6.3, 6.7 and 12.4) come from seven programs in [tools/](tools/). Section 14.1 says how each of them gets its figures. Section 14.2 says which of the figures are derived, which are counted and which rest on an assumption. Section 14.3 has the results, with those of the test suite and the timings.

### 14.1 The design study: how the figures are obtained

**One program for the real cipher.** [aes_structure.cpp](tools/aes_structure.cpp) walks texts through the real layers with the project's `Aes128` and `SillyAesCipher`. It checks what the model below takes for granted: which words and which pieces of two texts differ at the input of every layer, that two texts agree in a ciphertext word exactly when they agree in the four pieces behind it, and that two words of a layer with equal inputs have equal outputs. It checks the structure and no rate. It is built and run, next to the three programs of format 5.2.0, with `cmake -S . -B build -DSILLYDES_ANALYSIS_TOOLS=ON` and `cmake --build build --target check_analysis`.

**The model.** For texts of one instance the core is 28 word permutations joined by the shuffle (section 6.2). The model puts a random permutation in the place of every one of them. It keeps the sizes of AES-128 and nothing else of it.

**The chain.** For two texts, the words in which they differ at the input of a layer are one of 15 sets. In the model the output difference of a word that differs is uniform over the values that are not zero, and independent of the other words. The set at the next layer therefore depends on the set at this layer and on nothing before it: a Markov chain. Its transition probabilities are counts of difference values: the number of differences in exactly the words of one set that the shuffle takes to a difference in exactly the words of another. Such a count follows by inclusion and exclusion from the ranks of 0/1 matrices, and it is a polynomial in the number of values of a piece. [mix_study.h](tools/mix_study.h) computes it in whole numbers of any length, without rounding, so the same code gives the chain for words of 4, 8, 12, 16 and 128 bits. For a pair of texts in the model the chain is exact.

**The scaled models.** A scaled model is the same network with words of 4, 8, 12 or 16 bits where the cipher has 128, pieces of 1, 2, 3 or 4 bits, and a table of a random permutation where the cipher has an AES call. At these sizes whole structures are encrypted and every pair of texts is looked at. The layers are filled in two ways: with a permutation of its own for every layer and word, which is the model of the chain, and with one permutation for a layer and a whitening word for every word, which is what one AES key for a layer gives in the cipher.

The six programs of the study share [mix_study.h](tools/mix_study.h) and run with `cmake --build build --target check_design` (about three and a half minutes):

| Program | What it does | Its checks and controls |
|---|---|---|
| [mix_chain.cpp](tools/mix_chain.cpp) | Computes the chain for words of 128 bits, for the three mixings of section 6.7 and 2 to 10 layers. From it: the pairs at which a count differs from that of a random permutation by one standard deviation (section 6.2) and the texts that give so many pairs; the listed pairs that tell the right guess of the first layer from $2^{256}$ wrong ones, from the tail of the Poisson distribution; the texts for the guess of the last layer; the expected squares of the equal-mask correlations; the bounds of the cascade theory | the transition counts equal a count over all 65536 difference values with words of 4 bits; a random permutation of the block is left unchanged by a step of the chain; the first-layer figures add up to the chain; encryption and decryption need the same data; the figures are the ones written down in the program |
| [mix_model.cpp](tools/mix_model.cpp) | Encrypts whole structures of one word in scaled models with words of 4, 8 and 12 bits, puts every pair of ciphertexts in one of the 67 sets of relations between its four word differences, and compares the shares with those of the chain, in standard errors from 32 batches of keys. Decides between 100 instances of the core and 100 random permutations from the count of one event | with independent permutations every share must be the one of the chain; with one permutation for a layer the pairs needed must be those of the chain to within a quarter of a bit, and to within one bit at 4 bits |
| [mix_keys.cpp](tools/mix_keys.cpp) | Carries out the two key recoveries in scaled models. First layer: a key of 4 bits that selects one of 16 random permutations, and a whitening word; every one of the $2^{16}$ to $2^{20}$ guesses is tried and scored by the listed pairs that share a piece. Last layer: the right guess against 20 wrong ones. Also the trade of texts against a part of the table of the layer cipher (section 12.4) | no wrong guess may score as high as the right one; a sixteenth of the table with the texts of the whole table must show nothing |
| [mix_integral.cpp](tools/mix_integral.cpp) | Runs structures that hold every value of one, two or three words, or of one piece, through scaled models, and records what the values of every word have in common over a structure | a property is reported only when it holds for every key and structure tried, so it is a property of the network and not of the word size |
| [mix_linear.cpp](tools/mix_linear.cpp) | With words of 4 bits the block has 16 bits and the codebook 65536 texts. The program computes the correlations of all 65535 equal-mask approximations of an instance at once, by a Walsh transform, for 240 instances | with independent permutations the mean squares must be those of the chain; with one permutation for a layer the sum over all masks must stay within a tenth of the chain's |
| [mix_shared.cpp](tools/mix_shared.cpp) | Has the exact chain for the XOR word mix with one permutation for a layer, the mixing that was not chosen (section 6.7). It follows difference values and not only which words differ | the scaled models with words of 4 and 8 bits must give its shares |

Every program stops with an error when a figure leaves its range. The figures are the same on every system, because the random numbers do not depend on the library.

### 14.2 What is derived, what is counted and what is assumed

The figures of the study are of three kinds.

**Derived.** The figures for words of 128 bits are values of the chain: $2^{619}$, $2^{599.5}$ and $2^{442.8}$ texts, the factor of $2^{188}$ a layer, the equal-mask squares. They are exact in the model, at every word size. For seven layers no count of pairs is possible at 128 bits: the lowest figure is $2^{442.8}$ texts.

**Counted.** Where a scaled model can count, the count gives the figure of the chain. A count of $T$ pairs cannot show a figure much above $T$, so for the quarter shuffle the counts of pairs reach this far:

| Words | Piece | Layers at which the count gives the figure of the chain |
|---|---|---|
| 4 bits | 1 bit | 3 to 8 |
| 8 bits | 2 bits | 3 to 5 |
| 12 bits | 3 bits | 3 and 4 |

- For seven layers the count exists with words of 4 bits only: $2^{10.1}$ pairs by the chain, $2^{10.1}$ counted with independent permutations and $2^{10.2}$ with one permutation for a layer. A piece is then one bit and is equal for two texts half of the time, where a piece of the cipher has 32 bits.
- The key recovery through the first layer is carried out for 3 and 4 layers with words of 16 bits and for 5 layers with words of 12 bits, and the one through the last layer for 4 layers with words of 16 bits and for 5 layers with words of 12 bits.
- The equal-mask squares are counted for 2 to 8 layers with words of 4 bits.
- The integral properties hold for every key and do not depend on the word size.

**Assumed.** Three things are shown by no program:

- that one AES key for the four words of a layer leaves the figures of the chain as they are at 128 bits and beyond the layers of the table above. In the models it does, to within a quarter of a bit at 8 and 12 bits;
- that AES-128 behind a whitening word behaves as a random permutation. The models hold random permutations and no AES of any size;
- that the rounds of AES and the shuffle of its columns have nothing in common that an attack could use (section 11.3). No program looks at that joint.

The scaled models test the derivation and not the cipher. They show that the chain is computed correctly, that one key for a layer does not change its figures where that can be counted, and that the key recoveries work when the formulas say they do. [aes_structure.cpp](tools/aes_structure.cpp) shows that the real cipher has the structure that the model starts from.

### 14.3 Results

The rows marked *tools* were run with the programs of section 14.1. The row on one key guess comes from [guess_cost.cpp](tools/guess_cost.cpp) (`-DSILLYDES_GUESS_COST=ON`, target `guess_cost`), a benchmark against OpenSSL 3.5.5 that does not run the program. The rows with times are from program 5.4.0, built with GCC 14, on an Intel Core Ultra 7 265 under Linux, which has AES and SHA-512 instructions and 20 cores; on one core the program starts no threads, on all cores threads compute the tweaks ahead. The other rows are from the test suite of 5.3.0, locally and on the GitHub runners.

| Check | Result |
|---|---|
| *Tools.* Real AES and cipher class, 400 random keys, words and pieces: two texts made with the key of layer 0 and one word of $W_0$, whose outputs of layer 0 differ in one piece (section 6.2) | words that differ at the input of the layers 0 to 6: 1, 1, 4, 4, 4, 4, 4, and pieces: 4, 1, 4, 16, 16, 16, 16, in every case; at the input of layer 1 the difference is piece $p$ of word $w\oplus p$ and nothing else; the walk gives the same block as `encrypt_block`, and `decrypt_block` gives the plaintext back |
| *Tools.* The same with 400 pairs whose outputs of layer 0 differ in all four pieces of the word, as a control | 1, 4, 4, 4, 4, 4, 4 words and 4, 4, 16, 16, 16, 16, 16 pieces |
| *Tools.* Real AES and cipher class, 400 random keys and words: two outputs of layer 5 that agree in piece $p$ of word $v\oplus p$ for every $p$ and in nothing else, both walked back to their plaintexts (section 6.2) | the ciphertexts agree in word $v$ and in no other; control, 400 pairs that agree in one whole word only: no ciphertext word agrees; every ciphertext is what `encrypt_block` gives for its plaintext |
| *Tools.* Real AES, 400 random instances: at every layer, two words of one text with equal inputs to the AES of the layer | equal outputs at all seven layers; control, random words: none equal |
| *Tools.* The cipher class with the shuffle or the label of the whitening changed, as a control of the three rows above | the program stops with an error |
| *Tools.* The chain for two texts, words of 128 bits, quarter shuffle, 2 to 10 layers (section 6.2) | the table of section 6.2; the chain equals a count over all difference values with words of 4 bits; encryption and decryption need the same data |
| *Tools.* Scaled models (words of 4, 8 and 12 bits, random permutations), structures of one word, the shares of the 67 sets of relations between the four ciphertext word differences | with a permutation for every layer and word: every share is the one of the chain. With one permutation for a layer, quarter shuffle: the pairs needed are those of the chain to within a quarter of a bit at 8 and 12 bits and to within one bit at 4 bits |
| *Tools.* Same models, one permutation for a layer: a decision between 100 instances of the core with 4 layers and 100 random permutations, from the count of one event, with about 4, 16 and 64 times the pairs of the figure | wrong decisions with words of 8 bits: 27 and 8, 5 and 0, 0 and 0; with words of 12 bits: 22 and 14, 1 and 0, 0 and 0 |
| *Tools.* Integral structures in scaled models (every value of one, two or three words, or of one piece), both ways to fill the layers, quarter shuffle | a property in the ciphertexts of a core of up to 2 layers and at the input of the last layer of up to 3 layers; with 3 layers the right guess of the last layer gives a zero sum in 12 of 12 structures and wrong guesses in 0 of 240 |
| *Tools.* Linear approximations with equal masks on the whole codebook of a model with 4-bit words, 240 instances, quarter shuffle, 2 to 8 layers | the mean squares of the correlations are those of the chain, with independent permutations and with one permutation for a layer; for 7 layers the sum over all masks is 1.0015 by the chain and 1.0017 and 1.0016 counted, where a random permutation has 1 |
| *Tools.* Key recovery through the first layer in scaled models, one permutation for a layer, every guess of a 4-bit key and of the whitening word tried, quarter shuffle with 3, 4 and 5 layers | right guess 44, 61 and 79 listed pairs; best wrong guess 26, 32 and 52; no wrong guess reaches the right one |
| *Tools.* The same for 3 layers with the table of the layer cipher whole, a quarter and a sixteenth, and 1024, 4096 and 16384 texts (section 12.4) | right guess 77, 87 and 71; best wrong guess 36, 41 and 40; control, a sixteenth of the table with 1024 texts: 1 against 1 |
| *Tools.* Key recovery through the last layer in scaled models, quarter shuffle with 4 and 5 layers: pairs with an equal rebuilt word under the right guess and under 20 wrong ones | 4 layers: 1510 against at most 160 (a random permutation: 128); 5 layers: 146249 against at most 131978 (a random permutation: 131040) |
| `cmake --preset ci`, build and `ctest --preset ci` (unit tests and end-to-end tests) | pass |
| The S-box circuit and its inverse against the S-box computed from its definition, all 256 bytes; AES-128 against the vectors of [FIPS 197](ANALYSIS-COMMON.md#ref-fips-197) and [SP 800-38A](ANALYSIS-COMMON.md#ref-sp-800-38a); decryption inverts encryption; the portable code against the AES instructions of the CPU on random keys and blocks | pass ([test/test_primitives.cpp](test/test_primitives.cpp)) |
| The whole test suite with the portable AES code (`-DSILLYDES_HW_AES=OFF`) | pass, locally and in the job `portable-aes` on every push of code to a branch |
| The quarter shuffle against its definition on random bytes; twice is the identity | pass |
| The keys of the format, one core block, the tweak and three blocks in CBC with a fixed key and salt against stored answers | pass; the answers come from an implementation that shares no code with the program (Python's `hmac` and `hashlib` and the AES of the `cryptography` library), which is not in the repository |
| A changed bit of the 64 key bytes or of the salt changes every AES key, the mask key and the MAC key; the seven AES keys differ; the MAC key is not that of format 5.2.0 for the same key file and salt, unit test | pass |
| A changed bit of any AES key or of the mask key changes the ciphertext, unit test | pass |
| One flipped input bit or one changed input word, 64 trials each way through the core | all 4 output words change, 192 to 320 output bits flip, unit test |
| Seven identical AES keys: avalanche holds, output unrelated to input, encrypting twice is not the identity, unit test | pass |
| Equal blocks $A,B,A$; equal core input at block index 0 and 1; two tweak values, for every byte of the index, unit test | unrelated in every case |
| Cipher and CBC round trips, padding around the block size; containers cut short, KDF bytes out of range and KDF bytes that encryption does not write | pass; error 13 |
| Container magic `SD 5 0x30`, size $88 + 64(\lfloor n/64\rfloor+1) + 64$; a 1-byte message | pass; 216 bytes |
| The files of [test/format-5.3.0/](test/format-5.3.0/): binary with the key file, e-mail style with an ASCII phrase, with a phrase outside ASCII, and with a phrase through Argon2id | decrypt; the independent implementation, with the Argon2 of the `openssl kdf` command, opens all four |
| Without a word or a variable the program writes this format, binary and e-mail style; `des` and `SILLYDES_DES=1` write format 5.2.0; both decrypt without a word; `allowweak` without `des` | pass; error 10 |
| Nine identical plaintext blocks; the same data encrypted twice with one key file | nine distinct ciphertext blocks; salt, IV and blocks differ |
| Bit flip, truncation, a file of the other format under the tag of this one, wrong key, wrong phrase | error 13 |
| The residue search after decryption of a file of this format (the phrase, the key text, the key bytes, the plaintext and the keys derived for the container) | nothing found; a copy of the sources with a deliberate heap copy of the cipher and the key material is caught, with the portable code and with the AES instructions |
| The `constant-time` workflow with the key derivation, the cipher, the quarter shuffle and AES-128 of this format (Valgrind with gcc and clang at -O0, -O2 and -O3 on x86-64 and arm64; the timing test) | pass |
| The canonical form of a phrase, which the two formats share: the conformance file of Unicode, Python's `unicodedata`, the plain normaliser of the tests, the longest phrase, time and memory, and the residue search for the forms that the normalisation holds a phrase in | the rows of [ANALYSIS-5.2.0.md](ANALYSIS-5.2.0.md), section 14 |
| The `constant-time` workflow with the canonical form of a phrase and the UTF-8 of a line of a Windows console, the phrase secret (Valgrind with gcc and clang at -O0, -O2 and -O3 on x86-64 and arm64; the timing test on Linux, macOS and Windows; no division instruction in the normaliser) | pass |
| The same build and test suite on Linux (x86-64, arm64; gcc, clang), macOS (the universal binary on arm64 and Intel), Windows (MSVC x64 and arm64, MinGW-w64), s390x under QEMU, and with AddressSanitizer and UndefinedBehaviorSanitizer on Linux and macOS | pass on every push of code to a branch (GitHub runners), after the same builds on the local machine |
| Files of both formats made by each of seven builds and opened by each of the seven; big endian: the unit tests and the files of an s390x build under QEMU, opened on x86-64 and the other way round | all open |
| 1 MiB file, key file | 0.01 s encrypt, 0.01 s decrypt |
| 16 MiB file, key file, with the AES and SHA-512 instructions of the CPU | all cores: 0.11 s encrypt, 0.11 s decrypt (about 150 MB/s); one core: 0.15 s and 0.15 s (about 110 MB/s) |
| 16 MiB file, key file, with the AES instructions and the portable SHA-512 | all cores: 0.14 s encrypt, 0.13 s decrypt; one core: 0.25 s and 0.24 s; the other build opens the file |
| 16 MiB file, key file, with the portable AES code and the SHA-512 instructions | all cores: 0.71 s encrypt, 0.83 s decrypt; one core: 0.74 s and 0.86 s; the other build opens the file |
| One block: the seven layers of the core, and the tweak, with the AES and SHA-512 instructions (a timing loop over `encrypt_block` and `tweak` of the cipher class, which is not in the repository) | 0.25 µs and 0.17 µs; the tweak with the portable SHA-512 0.47 µs |
| 1 MiB file, phrase, Argon2i (the default) against Argon2id | 7.5 s against 1.8 s, 2.0 GiB peak memory for both |
| OpenSSL 3.5.5 on the same CPU (AES-NI) | AES-256-CBC 1.8 GB/s, AES-256-GCM 9.2 GB/s |
| One key guess on one core of the same CPU, [guess_cost.cpp](tools/guess_cost.cpp): an AES-256 trial (key expansion and one block with AES-NI intrinsics, eight keys interleaved, checked against OpenSSL); the tag check of a 216-byte file of this format (HMAC-SHA-512 for the MAC key and for the tag, checked against the program's `Hmac512`) with the SHA-512 instructions of the CPU, and with OpenSSL 3.5.5's SHA-512, which does not use them | 12.5 ns; 0.31 µs; 1.16 µs |

## 15. References

The works that this document cites are listed in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 11, with the sections that cite them.
