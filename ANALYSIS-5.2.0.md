# Mathematical analysis of SillyDES format 5.2.0: the DES core

This analyses format 5.2.0 of SillyDES: the scheme with its core of DES layers and, in section 11, DES itself. The program writes this format when the word `des` asks for it; without it encryption writes format 5.3.0, which has a core of AES-128 layers and which [ANALYSIS.md](ANALYSIS.md) analyses under the same section numbers. What holds for both formats is in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md): the attacker models, the argument for whitening and tweak, key search, HMAC-SHA-512, the mode, the phrase, the theory of randomised cascades and the list of the literature cited. The sections here that it covers give the figures of this format and refer to it. In sections 2 to 10, 13 and 14 DES is treated as a keyed random permutation on 64-bit words; section 11 says what is known about the real cipher and where that assumption is used. Section 12 relates the core to the theory of key-length extension by randomised cascades ([Gaži and Tessaro, 2012](ANALYSIS-COMMON.md#ref-gazi-tessaro-2012), and the work that followed). Everything below refers to the current code in [src/](src/) (the cipher is in [src/sillydes_cipher.cpp](src/sillydes_cipher.cpp)). Items marked **(measured)** were checked against the built binary or a model run (section 14). Classical and quantum attackers are treated side by side: each attack is costed classically first and then in the quantum models of [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 2. An attack is costed in three things, work, data and memory, and only the first of them is a number of operations ([ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 2.1). Claims about key-search cost are heuristic arguments about a custom construction that nobody has reviewed.

## Contents

1. [Summary](#1-summary)
2. [Model](#2-model)
3. [The expansion permutations](#3-the-expansion-permutations)
4. [Diffusion](#4-diffusion)
5. [Key space and generic attacks](#5-key-space-and-generic-attacks)
    - [5.1 Cascade without whitening](#51-cascade-without-whitening)
    - [5.2 Whitening and tweak derived from all key bits](#52-whitening-and-tweak-derived-from-all-key-bits)
    - [5.3 DES-specific properties](#53-des-specific-properties)
    - [5.4 Quantum key search](#54-quantum-key-search)
    - [5.5 What this does not show](#55-what-this-does-not-show)
    - [5.6 Other bounds](#56-other-bounds)
    - [5.7 What the DES core contributes](#57-what-the-des-core-contributes)
    - [5.8 Attacks on HMAC-SHA-512](#58-attacks-on-hmac-sha-512)
6. [Differential, linear, slide and period-finding attacks](#6-differential-linear-slide-and-period-finding-attacks)
    - [6.1 Why the tweak closes the door](#61-why-the-tweak-closes-the-door)
    - [6.2 The core without the tweak: half-word structure](#62-the-core-without-the-tweak-half-word-structure)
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
11. [DES itself](#11-des-itself)
    - [11.1 The cipher and this implementation](#111-the-cipher-and-this-implementation)
    - [11.2 What is known about DES](#112-what-is-known-about-des)
    - [11.3 How each property meets this scheme](#113-how-each-property-meets-this-scheme)
    - [11.4 What the scheme needs from DES](#114-what-the-scheme-needs-from-des)
12. [Randomised cascades: Gaži and Tessaro, and what the theory says here](#12-randomised-cascades-gaži-and-tessaro-and-what-the-theory-says-here)
    - [12.1 The figures for DES](#121-the-figures-for-des)
    - [12.2 The core of SillyDES as a randomised cascade](#122-the-core-of-sillydes-as-a-randomised-cascade)
    - [12.3 What follows for this scheme](#123-what-follows-for-this-scheme)
    - [12.4 The wide block and the ceiling](#124-the-wide-block-and-the-ceiling)
13. [Recommendations](#13-recommendations)
14. [Experiments run](#14-experiments-run)
15. [References](#15-references)

## 1. Summary

| Property | Result |
|---|---|
| Block width | 2048 bits (32 DES words); one plaintext bit reaches every word after 6 layers, one output word depends on every plaintext word after 5 layers, in both directions **(measured)** |
| Layers | 8 DES layers, 256 DES operations per 256-byte block |
| Keys | 8 DES keys (64 bytes); all 512 key bits feed the 2048-bit whitening and the per-block tweak |
| Per-block tweak | XEX: a secret 2048-bit mask, a PRF of key, salt and block index, XORed before and after the cipher. Every block is encrypted by its own permutation instance, used once |
| What the security rests on | HMAC-SHA-512 as a pseudorandom function under the 64 key bytes. Under that assumption a file shows an attacker only $G(y)\oplus y$ at secret random points $y$, one per block, and choosing the plaintext does not change that (section 5.2) |
| Generic key search | about $2^{512}$ classically, $2^{256}$ Grover iterations: the key length of HMAC-SHA-512, which derives whitening, tweak and MAC key from all 512 key bits. A guess is tested on the tag without running the cipher. The DES layers add nothing provable to this figure (sections 5.2, 5.4 and 12) |
| Same cascade without whitening | $2^{224}$ time from the 4\|4 split; about $2^{149}$ with [quantum claw finding](ANALYSIS-COMMON.md#ref-claw-finding) |
| Bare core: one fixed instance that an attacker may query | far below the 512-bit key, and still out of reach in practice. Told from a random permutation with about $2^{45}$ chosen texts and no key guess; key recovery with about $2^{45}$ chosen texts and about $2^{120}$ DES operations for each layer, about $2^{63}$ with a quantum computer and classical data. That is the range of AES-128, not of AES-256, and it is what tabulating DES costs (section 12.4). The cause is the 64-bit word and the half-word swap, not DES (section 6.2) **(structure measured with the real DES, rates in scaled models)**. The same swaps are why an attacker needs that much data: without them the core would be 32 separate 64-bit ciphers, told from a random permutation with two chosen texts (section 5.7) |
| The same attacks on the deployed scheme | need about $2^{45}$ texts under one permutation instance; the tweak and the fresh salt and IV provide one. Slide and Simon-type attacks find no structure (sections 6.4 and 6.5). Linear approximations with equal input and output masks pass through the tweak, with a correlation estimated below $2^{-180}$, which would take $2^{360}$ blocks of one file to see (section 6.3) |
| What an attack costs besides work | **Data and memory** ([ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 2.1). The key search is the one attack that needs neither: one block, the tag and about 1 KB. Every other attack found needs texts of one instance. Only the key holder's machine makes such texts, and the format makes one for an instance. On the bare core the cheapest attack needs $2^{45}$ chosen texts: 8 PiB, all of it kept in memory for the count, and about 20 years of the program on one core of the key holder's machine. A quantum computer lowers the $2^{120}$ of work to about $2^{63}$ and leaves the $2^{45}$ texts as they are (section 6.2) |
| What the DES core contributes | Not the 512-bit level. It is necessary, since without it the tweak cancels; it is a second line of defence at about $2^{120}$ should a mask ever repeat; and it keeps every whitening and tweak value out of sight, so that HMAC-SHA-512 cannot be attacked through known outputs. The masks and the core cover each other's weak side (section 5.7) |
| Chaining | CBC around all layers with a random 256-byte IV, inside the tweak |
| Randomisation | Salt, IV and padding are random and drawn inside the sealing routine only, with error 14 if the generator fails: equal messages give unrelated ciphertexts **(measured)**; two files made with one key file share no whitening and no tweak |
| Integrity | HMAC-SHA-512 (512-bit key, 512-bit tag) over header and ciphertext, verified before decryption; $2^{256}$ Grover iterations for the MAC key or a forgery. The published classical forgery attacks on HMAC need tagged messages of about $2^{256}$ SHA-512 blocks or more under one MAC key, with messages of the attacker's choice among them; the format gives one tag per file, on a message that nobody can choose (section 5.8) |
| Passphrase | Argon2i (2 GiB, 6 passes, 4 lanes), which gives a cache observer nothing, or with `argon2id` Argon2id (2 GiB, 1 pass, 4 lanes, [RFC 9106](ANALYSIS-COMMON.md#ref-rfc-9106) first recommendation); random salt; strength is the phrase entropy, halved by Grover |
| 64-bit word collisions | occur at the random rate (about $2^{30}$ blocks) and carry no information, because the tweak masks every ciphertext word with a block-specific secret (section 8) |
| Speed | 1 MiB in 0.08 s each way; 16 MiB in 1.10 s each way, about 15 MB/s, and in 1.13 s on one core; a phrase adds 7.5 s with Argon2i and 1.8 s with Argon2id **(measured)** |
| DES itself | 56-bit key, 64-bit block. Exhaustive search has been practical since 1998; differential and linear cryptanalysis need $2^{47}$ chosen and $2^{43}$ known texts. None of it applies here, because no input or output of a DES word is ever visible. DES is not the weak point of the scheme and not the source of its key length (section 11) |
| Key-length extension theory | In the ideal-cipher model a cascade of DES with whitening can be proven secure up to at most $2^{120}$ DES evaluations, whatever its length and key size ([Gaži and Tessaro 2012](ANALYSIS-COMMON.md#ref-gazi-tessaro-2012) and later work). The theory supports whitening between the layers and locates the $2^{512}$ figure with HMAC, not with the cascade (section 12). The wide block does not move that ceiling, and the cheapest attack found on the bare core costs about as much (section 12.4) |
| Against AES-256 | about $2^{256}$ quantum for key search and MAC against $2^{128}$ for AES-256, heuristic, unreviewed and owed to HMAC-SHA-512; the block cipher on its own is in the range of AES-128; one key guess takes about 30 times as long as an AES-256 trial (section 5.4); 120 to 620 times slower (section 10) |

The argument has two parts, and it is worth keeping them apart. The key-search bound is a statement about HMAC-SHA-512: whitening, tweak and MAC key are pseudorandom functions of **all** 512 key bits, so nothing an attacker computes can be checked against a part of the key. The resistance to structural attacks is a statement about use: no permutation instance is ever used for more than one block, so the attacks that break the bare core have no data to work on. The first part is a figure of work, which an attacker raises with every machine he adds. The second is a figure of data, which no machine of his raises: a text of an instance is made by the key holder's machine, and it makes one ([ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 2.1). The DES layers with the block expansion sit between the two. They are not the source of the 512-bit level, and on their own they are far below it (section 6.2). They are not decoration either: without them the tweak would cancel, they are a cipher of about $2^{120}$ in their own right, and they keep every HMAC output out of an attacker's sight (section 5.7). Both parts hold for a quantum attacker as well as a classical one.

## 2. Model

Let $D_k$ be DES-ECB applied to each of the 32 eight-byte words of a 256-byte block, and let $P_s$ be the keyless nibble swap on $s$-byte groups (section 3). The eight keys $k_0,\dots,k_7$ and nine whitening blocks $W_0,\dots,W_8$ (each 2048 bits) define the wide block cipher $G$:

$$s_0 = P_{256}(u),\qquad s_{l+1} = P_{g_l}\big(D_{k_l}(s_l \oplus W_l)\big)\ (l<7),\qquad G(u) = D_{k_7}(s_7\oplus W_7)\oplus W_8$$

with $g_l = 16\cdot 2^{\,l \bmod 5}$ bytes, that is 16, 32, 64, 128, 256, 16, 32 for $l=0,\dots,6$. With $K = k_0\|\cdots\|k_7$ (all 64 bytes) and the 16-byte salt from the file header, the whitening and the per-block tweak are

$$W_j = \mathrm{HMAC\text{-}SHA\text{-}512}_{K}\big(\text{"SillyDES 5.2.0 white"}\,\|\,\text{salt}\,\|\,j\,\|\,c\big)_{c=0..3},\qquad
\Delta_i = \mathrm{HMAC\text{-}SHA\text{-}512}_{K}\big(\text{"SillyDES 5.2.0 tweak"}\,\|\,\text{salt}\,\|\,i\,\|\,c\big)_{c=0..3},$$

four 64-byte outputs each, $i$ the 8-byte big-endian block index. The whitening costs 36 [HMAC](ANALYSIS-COMMON.md#ref-rfc-2104) calls once per file; the tweak costs 4 per block, with the HMAC pad states computed once.

The message is encrypted in CBC mode around $G$, and each block is wrapped in its tweak (the XEX construction). For padded plaintext blocks $m_i$:

$$u_i = m_i \oplus c_{i-1},\qquad c_i = G(u_i \oplus \Delta_i)\oplus\Delta_i,\qquad c_{-1} = \mathrm{IV}$$

Decryption is $m_i = G^{-1}(c_i\oplus\Delta_i)\oplus\Delta_i\oplus c_{i-1}$. Writing $G_i(x) = G(x\oplus\Delta_i)\oplus\Delta_i$, the scheme is plain CBC over a family of permutations $G_0, G_1, \dots$ of which each member encrypts exactly one block.

The file is `SD\x05\x20 | log2 m, t, p, v | salt | IV | c_0 ... c_n | tag`: a 280-byte header (format version bytes major and minor·16+patch; $m$ the Argon2 memory in KiB, $t$ the passes, $p$ the lanes, $v$ the variant: 0 Argon2id, 1 Argon2i), the blocks, and $\text{tag}=\mathrm{HMAC\text{-}SHA\text{-}512}(K_{mac},\ \text{everything before it})$, 64 bytes, with $K_{mac}$ a 512-bit key. Salt and IV are drawn from the system random generator inside the sealing routine on every encryption; no interface accepts them from a caller, and the program stops with error 14 if the generator fails or returns an all-zero value.

Key material by mode:

| | Key-file mode | Phrase mode |
|---|---|---|
| $K$ (DES keys) | the 64 bytes of the file | Argon2 output bytes 0..63 |
| $K_{mac}$ | $\mathrm{HMAC\text{-}SHA\text{-}512}_K(\text{"SillyDES 5.2.0 mac"})$ | Argon2 output bytes 64..127 |
| Salt | input to $W_j$ and $\Delta_i$ | input to Argon2, $W_j$ and $\Delta_i$ |
| Varies per file | salt, hence all $W_j$ and $\Delta_i$, and IV | salt, hence $K$, $K_{mac}$, all $W_j$, $\Delta_i$, and IV |

The three HMAC labels share the prefix `SillyDES 5.2.0 ` and differ in the word after it, and the three inputs have different lengths (38, 45 and 18 bytes), so whitening, tweak and MAC key are domain-separated outputs of one PRF under $K$.

```mermaid
flowchart LR
    m["m_i (256 B)"] --> X1(("XOR"))
    C["c_(i-1) or IV"] --> X1
    T["Delta_i"] --> X1
    X1 --> P0["P256"]
    P0 --> L["8 x ( XOR W_l, DES k_l, P )"]
    L --> WF["XOR W_8"]
    WF --> X2(("XOR"))
    T --> X2
    X2 --> CI["c_i"]
    CI -.-> C
```

The attacker models (classical, Q1 and Q2) and the terms **bare core** and **deployed scheme** are those of [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 2.

## 3. The expansion permutations

For a group of $s$ bytes and $i < s/2$, with $j = i + s/2$:

$$\text{new}[i] = (\text{old}[j] \,\&\, \mathtt{0x0F}) \ll 4 \;\big|\; (\text{old}[i] \,\&\, \mathtt{0x0F}),\qquad
\text{new}[j] = (\text{old}[j] \,\&\, \mathtt{0xF0}) \;\big|\; (\text{old}[i] \gg 4)$$

Properties, all checked on random blocks for $s = 16, 32, 64, 128, 256$ **(measured)**:

- **Bit permutation:** $P_s$ is linear over $\mathrm{GF}(2)$ and has no key. An attacker can apply or invert it freely.
- **Involution:** $P_s^2 = \mathrm{id}$.
- **Lane-preserving:** the byte position inside a 64-bit word never changes, because $s/2$ is a multiple of 8.
- **Pairing:** each layer pairs word $b$ with word $b \oplus \text{stride}$, taking half the nibbles from each.
- **Stay set:** in every $P_s$, exactly 32 of the 64 bit positions of a word stay in that word: the low nibbles for a word in the lower half of its group, the high nibbles for a word in the upper half. The other 32 move to the partner word. This half-and-half split is what the cheapest attack found on the bare core uses (section 6.2).

| Position | initial | after $D_0$ | $D_1$ | $D_2$ | $D_3$ | $D_4$ | $D_5$ | $D_6$ |
|---|---|---|---|---|---|---|---|---|
| Permutation | $P_{256}$ | $P_{16}$ | $P_{32}$ | $P_{64}$ | $P_{128}$ | $P_{256}$ | $P_{16}$ | $P_{32}$ |
| Stride (words) | 16 | 1 | 2 | 4 | 8 | 16 | 1 | 2 |

Read forwards, the strides after $D_0$ to $D_4$ are 1, 2, 4, 8, 16: each bit of the five-bit word index once, a butterfly. Read backwards from the ciphertext, the strides are 2, 1, 16, 8, 4: again each bit once. So the network is a butterfly in both directions, and the sixth to eighth layers repeat the pattern.

## 4. Diffusion

Modelling each DES layer as fully mixing its word, the word-level cones over all 2048 start bits are **(measured, model)**:

| After layer | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 |
|---|---|---|---|---|---|---|---|---|
| Words reached by one plaintext bit | 1 | 2 | 4 | 8 | 16 | 32 | 32 | 32 |
| Words reached by one ciphertext bit (inverse layers 8 to 1) | 1 | 2 | 4 | 8 | 16 | 32 | 32 | 32 |
| Plaintext words that one output word of the layer depends on | 2 | 4 | 8 | 16 | 32 | 32 | 32 | 32 |

- The counts are identical for every start bit (min = max).
- The third row starts at 2 because $P_{256}$ precedes the first layer: every input word of $D_0$ already holds nibbles from two plaintext words.
- A single bit reaches the whole block at layer 6, and every output word depends on the whole plaintext at layer 5. Layers 7 and 8 are extra margin, not needed for diffusion. Symmetrically, from the ciphertext side layers 1 and 2 are margin.
- Hence every pair of consecutive layers can be regarded as "spare" from one side or the other, but no layer is spare from both sides.
- **Reach is not mixing.** These counts say which words a bit can influence, not how well. The two halves of a word travel on separate branches for five layers and meet again only at the input of the seventh; until then each branch carries 32 bits of information through every layer. Section 6.2 shows what that costs: the margin of two layers that the table suggests does not exist for an attacker who has many texts of one instance.
- $c_i$ depends on $m_0,\dots,m_i$ and the IV. A change in $m_i$ changes about half of the bits of $c_i$, and since $c_i$ is the next chaining value, every later block changes too.

## 5. Key space and generic attacks

### 5.1 Cascade without whitening

With public permutations between the layers, a meet-in-the-middle split works: guess the keys of the first half from the plaintext side and of the second half from the ciphertext side. For $r$ layers the time is about $2^{56\lceil r/2\rceil}$. For $r=8$ that is $2^{224}$. Deriving the layer keys from a master key does not change this, because the attacker searches the layer keys directly.

A quantum attacker does better still: [claw finding](ANALYSIS-COMMON.md#ref-claw-finding) replaces the classical meet-in-the-middle and costs about the $2/3$ power of it, if a large quantum memory exists, which puts the eight-layer cascade without whitening near $2^{149}$. The same applies to any cascade of standard ciphers, which is why a cascade of AES-256 would not raise its quantum level either (section 10).

The plain cascade and its whitened variants are what the literature on key-length extension treats; section 12 gives the proven bounds and what they mean here.

### 5.2 Whitening and tweak derived from all key bits

The security argument of the scheme is in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 3. Under the assumption that HMAC-SHA-512 is a pseudorandom function, a file shows an attacker only $F(y) = G(y)\oplus y$ at secret uniform points $y$ that are each used once; the complete leak is the set of linear approximations of $G$ with the same mask on both sides; and no guess of fewer than 512 key bits can be tested. For this format:

- **Sizes.** Every $W_j$ and every $\Delta_i$ is a 2048-bit string, an output of HMAC under $K$ itself. A file of $n$ blocks makes $36 + 4n$ queries.
- **The leak.** For the eight DES layers the equal-mask correlations are estimated below $2^{-180}$ (section 6.3).
- **Key search.** Brute force over $K$ costs about $2^{512}$, or Grover over $K$ for a quantum attacker (section 5.4). The figure is the key length of HMAC-SHA-512. It is not a product of eight DES keys: the 448 DES key bits count because they are part of the HMAC key.
- **One key for two primitives.** The same 64 bytes key HMAC and the DES layers. No interaction between SHA-512 and DES is known, and no output of a DES word is ever visible unmasked, but a proof would want separate keys. Format 5.3.0 derives the keys of its layers from $K$ with a label of their own.
- **The core under many texts.** With many texts of one fixed instance the argument does not apply, and the core falls well below $2^{512}$ (section 6.2). The figure rests on the tweak and on the randomisation, not on the core.

For completeness, a bit-count model treats every whitening word as 64 independent unknown bits and asks what a meet-in-the-middle on a single known pair of the core would have to guess at each cut, ignoring the tweak. The cut sits at the output of $D_l$; the forward side needs the cone of one output word, the backward side the cone of the two words of $s_{l+1}$ that feed it (64 bits per whitening word, 56 per key, 64 per ciphertext word because of $W_8$):

| Cut after layer | Forward unknown bits | Backward unknown bits | Cost of the split ($\max$) |
|---|---|---|---|
| 1 | 120 | 10504 | $2^{10504}$ |
| 2 | 304 | 8400 | $2^{8400}$ |
| 3 | 616 | 6296 | $2^{6296}$ |
| 4 | 1184 | 3168 | $2^{3168}$ |
| 5 | 2264 | 1576 | $2^{2264}$ |
| 6 | 4368 | 752 | $2^{4368}$ |
| 7 | 6472 | 312 | $2^{6472}$ |

The numbers above $2^{512}$ are an artefact of treating the whitening as independent: a real attacker would guess $K$ instead. The table's only content is that every cut needs far more than 512 unknown bits on each side, which is the same conclusion as the PRF argument. It concerns one pair only and says nothing about attacks that use many texts of one instance, which need far fewer unknowns (section 6.2). As a check of the method, the same model applied to a hypothetical six-layer cascade without whitening gives $2^{168}$ at the 3|3 cut, matching $2^{56\lceil r/2\rceil}$.

### 5.3 DES-specific properties

- **Key bits.** DES ignores the lowest bit of each key byte, so the DES layers use 448 bits. The whitening reads all 64 bits of each key, so all 512 bits count. A key file that differs in one such bit fails authentication **(measured)**.
- **Complementation.** DES satisfies $D_{\bar k}(\bar x) = \overline{D_k(x)}$, which halves brute force on a plain DES cascade. Here complementing $K$ replaces every $W_l$ by an unrelated PRF output, so the property gives no saving in a search over $K$. An attacker who guesses a layer key together with a whitening word as independent unknowns (section 6.2) does see it: $(k, W)$ and $(\bar k, \bar W)$ give complementary values, so such a guess costs $2^{119}$ and not $2^{120}$.
- **Weak and semi-weak keys.** A weak key makes $D_k$ an involution. Random keys hit one with probability $2^{-52}$ per layer; with chosen key files the program refuses every key with at most four different round keys (the 4 weak, 12 semi-weak and 240 further keys, including the 48 published [possibly weak](ANALYSIS-COMMON.md#ref-few-round-keys) ones) when encrypting, also among the keys of a phrase (error 16; `allowweak` or `SILLYDES_ALLOW_WEAK=1` overrides it, for research only) and accepts them when decrypting. Even then, the whitening between layers means no $D_k \circ D_k$ cancellation can occur.
- **Equivalent keys.** Two keys $K \ne K'$ give the same cipher only if they agree on all 448 DES bits and all nine $W_j$ and every $\Delta_i$ collide, which for a PRF has probability below $2^{-18432}$.

### 5.4 Quantum key search

With no partial-key test (section 5.2), the quantum generic attack is Grover over the whole key:

| | AES-256 | SillyDES 5.2.0, key file | Hypothetical 512-bit cipher |
|---|---|---|---|
| Key bits | 256 | 512 (448 DES bits, 64 bits that only feed whitening and tweak) | 512 |
| Grover iterations | $2^{128}$ | $2^{256}$ | $2^{256}$ |
| Cost per iteration | one AES-256 circuit | the tag check: HMAC-SHA-512 for the MAC key and over the file, 12 SHA-512 compressions for the smallest file. The cipher is not needed; through it the test would cost 256 DES circuits and 40 HMAC-SHA-512 computations | one circuit |

**Time per guess.** A guess costs more here than against AES-256. On the CPU of section 14, one tag check of the smallest file (600 bytes) with the SHA-512 instructions of the CPU takes 0.38 µs, and one AES-256 trial, key expansion and one block with AES-NI, takes 12.5 ns: 30 times, or about $2^{4.9}$ **(measured)**. Without those instructions, with OpenSSL's SHA-512, the tag check takes 1.46 µs, 117 times an AES-256 trial, but an attacker chooses a CPU that has them. The tag covers the whole file, so the check of a longer file takes longer. For a classical search this adds about 5 bits: $2^{512}$ guesses at $2^{4.9}$ AES trials each against $2^{256}$ AES trials. Neither test needs memory to speak of, about 1 KB for SHA-512 and 240 bytes of round keys for AES. In phrase mode the time per guess is set by Argon2 (section 8).

AES-256 key search is [NIST](ANALYSIS-COMMON.md#ref-nist-pqc)'s reference for its highest post-quantum category (category 5). Without the whitening the cascade would be near $2^{149}$ by [claw finding](ANALYSIS-COMMON.md#ref-claw-finding) (section 5.1), which is another reason to keep it.

The MAC key and the tag are 512-bit quantities as well. Where the quantum bound of the whole scheme lies is in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 4: about $2^{256}$ in key-file mode, and in phrase mode the entropy of the phrase, halved by Grover (section 8).

### 5.5 What this does not show

- It is a heuristic about cost, not a proof. Under the PRF assumption the argument of section 5.2 is close to a reduction, but it has not been written out in full or checked by anyone else.
- The key length comes from HMAC-SHA-512, an additional assumption beyond DES, and the DES layers add nothing provable to it. Under the same assumption, HMAC-SHA-512 output XORed onto the data would be as secure and much faster. The difference lies outside that assumption: such a stream would hand every HMAC output to an attacker with known plaintext and would have nothing behind it if a mask were repeated, and this scheme does neither (section 5.7). In key-file mode the MAC key is a PRF output of the same $K$, so cipher and MAC are not independent.
- The core on its own is far below the 512-bit level: about $2^{120}$ by the best attack found, which is an upper bound and not a proof of strength (sections 5.7 and 6.2). Nothing here supports using it without the tweak and the random salt and IV.
- In phrase mode the real limit is the phrase entropy (section 8).
- The construction is custom and unreviewed. A standard cipher such as AES-256 would give a 256-bit bound with reviewed security.

### 5.6 Other bounds

- **Unicity:** one known 256-byte block gives 2048 bits of constraint against 512 key bits, so a single block identifies the key.
- **Known pairs:** in CBC the attacker knows $u_i = m_i\oplus c_{i-1}$, but the input of $G$ is $u_i\oplus\Delta_i$ and its output is $c_i\oplus\Delta_i$, both unknown. Each known plaintext block is therefore a known pair of $G_i$, a permutation instance that encrypts nothing else. There are no known pairs of $G$ itself.

### 5.7 What the DES core contributes

Sections 5.2, 6.2 and 12 say what the eight DES layers with the block expansion are not: they are not the source of the 512-bit level, and used alone they are far below it. That is half of the picture. The core is not decoration either. Three things can be said for it, each with its limit, and one thing cannot.

**1. The core is necessary.** The tweak is XORed in before and after the core. With nothing between, the two XORs cancel and the plaintext comes out (section 9). This shows that the scheme needs a core, and no more: for this purpose alone, any permutation $G$ for which $G(y)\oplus y$ looks random would serve (section 5.2).

**2. The core is a cipher of considerable strength in its own right, and the block expansion is what makes it one.** The best attack that this analysis found on the core without the tweak costs about $2^{120}$ DES operations for each layer and needs $2^{45}$ chosen blocks under one mask, or about $2^{63}$ with a quantum computer and the same data (section 6.2). For comparison:

| Cipher | Best known key recovery | Data |
|---|---|---|
| DES | $2^{56}$ | one known block |
| Triple DES, three keys | $2^{112}$; about $2^{90}$ | a few known blocks; $2^{32}$ known blocks |
| The core without the tweak | $2^{120}$; $2^{63}$ quantum | $2^{45}$ chosen blocks under one mask (8 PiB) |
| AES-128 | $2^{128}$; $2^{64}$ Grover iterations | a few known blocks |
| AES-256 | $2^{256}$; $2^{128}$ Grover iterations | a few known blocks |

What the block expansion and the whitening add to DES to get there:

- a block of 2048 bits, so the limit of $2^{32}$ blocks that a 64-bit block imposes is gone;
- every ciphertext word depends on every plaintext word after five layers (section 4);
- a layer key can only be tested together with whitening words, at least 120 bits at a time, because no input or output of a DES word is visible (section 11.3);
- the attack needs texts chosen in structures. Random texts show nothing: in the scaled model they give 0.999 and 1.000 times the random rate where a structure gives 33.7, and 0.44 pairs that agree in two ciphertext words where a structure gives 5987 (section 14).

**What the swaps themselves are worth is data.** The third item is the work of the whitening; the other three are the work of the swaps. $D_k$ and the XORs act on every 64-bit word by itself (section 2), so without the swaps the core would be 32 separate 64-bit ciphers side by side. For one fixed instance:

| | Without the swaps | With the swaps |
|---|---|---|
| Told from a random permutation of 2048 bits | with two chosen texts: change one plaintext word and only one ciphertext word changes | with about $2^{45}$ chosen texts of one structure (section 6.2) |
| Reading without the key | every known word is a dictionary entry for its place, and an equal ciphertext word shows an equal plaintext word | only a whole equal block shows an equal block; no way to read anything else without the key was found |
| Key recovery | not worked out here | about $2^{45}$ chosen texts (8 PiB) and $2^{120}$ DES operations for each layer; the texts must agree in 1984 bits, and random texts show nothing in the scaled model (section 14) |

- **Data.** The swaps raise the amount and the kind of data that an attacker needs of one instance: from two chosen texts to about $2^{45}$ to tell it from a random permutation, and from single known words to whole blocks to read anything without the key.
- **Data is a cost of its own.** It is not work under another name ([ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 2.1). Work is made by the attacker's machines, as many as he has. A text of one instance is made by the key holder's machine and by no other. Against DES, AES-128 and AES-256 the data column of the first table reads one or a few known blocks: their whole cost is work. Against this core the attack begins with 8 PiB of chosen plaintext that the key holder's machine has to encrypt under one mask, about 20 years of the program on one core (section 6.2).
- **Computing time and memory.** The swaps are not shown to raise either. The attack works on the coupling that the swaps make and costs about $2^{120}$ DES operations, which is the ceiling that the theory sets for every construction from DES, with or without swaps (section 12.4). Its memory is the storage of its own texts.
- **Limits.** The left column follows from the definition and was not measured. The right column gives the cheapest attacks found, not lower bounds. All of it concerns one fixed instance, and the data is a number of blocks that pass through that instance, not the size of a file: in the deployed scheme a file of any size gives each instance one block. There, under the assumption of section 5.2, every word of every block has its own mask and a key guess is tested on the tag (section 5.4), so the swaps add nothing that an attacker has to pay for.

The consequence is a second line of defence. If a mask were ever used twice, through a fault in an implementation or through a repeated salt after about $2^{64}$ files (section 5.2), the data would not lie open: it would be behind this cipher. The limits of the statement:

- $2^{120}$ is the cost of the best attack found here, an upper bound on the strength of the core. It is not a proof that nothing cheaper exists, and nobody else has looked.
- It is a second line at about $2^{120}$, not at $2^{512}$, and it is below AES-128.
- A repeated mask also makes equal inputs give equal outputs, which shows that two blocks are equal even when it shows nothing else.

**3. The core hides the HMAC outputs.** An attacker with known plaintext sees $c_i\oplus x_i = G(y_i)\oplus y_i$ with $y_i = x_i\oplus\Delta_i$. To learn $\Delta_i$ he would have to find $y_i$, which means inverting $y\mapsto G(y)\oplus y$ for a $G$ whose keys and whitening he does not have. The whitening values are inside the core and are not visible either. So no output of HMAC-SHA-512 under $K$ ever reaches the attacker: he sees only what the DES layers make of them. Compare the two simpler constructions:

- HMAC output XORed onto the data: every known plaintext byte gives a byte of HMAC output.
- A linear map in place of the DES layers: $c_i\oplus x_i = (G\oplus\mathrm{id})\,y_i$ can be solved for $y_i$, and then $\Delta_i = y_i\oplus x_i$ is known.

In this scheme an attack on HMAC-SHA-512 that starts from known outputs has nothing to start from; it would first have to get through the DES layers in the setting where they are strongest, one text per instance. The limits of the statement:

- Under the PRF assumption of section 5.2 this adds nothing, because that assumption already allows the attacker to see outputs. It matters only if HMAC-SHA-512 has a weakness that needs known outputs, and none is known (section 5.8). HMAC-SHA-512 is by far the better studied of the two parts.
- It is an observation about what is visible, not a proof.
- The tag is a visible HMAC output, but under the MAC key and not under $K$. In key-file mode the MAC key is itself an HMAC output under $K$ that is used as a key and never shown; in phrase mode it is independent of $K$.

**What cannot be said.** That DES with the block expansion makes the 512-bit key space, or the $2^{512}$ level. The 448 DES key bits are part of the 512, but the size of a key space is not the cost of searching it: no cascade of DES can be shown secure beyond $2^{120}$ DES operations (section 12), the core falls at about that figure, and a guess of the key is tested on the tag without the core (section 5.4).

**Taken together.** The two parts cover each other's weak side. The masks see to it that the core never gets two related blocks, which is where the core is weak. The core sees to it that no mask is ever visible, so that the scheme does not lean on HMAC-SHA-512 in its most exposed form, and it stands behind the masks as a cipher of about $2^{120}$ should one of them ever repeat. The 512-bit key length is carried by HMAC-SHA-512; the DES core with the block expansion turns it into a cipher in which neither a mask nor any input or output of a DES word can be seen.

### 5.8 Attacks on HMAC-SHA-512

What the scheme gives an attacker of HMAC-SHA-512 to work with, the published attacks on it and what each of them needs are in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 5. For this format:

- Under $K$ a file of $n$ blocks makes $36 + 4n$ calls, with inputs of 38 and 45 bytes, and in key-file mode one more for the MAC key, with an input of 18 bytes. None of their outputs is visible: whitening and tweak stay inside the core (section 5.7), and the MAC key is used as a key.
- Under $K_{mac}$ there is one call for a file, on header and ciphertext: 536 bytes or more, which begin with 2176 random bits. Its output is the tag. In key-file mode one MAC key tags all files made with that key file, in phrase mode one file.
- The cheapest published attack on HMAC-SHA-512 that reaches the content of a file is the key search of section 5.4: $2^{512}$ guesses, or $2^{256}$ Grover iterations.

## 6. Differential, linear, slide and period-finding attacks

This section treats the structural attacks: first why the deployed scheme gives them nothing to work with, then how the bare core would fare without that protection, classically and with a quantum computer. The published quantum results used are listed in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 6.

### 6.1 Why the tweak closes the door

Every block is encrypted by its own permutation instance, and an attacker knows neither the input nor the output difference of $G$ for any two blocks, in one file or across files. The one exception is a linear approximation with the same mask on both sides (section 6.3). This rests on a salt and an IV that are fresh for every encryption, which the sealing routine enforces. The argument is in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 6.1.

The remainder of this section asks how the core $G$ would fare **if the tweak and the randomisation were not there**, that is, if the attacker could query one fixed instance of $G$ at will. It shows how much the DES layers would hold on their own, which is far less than the deployed bound.

### 6.2 The core without the tweak: half-word structure

XOR with the chaining value or with $W_l$ does not change differences, so for an attacker who compares texts of one instance the core is a network of 256 secret 64-bit permutations, $x\mapsto D_{k_l}(x\oplus W_l[w])$ for layer $l$ and word $w$, joined by public swaps that move half of each word to a partner word. The cheapest attacks found do not follow a difference through the DES words. They use a property of the network that needs nothing of DES: only that the words have 64 bits and that a swap moves exactly half of them.

**Structure.** $P_{256}$ fills each input word of $D_0$ from 64 plaintext bits (32 from each of two plaintext words). A structure is a set of plaintexts that differ only in the 64 bits of one such word $w$; it has up to $2^{64}$ members, and the other 31 input words of $D_0$ are equal for all of them.

**Two branches.** Split the output word of $D_0$ into $a$, the 32 bits that $P_{16}$ leaves in word $w$, and $b$, the 32 bits it moves to word $w\oplus 1$. The swaps after $D_1$ to $D_4$ have strides 2, 4, 8 and 16, so the words reached from $a$ and the words reached from $b$ keep different lowest index bits and do not meet again before the swap after $D_5$, which has stride 1. Through $D_1$ to $D_5$ every word that varies depends on $a$ alone or on $b$ alone: 1, 2, 4, 8 and 16 words in each branch. At the input of $D_6$ every one of the 32 words holds 32 bits that depend only on $a$ and 32 bits that depend only on $b$ **(measured with the project's DES and cipher class, section 14)**.

**Collision rates.** On the way to $D_6$ each branch passes five times through a 32-bit half. Five random functions on $2^{32}$ points in a row collide with probability about $5\cdot 2^{-32}$, so for two texts of a structure the half of a $D_6$ input word that comes from $a$ agrees with probability about $6\cdot 2^{-32}$ (once for $a = a'$, five times for a later collision), and likewise for $b$. A given word at the input of $D_6$, and so at its output, is equal for two texts of a structure with probability

$$\Pr \approx (6\cdot 2^{-32})^2 = 36\cdot 2^{-64}\qquad\text{against } 2^{-64} \text{ for a random permutation.}$$

A scaled model with 16-bit words gives 34 where this predicts 36 **(measured, model)**.

**The last layer hides a word, not a pair of words.** $P_{32}$ after $D_6$ exchanges halves between the words $p$ and $p\oplus 2$ and between no others, and $D_7$ and $W_8$ work on every word by itself. The two ciphertext words $p$ and $p\oplus 2$ are therefore a one-to-one image of the two words $p$ and $p\oplus 2$ at the input of $D_6$: two texts agree in the one pair exactly when they agree in the other **(measured with the project's DES and cipher class, section 14)**.

Two texts of a structure agree in both of these words at the input of $D_6$ when they agree in one branch altogether and the other branch collides on its way to each of the two words. The first is $a = a'$ or $b = b'$, with probability $2^{-32}$ each. For the second, the paths to the words $p$ and $p\oplus 2$ part at the swap after $D_1$ and pass five 32-bit halves each, which gives $5\cdot 5 - 1 = 24$ ways: both halves of the output of $D_1$ cannot collide, because the two texts differ. So for each of the 16 pairs of words

$$\Pr \approx 2\cdot 2^{-32}\cdot 24\cdot 2^{-64} = 48\cdot 2^{-96}\qquad\text{against } 2^{-128} \text{ for a random permutation.}$$

With $h$ for the number of values of a half word this is $48/h^3$ against $1/h^4$, and the cipher has $h = 2^{32}$, where nothing can be counted. Models with $h = 2^8$, $2^{12}$ and $2^{16}$ count 5987, 1433 and 22 such pairs of texts where the formula gives 6144, 1536 and 24, and where a random permutation gives 0.5, 0.008 and $10^{-5}$; random texts in place of a structure give 0.44 and 0 **(measured, models, section 14)**. The rate follows the formula over a factor of $2^{24}$. Of the pairs of texts found this way, all but a share of about $12/h$ agree in $a$ or in $b$: 95.8% in the first model, 99.8% in the second and all 22 in the third, and all but $2^{-28}$ in the cipher.

**What follows for one fixed instance.**

- **Seven layers are no cipher.** With $D_7$ left out, equal ciphertext words between texts of a structure occur 36 times too often; about $2^{30}$ chosen texts show it.
- **Eight layers are distinguishable without any key guess.** Over the 16 pairs of words, two texts of a structure agree in both ciphertext words of a pair with probability about $768\cdot 2^{-96}\approx 2^{-86}$. About $2^{45}$ chosen texts of one structure give about six such agreements, and a random permutation of 2048 bits gives none ($2^{-35}$ expected). A single ciphertext word says far less: it is equal $1 + 122\cdot 2^{-32}$ times as often as at random (the model gives a factor 1.43 where the same formula predicts 1.48), which would take about $2^{57}$ texts to see.
- **Key recovery through the first layer.** A guess of $k_0$ and $W_0[w]$, 120 bits or $2^{119}$ distinct cases after the complementation property (section 5.3), gives $a$ and $b$ for every text. The pairs of texts that agree in two ciphertext words are found without the key. Under the right guess each of them agrees in $a$ or in $b$; under a wrong guess a pair does so with probability $2^{-31}$. About $2^{45}$ chosen texts give about four such pairs of texts (one pair of texts often agrees in more than one pair of words), which is 124 bits of condition on a guess of 119 bits. A guess is dropped at the first pair that fails, after two DES evaluations, so the work is about $2^{119}\cdot 2 = 2^{120}$ DES operations. In the scaled model, with a 4-bit key and a 16-bit whitening word in the first layer and all $2^{20}$ guesses tried, the right guess passes 179 pairs and the best wrong guess 11 **(measured, model)**. Single equal words show the right guess as well, at far higher cost: pairs with equal $a$ or equal $b$ show an equal ciphertext word 36 times as often as other pairs (the right guess scores about 270000 there in the model and the best of 50 wrong guesses 12100), which takes about $2^{47}$ texts and a list of about $2^{34}$ pairs to go through for every guess. With $k_0$ and the words of $W_0$ known the first layer is removed and the next layer is taken in the same way at about the same cost; the further layers were not worked out in the same detail.
- **With little data.** Guessing $k_7$ and the two words of $W_8$ that cover one output word of $D_6$ (184 bits) and testing for the factor 36 there needs only about $2^{34}$ chosen texts, at about $2^{218}$ work.
- **A difference that stays in one word** costs far more. A difference confined to one word survives a swap with probability $2^{-31}$, because it may stay in its word or move to the partner as a whole (the model gives $2^{-7}$ for 16-bit words). Seven swaps give $2^{-217}$, and with structures of $2^{64}$ texts one right pair costs about $2^{154}$ chosen texts.

**Three costs, side by side.** The table gives the data, the memory and the work of every attack ([ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 2.1).

| Setting | Data | Memory | Work | For comparison |
|---|---|---|---|---|
| Bare core, classical, distinguisher | $2^{45}$ chosen texts of one instance, 8 PiB | the texts | about the same | $2^{1024}$ for a random permutation |
| Bare core, classical, key recovery | $2^{45}$ chosen texts of one instance, 8 PiB | the texts | $2^{120}$ for each layer | $2^{128}$ for AES-128, $2^{256}$ for AES-256 |
| Bare core, quantum computer, classical data (Q1) | $2^{45}$ chosen texts of one instance, as classically | the texts, in a classical memory; four listed pairs in the quantum computation | about $2^{63}$: $2^{60}$ Grover iterations over the first-layer guess, each a test on four of the listed pairs | $2^{64}$ iterations for AES-128, $2^{128}$ for AES-256 |
| Bare core, superposition queries (Q2) | not worked out | not worked out | not above the Q1 figure | |
| Deployed scheme, any model | one text per instance | about 1 KB | $2^{256}$ (Grover on $K$) | |

- **Data model.** The texts are chosen but not adaptive: a structure is fixed in advance. They must all go through one instance of $G$.
- **What the data costs.** The texts are made by the key holder's machine and by nothing else. $2^{45}$ chosen blocks are 8 PiB of plaintext that the attacker chooses and the key holder encrypts under one mask. The program makes $2^{40.7}$ blocks in a year on one core (16 MiB in 1.13 s, section 14), so they are about 20 years of one core of that machine. The attacker's own machines shorten the $2^{120}$ of work and not this.
- **What the memory costs.** The pairs of texts that agree in two ciphertext words are found by sorting the ciphertexts on those words, so all 8 PiB are kept until the count is done.
- **Quantum computer.** A quantum computer lowers the work of a guess and not the number of texts ([ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 2.1). The Q1 row needs the same $2^{45}$ texts. They are collected and sorted classically, and only the four listed pairs go into the quantum computation, so the figure of $2^{63}$ needs no quantum memory.
- **Assumption.** The 256 word permutations are taken to be independent and random. The attack uses no property of DES, and a different 64-bit cipher in its place would change only the size of the guess.
- **Deployed scheme.** A structure needs texts whose inputs to the core agree in 1984 chosen bits. The input of block $i$ is $x_i\oplus\Delta_i$ with a secret uniform $\Delta_i$ that is used once (section 5.2), so two blocks agree there with probability $2^{-1984}$, in one file or across files. The attack has one text per instance and needs $2^{45}$; it does not start. If an implementation ever fixed the salt and the IV (deterministic encryption), the first blocks of all files would be texts of one fixed permutation of $m_0$, and every row of the table above would apply to them.

The bare core is therefore not a 512-bit cipher and not a 256-bit one. With one key and many blocks, the way a block cipher is normally used, it would stand below AES-128 classically and about level with it against a quantum computer. The attack is out of reach all the same: $2^{120}$ DES operations are beyond any computer, and they need $2^{45}$ chosen blocks under one mask, 8 PiB that only the key holder's machine can make. That is what makes the core a second line of defence (section 5.7). These are the cheapest attacks found in this review; it does not claim that there are no cheaper ones.

### 6.3 The core without the tweak: linear approximations

A linear trail needs at least one active DES word in every layer. The best 16-round DES approximation has bias $1.49\cdot 2^{-24}$, about $2^{-23.4}$ ([Matsui 1993](ANALYSIS-COMMON.md#ref-matsui-1993), cited from memory). By the piling-up lemma, eight layers give a bias of at most about $2^{7}\cdot 2^{-8\cdot 23.4} \approx 2^{-180}$, needing roughly $2^{360}$ known texts of the bare $G$, and only if the masks could be chained through the stay sets of the permutations, which Matsui's masks cannot be assumed to do.

- **Quantum.** [Kaplan et al.](ANALYSIS-COMMON.md#ref-kaplan-2016-linear) give a Q2 linear distinguisher with about $\varepsilon^{-1}$ queries for bias $\varepsilon$, against $\varepsilon^{-2}$ classically, by amplitude estimation; again nothing in Q1. With $\varepsilon \le 2^{-180}$ the Q2 distinguisher needs about $2^{180}$ superposition queries, and it presupposes a linear mask that chains through the 32-bit stay sets of seven permutations, which has not been shown to exist for DES's best approximations. The structure of section 6.2 is cheaper by far, so linear cryptanalysis is not the limiting attack on the core in any model.
- **Deployed scheme.** This is the one kind of attack that the tweak does not remove. For an approximation of $G$ with input mask $\alpha$ and output mask $\beta$, the quantity $\alpha\cdot x_i\oplus\beta\cdot c_i$, which the attacker can compute, has the bias of the approximation with the sign $(-1)^{(\alpha\oplus\beta)\cdot\Delta_i}$. For $\alpha\ne\beta$ that sign is a fresh random bit for every block and the bias averages out. For $\alpha = \beta$ the tweak cancels: the bias is the same for every block of a file, with a sign fixed by that file's $W_0$ and $W_8$. These equal-mask approximations are exactly the leak that section 5.2 identifies. The bound above applies to them, with the further condition that the mask is the same on both sides: a bias of at most $2^{-180}$ needs $2^{360}$ blocks of one file, and a file is limited by RAM. The leak exists and is of no practical size.

### 6.4 Slide and related-key attacks

Every slide attack, classical or quantum, needs self-similarity: the cipher must be $F_k^r$ for some keyed round $F_k$ that repeats with the same key, or with keys that differ in a known way (complementation slide, sliding with a twist). The Simon-based slide of [Kaplan et al.](ANALYSIS-COMMON.md#ref-kaplan-2016-period) and all the variants of [Bonnetain et al.](ANALYSIS-COMMON.md#ref-bonnetain-2019-slide) are quantizations of that requirement; cycle finding needs the same thing.

Layer $l$ of $G$ is $x \mapsto P_{g_l}\big(D_{k_l}(x\oplus W_l)\big)$. The stride pattern repeats with period five (layers 0 to 2 use $P_{16}, P_{32}, P_{64}$ and so do layers 5 to 7), which is the only self-similar element. It is broken twice over:

- The layer keys $k_l$ are independent bytes of the key file or of the Argon2id output. For $k_l = k_{l+5}$ the user would have to supply a key file with repeated keys, and even then:
- The whitening blocks $W_l$ are HMAC outputs whose input contains the layer index $j$ ([src/sillydes_cipher.cpp](src/sillydes_cipher.cpp)). $W_l = W_{l+5}$ would need a 2048-bit PRF collision, probability about $2^{-2048}$ per pair of layers. A key file with eight identical DES keys therefore still gives eight distinct layer functions. No related-key or twisted relation between $W_l$ and $W_{l+5}$ exists either, since they are unrelated PRF outputs, which rules out the complementation and twist variants.
- Eight layers are not a multiple of five, so even with identical keys and whitening the cipher would be $R'\circ R$ with $R$ the five-layer period and $R'$ only its first three layers, and a pair slid by one period would not close.
- The complementation slide relies on $D_{\bar k}(\bar x) = \overline{D_k(x)}$. Complementing $K$ replaces every $W_j$ and $\Delta_i$ with an unrelated PRF output (section 5.3), so the property does not survive the whitening.
- The slide-with-FX attacks of [Bonnetain et al.](ANALYSIS-COMMON.md#ref-bonnetain-2019-slide) strip an outer whitening by Simon and slide the inner cipher; the inner cipher here is not self-similar, so there is nothing to slide after stripping.
- Every block has its own tweak on top of all this, so the deployed scheme has even less self-similarity than the bare core.
- Related keys are outside the threat model: keys are random or Argon2id-derived, and whitening and tweak are PRFs of the whole key, so related DES keys give unrelated masks.

Conclusion: there is no slide structure to exploit or to quantize. This holds for the bare core and a fortiori for the deployed scheme. The per-layer index in the whitening label is the element that guarantees it even for degenerate key files.

### 6.5 Simon-type attacks on the whitening and the tweak

The period-finding attacks on XOR masks (Even-Mansour, the FX construction with Grover and Simon, the offline variant, the tweak as XEX, period finding on the mode) and the shape that each of them needs are in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 6.2. For the bare core of this format the inner cipher of the FX attack is $D_{k_7}\circ\cdots\circ(\oplus W_1)\circ P_{16}\circ D_{k_0}$, which contains the seven inner whitening blocks. They are PRF outputs of all 512 bits of $K$, so the search is over $K$: $2^{256}$ Grover iterations, the generic figure. Guessing only the 448 DES bits does not give a periodic function. None of the Simon-type attacks obtains a function with a hidden period that is cheaper to find than $K$. This is an argument about shapes, not a proof of qPRP security of $G$.

### 6.6 The mode under superposition queries

[ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 6.3, sets the scheme against the published results on CBC and XTS under superposition queries. Every query meets a fresh family of permutations, and the IV is random and 2048 bits wide. What the Q2 security of the deployed scheme rests on is that $G_i$ behaves as a strong pseudorandom permutation under a single superposition query. That has not been shown for this core, and section 6.2 shows that under many queries to one instance the core is far below its generic bound, classically already.

### 6.7 Summary and a design remark

| Attack | Bare core, classical | Bare core, quantum | Deployed scheme | Limiting factor |
|---|---|---|---|---|
| Half-word structure (6.2) | distinguisher $2^{45}$ texts; key recovery $2^{45}$ texts, $2^{120}$ work for each layer | $2^{45}$ classical texts, $2^{63}$ work (Q1) | not applicable | needs about $2^{45}$ texts of one instance that agree in 1984 input bits |
| Single-word differential (6.2) | $2^{154}$ texts for one right pair | not worked out; the half-word structure is cheaper | not applicable | same |
| Linear (6.3) | $2^{360}$ texts, if a chaining mask exists | $2^{180}$ Q2 queries, same proviso | equal masks only: $2^{360}$ blocks of one file | bias of eight DES layers |
| Slide, all variants (6.4) | no self-similarity | no self-similarity | not applicable | layer index in the whitening, independent keys |
| Simon on whitening or tweak (6.5) | — | reduces to Grover on $K$, $2^{256}$ | $2^{256}$ | inner whitening between nonlinear layers |
| Mode-level Q2 (6.6) | — | not applicable | one query per instance | fresh salt and IV per encryption |
| Generic key search | $2^{512}$ | $2^{256}$ (Grover) | $2^{256}$ | 512-bit HMAC key |

The half-word structure is the weakest point found, and it has one cause: a swap moves exactly half of a 64-bit word, and the butterfly order of the strides keeps the two halves of a word apart for five layers. Each branch then runs through a chain of 32-bit halves, and 32 bits collide at a rate of $2^{-32}$. The last swap joins the words in pairs, so the last layer does not hide a pair of words. A larger word, or a mixing step that brings the two halves together earlier, would change this; either one is a different cipher with a different file format that needs its own analysis. Format 5.3.0 has both: words of 128 bits, and a mixing step that moves a quarter of a word to each of the other words ([ANALYSIS.md](ANALYSIS.md), section 6.2).

None of this changes the bound of the deployed scheme, which is $2^{512}$ classically and $2^{256}$ against a quantum computer because the tweak and the randomisation deny the attacker a second text of any instance. The nibble swap is therefore kept, and the randomisation is enforced in code (section 6.1) rather than left to convention. The randomisation is what the stated level depends on. Behind it the core is a second line of defence at about $2^{120}$, not at $2^{512}$ (section 5.7).

All figures in this section are heuristic counts and cost models on a custom construction assuming independent layers, not proofs.

## 7. Equal plaintext blocks

Why the chaining XOR stands at the input of the whole core, and why the tweak makes the chaining a second line, is in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 7. With the XOR before only the last layer, a single-DES search would recover the last key in about $2^{55}$ operations.

**Measured.** The unit test in [test/test_primitives.cpp](test/test_primitives.cpp) encrypts blocks $A,B,A$ and asserts that blocks 0 and 2 differ in at least 200 of 256 bytes and share no 8-byte word; feeds the same value to the core at block index 0 and 1 and asserts the outputs are unrelated; asserts that two tweak values are unrelated; asserts that changing the salt or any tested key bit, parity bits included, changes the first ciphertext block; and seals the same plaintext twice and asserts that the two containers share neither salt, IV nor first block.

## 8. Mode properties and key derivation

The properties that the two formats share (determinism, integrity, oracles, denial of service, error propagation, memory hygiene), the derivation of the keys from a phrase and the constant-time verification are in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 8. The rows of this format:

| Property | Result |
|---|---|
| Repeated blocks | Nine identical blocks give nine distinct blocks with no repeated 8-byte word **(measured)**. |
| Padding | 1 to 256 bytes: random fill plus a length byte `cnt ^ lenmask`, where `lenmask` is a key-derived mask. The output is $256(\lfloor n/256\rfloor + 1)$ bytes plus 344 bytes of header and tag; a 1-byte message gives a 600-byte file **(measured)**. |
| Timing of the cipher | DES is bitsliced ([src/des.cpp](src/des.cpp)): the S-boxes are boolean circuits, every array index is a compile-time or loop constant, and no branch depends on key or data. Encryption and decryption time depends only on the file size. |
| Full-block collisions | Would need about $2^{1024}$ blocks, and the tweak masks even that leak. |
| Word collisions | Occur at the random rate and carry no information; see below. |
| Key material from a phrase | Argon2 yields 128 bytes: 64 for the eight DES keys and 64 for the MAC key. |
| Cost | 256 DES operations, 4 HMAC-SHA-512 calls (8 SHA-512 compressions with the pad states precomputed) and 12 XORs of 256 bytes per block. |

**Word collisions.** The last layer is, per word position $w$, a fixed permutation of the state followed by the block's mask: $c_i[w] = D_{k_7}(s_7^{(i)}[w] \oplus W_7[w]) \oplus W_8[w]\oplus\Delta_i[w]$. Two ciphertext words at the same position in blocks $i \ne j$ are equal exactly when

$$D_{k_7}(x_i)\oplus D_{k_7}(x_j) = \Delta_i[w]\oplus\Delta_j[w],$$

and the right-hand side is an unknown PRF output, different for every pair of blocks. The event therefore says nothing about the internal states; in particular it does not say that they are equal. With $n$ blocks there are about $32\,n^2/2^{65}$ such coincidences, the first one expected near $n\approx 2^{30}$ blocks (256 GiB), exactly the rate for a random 2048-bit permutation, and a random permutation is indistinguishable from this on that evidence. Collisions between different positions $w\ne w'$ involve $W_8[w]\oplus W_8[w']$ as well and are equally uninformative. From the plaintext side, the attacker knows $u_i$ but not $u_i\oplus\Delta_i$, so he cannot even tell when two blocks present equal input words to $D_0$.

## 9. The per-block tweak: design rationale

The choices behind the tweak (the same secret mask on both sides, independent masks, the salt in tweak and whitening, domain separation, the chaining kept, the masks derived from the same key as the layers) are in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 9. For this format:

- **The masks.** $\Delta_i$ has 2048 bits and takes four HMAC calls for a block.
- **The labels.** `SillyDES 5.2.0 white`, `SillyDES 5.2.0 tweak` and `SillyDES 5.2.0 mac` differ in their last word, and the three inputs have different lengths (38, 45 and 18 bytes).
- **Cost.** About 4 percent of the running time on one core with SHA-512 instructions, where 16 MiB takes 1.13 s each way, and about 10 percent with the portable SHA-512, where it takes 1.24 s: 256 DES operations and 8 SHA-512 compressions per block **(measured)**. Where the machine has more than one CPU, a thread computes the tweaks ahead: 1.10 s.

## 10. Comparison with AES-256

### 10.1 What is compared

- **"AES-512" does not exist.** AES has a 128-bit block and 128, 192 or 256-bit keys; the original Rijndael design stops at 256 bits for both. The comparison is with AES-256 (as AES-256-GCM, or CBC plus HMAC-SHA256). A hypothetical cipher with a 512-bit key is used where the key size matters (section 5.4).
- Both schemes are purely symmetric, so [Shor's algorithm](ANALYSIS-COMMON.md#ref-shor-1997) applies to neither, and both are limited by the phrase entropy when the key comes from a passphrase (section 8).

### 10.2 Parameters

| | AES-256 | SillyDES 5.2.0 |
|---|---|---|
| Block size | 128 bits | 2048 bits (64-bit DES words inside) |
| Key material | 32 bytes | 64 bytes, plus a 64-byte MAC key derived from it |
| Birthday limit on observed data | $2^{64}$ blocks, in practice kept well below | $2^{1024}$ blocks, and the tweak masks even that leak (section 8) |
| Hash used | SHA-256 in HMAC | HMAC-SHA-512 for the tag, the whitening and the tweak; BLAKE2b only inside Argon2 |
| Side channels | AES-NI is constant-time | bitsliced DES with no key- or data-dependent memory access or branch; a phrase is brought into its canonical form in constant time; Argon2id in phrase mode is data-dependent after its first half pass, Argon2i is not (section 8) |
| Hardware support | AES-NI | the SHA-512 instructions of x86-64 and arm64 for the whitening, the tweaks and the tag; none for DES |
| Review | standardised ([FIPS 197](ANALYSIS-COMMON.md#ref-fips-197)), decades of analysis | custom, unreviewed, estimates only |

### 10.3 Security levels and speed

| Criterion | AES-256-GCM or AES-256-CBC + HMAC-SHA256 | SillyDES 5.2.0, key file |
|---|---|---|
| Classical key search | $2^{256}$ | $2^{512}$, the key length of HMAC-SHA-512 (heuristic, section 5.2) |
| Time for one classical key guess on this CPU | 12.5 ns, key expansion and one block with AES-NI **(measured)** | 0.38 µs with SHA-512 instructions, the tag check of a 600-byte file, 30 times as long (section 5.4) **(measured)** |
| Quantum key search (Q1) | $2^{128}$ iterations | $2^{256}$ for the cipher and for the MAC (heuristic, section 5.4) |
| Overall quantum level | about $2^{128}$ (limited by the 128-bit tag or 256-bit MAC key) | about $2^{256}$ (heuristic) |
| Data and memory of the cheapest attack | a few known blocks; no memory to speak of | one block and the tag; about 1 KB. Every attack other than the key search needs more than one text of an instance, and the format makes one (section 6.1) |
| The block cipher on its own: one key, many blocks, no per-block mask | $2^{256}$ classically, $2^{128}$ quantum, with a few known blocks; no attack on the full cipher in a usable model | $2^{45}$ chosen texts (8 PiB, kept in memory) and $2^{120}$ work classically, $2^{63}$ quantum with the same texts (section 6.2). The scheme never uses the core this way |
| What the level rests on | the block cipher | HMAC-SHA-512 as a PRF, and a mask that is never used twice; behind them the DES core as a second line at about $2^{120}$ (section 5.7) |
| Superposition queries (Q2) | not secure; assumed not to exist | one query per instance; rests on never reusing an instance (section 6.6) |
| Throughput on this CPU | 1.8 GB/s (CBC), 9.2 GB/s (GCM) **(measured)** | about 15 MB/s **(measured)**, roughly 120 to 620 times slower |

AES-256 already reaches the highest [NIST post-quantum category](ANALYSIS-COMMON.md#ref-nist-pqc), $2^{128}$. With the 512-bit key and the HMAC-SHA-512 MAC, this scheme's modelled quantum cost is $2^{256}$ in key-file mode, twice the exponent. AES has no 512-bit key, and a cascade of AES-256 would not supply one, since [quantum claw finding](ANALYSIS-COMMON.md#ref-claw-finding) attacks cascades (section 5.1).

Three things qualify that margin. It is a cost model for a custom, unreviewed construction. It comes from HMAC-SHA-512 and not from DES: the DES core is the weaker block cipher of the two by a wide margin, and the scheme reaches its level only because it never gives the core two texts under one mask. What the core adds is a second line of defence and the hiding of the HMAC outputs (section 5.7). And a $2^{128}$ level is already out of reach for any foreseeable quantum computer, so the extra margin has little practical value, while the scheme is two to three orders of magnitude slower.

## 11. DES itself

Sections 2 to 10, 13 and 14 treat DES as a random permutation per key. This section says what is known about the real cipher, how each known property meets the scheme, and what the scheme actually needs from it. The results quoted are the standard ones of the open literature and are cited from memory, not checked against the papers.

### 11.1 The cipher and this implementation

DES ([FIPS 46](ANALYSIS-COMMON.md#ref-fips-46), 1977, developed at IBM from Lucifer) is a Feistel network of 16 rounds on a 64-bit block with a 56-bit key. A round expands the 32-bit right half to 48 bits, XORs a 48-bit round key, passes the result through eight S-boxes of 6 input and 4 output bits, permutes the 32 output bits and XORs them into the left half. Every round key is a selection of 48 of the 56 key bits: the key schedule only rotates and selects, so it is linear. The initial and final permutations are fixed and have no cryptographic effect. The key is written as 8 bytes of which the lowest bit of each is ignored.

[src/des.cpp](src/des.cpp) is this cipher and nothing else: no round, table or schedule was changed, so the published analysis applies as it stands. It is bitsliced over the 32 words of a block (the technique of [Biham, 1997](ANALYSIS-COMMON.md#ref-biham-1997)), with the S-boxes as generated boolean circuits, and is checked against the [FIPS 46](ANALYSIS-COMMON.md#ref-fips-46) tables for all $8\times 64$ S-box inputs and against four published vectors in both directions (section 14).

### 11.2 What is known about DES

| Property or attack | Result |
|---|---|
| Exhaustive key search | $2^{56}$ keys, $2^{55}$ with the complementation property. Done by a purpose-built machine in 56 hours in 1998 ([EFF "Deep Crack"](ANALYSIS-COMMON.md#ref-eff-1998)) and by that machine together with a network of nearly 100000 computers in [22 hours in 1999](ANALYSIS-COMMON.md#ref-des-1999); on 120 low-cost FPGAs for about 10000 US dollars in 2006 ([COPACOBANA](ANALYSIS-COMMON.md#ref-kumar-2006), about a week on average). Today it is a matter of days on rented hardware |
| Differential cryptanalysis | $2^{47}$ chosen plaintexts for all 16 rounds ([Biham and Shamir, 1992](ANALYSIS-COMMON.md#ref-biham-shamir-1992)). The best characteristics repeat a two-round pattern of probability about $1/234$: $2^{-47.2}$ over 13 rounds, $2^{-55.1}$ over 15. The S-boxes were designed against this attack ([Coppersmith, 1994](ANALYSIS-COMMON.md#ref-coppersmith-1994)) |
| Linear cryptanalysis | $2^{43}$ known plaintexts ([Matsui, 1993](ANALYSIS-COMMON.md#ref-matsui-1993) and [1994](ANALYSIS-COMMON.md#ref-matsui-1994)), the first attack on full DES carried out in practice. Best 16-round approximation: bias $1.49\cdot 2^{-24}$. Later work lowered the computation, not the data. DES was not designed against it |
| Davies' attack | about $2^{50}$ known plaintexts ([Biham and Biryukov, 1997](ANALYSIS-COMMON.md#ref-biham-biryukov-1997)) |
| Complementation | $D_{\bar k}(\bar x) = \overline{D_k(x)}$ for every key and block |
| Weak keys | 4 weak keys ($D_k$ is its own inverse and has $2^{32}$ fixed points), 6 pairs of semi-weak keys ($D_{k_1}$ inverts $D_{k_2}$), 48 [possibly weak](ANALYSIS-COMMON.md#ref-few-round-keys) keys with four different round keys |
| Group structure | DES is not a group ([Campbell and Wiener, 1992](ANALYSIS-COMMON.md#ref-campbell-wiener-1992)): two DES encryptions in a row are in general not one DES encryption under a third key, and the group generated by the DES permutations is far larger than the set of keys |
| Block length | 64 bits: in the usual modes collisions between blocks appear after about $2^{32}$ blocks, 32 GiB (the Sweet32 attack on Triple DES in TLS, [Bhargavan and Leurent, 2016](ANALYSIS-COMMON.md#ref-bhargavan-leurent-2016)) |
| Multiple encryption | Double DES: meet-in-the-middle at about $2^{57}$. Triple DES with three keys: $2^{112}$ by meet-in-the-middle, about $2^{90}$ with $2^{32}$ known texts ([Lucks, 1998](ANALYSIS-COMMON.md#ref-lucks-1998)) |
| Quantum | [Grover's algorithm](ANALYSIS-COMMON.md#ref-grover-1996) finds a DES key in about $2^{28}$ iterations. No quantum attack on the structure of DES beyond the generic ones is known to me |
| Status | [FIPS 46-3](ANALYSIS-COMMON.md#ref-fips-46-3) was withdrawn in 2005. NIST disallows Triple DES for encryption after 2023 ([SP 800-131A revision 2](ANALYSIS-COMMON.md#ref-sp-800-131a)). DES is not an approved algorithm anywhere, so nothing built on it can be |

In almost fifty years no attack on the 16 rounds has been found that is cheaper than a key search in practice: the analytic attacks need $2^{43}$ texts or more under one key. The weaknesses of DES are its key length and its block length, not its internal design.

### 11.3 How each property meets this scheme

| DES property | In the bare core | In the deployed scheme |
|---|---|---|
| 56-bit key | A single DES word could be searched in $2^{56}$ if its input and output were visible. They never are: a whitening word stands on each side, so a layer key is guessed together with at least one of them, 120 bits ($2^{119}$ cases). That is the size of the guess in the attack of section 6.2 | no guess can be tested without all of $K$ (section 5.2) |
| 64-bit block | The cause of the weakness in section 6.2: a half word has 32 bits, and 32 bits collide at a rate of $2^{-32}$ | hidden by the tweak; equal ciphertext words occur at the random rate and say nothing (section 8) |
| Complementation | one bit off every guess of a layer key with its whitening word (section 5.3) | none: complementing $K$ changes every mask |
| Weak and semi-weak keys | The whitening between the layers stops $D_k\circ D_k$ from cancelling, and the layer index in the whitening makes equal keys give different layers (section 6.4). A weak layer is still an involution with many fixed points, which is no feature | refused when encrypting (section 5.3) |
| Differential properties | not used by the cheapest attack. The only assumption is that a whitened DES word sends a difference into a fixed 32-bit set at the random rate; the best DES characteristics, at $2^{-55}$, add nothing to a rate of $2^{-32}$ | not applicable |
| Linear properties | bias $2^{-23.4}$ per layer, at most $2^{-180}$ over eight (section 6.3) | the only statistic of the core that the scheme exposes, and far too small |
| Not a group | eight layers do not collapse into fewer | same |
| Linear key schedule | no exposure: the eight layer keys are independent bytes, not derived from one another | same |
| Table lookups in software | none: the implementation is bitsliced and has no key- or data-dependent branch or address (section 8) | same |

### 11.4 What the scheme needs from DES

- **Deployed scheme.** Only that the eight layers do not cancel against the tweak: $G(y)\oplus y$ at a secret random $y$ must look random (section 5.2). Every known attack on DES needs input and output of a DES word, or many texts under one key, and the scheme provides neither. The 56-bit key of DES is therefore not a weak point of the deployed scheme. For the same reason DES is not the source of the 512-bit level: a much simpler permutation in place of the eight layers would satisfy this one requirement as well. It would not give what section 5.7 lists besides: a linear map, for one, would let an attacker with known plaintext compute every mask, and would be no defence at all if a mask were repeated.
- **Bare core.** That the 256 whitened DES words behave as independent random permutations. The real DES is believed to be good enough for that, and the attack of section 6.2 does not doubt it: the attack is generic and would work with any 64-bit block cipher in the same network, at a cost that grows with the key length of that cipher. A stronger cipher in place of DES would raise the guess from 120 bits; it would not remove the structure, which belongs to the word size and the swap.
- **What DES costs.** Speed (about 15 MB/s, section 10), a 64-bit word that makes the core weak, and a primitive that no standard approves any more. What it gives is long study: unlike the construction around it, DES itself has been examined for half a century.

## 12. Randomised cascades: Gaži and Tessaro, and what the theory says here

Key-length extension asks how to build a cipher with a long key from a block cipher with a short one. [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 10, gives the theory of randomised cascades that began with [Gaži and Tessaro](ANALYSIS-COMMON.md#ref-gazi-tessaro-2012): the model, the double XOR-cascade with its proof and the matching attack, and the work that followed. This section has the figures for DES, where $\kappa = 56$ and $n = 64$, and says what the theory means for this core.

### 12.1 The figures for DES

For DES parameters, in bits (the logarithm of the number of DES queries):

| Construction | DES calls | Proven | Best attack |
|---|---|---|---|
| DES | 1 | 56 | 56 |
| DESX | 1 | 60 | 64 |
| Double encryption | 2 | 56 | 56 |
| Triple encryption | 3 | 78 | 90 |
| 2XOR ([Gaži and Tessaro](ANALYSIS-COMMON.md#ref-gazi-tessaro-2012)) | 2 | 88 | 88 |
| XOR-cascade of length 3 | 3 | 98.7 | 98.7 |
| XOR-cascade of length 4 | 4 | 104 | 104 |
| XOR-cascade of length 8, whole codebook | 8 | 112 | 112 |
| Any construction from DES | any | at most 120 | 120 |

The rows for DESX and for double and triple encryption are from the table and the text of the 2012 paper; the rows for lengths 3, 4 and 8 are the formulas of that section with $\kappa = 56$, $n = 64$. The papers differ in detail (how many whitening keys there are, and whether the calls use related or independent keys), so the rows show the order of magnitude and are not a statement about one exact construction.

### 12.2 The core of SillyDES as a randomised cascade

Follow one 64-bit word through the core and ignore, for a moment, that the swaps exchange half of it with other words. It passes eight DES calls with a 64-bit whitening word XORed before each and one after the last:

$$x \;\mapsto\; D_{k_7}\big(\cdots D_{k_1}(D_{k_0}(x\oplus W_0[w])\oplus W_1[w])\cdots\oplus W_7[w]\big)\oplus W_8[w].$$

That is an XOR-cascade of length 8, with the whitening between the calls, where the theory says it must be, and at both ends as in DESX. In this sense the core is a member of the family that [Gaži and Tessaro](ANALYSIS-COMMON.md#ref-gazi-tessaro-2012) founded. It differs from their construction in four ways:

| | 2XOR and its successors | SillyDES core |
|---|---|---|
| Block | $n = 64$ bits, one word | 2048 bits: 32 such words, coupled by the swaps |
| Keys | one cipher key, the others derived from it; one or a few whitening keys | eight independent DES keys; nine whitening blocks of 2048 bits, all derived from the same 512 bits by HMAC |
| Cipher | ideal | DES, which has the complementation property and weak keys |
| Use | one key, up to $2^{64}$ texts | in the deployed scheme, one text per instance |

### 12.3 What follows for this scheme

1. **The theory supports the whitening.** A plain cascade of eight is attacked by meet-in-the-middle (section 5.1); with whitening between the calls the attack is gone, and the proven level of an XOR-cascade is above that of any plain cascade of the same length. The qualitative claim of section 5.1 has a proof behind it, in the ideal-cipher model.

2. **The theory caps the cascade at 120 bits.** No arrangement of DES calls, of any length and with any amount of whitening key, is secure beyond $2^{120}$ DES evaluations in this model, because that many evaluations tabulate DES. The 18432 bits of whitening and the 448 DES key bits of the core do not move that ceiling. The $2^{512}$ of this scheme can therefore not be a result of key-length extension of DES, and it is not: it is the key length of HMAC-SHA-512 (section 5.2). Anything above 120 bits is a statement about computing time or about another primitive, which these proofs do not cover.

3. **The theory explains why data matters.** With the whole codebook, a word-wise cascade of length 8 stands at 112 bits. By the [bound](ANALYSIS-COMMON.md#ref-gazi-lee-2015) $q_c\,q_e^{\,8}\ll 2^{960}$ it stands at about 114 bits against $2^{45}$ texts and at the ceiling of 120 against a single text. Data and work are traded here at a fixed rate, in a bound that is proven: $2^8$ times fewer texts cost the attacker twice the DES evaluations. The deployed scheme gives one text per instance, the most favourable end of that scale. This agrees with section 6.1: the cascade is not where the deployed scheme is weak. It does not make the cascade stronger than 120 bits.

4. **The theory does not cover the swaps, and the swaps do not lift the core above the ceiling.** The proofs are for one 64-bit word, and the attack of section 6.2 works on the coupling between words, which the model above ignores. That attack costs about $2^{120}$ DES operations with $2^{45}$ chosen texts, which is what it costs to tabulate DES. The cheapest attack found is therefore at the ceiling of the theory, in computing time and in the number of different DES evaluations alike. 2048 bits of block and eight layers bought diffusion (section 4), not key length. What that diffusion is worth is data: without the swaps two chosen texts tell the core from a random permutation and every known word is a dictionary entry, and with them the cheapest attacks found need about $2^{45}$ chosen texts of one structure (section 5.7). The attack is far below the 512-bit key and below AES-128, and it is out of reach in practice by its $2^{120}$ operations (section 6.2). Its data is a number of blocks under one instance, not the size of a file, and a file of the deployed scheme gives each instance one block whatever its size. Section 12.4 looks at the ceiling itself, at other theory, and at how the number of DES evaluations changes with the data.

5. **The efficiency lesson points the other way.** [Gaži and Tessaro](ANALYSIS-COMMON.md#ref-gazi-tessaro-2012) reach 88 bits with two DES calls per word. This core spends eight calls per word for a level that the theory caps at 120 bits and that section 6.2 puts at about 120 bits with $2^{45}$ texts. If the aim were a DES-based cipher with a proof, 2XOR or an XOR-cascade of length 3 or 4 would give more per call; none of them would come near the range of AES-256, and all of them keep the 64-bit block of DES with its limit of $2^{32}$ blocks.

6. **Quantum attackers.** The papers above are classical, except the last, which does not treat cascades with whitening inside. What is known for whitening against quantum attackers is in section 6.5: outer whitening keys are stripped by [Simon's algorithm](ANALYSIS-COMMON.md#ref-simon-1997) when superposition queries are available. For this scheme the quantum figure is again Grover on the HMAC key.

### 12.4 The wide block and the ceiling

The swaps make one block of 2048 bits out of 32 words. Whether that lifts the core above the $2^{120}$ of the theory was looked at from three sides: the ceiling itself, other theory, and the attacks of section 6.2 counted the way the theory counts. The papers named here were checked against their abstracts, and the condition on the linear layer and the bound for DESX against the text of the papers.

**The ceiling.** $2^{120}$ evaluations are all of DES: every key on every block. An attacker who has made them can compute any construction from DES by himself for any candidate key, and the model does not charge him for computing. The construction is then fixed by its key alone, and a few texts single that key out. Nothing in this argument depends on the width of the block, on swaps or on how words are joined, so no arrangement of DES calls moves the ceiling. It is a limit on what can be proven and not an attack: it needs a table of $2^{120}$ entries and unlimited computing.

**Other theory.**

- *Wide blocks from small boxes.* [Dodis, Katz, Steinberger, Thiruvengadam and Zhang](ANALYSIS-COMMON.md#ref-dodis-2017), *Provable Security of Substitution-Permutation Networks* (ePrint 2017/016), prove networks of public $n$-bit boxes with secret round keys and linear layers between them secure as wide block ciphers; [Cogliati, Dodis, Katz, Lee, Steinberger, Thiruvengadam and Zhang](ANALYSIS-COMMON.md#ref-cogliati-2018) (CRYPTO 2018) add tweaks and reach $2^{2n/3}$ queries. Three rounds of boxes are needed, and they are enough when the linear layers have no zero entry, that is when every word of a layer reaches every word of the next. A swap that joins a word with one other word is not such a layer: the core needs five layers for what it does in one (section 4). The bounds of this theory count texts and box evaluations against the size of one box, $2^{64}$ here whatever the width of the block. They say nothing about key length.
- *Domain extension.* [Coron, Dodis, Mandal and Seurin](ANALYSIS-COMMON.md#ref-coron-2010), *A Domain Extender for the Ideal Cipher* (TCC 2010; ePrint 2009/356), build a cipher of $2n$ bits from an ideal cipher of $n$ bits with three Feistel rounds. It is the closest result to a wider block from the same cipher, and the argument of the ceiling holds for it as for every construction.
- *One whitened call.* [Kilian and Rogaway](ANALYSIS-COMMON.md#ref-kilian-rogaway-1996) (1996) give DESX an effective key length of $\kappa + n - 1 - \lg m$ bits against an attacker with $m$ texts: texts times DES evaluations is about $2^{119}$, so data lowers the number of evaluations in proportion. The first layer of the core behaves in this way (below).
- *Bounded memory.* [Tessaro and Thiruvengadam](ANALYSIS-COMMON.md#ref-tessaro-thiruvengadam-2018), *Provable Time-Memory Trade-Offs: Symmetric Cryptography Against Memory-Bounded Adversaries* (TCC 2018). The ceiling rests on a table of $2^{120}$ entries, so an attacker with limited memory is the one setting found in which more could be proven at all. The paper ties the security of double encryption to a problem that it calls list disjointness and obtains a conditional lower bound on time-memory trade-offs for it. Nothing of the kind exists for whitened cascades or for wide blocks.

None of these gives the core more than the cascade theory does.

**The attacks of section 6.2, counted in DES evaluations.** An attacker of this model does not have to tabulate all of DES. Let his table hold one block in $f$ for every key, $2^{120}/f$ entries. A text is then of use under a guess only when every DES word that the guess needs for it lies in the table, which thins the texts out by $f$ for every such word, and more texts make up for it. Three attacks, each the cheapest over a range of data:

| Attack | DES words per text | Chosen texts with the whole table | With a table of $1/f$ |
|---|---|---|---|
| First layer, through pairs of ciphertext words (section 6.2) | 1 | $2^{45}$ | $f$ times as many |
| Last layer, one word of the output of $D_6$ (section 6.2, with little data) | 2 | $2^{34}$ | $f^2$ times as many |
| Last two layers, one word of the output of $D_5$ | 6 | $2^{18}$ | $f^6$ times as many |

The third reaches one layer further in. A word of the output of $D_5$ lies on one branch and is equal for two texts of a structure with probability about $5\cdot 2^{-32}$ (the model gives 1261 times the random rate where $5h = 1280$ is predicted). It is rebuilt from four ciphertext words through $D_7$ and from two words through $D_6$, with a guess of 496 bits. In computing time that is no attack; it counts here because the model charges for DES evaluations only.

In the scaled model the right guess stands out as before when the table shrinks and the texts grow by these factors **(measured, model)**:

| Attack | Table and texts | Right guess | Best wrong guess |
|---|---|---|---|
| First layer, all $2^{20}$ guesses | whole, $2^{12}$; a quarter, $2^{14}$; a sixteenth, $2^{16}$ | 179; 204; 187 | 11; 11; 11 |
| Last layer, 20 wrong guesses | whole, $2^{10}$; a half, $2^{12}$; a quarter, $2^{14}$ | 180; 196; 179 | 17; 14; 12 |
| Last two layers, 20 wrong guesses | whole, $2^{7}$; a half, $2^{13}$ | 149; 188 | 1; 2 |
| Control for each: the smallest table with the texts of the whole one | | 0; 2; 0 | 2; 1; 0 |

So texts times evaluations is about $2^{165}$ for the first attack, texts times the square of the evaluations about $2^{274}$ for the second, and texts times their sixth power about $2^{738}$ for the third. For the single word of the [theory](ANALYSIS-COMMON.md#ref-gazi-lee-2015) $q_c\,q_e^{\,8} = 2^{960}$ is both proven and reached by an attack. In bits of DES evaluations:

| Chosen texts of one structure | One 64-bit word of the cascade | The core, cheapest attack found |
|---|---|---|
| $2^{18}$ | 117.8 | 120 |
| $2^{34}$ | 115.8 | 117.3 |
| $2^{45}$ | 114.4 | 114.5 |
| $2^{47}$ | 114.1 | 113.5 |
| $2^{57}$ | 112.9 | 108 |
| $2^{64}$ | 112 | 101 |

- **With little data the core asks for more DES evaluations than a single word.** One text says nothing about the core: it takes about $2^{18}$ texts of a structure before two of them collide in a half word, where the attack on a single word starts from any text. The right column is the cheapest attack found, not a bound.
- **From about $2^{45}$ texts on it asks for fewer,** down to $2^{101}$ against $2^{112}$ with a whole structure. The swaps make pairs of words visible at the output, and through them the first layer is tested by itself, in the way of the single call of DESX. The proof for one word says nothing about this, because the core is not a cascade on one word.
- **In computing time the first-layer attack at about $2^{120}$ is the cheapest found.** A smaller table lowers the number of evaluations, not the number of guesses that have to be gone through. With a whole structure of $2^{64}$ texts a collision search in place of the walk through all whitening words should lower the time as well, to the order of $2^{110}$; that is an estimate and was not checked in the model.

**What follows.** The swaps do not move the bound. No construction from DES passes $2^{120}$ in this model, no other theory found gives a wide block more, and the cheapest attack found on the core costs about $2^{120}$ in computing time. Counted in DES evaluations the core stands above a single word of the cascade with little data and below it with much. What the swaps buy is the kind and the amount of data that an attacker needs (section 5.7), and the deployed scheme gives him one text per instance.

In one sentence: the work of [Gaži and Tessaro](ANALYSIS-COMMON.md#ref-gazi-tessaro-2012) shows that the core is the right kind of construction for extending the key of DES, and at the same time that no such construction can be the reason for a 512-bit claim. In this scheme that claim rests on HMAC-SHA-512 and on never using a mask twice.

## 13. Recommendations

1. **Get the construction reviewed**, or use a standard cipher, before relying on it. The bounds in sections 5 and 6 come from cost models and heuristic counting, not from proofs, and that applies to the classical and the quantum figures alike. The figures for the bare core are the cheapest attacks that one review found, and another reader may find cheaper ones. AES-256 gives a reviewed $2^{128}$ post-quantum level, which is already beyond any foreseeable quantum computer (section 10).
2. **Keep the data-at-rest threat model.** The structure in the bare core needs chosen plaintexts under one permutation instance (section 6.2), and the tweak denies that; encrypting a file offers no such oracle and no superposition oracle either. The same assumption about superposition queries is made for AES-GCM.
3. **Use a key file or a random phrase from a password manager.** In phrase mode the limit is the phrase entropy, not the cipher, and Grover halves it (section 8). The 20-character minimum assumes random characters; English text needs about 100 characters for the same 128 bits and 170 to 250 for the 256 bits that $2^{128}$ quantum security needs.
4. **Keep the tweak and the random salt and IV mandatory. The stated level depends on them.** The core on its own is below AES-128 (section 6.2); the scheme reaches its bound only because no permutation instance is ever used twice. The core behind the masks is a second line of defence, not a substitute for them (section 5.7). The sealing routine enforces this (section 6.1) and the unit tests check it. Do not add a variant that fixes the salt or the IV, for deterministic output or for deduplication: the first blocks of such files would be open to key recovery with $2^{45}$ chosen texts and $2^{120}$ work, or $2^{63}$ with a quantum computer.
5. **The core of this format stays as it is.** A mixing step without the half-word bottleneck makes a different cipher with a file format of its own, and format 5.3.0 is one ([ANALYSIS.md](ANALYSIS.md)). The deployed bound of this format is $2^{512}$ classically and $2^{256}$ against a quantum computer as it stands (section 6.7), and the program keeps reading and writing it.
6. **Describe the strength as what it is.** The key length is that of HMAC-SHA-512, and the DES layers add nothing provable to it (sections 5.2 and 12). Statements that the eight DES keys or the cascade give 512 bits should be avoided in the documentation. What can be said of the DES core with the block expansion is that it is necessary, that it is a second line of defence at about $2^{120}$, and that it hides the HMAC outputs (section 5.7).
7. **One key for two primitives belongs to this format.** The 64 key bytes are the DES keys and the HMAC key at once (section 5.2). There is no known attack on this arrangement. Separate keys make the argument cleaner, and format 5.3.0 derives the keys of its layers and its mask key from $K$ with labels of their own.
8. **Do not count on more than about $2^{64}$ files under one key file.** Beyond that a repeated 128-bit salt is expected (section 5.2). No realistic use comes near it.

## 14. Experiments run

The rows marked *tools* were run with three programs in [tools/](tools/): [core_structure.cpp](tools/core_structure.cpp) walks two texts through the real layers with the project's `Des` and `SillyDesCipher`, [core_model.cpp](tools/core_model.cpp) is a scaled model of the core with 16-bit words, and [core_scale.cpp](tools/core_scale.cpp) counts the pairs of section 6.2 in the same network with 24-bit and 32-bit words. All three stop with an error when a figure leaves the range that sections 6.2 and 12.4 predict, and all three have a control. They are built and run with `cmake -S . -B build -DSILLYDES_ANALYSIS_TOOLS=ON` and `cmake --build build --target check_analysis`; the figures are the same on every system, because the random numbers do not depend on the library. The row on one key guess comes from [guess_cost.cpp](tools/guess_cost.cpp) (`-DSILLYDES_GUESS_COST=ON`, target `guess_cost`), a benchmark against OpenSSL 3.5.5 that does not run the program. The times of files without a phrase are from program 5.4.0, built with GCC 14, on an Intel Core Ultra 7 265 under Linux, which has SHA-512 instructions and 20 cores. All other rows are from the release run of 5.2.2. The cipher, the key derivation and the file format are the same in program 5.4.0. A phrase went through Argon2id in that run, which 5.4.0 does when the word `argon2id` asks for it.

| Check | Result |
|---|---|
| *Tools.* Real DES and cipher class, 400 random keys, salts, words and halves: two texts of one structure whose outputs of layer 0 agree in one nibble half (section 6.2) | words that differ at the input of layers 0 to 7: 1, 1, 2, 4, 8, 16, 32, 32 in every case; at the input of layer 6 the difference of every word lies in one nibble half; the walk gives the same block as `encrypt_block` |
| *Tools.* The same with 400 pairs that differ in both nibble halves, as a control | 1, 2, 4, 8, 16, 32, 32, 32 words, and both halves of all 32 words at the input of layer 6 |
| *Tools.* Scaled model (32 words of 16 bits, an independent random permutation for every layer and word, the same swaps), all $2^{16}$ texts of one structure, three keys | words that vary after layers 0 to 7: 1, 2, 4, 8, 16, 32, 32, 32; pairs with an equal word after layer 6: 33.7 times the random rate (predicted 36); after layer 7: 1.43 times (predicted 1.48) |
| *Tools.* Same model, $2^{16}$ random texts in place of a structure, as a control | 0.999 and 1.000 times the random rate after layers 6 and 7 |
| *Tools.* Same model, an eighth of the structure ($2^{13}$ texts) | the factor after layer 6 is the same, 33.6 |
| *Tools.* Same model, guess of the first layer's word: pairs with an equal ciphertext word that share a nibble half under the guess | right guess 258000 to 281000; 50 wrong guesses per key, at most 12100 |
| *Tools.* Same model, guess of the last layer's two words: pairs with an equal rebuilt word of layer 6 | right guess 733000 to 1280000; 20 wrong guesses per key, at most 41300 |
| *Tools.* Same model: a difference in one word is in one word again after a swap | 0.00767, that is $2^{-7}$, where the stay set alone gives $2^{-8}$ |
| *Tools.* Real DES and cipher class, 400 random keys, salts and words: two states at the input of layer 6 that agree in the words $p$ and $p\oplus 2$ only, both walked back to their plaintexts (section 6.2) | the ciphertexts agree in the words $p$ and $p\oplus 2$ and in no other; control, 400 pairs that agree in word $p\oplus 2$ only: no ciphertext word agrees; every ciphertext is what `encrypt_block` gives for its plaintext |
| *Tools.* Scaled model, all $2^{16}$ texts of one structure, three keys: pairs of texts that agree in both ciphertext words of a pair $(p, p\oplus 2)$ | 5987 for a pair of words (predicted $48/h^3$ of the pairs of texts: 6144; a random permutation: 0.5); 95.8% of them agree in a nibble half of the output of layer 0; $2^{16}$ random texts as a control: 0.44 |
| *Tools.* Same model: pairs with an equal word after layer 5 | 1261 times the random rate (predicted $5h = 1280$) |
| *Tools.* The same network with 24-bit words ($h = 2^{12}$) and a keyed Feistel permutation for every layer and word, $2^{19}$ texts of one structure, six keys: pairs of texts that agree in both ciphertext words of a pair, over the 16 pairs of words | 1433 for a key (predicted 1536; a random permutation: 0.008); 1430 of them agree in a nibble half of the output of layer 0; $2^{19}$ random texts as a control: none |
| *Tools.* The same with 32-bit words ($h = 2^{16}$), $2^{22}$ texts, three keys | 22 for a key (predicted 24; a random permutation: $10^{-5}$); all of them agree in a nibble half of the output of layer 0. Single keys differ by about a third |
| *Tools.* Scaled model with a 4-bit key and a 16-bit whitening word in the first layer of one word, all $2^{20}$ guesses, each scored by the pairs of texts that agree in two ciphertext words; the table of the layer cipher whole, a quarter and a sixteenth, with $2^{12}$, $2^{14}$ and $2^{16}$ texts (section 12.4) | right guess 179, 204 and 187; best wrong guess 11 each time; control, a sixteenth of the table with $2^{12}$ texts: 0 against 2 |
| *Tools.* Same model, guess of the last layer (two words) with the table whole, a half and a quarter and $2^{10}$, $2^{12}$ and $2^{14}$ texts; guess of the last two layers (four words and two) with the table whole and a half and $2^{7}$ and $2^{13}$ texts | last layer: 180, 196 and 179 against at most 17 for 20 wrong guesses; last two layers: 149 and 188 against at most 2; controls with the smallest table and the fewest texts: 2 against 1, and 0 against 0 |
| `cmake --preset ci`, build and `ctest --preset ci` (unit tests and end-to-end tests) | pass |
| $P_s$ involution and byte-lane preservation, $s = 16 \dots 256$, random blocks | true |
| Stay set size per word per $P_s$, both halves | 32 bits in every case |
| Forward and backward cones, 8 layers, all 2048 start bits | 1, 2, 4, 8, 16, 32, 32, 32 words, identical for every start bit |
| Plaintext words feeding one output word, layers 1 to 8 | 2, 4, 8, 16, 32, 32, 32, 32 |
| Split-cost model, 8 layers with whitening | minimum over cuts $2^{2264}$ |
| Split-cost model, hypothetical 6 layers without whitening | minimum $2^{168}$ at the 3\|3 cut, matching $2^{56\lceil r/2\rceil}$ |
| BLAKE2b ([RFC 7693](ANALYSIS-COMMON.md#ref-rfc-7693) "abc", empty, 20-byte digest, one and three blocks, against Python's hashlib), Argon2 $H'$, SHA-512, HMAC-SHA-512 ([RFC 4231](ANALYSIS-COMMON.md#ref-rfc-4231) cases 2 and 6), Argon2id ([RFC 9106](ANALYSIS-COMMON.md#ref-rfc-9106) section 5.3 and eight vectors of the reference implementation: $p = 1, 2, 4$; $t = 1, 2, 3, 4$; $m$ from 32 KiB to 256 MiB) | pass ([test/test_primitives.cpp](test/test_primitives.cpp)) |
| Argon2i ([RFC 9106](ANALYSIS-COMMON.md#ref-rfc-9106) section 5.2, and the reference implementation computed with argon2-cffi: $p = 1, 2, 4$; $t = 2, 3, 6$; $m$ from 256 KiB to 64 MiB) | pass |
| KDF bytes: the two sets that encryption writes are taken when a file is read, and a container with a table of 1 MiB is error 13 with nothing touched; the bounds of the derivation code, each limit rejected on its own, per variant; phrase-mode seal and unseal with a table of 1 MiB through the switch for tests, both variants; the variant byte flipped is error 13 | pass |
| Argon2i mode end to end: the word and the variable select it, anything but `1` does not, decryption needs neither, a key file refuses the word and ignores the variable, a fixture made with it opens | pass ([test/test_e2e.cpp](test/test_e2e.cpp)) |
| Valgrind: a secret phrase through Argon2i touches no secret-dependent branch or address; the same with Argon2id is reported (checked once by hand) | pass |
| Generated S-box circuits against the [FIPS 46](ANALYSIS-COMMON.md#ref-fips-46) tables, all 8 x 64 inputs; DES against four published vectors, both directions; the bitsliced layer equals 32 single-word calls, inverts itself, and a change in one word stays in that word | pass |
| One core block with a fixed key and salt against a stored answer, and back | pass |
| Wrong phrase, oversized KDF parameters in the header | error 13 |
| Phrase of 19 characters; phrase mode with a 1.5 GB address-space limit (Linux) or job-object limit (Windows) | error 10, no output; error 7, no output |
| Cipher and CBC round trips, padding for 0, 1, 255, 256, 257, 700 bytes | pass |
| Equal blocks $A,B,A$, unit test | blocks 0 and 2 unrelated |
| Every tested key bit (parity bits included) changes the ciphertext, unit test | pass |
| Changing one salt bit changes the ciphertext, unit test | pass |
| Equal core input at block index 0 and 1 gives unrelated output; two tweak values unrelated, unit test | pass |
| One flipped input bit or one changed input word, 64 trials each way through the core | all 32 output words change, 896 to 1152 output bits flip, unit test |
| Eight identical DES keys: avalanche holds, output unrelated to input, encrypting twice is not the identity, unit test | pass |
| Same plaintext sealed twice: salt, IV and first block all differ, both unseal correctly, unit test | pass |
| Container magic `SD 5 0x20`, variant byte 0 or 1, size $280 + 256(\lfloor n/256\rfloor+1) + 64$, unit test | pass |
| Version byte and e-mail tags changed to those of format 5.1.0 | error 13; error 8 |
| Files of format 5.2.0: e-mail style and binary with the key file, e-mail style with an ASCII phrase and with a phrase of Latin, Greek and Japanese text and a character outside the BMP | decrypt |
| Normalisation against the conformance file of [Unicode 18.0.0](ANALYSIS-COMMON.md#ref-unicode) (the CMake target `check_unicode`): 20171 cases, each from all five columns; the 1094910 code points the file does not list | NFKC column reproduced; unchanged |
| Phrase folding on the same file and on every single code point: the five columns of a line fold to one result, no ignorable code point is left, a second pass changes nothing | pass |
| Normalisation and folding of 200000 random strings (combining marks, decomposable, Hangul, ignorable and other characters assigned in Unicode 16.0.0) against Python's `unicodedata` | equal |
| The normaliser of the program, which works in constant time, against the plain one of the tests ([text_reference.cpp](test/text_reference.cpp)) in `check_unicode`: every result of the two rows on the conformance file, the canonical form of two phrases for every line of the file, 20000 random strings of code points and 20000 random lines with wrong bytes, cuts and control characters; the same with 300000 random strings and 300000 random lines | 3762287 results, all equal; 4602287 results, all equal; every phrase that can be used is the same when its canonical form is taken again |
| A phrase of 1000 characters, half of them of four bytes; of 1001 characters; a line of 16000 bytes and one of 16001; what follows a line of 100000 bytes | round trip; error 10 before the key derivation, for encryption and for decryption; accepted and error 10; not taken for the phrase |
| The canonical form of a phrase on an Intel Core Ultra 7 265, Linux: a line of 100 bytes, of 1000 bytes and the longest line, 16000 bytes | 1.8 ms, 15 ms and 0.24 s, the same for ASCII and for characters of three bytes; 172 bytes of memory for every byte of the line |
| The residue search for the forms that the normalisation holds a phrase in (code points in the slots of their bytes, the cells of the two sorts, the cells of the bytes), after encryption, decryption and a failed authentication | nothing found; a copy of the sources that keeps a plain heap copy of each form is caught, with each of the five marks, and with the mark of the non-ASCII phrase in both ways of typing it |
| The committed Unicode tables against the generator's output from the data files of 18.0.0 (checked by SHA-256); SHA-512 of the tables, unit test | identical; pass |
| One key file with LF, CR LF and CR line endings, with a byte order mark and as UTF-16 in both byte orders; e-mail text in the same variants and inside a mail message | same keys; decodes |
| The non-ASCII phrase typed another way (decomposed accents, no-break space, ohm and micro signs, full-width and half-width forms, zero width space, soft hyphen, trailing ideographic space, byte order mark, CR LF) | same keys, file decrypts |
| Phrase in Latin-1, in UTF-16, with a tab, with an arrow-key sequence, of nine characters in 27 bytes, of 1001 characters; under a 1.5 GB address-space limit | error 10, no output, no key derivation |
| Data with CR, LF, 0x1A and NUL bytes, both modes; file names outside ASCII | byte-exact; pass |
| Phrase canonical form, e-mail decoder and key file parser on 420000 random and damaged inputs under ASan and UBSan | no finding; every accepted phrase is stable under a second pass |
| The same build and test suite on Linux (x86-64, arm64; gcc, clang), macOS (the universal binary on arm64 and Intel), Windows (MSVC x64 and arm64, MinGW-w64), s390x under QEMU, and with AddressSanitizer and UndefinedBehaviorSanitizer on Linux and macOS | pass on every push of code to a branch (GitHub runners), after the same builds on the local machine |
| Files made by each of seven builds (key file, ASCII phrase, non-ASCII phrase, binary and armored; on Windows also through PowerShell 5.1, PowerShell 7 and cmd.exe), opened by each of the seven | all 49 combinations open |
| Big endian: the unit tests and the files of an s390x build under QEMU, opened on x86-64 and the other way round | pass |
| A phrase typed into a terminal (pseudo-terminal, ConPTY): no echo, same keys as the piped phrase, retries after a phrase that is too short, too long or repeated wrongly, end of input | pass on Linux, macOS and Windows |
| Hardening read back from the binary and the process (ELF, PE and Mach-O flags, the signature of the macOS build; the Windows access list and policies) | pass |
| The time of the phrase derivation (2 GiB, t = 1, p = 4), one encryption of 70 KB | 2.1 s Linux arm64, 2.4 s Linux x86-64 and macOS arm64, 3.0 s MinGW, 3.2 s MSVC, 4.8 s Windows arm64, 6.2 s macOS Intel (runner virtual machines) |
| Salt bytes of two encryptions of one file | differ |
| Round trips through the program, sizes 0, 1, 255, 256, 257, 1000, 5000, both modes | pass |
| Key file differing in one parity bit | error 13 |
| Key file with six keys | error 5 |
| Same data encrypted twice with one key file | every byte of ciphertext differs |
| Bit flip, truncation, version byte changed to 0, wrong key | error 13 |
| Container size for a 1-byte message | 600 bytes = 280 header + 256 block + 64 tag |
| 1 MiB file, key file | 0.08 s encrypt, 0.08 s decrypt |
| 1 MiB file, phrase | 1.86 s encrypt, 2.05 GiB peak memory (1.8 s of it Argon2id) |
| Small file, phrase, Argon2id against Argon2i (6 passes), Intel Core Ultra 7 265, Linux | 1.75 s against 7.50 s, 2.0 GiB peak memory for both |
| 16 MiB file | all cores: 1.10 s encrypt, 1.10 s decrypt (about 15 MB/s); one core: 1.13 s and 1.13 s, and 1.24 s and 1.25 s with the portable SHA-512; 2.01 s with the table-based DES of 5.02 |
| OpenSSL 3.5.5 on the same CPU (AES-NI) | AES-256-CBC 1.8 GB/s, AES-256-GCM 9.2 GB/s |
| One key guess on one core of the same CPU, [guess_cost.cpp](tools/guess_cost.cpp): an AES-256 trial (key expansion and one block with AES-NI intrinsics, eight keys interleaved, checked against OpenSSL); the tag check of a 600-byte file (HMAC-SHA-512 for the MAC key and for the tag, checked against the program's `Hmac512`) with the SHA-512 instructions of the CPU, and with OpenSSL 3.5.5's SHA-512, which does not use them | 12.5 ns; 0.38 µs; 1.46 µs |

## 15. References

The works that this document cites are listed in [ANALYSIS-COMMON.md](ANALYSIS-COMMON.md), section 11, with the sections that cite them.
