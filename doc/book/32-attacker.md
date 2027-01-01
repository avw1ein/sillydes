# The scheme, the attacker and the cost of an attack {#ch:attacker}

@Ch:threat-model said what SillyDES is meant to protect. The analysis behind that statement starts here and takes up the rest of this part. This chapter lays the ground for it: it gives the scheme and its two formats in formulas (@sec:ac-1), sets out the attacker models (@sec:ac-2), and says what an attack costs in work, in data and in memory (@sec:ac-2-1), which are the three costs that the introduction announced (@sec:intro-costs).

SillyDES reads and writes two file formats. Format 5.3.0 has a core of AES-128 layers and is what encryption writes unless format 5.2.0, with a core of DES layers, is asked for. The two formats share the scheme around the core: CBC with a per-block XEX tweak, a random salt and IV, whitening, tweak and tag from HMAC-SHA-512, and Argon2 for a phrase. This chapter and @ch:argument hold the part of the analysis that does not depend on the core. @Ch:aes-core analyses format 5.3.0 and the AES core, @ch:des-core format 5.2.0 and the DES core. Those two chapters have the same sections in the same order, so a pair of references such as "[@sec:a53-6-2; @sec:a52-6-2]" names the same subject in both. @Sec:ac-11 lists the literature that the analysis cites.

Everything refers to the current code in `src/`. Items marked **(measured)** were checked against the built binary ([@sec:a53-14; @sec:a52-14]). Classical and quantum attackers are treated side by side: each attack is costed classically first and then in the quantum models of @sec:ac-2. An attack is costed in three things, work, data and memory, and only the first of them is a number of operations (@sec:ac-2-1). Claims about key-search cost are heuristic arguments about a custom construction that nobody has reviewed.

## The scheme and its two formats {#sec:ac-1}

@Sec:rd-4 describes the scheme in words, and [@ch:pictures-530; @ch:pictures-520] show it in pictures. This section gives it in the notation that the analysis uses.

The core $G$ of a format is a keyed permutation of one block: layers of a block cipher that works on the words of the block, a whitening block XORed before every layer and after the last, and a keyless mixing step between the layers. $K$ is the 64 bytes of the key file or, with a phrase, 64 bytes of the output of Argon2.

The message is encrypted in CBC mode around $G$, and each block is wrapped in its tweak (the XEX construction). For padded plaintext blocks $m_i$:

$$u_i = m_i \oplus c_{i-1},\qquad c_i = G(u_i \oplus \Delta_i)\oplus\Delta_i,\qquad c_{-1} = \mathrm{IV}$$

Decryption is $m_i = G^{-1}(c_i\oplus\Delta_i)\oplus\Delta_i\oplus c_{i-1}$. Writing $G_i(x) = G(x\oplus\Delta_i)\oplus\Delta_i$, the scheme is plain CBC over a family of permutations $G_0, G_1, \dots$ of which each member encrypts exactly one block.

::: whole

| | Format 5.2.0 | Format 5.3.0 |
|---|---|---|
| Core $G$ | 8 DES layers on 32 words of 64 bits, joined by nibble swaps | 7 AES-128 layers on 4 words of 128 bits, joined by the quarter shuffle |
| Block, and IV | 256 bytes (2048 bits) | 64 bytes (512 bits) |
| Magic | `SD 05 20` | `SD 05 30` |
| Header | 280 bytes | 88 bytes |
| Padding | 1 to 256 bytes | 1 to 64 bytes |
| Tag | 64 bytes | 64 bytes |
| Layer keys | the 64 bytes of $K$ as eight DES keys | $k_l$, the first 16 bytes of $\mathrm{HMAC}_K(\text{"SillyDES 5.3.0 aes"}\,\Vert\,\text{salt}\,\Vert\,l)$ |
| Key of whitening and tweak | $K$ | the mask key $\mathrm{HMAC}_K(\text{"SillyDES 5.3.0 mask"}\,\Vert\,\text{salt})$ |
| Whitening blocks | $W_0,\dots,W_8$; 36 HMAC calls for a file | $W_0,\dots,W_7$; 8 HMAC calls for a file |
| Tweak $\Delta_i$ | 4 HMAC calls for a block | 1 HMAC call for a block |
| MAC key | key file: $\mathrm{HMAC}_K(\text{"SillyDES 5.2.0 mac"})$; phrase: 64 further bytes of the output of Argon2 | $\mathrm{HMAC}_K(\text{"SillyDES 5.3.0 mac"}\,\Vert\,\text{salt})$ |
| Analysis | @ch:des-core | @ch:aes-core |

:::

HMAC is HMAC-SHA-512 ([RFC 2104](#ref-rfc-2104)) throughout. [@Sec:a53-2; @sec:a52-2] have the core and the derivations in full.

A file is `magic | log2 m, t, p, v | salt | IV | c_0 ... c_n | tag`: the header (the four bytes that name the format; $m$ the Argon2 memory in KiB, $t$ the passes, $p$ the lanes, $v$ the variant: 0 Argon2id, 1 Argon2i; a salt of 16 bytes; an IV of one block), the blocks, and $\text{tag}=\mathrm{HMAC\text{-}SHA\text{-}512}(K_{mac},\ \text{everything before it})$, 64 bytes, with $K_{mac}$ a 512-bit key. Salt and IV are drawn from the system random generator inside the sealing routine on every encryption; no interface accepts them from a caller, and the program stops with error 14 if the generator fails or returns an all-zero value. The magic says which format a file has, so decryption needs no option.

## Attacker models {#sec:ac-2}

Three settings are used throughout:

- **Classical.** The attacker has classical computation and, at most, classical access to an encryption oracle.
- **Q1.** The attacker has a quantum computer but only classical access to the encryption. This fits stored files: the data must be collected classically and cannot be amplified afterwards; only the attacker's own computation gets a quantum speed-up.
- **Q2.** The attacker can query the encryption in superposition. This is not realistic for file encryption, but it is the model in which the exponential quantum speed-ups ([Simon's algorithm](#ref-simon-1997)) are known, so it is included to show which structures would be exposed if the oracle existed.

[Shor's algorithm](#ref-shor-1997) does not apply: the scheme is purely symmetric, and how the keys are exchanged is outside this analysis. [Grover's algorithm](#ref-grover-1996) finds a $k$-bit key in about $2^{k/2}$ iterations, each running the whole cipher in superposition; it parallelises poorly, $S$ machines giving only a factor $\sqrt S$.

Two further terms are used throughout: the **bare core** is one fixed instance of $G$ that the attacker may query at will; the **deployed scheme** is the file format, with the tweak and a fresh salt and IV for every encryption.

### What an attack costs: work, data and memory {#sec:ac-2-1}

**An attack has three costs, and more machines buy only two of them.** A level such as $2^{256}$ is a figure of work. Whether an attack can be mounted at all is decided as often by the other two, and this book gives all three for every attack.

| Cost | What it is | Who supplies it | What more machines give |
|---|---|---|---|
| **Work** | evaluations of a cipher or of HMAC that the attacker makes himself | the attacker | more work: it is spread over as many machines and as much time as he has |
| **Data** | texts encrypted under the key that is attacked; for the structural attacks, texts of one permutation instance. Chosen texts are texts that the key holder encrypts at the attacker's choice | the key holder's machine, text by text, at its own speed | nothing: no machine of the attacker makes one text |
| **Memory** | what has to be kept while the attack runs: the texts of a count, a table of a cipher | the attacker | more memory, but all of it has to exist at one time and stay within reach of the computation |

**Key search costs work and nothing else.** A guess is tested on one block and the tag of a file, with about 1 KB of memory ([@sec:a53-5-4; @sec:a52-5-4]). For a cipher without a shortcut it is the cheapest attack, which is why the level of a cipher is given as a number of operations. For the deployed scheme it is $2^{512}$ guesses, or $2^{256}$ Grover iterations (@sec:ac-4).

**Every other attack in this book is limited by data.** Differential and linear cryptanalysis, the counts over structures ([@sec:a53-6-2; @sec:a52-6-2]), slide attacks and period finding compare many texts of one permutation instance. The format gives an instance one block (@sec:ac-3). In the deployed scheme the data of these attacks is not costly. It does not exist, and no amount of work makes it.

**Data comes at the speed of the key holder's machine.** On one core of the CPU of [@sec:a53-14; @sec:a52-14], in a year ($2^{24.9}$ seconds):

| What the core does | In a year | Whose core |
|---|---|---|
| AES-256 key trials, 12.5 ns each | $2^{51.2}$ | the attacker's, and he may have any number of them |
| Guesses at a key file of format 5.3.0, 0.31 µs each | $2^{46.5}$ | the attacker's |
| Guesses at a key file of format 5.2.0, 0.38 µs each | $2^{46.2}$ | the attacker's |
| Blocks through the core of format 5.3.0 alone, 0.25 µs each | $2^{46.8}$, which is $2^{52.8}$ bytes | the key holder's, and it is the only one |
| Blocks of a file of format 5.3.0, 16 MiB in 0.15 s | $2^{45.6}$; $2^{46.1}$ with the threads that compute the tweaks ahead, 16 MiB in 0.11 s | the key holder's |
| Blocks of a file of format 5.2.0, 16 MiB in 1.13 s | $2^{40.7}$ | the key holder's |

A core makes texts about as fast as it tries keys. What differs is whose core it is: the attacker multiplies the first three rows by the machines he has, and nobody multiplies the last three.

The $2^{45}$ chosen blocks that the cheapest attack found on the bare core of format 5.2.0 needs are 8 PiB and about 20 years of the program on one core of the key holder's machine. $2^{64}$ blocks through the core of format 5.3.0 are 1 ZiB and $2^{17.2}$ such years.

**Memory is the data, kept.** A count over pairs of texts finds its pairs by sorting the texts on the words that must be equal, which is how the programs of the two studies find them. Every text is held until the count is done, so the memory of such an attack is its data. A way to find the pairs that holds fewer texts was not worked out. The ceiling of the cascade theory is a figure of memory as much as of work: a table of the layer cipher with $2^{120}$ entries for DES and $2^{256}$ for AES-128 (@sec:ac-10).

**Where data has decided.**

- *DES.* The search of its $2^{56}$ keys needs a known block or two and has been practical since 1998. Linear cryptanalysis takes less computing and needs $2^{43}$ known texts under one key, 64 TiB of known plaintext ([Matsui](#ref-matsui-1994)). No attack on the 16 rounds is cheaper than the key search in practice (@sec:a52-11-2).
- *A block of 64 bits.* In the usual modes equal blocks appear after about $2^{32}$ blocks under one key, 32 GiB, whatever the length of the key. That much data can be had, and here it is the data that sets the limit of the cipher (the Sweet32 attack on Triple DES, [Bhargavan and Leurent](#ref-bhargavan-leurent-2016)).
- *AES-128.* The biclique attack takes $2^{126.1}$ computations, less than a factor of four below the key search, and $2^{88}$ chosen texts, $2^{92}$ bytes under one key, where the search needs a few known blocks ([Bogdanov, Khovratovich and Rechberger](#ref-bogdanov-2011); @sec:a53-11-2).

**A quantum computer lowers the work and not the data.**

- *Work.* Grover's algorithm takes the square root of a search, with the iterations one after another (above).
- *Data.* The texts are classical: the key holder's machine makes them one by one, and a quantum computation neither makes more of them nor gets by with fewer in a count. An attack that tests $2^g$ guesses against $D$ texts takes about $2^{g/2}$ Grover iterations, and $D$ stays $D$. The square root is taken of the guessing and not of the data ([Kaplan et al.](#ref-kaplan-2016-linear): with classical data only the guessing of the key gains). This is the model Q1.
- *Superposition queries.* In the model Q2 the number of queries does fall: to about its square root for differential and linear distinguishers, and to about $n$ for the period-finding attacks (@sec:ac-6). A query of this kind needs the key holder's machine to encrypt a superposition, and a stored file is not such a machine.
- *Memory.* To search stored texts or a table in superposition, a quantum computer needs a memory that it addresses with a quantum state (QRAM). [Jaques and Rattew](#ref-jaques-rattew-2025) survey the proposals. A memory built as an error-corrected circuit needs control from outside at every query, and the hardware that gives that control could in many applications run a classical computation in parallel that reaches the same result as fast. A memory that needs no such control rests on physical assumptions that none of the proposals they examined meets. They conclude that cheap QRAM that scales is unlikely with the proposals that exist, and that this is not proven to be inevitable. [Jaques and Schanck](#ref-jaques-schanck-2019) give cost models that count the memory of a quantum computation, and with them their estimates of the security of the SIKE scheme against claw finding go up. Both papers were checked against their abstracts.
- *In this book.* The figures that need a quantum memory say so: [quantum claw finding](#ref-claw-finding) on a cascade without whitening ([@sec:a53-5-1; @sec:a52-5-1]). No level that is stated for the scheme depends on whether such a memory can be built: Grover on $K$ needs one block and no memory to speak of.

**How this book counts.** Every attack is listed with its data, its memory and its work. The level of the scheme is the cheapest attack of all, which is the key search, and a data figure does not raise it. A data figure says which attacks the format excludes, and what would be left to an attacker if a mask were ever used twice ([@sec:a53-5-7; @sec:a52-5-7]). The data figures are those of the cheapest attacks found. They are not lower bounds.
