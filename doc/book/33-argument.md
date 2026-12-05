# What holds for both formats {#ch:argument}

@Ch:attacker gave the scheme in formulas, the attacker models and the three costs of an attack. This chapter gives the analysis that does not depend on the core and therefore holds for both formats. It starts with the security argument, in which whitening and tweak are derived from all key bits (@sec:ac-3), and goes on to the key search that the argument leaves (@sec:ac-4) and to the published attacks on HMAC-SHA-512, the function on which the argument rests (@sec:ac-5). It then says why the deployed scheme gives the structural attacks nothing to work with (@sec:ac-6) and how equal plaintext blocks are treated (@sec:ac-7), lists the properties of the mode and of the key derivation from a phrase (@sec:ac-8), gives the design rationale of the per-block tweak (@sec:ac-9), and sets out what the theory of randomised cascades shows (@sec:ac-10).

What depends on the core follows in @ch:aes-core for format 5.3.0 and in @ch:des-core for format 5.2.0. Those two chapters take up the subjects of this one with the figures of their format, and this chapter refers to them in pairs, one section of each.

## The security argument: whitening and tweak derived from all key bits {#sec:ac-3}

Assume that HMAC-SHA-512 under a 64-byte key is a pseudorandom function (PRF). To an attacker without $K$, every $W_j$ and every $\Delta_i$ is then an independent uniform string of one block, new for every salt: in format 5.2.0 they are outputs under $K$, in format 5.3.0 outputs under the mask key, which is itself an output under $K$ (@sec:ac-1). Three things follow, and together they are the security argument of the scheme in both formats.

**1. What an attacker sees.** Write $x_i = m_i\oplus c_{i-1}$ for the chained input, which the attacker knows, and $y_i = x_i\oplus\Delta_i$ for the input of the core. Because $\Delta_i$ is uniform, used for this block only and independent of everything before it, $y_i$ is uniform and independent of $x_i$. The ciphertext block is

$$c_i = G(y_i)\oplus\Delta_i = x_i\oplus F(y_i),\qquad F(y) = G(y)\oplus y .$$

The scheme is therefore a one-time pad on $x_i$ whose pad is $F$ at a secret, uniform point that is never used again. All that a file gives an attacker is the list $F(y_0), F(y_1), \dots$ for independent uniform $y_i$ that he does not see. Choosing the plaintext changes nothing, since $y_i$ stays uniform, and there is no decryption oracle, since the tag is checked first.

**2. What that asks of the core.** Confidentiality holds as long as $F(y)$ at a uniform secret $y$ cannot be told from a uniform string. For a mask $\alpha\ne 0$ the bias of $\alpha\cdot F(y)$ is the correlation of the linear approximation $\alpha\cdot y\oplus\alpha\cdot G(y)$, the one with the same mask on both sides of $G$. The distribution of $F(y)$ is uniform exactly when all of these correlations are zero, so they are the complete leak. [@Sec:a53-6-3; @sec:a52-6-3] give the estimate, each for its core.

This is far less than the XEX proof asks of its cipher. That proof needs a strong pseudorandom permutation because a tweak is used for many blocks; here a mask is used for one. Two extreme cases show the range:

- With $G = \mathrm{id}$, $F = 0$ and the scheme outputs $x_i$ in clear. The core is necessary.
- With $G$ a fixed public linear map for which $G\oplus\mathrm{id}$ is invertible, $F(y)$ is exactly uniform and the scheme is perfectly secret in this model, although such a $G$ is no cipher at all.

Under the PRF assumption the layers of the core are therefore not what an attacker has to break. They have to keep the tweak from cancelling, which any map with small equal-mask correlations does, and the confidentiality of the deployed scheme is carried by the tweak, that is by HMAC-SHA-512. What the layers add for someone who does not want to lean on that assumption alone is the subject of [@sec:a53-5-7; @sec:a52-5-7].

**3. Key search.** The only secret behind $W_j$, $\Delta_i$ and the MAC key is $K$, and under the PRF assumption no output helps to find another output or a part of $K$. So **there is no partial-key test**: no guess of fewer than 512 bits can be confirmed or refuted, which excludes meet-in-the-middle and divide-and-conquer over layers or words and leaves brute force over $K$ at about $2^{512}$, or Grover over $K$ for a quantum attacker (@sec:ac-4). The cheapest test of a guess does not run the cipher at all: derive the MAC key and check the tag. The figure $2^{512}$ is the key length of HMAC-SHA-512. It is not a product of layer keys: in format 5.2.0 the 448 DES key bits count because they are part of the HMAC key, and in format 5.3.0 the seven AES keys are outputs of HMAC under $K$.

**What the argument rests on.**

- **The PRF assumption.** The generic attacks on HMAC-SHA-512 are a search over its 512-bit key and collisions in its 512-bit chaining state, which need about $2^{256}$ queries under one key. A file of $n$ blocks makes $36 + 4n$ queries under $K$ in format 5.2.0; in format 5.3.0 it makes ten under $K$ and $8 + n$ under the mask key. @Sec:ac-5 lists the published attacks on HMAC-SHA-512 and what each of them needs.
- **One use per mask.** The mask depends on the salt and the block index. The salt has 128 bits, so two files made with one key file share a salt with probability $2^{-128}$ per pair, and about $2^{64}$ files are needed before one such pair is expected. Blocks at equal positions of those two files would be two texts of one instance, with an input difference that the two random IVs make random. That is far from the data that the attacks of [@sec:a53-6-2; @sec:a52-6-2] need, but it is where the statement "one text per instance" ends.
- **The core under many texts.** With many texts of one fixed instance the argument does not apply; what the core of a format holds by itself is in [@sec:a53-6-2; @sec:a52-6-2]. The figure of $2^{512}$ rests on the tweak and on the randomisation, not on the core.
- **The keys of the layers.** Format 5.2.0 uses the 64 bytes of $K$ as DES keys and as the HMAC key; format 5.3.0 gives its layers outputs of HMAC under $K$. [@Sec:a53-5-2; @sec:a52-5-2] say what that means, each for its format.

## Key search {#sec:ac-4}

With no partial-key test (@sec:ac-3), the generic attack is a search over the whole key, and for a quantum attacker Grover over it:

| | AES-256 | SillyDES, either format, key file | Hypothetical 512-bit cipher |
|---|---|---|---|
| Key bits | 256 | 512 | 512 |
| Guesses, classical | $2^{256}$ | $2^{512}$ | $2^{512}$ |
| Grover iterations | $2^{128}$ | $2^{256}$ | $2^{256}$ |
| Cost per guess or iteration | one AES-256 | the tag check: HMAC-SHA-512 for the MAC key and over the file. The cipher is not needed | one encryption |

[@Sec:a53-5-4; @sec:a52-5-4] count the tag check of the smallest file of their format and give the measured time of one guess. AES-256 key search is [NIST](#ref-nist-pqc)'s reference for its highest post-quantum category (category 5).

The cipher key is not the only 512-bit quantity. Where the quantum bound of the whole scheme lies:

| Part | Quantum cost | Reason |
|---|---|---|
| Cipher key | $2^{256}$ iterations | Grover on 512 bits; the key length is that of HMAC-SHA-512 (@sec:ac-3) |
| MAC key | $2^{256}$ iterations | HMAC-SHA-512 key is 512 bits, derived from the keys or the passphrase |
| Tag forgery | $2^{256}$ iterations | 512-bit tag; the classical forgery attacks and what they need are in @sec:ac-5 |
| **Whole scheme, key file** | **about $2^{256}$** | limited by the cipher and MAC keys, which are both 512 bits |

- A 256-bit MAC key and tag, such as HMAC-SHA256, would limit the whole scheme to $2^{128}$, the same as AES-256 with HMAC-SHA256 or GCM. The 512-bit MAC key and tag give authentication the same quantum cost as encryption. Both the whitening and the MAC use HMAC-SHA-512; BLAKE2b is used only inside Argon2, on the passphrase path.
- This is a cost model of the keys and tag, not a proof. The MAC key comes from the same secret as the keys of the cipher, so the two are not independent, and nobody has reviewed the construction.
- In phrase mode the limit is the phrase entropy, halved by Grover (@sec:ac-8).

## Attacks on HMAC-SHA-512 {#sec:ac-5}

A key guess is tested on the tag (@sec:ac-4), and whitening, tweak and MAC key are outputs of HMAC-SHA-512, as are the AES keys of format 5.3.0. This section says what the scheme gives an attacker of HMAC-SHA-512 to work with, which attacks on it are published, and what each of them needs. The results are quoted from the abstracts of the papers named and, for [Preneel and van Oorschot](#ref-preneel-van-oorschot-1995), [Guo et al.](#ref-guo-2014) and [Khovratovich et al.](#ref-khovratovich-2012), from their text.

**What an attacker has.** HMAC-SHA-512 runs under two keys in format 5.2.0, $K$ and $K_{mac}$, and under a third in format 5.3.0, the mask key. Each has 64 bytes, less than the 128-byte block of SHA-512, so it is used as it is.

| | Under $K$ | Under the mask key (format 5.3.0) | Under $K_{mac}$ |
|---|---|---|---|
| Calls | 5.2.0: $36 + 4n$ for a file of $n$ blocks; in key-file mode one more, for the MAC key. 5.3.0: ten for a file, for the seven AES keys, the mask key, the MAC key and the mask of the length byte | $8 + n$ for a file of $n$ blocks | one per file |
| Input | a label, the salt and counters: 18 to 45 bytes in 5.2.0, 34 or 35 bytes in 5.3.0 | a label and a counter, 21 or 28 bytes | header and ciphertext: 536 bytes or more in 5.2.0, 152 bytes or more in 5.3.0 |
| Who chooses the input | nobody: the labels are fixed and the salt is random | nobody: the labels are fixed and the counters are the number of a layer or of a block | nobody: it begins with the random salt and IV, 2176 bits in 5.2.0 and 640 bits in 5.3.0, and goes on with ciphertext |
| Output | never visible: whitening and tweak stay inside the core ([@sec:a53-5-7; @sec:a52-5-7]), and the other outputs are used as keys | never visible: whitening and tweak stay inside the core | the tag, visible |
| Files under one key | key-file mode: all files made with that key file. Phrase mode: one, because the salt of the file enters Argon2 | one, because the salt of the file enters the mask key | 5.2.0: as under $K$. 5.3.0: one, because the salt of the file enters the MAC key |

An attacker therefore has tags, one for each file, on messages that nobody chose, and no other output. Having plaintext of his choice encrypted does not change that: salt and IV are drawn inside the sealing routine, and every ciphertext block is $x_i\oplus F(y_i)$ at a point $y_i$ that he does not know (@sec:ac-3).

**Generic attacks.** These hold for HMAC with any hash function of the same construction. $l$ is the length of the chaining state and $n$ that of the tag, both 512 bits here.

| Attack | Cost | Needs | Gives |
|---|---|---|---|
| Key search (@sec:ac-4) | $2^{512}$ guesses; $2^{256}$ Grover iterations | one file | the key |
| Guessing a tag | one success in $2^{512}$ attempts | the key holder's program to judge every attempt | one accepted file |
| Collision in the chaining state ([Preneel and van Oorschot](#ref-preneel-van-oorschot-1995), CRYPTO 1995) | $\sqrt2\cdot 2^{l/2}$, about $2^{256.5}$, tagged messages under one MAC key | known messages for the collision, then a few tags on messages of the attacker's choice | a valid tag on a message that the key holder did not tag |
| Selective forgery ([Guo, Peyrin, Sasaki and Wang](#ref-guo-2014), CRYPTO 2014) | about $2^{l/2} = 2^{256}$ computations, which meets the proven bound | tags on chosen messages | a valid tag on a message that the attacker named beforehand |
| State recovery, and telling HMAC-SHA-512 from HMAC with an ideal compression function ([Leurent, Peyrin and Wang](#ref-leurent-peyrin-wang-2013), ASIACRYPT 2013; ePrint 2014/406) | about $2^{l/2} = 2^{256}$ computations | tags on chosen messages | the chaining state after a message |
| Universal forgery ([Guo et al.](#ref-guo-2014)) | about $2^{3l/4} = 2^{384}$ computations | tags on chosen messages | a valid tag on a message that someone else chose |
| Internal keys from a table ([Guo et al.](#ref-guo-2014)) | a table that takes $2^{l} = 2^{512}$ work once; then about $2^{2l/3} = 2^{341}$ for the outer and $2^{3l/4} = 2^{384}$ for the inner key of each MAC key | tags on chosen messages | the two internal keys of one MAC key, with which tags can be computed |
| The same with short messages ([Dinur and Leurent](#ref-dinur-leurent-2014), CRYPTO 2014; ePrint 2014/441) | above $2^{l/2}$ and below $2^{l}$, by a trade-off with the message length | tags on chosen messages | state recovery and universal forgery for hash functions that limit the length of a message. SHA-512 limits it to $2^{128}$ bits |
| Related keys ([Peyrin, Sasaki and Wang](#ref-peyrin-sasaki-wang-2012), ASIACRYPT 2012; ePrint 2012/684) | about $2^{n/2} = 2^{256}$ queries | a key as long as the block of the hash function, and tags under a second key in a fixed relation to the first | a distinguisher and forgeries |
| Superposition queries ([Hosoyamada and Iwata](#ref-hosoyamada-iwata-2021), CRYPTO 2021; ePrint 2021/774) | about $2^{n/3} = 2^{171}$ quantum queries, proven tight with the compression function as a random oracle | the keyed function as a quantum oracle (Q2) | tells HMAC from a random function |

**How they meet the scheme.**

- **Number of tags.** Up to the birthday bound, $2^{l/2}$ queries, HMAC is proven to be a pseudorandom function if the compression function of the hash is one ([Bellare](#ref-bellare-2006), CRYPTO 2006, ePrint 2006/043; [Gaži, Pietrzak and Rybár](#ref-gazi-pietrzak-rybar-2014), CRYPTO 2014, ePrint 2014/578, with a bound that they show to be tight). Every classical attack in that table after its first two rows therefore needs tagged messages that add up to about $2^{256}$ blocks of SHA-512 or more under one MAC key, $2^{263}$ bytes. In format 5.3.0, and in format 5.2.0 with a phrase, a MAC key tags one file. In format 5.2.0 with a key file it tags the files made with that key file, and one key file serves for about $2^{64}$ files (item 8 of @sec:a53-13 and of @sec:a52-13); among $2^{64}$ files of any length two equal tags occur with probability about $2^{-384}$.
- **Chosen messages.** Each of the same attacks also needs tags on messages that the attacker put together. The scheme makes no such tag. A message under the MAC key begins with the random salt and IV, 2176 bits in format 5.2.0 and 640 bits in format 5.3.0, so a given message comes out of the sealing routine with probability at most $2^{-640}$ per file.
- **Known messages alone.** Two files with equal tags would show a collision and no more. A file joined from the head of one file and the tail of another has a valid tag when the chaining states of the two agree at the joint. That has probability about $2^{-512}$ and cannot be seen from outside, so it is a guess of the same kind as guessing the tag.
- **Under $K$ and the mask key.** All of these attacks work from tags. Under $K$ and under the mask key no output is visible, so they have nothing to work from ([@sec:a53-5-7; @sec:a52-5-7]).
- **Related keys.** The keys have 64 bytes and the block of SHA-512 has 128, and no key of the scheme stands in a fixed relation to another.
- **Quantum attackers.** Files are classical data, so the setting is Q1 and no quantum oracle exists. [Song and Yun](#ref-song-yun-2017) (CRYPTO 2017) prove that HMAC is a pseudorandom function against quantum queries as well if the compression function is one. What remains is Grover on the key, $2^{256}$ iterations (@sec:ac-4).
- **What a forgery would be worth.** None of the forgery attacks gives $K$ or a plaintext. Where the MAC key is an HMAC output under $K$ (format 5.3.0, and format 5.2.0 with a key file), finding $K$ from it is the key search again. A forger could have ciphertext of his making decrypted by the key holder, which the tag check otherwise prevents (@sec:ac-3).

**SHA-512 itself.** [SHA-512](#ref-fips-180-4) has 80 steps. The published attacks on the hash function reach:

| Attack | Steps of 80 |
|---|---|
| Collision | 28 in practice, 31 in theory ([Li, Liu and Wang](#ref-li-liu-wang-2024), EUROCRYPT 2024; ePrint 2024/349) |
| Collision with a quantum computer | 39 ([Hosoyamada and Sasaki](#ref-hosoyamada-sasaki-2021), CRYPTO 2021; ePrint 2021/292) |
| Preimage | 50, at $2^{511.5}$; 57 for the compression function alone ([Khovratovich, Rechberger and Savelieva](#ref-khovratovich-2012), FSE 2012) |

The proofs named above ask of the compression function that it is a pseudorandom function. They do not ask that collisions are hard to find ([Bellare, 2006](#ref-bellare-2006)). A search of the literature for this analysis found no attack on HMAC-SHA-512 or on HMAC-SHA-256 with the full hash function that costs less than the generic ones.

**Beside the mathematics.**

- **A phrase.** In phrase mode a guess of the phrase is tested on the tag after one run of Argon2. The tag is only the test; the cost is that of the phrase (@sec:ac-8).
- **Measurements of the machine.** [Lecomte, Maillard, Moran, Renault and Smith](#ref-lecomte-2026) (TCHES 2026; ePrint 2026/2071) describe a key recovery for HMAC-SHA-256 from side-channel measurements that needs neither control nor knowledge of the input, and evaluate it with an electromagnetic probe on a microcontroller. Such an attack needs a probe at the processor while it computes. The HMAC of this program is its own SHA-512 (`src/sha512.cpp`), checked against [RFC 4231](#ref-rfc-4231) ([@sec:a53-14; @sec:a52-14]) and for timing, branches and memory addresses that depend on a secret (@sec:ac-8). Those checks do not cover power or electromagnetic measurements.

**Taken together.** The cheapest published attack on HMAC-SHA-512 that reaches the content of a file is the key search of @sec:ac-4: $2^{512}$ guesses, or $2^{256}$ Grover iterations. Everything published below that figure is a forgery or a distinguisher. It needs tagged messages of about $2^{256}$ SHA-512 blocks or more under one MAC key, with messages of the attacker's choice among them, or else a quantum oracle for the keyed function. The file format gives one tag per file, on a message that nobody can choose.

## Structural attacks and the deployed scheme {#sec:ac-6}

This section says why the deployed scheme gives the structural attacks (differential, linear, slide and period-finding) nothing to work with, in both formats. How the bare core of a format would fare without that protection, classically and with a quantum computer, is in [@sec:a53-6-2; @sec:a53-6-3; @sec:a53-6-4] for format 5.3.0 and in [@sec:a52-6-2; @sec:a52-6-3; @sec:a52-6-4] for format 5.2.0.

The published quantum results used in this part, checked against their abstracts unless stated otherwise:

- [Kaplan, Leurent, Leverrier, Naya-Plasencia](#ref-kaplan-2016-linear), *Quantum differential and linear cryptanalysis*, ToSC 2016(1): differential and linear distinguishers get at most a quadratic speed-up in Q2 (about $p^{-1/2}$ queries for a differential of probability $p$); key-recovery variants gain less than quadratic; in Q1 the data cannot be amplified, so only the offline key guessing gets a Grover speed-up.
- [Kaplan, Leurent, Leverrier, Naya-Plasencia](#ref-kaplan-2016-period), *Breaking symmetric cryptosystems using quantum period finding*, Crypto 2016: [Simon's algorithm](#ref-simon-1997) in Q2 breaks CBC-MAC, PMAC, GMAC, GCM and OCB with $O(n)$ queries, and slides a one-round self-similar cipher at the same cost. The Even-Mansour break by the same method is [Kuwakado and Morii 2012](#ref-kuwakado-morii-2012), cited from memory.
- [Leander and May](#ref-leander-may-2017), *Grover meets Simon*, Asiacrypt 2017: in Q2, whitening keys add essentially nothing, because an FX construction is broken in about the time Grover takes on the inner cipher alone, with Simon stripping the whitening inside each Grover iteration.
- [Bonnetain, Hosoyamada, Naya-Plasencia, Sasaki, Schrottenloher](#ref-bonnetain-2019-offline), *Quantum attacks without superposition queries: the offline Simon's algorithm*, Asiacrypt 2019: Even-Mansour and FX fall in Q1 with about $2^{n/3}$ classical queries and comparable quantum time, better than Grover, by reusing a classical database inside a Grover search.
- [Bonnetain, Naya-Plasencia, Schrottenloher](#ref-bonnetain-2019-slide), *On quantum slide attacks*, SAC 2019: quantum versions of the advanced slide attacks (Feistel self-similarity up to four rounds, sliding with a twist, complementation slide, mirror slidex, slides combined with FX, cycle finding), all in Q2.
- [Anand, Targhi, Tabia, Unruh](#ref-anand-2016), *Post-quantum security of the CBC, CFB, OFB, CTR and XTS modes*, PQCrypto 2016: OFB and CTR are IND-qCPA from a standard-secure PRF; CBC and CFB need a quantum-secure PRP, with counterexamples otherwise; XTS is not IND-qCPA from a standard-secure PRF.

### Why the tweak closes the door {#sec:ac-6-1}

Differential cryptanalysis and the structural attacks of [@sec:a53-6-2; @sec:a52-6-2] compare texts under the **same** permutation with a known input difference. Here block $i$ is encrypted by $G_i$ and block $j$ by $G_j$; relative to the core $G$ their inputs differ by $\Delta u\oplus\Delta_i\oplus\Delta_j$ and their outputs by $\Delta c\oplus\Delta_i\oplus\Delta_j$, where $\Delta_i\oplus\Delta_j$ is an unknown PRF output. The attacker therefore knows neither the input nor the output difference of $G$ for any two blocks, in this file or in any other file, because the salt enters the tweak. There is no pair to analyse. The same holds for any attack that needs a repeated input or a repeated internal state across blocks, and it holds in Q2 as well: a superposition query to the encryption carries a fresh salt and IV, so even such a query reaches a family $\{G_i\}$ that is never queried again. Linear cryptanalysis is the one exception: an approximation with the same mask on both sides passes through the tweak ([@sec:a53-6-3; @sec:a52-6-3]).

This depends on the salt and the IV being fresh for every encryption, which `src/container.cpp` enforces: both are drawn inside `seal` from the system random generator, no interface accepts them from a caller, and an all-zero value or a generator failure stops the program with error 14. Two files made with the same key file, salt and IV would share every $W_j$ and $\Delta_i$; their first blocks would then be texts of the single permutation $G_0$ with input differences that the sender of the plaintexts controls, and the attacks of [@sec:a53-6-2; @sec:a52-6-2] would apply to it, block for block, across such files. The tweak alone does not prevent this, since a constant XOR is transparent to differences; the randomisation does.

### Simon-type attacks on the whitening and the tweak {#sec:ac-6-2}

The XOR masks are the obvious target for period finding. Each known attack needs a specific shape:

- **Even-Mansour** ([Kuwakado and Morii 2012](#ref-kuwakado-morii-2012); offline version in Q1 by [Bonnetain et al. 2019](#ref-bonnetain-2019-offline)): $E(x) = P(x\oplus k_1)\oplus k_2$ with $P$ public. Here nothing is public: the layers are keyed. Not applicable.
- **FX / Grover meets Simon** ([Leander and May 2017](#ref-leander-may-2017)): $E(x) = E'_k(x\oplus k_1)\oplus k_2$ with a small inner key $k$. The function $x\mapsto E(x)\oplus E'_{k}(x)$ is periodic with period $k_1$ for the right $k$, so a Grover search over $k$ with [Simon](#ref-simon-1997) inside finds an $m$-bit inner key in about $2^{m/2}$ iterations. For the bare core the inner cipher is everything between the first and the last whitening block: the layers, the mixing steps and the inner whitening blocks, seven in format 5.2.0 and six in format 5.3.0. The attacker's candidate $E'$ must reproduce them, and they are PRF outputs that depend on all 512 bits of $K$; so the "inner key" is $K$ itself and the Grover search is over $2^{512}$, that is $2^{256}$ iterations, the generic figure. Guessing only the keys of the layers does not give a periodic function, because wrong inner whitening leaves a nonlinear mismatch rather than an XOR period.
- **If the outer masks were independent keys.** Had the first and the last whitening block and the tweak been keys independent of the layers, the FX attack would strip them and reduce the scheme to the search for the inner cascade's key. The inner whitening would still not be stripped, since it sits between nonlinear layers, so even then the residual search would be over the keys of the layers and the inner whitening blocks, not over the keys of the layers alone. Deriving everything from one $K$ is what removes the small inner key entirely.
- **Offline Simon in Q1** ([Bonnetain et al. 2019](#ref-bonnetain-2019-offline)): trades $2^{n/3}$ classical queries to one Even-Mansour or FX instance for a Grover search over the inner key with Simon reusing the stored queries. It needs the FX shape and a fixed instance. Neither is present: the shape fails as above, and the deployed scheme gives at most one query per instance.
- **The tweak as XEX.** For a fixed block index $i$, $G_i(x) = G(x\oplus\Delta_i)\oplus\Delta_i$ is an FX construction around $G$. Simon on $G_i$ reduces to Grover meets Simon with inner cipher $G$, whose key is $K$: again $2^{256}$. Independent masks per block, rather than the XTS sequence $\Delta_0\alpha^i$, mean that no linear relation between $\Delta_i$ and $\Delta_j$ exists for Simon to exploit across indices (@sec:ac-9).
- **Period finding on the mode.** [Kaplan et al.](#ref-kaplan-2016-period) break CBC-MAC and GCM by constructing a function of the message that is periodic in a key-dependent value. CBC encryption with a fresh random IV per query is not such a function, and here each query also has a fresh salt, so no two queries evaluate the same keyed function. Simon needs $O(n)$ queries to one function and gets one.

None of the Simon-type attacks obtains a function with a hidden period that is cheaper to find than $K$. This is an argument about shapes, not a proof of qPRP security of $G$.

### The mode under superposition queries {#sec:ac-6-3}

[Anand et al.](#ref-anand-2016) show that CBC and [XTS](#ref-ieee-1619) are not IND-qCPA secure from a standard-secure PRP alone, but CBC is from a quantum-secure PRP. The deployed scheme differs from their CBC in three ways that each make the attacker's job harder, none of which is a proof:

1. Each block is encrypted by its own permutation $G_i$ (XEX inside CBC), so the chaining never feeds two blocks through the same permutation.
2. The salt is fresh per encryption, so every query, superposition or not, meets a fresh family $\{G_i\}$ and a fresh whitening. The IND-qCPA counterexamples and the Simon attacks all query one fixed keyed function many times.
3. The IV is random and one block wide, 2048 or 512 bits.

What the Q2 security of the deployed scheme then rests on is that $G_i$ behaves as a strong pseudorandom permutation under a *single* superposition query. That is a weaker requirement than the quantum-secure PRP assumption of [Anand et al.](#ref-anand-2016), but it has not been shown for the core of either format; what *many* queries to one instance give is in [@sec:a53-6-2; @sec:a52-6-2]. The honest statement is: the scheme's quantum security beyond Grover rests on never reusing an instance, which the file format enforces, and not on a proven property of $G$. Standard AES-GCM and CBC-based schemes are likewise not secure against superposition queries; the sensible assumption for both is that no such oracle exists.

## Equal plaintext blocks {#sec:ac-7}

This section says why the chaining XOR sits where it does, what the tweak adds to it, and what the tests measure.

**Why the chaining is outside $G$.** If the chaining XOR sat before only the last layer, equal inputs to that layer would have a public difference, and a search for the key of that one layer would recover it, in about $2^{55}$ operations for a DES layer. The XOR sits at the input of the whole cipher instead, so every layer sees the chained value and checking a key requires the keys of all layers and all masks.

**Why the tweak makes chaining a second line.** With $m_i = m_j$ at different positions, the inputs to the core are $m_i\oplus c_{i-1}\oplus\Delta_i$ and $m_j\oplus c_{j-1}\oplus\Delta_j$, already unrelated by the tweak alone. Chaining is kept because it costs one XOR per block and makes $c_i$ depend on the whole prefix of the message, which the tweak alone does not provide.

**Measured.** The unit tests in `test/test_primitives.cpp` do the same for both formats. They encrypt blocks $A,B,A$ and assert that blocks 0 and 2 are unrelated and share no word; feed the same value to the core at block index 0 and 1 and assert the outputs are unrelated; assert that two tweak values are unrelated; assert that changing the salt or any tested key bit changes the ciphertext or every derived key; and seal the same plaintext twice and assert that the two containers share neither salt, IV nor first block. The thresholds are in [@sec:a53-7; @sec:a52-7].

## Mode properties and key derivation {#sec:ac-8}

The table lists the properties of the mode that the two formats share, and the list after it the derivation of the keys from a phrase. The rows that depend on the format (the sizes, repeated blocks, the timing of the layer cipher, collisions of words, the cost of a block) are in [@sec:a53-8; @sec:a52-8].

| Property | Result |
|---|---|
| Determinism | Random salt, IV and padding. The same message encrypts to unrelated ciphertext, every block differs **(measured)**. |
| Padding | Always at least one byte and at most one block: random fill plus a length byte XORed with a key-derived mask. The mask adds nothing, since the length byte is inside the encrypted and authenticated block. |
| Integrity | Encrypt-then-MAC with HMAC-SHA-512, constant-time compare, checked before any decryption. Truncation, block edits, header edits and a wrong key all fail with error 13 **(measured)**. |
| Oracles | Every failure returns the same error 13, so there is no padding or length oracle. Format checks (magic, size, KDF bounds) fail before the KDF runs and are therefore faster, but they depend only on public data. |
| Denial of service | In phrase mode the KDF runs before the tag can be checked, since the MAC key comes from it. The header bounds cap this at 2 GiB of memory and 8 passes of Argon2i or 4 of Argon2id per attempt, a third more than the default work. The memory is checked against what the machine has before it is allocated, so a hostile header makes the program stop with error 7 rather than swap or be killed. |
| Error propagation | Moot: damaged data is rejected whole. At the cipher level, as in any CBC, one flipped bit in $c_i$ garbles $m_i$ fully and flips exactly the same bit in $m_{i+1}$, which is why the MAC is required. |
| Full-block collisions | In plain CBC, $c_i = c_j$ leaks $m_i \oplus m_j = c_{i-1} \oplus c_{j-1}$ ([Sweet32](#ref-bhargavan-leurent-2016) on 64-bit ciphers). Here it would need about $2^{1024}$ blocks in format 5.2.0 and $2^{256}$ in format 5.3.0, and even then the tweak turns the leak into $m_i\oplus m_j = c_{i-1}\oplus c_{j-1}\oplus\Delta_i\oplus\Delta_j$, with an unknown right-hand side. Quantum collision finding applies to data an attacker can query, not to stored ciphertext, so it changes little here. |
| Data ceiling | The program reads the whole file into memory, so the practical limit per file is RAM. |
| Memory hygiene | Set out after the table, for Linux, macOS and Windows. |
| CRC-32 (e-mail mode) | Unkeyed, detects accidents only. The HMAC is authoritative. |

**Memory hygiene.** The measures of this row of the table are set out here, system by system.

**Linux** (the other systems are below): core dumps are disabled and the process is marked non-dumpable at startup, so a crash leaves no core file and same-user processes cannot read its memory. Keys, key schedules, whitening, HMAC pad states, the phrase and all KDF intermediates are zeroised with `explicit_bzero` when they go out of scope, on error paths too: a failure is an exception that unwinds to `main` instead of a call to `exit`, so the destructors run. Every `std::vector` that holds data or a secret has an allocator that wipes the block before it is released, so growth leaves no stale copy; the phrase is read with `read(2)` into such a vector, not through stdio, its code points during normalisation are held in vectors of the same kind, and the key file is read without stdio into a buffer of the same kind as the one of the phrase, locked and wiped.

Keys, key schedules, the phrase, the text of the key file and the hash intermediates are kept in RAM on a best-effort basis: a window of 256 KiB of stack, and the page-sized blocks of the phrase, of the text of the key file and of the derived keys, are locked with `mlock` as far as `RLIMIT_MEMLOCK` allows, and blocks of 64 KiB and more are excluded from core dumps.

The 2 GiB Argon2 table is a `memfd_secret` mapping when the kernel has one (Linux 5.14 and later) and `RLIMIT_MEMLOCK` is at least its size or the process has `CAP_IPC_LOCK`: the kernel then never swaps it, inhibits hibernation while it exists and removes it from its own direct map, so that `/proc/<pid>/mem`, `ptrace` and `process_vm_readv` cannot read it, root included. Otherwise it is locked with `mlock` when the limit permits, which is rare for an ordinary user, and else it, and always the data buffer, can be swapped out; `requirelock` on the command line or `SILLYDES_REQUIRE_LOCK=1` makes that last case error 15. The limit is the same for both, so `memfd_secret` adds protection where the table is lockable at all, not new places where it is. Past the limit the kernel does not refuse the mapping but sends SIGBUS at the first touch (measured on Linux 7.0), so the program checks the limit and the capability first and touches every page under a SIGBUS handler before it uses the mapping.

Measured by `test/residue_scan.cpp`: after the program has exited, normally or with error 13, a search of its own heap, stack and mappings finds no copy of the phrase (a 5000-character one included, and for a phrase outside ASCII its 32-bit code points as well), the key text, the key bytes or the plaintext.

Before `main` returns, the 256 KiB stack window is wiped as well (`scrub_stack`), because which temporaries and spilled registers of finished functions keep plaintext or key bytes depends on the compiler and cannot be audited from the source. The scan finds a deliberately unwiped 400-byte or 30 KB stack array without it and nothing with it; no leak of this kind has been found in the program itself. Encrypted swap closes the remaining gap.

**macOS** does the same with `memset_s`, `mlock` and `RLIMIT_CORE` 0, refuses debuggers with `PT_DENY_ATTACH` (not verified: the test machines refuse every debugger, so there is no control) and is signed with the hardened runtime and no entitlements, which the build checks on every slice; it has no `MADV_DONTDUMP`, which core dumps being off makes unnecessary.

**Windows** wipes with `SecureZeroMemory`, locks with `VirtualLock` after raising the working set, registers the 2 GiB table, the locked pages and the stack window with Windows Error Reporting as excluded from dumps (the registration cannot be read back, so it is not verified), switches off the crash dialog, replaces the access list of the process by one that leaves its owner no right to read its memory (checked by opening the own process for reading, with the debug privilege switched off in the checking process, because an enabled one bypasses the list), and sets four mitigation policies (no dynamic code, no extension points, no remote images, no child process), which the tests read back.

Administrators, root and the debug privilege are outside what any of this stops. None of it covers hibernation, which writes all RAM to disk.

The same residue search runs on all three systems (`test/residue_core.cpp`: the writable regions of the exited process, listed from `/proc/self/maps`, `VirtualQuery` or `mach_vm_region`): the phrase, key text, key bytes and plaintext are found nowhere after encryption, decryption and a failed authentication, with a control that shows the search finds a mark that is there.

For format 5.3.0 the search after decryption also covers what is derived for one container: the AES keys of the first and the last layer and their round keys, the mask key and its keyed HMAC state, the MAC key, the whitening blocks $W_0$ and $W_7$, the tweak of block 0, and with a phrase the 64 bytes of the output of Argon2.

Passphrase derivation:

- The phrase is first brought into a canonical form, which is part of the file format: it must be well-formed UTF-8 without control characters; it is normalised to NFKC ([Unicode 18.0.0](#ref-unicode)) with the default-ignorable code points removed; trailing spaces are dropped. At least 20 characters must be left and there is no upper limit. Every byte of the canonical form enters the KDF.
- **Canonical form and entropy:** the folding maps several spellings to one phrase, so that a phrase gives the same keys on every system. It merges only what is one text to the person typing it: composed and decomposed accents, full-width and ordinary forms, the kinds of space, the presence of invisible characters. An attacker who guesses phrases never had to try those spellings apart, because a guess is a text too. Case and look-alike characters are not merged. A phrase of random printable ASCII is not changed at all, so the lengths in @sec:rd-7 hold as they stand.
- Argon2 ([RFC 9106](#ref-rfc-9106), version 0x13) over the phrase and a random 16-byte salt yields the key material: in format 5.3.0 the 64 bytes $K$, in format 5.2.0 128 bytes, 64 for the eight DES keys and 64 for the MAC key. The implementation is the project's own, with BLAKE2b written for it; it passes the vectors of RFC 9106 for both variants and vectors of the reference implementation ([@sec:a53-14; @sec:a52-14]).
- **Parameters:** $m = 2^{21}$ KiB (2 GiB) and $p = 4$ lanes for both variants. Argon2i, the default, has $t = 6$ passes; Argon2id has $t = 1$ pass, the first recommendation of [RFC 9106](#ref-rfc-9106) section 4. The lanes are computed one after another, so the running time is that of a single thread.
- **The two variants.** A phrase goes through Argon2i (type 1 of [RFC 9106](#ref-rfc-9106): every segment is addressed independently of the phrase) unless `argon2id` on the command line or `SILLYDES_ARGON2ID=1` in the environment asks for Argon2id when encrypting; `argon2i` and `SILLYDES_ARGON2I=1` name the default. A word goes before a variable, and when both variables are set Argon2i is used. The variant is byte 7 of the header; the type is also an input of Argon2's initial hash, so the two variants give different keys for the same phrase and salt, and the byte is covered by the tag. Decryption reads the variant from the header and needs no option.

  Why six passes: RFC 9106 section 7.2 gives the best known time-memory attacks on Argon2i, a reduction of the time-area product by a factor of 3 for 3 passes at 1 GiB, growing by about 0.5 with every doubling of memory, and says that the passes must exceed the binary logarithm of the memory minus 26 to prevent them completely. With memory counted in bytes ($2^{31}$) that is more than 5, so $t = 6$; the RFC does not state the unit, so this is the reading that is safe either way.

  For Argon2id with one pass the best known attack, the low-storage attack on its first half together with the ranking attack on its second half, reduces the time-area product by a factor of about 2.1 (the same section of the RFC). Argon2i is the slower of the two for its six passes: 7.5 s against 1.8 s for a small file on an Intel Core Ultra 7 265 under Linux ([@sec:a53-14; @sec:a52-14]), about four times. Argon2i is the default because it is the variant for machines that share a processor with code you do not trust (the item on side channels below). It does not protect against a host that can read the process's memory.
- **Work per guess:** $t \cdot m$ block compressions, $6\cdot 2^{21}$ with Argon2i and $2^{21}$ with Argon2id, each two BLAKE2b-style rounds over 1 KiB, plus a few BLAKE2b hashes that cost almost nothing. All output bytes come from the same memory-hard computation, so verifying a guess through plaintext structure saves nothing. The derivation takes about 7.5 s with Argon2i and about 1.8 s with Argon2id **(measured)**, zeroing and wiping of the 2 GiB included.
- **Memory-hardness:** An attacker who keeps less than the full 2 GiB must recompute the missing blocks. Argon2i addresses all of its memory independently of the phrase, and its six passes are what stands against the known time-memory trade-offs for such addressing (the item on the two variants above). Argon2id's first half pass addresses memory independently of the phrase, the remainder depends on it; for the data-dependent part the cost of recomputing grows steeply with the memory saved, and [RFC 9106](#ref-rfc-9106) section 9 describes the known trade-offs for the data-independent half. A GPU or ASIC must give every parallel guess its own 2 GiB and its own memory bandwidth, which removes most of the advantage over a CPU that a cheap hash-based KDF would give.
- **Strength:** guess count times that cost. The 20-character minimum is set for random input: 20 printable ASCII characters carry about 131 bits, 39 carry 256 and 78 carry 512 (6.57 bits each). English text carries about 1 to 1.5 bits per character, so a 20-character sentence gives only $2^{20}$ to $2^{30}$ guesses, and even 100 characters give $2^{100}$ to $2^{150}$. The 512-bit key bound only applies to random keys, and a key file reaches it directly.
- **Quantum:** Grover halves the entropy: $H$ bits of phrase entropy give about $2^{H/2}$ iterations, each needing a reversible Argon2 over 2 GiB of memory. That makes each iteration expensive, but I have not costed it and I am not aware of a published bound for it. To reach $2^{128}$ quantum security from a phrase takes 256 bits of entropy: about 39 random printable characters (6.57 bits each), or about 170 to 250 characters of English text. Use a key file or a random phrase from a password manager. AES-256 with a passphrase-derived key has the same limit. In this mode the phrase, not the 512-bit keys, is the limit for every attacker.
- **Human factor:** the phrase is the only part of the system chosen by a person, and a memorable phrase follows the statistics of a language, which is what a guessing program exploits. Typing errors, reuse and disclosure are not addressed by any KDF. @Sec:rd-7-phrase therefore recommends a password manager's random string over a phrase from memory.
- **Side channel:** With Argon2i, the default, every address of the 2 GiB table is computed from public values (pass, lane, slice, position, the parameters) and never from the phrase, so cache observation of the KDF learns nothing about it. The `constant-time` test checks this with Valgrind for a secret phrase through Argon2i (no conditional branch and no address depends on it), and the same test with Argon2id reports the dependency, which shows the test can see it.

  Argon2id's second half of the first pass and all later passes index memory by data derived from the phrase; on a shared machine, cache observation of that access pattern can test phrase guesses offline. Its data-independent first half is what distinguishes Argon2id from scrypt here: an observer gets no information from it, and the trade-off attacks that pure data-independent addressing permits are blocked by the dependent half. This is the compromise [RFC 9106](#ref-rfc-9106) recommends.

  The normalisation before the KDF is not constant-time with either variant: for a phrase outside ASCII its table lookups and branches depend on the characters. The exposure is a local observer on a shared machine, and an ASCII phrase touches no table. What remains for Argon2i is that normalisation, the memory itself (a host can read it) and a resistance to trade-offs that rests on its six passes.
- **Constant-time verification (measured, not proved).** The `constant-time` workflow checks, for DES, AES-128 (key expansion and layer, both directions), SHA-512, HMAC, BLAKE2b, the MAC compare, the hexadecimal decoding of key files, key derivation from a key file, the ciphers of both formats in CBC mode and `seal`: (1) with Valgrind's Memcheck, secrets marked as uninitialised, that no conditional jump and no memory address depends on them: no report with gcc and clang at -O0, -O2 and -O3 on x86-64 and arm64, and a deliberate leak is caught; (2) a list of the conditional branches per function in the binary, in which `hex_digit` must have none; (3) a statistical timing test ([Welch's t](#ref-welch), fixed against random data, a zero key against a random one, a MAC that differs in its first byte against its last, a whole `unseal` with the wrong tag in either place): |t| below 10 on Linux x86-64 and arm64, macOS arm64 and Windows (MSVC), and a leaky comparison is detected with |t| in the thousands.

  This shows that the compilers used did not introduce a branch or a data-dependent address and that no timing difference of the size these tests can resolve exists on those machines; it does not cover other compilers, other CPUs, microarchitectural effects below the noise, or code that Valgrind cannot see to depend on a secret through the kernel. Excluded by design: Argon2id in phrase mode and the normalisation of a phrase (above). Argon2i in phrase mode is included, with a small table.
- **Resource check:** before the 2 GiB are allocated, the program compares the requirement with what the system has free and with the limits of the process, and stops with error 7 if either is too small (`src/kdf.cpp`, `require_memory`, with `available_memory()` of the platform file).

  Linux: `MemAvailable` from `/proc/meminfo` and the address-space and data limits; without this, Linux would overcommit the allocation and kill the process when the pages are touched, without an exit code. Windows: the smaller of the free physical memory, the free commit limit and the memory limit of a job object, and the arena is committed at once, so a failure is error 7 and not a crash later. macOS: free, inactive and purgeable pages; an estimate, since macOS compresses and swaps, so a loaded Mac can get error 7 where the allocation would have worked (a decision: the check stays strict).

  Tested with an address-space limit on Linux and a job-object limit on Windows; on macOS no limit can be set below the mapped address space, so the test is skipped there. The check reads only public data and runs before any key material is derived.
- **Header limits:** $\log_2 m$, $t$, $p$ and the variant are stored in the header, which is read before the tag can be checked. When reading a file they must be one of the two sets that encryption writes: $\log_2 m = 21$ (2 GiB) and $p = 4$, with $t = 1$ for Argon2id (variant 0) or $t = 6$ for Argon2i (variant 1); anything else is error 13 before the phrase is used (`src/keys.cpp`, `kdf_written`). A file therefore cannot make the phrase of whoever opens it go through a small table or fewer passes, where a guess is cheap and the table fits in the processor cache. A file can name either of the two sets.

  Changing them changes the derived keys, so a modified header also fails authentication. In key-file mode the parameters are written and authenticated but not used. The derivation code itself takes $10\le\log_2 m\le 21$ (1 MiB to 2 GiB), $1\le p\le 8$ and, for Argon2id, $1\le t\le 4$, for Argon2i $3\le t\le 8$ (`kdf_ok`); the tests reach that range, with tables of 1 MiB, and the program does not.

## The per-block tweak: design rationale {#sec:ac-9}

The tweak is the XEX construction ([Rogaway, 2004](#ref-rogaway-2004); the core of [XTS](#ref-ieee-1619)) applied to the wide block cipher $G$ of either format: $G_i(x) = G(x\oplus\Delta_i)\oplus\Delta_i$ with $\Delta_i$ a PRF of key, salt and block index. The choices behind it:

- **Same mask on both sides.** Because $\Delta_i$ is applied at the input and at the output, the masks cancel if $G$ does nothing: with $G=\mathrm{id}$ the scheme would output $u_i$ in clear. The core is therefore necessary. It is not, however, the thing an attacker has to break. The XEX proof requires a strong pseudorandom permutation because it lets a tweak be used for many blocks; here every mask is used once, and then the scheme needs much less of $G$: only that $G(y)\oplus y$ at a secret random $y$ looks random (@sec:ac-3).

  A construction that masked one side only would be counter-mode HMAC output XORed onto the data, and its security would not depend on $G$ at all. With both sides masked it depends on $G$ a little, and on HMAC-SHA-512 for the rest. In return the core keeps every mask out of sight: an attacker sees $G(y)\oplus y$ and never a $\Delta_i$, where the one-sided construction would show its HMAC output to anyone with known plaintext ([@sec:a53-5-7; @sec:a52-5-7]).
- **Secret, not public, masks.** A public per-block value (a counter, a hash of the index) would leave $G$'s input and output differences known to the attacker and change nothing. The mask must be a PRF of the key.
- **Independent masks, not a geometric sequence.** XTS derives its masks as $\Delta_i = \Delta_0\cdot\alpha^i$ in $\mathrm{GF}(2^{128})$, so that consecutive masks are related by a public linear map. Here every $\Delta_i$ is a fresh PRF output, so $\Delta_i\oplus\Delta_j$ is unknown for every pair. This costs HMAC calls for every block (four in format 5.2.0, one in format 5.3.0) instead of one multiplication, and it is why @sec:ac-6-1 can say that no two blocks have a known difference, and why no Simon-type attack finds a linear relation between masks (@sec:ac-6-2).
- **Salt in the tweak and the whitening.** The salt is random per file and authenticated. Feeding it to both PRFs (format 5.2.0), or to the key under which both are computed (format 5.3.0), means that two files made with the same key file share no mask at all unless their salts are equal (probability $2^{-128}$ per pair, @sec:ac-3), so blocks at equal positions in different files are as unrelated as blocks in one file. In phrase mode the salt already changes $K$; including it again is harmless.
- **Domain separation.** Every use of HMAC under one key has a label of its own: the name of the format and a word (`white`, `tweak`, `mac`, and in format 5.3.0 also `aes`, `mask` and `pad`). No two PRF uses under one key ever have the same input, in one format or across the two, so a key file that serves for both formats gives them unrelated keys and masks.
- **Chaining retained.** CBC inside the tweak costs one XOR and makes $c_i$ depend on the whole message prefix (@sec:ac-7).
- **Cost.** Two SHA-512 compressions for every HMAC call, with the pad states computed once. [@Sec:a53-9; @sec:a52-9] have the measured share of the running time.
- **Derived from the same key as the layers.** Masks that were independent keys would be stripped by Grover-meets-Simon in Q2 and the attack would continue against the inner cascade. Because the masks are PRF outputs of $K$, the "inner key" of that attack is $K$ itself (@sec:ac-6-2). This is an observation, not a proof, and no file-encryption attacker has a superposition oracle anyway.

## Randomised cascades: what the theory shows {#sec:ac-10}

The core of either format is made of layers of a block cipher with a whitening block before every layer and after the last (@sec:ac-1). This section sets out what the published theory of cascades with whitening shows.

Key-length extension asks how to build a cipher with a long key from a block cipher with a short one. The paper that introduced a two-cipher cascade with key whitening between the calls is *Efficient and Optimally Secure Key-Length Extension for Block Ciphers via Randomized Cascading* by [Peter Gaži and Stefano Tessaro](#ref-gazi-tessaro-2012) (EUROCRYPT 2012; full version IACR ePrint 2012/158). Key whitening as such is older: DESX ([Rivest, 1984](#ref-rivest-1984)) XORs a key before and after one DES call, and [Kilian and Rogaway](#ref-kilian-rogaway-1996) analysed it in 1996. What Gaži and Tessaro added is the cascade of two calls with the whitening inside it, a proof, and a matching attack. The statements below were checked against the full text of that paper and against the abstracts of the three that follow it.

**Model.** The block cipher $E$ with $\kappa$-bit keys and $n$-bit blocks is ideal: an independent random permutation for every key, which the attacker can only query. The attacker also queries the construction under a secret key, in both directions, as often as he likes, up to its whole codebook of $2^n$ texts. Security is the number of queries to $E$ that he needs to tell the construction from a random permutation. For DES, $\kappa = 56$ and $n = 64$; for AES-128, $\kappa = n = 128$.

**Construction.** The double XOR-cascade is

$$\mathrm{2XOR}_{k,z}(m) = E_{\tilde k}\big(E_k(m\oplus z)\oplus z\big),$$

with a $\kappa$-bit key $k$, one $n$-bit whitening key $z$ that is used twice, and $\tilde k$ derived from $k$ by a fixed change such as flipping one bit. There is no whitening after the second call. The key has $\kappa + n$ bits, 120 for DES and 256 for AES-128. A variant takes an independent second key.

**Results.**

- 2XOR is secure up to about $2^{\kappa + n/2}$ queries to $E$ (their Theorem 3: the advantage is at most $4\,(q/2^{\kappa+n/2})^{2/3}$). For DES that is $2^{88}$, with two calls, where triple encryption with three calls was proven only to about $2^{78}$ and is attacked at $2^{90}$. For AES-128 it is $2^{192}$.
- This is the best that two calls can do. Every two-call construction of a natural class, which includes every way of whitening a cascade of length two with any amount of key, is distinguished with $2^{\kappa+n/2}$ queries to $E$ and $2^n$ texts. One call never gives more than $2^{\max(\kappa,n)}$, however much key it uses.
- Where the whitening sits matters. $E_{k_2}(E_{k_1}(m\oplus z_1))\oplus z_2$, with whitening only outside, falls to a meet-in-the-middle with $2^{\max(\kappa,n)}$ queries. The whitening has to stand between the calls.
- No construction in this model exceeds $2^{\kappa+n}$: that many queries tabulate $E$ completely. For DES the ceiling is $2^{120}$, for AES-128 $2^{256}$.

**Later work.**

- [Gaži](#ref-gazi-2013), *Plain versus Randomized Cascading-Based Key-Length Extension for Block Ciphers* (CRYPTO 2013; ePrint 2013/019): a plain cascade of length $\ell$ is attacked with about $2^{\kappa+\frac{\ell-1}{\ell+1}n}$ queries for odd $\ell$ and $2^{\kappa+\frac{\ell-2}{\ell}n}$ for even $\ell$; the XOR-cascade is proven secure up to the same figures, and up to $2^{\kappa+\frac{\ell-1}{\ell}n}$ for $\ell = 3, 4$; every sequential construction with $\ell$ calls is attacked with about $2^{\kappa+\frac{\ell-1}{\ell}n}$. The paper concludes that XOR-cascades are the better trade and should be preferred to plain ones.
- [Lee](#ref-lee-2013), *Towards Key-Length Extension with Optimal Security: Cascade Encryption and Xor-cascade Encryption* (EUROCRYPT 2013; ePrint 2015/205): the XOR-cascade of length $\ell$ is secure up to $2^{\kappa+n-\frac{8}{\ell}(\frac n2+2)}$, which approaches the ceiling as $\ell$ grows. The abstract states the ceiling in so many words: $\kappa + n$ bits is the most that key-length extension of one block cipher can reach.
- [Gaži, Lee, Seurin, Steinberger and Tessaro](#ref-gazi-lee-2015), *Relaxing Full-Codebook Security: A Refined Analysis of Key-Length Extension Schemes* (FSE 2015; ePrint 2015/397): with $q_c$ texts of the construction and $q_e$ queries to $E$, the XOR-cascade with $r$ calls is secure as long as $q_c\, q_e^{\,r} \ll 2^{r(\kappa+n)}$, which matches Gaži's attack. Less data means more security.
- [Jaeger, Song and Tessaro](#ref-jaeger-2021), *Quantum Key-length Extension* (TCC 2021; ePrint 2021/579) treat the single whitened call (FX) and double encryption against quantum attackers. I know of no quantum analysis of the randomised cascade itself.

[@Sec:a53-12; @sec:a52-12] have the figures, each for its layer cipher, and say what the theory means for its core.
