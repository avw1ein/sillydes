\mainmatter

# Introduction {#ch:introduction}

SillyDES is a program that encrypts files. This book is its complete description: how to use it, how the encryption scheme is built, why the scheme is believed to hold, how the code is organised and how it is tested. The book stands on its own and is meant to be read from the first page to the last.

**This is a hobby project.** The scheme is the author's own composition of standard parts, and nobody else has reviewed it. How far its strength is proven is in [@sec:a53-5-9; @sec:a53-5-10; @sec:a53-5-11]: for format 5.3.0 the proofs reach the full key length for authentication but not for secrecy, and format 5.2.0 rests on estimates of cost.

## What SillyDES is {#sec:rd-introduction}

SillyDES gives you a way to protect your data, whether you keep it at home or send it throughout the world. The program provides two sorts of output, High-ASCII and Low-ASCII. You can use the first for security at home. The second one is aimed at e-mail. SillyDES was originally released as GPG, a DOS program (1993 - 1994).

It runs on Linux, macOS and Windows, on x86-64 and arm64, and a file made on one of them opens on all the others, with a key file or with a phrase typed in any language: the same phrase gives the same keys on every system. @Sec:rd-1 shows how to get and build it on your system.

The program reads and writes two file formats, and both are fully supported. Format 5.3.0 is built on AES-128, the Advanced Encryption Standard with a 128-bit key, and is what encryption writes unless you ask for the other. Format 5.2.0 is built on the Data Encryption Standard (DES), the cipher that gives the program its name. Decryption needs no choice: a file says which format it is. See @sec:rd-2 for the reasoning behind both choices.

Every cryptographic algorithm in SillyDES is implemented in the project's own code from its published standard; the program links no cryptographic library. DES follows FIPS 46-3, AES-128 FIPS 197, SHA-512 FIPS 180-4, HMAC RFC 2104, BLAKE2b RFC 7693, Argon2i and Argon2id RFC 9106, and the CRC-32 is the IEEE 802.3 polynomial used by zlib. Each implementation is checked against the test vectors of its standard by the tests (`ctest`). AES-128 is implemented twice, with the same bytes as the result: as bitsliced code that runs on every CPU, and with the AES instructions of the CPU (AES-NI on x86-64, the ARMv8 Cryptography Extensions on arm64), which the program uses when the CPU it runs on has them. So is SHA-512: as portable code, and with the SHA-512 instructions of x86-64 and arm64. The one piece of outside material is data: the Unicode tables behind the canonical form of a phrase (@sec:rd-7), generated from the Unicode Character Database into a source file; the normalisation itself is implemented here too, from Unicode Standard Annex #15, and passes the complete conformance file of that standard. Only the composition of these pieces is SillyDES's own: the block expansion and the eight-layer DES construction of format 5.2.0, and the quarter shuffle and the seven-layer AES-128 construction of format 5.3.0, both described in @sec:rd-4.

Features:

- Two file formats, both read and written: format 5.3.0 (AES-128 layers), the default on encryption, and format 5.2.0 (DES layers).
- Format 5.3.0: AES-128 seven times over on a 512-bit block, with 512-bit whitening before every layer and after the last.
- Format 5.2.0: DES eight times over, with 2048-bit whitening between layers.
- A tweak per block that is as wide as the block (512 or 2048 bits), so every block is encrypted by its own instance of the cipher.
- HMAC-SHA-512 authentication (512-bit key and tag), checked before decryption.
- CRC-32 check on e-mail output.
- Key phrase (Argon2i, or Argon2id on request, 2 GiB of memory, salted) or key file; one key file serves both formats.
- One phrase gives the same keys on every system, however it was typed (Unicode NFKC).
- Constant-time AES-128 and DES: no key- or data-dependent memory access or branch during encryption. The same holds for the phrase on its way to the key derivation.
- Linux, macOS and Windows (x86-64 and arm64), the same two file formats: files made on one system open on every other.
- Self-contained: AES-128, DES, SHA-512, HMAC, BLAKE2b, Argon2i, Argon2id and CRC-32 are implemented from their standards, with no external cryptographic library.
- Easy to use.
- Expensive to guess: every guess at a phrase costs 2 GiB of memory and about 7.5 seconds, or about 2 seconds for a file made with Argon2id. Encryption itself is slow, about 150 MB/s in format 5.3.0 and about 15 MB/s in format 5.2.0 (@sec:rd-2-5).

## Work, data and memory {#sec:intro-costs}

The strength of a cipher is usually given as one number: the amount of computation that the best known attack takes. A cipher is said to have 128 bits of security when that attack takes about $2^{128}$ operations, and most of the discussion of cryptography, in the community and in the standards alike, is about that number. It is the cost that an attacker can buy. More machines and more time give more computation, and a quantum computer gives more of it still.

An attack has two further costs, and this book gives all three for every attack that it treats (@sec:ac-2-1).

- **Work** is the computation that the attacker does himself.
- **Data** is the texts that the attack needs, encrypted under the key that is attacked. Only the machine of the key holder makes them, text by text, at its own speed. No machine of the attacker makes one.
- **Memory** is what has to be kept while the attack runs, and all of it has to exist at one time.

Data has decided more often than the single number suggests. The attack on DES that takes the least computation, linear cryptanalysis, needs $2^{43}$ known texts under one key, and it is the search through the $2^{56}$ keys, which needs a block or two, that became practical. A cipher with a block of 64 bits shows equal blocks after about $2^{32}$ blocks under one key, which is 32 GiB, whatever the length of its key: there the data sets the limit of the cipher, and that much data can be had.

**SillyDES puts its money on data as well as on work.** On the side of the work the scheme is conventional: a key of 512 bits and layers of a standard block cipher, AES-128 in format 5.3.0 and DES in format 5.2.0. The side of the data is in the way the layers are used. Every block of a file is encrypted by an instance of the cipher of its own: a tweak as wide as the block, made with HMAC-SHA-512 for that block alone, wraps the layers, and the salt and the IV are drawn anew for every encryption. An instance encrypts one block, once (@sec:ac-3).

Differential and linear cryptanalysis, slide attacks, period finding and the counts over structures all compare many texts that went through one instance of a cipher. A SillyDES file holds one such text for each instance. For these attacks the data is not costly in the deployed scheme. It does not exist, and no amount of work makes it. What is left is the search for the key, which costs work and nothing else.

The analysis in @part:security therefore looks at two things. The *bare core* is one fixed instance of the layers that an attacker may query at will. It is taken apart with every attack that was found, and each attack is costed in data, in memory and in work. The *deployed scheme* is the file format, and it is measured by what the format leaves of those attacks. The figures for the data do not raise the level that is stated for the scheme: that level is the cheapest attack of all, which is the key search. They say which attacks the format excludes, and what would be left to an attacker if an instance were ever used twice. They are the figures of the cheapest attacks found, not lower bounds.

A quantum computer lowers the work and not the data. Grover's algorithm takes the square root of a search, but the texts stay classical: the key holder's machine makes them one by one, and a quantum computation neither makes more of them nor gets by with fewer in a count. Only a machine that encrypts a superposition would change that, and a stored file is not such a machine.

A reader who is used to judging a cipher by its work alone is asked to keep the other two columns in view. [@Sec:a53-6-2; @sec:a52-6-2] put the three costs side by side for the two formats.

## How the project was made {#sec:intro-making}

SillyDES began in the early nineties as a program for DOS, as the preface tells. Its present form was written in 2026, and that work was done in an agentic way, with AI assistance. AI models worked as agents in the repository of the project, under the direction of the author: they wrote and changed the code, the tests and the documents, ran the builds and the measurements, and carried out the analysis.

The scheme was not designed in one step. It was made, analysed and updated in iterations. A construction was specified and implemented, the analysis took it apart and measured on the built program what can be measured, and what that showed went into the next construction. The two file formats that the program reads and writes are results of that loop, and the release history in @ch:release-history is its trace. Format 5.3.0, the one with the AES-128 layers, came out of a design study that compared three keyless mixings between the layers, for two to ten layers (@sec:a53-14-1).

[]{#sec:rd-lead}This has two consequences for the reader. The first is that the analysis in this book is the work of an AI model. The analysis of both formats was last done by Claude Fable 5.2 (Anthropic), working from the source code and from measurements that can be repeated ([@sec:a53-14; @sec:a52-14]). It is not an independent human review. The second is that the method shows in the project itself. The measurements behind the analysis are programs that anyone can run again, a statement that was checked against the built program is marked **(measured)**, and the rules under which the AI assistants work are part of the repository and are described with the rest of the maintenance in @sec:st-10.

## How to read this book {#sec:intro-reading}

The book has five parts, and each builds on the ones before it.

- @Part:program is for the user: how to get the program and run it for the first time, how keys work, and how the program is used from day to day.
- @Part:scheme describes the encryption scheme: why it is built the way it is, then the scheme of both formats in words, and then, for each format, one block on its way through the cipher in pictures.
- @Part:security is the security reasoning. It starts with what the program is meant to protect and what it is not, sets out the attacker and the three costs of an attack, gives the argument that holds for both formats, and then analyses the core of each format. The two chapters on the cores, [@ch:aes-core; @ch:des-core], are built alike, section for section, so that a subject is found in the same place in both.
- @Part:implementation describes the code: its structure, the cipher and the file formats as they are programmed, the platforms, the hardening, and how the project is built and maintained.
- @Part:verification says what the tests and the continuous integration check, and what they cannot show.

The appendices hold the release history, how to report a problem and how to verify a download, the licences, and the literature that the analysis cites.

Some conventions hold throughout.

- A file format is named after the release that introduced it. *Format 5.3.0* and *format 5.2.0* are the two formats. The program has a version of its own, the one on the title page, and reads and writes both.
- A cost is given as a power of two: $2^{256}$ operations, $2^{45}$ blocks.
- **(measured)** marks a statement that was checked against the built program. The experiments are listed at the end of the chapter on each core.
- A name in `this type` is a word of the command line, a name in the code or a file of the repository, whose address is on the page after the title.
