# Format 5.3.0 in pictures {#ch:pictures-530 tables="whole"}

@Sec:rd-4 describes the scheme in words. This chapter draws it for format 5.3.0 (AES-128 layers), the format that encryption writes unless the word `des` or the variable `SILLYDES_DES=1` asks for the other one. It draws the way from the key file or the phrase to the keys, and what happens to a single 64-byte block on its way from plaintext to ciphertext. The pictures show *where* every byte comes from and *where* it goes; the reasons why the construction is built this way are in @ch:aes-core for this format and in [@ch:attacker; @ch:argument] for what holds for both formats, and the code that does it is described in @part:implementation. All labels, sizes and offsets were read from `src/sillyaes_cipher.cpp`, `src/keys.cpp`, `src/container.cpp` and `src/armor.cpp`. Format 5.3.0 is frozen: a change to it needs a new format name and magic.

The chapter can be read next to the description in words: @sec:rd-4-2 has the thirteen steps of a block and the table of the keys, and @sec:rd-4-3 has what is written to the file. That description numbers the keys and the whitening values from 1; the pictures number them, and the layers, from 0, so key1 and whitening 1 of its step 1 are $k_0$ and $W_0$ here. SillyDES reads and writes two file formats: @ch:pictures-520 has the pictures of format 5.2.0 (DES layers), with the same sections in the same order, and @sec:v53-10 at the end of this chapter puts the two formats side by side.

The pictures are of two kinds. The first kind is drawn in fixed-width type: the layout of a file or of a message with the offsets of its fields, the block as a grid, and byte maps, in which a column is a byte, a piece or a word and the rows are the steps, read from top to bottom. @Sec:v53-0 has the terms and the glyphs of the byte maps. The second kind is a diagram of boxes and arrows, in which an arrow leads from what goes into a step to what comes out of it. The colours mean the same in every diagram but one, the picture of the quarter shuffle in @sec:v53-5-1, where a colour is a word. Where a diagram shows when something is computed, grey is what comes in, a pale blue is done once per file and amber for every block. Where it shows the path of a block, yellow is a whitening XOR, red is AES, or the whole core where it is drawn as one box, green is a quarter shuffle, and blue is the tweak and the chain. In all pictures `⊕` is XOR, `‖` joins two byte strings, `B` after a number is bytes, and an index follows an underscore, so `c_(i-1)` is the $c_{i-1}$ of the text.

In one line, for block number $i$:

```
c_i  =  Δ_i ⊕ W_7 ⊕ AES_k6( W_6 ⊕ M( … M( AES_k0( W_0 ⊕ m_i ⊕ c_(i-1) ⊕ Δ_i ) ) … ) )
```

Everything below unpacks that line.

## Vocabulary and glyphs {#sec:v53-0}

| Term | Meaning in this chapter |
|---|---|
| **block** | 64 bytes = 512 bits, the unit the whole cipher works on, and the size of one HMAC-SHA-512 output |
| **word** | 16 consecutive bytes of a block; the unit AES works on; there are 4, numbered 0..3 |
| **piece** | 4 consecutive bytes of a word, one column of its AES state; a word has 4, numbered 0..3; piece $p$ of word $w$ is bytes $16w + 4p$ to $16w + 4p + 3$ of the block |
| **quarter shuffle** $M$ | the step between the layers: piece $p$ of word $w$ goes to piece $p$ of word $w \oplus p$ |
| **layer** | one `⊕ W_l`, one AES-128 pass over all 4 words, and (except after the last) one quarter shuffle |
| $K$ | the 64 bytes that every key of a file is made from: the bytes of the key file, or 64 bytes of Argon2 output for a phrase |
| **core** $G$ | the seven layers and the last whitening: what `encrypt_block` does to a block |

Glyphs used in the byte maps:

```
m   plaintext byte              W   whitening byte  (fixed for the whole file)
c   chaining byte               Δ   tweak byte      (fixed for this block only)
    (previous ciphertext,       A   AES output byte
     or IV for block 0)         #   a whole piece
```

## Where block $i$ sits in the file {#sec:v53-1}

The ciphertext of a block is one field of the container. The first two sections draw the container, in its binary form and in its e-mail form; the third draws how the keys of a file are made, and the fourth the padding that fills the last block.

### The container {#sec:v53-1-1}

The container is the encrypted file: a header of four fields, the ciphertext blocks and the tag.

```
offset  0      4      8        24               88
        ┌──────┬──────┬────────┬────────────────┬────────┬────────┬───┬────────┬────────┐
        │ S D  │ logm │  salt  │       IV       │  c_0   │  c_1   │ … │  c_n   │  tag   │
        │05 30 │ t p v│  16 B  │      64 B      │  64 B  │  64 B  │   │  64 B  │  64 B  │
        └──────┴──────┴────────┴────────────────┴────────┴────────┴───┴────────┴────────┘
                        │              │            ▲
                        │              └────────────┘  chain value c_(-1); c_(i-1) for block i
                        └── goes into every key
```

Two header fields reach into the cipher: the **salt** is part of every HMAC message that makes a key of the file, and through the mask key it is in every whitening block and every tweak; the **IV** is the chain value of block 0. Block $i$ is encrypted after block $i-1$ because it needs $c_{i-1}$. Salt and IV are drawn at random for every file. How the salt goes into every key is in @sec:v53-1-3.

| Offset | Bytes | Field | Content |
|---|---|---|---|
| 0 | 4 | magic | `53 44 05 30`: `S`, `D`, the major version of the format, then minor × 16 + patch |
| 4 | 4 | KDF bytes | the log2 of the Argon2 memory in KiB, the passes `t`, the lanes `p`, the variant `v` (0 is Argon2id, 1 is Argon2i) |
| 8 | 16 | salt | random |
| 24 | 64 | IV | random; the chain value $c_{-1}$ |
| 88 | 64 for each block | $c_0 \dots c_n$ | the ciphertext blocks |
| after the last block | 64 | tag | HMAC-SHA-512 under the MAC key over every byte before it |

The header is 88 bytes. A message of $n$ bytes has $\lfloor n/64 \rfloor + 1$ blocks, so the smallest container, for a message of 0 to 63 bytes, is 88 + 64 + 64 = 216 bytes.

The four KDF bytes say what a phrase goes through:

| Keys from | Bytes 4 to 7 | Meaning |
|---|---|---|
| a phrase | `15 06 04 01` | Argon2i, 2^21 KiB = 2 GiB, 6 passes, 4 lanes |
| a phrase, with the word `argon2id` | `15 01 04 00` | Argon2id, 2 GiB, 1 pass, 4 lanes |
| a key file | `15 01 04 00` | no KDF runs; the bytes are covered by the tag like the rest of the header |

### The e-mail form {#sec:v53-1-2}

`act=em` writes the same container as text. The container and one end marker, the byte `FF`, are written three bytes to four characters; the tag lines name the format, and on decryption the magic of the container inside must be that of the format they name. This is `test/format-5.3.0/hello-phrase.sdes`, a container of 344 bytes:

```
                                                                    an empty line
*BEGIN SillyDES 5.3.0 message, valid char: 460                      N = 460 characters follow
                                                                    an empty line
IoE5A1I6106lOzl9jhof:T:JbkeAXdLSGLBj8Ri3bPxIdoMkCJVACWX0TR7g        60 characters = 45 bytes on a line
sLE3rAZaBf7V;VxshzfsMTjQf0EE085J4KzH:WLJU6sOKEDhbeZE8enkGMwf
  …                                                                 five more lines of 60
AJNaXglswTUPrEPqRl6z1AHq9uP86lCaju:B9gPz                            the last 40
                                                                    an empty line
*END SillyDES 5.3.0 message, CRC: 1700564774                        a CRC-32 over the 345 bytes, as a signed number
                                                                    an empty line
```

```
three bytes          aaaaaaaa bbbbbbbb cccccccc            most significant bit first
four characters      aaaaaa aabbbb bbbbcc cccccc           each a number 0..63

number                0 … 11           12 … 37     38 … 63
character             0 … 9  :  ;      A … Z       a … z
```

For a container of $n$ bytes the count is $N = \lceil 4(n+1)/3 \rceil$: 460 for the 344 bytes above, 290 for the smallest container. Everything from here on is about the binary container.

### From the key file or the phrase to the keys {#sec:v53-1-3}

Both ways in end in the same 64 bytes $K$. A key file holds them as eight lines of 16 hexadecimal digits, the same file for both formats. A phrase goes through Argon2 with the salt of the header, Argon2i by default and Argon2id with the word `argon2id`, and the 64 bytes of its output are $K$. From $K$ on there is one path: HMAC-SHA-512 under $K$ of a label and the salt gives the AES keys, the mask key, the MAC key and the mask of the length byte, and HMAC-SHA-512 under the mask key gives the whitening and the tweaks.

The four diagrams that follow go along that path. Grey is what comes in, blue is done once per file, amber for every block. The first diagram has the two ways to $K$:

```mermaid
---
config:
  flowchart:
    wrappingWidth: 400
---
flowchart LR
    kf["key file<br/>8 lines of 16 hex digits"]
    ph["phrase"]
    salt["salt<br/>16 B, random, in the header"]
    a2["Argon2i<br/>2 GiB, 6 passes, 4 lanes<br/>with the word argon2id:<br/>Argon2id<br/>2 GiB, 1 pass, 4 lanes"]
    K["K<br/>64 B"]
    kf -- "64 bytes" --> K
    ph --> a2
    salt --> a2
    a2 -- "64 bytes" --> K

    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    classDef src fill:#e5e7eb,stroke:#374151
    class kf,ph,salt src
    class a2,K once
```

The second has the ten HMAC calls under $K$, and what is kept of the output of each:

```mermaid
flowchart TD
    K["K<br/>64 B"]
    salt["salt<br/>16 B, random, in the header"]

    subgraph underK["HMAC-SHA-512 under K: 10 calls"]
        direction TB
        m1["SillyDES 5.3.0 aes ‖ salt ‖ l<br/>l = 0 … 6, one call per layer"]
        m2["SillyDES 5.3.0 mask ‖ salt"]
        m3["SillyDES 5.3.0 mac ‖ salt"]
        m4["SillyDES 5.3.0 pad ‖ salt"]
    end
    K --> m1
    K --> m2
    K --> m3
    K --> m4
    salt -.-> m1
    salt -.-> m2
    salt -.-> m3
    salt -.-> m4

    m1 -- "first 16 bytes of each" --> ak["k_0 … k_6<br/>7 AES-128 keys"]
    m2 -- "64 bytes" --> mk["K_mask<br/>mask key"]
    m3 -- "64 bytes" --> mac["K_mac<br/>MAC key"]
    m4 -- "first byte" --> lm["mask of the length byte"]

    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    classDef src fill:#e5e7eb,stroke:#374151
    class salt src
    class K,m1,m2,m3,m4,ak,mk,mac,lm once
```

The third has the calls under the mask key:

```mermaid
---
config:
  flowchart:
    wrappingWidth: 400
---
flowchart LR
    mk["K_mask<br/>mask key"]

    subgraph underM["HMAC-SHA-512 under K_mask"]
        direction TB
        wm["SillyDES 5.3.0 white ‖ j<br/>j = 0 … 7, one call each"]
        tm["SillyDES 5.3.0 tweak ‖ i<br/>i = block index, 8 bytes,<br/>most significant first<br/>one call per block"]
    end
    mk --> wm
    mk --> tm
    wm -- "64 bytes each" --> W["W_0 … W_7<br/>whitening"]
    tm -- "64 bytes" --> D["Δ_i<br/>tweak of block i"]

    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    classDef src fill:#e5e7eb,stroke:#374151
    class mk,wm,W once
    class tm,D per
```

The fourth has what the keys, the whitening and the tweak are used for, from the message to the container. The padding is the subject of @sec:v53-1-4, the mode of @sec:v53-3-2 and the core $G$ of @sec:v53-6.

```mermaid
---
config:
  flowchart:
    wrappingWidth: 400
---
flowchart TD
    lm["mask of the length byte"]
    ak["k_0 … k_6<br/>7 AES-128 keys"]
    W["W_0 … W_7<br/>whitening"]
    D["Δ_i<br/>tweak of block i"]
    mac["K_mac<br/>MAC key"]

    msg["message"] --> padn["padding<br/>of the last block"]
    lm --> padn
    padn --> mode["CBC with tweak<br/>around the core G"]
    ak --> mode
    W --> mode
    D --> mode
    mode --> body["c_0 … c_n"]
    body --> tag["tag<br/>HMAC under K_mac<br/>of header ‖ c_0 … c_n"]
    mac --> tag
    body --> cont["container<br/>header ‖ c_0 … c_n ‖ tag"]
    tag --> cont

    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    classDef src fill:#e5e7eb,stroke:#374151
    class msg src
    class lm,ak,W,mac,padn,tag,cont once
    class D,mode,body per
```

The six kinds of HMAC message, byte for byte; the whitening is the subject of @sec:v53-4 and the tweak of @sec:v53-3:

```
under K                                           bytes      what is kept of the 64 bytes of output

 ┌──────────────────────┬──────────┬─────┐
 │ "SillyDES 5.3.0 aes" │ salt     │  l  │           35      the first 16: k_l, for l = 0 … 6
 │ 18 bytes             │ 16 bytes │  1  │
 └──────────────────────┴──────────┴─────┘
 ┌───────────────────────┬──────────┐
 │ "SillyDES 5.3.0 mask" │ salt     │                35      all 64: K_mask
 │ 19 bytes              │ 16 bytes │
 └───────────────────────┴──────────┘
 ┌──────────────────────┬──────────┐
 │ "SillyDES 5.3.0 mac" │ salt     │                 34      all 64: K_mac
 │ 18 bytes             │ 16 bytes │
 └──────────────────────┴──────────┘
 ┌──────────────────────┬──────────┐
 │ "SillyDES 5.3.0 pad" │ salt     │                 34      the first byte: the mask of the length byte
 │ 18 bytes             │ 16 bytes │
 └──────────────────────┴──────────┘

under K_mask

 ┌────────────────────────┬─────┐
 │ "SillyDES 5.3.0 white" │  j  │                    21      all 64: W_j, for j = 0 … 7 (the whitening)
 │ 20 bytes               │  1  │
 └────────────────────────┴─────┘
 ┌────────────────────────┬─────────────────────┐
 │ "SillyDES 5.3.0 tweak" │ block index i       │    28      all 64: Δ_i, for every block (the tweak)
 │ 20 bytes               │ 8 bytes, big-endian │
 └────────────────────────┴─────────────────────┘
```

The labels differ in the word after the name of the format, so the keys are outputs of one function under $K$ at different inputs, and every bit of $K$ and of the salt goes into every one of them. The seven AES keys together are 112 bytes, more than $K$ has: a key of a layer is not a part of $K$ but a function of all of it. The phrase and Argon2 are the subject of @sec:ac-8.

### The padding of the last block {#sec:v53-1-4}

The message is filled up to whole blocks before the first block is encrypted, with 1 to 64 bytes, so the last block holds 0 to 63 bytes of the message. The fill is random. The last byte says how many bytes of the last block are data:

```
the last block before encryption, with cnt bytes of data (0 ≤ cnt ≤ 63)

byte      0 ………………………… cnt-1  cnt …………………………… 62       63
         ┌──────────────────┬────────────────────┬─────────────┐
         │ data             │ random fill        │ length byte │
         │ cnt bytes        │ 63 - cnt bytes     │ 1 byte      │
         └──────────────────┴────────────────────┴─────────────┘
                             ╰ padding: 64 - cnt bytes, 1 to 64 ╯

the length byte    bit     7   6   5   4   3   2   1   0
                         ┌───┬───┬───────────────────────┐
                         │ r │ r │          cnt          │      r: a random bit;  cnt: 0 to 63 in six bits
                         └───┴───┴───────────────────────┘
                   ⊕       the mask of the length byte, 8 bits: the first byte of HMAC under K with the label " pad"
```

| Message | Blocks | `cnt` | Padding |
|---|---|---|---|
| 0 bytes | 1 | 0 | 64 bytes: a whole block |
| 1 byte | 1 | 1 | 63 bytes |
| 63 bytes | 1 | 63 | 1 byte: the length byte alone |
| 64 bytes | 2 | 0 | 64 bytes: a whole block |
| 148 bytes (the message in `test/format-5.3.0/hello.bin`) | 3 | 20 | 44 bytes |

The mask of the length byte is one of the values made under $K$ in @sec:v53-1-3. On decryption the tag is checked first; then the blocks are decrypted, the last byte is XORed with the mask, its low six bits give `cnt`, and the 64 - `cnt` bytes of padding are wiped and cut off.

## The block as a grid of words and pieces {#sec:v53-2}

A block is best pictured as 4 rows (words) of 4 pieces. The word index is written in binary because the quarter shuffle sends piece $p$ to the word whose index is XORed with $p$.

```
word  index        piece 0          piece 1          piece 2          piece 3
 0    00            0  1  2  3       4  5  6  7       8  9 10 11      12 13 14 15
 1    01           16 17 18 19      20 21 22 23      24 25 26 27      28 29 30 31
 2    10           32 33 34 35      36 37 38 39      40 41 42 43      44 45 46 47
 3    11           48 49 50 51      52 53 54 55      56 57 58 59      60 61 62 63
```

Every whitening block and every tweak is one HMAC-SHA-512 output laid on this grid, byte 0 first. Inside a word, AES reads the 16 bytes as a state of four rows and four columns, filled column by column, so a piece is a column:

```
one word as the AES state (numbers are bytes of the word)

              column 0   column 1   column 2   column 3
   row 0          0          4          8         12
   row 1          1          5          9         13
   row 2          2          6         10         14
   row 3          3          7         11         15
              piece 0    piece 1    piece 2    piece 3
```

Three things act on this grid, and each respects it differently:

| Step | Touches | Crosses words? | Crosses pieces? |
|---|---|---|---|
| `⊕ W_l`, `⊕ Δ_i`, `⊕ c_(i-1)` | every byte, position for position | no | no |
| AES-128 with $k_l$ | one word at a time, all 16 bytes of it | no | yes, inside the word |
| $M$ (quarter shuffle) | pieces 1, 2 and 3 of every word, each as a whole | **yes**, to word $w \oplus p$ | no: piece $p$ stays piece $p$ |

The shuffle is therefore the only step that moves information between words, and it moves it only sideways, never to another piece number.

## The tweak $\Delta_i$ {#sec:v53-3}

This section draws the tweak in three steps: how its bytes are made, where they are used in the mode, and what of this is computed once per file and what for every block.

### How 64 tweak bytes are made {#sec:v53-3-1}

One HMAC-SHA-512 call gives the 64 bytes of the tweak. The message is the label and the block index.

```
HMAC message for Δ_i                     (28 bytes)

offset    0                        20                              28
         ┌────────────────────────┬───────────────────────────────┐
         │ "SillyDES 5.3.0 tweak" │ block index i                 │
         │ 20 bytes               │ 8 bytes, big-endian           │
         └────────────────────────┴───────────────────────────────┘

Δ_i  bytes    0 ………… 15  │  16 ………… 31  │  32 ………… 47  │  48 ………… 63
words         0          │  1           │  2           │  3
```

The HMAC key is the mask key $K_{mask}$, 64 bytes. The salt is not in the message: it is in $K_{mask}$, which is made from $K$ and the salt (@sec:v53-1-3). SHA-512 has a 128-byte block, so $K_{mask}$ is zero-padded, XORed with the two HMAC pad constants and absorbed once when the cipher is set up; each tweak call starts from a copy of those two states. A 28-byte message plus padding fits one SHA-512 block, and so does the 64-byte inner digest, so one call is exactly two compressions.

```mermaid
---
config:
  flowchart:
    wrappingWidth: 400
---
flowchart TD
    K["K_mask<br/>64 B, zero-padded to 128 B"]
    K --> ip["K_mask ⊕ 0x36 × 128"] --> inner["SHA-512 state <i>inner</i><br/>computed once per file"]
    K --> op["K_mask ⊕ 0x5c × 128"] --> outer["SHA-512 state <i>outer</i><br/>computed once per file"]
    inner -. "copy" .-> a["absorb 28-byte message<br/>1 compression"]
    a --> dg["64-byte inner digest"]
    outer -. "copy" .-> b["absorb inner digest<br/>1 compression"]
    dg --> b
    b --> out["the 64 bytes of Δ_i"]
    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    class K,ip,op,inner,outer once
    class a,dg,b,out per
```

Blue is done once per file, amber once per block.

### Where the tweak bytes land: the mode {#sec:v53-3-2}

The same 64 bytes are used twice: once mixed into the input together with the plaintext and the chain value, once XORed onto the output of the core. Byte $n$ of $\Delta_i$ always meets byte $n$ of the state; nothing is shifted. The box in the middle of the picture is the core $G$ of @sec:v53-6.

```
            byte  0   1   2   3   4   5   6   7   8  …   63
plaintext         m   m   m   m   m   m   m   m   m  …   m      m_i (padded)
chain value       c   c   c   c   c   c   c   c   c  …   c      c_(i-1), or IV when i = 0
tweak             Δ   Δ   Δ   Δ   Δ   Δ   Δ   Δ   Δ  …   Δ      Δ_i
                  ───────────────────────────────────────
core input        ⊕   ⊕   ⊕   ⊕   ⊕   ⊕   ⊕   ⊕   ⊕  …   ⊕      m ⊕ c ⊕ Δ at every byte
                  │   │   │   │   │   │   │   │   │       │
                  ▼   ▼   ▼   ▼   ▼   ▼   ▼   ▼   ▼       ▼
             ╔═══════════════════════════════════════════════╗
             ║  7 × [ ⊕ W_l, 4 × AES k_l ], M between, ⊕ W_7 ║   the core G
             ╚═══════════════════════════════════════════════╝
                  │   │   │   │   │   │   │   │   │       │
tweak again       Δ   Δ   Δ   Δ   Δ   Δ   Δ   Δ   Δ  …   Δ      the same Δ_i
                  ───────────────────────────────────────
ciphertext        c   c   c   c   c   c   c   c   c  …   c      c_i, also the chain value of block i+1
```

Written out, with the IV in the place of $c_{-1}$:

```
encryption    c_i  =  G( m_i ⊕ c_(i-1) ⊕ Δ_i ) ⊕ Δ_i
decryption    m_i  =  G⁻¹( c_i ⊕ Δ_i ) ⊕ Δ_i ⊕ c_(i-1)
```

Encryption, blocks 0 and 1:

```mermaid
flowchart TD
    iv["IV"] --> x0(("⊕"))
    m0["m_0"] --> x0
    d0a["Δ_0"] --> x0
    x0 --> g0["G"] --> y0(("⊕"))
    d0b["Δ_0"] --> y0
    y0 --> c0["c_0"]
    c0 --> x1(("⊕"))
    m1["m_1"] --> x1
    d1a["Δ_1"] --> x1
    x1 --> g1["G"] --> y1(("⊕"))
    d1b["Δ_1"] --> y1
    y1 --> c1["c_1"]
    c1 -.-> nx["chain value for block 2"]
    classDef core fill:#fecaca,stroke:#b91c1c
    classDef tweak fill:#bfdbfe,stroke:#1d4ed8
    class g0,g1 core
    class iv,m0,m1,d0a,d0b,d1a,d1b,x0,x1,y0,y1,c0,c1,nx tweak
```

Decryption of block $i$ needs $c_i$, $c_{i-1}$ and $\Delta_i$, and runs the core backwards:

```mermaid
flowchart TD
    ci["c_i"] --> x(("⊕"))
    da["Δ_i"] --> x
    x --> gi["G⁻¹"] --> y(("⊕"))
    db["Δ_i"] --> y
    cp["c_(i-1)<br/>(IV for i = 0)"] --> y
    y --> mi["m_i"]
    classDef core fill:#fecaca,stroke:#b91c1c
    classDef tweak fill:#bfdbfe,stroke:#1d4ed8
    class gi core
    class ci,da,db,cp,x,y,mi tweak
```

Because the mask sits on both sides, the pair $(\Delta_i, \Delta_i)$ turns the one core permutation into a different permutation for every block index; a block's own $\Delta_i$ never appears anywhere else in the file, and the salt in the mask key means it never appears in any other file either. What this buys is in [@sec:ac-6-1; @sec:ac-9].

### What is fixed per file and what changes per block {#sec:v53-3-3}

The diagram sorts what the cipher computes: in the upper box what is computed once per file, in blue, and in the lower box what is computed for every block, in amber.

```mermaid
---
config:
  flowchart:
    wrappingWidth: 400
---
flowchart TD
    subgraph file["computed once per file"]
        direction TB
        ak["k_0 … k_6<br/>7 AES-128 keys, 16 B each"]
        mk["K_mask, 64 B"]
        ak --> ks["7 AES key schedules<br/>11 round keys each"]
        mk --> H["Hmac512 pad states"]
        Wm["21-byte messages<br/>j = 0..7"]
        H --> W["W_0 … W_7<br/>8 × 64 B, 8 HMAC calls"]
        Wm --> W
    end
    subgraph blk["computed for every block i"]
        direction TB
        idx["block index i"] --> Tm["28-byte message"]
        Tm --> T["Δ_i, 64 B<br/>1 HMAC call"]
        prev["c_(i-1)"]
    end
    H --> Tm
    classDef once fill:#e0f2fe,stroke:#0369a1
    classDef per fill:#fef3c7,stroke:#b45309
    class ak,mk,ks,H,Wm,W once
    class idx,Tm,T,prev per
```

## The whitening $W_0 \dots W_7$ {#sec:v53-4}

The whitening is made exactly like the tweak, with one difference in the message: a one-byte number $j$ replaces the eight-byte block index, and the label says `white`. Eight calls fill eight 64-byte masks, once per file.

```
HMAC message for W_j                     (21 bytes)

offset    0                        20    21
         ┌────────────────────────┬─────┐
         │ "SillyDES 5.3.0 white" │  j  │
         │ 20 bytes               │  1  │
         └────────────────────────┴─────┘

                  words 0..3, bytes 0..63
W_0   (j = 0)    [ call 1 ]   XORed before AES k_0
W_1   (j = 1)    [ call 2 ]   before AES k_1
W_2   (j = 2)    [ call 3 ]   before AES k_2
W_3   (j = 3)    [ call 4 ]   before AES k_3
W_4   (j = 4)    [ call 5 ]   before AES k_4
W_5   (j = 5)    [ call 6 ]   before AES k_5
W_6   (j = 6)    [ call 7 ]   before AES k_6
W_7   (j = 7)    [ call 8 ]   after  AES k_6
```

Eight masks for seven AES layers: every AES pass is preceded by a mask, and the last one is also followed by one. Seen as a stack:

```
           Δ_i   ──┐
                   ├── input side
           W_0   ──┘
        AES k_0
           W_1
        AES k_1
           W_2
        AES k_2
           W_3
        AES k_3
           W_4
        AES k_4
           W_5
        AES k_5
           W_6
        AES k_6
           W_7   ──┐
                   ├── output side
           Δ_i   ──┘
```

Two details worth seeing in the picture: the four words of one AES pass read the same key $k_l$, while each of them has 16 bytes of $W_l$ of its own. And the whitening bytes are positional like the tweak: byte $n$ of $W_l$ meets byte $n$ of the state.

## The quarter shuffle $M$ {#sec:v53-5}

The quarter shuffle is the only step that moves information between words (@sec:v53-2). The three sections that follow draw what it does to one piece, which word gives which piece, and where it stands among the layers.

### One piece at a time {#sec:v53-5-1}

`quarter_shuffle` leaves piece 0 of every word where it is, and for $p$ = 1, 2, 3 exchanges piece $p$ of word $w$ with piece $p$ of word $w \oplus p$. With the four words named a, b, c, d and their pieces numbered:

```
                before                                 after
                piece 0    1    2    3                 piece 0    1    2    3
word 0   (a)          a0   a1   a2   a3      word 0          a0   b1   c2   d3
word 1   (b)          b0   b1   b2   b3      word 1          b0   a1   d2   c3
word 2   (c)          c0   c1   c2   c3      word 2          c0   d1   a2   b3
word 3   (d)          d0   d1   d2   d3      word 3          d0   c1   b2   a3
```

Read by columns, every piece number has its own exchange:

```
piece 0     stays                           w ⊕ 0 = w
piece 1     words 0 ↔ 1 and 2 ↔ 3           flips bit 0 of the word index
piece 2     words 0 ↔ 2 and 1 ↔ 3           flips bit 1
piece 3     words 0 ↔ 3 and 1 ↔ 2           flips both bits
```

```mermaid
flowchart TD
    %% Two rows of two boxes. The links without a line put piece 2 under piece 0 and piece 3
    %% under piece 1; the layout sets the boxes of a row from right to left in the order they are
    %% written, so piece 1 is written before piece 0 and piece 3 before piece 2.
    subgraph p1["piece 1 goes to word w ⊕ 1"]
        direction LR
        a01["word 0<br/>bytes 4..7"] --> b11["word 1"]
        a11["word 1<br/>bytes 20..23"] --> b01["word 0"]
        a21["word 2<br/>bytes 36..39"] --> b31["word 3"]
        a31["word 3<br/>bytes 52..55"] --> b21["word 2"]
    end
    subgraph p0["piece 0 stays"]
        direction LR
        a00["word 0<br/>bytes 0..3"] --> b00["word 0"]
        a10["word 1<br/>bytes 16..19"] --> b10["word 1"]
        a20["word 2<br/>bytes 32..35"] --> b20["word 2"]
        a30["word 3<br/>bytes 48..51"] --> b30["word 3"]
    end
    subgraph p3["piece 3 goes to word w ⊕ 3"]
        direction LR
        a03["word 0<br/>bytes 12..15"] --> b33["word 3"]
        a13["word 1<br/>bytes 28..31"] --> b23["word 2"]
        a23["word 2<br/>bytes 44..47"] --> b13["word 1"]
        a33["word 3<br/>bytes 60..63"] --> b03["word 0"]
    end
    subgraph p2["piece 2 goes to word w ⊕ 2"]
        direction LR
        a02["word 0<br/>bytes 8..11"] --> b22["word 2"]
        a12["word 1<br/>bytes 24..27"] --> b32["word 3"]
        a22["word 2<br/>bytes 40..43"] --> b02["word 0"]
        a32["word 3<br/>bytes 56..59"] --> b12["word 1"]
    end
    p0 ~~~ p2
    p1 ~~~ p3
    classDef w0 fill:#fef08a,stroke:#a16207
    classDef w1 fill:#bbf7d0,stroke:#15803d
    classDef w2 fill:#bfdbfe,stroke:#1d4ed8
    classDef w3 fill:#fecaca,stroke:#b91c1c
    class a00,a01,a02,a03,b00,b01,b02,b03 w0
    class a10,a11,a12,a13,b10,b11,b12,b13 w1
    class a20,a21,a22,a23,b20,b21,b22,b23 w2
    class a30,a31,a32,a33,b30,b31,b32,b33 w3
```

In each of the four boxes, on the left a piece where it is before the shuffle, on the right the word it is in afterwards; the colour is the word. So every word keeps 32 of its 128 bits and hands 32 to each of the other three words, and gets 32 back from each. Applying the shuffle twice restores the original, which is why decryption can reuse it unchanged.

### Which word gives which piece {#sec:v53-5-2}

After the shuffle, piece $p$ of word $w$ is the piece $p$ that word $w \oplus p$ had before it. Each cell names the word the piece comes from:

| After $M$ | piece 0 | piece 1 | piece 2 | piece 3 |
|---|---|---|---|---|
| **word 0** holds | word 0 | word 1 | word 2 | word 3 |
| **word 1** holds | word 1 | word 0 | word 3 | word 2 |
| **word 2** holds | word 2 | word 3 | word 0 | word 1 |
| **word 3** holds | word 3 | word 2 | word 1 | word 0 |

Every row and every column holds each word once: a word is made of one piece from each of the four words, and the four pieces with one number come from four different words. Because the shuffle is its own inverse, the same table read as "goes to" says where the pieces of a word end up. In bytes, with the numbers of @sec:v53-2:

```
after M: the byte that lies at each place (numbers are the places before M)

                   piece 0          piece 1          piece 2          piece 3
word 0              0  1  2  3      20 21 22 23      40 41 42 43      60 61 62 63
word 1             16 17 18 19       4  5  6  7      56 57 58 59      44 45 46 47
word 2             32 33 34 35      52 53 54 55       8  9 10 11      28 29 30 31
word 3             48 49 50 51      36 37 38 39      24 25 26 27      12 13 14 15
```

### Where the shuffle stands {#sec:v53-5-3}

The same shuffle stands between all layers; there is none before the first layer and none after the last, so seven layers have six shuffles:

```
position     before   after    after    after    after    after    after    after
             AES k_0  AES k_0  AES k_1  AES k_2  AES k_3  AES k_4  AES k_5  AES k_6
shuffle      (none)   M        M        M        M        M        M        (none)
```

One shuffle is enough to connect any word with any other, which is what @sec:v53-7 shows happening.

## One block through all layers {#sec:v53-6}

This section puts the tweak, the whitening and the quarter shuffle together: first the whole ladder, then one layer close up, then what a byte is made of after each step.

### The full ladder {#sec:v53-6-1}

The ladder is drawn in three parts, to be read one after the other from top to bottom. @Fig:v53-ladder-1 has the input of the core and layers 0 and 1, @fig:v53-ladder-2 has layers 2 to 4, and @fig:v53-ladder-3 has layers 5 and 6, the last whitening and the output of the core. A part ends with the box that the next part begins with, so `⊕ W_2` and `⊕ W_5` are each drawn twice. Colours: yellow for whitening XORs, red for AES, green for quarter shuffles, blue for the tweak and chain.

```{.mermaid #fig:v53-ladder-1 caption="The ladder of format 5.3.0, first part: the input of the core and layers 0 and 1"}
---
config:
  flowchart:
    wrappingWidth: 400
---
flowchart TD
    m["m_i<br/>plaintext block, 64 B"]
    cp["c_(i-1)<br/>previous ciphertext block<br/>(IV for i = 0)"]
    t1["Δ_i<br/>tweak, 64 B"]
    X0(("⊕"))

    subgraph L0["layer 0"]
        W0["⊕ W_0"] --> D0["AES k_0 on the 4 words"] --> S0["M &nbsp; quarter shuffle"]
    end
    subgraph L1["layer 1"]
        W1["⊕ W_1"] --> D1["AES k_1 on the 4 words"] --> S1["M &nbsp; quarter shuffle"]
    end
    W2["⊕ W_2"]

    m --> X0
    cp --> X0
    t1 --> X0
    X0 --> W0
    S0 --> W1
    S1 --> W2

    classDef white fill:#fef08a,stroke:#a16207
    classDef aes fill:#fecaca,stroke:#b91c1c
    classDef perm fill:#bbf7d0,stroke:#15803d
    classDef tweak fill:#bfdbfe,stroke:#1d4ed8
    class W0,W1,W2 white
    class D0,D1 aes
    class S0,S1 perm
    class m,cp,t1,X0 tweak
```

```{.mermaid #fig:v53-ladder-2 caption="The ladder of format 5.3.0, second part: layers 2 to 4"}
---
config:
  flowchart:
    wrappingWidth: 400
---
flowchart TD
    subgraph L2["layer 2"]
        W2["⊕ W_2"] --> D2["AES k_2 on the 4 words"] --> S2["M &nbsp; quarter shuffle"]
    end
    subgraph L3["layer 3"]
        W3["⊕ W_3"] --> D3["AES k_3 on the 4 words"] --> S3["M &nbsp; quarter shuffle"]
    end
    subgraph L4["layer 4"]
        W4["⊕ W_4"] --> D4["AES k_4 on the 4 words"] --> S4["M &nbsp; quarter shuffle"]
    end
    W5["⊕ W_5"]

    S2 --> W3
    S3 --> W4
    S4 --> W5

    classDef white fill:#fef08a,stroke:#a16207
    classDef aes fill:#fecaca,stroke:#b91c1c
    classDef perm fill:#bbf7d0,stroke:#15803d
    classDef tweak fill:#bfdbfe,stroke:#1d4ed8
    class W2,W3,W4,W5 white
    class D2,D3,D4 aes
    class S2,S3,S4 perm
```

```{.mermaid #fig:v53-ladder-3 caption="The ladder of format 5.3.0, third part: layers 5 and 6, the last whitening and the output of the core"}
---
config:
  flowchart:
    wrappingWidth: 400
---
flowchart TD
    subgraph L5["layer 5"]
        W5["⊕ W_5"] --> D5["AES k_5 on the 4 words"] --> S5["M &nbsp; quarter shuffle"]
    end
    subgraph L6["layer 6"]
        W6["⊕ W_6"] --> D6["AES k_6 on the 4 words"]
    end

    W7["⊕ W_7"]
    X1(("⊕"))
    t2["Δ_i<br/>the same tweak"]
    ci["c_i<br/>ciphertext block, 64 B"]
    nx["chain value for block i+1"]

    S5 --> W6
    D6 --> W7 --> X1
    t2 --> X1
    X1 --> ci
    ci -.-> nx

    classDef white fill:#fef08a,stroke:#a16207
    classDef aes fill:#fecaca,stroke:#b91c1c
    classDef perm fill:#bbf7d0,stroke:#15803d
    classDef tweak fill:#bfdbfe,stroke:#1d4ed8
    class W5,W6,W7 white
    class D5,D6 aes
    class S5 perm
    class t2,X1,ci,nx tweak
```

Twenty-one operations separate the core's input from its output: eight whitening XORs, seven AES passes and six shuffles. The two tweak XORs sit outside that, and the chain XOR is folded into the first of them.

### One layer, close up {#sec:v53-6-2}

Take one word $w$ of the state as it enters layer $l$. The whitening byte and the AES input line up byte by byte; the AES output does not: every output byte depends on all sixteen input bytes and on the 128 key bits.

```
                       piece:   0             1             2             3
                       byte:    0  1  2  3    4  5  6  7    8  9 10 11   12 13 14 15
state entering layer l          s  s  s  s    s  s  s  s    s  s  s  s    s  s  s  s     s = result of the previous shuffle
whitening W_l, word w     ⊕     W  W  W  W    W  W  W  W    W  W  W  W    W  W  W  W     byte 16w+n of W_l
                                ────────────────────────────────────────────────────
AES input                       x  x  x  x    x  x  x  x    x  x  x  x    x  x  x  x     x = s ⊕ W, byte by byte
                                ╰──────────────────── AES-128 k_l ─────────────────╯     one 128-bit encryption
AES output                      A  A  A  A    A  A  A  A    A  A  A  A    A  A  A  A     every A depends on all sixteen x
                                                                                         and on k_l; nothing lines up any more
M on word w                     stays         to word w⊕1   to word w⊕2   to word w⊕3    each piece as a whole
```

Seen across the block, for any layer but the last. Each `[AES]` is one 128-bit encryption of one word; each `W` is the 16-byte strip of the mask that lies on that word.

```
word            0        1        2        3
⊕ W_l           W        W        W        W
AES k_l       [AES]    [AES]    [AES]    [AES]        the same key four times
M  piece 0      ·        ·        ·        ·          stays
   piece 1      ╰────────╯        ╰────────╯          0↔1, 2↔3
   piece 2      ╰─────────────────╯                   0↔2
                         ╰─────────────────╯          1↔3
   piece 3      ╰──────────────────────────╯          0↔3
                         ╰────────╯                   1↔2
```

The four words of a layer go through the same AES permutation: two words whose AES inputs are equal have equal outputs, at every layer, which `tools/aes_structure.cpp` measures on the cipher. What follows from one key for a layer is in @sec:a53-6-2.

### What a byte is made of, step by step {#sec:v53-6-3}

Following one position $(w, n)$ (word $w$, byte $n$ of the word, which lies in piece $p = \lfloor n/4 \rfloor$) down the ladder, this is what the byte there is a function of. Each AES pass resets the picture to "everything in this word".

| After | Byte at $(w, n)$ depends on |
|---|---|
| input XOR | $m_i$, $c_{i-1}$ and $\Delta_i$ at the same position $(w, n)$ |
| $\oplus W_0$ | the above, plus $W_0[16w + n]$ |
| AES $k_0$ | all sixteen bytes of word $w$ as they entered AES, and $k_0$ |
| $M$ | the AES-$k_0$ output of word $w \oplus p$: the byte came from position $(w \oplus p, n)$ |
| $\oplus W_1$, AES $k_1$ | all of word $w$: which, through the shuffle, means one piece of each of the four AES-$k_0$ outputs |
| … | each shuffle brings in the other three words, each AES pass merges the word |
| AES $k_6$ | all of word $w$ at the input of layer 6 |
| $\oplus W_7$ | the above, plus $W_7[16w + n]$ |
| $\oplus \Delta_i$ | the above, plus $\Delta_i[16w + n]$; this is $c_i[16w + n]$ |

The whitening and tweak bytes are always *added at the same position*; the AES bytes are always *replaced by a function of their whole word*; the shuffled bytes are always *moved as a piece, a quarter of the word staying and three quarters coming from the three partners*.

## Following one plaintext byte {#sec:v53-7}

Start with byte 0 of the block (word 0, piece 0) and ask which pieces know anything about it as the layers go by. AES $k_0$ turns "one byte of this word" into "all 128 bits of this word". The first shuffle leaves one piece of that word where it is and hands one to each of the other three words, and from then on every AES pass turns "a piece of this word" into "all of this word".

```
                          word 0     word 1     word 2     word 3
piece                     0 1 2 3    0 1 2 3    0 1 2 3    0 1 2 3     words  pieces
input ⊕ c ⊕ Δ             B . . .    . . . .    . . . .    . . . .       1      1     input of layer 0
⊕ W_0, AES k_0            # # # #    . . . .    . . . .    . . . .       1      4
M                         # . . .    . # . .    . . # .    . . . #       4      4     input of layer 1
⊕ W_1, AES k_1            # # # #    # # # #    # # # #    # # # #       4     16
M                         # # # #    # # # #    # # # #    # # # #       4     16     input of layer 2
⊕ W_2 … AES k_6, ⊕ W_7    # # # #    # # # #    # # # #    # # # #       4     16     stays full

  B  the byte itself, in this piece     #  the whole piece, all 32 bits     .  nothing
```

Reading the right-hand columns at the inputs of layers 0 to 6: 1 4 4 4 4 4 4 words and 1 4 16 16 16 16 16 pieces. One shuffle reaches every word, because a word hands a piece to each of the other three: all 4 words are touched when the state enters layer 1 and all 512 bits depend on the byte when it leaves; layers 2 to 6 work on a state that depends on the byte everywhere. The same table holds for a single *bit* instead of a byte, because AES $k_0$ spreads a bit over its word as it does a byte, and starting from any other word $w$ gives the same table with the pieces at the input of layer 1 in the words $w \oplus p$. Decryption is the same picture from the other end. `test_primitives` checks on the cipher that one changed bit, or a change confined to one word, changes all four words of the output, in both directions.

`tools/aes_structure.cpp` (target `check_analysis`) follows pairs of texts through the layers of the real cipher, 400 random instances for each fact. A pair that differs after AES $k_0$ in all four pieces of one word, as a changed plaintext byte gives, differs in all four words at the input of layer 1, as in the table above. A pair that differs after AES $k_0$ in one piece only runs one layer behind:

```
two texts that differ in one word, and after AES k_0 in piece p of word w only (drawn for w = 0, p = 1)

                          word 0     word 1     word 2     word 3
piece                     0 1 2 3    0 1 2 3    0 1 2 3    0 1 2 3     words  pieces
core input                # # # #    . . . .    . . . .    . . . .       1      4     input of layer 0
⊕ W_0, AES k_0            . # . .    . . . .    . . . .    . . . .       1      1
M                         . . . .    . # . .    . . . .    . . . .       1      1     input of layer 1: piece p of word w ⊕ p
⊕ W_1, AES k_1            . . . .    # # # #    . . . .    . . . .       1      4
M                         . # . .    # . . .    . . . #    . . # .       4      4     input of layer 2
⊕ W_2, AES k_2            # # # #    # # # #    # # # #    # # # #       4     16
M                         # # # #    # # # #    # # # #    # # # #       4     16     input of layer 3
⊕ W_3 … AES k_6, ⊕ W_7    # # # #    # # # #    # # # #    # # # #       4     16     stays full

  #  a piece in which the two texts differ     .  a piece in which they are equal
```

At the inputs of layers 0 to 6 that is 1 1 4 4 4 4 4 words and 4 1 4 16 16 16 16 pieces, which is what the tool measures. It makes such a pair from the key of layer 0 and one word of $W_0$: two outputs of AES $k_0$ that differ in one piece, taken back through AES $k_0$ and the whitening to two inputs of the core.

The same shuffle seen from the ciphertext: word $v$ of the output of the core is made by AES $k_6$ from one piece of each word that AES $k_5$ gives, piece $p$ of word $v \oplus p$, which is row $v$ of the table in @sec:v53-5-2. The tool measures that as well: two texts that agree after AES $k_5$ in exactly those four pieces agree in word $v$ of the output and in no other, and two texts that agree after AES $k_5$ in one whole word and nowhere else agree in no word of the output. What these facts mean for the bare core is in [@sec:a53-4; @sec:a53-6-2].

## Inside one AES box {#sec:v53-8}

Each red box in @sec:v53-6 is 4 copies of the diagram in @fig:v53-box, one per word, all with the same key schedule. The schedule is prepared once per file. In the code the 4 copies run at once: `Aes128::layer` takes the whole 64-byte block. Its portable code is bitsliced, holding bit $k$ of all 64 bytes in one 64-bit value, so one boolean operation advances all 64 bytes by one gate, the S-box is a circuit of 113 gates rather than a table, and ShiftRows and MixColumns are shifts and XORs of those values. Where the build has them (the CMake option `SILLYDES_HW_AES`) and the CPU has them, the AES instructions of the CPU run instead: AES-NI on x86-64, the ARMv8 Cryptography Extensions on arm64. Both give the same bytes. The picture is the same; only the order of evaluation differs.

```{.mermaid #fig:v53-box caption="One AES box: the key schedule, made once for a file, and the rounds for one word"}
---
config:
  flowchart:
    wrappingWidth: 400
---
flowchart TD
    subgraph key["key schedule, once per file"]
        direction TB
        k["k_l &nbsp; 16 bytes"] --> ex["key expansion of FIPS 197<br/>10 steps, each from<br/>the round key before it"]
        ex --> rk["RK_0 … RK_10<br/>16 bytes each, RK_0 = k_l"]
    end
    subgraph word["per 16-byte word"]
        direction TB
        x["x &nbsp; 16 bytes"] --> a0["AddRoundKey RK_0"]
        a0 --> r1["round 1 with RK_1"] --> r2["round 2 with RK_2"] --> dots["…"] --> r9["round 9 with RK_9"]
        r9 --> r10["round 10 with RK_10<br/>without MixColumns"] --> y["A &nbsp; 16 bytes"]
    end
    rk --> a0
    rk --> r1
    rk --> r2
    rk --> r9
    rk --> r10
    classDef aes fill:#fecaca,stroke:#b91c1c
    classDef once fill:#e0f2fe,stroke:#0369a1
    class x,a0,r1,r2,dots,r9,r10,y aes
    class k,ex,rk once
```

One round works on the state of @sec:v53-2, four rows and four columns of bytes:

```
SubBytes       every byte through the S-box                                  16 bytes, each on its own
ShiftRows      row r moves r columns to the left                             the 4 bytes of a column, a piece,
                                                                             go to 4 different columns
MixColumns     every column is multiplied by a fixed matrix over GF(2^8)     4 bytes in, 4 bytes out; not in round 10
AddRoundKey    ⊕ RK_r                                                        position for position
```

After two rounds every byte of the state depends on all sixteen input bytes; after ten every output bit depends on every input bit and on every one of the 128 key bits, which is what the `#` cells in @sec:v53-7 rely on. Decryption runs the inverse steps with the round keys in the opposite order. Why the layer cipher is AES-128, and what is known about it, is in @sec:a53-11.

## Work per block and per file {#sec:v53-9}

The picture counts the operations: those for one block, and those that are done once for a file, before the first block and after the last.

```
per 64-byte block
  AES calls          ████████████████████████████   28   (7 layers × 4 words)
  HMAC-SHA-512       █                               1   (Δ_i; 2 SHA-512 compressions)
  64-byte XORs       ███████████                    11   (W_0 … W_7, Δ_i in, Δ_i out, chain)
  quarter shuffles   ██████                          6

per file, before the first block
  HMAC-SHA-512 under K         10   (7 AES keys, K_mask, K_mac, the mask of the length byte)
  AES key schedules             7
  HMAC-SHA-512 under K_mask     8   (W_0 … W_7)
  HMAC pad states               2   for each of K, K_mask and K_mac (inner and outer)

per file, after the last block
  HMAC-SHA-512 under K_mac      1   (the tag, over the header and all blocks)
```

One bar cell is one operation. A block costs 28 AES calls for 64 bytes, 0.4375 for a byte. Measured with a key file on an Intel Core Ultra 7 265 under Linux with program 5.4.0: 16 MiB take 0.15 s each way on one core, about 110 MB/s, and 0.11 s, about 150 MB/s, where threads compute the tweaks ahead; 0.71 s to encrypt and 0.83 s to decrypt with the portable AES code (`-DSILLYDES_HW_AES=OFF`).

## The two formats side by side {#sec:v53-10}

The program reads both formats and writes either. The scheme around the core is the same in both: CBC with a per-block tweak, a random salt and IV, whitening, tweak and tag from HMAC-SHA-512, Argon2 for a phrase.

The comparison is in three tables. The first has the format as a whole and its core:

| | Format 5.3.0 (AES-128 layers) | Format 5.2.0 (DES layers) |
|---|---|---|
| Written | when nothing asks, or with the word `aes` | with the word `des` or `SILLYDES_DES=1` |
| Magic | `53 44 05 30` | `53 44 05 20` |
| Name in the labels and the e-mail tag lines | `SillyDES 5.3.0` | `SillyDES 5.2.0` |
| Block | 64 bytes = 512 bits | 256 bytes = 2048 bits |
| Word, the unit of the layer cipher | 16 bytes; 4 in a block | 8 bytes; 32 in a block |
| Layers | 7 | 8 |
| Layer cipher | AES-128, one 128-bit key for a layer | DES, one key of 8 bytes for a layer, of which DES reads 56 bits |
| Layer cipher calls for a block | 28, 0.4375 for a byte | 256, 1 for a byte |
| Mixing between the layers | the quarter shuffle: piece $p$ (4 bytes) of word $w$ goes to word $w \oplus p$; the same after each layer but the last, none before the first | the nibble swap: half of every byte goes to the word a stride away; $P_{256}$ before the first layer, then strides 1, 2, 4, 8, 16, 1, 2 after layers 0 to 6 |
| Words that one changed plaintext bit reaches at the input of layers 0, 1, 2, … | 1, 4, 4, …: all 4 from layer 1 on | 1, 2, 4, 8, 16, 32, …: all 32 from layer 5 on |

The second has the keys, the whitening and the tweak:

| | Format 5.3.0 (AES-128 layers) | Format 5.2.0 (DES layers) |
|---|---|---|
| $K$ | the 64 bytes of the key file, or 64 bytes of Argon2 output | the 64 bytes of the key file, or the first 64 of 128 bytes of Argon2 output |
| Layer keys | the first 16 bytes of HMAC under $K$ of `SillyDES 5.3.0 aes`, the salt and the layer number: 7 calls | the eight keys of 8 bytes that make up $K$ |
| Key of the HMAC for whitening and tweak | $K_{mask}$ = HMAC under $K$ of `SillyDES 5.3.0 mask` and the salt | $K$ |
| Whitening | $W_0 \dots W_7$, 8 × 64 bytes; message of 21 bytes: label, $j$ | $W_0 \dots W_8$, 9 × 256 bytes; message of 38 bytes: label, salt, $j$, slice |
| HMAC calls for the whitening, per file | 8 | 36 |
| Tweak | 64 bytes; message of 28 bytes: label, block index | 256 bytes; message of 45 bytes: label, salt, block index, slice |
| HMAC calls for the tweak, per block | 1 | 4 |
| MAC key | HMAC under $K$ of `SillyDES 5.3.0 mac` and the salt | key file: HMAC under $K$ of `SillyDES 5.2.0 mac`; phrase: the last 64 of the 128 bytes of Argon2 output |

The third has the file, the phrase and the speed:

| | Format 5.3.0 (AES-128 layers) | Format 5.2.0 (DES layers) |
|---|---|---|
| Header | 88 bytes: magic 4, KDF bytes 4, salt 16, IV 64 | 280 bytes: magic 4, KDF bytes 4, salt 16, IV 256 |
| IV | 64 bytes | 256 bytes |
| Padding | 1 to 64 bytes, random fill; the last byte holds the count of data bytes of the last block (0 to 63) in its low six bits and two random bits above them, XORed with a mask | 1 to 256 bytes, random fill; the last byte is the count of data bytes of the last block (0 to 255), XORed with a mask |
| Mask of the length byte | the first byte of HMAC under $K$ of `SillyDES 5.3.0 pad` and the salt | an XOR over the bytes of $K$ |
| Tag | 64 bytes, HMAC-SHA-512 over header and blocks | the same |
| Container for a message of 1 byte | 216 bytes = 88 + 64 + 64 | 600 bytes = 280 + 256 + 64 |
| A phrase | Argon2i by default (2 GiB, 6 passes, 4 lanes), Argon2id with the word `argon2id` (2 GiB, 1 pass, 4 lanes) | the same |
| 16 MiB with a key file, each way, on the machine of @sec:v53-9 | 0.11 s | 1.10 s |

For why the layers are arranged like this and how far the mixing carries, read @ch:aes-core; for what the whitening and tweak buy, [@sec:ac-3; @sec:ac-9]. For the functions behind each box, `derive_keys_530`, `encrypt_block`, `tweak`, `cbc_encrypt`, `quarter_shuffle`, `pad64` and the `SillyAesCipher` constructor, read @part:implementation, `src/keys.cpp` and `src/sillyaes_cipher.cpp`.
