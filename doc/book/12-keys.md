# Keys {#sec:rd-7}

The first run in @sec:rd-1-first-run took its keys from a sample key file, which is public. This chapter is about the keys for real data.

There are two sorts of keys: a key file with eight random keys, or a phrase from which the keys are derived. Both work with both formats. Everything that matters about choosing and handling them is in this chapter: the key file and the DES keys that the program refuses, the phrase, the way from a phrase to the keys and the choice of a phrase, and the handling of both.

## Key file {#sec:rd-7-key-file}

A key file is named on the command line with `key=`:

```sh
key=sample.key
```

Examine the file `sample.key` to see how to construct a key file. It's an ASCII file with eight 64-bit keys in hexadecimal: eight lines of 16 hexadecimal digits, 64 bytes in all. There is one key file format, and the same key file serves both file formats. Format 5.2.0 uses the eight keys as the keys of its eight DES layers, and all 512 bits for the whitening, the tweak and the tag. Format 5.3.0 uses the 64 bytes as one 512-bit key of HMAC-SHA-512, from which the AES keys and every other key of a file are made (@sec:rd-4-2).

Fill the key file with random values; eight random keys give the cipher its full 512 bits, and keys typed by hand have far fewer. On Linux and macOS this command makes a key file from `/dev/urandom`:

```sh
(umask 077; od -An -v -tx1 -N64 /dev/urandom | tr -d ' \n' | fold -w16 | tr a-f A-F > my.key)
```

`od` reads 64 random bytes and prints them as 128 hexadecimal digits, `tr -d` takes the spaces and line ends out, `fold` cuts the digits into eight lines of 16, and the last `tr` makes the letters capitals (the program takes both). `umask 077` gives the new file mode 0600, so that only you can read it, and the parentheses keep the mask of your shell as it is. The file has this form (an example of the form, not a key to use):

```text
5C16DFEC3D0C4E57
313C6151FF58E489
5FECDC2CC6AE39ED
8BABF833B6FB709B
94544958ADDEF927
7BD8552C51CF1C43
B07240EB2AA460FC
6EE1FF126768CD44
```

Give every key file a name of its own: the command replaces a file `my.key` that is already there, and the files encrypted with the old keys cannot be opened after that; a file that is replaced also keeps its old mode. On Windows, take 128 random hexadecimal digits from a password manager and write them as eight lines of 16. In format 5.2.0 a random key file holds a weak DES key (below in this section) with a chance of about $2^{-45}$; encryption then stops with level 16, and a new key file is the answer.

Keep the key file where only you can read it, and keep a copy in a safe place: without it the files cannot be opened.

On Linux and macOS the program warns when the mode of the key file lets other users read it (the read bit of the group or of all others):

```text
WARNING: other users can read the key file: my.key
```

It is a warning on the error stream, not an error: the run goes on and the level at its end is the same. `chmod 600 my.key` makes the file yours alone; if others may have read it, make a new key file and encrypt with that. The warning follows the mode that the system reports for the file, not that of its folder, and a file system without such modes (FAT, some network mounts) can report a file as readable by all whatever you do. On Windows, who may read a file is in its access list, which the program does not examine, so there is no warning.

The lines of a key file may end in LF, CR LF or CR, and it may start with a byte order mark or be UTF-16 with one, as some editors and shells on other systems write it. A key file written by Windows PowerShell 5.1 with `>` is UTF-16 with a byte order mark, which the program reads; so is one from PowerShell 7 (UTF-8) or a Windows editor.

**Weak keys.** This concerns format 5.2.0 only. AES-128 has no keys that the program refuses, so encrypting in format 5.3.0 has no such check, also when the key file holds one of the keys below. DES has keys that behave badly because their round keys repeat: 4 weak keys (one round key; encrypting twice gives back the plaintext), 12 semi-weak keys (two round keys; six pairs that undo each other) and 240 keys with only four different round keys, each used four times, among them the 48 "possibly weak" keys of the published lists. The program refuses all 256 (an exhaustive search of the DES key schedule finds no other key with four or fewer round keys). DES ignores the lowest bit of every byte, so each of them has 256 spellings, and the program ignores those bits too.

Encrypting in format 5.2.0 with a key file in which one of the eight keys is such a key stops with level 16 before anything is written; the message does not say which key it was. The same check applies to the eight keys that a phrase gives, after the key derivation: the chance is about $2^{-45}$ per file, and since every run uses a new salt the answer is to run again.

**`allowweak` is for research only** (studying the cipher with weak keys, test vectors, reproducing an old file) and must never be used for data you want to protect. To use it, put the word `allowweak` on the command line (in any position, at most once) or set `SILLYDES_ALLOW_WEAK=1` in the environment (exactly `1`; either one is enough), with a key file or a phrase. The word belongs to `des`: when encrypting in format 5.3.0 it is error 10, and the variable is ignored there. Decrypting never checks: a file that was made with a weak key before this check existed, or with `allowweak`, opens without either.

The whitening between the layers and the tweak depend on all 512 key bits, so a weak key does not make the cipher collapse (@sec:a52-5-3), but a key like that is never a good choice.

**NEVER use `sample.key` for real data.** It is published together with this program, so anyone can decrypt what you encrypt with it. It is meant for the demonstration in @sec:rd-1-first-run only.

## Phrase {#sec:rd-7-phrase}

Put `phrase` on the command line instead of `key=` (and, if you want the program to refuse to run when the 2 GiB table could be swapped out, `requirelock` after it; @sec:rd-8). The program prompts for a phrase of 20 to 1000 characters. The keys are derived with Argon2 (RFC 9106), a slow function that needs 2 GiB of memory, and a random salt, so the same phrase gives different keys for every file and every guess costs an attacker that memory as well. This is the same in both formats. If the machine cannot provide 2 GiB, the program stops with error 7 rather than running with less (@sec:rd-9 says how each system decides that). The time that the derivation takes passes again when a file is opened.

**Argon2i and Argon2id.** The program has two variants of Argon2, and a file says in its header which one made its keys:

- **Argon2i** with 2 GiB of memory, 6 passes and 4 lanes. It is the default, in both formats. The word `argon2i` on the command line when you encrypt, or `SILLYDES_ARGON2I=1` in the environment, asks for it by name.
- **Argon2id** with 2 GiB of memory, 1 pass and 4 lanes. It is about four times faster. To use it, put the word `argon2id` on the command line when you encrypt, or set `SILLYDES_ARGON2ID=1` in the environment (exactly `1`).

A word goes before a variable, and when both variables are set and no word is given, Argon2i is used. `argon2i` together with `argon2id` is error 9.

Deriving the keys with Argon2id takes about 2 seconds on Linux and on a Mac with Apple silicon and 3 to 6 seconds on the other systems that have been measured (Windows, an Intel Mac). Argon2i takes about four times as long: 7.5 seconds against 1.8 on a recent Linux PC.

Argon2id reads memory at places that depend on the phrase during most of its run, and on a machine where other, untrusted code runs at the same time on the same processor (a shared server, a virtual machine on shared hardware, a CI runner, a workstation with other users) such a program can watch the processor cache and use what it sees to test guesses of the phrase. Argon2i addresses memory independently of the phrase from beginning to end, so there is nothing to watch; the price is the longer run, and less resistance to attacks that trade time for memory, which the extra passes make up for (RFC 9106 section 7).

Argon2id is what RFC 9106 recommends, and on a machine that only you use, where no such program runs, `argon2id` saves the time. Argon2i does not help against whoever controls the machine itself (the administrator, the hypervisor), who can read the phrase and the table from memory. Before Argon2 the phrase is brought into its canonical form (below), and that is done in the same steps and with the same memory accesses for every phrase of one length, whatever its characters: such a program can learn how long the phrase is and nothing else about it (@sec:ac-8).

Which variant a file uses is written in its header and is checked with the rest of it, so opening a file takes no word and no variable (a word or a variable given when decrypting is ignored). The header is read before the file can be checked, so the program runs a phrase only through the two derivations above, the ones that encryption writes: a file whose header asks for anything else (less memory, other passes or lanes) is error 13, and the phrase is not used for it.

A file can name either of the two, and a file made with `argon2id` is opened with Argon2id. A file of format 5.2.0 whose keys were made with Argon2i opens in release 5.2.2 and later; releases 5.2.0 and 5.2.1 stop with error 13 on it, and they open a file of format 5.2.0 made with `argon2id`. With `key=` there is no phrase to derive keys from: `argon2i` and `argon2id` are error 10 when encrypting, the variables are ignored.

On a terminal the phrase is read with the echo off and, when encrypting, asked twice; from a pipe or a file it is read as it comes, and in a Windows console as Unicode text. If the echo of the terminal cannot be switched off, the program reads nothing and stops with error 10.

Before the keys are derived, the phrase is brought into one canonical form, so that the same phrase gives the same keys whatever system, keyboard, terminal or pipe it comes from:

- The line ending (LF or CR LF) and trailing spaces are not part of the phrase. Leading spaces are.
- The phrase must be valid UTF-8 and must not hold a control character, such as a tab or what an arrow key sends. Otherwise it is refused, for encryption and for decryption alike, before anything is derived: on a terminal the program asks again, otherwise it stops with error 10.
- Characters that can be entered in more than one way become one (Unicode normalisation form NFKC, Unicode 18.0.0): an accented letter typed as one character or as a letter followed by its accent, full-width and half-width forms, no-break and other spaces, ligatures.
- Invisible characters are removed: zero width spaces and joiners, soft hyphens, direction marks, variation selectors, a byte order mark.
- The phrase must hold at least 20 and at most 1000 characters, counted after all this, as characters and not as bytes. A phrase with fewer or with more is refused in the same way as one that is not valid UTF-8. So is a line of more than 16000 bytes, whatever it holds: that is 16 bytes for every character a phrase may have.

What stays different: upper and lower case, and characters that only look alike, such as straight and curly quotes, a hyphen and a dash, or a Latin and a Cyrillic letter. When a phrase is piped in, the pipe must carry UTF-8; a shell that converts the phrase to another character set before SillyDES sees it gives another phrase, and SillyDES cannot tell. A phrase of random printable ASCII characters avoids all of this.

Where a phrase is piped in, the pipe decides whether it arrives intact:

- **Linux and macOS:** a UTF-8 terminal and shell pipe UTF-8, which is what the program wants.
- **Windows PowerShell 5.1** (`powershell.exe`) pipes ASCII to a program by default, so every other character becomes a `?` and the program derives the keys of another phrase, with no error. Such a file does not open with the real phrase. Set `$OutputEncoding = New-Object System.Text.UTF8Encoding $false` first, or use PowerShell 7 (`pwsh`), which pipes UTF-8. Typing the phrase at the prompt avoids the problem, and so does a phrase of ASCII only.
- **Windows `cmd.exe`** pipes in the code page of the console: run `chcp 65001` first. Under another code page the bytes are not valid UTF-8 and the program refuses the phrase with error 10, so there is no wrong key, only an error.
- **Windows terminals:** the console is supported (tested through a pseudo-console, which Windows Terminal uses as well). A terminal that presents standard input as a plain pipe (for example mintty without a pseudo-console) shows the phrase as it is typed and does not ask twice; the keys are still right.
- In a Windows console, Ctrl+Z at the start of a line ends the input, as Ctrl+D does in a Unix terminal; either gives error 10 when no phrase was typed.

Characters assigned in Unicode after version 18.0.0 are not folded, and the folding stays as it is for the whole of formats 5.2.0 and 5.3.0.

**The phrase is the weak point of the system, because a person chooses it.** The cipher cannot be stronger than the phrase, and a phrase a person can remember follows the patterns of a language, which is exactly what a guessing program tries first: ordinary text carries only 1 to 1.5 bits per character, so a 20-character sentence is worth 20 to 30 bits and even a long one stays far below the cipher. Typing errors, reuse of a phrase from elsewhere, and writing it down where it can be found are the other usual ways a phrase fails, and no cipher fixes them.

**So: let a password manager generate a random string, store it there, and use that as the phrase.** The 20-character minimum is sized for such random input. How long the string must be depends on the characters it draws from:

| Target | Printable ASCII (95 characters) | Letters and digits (62) | Hexadecimal (16) | Diceware words (7776) |
|---|---|---|---|---|
| 128 bits | 20 | 22 | 32 | 10 |
| 256 bits | 39 | 43 | 64 | 20 |
| 512 bits (the cipher's ceiling) | 78 | 86 | 128 | 40 |

The 1000 characters that a phrase may hold are several times what any row of this table asks for.

Against a quantum computer the effective strength of a phrase halves (Grover's algorithm): for 128 bits of post-quantum security take the 256-bit row, for the cipher's full post-quantum level the 512-bit row. Details are in @sec:ac-8. If you must rely on memory alone, use a long sentence that exists nowhere else, and treat it as the weaker option it is.

## Handling {#sec:rd-7-handling}

Four rules for handling key files and phrases:

- Don't send keys or phrases through insecure channels.
- Don't use the same key or phrase for everything.
- Don't write your keys on your keyboard, and don't pipe a phrase in from a shell command line that ends up in your history.
- Don't share your keys with others, unless they need them.
