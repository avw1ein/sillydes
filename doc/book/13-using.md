# Using SillyDES {#ch:using}

With the program at hand (@sec:rd-1) and a key chosen (@sec:rd-7), this chapter describes the use of the program. It has two styles. Normal style writes a binary file, and e-mail style writes text that can be copied into a message; [@sec:rd-6; @sec:rd-5] take them in that order.

The other two sections are for reference. @Sec:rd-8 says what the program does on the computer it runs on to keep the keys, the phrase and the data from other programs and users, and what it leaves to the user. @Sec:rd-9 lists the error levels with which the program ends.

## Normal style {#sec:rd-6}

Encrypt using the `act=e` option, and decrypt using the `act=d` option. `act=e` writes format 5.3.0; with the word `des` on the command line, or with `SILLYDES_DES=1` in the environment, it writes format 5.2.0. `act=d` reads both and needs no word: the first four bytes of the file say which format it is.

```sh
./sillydes act=e in=myfile out=myfile.sdes key=my.key          # format 5.3.0 (AES-128 layers)
./sillydes act=e in=myfile out=myfile.sdes key=my.key des      # format 5.2.0 (DES layers)
./sillydes act=e in=myfile out=myfile.sdes phrase              # a phrase, through Argon2i
./sillydes act=e in=myfile out=myfile.sdes phrase argon2id     # a phrase, through Argon2id
./sillydes act=d in=myfile.sdes out=myfile.out key=my.key      # either format
./sillydes act=d in=myfile.sdes out=myfile.out phrase          # either format, either Argon2 variant
```

The output file now contains High-ASCII and should be treated as binary data. Your own data is never translated either: a text file with CR LF line endings decrypts to exactly that file on every system, Windows included (the program opens files as bytes there, not as text). File names are given to the system as they are, never normalised; a name may hold any character the system allows.

## E-mail style {#sec:rd-5}

E-mail style is for use with e-mail software. Encrypt whatever you like to transmit, using the `act=em` option. Copy the result into a message, and send the message. The recipient must export the message into a file, and decrypt that file using the `act=dm` option. SillyDES can search for the code in the file, since the code is encapsulated by identification lines.

```sh
./sillydes act=em in=letter.txt out=letter.sdes key=my.key
./sillydes act=dm in=letter.sdes out=letter.txt key=my.key
```

`act=em` writes format 5.3.0; with the word `des` on the command line, or with `SILLYDES_DES=1` in the environment, it writes format 5.2.0, for example for a recipient whose release is older than 5.3.0. The identification lines name the format: `*BEGIN SillyDES 5.3.0 message` and `*END SillyDES 5.3.0 message`, or the same with 5.2.0. `act=dm` reads both and needs no word: the lines say which format the code is. If the lines name one format and the code between them is of the other, decryption stops with error 13. With `phrase` in the place of `key=`, the words `argon2i` and `argon2id` work as in normal style (@sec:rd-7-phrase).

SillyDES always writes the message with LF line endings, on every system. It reads it back however a mail program or an editor on another system saved it: with CR LF or CR line endings, with a byte order mark, as UTF-16 (with its byte order mark; this is what Windows PowerShell 5.1 writes with `>`), and with other text before and after it.

## Intramural security {#sec:rd-8}

This section is about the security of the keys, the phrase and the data on the computer on which the program runs. This kind of security is not trivial because, for example, original files won't be destroyed. If you work on a computer connected to a LAN or WAN, it's also possible for someone else to peek at your computer.

SillyDES keeps your data in a single buffer that is encrypted or decrypted in place and wiped after writing, and erases keys and the phrase from memory when it is done with them, also when it stops with an error. It reads the phrase and the key file without stdio, so no library buffer keeps a copy. It asks the system to keep the keys, the text of the key file, the phrase and the working variables of the cipher in RAM, the tweaks that threads compute ahead for a large file and the stacks of those threads included, and the 2 GiB of the phrase derivation as well when the system allows it.

Your data is not locked, because it can be as large as the file, and without enough locked memory the system can still swap any of this to disk; encrypted swap is the remedy, and hibernation (suspend to disk) writes all of RAM to disk whatever a program locked, so do not hibernate while you work with secrets, or encrypt the disk.

The DES layers are bitsliced, and the AES-128 layers run on the AES instructions of the CPU or, where the CPU has none, as bitsliced code, so their running time and memory access pattern do not depend on the key or the data; the Argon2id phrase derivation reads memory at data-dependent addresses after its first half pass, which Argon2i, the default, does not; see the remark in @sec:ac-8.

What the program does about crash dumps and other processes differs per system. All of it is best effort: a failing call is ignored and the program carries on, and none of it is a boundary against an administrator or root, who can read any process.

| | Linux | macOS | Windows |
|---|---|---|---|
| Core and crash dumps | `RLIMIT_CORE` is 0; the process is marked non-dumpable; blocks of 64 KiB and more are excluded from dumps | `RLIMIT_CORE` is 0 | the error dialog of a crash is switched off; the 2 GiB table, the locked pages and the stack window are registered with Windows Error Reporting as excluded from dumps (not verified: no call reads that back) |
| A debugger of the same user | refused (non-dumpable) | refused (`PT_DENY_ATTACH`; not verified, see below), and the build is signed with the hardened runtime and without `get-task-allow` | refused: the access list of the process gives its owner only the right to query, wait for and end it, none to read or write its memory; an administrator, and any process that has the debug privilege enabled, still gets in |
| Code from outside | - | the hardened runtime refuses injected libraries and code that is not signed in | the process allows no code generated at run time, no extension points (hooks, AppInit DLLs), no images from network shares and no child process |
| The 2 GiB table (phrase mode) | a `memfd_secret` mapping (Linux 5.14 and later) when `RLIMIT_MEMLOCK` is at least 2 GiB or the process has `CAP_IPC_LOCK`: never swapped, no hibernation while it exists, and out of the kernel's own view of memory, so that not even root can read it through `/proc/<pid>/mem` or `ptrace`; otherwise `mlock`, as far as the limit allows, and swappable when it does not | `mlock`, as far as the system allows | `VirtualLock`, after raising the working set when needed |
| Keys and phrase kept in RAM | `mlock`, as far as `RLIMIT_MEMLOCK` (`ulimit -l`) allows | `mlock`, as far as the system allows | `VirtualLock`, after raising the working set when needed |
| Key file that others can read | a warning when the mode of the file lets the group or all others read it; the run goes on | as on Linux | no warning: the access list of the file is not examined |
| Files written | written to a file next to the output that has no name while it is written (mode 0600), gets the name `.sillydes.tmp.XXXXXX` when it is complete and its data is flushed to the disk, and replaces the output right after: a failed write leaves an existing output unchanged, and an existing file's mode, owner and hard links are not kept; a run that ends while it writes, whatever ends it (Ctrl+C, a closed terminal, `kill -9`), leaves no file behind; on a file system that has no files without a name, or without `/proc`, the temporary file carries its name from the start: a run that a signal ends while it writes (Ctrl+C, a closed terminal, a limit on the size of a file or on CPU time) takes it with it, and `kill -9` leaves it; a symbolic link as output is refused; a device such as `/dev/null` or a FIFO as output is written to directly, and the FIFO must be yours or root's (error 2 otherwise); the key file as output is error 6 | there are no files without a name: the temporary file carries its name (mode 0600) from the start, a run that a signal ends while it writes takes it with it and `kill -9` leaves it; its data is flushed through the cache of the drive as well (`F_FULLFSYNC`), where the file system has that, before it replaces the output; the rest as on Linux | written to a temporary file next to the output and moved over it when it is complete and its data is flushed to the disk; until then the temporary file is marked to be deleted with its last handle, so that a run that is ended while it writes (Ctrl+C, a closed console) leaves none (not verified, see below); a new file inherits the access list of its folder (deliberately: an encrypted file is made to be shared, and a list of the owner alone would also keep out the backup and virus scanners that run as the system, which is why the program does not set one); for files that only you may read, restrict the output folder once, for example `icacls <folder> /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F"`, and every new file in it inherits that; a link as output is refused |

The word `requirelock` on the command line (in any position, at most once), or `SILLYDES_REQUIRE_LOCK=1` in the environment, turns a table that could not be locked in RAM into an error; it concerns phrase mode only, which is where the 2 GiB table is, and either one is enough: the program stops with level 15 before it writes anything. Without it a table that cannot be locked is used anyway, and encrypted swap is the remedy. An ordinary user has an `ulimit -l` far below 2 GiB, so the setting is mostly for machines where the limit was raised on purpose (`ulimit -l unlimited` as root, `LimitMEMLOCK=infinity` in a service, `setcap cap_ipc_lock+ep` on the program); on Windows and macOS it asks for `VirtualLock` and `mlock` to succeed.

The tests read the access list and the mitigation policies back from the running Windows process, and the limits and the hardened-runtime signature on Linux and macOS. That a debugger cannot attach on macOS is not verified: the test machines refuse every debugger, so there is nothing to compare with. That Windows removes the temporary file of a run that is ended while it writes is not verified either: no test ends the program at that moment. Security software may slow the 2 GiB derivation. Nothing here protects against malware that runs as you.

## Error levels {#sec:rd-9}

The program ends with one of seventeen levels: 0 when all went well, and 1 to 16 for an error. You can use these in a shell script or in a parent program.

| Level | Meaning |
|------:|---------|
| 0 | Normal program termination. |
| 1 | Unable to read from a certain file. |
| 2 | Unable to write to a certain file; also a symbolic link as output, and a FIFO as output that belongs to another user. |
| 3 | Wrong number of parameters. |
| 4 | Wrong option. |
| 5 | Faulty key file. |
| 6 | Input file and output file must differ. |
| 7 | Not enough memory; phrase mode needs 2 GiB free (see below). |
| 8 | Can't find beginning of code. |
| 9 | Duplicate argument on command line; also `aes` together with `des`, `argon2i` together with `argon2id`, and `phrase` together with `key=`. |
| 10 | Argument missing on command line (also `argon2i` or `argon2id` when encrypting with `key=`, where there is no phrase, and `allowweak` when encrypting without `des` or `SILLYDES_DES=1`, where there are no DES keys), or no usable phrase (too short, too long, not valid UTF-8, or with a control character; also when the input ends before a phrase was typed, and when the echo of the terminal cannot be switched off). |
| 11 | Can't find end of code. |
| 12 | CRC error, e-mail style only. |
| 13 | Authentication failed: wrong key, or data damaged or altered, or not a file of format 5.2.0 or 5.3.0; also a file whose header asks for another phrase derivation than the two that encryption writes; in e-mail style also when the lines around the code name one format and the code is of the other. |
| 14 | System random generator failed. |
| 15 | The 2 GiB table could not be locked in RAM, and `requirelock` or `SILLYDES_REQUIRE_LOCK=1` is given (@sec:rd-8). |
| 16 | One of the eight DES keys (from the key file or from the phrase) is weak, and neither `allowweak` nor `SILLYDES_ALLOW_WEAK=1` (both for research only) is given; encryption in format 5.2.0 only (@sec:rd-7-key-file). |

**Level 7** is decided before the memory is taken, from what is free and from the limits set on the process: on Linux the `MemAvailable` of the kernel and the `ulimit -v` and `-d` limits; on Windows the smaller of the free physical memory, the free commit limit and the memory limit of a job object the program runs in; on macOS the free, inactive and purgeable pages, which is an estimate (a heavily loaded Mac may report too little although macOS would have swapped; then error 7 is a false alarm, and closing something helps). The program never runs with less and never lets the system kill it for lack of memory. Level 4 on Windows also covers an argument that is not valid UTF-16.
