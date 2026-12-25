# Reporting a problem, support and downloads {#ch:reporting}

This appendix is the practical part of the security policy of the project. It says where a problem
is reported and what answer to expect, which releases and file formats are supported, how a
downloaded release is verified, and what the program is built from. What the program is meant to
protect, what it does not protect against and what has not been verified is the subject of
@ch:threat-model; where the releases are found and how the program is built from source is in
@sec:rd-1-get-the-program.

## Reporting a problem {#sec:se-reporting-a-problem}

Open an issue at <https://github.com/avw1ein/sillydes/issues>, with `Security:` at the start of
the title. GitHub's private vulnerability reporting is not switched on for this repository, so
what you write is public: give what is needed to understand and reproduce the problem (the
system, the version, the command, a file that shows it), and leave out anything that is a real
secret. If a flaw would put people's files at risk before it is fixed, say only that you have a
report and what it concerns, and ask in the issue how to hand it over.

SillyDES is a one-person project with no independent review. Expect a reply, not a service level.

## What is supported {#sec:se-what-is-supported}

Supported are the latest release and `main`. The program reads and writes two file formats, and both are
supported: format 5.3.0 (AES-128 layers), which every release since 5.3.0 reads and writes and which
is what encryption writes unless `des` or `SILLYDES_DES=1` asks for the other, and format 5.2.0 (DES
layers), which every release since 5.2.0 reads and writes. Decryption needs no word: a file says
which format it is. Neither format changes: a change to the bytes of a file or to their meaning is a
format with a name of its own, announced in the release history (@ch:release-history), so a security fix that
needs one will say so.

## Verifying a download {#sec:se-verifying-a-download}

Every release carries `SHA256SUMS`, a CycloneDX SBOM for each binary, and two attestations for each
binary, made by the release workflow in a job of its own from the binary that the build job built and
tested: its build provenance (which workflow and commit made it, on a runner hosted by GitHub) and its
SBOM. `SHA256SUMS` lies in the release next to the binaries: it shows that a download is undamaged, and
whoever can replace a binary there can replace the sums with it. That a binary is the one the workflow
built from the tagged commit is what the attestations show. This book, `sillydes-V-book.pdf`, is in
`SHA256SUMS` as well and has one attestation, its build provenance
(`gh attestation verify sillydes-V-book.pdf --repo avw1ein/sillydes`), from the first release after 5.3.2
on. V is the release whose workflow attested it; a release made without a new book (the repository
variable `CI_BOOK`) carries the book of an earlier release, unchanged, with the attestation of that
release, and its notes say so. The book of 5.3.2 was attached after that release was published and is the
file `doc/SillyDES.pdf` of its tag (`git rev-parse v5.3.2:doc/SillyDES.pdf` and
`git hash-object sillydes-5.3.2-book.pdf` give the same hash). The first command below
checks the downloaded files against the sums; the second and the third check the two attestations,
shown for the Linux x86-64 binary.

```sh
sha256sum -c SHA256SUMS
gh attestation verify sillydes-X.Y.Z-linux-x86_64 --repo avw1ein/sillydes
gh attestation verify sillydes-X.Y.Z-linux-x86_64 --repo avw1ein/sillydes --predicate-type https://cyclonedx.org/bom
```

The Windows binaries are not signed with a certificate and the macOS binary is not notarized, so
SmartScreen and Gatekeeper may warn about a downloaded copy; the checks above are what replaces
that. Releases up to 5.2.0 are Linux x86-64 only and have the SBOM attestation only. A release made
while the macOS jobs of the workflows are switched off (the repository variable `CI_MACOS`) has no macOS
binary and says so in its notes; its other binaries, their SBOMs, the book and `SHA256SUMS` are as
above. The release workflow publishes only code whose every build and test passed the build workflow
first (@sec:te-7), and it opens the files of every binary with every other before it publishes them.

## Supply chain {#sec:se-supply-chain}

SillyDES links no library other than the C and C++ runtime of the system, and that is linked into every released binary (a static PIE on Linux, the static runtime on Windows; on macOS the system libraries `libSystem` and `libc++` are used, as Apple requires);
every algorithm is implemented in this repository from its published standard. The Unicode tables
are generated from the Unicode Character Database, whose data files are checked against stored
SHA-256 sums (`tools/fetch_ucd.sh`) and whose result is compared with the committed header in CI.
The GitHub actions the workflows use are pinned to commit hashes.
