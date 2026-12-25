---
name: make-release
description: Publish a new SillyDES release. Use when asked to make, cut, publish or tag a release, bump the version, or "release X.Y.Z". Knows the two separate versions (program version vs file format version), the files each one touches, the local checks, the release commit on a branch whose build workflow must pass before the merge, the book (a new one, or that of an earlier release: CI_BOOK), the tag-triggered release workflow on the Linux, macOS and Windows runners (x86-64 and arm64) with its interop check, SBOMs, attestations and checksums, the release with or without macOS, and how to recover from a failed run.
---

# Making a SillyDES release

A release is a **version tag** `vX.Y.Z` on `main`. Pushing the tag runs
[release.yml](../../workflows/release.yml), which builds and tests on five targets, each on a runner of its
own system and architecture, opens the files of every binary with every other (`interop`, the macOS binary
on `macos-26` and on `macos-15-intel`, so both of its slices), generates a CycloneDX SBOM for each binary,
attests the build provenance and the SBOM of each, and creates the GitHub Release with the five binaries
(`sillydes-X.Y.Z-linux-x86_64`, `-linux-arm64`, `-macos-universal`, `-windows-x86_64.exe`,
`-windows-arm64.exe`), their `.cdx.json` files, the book and `SHA256SUMS`. With the repository variable
`CI_MACOS` set to `false` the macOS binary is left out: four binaries and four SBOMs besides the book, and
the notes say so. The book is `sillydes-X.Y.Z-book.pdf`, built from the tagged commit and attested, when the
repository variable `CI_BOOK` is not `false`; with `CI_BOOK` false the release carries the book of the latest
earlier release that has one, unchanged and under its own name, and the notes say so.

Every check before the push runs on the local machine (`tools/check_local.sh`). The release commit goes on a
branch; its push runs [build.yml](../../workflows/build.yml) (and `constant-time.yml` and `unicode.yml` when
it touches their files), which must pass before the branch is merged into `main`. A run that passes leaves
a record of the code it tested (`tools/ci_record.sh`), so the push of `main` after the merge skips the jobs
of the code that passed, and `release.yml` refuses to publish code without that record. Everything before
the tag is yours to do and verify; the tag is the point of no return.

Pushing, starting and watching runs is the work of the runner monitor, a subagent on a small model
(Claude Haiku): the runner-driven-development skill
([../runner-driven-development/SKILL.md](../runner-driven-development/SKILL.md)) has its rules, its commands
and the text of the brief. You commit locally, hand over, do not wait, and read its report once. Do not run
`git push`, `gh workflow run` or `gh run watch` yourself. Without a small model at hand, push nothing and give
the owner the commands.

The same procedure is summarised for humans in `STRUCTURE.md`, section 10 ("Making a release").
If you change this procedure, change both.

## Two versions, never mix them up

[src/version.h](../../../src/version.h) holds the program version and, for every file format, a name
and a magic:

| | Program version | File format versions |
|---|---|---|
| Constant | `PACKAGE_VERSION` | For each format a name and a magic (`'S','D', major, minor*16+patch`): `FORMAT_NAME_520` (`"SillyDES 5.2.0"`) with `MAGIC_520`, and `FORMAT_NAME_530` (`"SillyDES 5.3.0"`) with `MAGIC_530` |
| Meaning | The release you are making | The on-disk container of a format, its e-mail tags, its key, whitening, tweak and MAC labels, and the rules that turn a phrase into bytes (with their Unicode tables) |
| Changes | Every release | Never. A format that exists stays as it is; a release can add a format next to the others |
| Named after | The release | The release that *introduced* the format; later releases keep that name |
| Git tag | `vX.Y.Z` | none |

The program reads and writes two formats, and both are fully supported: format 5.2.0 (DES layers) and
format 5.3.0 (AES-128 layers). `DEFAULT_FORMAT` in [src/common.h](../../../src/common.h) is the one
that encryption writes when neither the word `aes` nor `des` (nor `SILLYDES_DES=1`) asks: format 5.3.0.
Decryption takes the format from the file. `FORMAT_NAME` in `version.h` is the name from which the code
of format 5.2.0 builds its labels.

Facts that follow from this:

- A **patch release never adds a format and never changes one** (adding one in a minor or major
  release is the user's decision). The default for "do not update the file format" is: edit
  `PACKAGE_VERSION` only (and the release that the usage-text test expects, section 3), and leave every
  format name and magic, `DEFAULT_FORMAT`, `DEFAULT_KDF`, `hello.sdes`, `test/format-*` and every other
  test expectation alone.
- Example: program 5.2.7 writes e-mail messages that start with `*BEGIN SillyDES 5.2.0 message`.
  Program 5.3.0 writes that line when asked for `des` and `*BEGIN SillyDES 5.3.0 message` otherwise,
  and so does a later 5.3.1. That is correct, not a stale string.
- **A new format is added next to the older ones, which stay readable and writable.** Format 5.2.0
  stays bit for bit what it is. Format 5.3.0 is frozen: a change to it needs a new format name and
  magic. Nothing that changes the bytes of a file is done under the name of a format that exists.
- **The fixtures are never regenerated:** `hello.sdes` and `test/format-5.2.0/` (format 5.2.0) and
  `test/format-5.3.0/` (format 5.3.0). If `test_e2e` fails on them, or a stored known answer of
  `test_primitives` fails, a format *was* changed by accident. Stop and tell the user; do not
  regenerate a fixture or update an answer to make the test pass.
- The name of a format is hashed into its keys. Changing it makes every existing file of that format
  unreadable.
- The canonical form of a phrase (`canonical_phrase` in `src/text.cpp`) and the Unicode tables in
  `src/unicode_tables.h` decide which keys a phrase gives, so they belong to every format. Never run
  the target `regenerate_unicode` (it regenerates the tables); `test_primitives`
  fails on changed tables, and that failure means the same as a failing fixture.
- Byte 3 of a magic is `minor*16+patch`, so minor and patch of a format number must each be 0-15.
- A format can be added ahead of its release. Compare the format names in the tree with the last
  release (`git diff vPREV -- src/version.h`): a `FORMAT_NAME_N` that the last release does not have
  means that the release you are making introduces format N. Its version must then equal the format's
  number, the work of the appendix is already done (check it: fixtures in `test/format-N/`,
  `ctest --preset ci`), and what is left is section 3, with release notes that start by saying that
  format N is added, that the older formats are unchanged, and which releases cannot read its files.
  Format 5.2.0 was prepared this way before release 5.2.0, and format 5.3.0 before release 5.3.0.

## 1. Find out what you need (ask what is missing)

Determine these before touching anything. Take them from the request; ask the user (use the
`ask_user` tool if you have it) only for what is still open.

1. **New program version `X.Y.Z`.** Must be higher than the current `PACKAGE_VERSION` and than the
   last tag (`git describe --tags --abbrev=0`; also `git ls-remote --tags origin`). The tag will be
   `vX.Y.Z` and must equal `v` + `PACKAGE_VERSION`: the workflow refuses a mismatch. If the user gives
   only "patch/minor/major", compute it and confirm it.
2. **Does the release add a file format?** Ask if not stated. "Do not update the file format" means
   no. A new format is a big step (a cipher, a magic, fixtures, an analysis; releases before it cannot
   read its files): if it is yes, read the appendix first, and confirm the name of the format with the
   user (normally the release version). A format that exists is never changed. Whether `DEFAULT_FORMAT`
   or `DEFAULT_KDF` changes is a question of its own, and also the user's decision.
3. **Source.** "Latest on master" means the default branch, which is **`main`** here (check with
   `gh repo view --json defaultBranchRef --jq .defaultBranchRef.name`). The release commit goes on a
   branch `release/X.Y.Z` made from `origin/main` after `git fetch origin`, or on the branch of the last
   change when that is not merged yet; if the user names another branch or commit, ask.
4. **Release notes.** They live in `CHANGELOG.md` (step 3, item 5); the workflow publishes the
   section of the version as the GitHub Release text and stops if it is missing. Write the entry from
   `git log --oneline vPREV..HEAD`, grouped by what matters to a user (Security, Added, Changed,
   Fixed, Documentation), and show it to the user if they want to word it themselves. Every entry
   begins with a bold line on the file formats, as the sections of the earlier releases do: unchanged,
   or which format is added. For an added format it must say that the older formats are unchanged and
   still read and written, and which earlier releases cannot read the files of the added one.
5. **With or without macOS?** Ask the owner for the branch run and again for the tag: the repository
   variable `CI_MACOS` may still say `false` from other work. A release with a macOS binary needs a run of
   `build.yml` with macOS for its code; a release without one has four binaries and four SBOMs besides the
   book, and its notes say that it has no macOS binary (the runner-driven-development skill, "With or
   without macOS"). Each brief carries the answer as its line `macOS: yes | no`, and the monitor sets the
   variable.
6. **With or without a new book?** Ask together with the question about macOS, for the branch run and for
   the tag. A new book (`CI_BOOK` unset or `true`) is built by `book.yml` on the push of the branch and by
   the release from the tagged commit; without one, `book.yml` does nothing and the release carries the book
   of the latest earlier release (and stops if there is none). Each brief carries the answer as its line
   `Book: yes | no`, and the monitor sets `CI_BOOK` (the skill update-book has the book).
7. **Go-ahead for the irreversible part** (step 5 below). If the request already says to publish,
   proceed after a one-paragraph summary; otherwise ask once, stating version, format decision, macOS,
   the book and the commit SHA.

## 2. Pre-flight checks (stop and report on any failure)

```sh
git fetch origin --tags
git branch --show-current                      # release/X.Y.Z (or the branch of the last change)
git status --porcelain                         # empty: no uncommitted changes
git merge-base --is-ancestor origin/main HEAD && echo holds-main   # the branch holds origin/main
git tag -l "vX.Y.Z"; git ls-remote --tags origin "vX.Y.Z"   # both empty: tag is new
gh auth status
```

- Untracked files that are not part of the release (for example a local plan) must not be added.
- The tools of the local check list: g++ and clang++, cmake 3.21 or newer, ninja, valgrind (with
  `valgrind/memcheck.h`), g++-aarch64-linux-gnu, g++-s390x-linux-gnu, g++-mingw-w64-x86-64, qemu-user with
  qemu-user-binfmt, binutils for aarch64 (objdump), pandoc and LuaLaTeX for the book, and free memory for
  the phrase tests: 2.5 GiB for each that runs at once (`tools/check_local.sh` shares out what there is).
- Review what changed since the last release: `git log --oneline vPREV..HEAD` and
  `git diff --stat vPREV..HEAD -- src`. For a release that must not change a format, look
  specifically at `container.*`, `keys.*`, `kdf.*`, `sillydes_cipher.*`, `des.*`, `sillyaes_cipher.*`,
  `aes*`, `sha512.*`, `blake2b.*`, `armor.*`, `text.*`, `unicode_tables.h`, `version.h`, the table of the
  formats in `common.cpp` (`FORMATS`: name, magic, block, IV and header length of each) and the constants
  in `common.h` (`SALT_LEN`, `TAG_LEN`, `NL`, `AES_LAYERS`). A change there that alters the bytes on
  disk of a format is a change to that format, which no release makes (it needs a format of its own, see
  the appendix): stop and tell the user. Refactors and memory hygiene are not such a change. `DEFAULT_FORMAT`,
  `DEFAULT_KDF` and `KEYFILE_KDF` change no format but change what the program writes when nothing asks:
  they move only on the user's decision, with a line in the changelog. When in doubt, ask.

## 3. Prepare the release commit (no format added)

1. In `src/version.h` set `PACKAGE_VERSION "X.Y.Z"`. Nothing else in that file.
2. Update the **program version in the document titles** (line 1 of each):
   `README.md` (`# SillyDES X.Y.Z`), `STRUCTURE.md` (`# SillyDES X.Y.Z: software structure and flow`),
   `TESTING.md` (`# SillyDES X.Y.Z: tests, verification and CI`), and every analysis and picture
   document whose first line has `SillyDES X.Y.Z` (`head -n 1 ANALYSIS*.md VISUALIZATION*.md` shows
   them). `format X.Y.Z` in a title names a format and stays.
3. Set the release in the one test that expects it: the usage-text check in the function `formats` of
   `test/test_e2e.cpp` looks for `SillyDES X.Y.Z` in the banner. `ctest` fails until it names the new
   version.
4. Leave every other `5.2.0` and `5.3.0` alone: those name a *format* (the labels
   `SillyDES 5.2.0 white/tweak/mac` and `SillyDES 5.3.0 aes/mask/mac/pad/white/tweak` in the analysis
   documents, `STRUCTURE.md` and the picture documents, the cipher names in the analysis tables, what
   the README says about the file formats, `hello.sdes`, `test/format-5.2.0/`, `test/format-5.3.0/`,
   and the other strings in `test/test_e2e.cpp` and `test/test_primitives.cpp`). Check afterwards:
   ```sh
   grep -rn "SillyDES [0-9]\+\.[0-9]\+\.[0-9]\+" --include='*.md' --include='*.h' --include='*.cpp' --include='*.sh' . | grep -v '^./.git/'
   ```
   Every hit must be one of the new titles, the usage-text check or a format reference. A program
   version that is also the number of a format (5.3.0) cannot be told from it by the pattern: read
   each hit.
5. Add the `## [X.Y.Z] - YYYY-MM-DD` section to `CHANGELOG.md` below `## [Unreleased]` (move anything
   that is listed under Unreleased into it) and update the compare links at the end of the file.
   Test the extraction the workflow uses:
   `awk -v v=X.Y.Z '/^## \[/ { on = (index($0, "## [" v "]") == 1); next } on { print }' CHANGELOG.md`
6. Nothing else carries the version: the usage banner and the SBOM read `PACKAGE_VERSION`.
7. Run the whole local check list of TESTING.md section 1 from a clean tree (`rm -rf build`, then
   `tools/check_local.sh`; it runs every build at once, the interop between the x86-64 and arm64 builds and
   the s390x build among them, and the timing test last). Every build must pass; a skipped part must be one
   that TESTING.md names as skipped on this machine. `build/ci/sillydes` with no arguments must print the
   new version; check the SBOM's `metadata.component.version` in `build/ci/sillydes.cdx.json` (the build
   `ci` makes it). The build directory is git-ignored; never commit anything from it.
8. Bring the book in step (the skill update-book has the steps). The book is part of the release: the
   book that the release builds from the tag has the version of the release on its title page and the
   release in its release history.
   - The new section of `CHANGELOG.md` goes into `doc/book/81-release-history.md` as the first
     release, `## Version X.Y.Z (YYYY-MM-DD) {#sec:cl-X-Y-Z}`, with its subsections as
     `### Documentation {-}` and its text in the terms of the book (`@sec:` references, no names of
     Markdown documents). The section `Unreleased` of that chapter stays, and says that nothing has
     been added after release X.Y.Z.
   - `doc/book/build.sh check` lists the new section and everything else that the documents changed
     since the book was last brought in step. Then `doc/book/build.sh sync`, after which `check` must
     report that the book is in step, and `doc/book/build.sh pdf`.
   - The title page takes the version from `PACKAGE_VERSION` and, while the tree has changes that are
     not committed, the date of today. Check both, and the release in the history:
     ```sh
     pdftotext -l 1 build/book/SillyDES.pdf - | grep -E 'Version X\.Y\.Z|20[0-9]{2}'
     pdftotext build/book/SillyDES.pdf - | grep -c 'Version X\.Y\.Z (YYYY-MM-DD)'    # 2: the contents and the appendix
     ```
   - The release workflow builds the book again from the tagged commit when `CI_BOOK` says so, and stops
     when it is not in step with the documents.
   - `rm -rf build` in step 7 removes a Mermaid command line that was installed under
     `build/book/tools`. It is needed only when a diagram changed (`doc/README.md`); to keep it, move
     `build/book/tools` aside before step 7 and back after it.
   - Without pandoc and LuaLaTeX on the machine, bring the chapters in step and run `sync`: the
     workflows build the PDF (`book.yml` on the push of the branch, the release from the tag).
9. Commit only the intended files (the chapters and `doc/book/sources.tsv` among them), on the branch, with a message such as `Release X.Y.Z` and the
   co-author trailer. The commit must contain no unrelated changes. Not on `main`: a release commit there
   is code that no run has passed, and it costs a whole run of `build.yml` of its own.

## 4. Push the branch, let it pass, and merge it into main

The brief for the runner monitor, as its `Do:` line, with `build` and `book` (and `constant-time` and
`unicode` when the branch changes their files) as the workflows to expect and a time budget of 90 minutes;
with `Book: no`, `book` runs and does nothing:

```text
Push the branch <branch> (git push origin <branch>) and watch the runs that the push starts (build and
book, and constant-time or unicode if they start). When all of them have succeeded, merge the branch into main
without a merge commit (git push origin <branch>:main; it is refused if main has moved: then report that
and stop) and watch the runs that this push starts. The jobs of build and constant-time should be skipped
(the summary of their job gate says that this code passed before); report for each run whether they were.
Report the lines Title and Pages of the summary of the book run.
```

After the report, bring the local `main` up to date (`git checkout main && git merge --ff-only origin/main`).
Fix a failure forward with a normal commit on the branch and a new hand-off. Do not tag until `build.yml` has
passed the code of the release commit (all 22 of its jobs with macOS, 18 without), and, with a new book,
`book.yml` its documents.

A release dry run is needed only when `release.yml`, or a build command of the release, changed since the
last release: the five release builds are in `build.yml` with the same commands. Then the monitor starts it on
the branch after `build.yml` passed (`gh workflow run release.yml --ref <branch>`, `release (dry run)` as the
workflow to expect), downloads its artifacts into a new temporary directory and reports the file names, the
output of `file` for each binary, the banner line of the x86-64 Linux binary, the result of decrypting
hello.sdes with each Linux binary (the arm64 one under QEMU on a CPU with BTI), the hardening check of each
Windows binary, and the SHA-256 sums of the files:

```text
  chmod +x <dir>/release-*/sillydes-*-linux-x86_64 <dir>/release-*/sillydes-*-linux-arm64
  <x86-64 binary> act=dm in=hello.sdes out=<dir>/x.txt key=sample.key
  qemu-aarch64 -cpu max <arm64 binary> act=dm in=hello.sdes out=<dir>/a.txt key=sample.key
  cmp <dir>/x.txt <dir>/a.txt && head -n 1 <dir>/x.txt
  for w in <dir>/release-*/sillydes-*-windows-*.exe; do cmake -DBINARY=$w -DCOMPILER_ID=MSVC -P cmake/check_hardening.cmake; done
```

The CPU of the arm64 runner may have no BTI, so a binary that a CPU with BTI stops at startup can pass
every test there; `qemu-aarch64 -cpu max` enforces BTI. `hello.sdes` is in the e-mail style, hence `act=dm`.
The Windows and macOS binaries do not run on the local machine: their tests (on macOS also the check of the
signature and the hardened runtime) and the jobs `interop` of `build.yml` and of the release are what shows
that they work.

If a failure in the report does not reproduce locally, read the tail of the failed job in the report
before assuming a program bug: the residue test once failed on every other attempt because of its own
harness, not the program. To check for flakiness, a brief asks for two or three attempts and the
conclusion of each.

## 5. Tag and publish (the irreversible step: this is where the go-ahead is needed)

```sh
git tag -a vX.Y.Z -m "SillyDES X.Y.Z"
```

You make the tag locally, after the owner's go-ahead. The runner monitor pushes it and watches the
release, with this `Do:` line, `release` as the workflow to expect and a time budget of 90 minutes:

```text
The owner has given the go-ahead for release X.Y.Z. Push the tag vX.Y.Z (git push origin vX.Y.Z) and
watch the release run of the tag (the lines macOS: and Book: of the brief say what CI_MACOS and CI_BOOK
must be before the push). When it has succeeded, run the commands of section 6 of
.github/skills/make-release/SKILL.md for vX.Y.Z and report their output: the release URL, the names of
the assets, the result of sha256sum -c, the result of each gh attestation verify, the banner line, the
decryption of hello.sdes by the arm64 binary under qemu-aarch64 -cpu max, the
title of the book, and the SHA-256 of each binary. Remove the temporary directory. If the run fails, report which job and the
tail of its log, and do nothing else: delete no tag and no release.
```

When the push of the tag is refused to the monitor (a permission check of the tool), it reports that and
pushes nothing else; the owner pushes the tag (`git push origin vX.Y.Z`), and a new brief has the monitor
watch the run that exists and verify the release.

The tag must point at a commit on `main` whose code `build.yml` passed. The workflow then: reads `CI_MACOS`
and `CI_BOOK` once (the summary of `prepare` names the choices, and the book that the release carries);
checks that the tagged commit is on `main`, that `build.yml` passed its code (the record of
`tools/ci_record.sh`: `build`, or without macOS also `build-nomacos`), and the tag against `PACKAGE_VERSION`
and the changelog (`prepare`); builds
and tests on each target (`build`: the `ci` preset with `-DSILLYDES_STATIC=ON` on Ubuntu 22.04 and its arm64
twin, the `universal` preset on macOS, MSVC on Windows x64 and arm64 with `SILLYDES_EXPECT_DIT=1` on arm64),
checks that the banner names the version, makes the interop files, generates the SBOM with
`tools/gen_sbom.sh` and names the files after the release; opens the interop files of all binaries on each
runner, the macOS binary on an arm64 and an Intel Mac (`interop`; without macOS four binaries on four
runners); attests the build provenance and the SBOM of each binary
(`attest`, one job per file, `actions/attest` without and with `sbom-path`); with a new book checks that
it is in step with the documents, builds it on `ubuntu-24.04`, checks that its PDF title and its title page
name the version, read with `pdfinfo` and `pdftotext` (`book`), and attests its build provenance
(`attest-book`), and without a new book downloads the book of the earlier release and checks its
attestation (`book`); and, when all of that succeeded, verifies the attestations, writes `SHA256SUMS` over the binaries,
the SBOMs and the book and runs `gh release create --verify-tag --notes-file` with the
changelog section and a note that Windows and macOS binaries are not signed (`publish`). The Linux
binaries are static PIEs (`file` must say `static`; `ldd` says `statically linked`; the workflow checks it), so
they need no library of the system, and they carry the glibc of the image that built them (Ubuntu 22.04, kept
for its conservative toolchain; the kernel needs only the syscalls the program uses).

## 6. Verify the release

The runner monitor runs these as part of its brief of section 5; you read the output in its report.

```sh
gh release view vX.Y.Z --json url,assets --jq '.url, (.assets[].name)'   # 12 assets: 5 binaries, 5 SBOMs, the book, SHA256SUMS; without macOS 10
d=$(mktemp -d) && gh release download vX.Y.Z --dir "$d" && (cd "$d" && sha256sum -c SHA256SUMS)
gh attestation verify "$d/sillydes-X.Y.Z-linux-x86_64" --repo avw1ein/sillydes                                              # build provenance
gh attestation verify "$d/sillydes-X.Y.Z-linux-x86_64" --repo avw1ein/sillydes --predicate-type https://cyclonedx.org/bom   # SBOM
chmod +x "$d/sillydes-X.Y.Z-linux-x86_64" && "$d/sillydes-X.Y.Z-linux-x86_64" | head -1   # banner shows X.Y.Z
chmod +x "$d/sillydes-X.Y.Z-linux-arm64" && qemu-aarch64 -cpu max "$d/sillydes-X.Y.Z-linux-arm64" act=dm in=hello.sdes out="$d/hello-arm64.txt" key=sample.key && head -c 7 "$d/hello-arm64.txt"   # Hello, on a CPU with BTI
b=$(cd "$d" && ls sillydes-*-book.pdf)                                       # sillydes-X.Y.Z-book.pdf, or the book of an earlier release
gh attestation verify "$d/$b" --repo avw1ein/sillydes && pdfinfo "$d/$b" | grep '^Title'   # build provenance; SillyDES X.Y.Z for a new book
```

Do the two attestation commands for each of the five binaries (four without macOS), or at least for one per system.
A release has two attestations for each binary. Without a predicate type `gh` checks the build
provenance; the SBOM attestation needs its type named. Releases 5.1.1 and 5.2.0 have the SBOM
attestation only, so for them the first command ends in `HTTP 404`, which says nothing about the
release. A dry run skips the provenance step: if it fails on the tag, nothing is published yet (section 7). `gh attestation` needs gh 2.49 or newer; Ubuntu's own package
is older (the packages of cli.github.com are current).

Report to the user: the release URL, the commit SHA, the SHA-256 of each binary, whether a format
was added, and which book the release carries (a new one names the version of the release). Clean up the temp directory.

## 7. When something goes wrong

- **Fails before the release is created** (the `publish` job creates it; `attest` may already have
  attested files of a release that never appears, which is harmless): nothing is published.
  If the cause is the commit (tests, version mismatch), delete the tag (`git push origin
  :refs/tags/vX.Y.Z && git tag -d vX.Y.Z`, by a brief for the monitor), fix it with a normal commit on a
  branch and start again at section 3, step 7.
  If the cause is infrastructure, the failed jobs are run again (`gh run rerun <id> --failed`): the
  runner monitor does that by its rule for runners that do not come, or on a brief that names the run.
- **Release already exists** (even a bad one): never move or reuse the tag; users may have the files.
  Delete the release and tag only if it was never announced and the user says so; otherwise publish
  the next patch version.
- **Wrong notes or title only:** fix `CHANGELOG.md` with a normal commit, then update the release text with
  `gh release edit vX.Y.Z --notes-file <section>`; no new tag.
- A tag whose name is not `v<number>.<number>.<number>` does not trigger the workflow (the old tag
  `v5.03` is such a tag; `v5.1.0` predates the workflow and was published by hand).

## Appendix: a release that adds a file format

Only on explicit instruction. A format that exists is never changed: its files stay readable and
writable, its code, labels and magic stay as they are, and its fixtures are never regenerated. What
cannot be done under the name of a format that exists, and so needs a format of its own: a change to
the cipher, the key derivation, the padding, the header layout, what the MAC covers, the meaning of
the KDF parameter bytes, the Argon2/KDF construction, the labels, the e-mail encoding, or which bytes
a phrase becomes (`canonical_phrase`, the Unicode tables). Format 5.2.0 (DES layers) stays bit for bit
what it is, and format 5.3.0 (AES-128 layers) is frozen: a change to either is a new format with a
name and a magic of its own.

Let `N` be the number of the new format (normally the release version, e.g. `5.3.0`). Format 5.3.0
was added this way; the commits `3960e07` (two formats in the program), `074dc32` (the cipher and its
keys) and `4390013` (the default, the fixtures, both formats end to end) show every step.

1. `src/version.h`: set `PACKAGE_VERSION`, and add `FORMAT_NAME_N "SillyDES N"` with
   `MAGIC_N = { 'S', 'D', major, (minor << 4) | patch }` (5.2.0 is `{ 'S','D', 5, 0x20 }`, 5.3.0 is
   `{ 'S','D', 5, 0x30 }`). Leave the names and magics that are there.
2. The program, next to what is there:
   - `src/common.h`: a value in `enum Format`; `MAX_IV_LEN` if the IV is longer than 256 bytes.
     `src/common.cpp`: a row in `FORMATS` (name, magic, block, IV and header length), the format in
     the loop of `format_of_magic`, its name in the message of error 13.
   - `src/armor.cpp`: the format in the loop of `low2high`.
   - The cipher and the keys of the format in files of their own, with labels built from
     `FORMAT_NAME_N` (format 5.3.0: `src/sillyaes_cipher.*`, `KeyMaterial530` and `derive_keys_530` in
     `src/keys.*`).
   - `src/container.cpp`: a scheme struct for the format (as `Scheme520` and `Scheme530`) and a `case`
     in `seal` and in `unseal`.
   - `src/main.cpp`: a word for the format, `word_of`, the usage text, and the limit on the number of
     arguments if a kind of word is added.
   - `DEFAULT_FORMAT` in `src/common.h` changes only if the user decides that encryption writes the
     new format when nothing asks. It changes no file that exists.
   - `tools/gen_sbom.sh` reads every `FORMAT_NAME_*` from `version.h` by itself.
3. The fixtures of the new format. Write them once, with the build that has the final format, when
   the user has called the format frozen, and never again. The files of the other formats are not
   touched: `git status` and `git diff vPREV -- hello.sdes test/format-5.2.0 test/format-5.3.0` must
   show nothing. This is the recipe that made `test/format-5.3.0/`, with the build of commit `4390013`,
   from the text of `hello.sdes` (`test_e2e` expects it to start with `Hello,`):
   ```sh
   P="The quick brown fox jumps over the lazy dog, again and again."
   S=build/ci/sillydes   # the build that has the format
   $S act=dm in=hello.sdes out=/tmp/hello.txt key=sample.key   # hello.sdes is a 5.2.0 file and stays one
   mkdir test/format-5.3.0
   $S act=e  in=/tmp/hello.txt out=test/format-5.3.0/hello.bin key=sample.key
   echo "$P" | $S act=em in=/tmp/hello.txt out=test/format-5.3.0/hello-phrase.sdes phrase                    # Argon2i, the default
   U_NFC=$(build/ci/test_e2e --nfc-phrase)   # the non-ASCII phrase of the tests
   printf '%s\n' "$U_NFC" | $S act=em in=/tmp/hello.txt out=test/format-5.3.0/hello-utf8-phrase.sdes phrase  # Argon2i, the default
   echo "$P" | $S act=em in=/tmp/hello.txt out=test/format-5.3.0/hello-argon2id-phrase.sdes phrase argon2id
   chmod 644 test/format-5.3.0/*   # the program writes its output with mode 0600
   rm /tmp/hello.txt
   ```
   No line has a format word, because format 5.3.0 is what that build writes when nothing asks; for a
   format that is not the `DEFAULT_FORMAT`, every line gets the word of the format. The two phrase
   files without a KDF word hold what a phrase goes through when nothing asks (`DEFAULT_KDF`, Argon2i),
   and the fourth file holds the other variant. `test/format-5.2.0/` has the same four kinds of file in
   format 5.2.0: `hello.bin`, `hello-phrase.sdes` and `hello-utf8-phrase.sdes` (Argon2id) and
   `hello-argon2i-phrase.sdes`. Check the result: each binary file starts with the magic, each e-mail
   text with `*BEGIN SillyDES N message`, header bytes 4 to 7 are the KDF bytes meant, and every file
   decrypts to `/tmp/hello.txt`.
4. `test/test_e2e.cpp`: `golden_files` decrypts the files of `test/format-N/` next to those of the
   other formats; a `Shape` for the format, and `block_tests` with it; `formats` for the word, the
   variable, what is written when nothing asks and the files with the magic or the tag lines of another
   format; the round trips; the marks of the residue scan for what the format derives; the interop
   cases, so that files of every format travel. The tests of the other formats stay.
5. `test/test_primitives.cpp`: the row of `format_info` and the magic; known answers for the keys,
   one core block, the tweak and CBC of the new format. Take them from an implementation that shares
   no code with the program (for format 5.3.0: Python's `hmac` and `hashlib` with the AES of its
   `cryptography` library, which also opened the four fixtures), not from the failure message of the
   test. The stored answers of the other formats do not change; one that does means that a format
   that exists was changed.
6. The constant-time checks and the scan: the new code in `test/ct_valgrind.cpp` and
   `test/ct_timing.cpp`, its function names in the report of `tools/ct_branches.sh`, its files in both
   path lists of `.github/workflows/constant-time.yml` (TESTING.md sections 3 and 5).
7. The Unicode tables stay as they are: the formats that exist use them, and other tables give other
   keys for some phrases. Do not run `regenerate_unicode`. A format that is to follow a newer Unicode
   version needs tables of its own next to the present ones; that is a piece of work of its own and
   the user's decision.
8. Docs: the README (the formats and the words), `SECURITY.md`, `STRUCTURE.md` (sections 1 to 6 and 9
   to 12), `TESTING.md`, this skill (the table of formats, the list of fixtures), the analysis and the
   pictures of the new format next to those of the others (`ANALYSIS.md` is the analysis of format
   5.3.0, `ANALYSIS-5.2.0.md` that of format 5.2.0, `ANALYSIS-COMMON.md` what holds for both;
   `VISUALIZATION.md` and `VISUALIZATION-5.2.0.md` likewise), and `CHANGELOG.md`. The analysis of a new
   cipher is written, not renamed. Every document says what is known now
   (`.github/copilot-instructions.md`).
9. Then follow sections 3 (items 2, 3, 5, 7, 8), 4, 5 and 6. State in the release notes that format N
   is added, that the older formats are unchanged and still read and written, and which earlier
   releases cannot read the files of format N.
