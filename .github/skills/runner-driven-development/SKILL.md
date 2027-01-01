---
name: runner-driven-development
description: Push to GitHub and start, watch and read runs of the SillyDES workflows (build, constant-time, unicode, book, release) on their Linux, macOS and Windows runners (x86-64 and arm64), and develop changes that can only be verified there. Use before any git push, any tag, any run of a workflow in .github/workflows (a push that starts build.yml, a release dry run or a release), when editing a workflow, src/platform_*.cpp, src/aes_x86.cpp, src/aes_arm.cpp, test/test_os_*.cpp, cmake/, CMakeLists.txt or CMakePresets.json, when macOS or Windows code has to be verified, or when a run fails. Gives the split between the model that writes the code and the runner monitor (a subagent on a small model such as Claude Haiku that alone pushes, starts and watches runs and reports the result), the local check list, the cost rules, the brief, the rules and commands of the monitor, the changes that need extra care, and which documents to update.
---

# Working with the runners

SillyDES has five workflows, on Linux, macOS and Windows runners of both architectures, with pinned labels:

| Workflow | Starts on | Jobs | Runners |
|---|---|---|---|
| [build.yml](../../workflows/build.yml) | a push of a branch that changes more than documents; by hand | 23: gate, Linux gcc and clang, arm64, static (2, as in the release), portable AES and SHA-512, sanitizers, ThreadSanitizer, s390x under QEMU, macOS universal (arm64 and Intel), Windows MSVC (x86-64, arm64), MinGW, interop (7 runners, 7 x 7 builds), record; without macOS (`CI_MACOS`) 19, interop 5 x 5 | `ubuntu-24.04`, `ubuntu-24.04-arm`, `macos-26`, `macos-15-intel`, `windows-2025-vs2026`, `windows-11-arm` |
| [constant-time.yml](../../workflows/constant-time.yml) | a push of a branch that changes the code it checks; by hand | 22: gate, Valgrind (2 architectures x 2 compilers x 3 levels, Linux, and one job on Ubuntu 26.04 arm64), timing (6), sanitizers on macOS arm64, record; without macOS 19 | `ubuntu-24.04`, `ubuntu-24.04-arm`, `ubuntu-26.04-arm`, `macos-26`, `macos-15-intel`, `windows-2025-vs2026`, `windows-11-arm` |
| [unicode.yml](../../workflows/unicode.yml) | a push of a branch that changes the text code or its tables; by hand | 1 | `ubuntu-24.04` |
| [book.yml](../../workflows/book.yml) | a push of a branch that changes a document, `doc/`, `src/version.h` or the licences; by hand | 1: the check that the book is in step and its build, or nothing when `CI_BOOK` is `false` | `ubuntu-24.04` |
| [release.yml](../../workflows/release.yml) | a tag `vX.Y.Z` (the release); by hand (a dry run that publishes nothing) | prepare, build (5), interop (6: the universal macOS binary on both Macs), book, attest (5), attest-book, publish; without macOS 4, 4 and 4 | `ubuntu-24.04`, `ubuntu-24.04-arm`, `macos-26`, `macos-15-intel`, `windows-2025-vs2026`, `windows-11-arm` |

What starts what:

| Push | Runs |
|---|---|
| documents only (`*.md`, `.github/skills/`, `.claude/`, `doc/`, `LICENSE`) | `book.yml` when it changes a document, `doc/` or the licences; otherwise nothing |
| code on a branch | `build.yml`, and `constant-time.yml` and `unicode.yml` when it changes their files, and `book.yml` when it changes a document or `src/version.h` |
| a merge into `main` of a branch that passed | the job gate of `build.yml` and `constant-time.yml`, which skips the rest (the code passed before); `unicode.yml` when the merge changes its files |
| a tag `vX.Y.Z` | `release.yml` only, which publishes only code that `build.yml` passed |

The skip is the record of `tools/ci_record.sh`: a run of `build.yml` or `constant-time.yml` whose jobs all
pass leaves an artifact `ci-pass-<workflow>-<fingerprint>` (kept 90 days), the fingerprint being the
SHA-256 of every file of the commit but the documents and `doc/` (`src/version.h` and the workflows
included). The job gate of a later run looks for it; a run started by hand runs everything. So code goes to
a branch first and is merged when it passed; a commit made on `main` is code that no run has passed, and
costs a whole run.

**With or without macOS.** The repository variable `CI_MACOS` switches the macOS jobs of all three
workflows: in `build.yml` the macOS builds and their two interop runners (the interop is then 5 x 5), in
`constant-time.yml` the timing test on both Macs and `sanitize-macos`, in `release.yml` the macOS binary
(the release then has four binaries and four SBOMs besides the book, and its notes say so). Unset or
anything but `false`: with macOS. The input `macos` of a run started by hand
(`gh workflow run <workflow> -f macos=false`) overrides it. The gate decides once, and a rerun keeps its
decision. A run without macOS leaves the record `<workflow>-nomacos`; a run without macOS accepts either
record, a run with macOS and a release with macOS only the record of a run with macOS. Before every
hand-off of a push or a tag, ask the owner "with or without macOS?": code that touches macOS (`__APPLE__`,
the platform layer, the presets `universal` and `ci` on a Mac, the macOS parts of the workflows) goes with
macOS, and so does a release that is to have a macOS binary. The brief carries the answer, and the monitor
sets the variable before it pushes.

**With or without a new book.** The repository variable `CI_BOOK` switches the book: in `book.yml` its
check and build (without a new book the run does nothing), in `release.yml` whether the release builds a
new book from the tagged commit or carries the book of the latest earlier release that has one, unchanged
(a release without an earlier book then stops). Unset or anything but `false`: a new book. There is no
input that overrides it: a run started by hand follows the variable too. Before every hand-off of a push
that changes a document, `doc/` or `src/version.h`, and of a tag, ask the owner "with or without a new
book?" together with the question about macOS. The brief carries the answer, and the monitor sets the
variable before it pushes. The skill update-book ([../update-book/SKILL.md](../update-book/SKILL.md)) has
the book itself.

Windows and macOS code cannot be run on the local machine, and a runner result is the only result that
counts for it. There is no Wine or osxcross run used as a test, here or in CI: macOS code runs and compiles
only on the macOS runners (the local machine has no macOS SDK), and Windows code runs only on the Windows
runners; on the local machine the preset `mingw-x86_64` compiles and links it, and that is all. Linux on
arm64 and on s390x (big endian) run locally under QEMU user mode (the presets `arm64` and `s390x`). The code
for the AES instructions of the CPU is of the first kind on macOS and Windows: `src/aes_x86.cpp` (AES-NI)
and `src/aes_arm.cpp` (ARMv8 Cryptography Extensions) run only on a CPU of their architecture, and the build
`portable` (CI: `portable-aes`) is where the portable AES runs the whole suite. Every other check runs on
the local machine first: [TESTING.md](../../../TESTING.md) section 1 has the list, `tools/check_local.sh`
runs it in parallel, and it passes before anything goes to a runner. The release itself is the
make-release skill ([../make-release/SKILL.md](../make-release/SKILL.md)). The knowledge behind this loop
is in the repository, not here:

- [TESTING.md](../../../TESTING.md): what is tested, the local check list, the rules for writing a test,
  the residue scan, the runner facts, what cannot be verified;
- [STRUCTURE.md](../../../STRUCTURE.md) sections 11 and 12: the platform layer, per-system pitfalls
  (the AES instructions of the CPU among them), the memory and process hardening design;
- [SECURITY.md](../../../SECURITY.md): the threat model and the list of what is unverified.

Read the section that matches the file you are about to change before you change it.

## Who does what

Waiting for a runner is the expensive part of this work when the model that writes the code does it:
every look at a queue is a turn of that model. So the work is split. The split holds in every session,
also when this skill is not loaded: [.github/copilot-instructions.md](../../copilot-instructions.md), which
GitHub Copilot reads and Claude Code imports through `CLAUDE.md`, has the same rule. Keep the two in step.

- **The model that writes the code** changes files, runs the local checks, commits locally, writes the
  brief for the monitor, and reads the monitor's report. It does not run `git push`, `gh workflow run`,
  `gh run watch`, `gh run list`, `gh run view`, `gh run rerun` or `gh run cancel`, and it does not wait:
  after the hand-off it does other local work or ends its turn, and reads the report once, when the
  notification of the monitor arrives. One look at a run that has finished is not waiting and needs no
  monitor.
- **The runner monitor** is a subagent on a small model. It alone pushes, starts, watches, restarts and
  cancels runs, and it returns a short report. In GitHub Copilot it is the `task` tool with
  `agent_type: general-purpose`, `model: claude-haiku-4.5` and `mode: background`; in Claude Code the
  `Agent` tool with `subagent_type: general-purpose` and `model: haiku`, which runs in the background; in
  another tool, the cheapest model that can run shell commands. This skill is the instruction to name that
  model.
- **No small model at hand:** nothing is pushed and no run is started. Say so, and give the owner the
  commands of the monitor section to run.

## Cost rules

- A push or a run happens only when the owner has asked for it: a push of a branch (which starts
  `build.yml`, and `constant-time.yml` and `unicode.yml` when it changes their files), a merge into `main`,
  a dry run of the release workflow, or a release.
- Code goes to a branch, and to `main` by a merge after the branch passed: `git push origin <branch>:main`
  (a fast-forward; refused when `main` has moved, and then the branch takes `main` in and runs again). The
  push of `main` then finds the record of the branch run and skips the jobs. Documents may go to `main`
  directly: they start nothing but `book.yml`, one Linux job.
- One push for one batch. Every push of code costs the 23 jobs of `build.yml`, four of them on macOS and
  six on Windows, and up to 22 more of `constant-time.yml`, three of them on macOS: the local check list
  (`tools/check_local.sh`) passes first, and code, tests and documents go in the same push. A second push
  is for a failure the report shows, not for a tidy-up. A newer push of a branch cancels the run of the one
  before.
- Windows and macOS code that cannot be run locally goes up in a branch `port/<topic>` first, one change of
  the platform layer at a time; Windows code is compiled with the preset `mingw-x86_64` before the push.
  macOS code (`__APPLE__`) is first compiled on a runner, so keep it small and behind the platform layer.
- One run for one commit. A dry run is started once; a run that a tag starts can appear minutes after the
  push, and a run started by hand in that time is a second run of the same jobs.
- A whole run is repeated only for a result that depends on the CPU or on timing (the residue scan, the
  AES instructions of the runner's CPU, the timing test): the brief then asks for two or three attempts
  and for the conclusion of each, and the log should name the CPU. When failures alternate on one commit,
  suspect the harness before the program.
- Every hand-off has a time budget, and the monitor stops at it and reports what it has. The macOS runners
  are slow and scarce, and every run of `build.yml` and the release, and of `constant-time.yml` when it
  runs, has macOS jobs: give such a hand-off 90 minutes.

## The loop

1. **Branch** `port/<topic>`, `ci/<topic>` or `docs/<topic>`, one change of the platform layer at a time.
2. **Check locally** what TESTING.md section 1 lists, from a clean tree: `tools/check_local.sh`, which also
   runs the interop of section 6, the s390x build and the MinGW compile of the Windows code. Besides it,
   by hand when the change touches them: `-DSILLYDES_REGENERATE_SBOX=ON` target `regenerate_sbox` must
   change nothing, and `check_design` (TESTING.md section 1) when the design study changes.
3. **Commit locally and hand the commit to the runner monitor** (next section). The brief names the
   branch, the commit, what to do and the lines of the logs that matter. Then stop waiting.
4. **Read the report once and fix forward** with one commit for what it shows. A test that passes on the
   local machine and fails on a runner is read in the log of the runner (`ok:`, `info:`, `skipped:`).
   Which run to read: a test of Linux, macOS or Windows, or of s390x, in `build.yml` (the macOS sanitizers
   in `constant-time.yml`); files that do not open on another system in its job `interop` (or that of
   `release.yml` for the release binaries); a branch or address that depends on a secret, or a timing, in
   `constant-time.yml`; the Unicode tables in `unicode.yml`. For something new and unproven, put
   `--timeout 240` on `ctest` and diagnostics on stderr, and remove both afterwards (a hung experiment
   holds a runner, and ctest drops stdout when it kills a test).
5. **Document** (section below) in the same commit as the change, the book included (the update-book
   skill).
6. Commits carry the trailer of the tool that wrote them: `Co-authored-by: Copilot
   <223556219+Copilot@users.noreply.github.com>` from GitHub Copilot, the `Co-Authored-By: Claude …`
   trailer that Claude Code gives for its model from Claude Code.

## The runner monitor

### The brief

The monitor knows nothing of the conversation, so the brief is complete. Fill in this text and give it
to the subagent together with the rules and the commands below it:

```text
You are the runner monitor for the repository avw1ein/sillydes, in <path of the working tree>.
Branch: <branch>. Commit: <full hash>, committed locally.
Do: <push <branch> | push <branch>, and when its runs passed merge it (git push origin <branch>:main) |
     push main (documents only) | watch the run that exists | what the make-release skill gives for a
     release>.
macOS: <yes | no>. Before the first push, set the variable: gh variable set CI_MACOS --body <true | false>
     --repo avw1ein/sillydes, and check it with gh variable get CI_MACOS --repo avw1ein/sillydes.
Book: <yes | no>. Before the first push, set the variable: gh variable set CI_BOOK --body <true | false>
     --repo avw1ein/sillydes, and check it with gh variable get CI_BOOK --repo avw1ein/sillydes.
Expect these workflows for the commit: <build | build, constant-time, unicode, book | book | release (dry run) | release>.
Watch them with the loop of rule 3: ref <branch | main | vX.Y.Z>, event <push | workflow_dispatch>, want <n>.
Attempts of the whole run: <1 | 2>.
In the logs, report every line that matches: FAIL|error|skipped:|info:<|more patterns>.
Time budget: <60> minutes from now. Follow the rules of the monitor. Change no file and make no commit.
```

### The rules of the monitor

1. Change no file, make no commit, create no tag, and push only what the brief names. Set `CI_MACOS` and
   `CI_BOOK` only to the values of the brief, before the push, and not while a run of the brief is queued
   or running. A workflow is
   started by hand only when the brief asks for it (`gh workflow run release.yml --ref <branch>` for the
   dry run); the runs that a push starts are not started again by hand.
   A tag is pushed only in a release, when the brief names the tag and says that the owner has given
   the go-ahead (the make-release skill, section 5).
2. After a push, a dry run or a tag, look for the runs of the expected workflows with the loop of rule 3
   (a run that a tag or a dry run starts can take a few minutes to appear; give up after ten minutes). If a second run of one workflow for the commit appears, cancel the later one. One run
   of a workflow for one commit. Watch all expected runs together, to their end.
3. Wait with the loop below, which watches every expected run at once and ends as soon as all of them are
   `completed`. Run it as an ordinary shell call in the foreground: never as a background command, and
   never with a `sleep` of its own beside it. One call lasts at most two minutes, because a tool may move a
   longer call into the background, and the monitor then waits for a notice that can come long after the
   runs ended. Make no other call while it runs. When it prints `ALL COMPLETED`, go on with rules 6 and 7
   at once; when it ends without that, call it again at once with the `idle` it printed. Do not pause
   between the steps of a brief either: the loop is the only waiting.
4. **Runners that do not come.** (The loop of rule 3 says `IDLE` for the runs it watches; each run that is
   not completed then counts as waiting.) The arm64 runners (`ubuntu-*-arm`, `windows-11-arm`, and above all the
   macOS runners `macos-26` and `macos-15-intel`) can be short, and GitHub cancels a job that no runner
   took after fifteen to seventeen minutes ("The job was not acquired by Runner of type hosted even after
   multiple attempts"). Together the two cases restart one run at most twice:
   - **The run waits.** When the loop reports `IDLE` (the run has had no job in progress for ten
     minutes), cancel the run, wait until it is `completed`, and restart what did not run:
     `gh run rerun <id> --failed`. A run in which a job is in progress is left alone.
   - **GitHub cancelled the job.** When a run is `completed` without success, look at every job that did
     not succeed. If each of them is `cancelled`, ran no step and carries the annotation "The job was not
     acquired by Runner of type hosted", restart them with `gh run rerun <id> --failed` and go back to the
     loop. A job with the conclusion `failure`, or a cancelled job that ran steps, is a result: it is not
     restarted, and rule 6 reads it.
5. Stop at the time budget, whatever the state, and leave the run as it is.
6. When a run is `completed`, read the logs: for every job the lines that match the patterns of the
   brief, and for every failed job the last 60 lines of `--log-failed`.
7. Report and end. The report is the conclusion of each run and attempt, one line for each job that did
   not succeed (with its annotation when rule 4 read it), the matched lines grouped by job with equal lines
   counted, the tails of the failed jobs, the restarts made and why, and what was still queued or running at
   the end. No advice and no fixes.

### The commands of the monitor

```sh
git push origin <branch>                               # a branch
git push origin <branch>:main                          # the merge of a branch that passed (a fast-forward)
gh workflow run release.yml --ref main                 # the dry run, only when the brief asks for it
gh workflow run release.yml --ref main -f macos=false  # the same without macOS, when the brief says macOS: no
gh variable set CI_MACOS --body false --repo avw1ein/sillydes   # macOS: no (true for yes), before the push
gh variable get CI_MACOS --repo avw1ein/sillydes
gh variable set CI_BOOK --body false --repo avw1ein/sillydes    # Book: no (true for yes), before the push
gh variable get CI_BOOK --repo avw1ein/sillydes
sha=$(git rev-parse HEAD)
gh run list --commit "$sha" --limit 20 --json databaseId,workflowName,event,status \
  --jq '.[] | "\(.databaseId) \(.workflowName) \(.event) \(.status)"'""

# The waiting loop, in the foreground (rule 3). It watches every run of the commit that the push, the dry
# run or the tag started (ref: the branch, main or the tag; event: push, or workflow_dispatch for a dry
# run), prints the state when it changes, and ends with ALL COMPLETED when the expected number of runs is
# there and all are completed, after two minutes (call it again), or with IDLE when no job of them has been
# in progress for ten minutes. idle: the time (seconds since 1970) since which no job has been in progress;
# 0 in the first call, then the value that the last call printed.
sha=<full hash>; ref=<branch, main or tag>; event=<push | workflow_dispatch>; want=<number of expected runs>
idle=<0, or the value of the last call>; last=""
for i in 1 2; do
  runs=$(gh run list --commit "$sha" --branch "$ref" --event "$event" --limit 20 \
    --json databaseId,workflowName,status,conclusion --jq '.[] | "\(.workflowName) \(.databaseId) \(.status) \(.conclusion)"' | sort)
  if [ "$runs" != "$last" ]; then date -u +%H:%M:%SZ; echo "$runs"; last=$runs; fi
  open=$(echo "$runs" | awk 'NF && $3 != "completed" { print $2 }')
  if [ -z "$open" ] && [ "$(echo "$runs" | grep -c .)" -ge "$want" ]; then echo "ALL COMPLETED"; break; fi
  busy=0
  for id in $open; do
    busy=$((busy + $(gh run view "$id" --json jobs --jq '[.jobs[] | select(.status == "in_progress")] | length')))
  done
  if [ "$busy" -gt 0 ]; then idle=0; elif [ "$idle" = 0 ]; then idle=$(date +%s); fi
  if [ "$idle" != 0 ] && [ $(( $(date +%s) - idle )) -ge 600 ]; then echo "IDLE"; break; fi
  [ "$i" = 2 ] || sleep 60
done
echo "idle=$idle"

# Runners that do not come (rule 4), the run waits.
gh run cancel <id>
gh run view <id> --json status --jq .status          # repeat once a minute until it says completed
gh run rerun <id> --failed

# Runners that do not come (rule 4), the run is completed without success: was each job that did not
# succeed cancelled before a runner took it? Then steps=0 and the annotation says "not acquired".
for j in $(gh api "repos/avw1ein/sillydes/actions/runs/<id>/jobs?per_page=100" \
    --jq '.jobs[] | select(.conclusion != "success" and .conclusion != "skipped") | .id'); do
  gh api repos/avw1ein/sillydes/actions/jobs/$j --jq '"\(.id) \(.conclusion) \(.name) steps=\(.steps | length)"'
  gh api repos/avw1ein/sillydes/check-runs/$j/annotations --jq '.[].message'
done
gh run rerun <id> --failed                           # only when every one of them is such a job

# The result. A log can be read when the run is completed.
gh run view <id> --json jobs --jq '.jobs[] | "\(.conclusion) \(.name) \(.databaseId)"'
gh api repos/avw1ein/sillydes/actions/runs/<id>/attempts/<n> --jq .conclusion   # `gh run view` shows a stale attempt right after a rerun
gh api repos/avw1ein/sillydes/actions/jobs/<jobid>/logs --allow-escape-sequences | tr -d '\033' \
  | grep -E "FAIL|error|skipped:|info:" | sed 's/^[0-9T:.-]*Z //' | sort | uniq -c
gh run view <id> --log-failed | tail -n 60
gh run download <id> --dir <directory outside the working tree>               # the artifacts of a dry run or of book.yml
```

## Changes to the workflows

- Actions are pinned to commit hashes, with the version in a comment.
- The labels are pinned, never `*-latest` for a build: `ubuntu-24.04` and `ubuntu-24.04-arm` for
  the Linux jobs of `build.yml`, `constant-time.yml`, `unicode.yml` and the release, with `g++-14` and `clang++`
  (the static binaries carry the glibc of Ubuntu 24.04), `ubuntu-26.04-arm` for the Valgrind job that knows the
  SHA-512 instructions of arm64, `ubuntu-24.04` for the book (`book.yml` and the job book of `release.yml`), `macos-26`
  (arm64) and `macos-15-intel` for macOS (never `macos-latest`),
  `windows-2025-vs2026` and `windows-11-arm` for Windows, `ubuntu-latest` for the jobs that build nothing
  (gate, record, and those of `release.yml` that only attest or publish). They change on purpose by the
  procedure in TESTING.md section 7, in every workflow at once.
- The Linux builds are those of the local check list (the presets, Ninja, `ctest --parallel`); the macOS
  builds are the preset `universal` with Apple clang, and the preset `ci` for the sanitizers (Ninja from
  Homebrew when the image lacks it); the Windows builds are MSVC (`cmake -S . -B build -DSILLYDES_WERROR=ON`,
  `--config Release`) and, in `build.yml`, MinGW in MSYS2 UCRT64; the s390x build is the preset `s390x`.
  No other workflow is added without the owner.
- The five builds of the release are in `build.yml` with the commands of `release.yml`; a change to one is
  made in both.
- Every job of `build.yml` and `constant-time.yml` but the gate needs the gate and runs only when it says
  so, and the job record needs every job. A macOS job runs only when the output `macos` of the gate (of
  `prepare` in `release.yml`) is `true`; a job that needs a macOS job checks the results of its needs and
  counts a skipped macOS job as passed only when that output is `false`. The runner lists that depend on
  macOS (interop, timing, the release targets) are made by the gate as JSON. The paths-ignore of
  `build.yml` and the documents of `tools/ci_record.sh` are the same list.
- The book is built with the same commands in `book.yml` and in the job book of `release.yml` (pandoc of a
  pinned release, checked against its SHA-256; the packages of [doc/README.md](../../../doc/README.md)); a
  change to one is made in both.
- A change to `release.yml` is tried with its dry run before the next tag; a change to the others with the
  run that their next push starts.

## Changes that need extra care

- **`scrub_stack`, `exit_process`, the allocators, anything vector-heavy or run after the wipe:** run the
  residue test several times on the Linux runners (clang, AVX-512), and the `scrub_stack` unit test
  everywhere (TESTING.md sections 2 and 3).
- **The phrase rules, `canonical_phrase`, `src/unicode_tables.h`, the names and magics of the formats in
  `src/version.h`, the labels, the ciphers and key derivations of both formats:** these are the file
  formats, 5.2.0 (DES layers) and 5.3.0 (AES-128 layers). Neither is changed: format 5.2.0 stays bit for
  bit, format 5.3.0 is frozen, and a change is a new format next to them, by the appendix of the
  make-release skill and on the owner's explicit decision. Never run `regenerate_unicode`, regenerate a
  fixture (`hello.sdes`, `test/format-5.2.0/`, `test/format-5.3.0/`) or update a stored known answer to
  make a test pass.
- **`src/text.cpp` (the canonical form of a phrase, the UTF-8 of a console line):** constant-time code,
  with the rules of STRUCTURE.md section 10. What a compiler makes of a mask differs with the compiler and
  the optimisation level, so run `ctest -L constant-time` with `g++` and `clang++` at
  `-DSILLYDES_OPT_LEVEL=0`, `2` and `3` before the hand-off, the branch report of arm64 builds of both
  compilers at the same levels (cross-compiled; `OBJDUMP=aarch64-linux-gnu-objdump tools/ct_branches.sh`,
  TESTING.md section 5), and `check_unicode`, which compares every
  result with the plain normaliser in `test/text_reference.cpp`. That file is the oracle: it is not
  edited to make a test pass. The `constant-time` and `unicode` workflows start on a change to
  `src/text.*`; arm64, macOS and MSVC are seen on a runner only (TESTING.md section 5).
- **`src/aes.cpp`, `src/aes_x86.cpp`, `src/aes_arm.cpp`, `cpu_has_aes()`, the AES part of `CMakeLists.txt`:**
  the portable code and the AES instructions must give the same bytes on every system (`primitives`
  compares them, and logs which one the program uses). The compiler flag for the instructions stays on
  the one file (STRUCTURE.md section 11.3). Read the jobs `portable-aes`, `windows-msvc` (arm64), `macos`
  (`universal` builds both files) and `big-endian` (no AES instructions: the portable code on a
  big-endian CPU), and the `constant-time` workflow, which starts on `src/aes*`.
- **`src/sha512*`, `cpu_has_sha512()`, the SHA-512 part of `CMakeLists.txt`:** the rules of the AES code, with the
  builds `old-cpu` and `portable`; the job `macos` on `macos-26` sets `SILLYDES_EXPECT_SHA512=1`.
- **`src/tweak_ring.*`, `start_thread` and what it calls:** the bytes of a file must not depend on the number of
  threads (`primitives` compares 0 to 7), the ring must go on with any number of them, and every stack is wiped by
  its thread. Read the builds `tsan` and `ct-*` and the residue scan of 1 MiB (STRUCTURE.md section 5.3).
- **`platform_*.cpp`:** no OS header and no stdio outside the platform layer; every hardening call best
  effort and silent; check STRUCTURE.md section 11.3 for the pitfalls of the system you touch.
- **A new test:** follow TESTING.md section 2 (loud skip, a control, ASCII source, bytes from C++, XOR tamper,
  shared buffer in timing tests, an independent source for expected values).
- **A claim about a system you cannot run** (a debugger is refused, a dump excludes a block) is not a result.
  Add it to the unverified list in SECURITY.md and TESTING.md section 8 instead, or build the experiment
  with a control, as `PT_DENY_ATTACH` was tried and dropped when the control was refused too.

## Documents to update with a change

- README: sections 1 (build and run per system), 7 (phrase and key file per shell), 8 (the per-system table),
  9 (error 7 and the others) when behaviour a user sees changes.
- SECURITY.md: what is protected, what is not, what is unverified.
- STRUCTURE.md: sections 2, 11 and 12 when the platform layer or the hardening changes.
- TESTING.md: the test and job tables and the local check list (section 1), the runner facts (section 7),
  new rules and findings; and the table at the head of this skill.
- ANALYSIS-COMMON.md: section 8 (per-system hygiene, resource check, constant-time verification,
  measurements). ANALYSIS.md (format 5.3.0) and ANALYSIS-5.2.0.md (format 5.2.0): section 14 (experiments).
- The make-release skill and STRUCTURE.md section 10 ("Making a release"), which say what the release
  workflow does; README.md section 1 and SECURITY.md ("Verifying a download") when the files of a release
  or their attestations change.
- CHANGELOG.md: under `[Unreleased]`; the release entry later begins with a bold line saying whether the
  file format changed.
- The book: every changed section of a document in its chapter in doc/book (the update-book skill);
  [doc/README.md](../../../doc/README.md) and the skill update-book when what the workflows do with the
  book changes.
- Memories: only durable facts (commands, conventions), and replace outdated ones.
