---
name: runner-driven-development
description: Develop and verify SillyDES changes that can only be tested on Windows, macOS or other CI runners, or that touch the platform layer, the AES instructions of the CPU, memory hygiene, process or build hardening, the residue scan, the phrase rules, the CI workflows or the CMake build. Use when editing src/platform_*.cpp, src/aes_x86.cpp, src/aes_arm.cpp, test/test_os_*.cpp, cmake/, CMakeLists.txt, .github/workflows/, or when a CI job fails on one system only. Gives the branch-and-local-check loop, the runner monitor (a subagent on a small model such as Claude Haiku that alone pushes, starts and watches GitHub Actions runs and reports the result), the cost rules, the local checks that exist, how to handle flaky or CPU-dependent results, the changes that need extra care, and which documents to update.
---

# Working with CI runners

Windows and macOS (and arm64, s390x) code cannot be run on the usual development machine, and a
runner result is the only result that counts for it. There is no Wine, osxcross or cross-compiled run
used as a test, here or in CI. The code for the AES instructions of the CPU is of that kind:
`src/aes_x86.cpp` (AES-NI) and `src/aes_arm.cpp` (ARMv8 Cryptography Extensions) run only on a CPU of
their architecture, the arm64 one on macOS and Windows only on a runner, and the CI job `portable-aes`
is where the portable AES runs the whole suite. This skill is the loop that works. The knowledge behind
it is in the repository, not here:

- [TESTING.md](../../../TESTING.md): what is tested, the rules for writing a test, the residue scan, the
  runner facts, what cannot be verified;
- [STRUCTURE.md](../../../STRUCTURE.md) sections 11 and 12: the platform layer, per-system pitfalls
  (the AES instructions of the CPU among them), the memory and process hardening design;
- [SECURITY.md](../../../SECURITY.md): the threat model and the list of what is unverified.

Read the section that matches the file you are about to change before you change it.

## Who does what

Waiting for a runner is the expensive part of this work when the model that writes the code does it:
every look at a queue is a turn of that model. So the work is split. The split holds in every session,
also when this skill is not loaded: [.github/copilot-instructions.md](../../copilot-instructions.md) has
the same rule. Keep the two in step.

- **The model that writes the code** changes files, runs the local checks, commits locally, writes the
  brief for the monitor, and reads the monitor's report. It does not run `git push`, `gh workflow run`,
  `gh run watch`, `gh run list`, `gh run view`, `gh run rerun` or `gh run cancel`, and it does not wait:
  after the hand-off it does other local work or ends its turn, and reads the report once, when the
  notification of the monitor arrives. One look at a run that has finished (the pre-flight check of the
  make-release skill) is not waiting and needs no monitor.
- **The runner monitor** is a subagent on a small model. It alone pushes, starts, watches, restarts and
  cancels runs, and it returns a short report. In Copilot it is the `task` tool with `agent_type: task`,
  `model: claude-haiku-4.5` and `mode: background`; in another tool, the cheapest model that can run
  shell commands. This skill is the instruction to name that model.
- **No small model at hand:** nothing is pushed and no run is started. Say so, and give the owner the
  commands of the monitor section to run.

## Cost rules

- A run is started only when the owner has asked for a runner result for this change. A push to any
  branch starts `build` with its 23 jobs, seven of them on macOS runners, so a push is a run.
- One push for one batch. The local checks of step 2 pass first, and code, tests and documents go in
  the same push. A second push is for a failure the report shows, not for a tidy-up.
- One run for one workflow and one commit. A run that a push starts can appear minutes after the push
  (five and a half minutes, measured on 2026-12-02); a run started by hand in that time is a second run
  of the same jobs.
- A whole run is repeated (step 5) only for a result that depends on the CPU or on timing.
- Every hand-off has a time budget, and the monitor stops at it and reports what it has.

## The loop

1. **Branch** `port/<topic>` (or `docs/<topic>`), one OS feature per push. Keep Windows and macOS code small and behind the platform layer,
   so that most of a change compiles here and only the thin OS calls are first compiled on a runner.
2. **Check locally what can be checked** (all optional tools; skip what is not installed):
   - `cmake --preset ci && cmake --build --preset ci && ctest --preset ci` (about two minutes; needs 2 GiB free);
   - the same with `-DSILLYDES_HW_AES=OFF` in a build directory of its own: the portable AES end to end,
     which is what the CI job `portable-aes` does (every runner has the AES instructions);
   - the sanitizer build, which is the CI job `sanitize`: `cmake -S . -B build/san -DSILLYDES_SANITIZE=ON -DSILLYDES_WERROR=ON`,
     build, `ctest` (where Valgrind is installed, `ct_valgrind` fails in this build: Valgrind does not run a program built with ASan);
   - Windows files compile-only with MinGW: `x86_64-w64-mingw32-g++-posix -std=c++11 -O2 -Wall -Wextra -Werror -Isrc -Itest -c <file>`
     (it catches 32-bit `long` shifts and warnings; it never runs);
   - arm64 or s390x (big endian) under QEMU with `g++-aarch64-linux-gnu` or `g++-s390x-linux-gnu`
     and `QEMU_LD_PREFIX=/usr/<triple>`: configure with `-DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR=<cpu>
     -DCMAKE_CXX_COMPILER=<triple>-g++`, run `test_primitives` and the interop files of both formats
     (TESTING.md section 6);
   - generators: `-DSILLYDES_REGENERATE_SBOX=ON` target `regenerate_sbox` must change nothing, and
     `tools/fetch_ucd.sh <dir>` with `-DSILLYDES_REGENERATE_UNICODE=<dir>` target `check_unicode` must pass.
3. **Commit locally and hand the commit to the runner monitor** (next section). The brief names the
   branch, the commit, the workflows to expect and the lines of the logs that matter. Then stop waiting.
4. **Read the report once and fix forward** with one commit for what it shows. For something new and
   unproven, put `--timeout 240` on `ctest` and diagnostics on stderr, and remove both afterwards (a hung
   experiment holds a runner, and ctest drops stdout when it kills a test).
5. **Prove it is not luck**, for a result that depends on the CPU or on timing (the residue scan with
   AVX-512, the timing tests): the brief asks the monitor for two or three attempts of the whole run and
   for the conclusion of each, and the log should name the CPU. When failures alternate on one commit,
   suspect the harness before the program.
6. **Document** (section below) in the same commit as the code. When the whole `build` workflow (and
   `unicode` or `constant-time` when their paths changed) has passed on the branch and the owner wants the
   merge: `git merge --ff-only` locally, and a brief for the monitor to push `main`, delete the branch and
   report CI on `main`.
7. Commits carry `Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>`.

## The runner monitor

### The brief

The monitor knows nothing of the conversation, so the brief is complete. Fill in this text and give it
to the subagent together with the rules and the commands below it:

```text
You are the runner monitor for the repository avw1ein/sillydes, in <path of the working tree>.
Branch: <branch>. Commit: <full hash>, committed locally.
Do: <push the branch | watch the run that exists | start the release dry run | push main and delete the branch
     | what the make-release skill gives for a release>.
Expect these workflows for the commit: <build> <constant-time> <unicode> <release (dry run)>.
Attempts of the whole run: <1 | 2 | 3>.
In the logs, report every line that matches: FAIL|error|skipped:|info:<|more patterns>.
Time budget: <60> minutes from now. Follow the rules of the monitor. Change no file and make no commit.
```

### The rules of the monitor

1. Change no file, make no commit, create no tag, and push only what the brief names. `release.yml` is
   started only as the dry run that the brief asks for (`gh workflow run release.yml --ref <branch>`).
   A tag is pushed only in a release, when the brief names the tag and says that the owner has given
   the go-ahead (the make-release skill, section 5).
2. After a push, look for the run of the commit once a minute for at most ten minutes. Start `build` by
   hand (`gh workflow run build.yml --ref <branch>`) only when none has appeared by then, and if a second
   run of one workflow for the commit appears later, cancel the later one. One run for one workflow and
   one commit.
3. Wait with the loop below: one shell call of at most nine minutes that prints only what changed. Make
   no other call while it runs.
4. **Runners that do not come.** The macOS arm64 runners (`macos-26`) can be short ("Due to capacity
   constraints, jobs targeting macOS arm64 runners may experience longer queue times"), and GitHub cancels
   a job that no runner took after fifteen to seventeen minutes ("The job was not acquired by Runner of type
   hosted even after multiple attempts"). There are two cases, and together they restart one run at most
   twice:
   - **The run waits.** When the loop reports `IDLE` (the run has had no job in progress for ten
     minutes), cancel the run, wait until it is `completed`, and restart what did not run:
     `gh run rerun <id> --failed`. A run in which a job is in progress is left alone, also when other
     jobs are queued.
   - **GitHub cancelled the job.** While other jobs of the run are in progress the loop does not report
     `IDLE`, and GitHub cancels the job that waits; the run then ends as `failure` although no program
     failed. When a run is `completed` without success, look at every job that did not succeed. If each
     of them is `cancelled`, ran no step and carries the annotation "The job was not acquired by Runner
     of type hosted", restart them with `gh run rerun <id> --failed` and go back to the loop. A job with
     the conclusion `failure`, or a cancelled job that ran steps, is a result: it is not restarted, and
     rule 6 reads it.
5. Stop at the time budget, whatever the state, and leave the run as it is.
6. When a run is `completed`, read the logs: for every job the lines that match the patterns of the
   brief, and for every failed job the last 60 lines of `--log-failed`.
7. Report and end. The report is the conclusion of each run and attempt, one line for each job that did
   not succeed (with its annotation when rule 4 read it), the matched lines grouped by job with equal lines counted, the tails of the failed jobs,
   the restarts made and why, and what was still queued or running at the end. No advice and no fixes.

### The commands of the monitor

```sh
git push -u origin <branch>
sha=$(git rev-parse HEAD)
gh run list --limit 12 --json databaseId,workflowName,headSha,event,status \
  --jq ".[] | select(.headSha == \"$sha\") | \"\(.databaseId) \(.workflowName) \(.event) \(.status)\""

# The waiting loop. One call lasts at most nine minutes and prints the state when it changes. idle counts
# the minutes without a job in progress; start the next call with the value that the last one printed.
id=<run id>; idle=<0, or the value of the last call>; last=""
for i in 1 2 3 4 5 6 7 8 9; do
  now=$(gh run view "$id" --json status,conclusion,jobs --jq '"\(.status) \(.conclusion)", (.jobs[] | select(.conclusion != "success" and .conclusion != "skipped") | "  \(.status) \(.conclusion) \(.name)")')
  if [ "$now" != "$last" ]; then date -u +%H:%M:%SZ; echo "$now"; last=$now; fi
  case "$now" in completed*) break ;; esac
  case "$now" in *"  in_progress "*) idle=0 ;; *) idle=$((idle + 1)) ;; esac
  if [ "$idle" -ge 10 ]; then echo "IDLE"; break; fi
  sleep 60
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
gh run download <id> --dir <directory outside the working tree>               # the artifacts of a release dry run
```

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
  the one file (STRUCTURE.md section 11.3). Read the jobs `portable-aes`, `windows-arm64`, `macos`
  (`universal` builds both files) and `big-endian` (no AES instructions: the portable code on a
  big-endian CPU), and the `constant-time` workflow, which starts on `src/aes*`.
- **`platform_*.cpp`:** no OS header and no stdio outside the platform layer; every hardening call best
  effort and silent; check STRUCTURE.md section 11.3 for the pitfalls of the system you touch.
- **A new test:** follow TESTING.md section 2 (loud skip, a control, ASCII source, bytes from C++, XOR tamper,
  shared buffer in timing tests, an independent source for expected values).
- **Workflows:** actions are pinned to commit hashes; Linux release builds are static (`-DSILLYDES_STATIC=ON`) on `ubuntu-22.04`; the Windows
  and macOS labels are pinned (`windows-2025-vs2026`, `macos-26`; never `windows-latest` or `macos-latest`) and
  changed on purpose by the procedure in TESTING.md section 7, in every workflow at once; a release is tried with the workflow's dry
  run before a tag, which the runner monitor starts when the brief asks for it.
- **A claim about a system you cannot run** (a debugger is refused, a dump excludes a block) is not a result.
  Add it to the unverified list in SECURITY.md and TESTING.md section 8 instead, or build the experiment
  with a control, as `PT_DENY_ATTACH` was tried and dropped when the control was refused too.

## Documents to update with a change

- README: sections 1 (build and run per system), 7 (phrase and key file per shell), 8 (the per-system table),
  9 (error 7 and the others) when behaviour a user sees changes.
- SECURITY.md: what is protected, what is not, what is unverified.
- STRUCTURE.md: sections 2, 11 and 12 when the platform layer or the hardening changes.
- TESTING.md: the test and job tables, new rules and findings.
- ANALYSIS-COMMON.md: section 8 (per-system hygiene, resource check, constant-time verification,
  measurements). ANALYSIS.md (format 5.3.0) and ANALYSIS-5.2.0.md (format 5.2.0): section 14 (experiments).
- CHANGELOG.md: under `[Unreleased]`; the release entry later begins with a bold line saying whether the
  file format changed.
- Memories: only durable facts (commands, conventions), and replace outdated ones.
