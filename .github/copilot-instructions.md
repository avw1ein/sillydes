# Instructions for AI assistants working on SillyDES

## The documents say what is known now

Every document says what is known now: README.md, SECURITY.md, STRUCTURE.md, TESTING.md, the three analysis
documents (ANALYSIS.md, ANALYSIS-5.2.0.md, ANALYSIS-COMMON.md), the two picture documents, every section of
CHANGELOG.md, the chapters of the book in doc/book, and the comments in the code. Do not refer to, correct or argue with what
an earlier text said.

- Do not write "earlier revisions said", "was given as", "is now", "no longer", "corrected", "superseded",
  "withdrawn", "reassessed", "contrary to" or "than stated", and do not add a section or a list that says
  how the conclusions changed.
- When a figure or a finding changes, replace it in place in every document that names it, the sections of
  released versions in CHANGELOG.md included. The text must read as if it had always said so. Search all
  documents for the old figure before you finish.
- The changelog says what a release contains and what it changes in the program and its files. It does not
  say what a document claimed before.
- Where a measurement comes from (which release, which tool) is a fact, not history. It stays, in section 14
  of ANALYSIS.md and of ANALYSIS-5.2.0.md.
- In your answers to the user you may say what you changed. In the files you may not.

The same rule for maintainers is in STRUCTURE.md, section 10. Keep the two in step.

## The book follows the documents

doc/SillyDES.pdf is everything that the documents say as one book that stands alone. Its text is a
manuscript of its own in doc/book, a chapter to a file, and every section of a document has a label there.

- When you change a Markdown document, make the same change in the chapter that holds that section, in the
  same task. `doc/book/build.sh check` lists the sections that changed and the label of each in the book.
  Then run `doc/book/build.sh sync`, and `doc/book/build.sh pdf` when pandoc and LuaLaTeX are there; without
  them say that the PDF was not built.
- The text of the book names no Markdown document and has no link to a file: it refers to its own chapters
  and sections with `@sec:...`. Its build stops on anything else.
- Load the skill update-book ([skills/update-book/SKILL.md](skills/update-book/SKILL.md)) before you edit a
  chapter: it has the steps, the conventions of the manuscript and the checks. doc/README.md has the same
  for maintainers.

## GitHub Actions runs are started and watched by a small model

This holds in every session and for every task, also when no skill is loaded.

- The model that writes the code does not run `git push`, `gh workflow run`, `gh run watch`,
  `gh run list`, `gh run view`, `gh run rerun` or `gh run cancel`, in the foreground or in a background
  shell, and it does not wait for a run or look at one again and again. A push to any branch starts the
  `build` workflow, so a push is a run.
- All of that is the work of the runner monitor, a subagent on a small model: the `task` tool with
  `agent_type: task`, `model: claude-haiku-4.5` and `mode: background`. This instruction is the one that
  names the model. Give the monitor a complete brief, do not wait for it, and read its report once, when
  its notification arrives.
- Before the first hand-off, load the skill runner-driven-development
  ([skills/runner-driven-development/SKILL.md](skills/runner-driven-development/SKILL.md)): it has the
  brief, the rules and the commands of the monitor, the time budget, and the rule for runners that do
  not come. A release goes the same way, by the make-release skill.
- No run is started unless the owner has asked for a runner result for the change. Without that, commit
  locally and say that nothing was pushed.
- Without a small model at hand, nothing is pushed and no run is started: say so and give the owner the
  commands.
- One look at a run that has finished is not waiting and needs no monitor.
