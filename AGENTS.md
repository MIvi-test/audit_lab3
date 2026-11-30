# Repository Guidelines

## Primary Purpose

Prioritize source-code analysis, defect reproduction, and test design. This repository supports a testing investigation rather than feature development. Derive expected behavior from the specification, not the current implementation. Change production code only through focused, evidence-backed fixes after a reproducing test exists; avoid unrelated features and refactoring.

## Project Structure & Module Organization

UniShop is a C11 teaching project with deliberately introduced defects.
- `include/unishop/`: public API headers, types, limits, and status codes.
- `src/`: product, cart, pricing, authentication, order, storage, and file modules; `main.c` provides the CLI.
- `tests/`: `minitest.h` assertion harness and `test_main.c` test runner.
- `fuzz/fuzz_import.c`: libFuzzer entry point for product parsing.
- `CMakeLists.txt`: library, executable, testing, and instrumentation configuration.

## Build, Test, and Analysis Commands

Run from the repository root:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
ctest --test-dir build --output-on-failure
./build/unishop_cli
```

These configure, compile, test, and run the example CLI. Use separate build directories:
- Sanitizers: configure `build-san` with `-DENABLE_SANITIZERS=ON -DCMAKE_C_COMPILER=clang`.
- Coverage: configure `build-cov` with `-DENABLE_COVERAGE=ON -DCMAKE_C_COMPILER=gcc`.
- Fuzzing: configure `build-fuzz` with `-DBUILD_FUZZERS=ON -DBUILD_TESTING=OFF -DCMAKE_C_COMPILER=clang`.

Build each configuration before running it. Follow `README.md` for gcovr, cppcheck, Valgrind, and fuzzing commands. Run `scan-build` over a clean rebuild so compilation actually occurs.

## Coding Style & Naming Conventions

Use four-space indentation, braces on the declaration/control line, and standard C11 without compiler extensions. Follow existing `us_` function/type prefixes, `_t` typedef suffixes, and `US_` constants/status codes. Keep public declarations in matching headers. Preserve API compatibility and make focused fixes. Compiler warnings include `-Wall -Wextra -Wpedantic -Wconversion -Wshadow`; no formatter configuration is supplied.

## Testing Guidelines

Name tests `test_<behavior>`, implement them as `static void`, and register them with `MT_RUN`. Use `MT_ASSERT_*` assertions. Reproduce each defect with a test that fails before the fix and passes afterward; rerun the suite and relevant analysis tools.

Every test must have a preceding annotation comment identifying the requirement, scenario/category, inputs or preconditions, and expected result, including return codes and state changes where relevant. Annotate individual table-driven cases as well. For example:

```c
/* Requirement: reject negative quantity. Category: negative/boundary.
 * Input: valid product, quantity = -1.
 * Expected: US_ERR_ARGUMENT; product stock remains unchanged. */
```

Cover positive execution with valid inputs and negative execution with invalid inputs, NULL pointers, malformed data, resource failures, and forbidden state transitions where applicable. Include boundary values and assert that rejected operations preserve state.

Target 90–100% line and branch coverage of `src/` through unit tests. Measure unit coverage separately from integration and fuzzing coverage; document uncovered paths without excluding code merely to raise the percentage. Coursework also requires 30 classified conditions, 25 added unit tests, eight table-driven suites, six integration tests, and all order-state transitions. Retain minimized fuzz inputs as regression fixtures.

## Commit & Pull Request Guidelines

Available history uses `first commit`; no established message convention exists. Use descriptive imperative subjects and one atomic defect fix per commit, including its regression test. PRs should describe the violated requirement, reproduction, root cause, fix, and validation commands/results; link relevant issues and evidence.

## Security & Experiment Integrity

Run only in isolation with dummy data and no elevated privileges. Preserve the original revision for all three approaches. Record AI prompts and validate recommendations before accepting them.

### Resource-Limited Runs with systemd

Run the investigated program, tests, sanitizer/Valgrind checks, fuzzing, and mutation testing inside a transient user systemd service using `systemd-run --user --wait --pipe --collect`. Apply limits to the entire process tree: `MemoryMax=1G`, `MemorySwapMax=0`, `TasksMax=256`, and an explicit `RuntimeMaxSec`. Use 360 seconds for short baseline checks; choose and record a suitable longer budget for full investigations, including at least 15 minutes of fuzzing when using the time-based coursework criterion. Set tool-specific timeouts and worker counts within the service budget.

Example for the existing baseline collector, from the repository root (it measures the saved original commit by default, not uncommitted changes):

```bash
systemd-run --user --wait --pipe --collect \
  --property=MemoryMax=1G --property=MemorySwapMax=0 \
  --property=TasksMax=256 --property=RuntimeMaxSec=360 \
  --working-directory="$PWD" \
  /usr/bin/python3 "$PWD/scripts/collect_baseline.py" \
  --cgroup-memory all ubsan parser-repro mutation
```

Use cgroup physical-memory limits rather than restrictive `RLIMIT_AS` or `RLIMIT_DATA` for ASan runs, which reserve a large virtual address range. Verify the effective cgroup limits before executing the workload; the collector's `--cgroup-memory` option checks memory and swap limits. systemd resource limits complement the existing namespace/filesystem/network isolation; retain that isolation for experimental runs.

The collector always verifies memory and swap limits; `--cgroup-memory` remains accepted for compatibility. To measure a different committed result, select it explicitly with `--revision <commit>` (or `--revision HEAD` for the current branch tip); record the resolved commit. Infrastructure tests live in `scripts/tests/` and run with `python3 -m unittest discover -s scripts/tests -v` inside the same limited systemd service. They do not count toward the coursework's UniShop unit-test quota.

Save the exact command, effective limits, exit status, logs, and any timeout or OOM termination with the experiment results. Distinguish resource-limit termination from a reproduced program defect. If the user systemd manager or required controllers are unavailable, report the blocked check rather than silently running without limits or escalating the workload to root.


## Coursework Requirements & Branch Workflow

The coursework specification is in `../Курсовая.docx` (relative to the repository root). Read its specification and research stages before deciding expected behavior or changing the experiment plan. The DOCX requires Git history and atomic fixes, a classical investigation, repetition of stages 3.2.1–3.2.7 with partial AI assistance on the original unfixed program, then fully automatic AI analysis and fixes on the original unfixed program, followed by comparison. It does not prescribe branch names or require a separate `classic` branch.

Use the following repository convention:
- Baseline: immutable source commit `6158118b53b4d210e0544fcc78d76b4d22ac2aa3`; the saved Git bundle is an additional recovery copy. Never infer the baseline from the current tip of `main`.
- `main`: classical investigation and its atomic regression-test/fix commits; shared planning and the final comparative report also live here. Distinguish shared preparation from experimental findings in the logs.
- `ai-assisted`: repeat the required stages from the baseline, using AI for individual tasks and validating each recommendation. Do not assign whole-codebase automatic analysis to this stage.
- `ai-auto`: start fully automatic analysis and fixes from the baseline; preserve the agent's result before subsequent AI validation or corrections.
- The existing `classic` branch is a legacy reference from the previous plan, not a fourth experiment or a required work branch. Do not delete or reset it as part of documentation upkeep.

Perform the investigations in coursework order. Both AI branches start from the original source, never from the fixed tip of `main` or each other. Do not merge or cherry-pick experimental fixes, tests, fuzz corpora, or findings into another experiment before its results are recorded for comparison. Shared specification and neutral workflow instructions may be supplied to each run; disclose prior knowledge and AI-assisted preparation rather than claiming blind independence.

Before switching branches, inspect `git status`: uncommitted and untracked files are not isolated by branch names. Preserve existing edits, and use clean separate worktrees when needed; build directories, coverage data, and experimental logs must also stay separate. Keep result directories named by approach (`classic`, `ai-assisted`, `ai-auto`) even though the classical work branch is `main`. Do not switch branches, rewrite history, or commit unrelated working-tree changes merely to update the plan.

Record who actually performed analysis, wrote tests, and proposed fixes. AI-generated analytical work must be disclosed even when committed on `main`; a branch name does not establish that work was done without AI. Keep automatic-run interventions and post-run AI validation separate. Compare confirmed results and limitations of all three approaches in the final report.


## AI Execution Across All Research Stages

The user explicitly requests that AI perform all work. The agent owns preparation, source analysis, test design, fixes, tool execution, validation, experiment logs, comparison, and the final report. Do not reserve research tasks or code validation for a human or stop merely because the next planned step was previously assigned to a human. Technical approvals required by the environment still apply.

Execute three disclosed AI modes: (1) a fixed seven-stage procedure using classical tools in `main`; (2) bounded model tasks with explicit validation in `ai-assisted`; (3) a goal-driven autonomous run in `ai-auto`, followed by a separately recorded AI validation pass. Preserve baseline isolation and all evidence requirements. Log actual prompts and responses; do not invent separate model calls or independent reviewers. This instruction does not require sub-agents.

Describe this as an adaptation of the coursework methodology: the first mode is not a human-only baseline, and AI validation is not independent human review. Record AI authorship in every mode and disclose prior knowledge. See `docs/plan/README.md` for the current execution plan.
