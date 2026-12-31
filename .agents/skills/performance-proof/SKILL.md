---
name: performance-proof
description: Finds performance defects by measurement and proves the fix with Z3 and exhaustive tests. Use when changing CPU, memory, or I/O accounting, a limit, a hot path, or a scan, or when a guest is slow or throttled.
license: MIT
---

# Performance Proof

Measure the cause, state the invariant, prove it, tie it to the code, and measure again. Apply this skill with [`testing-practices`](../testing-practices/SKILL.md).

## Operating Procedure

1. State the symptom as a number with a unit, and record a baseline.
2. Compare what the Sentry reports with what the host reports. A difference is a lead.
3. Read the code of the lead, and name the cost: a lock, a scan, a host call, or a wrong unit.
4. Write the invariant in one sentence, and prove it before the fix.
5. Write a test that fails on the old code for the intended reason.
6. Make the smallest fix.
7. Measure the old and the new build in turns, at least five times each.
8. Report the bounds of each proof, and every case that did not improve.

## Compare the Two Views

The guest view and the host view differ on a busy host. Read both over the same interval.

| Question | Guest view | Host view |
| :--- | :--- | :--- |
| CPU time | `usage_usec` in `cpu.stat` | `ps -o time= -p PID`, `getrusage` |
| Throttling | `nr_throttled / nr_periods` | CPU time divided by elapsed time |
| Disk writes | `/proc/diskstats` | `proc_pid_rusage` |
| Hot code | none | `sample PID 5` |

`cpu.stat` counts the wall time in which tasks run. Its usage can exceed the CPU time of the process several times.

## Prove the Arithmetic

Keep proofs in `tools/formal/`. Run them with `python3` and the `z3-solver` package.

- Assert the assumptions and the negated claim. `unsat` proves the claim for all integers.
- Prove a loop by induction: the start, then one step from any state that meets the invariant.
- Encode `q = a*b/c` as `q*c <= a*b < q*c + c`. Z3 handles this better than division.
- Ask for a witness of the defect. A concrete state explains it better than prose.
- Ask for a witness of each known limitation, and keep it in the file.
- Treat `unknown` as a failure.

> [!IMPORTANT]
> A proof covers its model only. Check each assumption against a measurement of the real host.

One proof first assumed an exact clock. A measurement showed that macOS reports CPU time in lumps of up to 1.6 ticks. The proof held, and the code still lost time.

Treat a `LIMITATION` witness as an open defect until you know its bound. One witness showed a task billed below its use. It looked small, but it had no bound. Measuring each task alone removed it.

## Tie the Model to the Code

- Enumerate all small states or operation sequences, and compare the code with the model.
- State the bound in a comment above the test. Never call a bounded test a proof.
- Test soundness (nothing is missed) and tightness (nothing extra is done) separately. A scan can be sound and still visit every page.
- Compare an optimized function with a plain reference version.
- Break the fix on purpose, and confirm that a test fails.

## Measure Without Fooling Yourself

- Print a marker from the test program, such as the thread count. A stale binary otherwise passes unnoticed.
- Divide by the elapsed time. Threads that wait can stretch a run of 8 s to 16 s.
- Put different kinds of neighbors beside a limited task: busy loops and disk writers. Equal neighbors can hide an unfair split.
- Repeat a surprising result before you report it. One run showed a task at 0.63 CPU under a limit of 0.5; three more runs did not.
- Vary the thread count. A defect of waiting threads does not show with one thread.
- Run the builds in turns, because the host load drifts.
- Find the missing time with counters before you change the code again.

## Completion Conditions

- [ ] The cause is measured, not inferred.
- [ ] Each proof prints `PROVED`, and each limitation has a witness.
- [ ] A test fails on the old code.
- [ ] The report shows old and new values, sample counts, and unchanged cases.
- [ ] A limit still holds after the fix: the measured use stays at or below it.
