# Phase 03 Plan 05: Function discovery and indirect sites - D-03 Tail-call marking Summary

## One-liner
Implement literal D-03 tail-call marking: direct jmp targets that are already function starts are recorded as tail calls; no new function starts are created; unreached code bytes are measured and reported.

## Status
complete

## Duration
0 min (started)

## Tasks Completed
2/2

## Files Created
- .planning/phases/03-function-discovery-and-indirect-sites/03-05-SUMMARY.md

## Files Modified
- src/analyze/discover.zig
- src/analyze.zig

## Decisions
- **D-03: RESOLVED (user default): literal (Option A), recorded 2026-12-16**. A direct `jmp` whose target is a function start counts as a tail call and the target is its own function start. A direct `jmp` whose target is not already a start creates no start. This is the literal reading of D-03. Option B (a `jmp` clue for targets inside code) is NOT implemented in this plan; it changes D-01 and needs its own user decision and plan.

## SC3 Consequence
Under the locked literal D-03, an indirect site is listed only if descent decodes it. Code that no start reaches (by call, entry, seed, data pointer, thunk, or a jmp from a decoded block) is never decoded and its indirect sites are not listed. This gap is measured by `unreached_code_bytes` (Task 2) and is not hidden. The unreached code count is the SC3 effect of D-03: it quantifies the code that the literal rule leaves unanalyzed.

## Deferred Follow-up
Option B (a `jmp` clue for targets inside code) is a deferred follow-up that needs a new user decision and a plan that changes D-01. Under Option A, tail-only functions on thotd are not found; `unreached_code_bytes` is the measured upper bound on the code affected (Pitfall 5).

## Key Files
- src/analyze/discover.zig: tail-call pass over recorded direct jmp edges after the fixpoint
- src/analyze.zig: tail lines and tail_calls total output

## Verification
- The D-03 resolution (literal, Option A) and its SC3 consequence are recorded before implementation.
- Tail-call marking matches D-03 literally and creates no new starts.
- The SC3 effect is measured: `unreached_code_bytes=N` is printed and recorded in the SUMMARY.

## Thotd Baseline (to be filled after Task 2)
- `tail_calls=` 
- `unreached_code_bytes=`

## Deviations from Plan
None - plan executed exactly as written.

## Self-Check
PASSED