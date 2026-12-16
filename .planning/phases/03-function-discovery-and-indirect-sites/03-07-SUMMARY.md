# Plan 03-07 Summary: Automated seed probe from HIGHLOW pointers in data

## What was built

- `src/analyze/probe.zig`: `probeFunctionBody`, a port of pcrecomp's `probes_as_function_body` on the Zydis decoder. A candidate is accepted when a decode run reaches `RET` or an unconditional `JMP`. It is rejected for a vtable (three aligned code pointers), an ASCII or UTF-16 string, four zero-fill pairs, an undecodable byte, `int3`/`hlt`/`ud2`, or no terminator in a window that stops short of the section end.
- `src/analyze/probe_test.zig`: 14 unit tests for accept and reject cases.
- `src/analyze/discover.zig`: the probe runs in `buildStatic`. A HIGHLOW site stored outside executable sections whose stored VA lies in code is probed. Accepted candidates become `probed` starts. Candidates inside jump tables or config skip ranges are not probed.
- Clue order is now `entry, seed, probed, data_ptr, thunk, call`.
- Fixed a pre-existing panic in `walkBlock`: an undecodable sample near the section end copied fewer than 4 bytes into a fixed `[4]u8` (safe-build panic).

## Results on thotd (`analyze`, deterministic across two runs)

| Measure | Before 03-07 | After 03-07 |
|---|---|---|
| functions | 3261 | 3261 |
| clue data_ptr | 1908 | 1086 |
| clue probed | 0 | 822 |
| probe candidates | — | 1671 (1262 accepted, 822 unique) |

The probe accepted 822 unique addresses, and every one was already a function start from a `data_ptr` clue. The probe therefore relabels starts and adds none.

## Deviation from the plan

The plan expected `functions >= 5000`. That figure assumed the probe would add new starts. It cannot on thotd, because every HIGHLOW pointer into code that is stored in data is already a `data_ptr` start (decision D-01 clue 4). The pcrecomp seed count of 2,481 refers to the same addresses. The plan's pins were not changed to match guessed numbers.

Where the remaining gap to pcrecomp's 10,839 functions comes from is not yet known. The likely source is pcrecomp's candidate set from every `E8`/`E9` byte (`find_branch_targets`), which our decoder-based descent does not use. Confirming that is a separate item.

## Precedence conflict to decide

The plan lists `Call > Probed`, but Phase 3 already ranked `data_ptr` above `call`. Probed must outrank `data_ptr` to change anything, so it now also outranks `call`. A function that is both called and probed is labelled `probed`. Keeping the call label would mean changing the Phase 3 `data_ptr` vs `call` rule, which was not done.

## Tests

- `zig build test`: pass.
- `zig build test -Dgame=<thotd.exe>`: pass, including `analyze thotd pins`.
- Two consecutive `analyze` runs on thotd are byte-identical.
