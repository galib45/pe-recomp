# Plan 06-10 summary: RT-01 reservability check (option A)

**Option taken: A.** Decided by the user; option B was not taken.

## What changed

- `src/lift.zig`: `spanReservable(base, size)` probes base..base+SizeOfImage with
  `mmap(MAP_FIXED_NOREPLACE)` and then `munmap`. It treats a kernel that returns another address as busy.
  `runWith` calls it after the rebase, before any output, for both `--all` and `--function`.
  On failure it prints `lift: 0x<base>..0x<end>: guest range not reservable` and exits 1 with no output.
  The end is exclusive (base + SizeOfImage).
- `src/pe/rebase.zig`: `sizeOfImage` is now `pub`, so the probe uses the same span the rebase checks.
- Test `lift refuses a busy guest span ...`: occupies the page at 0x00400000 and checks exit 1, the range
  in the message, and that no file is written. It skips if this process cannot take that page.

## Not changed (per the plan)

- `04-VERIFICATION.md` and `REQUIREMENTS.md` are not edited. The verifier re-checks the gap after this lands.
- `src/lift/corpus.zig` is not changed. Option A needs no corpus change.

## Verification

- `zig build test --summary all`: 6/6 steps succeeded, 420/441 tests passed, 21 skipped. Both test binaries exit 0
  (lift binary 364 pass / 18 skip; oracle binary 56 pass / 3 skip).
- Both bases pass through the probe: default 0x10000000 (existing test) and 0x00400000 (existing tests).
- Skipped: the game-gated tests (`PE_RECOMP_GAME`, `PE_RECOMP_RECOMP32_DIR` not set).
- Not verified: the runtime check on the game's machine (deferred).
