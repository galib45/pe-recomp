# 06-09 run log: the pe-recomp build of the game on Linux

Date: 2026-12-30. pe-recomp at `bedf30c`, zig 0.17.1. Game project: scratch copy of thotd-recomp at `e78e795` plus `06-09-thotd.patch`.

**Result:** the game links, reaches the title screen and plays. The one crash seen was in the game host, not in the lifter, and is fixed in the patch. No pe-recomp source change was needed.

2655 of the 4366 functions run from pe-recomp's lift. The other 1711 are refused or forced out; old C from the Python lifter covers those that have a body there, so **the build still needs the Python lifter's output**.

## Commands

```sh
# apply the patch to a checkout of thotd-recomp at e78e795 that has game/ and work/thotd_nocd.exe
git apply 06-09-thotd.patch
export PE_RECOMP=<pe-recomp>/zig-out/bin/pe-recomp
export THOTD_OLD_GEN=<folder with the Python lifter's recomp_NNNN.c>   # default: src/recomp/gen
scripts/pe_recomp_run.sh              # lift, build, play
scripts/pe_recomp_run.sh --build      # lift and build only
scripts/pe_recomp_run.sh --test 240   # lift, build, run 240 s without a screen, sound or input
```

On this machine, `~/.cache/pe-recomp-p11/repro.sh` sets the paths, builds pe-recomp, and takes the same arguments.

## Logging old-C calls

`THOTD_LOG_OLDC=1 scripts/pe_recomp_run.sh --build`, then run `zig-out/thotd_recomp game/thotd.exe 2> oldc.log`. Each old-C body writes `[oldc] <VA>` the first time it runs.

At pe-recomp `f8dc45d`, an 80 s headless run (menus and attract mode only) called 16 of the 44 old bodies: 0057BC33 0059368D 005936C6 0058781F 00593666 0058E221 00563440 005796F4 0058D054 00411940 0041196C 00411A60 00587F8A 0058E914 0043E304 004776C8. No trap stub was hit. The counts elsewhere in this log are from the earlier `bedf30c` run.

At `41a062a` (fs:, leftover instructions, lifted mid-function entries, `[setjmp]`): 4010 of 4171 functions from pe-recomp, 20 old-C bodies, 146 trap stubs. A 100 s headless run called one old body, 00587F8A. That run was in fact hung on a black screen (an old-C alias thunk into a lifted mid-function entry); fixed in the patch, after which frames render and the calls seen in 30 s are 00587F8A and 0058E914. The patch now sets `[setjmp]`, empties `[fallback] functions` and compiles `pe_recomp_setjmp.c`.

The patch also corrects seed 0x0044B070 to 0x0044B071.

## The crash

SIGSEGV in `sub_004C15B4`, called from `sub_004C0DB0`, from `sub_0043E304`. It came 84 to 91 s into the attract mode.

- The instruction at 0x004C1681 reads a dword at `[eax*4 + 0x100000]`. The displacement has no relocation entry and is outside the image. In gdb the index was 0, so the address was exactly 0x00100000.
- It runs when the word at 0x00DA0CDC is 3.
- The value goes to 0x00DA0B44. No other instruction in the old C names that address.
- **The old build crashes too.** `build/thotd_recomp` (all old C) faults at the same guest address in the same function, so this is not a lifter bug. The Linux host leaves 0x00100000 unmapped. That the read succeeds on Windows is an assumption; it was not tested.
- Fix: `src/linux/main.c` reserves a zeroed 64 KB block at 0x00100000 before the game is loaded.

| Build | Attract mode, real clock, no input |
|---|---|
| old C only | SIGSEGV at 91 s |
| pe-recomp, before the fix | SIGSEGV at 84 s (2 of 2 runs) |
| pe-recomp, fixed | ran the full 900 s (timeout) |

## Lift and build

| Step | Result |
|---|---|
| First lift | 4366 functions, 1638 from old C (2 forced), 73 more alias hosts found |
| Second lift | 1711 from old C (75 forced), 0 more alias hosts |
| Final lift | 47 mid-function entries, 1480 old-C bodies, 278 trap stubs |
| Same as the Dec 18 lift | yes: the .ll units are byte-identical |

The Dec 18 config lacked `extern_functions = ["thotd_watcom_longjmp"]`; it is now in `config/pe-recomp.toml`.

## What was run

All runs used the dummy video driver or Xvfb, and dummy sound.

| Run | Result |
|---|---|
| Delivered script from an empty `src/recomp/ll`, `--test 240` | still running at 240 s |
| Attract mode, fixed build | ran the full 900 s (timeout). Screenshots: intro, demo play and title, looping |
| Scripted mouse player | 651 s, then the game ended itself with `ExitProcess(1)`. The last five screenshots before that show the "Are you sure?" quit dialog, so a random click most likely chose Yes; that a normal quit returns 1 was not confirmed. Earlier screenshots: stage 1 play with shooting, reload and lives; a boss fight; high scores |
| Second scripted player | ran the full 700 s (timeout). It clicked into Options and Controller Config and stayed there |
| Attract mode at native 2x | ran the full 360 s (timeout), final build |
| Replay `title_to_gameplay`, 75 s, against the old build | 50 of 50 dumped frames identical |
| Replay with random clicks, against the old build | 138 of 138 common frames identical |

No run of the fixed build printed a trap line.

The replays compare **menus and title only**. The replay clock advances once per shown frame, so both builds stall at the first scene load. Gameplay was checked by looking at screenshots, not by a frame comparison.

## Not verified

- A complete play-through, stages 2 to 4, the ending, two players, saving scores.
- Real sound, a real screen, a real mouse or gamepad.
- The launcher's changed Recompile step: it compiles, but was not run. Regenerating `src/recomp/gen` was not run either; the existing output was used.
- Unresolved indirect calls: the runs ended by timeout, so any summary printed at exit was not seen.
- The cross-check against `analyze`'s lists that plan 06-09 asks for was not done.

## Known gaps

### Why 1711 functions do not run from pe-recomp

| Count | Reason in fallback.txt |
|---|---|
| 1331 | x87 (Phase 5) |
| 82 | undecodable |
| 77 | segment register move |
| 75 | config [fallback] functions |
| 34 | BCD (not in Phase 4 set) |
| 25 | trap instruction (Phase 6) |
| 20 | port I/O |
| 13 | system or segment instruction |
| 12 | fs or gs segment (Phase 9 TEB) |
| 9 | not in the Phase 4 instruction set |
| 8 | far control transfer |
| 5 | interrupt flag |
| 5 | rep prefix on a non-string instruction |
| 4 | direct call to a non-function-start |
| 2 | 16-bit address size |
| 2 | 8- and 16-bit divide (Phase 4 deferred) |
| 2 | 16-bit push is not supported yet |
| 1 | jump target outside the code section |
| 1 | segment override ss is not supported yet |
| 1 | SSE or MMX (later phase) |
| 1 | enter with nesting level above 0 (not lifted) |
| 1 | switch table outside the code section |

### Forced to old C by the config (75)

0043E304 and 00563440 call the Watcom `__setjmp`, and only the old C has the landing pad. The other 73 host old-C alias thunks.

    00425E4C 00426188 004327C4 004358CC 0043E304 00448ED8 0045F4B8 00480604 00499170 0049A03C
    0049A300 0049B660 0049B908 0049CAD0 004A7F1C 004A878C 004A9698 004A9EBC 004AA749 004AB200
    004CAB54 004CD46C 004CDA9C 004CDBF0 004CE834 004D14B8 004D1F63 004D24A8 004D2A1A 004D2DBF
    004D2EA8 004D94B0 004DAE90 004DF044 004DF364 004E6EAC 004E9C44 004EAB90 004ED49C 004EE4C0
    004F6EEC 004F70CC 004F7378 004F7618 004F7CB8 004F7F4C 004F81DC 004F85A8 004FB180 004FB350
    004FB6D4 004FBA64 004FE3F4 004FE53C 004FE8B8 004FEC58 00500158 00500628 00500800 00500CD4
    00500E8A 00501194 005014F8 005017A0 005019D4 00501BA0 00502600 00502A18 00502CA4 0050DFE0
    005155C8 00515D1C 0051684C 0051D073 00563440

### Trap stubs (278)

These have neither a pe-recomp lift nor an old-C body. Reaching one ends the game with exit status 4 and a `pe_recomp_trap` line.

undecodable (80):

    004489A0 00448D4C 00448DB8 00448EB0 00448EC0 0048F4A0 004AAE9C 004BEBC0 004BEBC8 004BEBD0
    004BEBD8 004BEBE0 004BEBE8 004BEBF0 004BEBF8 004BEC00 004BEC08 004BEC10 004BEC18 004BEC60
    004BEC68 004BEC70 004BEC78 004BEC80 004BEC88 004BEC90 004BEC98 004BECA0 004BECA8 004BECB0
    004BECB8 004BECC0 004BECC8 004BECD0 004BECD8 004BECE0 004BECE8 004BECF0 004BECF8 004BED00
    004BED08 004BED10 004BED18 004BED20 004BED28 004BED30 004BED38 004BED40 004BED48 004BED50
    004BED58 004BED60 004BED68 004BED70 004BED78 004BED80 004BED88 004BED90 004BED98 004BEDA0
    004CF060 004D35B4 004E1A00 004E1A04 004EE4B0 004FB33C 004FB554 00500E34 0050DFD0 0050E164
    005155B4 0051EECC 00532F44 0053EC2C 0053EC74 0053ECD2 0055433C 00554A4C 005697B4 005969E0

segment register move (43):

    00411F80 0041DD08 00442DC0 00442DCC 00442E14 004805F0 004CD450 004D1498 004D5EE0 004D5F10
    004D5F40 004D6004 004D6008 004D6198 004D6238 004D6C30 004D6DA8 004F75EC 004FB6AC 00500614
    005014C8 005014E8 00501E20 00502DFC 0050938C 005133F2 0051E810 0051F1C0 00524F89 0053EB41
    0053EB44 00553AE8 00553DBC 00553EDC 00553FDC 005540FC 0055448C 00554F68 00560E28 005618A8
    00561DE8 00587450 00596A70

x87 (Phase 5) (35):

    00445084 0046BD94 0046BF74 004A8770 004A9EA0 004AA958 004AC46C 004AD84C 004B4048 004BA018
    004C5B5C 004CDA8C 004CDBDC 004D3DDC 004D4168 004D4988 004D6288 004D94A0 004DA00C 004DDE30
    004EDBAC 004EE31C 004F7360 004F7CA8 004F7F3C 004FE8A4 004FF57C 004FF850 005029FC 00505AF4
    0051683C 005169B0 0055FE68 0057DA40 00596A00

BCD (not in Phase 4 set) (34):

    0041B830 00442DD8 00442DE4 00442DF0 00442E08 00448E74 00467E84 0049CC9C 004AB1E8 004BEC20
    004BEC28 004BEC30 004BEC38 004BEC40 004BEC48 004BEC50 004BEC58 004D26CC 004D6348 004D6888
    004D6948 004D6A2C 004EDEF0 00501168 005025E8 0051EBD8 0052358D 005235F0 00523768 0053ECE8
    0053ECF4 00553AC0 0058E4CB 00593123

port I/O (20):

    00416770 0041F6EC 0041F708 00425E34 0049AAEC 004B8118 004BE72C 004D6648 004D6708 004D67C8
    004EAB7C 004EE938 004F6ECC 004F6EDC 004FE3DC 004FE528 004FEC40 004FFF80 00553BCC 00553D10

system or segment instruction (13):

    00442DFC 0046011C 004D1E68 004FACAC 00502C8C 00506310 00523A5B 00523A5C 0052735C 00553C0C
    00553C80 00553CC8 00561E5C

trap instruction (Phase 6) (8):

    0042AEA4 0049CE80 004CEE94 004D2494 004D6A08 004E1974 00510E80 0053EB54

not in the Phase 4 instruction set (8):

    00448E8C 0046AD90 004CE184 004D5E20 004D5E50 004DF034 004ED3E0 004ED414

far control transfer (7):

    0041E410 004A967C 004CDEB4 004D2E48 004DF350 004F8598 00501790

fs or gs segment (Phase 9 TEB) (6):

    00499CD0 004AF728 004BA22C 004D64C8 00538D44 0053EBE4

interrupt flag (5):

    0041DD24 0042572C 004DDFA4 00501184 0057F410

rep prefix on a non-string instruction (5):

    0049F12C 004D6588 004FF19C 0051CFC0 0051CFEC

mid-function entry, no old-C body (4):

    00448EFB 0045BBCB 004EB1D3 00593600

direct call to a non-function-start (3):

    0045C8C4 0049CAB0 004CE824

16-bit address size (2):

    0053EB9C 00553D58

jump target outside the code section (1):

    0048F4B0

segment override ss is not supported yet (1):

    004D6408

SSE or MMX (later phase) (1):

    004DDAF0

enter with nesting level above 0 (not lifted) (1):

    004E6E9C

8- and 16-bit divide (Phase 4 deferred) (1):

    00553D98
