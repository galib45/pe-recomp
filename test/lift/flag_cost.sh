#!/bin/sh
# Flag cost on a real hot loop (Phase 4 plan 09). Lifts one function from a game executable,
# compiles the lifted module with `zig cc -S -O2`, and counts what the optimiser left of the flag
# work. Usage: test/lift/flag_cost.sh <exe> [hexVA]   (default VA 0x0044343C, thotd)
#
# Output (exit 0):
#   loop_insns=<n> loop_flag_insns=<n> exit_flag_stores=<n> exit_popcnt=<n>
#   function=0x<VA> ir_backedges=<n> asm_back_jumps=<n>
#   (asm_back_jumps counts jumps to an earlier label in the layout, the yield path included)
# Exit 1: the lift refused (its message is printed); exit 2: usage or no backward branch in the IR.
#
# Measures (on the optimised assembly, one function):
#   loop_insns       instruction lines in the body: from the first block label to the exit block
#                    (the block holding the first store to a g_flag_ global)
#   loop_flag_insns  flag materialisation in that body: setcc, pushf, lahf, sahf, popcnt, or any
#                    reference to a g_flag_ global. A cmp or test that feeds a branch is not counted:
#                    the branch needs it.
#   exit_flag_stores stores to g_flag_ globals in the whole function (the exit publish)
#   exit_popcnt      popcnt instructions in the whole function
#
# The lift runs at base 0x00400000 (thotd's linked base, delta 0). Everything is written to a
# temporary directory that the script removes on exit; the game file is only read.

set -eu

if [ "$#" -lt 1 ]; then
    echo "usage: $0 <exe> [hexVA]" >&2
    exit 2
fi
EXE=$1
VA_HEX=${2:-0x0044343C}
PE=${PE_RECOMP:-./zig-out/bin/pe-recomp}
BASE=0x00400000

VA=$(( VA_HEX ))
NAME=$(printf 'sub_%08X' "$VA")

TMP=$(mktemp -d "${TMPDIR:-/tmp}/pe-recomp-flagcost.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
trap 'exit 130' INT TERM

OUT="$TMP/out"
mkdir "$OUT"

# 1. Lift. A refusal is printed by the lifter and reported here (exit 1); nothing is hidden.
if ! "$PE" lift "$EXE" --function "$VA_HEX" --base "$BASE" --out "$OUT"; then
    echo "flag_cost: the lift refused function $VA_HEX (message above)" >&2
    exit 1
fi
LL="$OUT/$NAME.ll"
if [ ! -f "$LL" ]; then
    echo "flag_cost: lift wrote no $NAME.ll" >&2
    exit 1
fi

# 2. The lifter's CFG must have a backward branch, or the loop is not a loop.
IR_BW=$(awk '
    /^b_[0-9A-F]+:/ { cur = substr($1, 3, 8) }
    {
        s = $0
        while (match(s, /label %b_[0-9A-F]+/)) {
            t = substr(s, RSTART + 9, 8)
            if (t <= cur) { bw++; if (first == "") first = cur " -> " t }
            s = substr(s, RSTART + RLENGTH)
        }
    }
    END { printf "%d %s\n", bw + 0, first }
' "$LL")
IR_COUNT=${IR_BW%% *}
if [ "$IR_COUNT" -eq 0 ]; then
    echo "flag_cost: $VA_HEX has no backward branch in the lifted CFG; choose another function VA" >&2
    exit 2
fi

# 3. Optimise the module at -O2 and measure the assembly.
ASM="$OUT/$NAME.s"
zig cc -S -O2 -Wno-override-module -Wno-unused-command-line-argument "$LL" -o "$ASM"

awk '
    # Pass 1 (the file, first time): the body start, the exit block and the label lines.
    FNR == NR {
        if ($0 ~ /^\.LBB[0-9_]+:/) {
            lab = $1; sub(/:$/, "", lab); labline[lab] = FNR
            if (first == 0) first = FNR
            lastlab = FNR
        }
        if (exitlab == 0 && $0 ~ /g_flag_/) exitlab = lastlab
        next
    }
    # Pass 2 (the same file, second time): the counts.
    {
        if ($0 ~ /^\tpopcnt/) popcnt++
        # A store to a flag global is a GOT load of the global followed by a mov into (%reg).
        if (pend && $0 ~ /^\tmov[a-z]*\t.*\(%/) stores++
        pend = ($0 ~ /g_flag_/) ? 1 : 0
        if ($1 ~ /^j/ && $2 ~ /^\.LBB/ && ($2 in labline) && labline[$2] < FNR) asm_bw++
        inbody = (first > 0 && FNR >= first && (exitlab == 0 || FNR < exitlab))
        if (inbody && $0 ~ /^\t[a-z]/) {
            loop_insns++
            if ($0 ~ /^\tset[a-z]*\t/ || $0 ~ /^\t(pushf|lahf|sahf|popcnt)/ || $0 ~ /g_flag_/) loop_flag++
        }
    }
    END {
        printf "loop_insns=%d loop_flag_insns=%d exit_flag_stores=%d exit_popcnt=%d\n",
            loop_insns + 0, loop_flag + 0, stores + 0, popcnt + 0
        printf "function=0x%08X ir_backedges=%d asm_back_jumps=%d\n", VA, IR_BW_N, asm_bw + 0
    }
' VA="$VA" IR_BW_N="$IR_COUNT" "$ASM" "$ASM"
