Chosen option: (b)

# x87 precision policy

1. **Choice.** Double precision with documented drift. Decided by the user on 2026-12-18 (P5-01).
2. **Representation.** The stack is the recomp32 header's: `double g_st[8]` with ST(0) in slot 0, `g_fp_top`, `g_fpu_cw`, and the `int64_t g_st_i64[8]` shadow that keeps `fild`/`fistp` qword exact. `fld m80` rounds to double; `fstp m80` widens.
3. **Rounding and precision control.** `fist`, `fistp`, `frndint` and m32 stores follow RC (control word bits 10-11). Out-of-range and NaN integer stores give the integer indefinite. The model always computes at 53 bits, to nearest.
4. **Oracle rule (i).** The native reference runs with precision control set to 53 bits (control word 0x027F), and each result must match bit for bit.
5. **Drift measured.** Not measured. The drift probe (05-01 Task 1, `analysis/drift_probe.txt`) was skipped for time, so how often 53-bit and 64-bit intermediates give different doubles is unknown.

Named drift, not checked by the fixtures:

- Guest code that runs at 64-bit precision (the 0x037F default) can differ in the last bits, including 80-bit constants such as `fldpi` used in arithmetic.
- `fldcw` directed rounding does not change `fadd`, `fsub`, `fmul`, `fdiv`, the loaded constants or `fld m80`.
- The x87 exponent range is wider than a double's, so intermediate overflow, underflow and subnormal results can differ. The arithmetic fixtures keep exponents moderate.
- NaN payloads and signs (a native `fld` quiets a signalling NaN; the model copies an m64).
- Arithmetic, `fchs`, `fabs` or `frndint` on a value loaded by `fild m64` above 2^53 starts from the rounded double.
- Tags, stack faults and exception flags. `ffree` changes no value, and `fwait` does nothing.
- Status word: only C0, C2, C3 and TOP are modelled. A compare's bits are local to its function (P5-06), and a function that reads the status word with no compare of its own stays a fallback. A read after a call that itself compares gives the caller's own bits.
