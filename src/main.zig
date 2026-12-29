const std = @import("std");
const builtin = @import("builtin");
const inspect = @import("inspect.zig");
const disasm = @import("disasm.zig");
const analyze = @import("analyze.zig");
const lift = @import("lift.zig");

/// Everything a subcommand needs from the process. Writers are owned by main.
pub const Ctx = struct {
    io: std.Io,
    gpa: std.mem.Allocator,
    out: *std.Io.Writer,
    err: *std.Io.Writer,
};

/// A subcommand handler. `args` excludes the subcommand name. Returns the exit code.
pub const Handler = *const fn (ctx: Ctx, args: []const []const u8) u8;

const Command = struct {
    name: []const u8,
    /// null marks a reserved name: it prints "not implemented yet" and exits 3 (D-01).
    handler: ?Handler,
};

const commands = [_]Command{
    .{ .name = "inspect", .handler = inspectHandler },
    .{ .name = "disasm", .handler = disasmHandler },
    .{ .name = "analyze", .handler = analyzeHandler },
    .{ .name = "lift", .handler = liftHandler },
};

const usage_line = "usage: pe-recomp inspect <exe> | disasm <hexVA> --len <n> <exe> | analyze <exe> [--config <file>] | lift <exe> (--function <hexVA> | --all) [--base <hexVA>] [--config <file>] [--out <dir>] [--trace-enter] | --version\n";

fn inspectHandler(ctx: Ctx, args: []const []const u8) u8 {
    return inspect.runWith(ctx.io, ctx.gpa, ctx.out, ctx.err, args);
}

fn disasmHandler(ctx: Ctx, args: []const []const u8) u8 {
    return disasm.runWith(ctx.io, ctx.gpa, ctx.out, ctx.err, args);
}

fn analyzeHandler(ctx: Ctx, args: []const []const u8) u8 {
    return analyze.runWith(ctx.io, ctx.gpa, ctx.out, ctx.err, args);
}

fn liftHandler(ctx: Ctx, args: []const []const u8) u8 {
    return lift.runWith(ctx.io, ctx.gpa, ctx.out, ctx.err, args);
}

test {
    _ = @import("lift.zig");
    _ = @import("lift/ir.zig");
    _ = @import("lift/flags.zig");
    _ = @import("lift/alu.zig");
    _ = @import("lift/shift.zig");
    _ = @import("lift/muldiv.zig");
    _ = @import("lift/strings.zig");
    _ = @import("lift/refuse.zig");
    _ = @import("lift/x86.zig");
    _ = @import("lift/manifest.zig");
    _ = @import("lift/whole.zig");
    _ = @import("lift/profile_recomp32.zig");
    _ = @import("lift/cfg.zig");
    _ = @import("lift/emit.zig");
    _ = @import("lift/corpus.zig");
    _ = @import("lift/x87_test.zig");
    _ = @import("lift/setjmp.zig");
    _ = @import("lift/setjmp_test.zig");
    _ = @import("lift/game_test.zig");
    _ = @import("pe/pe32.zig");
    _ = @import("pe/imports.zig");
    _ = @import("pe/relocs.zig");
    _ = @import("pe/rebase.zig");
    _ = @import("pe/protect.zig");
    _ = @import("inspect.zig");
    _ = @import("disasm.zig");
    _ = @import("analyze.zig");
    _ = @import("analyze/discover.zig");
    _ = @import("analyze/inputs.zig");
    _ = @import("analyze/tables.zig");
    _ = @import("analyze/probe.zig");
    _ = @import("analyze/probe_test.zig");
    _ = @import("x86/decode.zig");
    _ = @import("x86/histogram.zig");
    _ = @import("config/toml.zig");
    _ = @import("config/config.zig");
}

/// Dispatch argv (without the program name). Exit codes: 0 ok, 2 usage or unknown name, 3 reserved.
pub fn run(ctx: Ctx, argv: []const []const u8) u8 {
    if (argv.len == 0) {
        ctx.err.writeAll(usage_line) catch {};
        return 2;
    }
    const name = argv[0];
    if (std.mem.eql(u8, name, "--version")) {
        ctx.out.print("pe-recomp zig {s}\n", .{builtin.zig_version_string}) catch {};
        return 0;
    }
    for (commands) |cmd| {
        if (!std.mem.eql(u8, cmd.name, name)) continue;
        if (cmd.handler) |handler| return handler(ctx, argv[1..]);
        ctx.err.print("pe-recomp: {s}: not implemented yet\n", .{name}) catch {};
        return 3;
    }
    ctx.err.print("pe-recomp: unknown command '{s}'\n", .{name}) catch {};
    ctx.err.writeAll(usage_line) catch {};
    return 2;
}

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const raw = try init.minimal.args.toSlice(arena);

    // Argument slices for run(); argv[0] is the program name and is dropped.
    const argv = try arena.alloc([]const u8, if (raw.len > 0) raw.len - 1 else 0);
    for (raw[1..], 0..) |a, i| argv[i] = a;

    var out_buf: [4096]u8 = undefined;
    var err_buf: [4096]u8 = undefined;
    var out_w = std.Io.File.stdout().writer(init.io, &out_buf);
    var err_w = std.Io.File.stderr().writer(init.io, &err_buf);

    const code = run(.{
        .io = init.io,
        .gpa = init.gpa,
        .out = &out_w.interface,
        .err = &err_w.interface,
    }, argv);

    try out_w.interface.flush();
    try err_w.interface.flush();
    if (code != 0) std.process.exit(code);
}
