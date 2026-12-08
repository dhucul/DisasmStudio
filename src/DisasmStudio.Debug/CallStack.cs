using DisasmStudio.Core.Disasm.X86;

namespace DisasmStudio.Debug;

/// <summary>
/// A best-effort call stack: frame 0 is the current instruction, then the stack is scanned for return
/// addresses (executable values immediately preceded by a <c>call</c>). Robust without unwind info,
/// which suits frame-pointer-omitted x64 code; it can include a few false positives on a deep scan.
/// </summary>
public static class CallStack
{
    public static List<ulong> Walk(DebuggerEngine eng, RegisterSet regs) =>
        Walk(regs, eng.ReadMemory, eng.IsExecutable);

    internal static List<ulong> Walk(RegisterSet regs, Func<ulong, int, byte[]> readMemory, Func<ulong, bool> isExecutable)
    {
        var frames = new List<ulong> { regs.Ip };
        var seen = new HashSet<ulong> { regs.Ip };
        int ptr = regs.Is32 ? 4 : 8;
        var stack = readMemory(regs.Sp, 0x800);

        for (int i = 0; i + ptr <= stack.Length && frames.Count < 64; i += ptr)
        {
            ulong v = ptr == 8 ? BitConverter.ToUInt64(stack, i) : BitConverter.ToUInt32(stack, i);
            if (v == 0 || !seen.Add(v) || !isExecutable(v)) continue;
            if (HasPrecedingCall(v, regs.Is32, readMemory)) frames.Add(v);
        }
        return frames;
    }

    internal static bool HasPrecedingCall(ulong end, bool is32, Func<ulong, int, byte[]> readMemory)
    {
        int length = (int)Math.Min(end, 15UL); // maximum encoded x86 instruction length
        if (length == 0) return false;
        var pre = readMemory(end - (uint)length, length);
        if (pre.Length != length)
        {
            // The call may be entirely in a readable page while the beginning of the window is not.
            int suffix = (int)(end % (uint)Environment.SystemPageSize);
            if (suffix == 0 || suffix >= length) return false;
            pre = readMemory(end - (uint)suffix, suffix);
            if (pre.Length != suffix) return false;
        }
        for (int start = 1; start <= pre.Length; start++)
        {
            var dec = Decoder.Create(is32 ? 32 : 64, new ByteArrayCodeReader(pre, pre.Length - start, start));
            dec.IP = end - (ulong)start;
            dec.Decode(out var instr);
            if (!instr.IsInvalid && instr.Length == start && instr.FlowControl is FlowControl.Call or FlowControl.IndirectCall)
                return true;
        }
        return false;
    }
}
