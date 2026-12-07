using DisasmStudio.Core.Disasm.X86;

namespace DisasmStudio.Debug;

/// <summary>
/// Resolves the effective address an instruction <b>writes to</b> in memory, from a register snapshot â€” used by
/// the debugger's "follow writes" feature to scroll the memory views to the location being written while stepping.
/// Only an <b>explicit</b> written memory operand counts: implicit stack traffic (<c>push</c>/<c>pop</c>/<c>call</c>)
/// has no explicit memory operand and so is ignored, keeping the view on real data writes rather than chasing the
/// stack â€” while genuine writes to locals through <c>[rbpÂ±d]</c>/<c>[rsp+d]</c> (which use the SS segment) are still
/// followed. Pure and allocation-light â€” unit-tested by <c>--smoke-followwrite</c>.
/// </summary>
public static class WriteTarget
{
    /// <summary>Compute the VA <paramref name="insn"/> writes to and the byte width of that write, evaluated
    /// against <paramref name="regs"/>. False when the instruction has no explicit memory-write operand.</summary>
    public static bool TryResolve(in Instruction insn, RegisterSet regs, out ulong ea, out int size)
    {
        ea = 0;
        size = 1;

        // Follow only an EXPLICIT memory operand that is written. Checking the operand's own access (not the
        // segment) means push/pop/call â€” which have no explicit memory operand â€” are naturally excluded, while a
        // store to a local through [rbp-8]/[rsp+x] (SS segment) is still followed. `push [mem]` (an explicit
        // memory READ) resolves to nothing; `pop [mem]` (an explicit memory WRITE) is followed, both correctly.
        for (int i = 0; i < insn.OpCount; i++)
        {
            if (insn.GetOpKind(i) != OpKind.Memory) continue;
            if (insn.GetOpAccess(i).MayWrite())
            {
                // A selector alone does not supply a thread's FS/GS base.
                if (insn.MemorySegment is Register.FS or Register.GS) return false;
                ea = insn.MemoryDisplacement64;
                if (!insn.IsIPRelativeMemoryOperand)
                {
                    if (!TryAddressPart(insn.MemoryBase, regs, out var baseValue)
                        || !TryAddressPart(insn.MemoryIndex, regs, out var indexValue))
                    {
                        ea = 0;
                        return false;
                    }
                    ea += baseValue + indexValue * (ulong)insn.MemoryIndexScale;
                }
                ea = insn.AddressSize switch { 2 => (ushort)ea, 4 => (uint)ea, _ => ea };
                size = insn.MemorySize.Bytes;
                return true;
            }
        }
        return false;
    }

    private static bool TryAddressPart(Register register, RegisterSet regs, out ulong value)
    {
        value = 0;
        if (register == Register.None) return true;
        if (!register.IsGPR()) return false; // A VSIB operand has one address per vector lane.
        if (regs.TryGetValue(register.ToString(), out value)) return true;
        var full = register.GetFullRegister();
        if (regs.Is32 && full is >= Register.RAX and <= Register.RDI)
            full = Register.EAX + (full - Register.RAX);
        return regs.TryGetValue(full.ToString(), out value);
    }
}
