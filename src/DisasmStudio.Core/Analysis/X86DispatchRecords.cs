using System.Buffers.Binary;
using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Disasm.X86;
using DisasmStudio.Core.Formats;

namespace DisasmStudio.Core.Analysis;

/// <summary>Recovers two dword operands from a PE32 dispatch record anchored by an observed pointer read.</summary>
internal static class X86DispatchRecords
{
    private const int Stride = 12;
    private const int WordSize = 4;

    internal readonly record struct Operand(ulong Address, ulong Reader, int Offset);

    internal static IEnumerable<Operand> Recover(IBinaryImage image, Disassembler dis, CodeBitmap code,
        IReadOnlyList<RuntimeCodeEvidence.DataAccess> accesses, HashSet<ulong>? fixups, CancellationToken token)
    {
        if (image is not PeImage || image.Bitness != 32 || fixups is null || accesses.Count == 0) yield break;

        var pending = new Queue<ulong>();
        foreach (var access in accesses)
            if (access.End - access.Start == WordSize && fixups.Contains(access.Start)
                && dis.TryDecodeAt(access.Source, out var dispatch) && IsCursorDispatch(dispatch))
                pending.Enqueue(access.Start);

        var visited = new HashSet<ulong>();
        var layouts = new Dictionary<ulong, (ulong First, ulong Second)?>();
        while (pending.TryDequeue(out ulong slot))
        {
            token.ThrowIfCancellationRequested();
            if (!visited.Add(slot) || !TryGetHandler(image, code, fixups, slot, out ulong handler)) continue;
            if (!layouts.TryGetValue(handler, out var layout))
                layouts[handler] = layout = ReadLayout(dis, code, handler);
            if (layout is not { } operands) continue;

            // Both dwords are read before ESI advances. Keep independently reached instructions intact.
            ulong first = slot + WordSize, second = first + WordSize;
            if (code.NextCode(first, first + WordSize) == first + WordSize)
                yield return new Operand(first, operands.First, WordSize);
            if (code.NextCode(second, second + WordSize) == second + WordSize)
                yield return new Operand(second, operands.Second, WordSize * 2);
            pending.Enqueue(slot + Stride);
        }
    }

    private static bool TryGetHandler(IBinaryImage image, CodeBitmap code, HashSet<ulong> fixups,
        ulong slot, out ulong handler)
    {
        handler = 0;
        if (image.SectionAt(slot) is not { IsExecutable: true, IsWritable: false, FileSize: > 0 } section
            || section.EndVa - slot < Stride + WordSize
            || !fixups.Contains(slot) || !fixups.Contains(slot + Stride)
            || image.ReadBytesAtVa(slot, Stride + WordSize) is not { Length: Stride + WordSize } bytes)
            return false;

        // An intervening or overlapping HIGHLOW relocation contradicts this record shape.
        for (ulong address = slot - (WordSize - 1); address < slot + Stride + WordSize; address++)
            if (address != slot && address != slot + Stride && fixups.Contains(address)) return false;

        handler = BinaryPrimitives.ReadUInt32LittleEndian(bytes);
        ulong successor = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(Stride));
        return code.IsInstructionStart(handler) && code.IsInstructionStart(successor);
    }

    private static (ulong First, ulong Second)? ReadLayout(Disassembler dis, CodeBitmap code, ulong entry)
    {
        ulong first = 0, second = 0, cursor = entry;
        bool advanced = false;
        for (int step = 0; step < 12 && code.IsInstructionStart(cursor) && dis.TryDecodeAt(cursor, out var ins); step++)
        {
            if (IsCursorDispatch(ins)) return advanced && first != 0 && second != 0 ? (first, second) : null;
            if (ins.FlowControl != FlowControl.Next || ins.HasLockPrefix) return null;

            if (!advanced && ins.Op0Kind == OpKind.Register && ins.Op0Register == Register.ESI
                && (ins.Mnemonic == Mnemonic.Lea && UsesCursor(ins, Stride)
                    || ins.Mnemonic == Mnemonic.Add && ins.Op1Kind is OpKind.Immediate8to32 or OpKind.Immediate32
                        && ins.GetImmediate(1) == Stride))
                advanced = true;
            else
            {
                // A straight-line integer instruction may update the VM state, but must preserve the cursor.
                if (ins.Mnemonic is not (Mnemonic.Nop or Mnemonic.Mov or Mnemonic.Movsx or Mnemonic.Movzx or Mnemonic.Lea
                    or Mnemonic.Shl or Mnemonic.Shr or Mnemonic.Sar or Mnemonic.Rol or Mnemonic.Ror or Mnemonic.Cmp or Mnemonic.Test
                    or Mnemonic.Add or Mnemonic.Sub or Mnemonic.Xor or Mnemonic.And or Mnemonic.Or or Mnemonic.Inc or Mnemonic.Dec
                    or Mnemonic.Not or Mnemonic.Neg or Mnemonic.Xchg or Mnemonic.Adc or Mnemonic.Sbb or Mnemonic.Bt)
                    || ins.GetWrittenRegisters().Any(register => register.GetFullRegister() is Register.RSI or Register.RSP))
                    return null;

                if (!advanced && ins.Mnemonic == Mnemonic.Mov && ins.Op0Kind == OpKind.Register
                    && ins.Op0Register.GetSize() == WordSize && ins.Op1Kind == OpKind.Memory && ins.MemorySize.Bytes == WordSize)
                {
                    if (first == 0 && UsesCursor(ins, WordSize)) first = cursor;
                    if (second == 0 && UsesCursor(ins, WordSize * 2)) second = cursor;
                }
            }
            cursor = ins.NextIP;
        }
        return null;
    }

    private static bool IsCursorDispatch(in Instruction ins) => ins.Mnemonic == Mnemonic.Jmp
        && ins.FlowControl == FlowControl.IndirectBranch && ins.Op0Kind == OpKind.Memory
        && ins.MemorySize.Bytes == WordSize && UsesCursor(ins, 0);

    private static bool UsesCursor(in Instruction ins, uint displacement) => ins.AddressSize == 4
        && ins.MemoryBase == Register.ESI && ins.MemoryIndex == Register.None && ins.MemoryDisplacement32 == displacement
        && ins.SegmentPrefix is Register.None or Register.DS;
}
