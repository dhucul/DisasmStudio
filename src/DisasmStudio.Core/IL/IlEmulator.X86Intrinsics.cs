using System.Numerics;
using DisasmStudio.Core.Disasm.X86;

namespace DisasmStudio.Core.IL;

public sealed partial class IlEmulator
{
    private readonly Dictionary<Register, byte?[]> _x86Vectors = [];

    private static bool IsVectorRegister(Register register) => register is >= Register.XMM0 and <= Register.ZMM31;

    private void ForgetX86Vector(RegExpr reg)
    {
        var register = (Register)reg.Reg.Tag;
        if (IsVectorRegister(register)) _x86Vectors.Remove(register.GetFullRegister());
    }

    private void ExecuteX86Intrinsic(X86IntrinsicStmt op)
    {
        if (op.VectorBytes != 0)
        {
            ExecuteX86Vector(op);
            return;
        }
        if (op.Op == X86Intrinsic.DirectStore)
        {
            WriteDest(op.MemoryWrite!, Eval(op.Inputs[0]));
            return;
        }
        if (op.Op == X86Intrinsic.DirectCopy64)
        {
            // Snapshot the entire source before changing the overlay, including when the two ranges overlap.
            var address = Eval(op.MemoryWrite!.Addr);
            if (!address.Known) InvalidateMemory();
            else if ((address.V & 63) == 0) StoreBytes((ulong)address.V, ReadBytes(op.Inputs[0], 64));
            return;
        }
        // Architectural state and external device responses are symbolic. The interpreter never issues
        // these operations to the host. Only the listed outputs and memory footprint lose their values.
        foreach (var dest in op.WrittenLocations()) WriteDest(dest, Val.Unknown);
        if (op.MemoryWrite is not { } memory) return;
        var target = Eval(memory.Addr);
        if (!target.Known || memory.Width == 0) InvalidateMemory();
        else StoreBytes((ulong)target.V, new byte?[memory.Width]);
    }

    private void ExecuteX86Vector(X86IntrinsicStmt op)
    {
        int width = op.VectorBytes;
        int resultWidth = op.Result?.Size ?? op.MemoryWrite!.Width;
        int laneWidth = op.Op is X86Intrinsic.ExtractDword or X86Intrinsic.Extract128 or X86Intrinsic.Broadcast128 ? 4 : 8;
        var mask = op.Mask is { } predicate ? Eval(predicate.Register) : Val.K(-1);
        var result = new byte?[resultWidth];
        if (mask.Known && (mask.V & ((1L << (resultWidth / laneWidth)) - 1)) != 0)
        {
            int sourceWidth = op.Op == X86Intrinsic.Broadcast128 ? 16 : op.BroadcastBytes != 0 ? op.BroadcastBytes : width;
            var source = ReadBytes(op.Inputs[0], sourceWidth);
            if (op.Op == X86Intrinsic.Broadcast128)
                RepeatVector(source, result);
            else
            {
                var count = ReadVectorCount(op.Inputs[1]);
                if (count.Known)
                {
                    switch (op.Op)
                    {
                        case X86Intrinsic.ExtractDword or X86Intrinsic.Extract128:
                        {
                            int chunk = (int)count.V & (width / resultWidth - 1);
                            source.AsSpan(chunk * resultWidth, resultWidth).CopyTo(result);
                            break;
                        }
                        case X86Intrinsic.ShiftLanesLeftBytes or X86Intrinsic.ShiftLanesRightBytes:
                            ShiftVectorBytes(source, result, (int)count.V, op.Op == X86Intrinsic.ShiftLanesLeftBytes);
                            break;
                        default:
                            ShiftVectorQwords(op.Op, source, result, unchecked((ulong)count.V));
                            break;
                    }
                }
            }
        }

        if (op.MemoryWrite is { } write)
        {
            if (mask.Known && (mask.V & ((1L << (resultWidth / laneWidth)) - 1)) == 0) return;
            var target = Eval(write.Addr);
            if (!target.Known) { InvalidateMemory(); return; }
            for (int i = 0; i < resultWidth; i += laneWidth)
                if (!mask.Known || (mask.V & (1L << (i / laneWidth))) != 0)
                    StoreBytes((ulong)target.V + (ulong)i, result.AsSpan(i, laneWidth));
            return;
        }
        if (op.Result is not RegExpr dest) return;
        var register = (Register)dest.Reg.Tag;
        if (!IsVectorRegister(register))
        {
            var value = ReadUnsigned(result);
            WriteDest(dest, value);
            if (value.Known) _result.Values[op.Va] = new ResolvedValue(op.Va, dest.Reg.Name, value.V, dest.Size);
            return;
        }

        if (op.Mask is { } vectorMask && mask.Known)
        {
            var prior = vectorMask.Zeroing ? null : ReadBytes(dest, resultWidth);
            for (int i = 0; i < resultWidth; i++)
                if ((mask.V & (1L << (i / laneWidth))) == 0)
                    result[i] = prior is null ? (byte)0 : prior[i];
        }
        // EVEX/VEX writes clear the portion above the instruction's result width.
        var full = new byte?[64];
        full.AsSpan(resultWidth).Fill(0);
        result.CopyTo(full, 0);
        _x86Vectors[register.GetFullRegister()] = full;
    }

    private Val ReadVectorCount(Expr count) => count.Size > 8 ? ReadUnsigned(ReadBytes(count, 8)) : Eval(count);

    private byte?[] ReadBytes(Expr operand, int length)
    {
        var bytes = new byte?[length];
        if (operand is RegExpr register
            && _x86Vectors.TryGetValue(((Register)register.Reg.Tag).GetFullRegister(), out var vector))
            vector.AsSpan(0, length).CopyTo(bytes);
        else if (operand is LoadExpr memory && Eval(memory.Addr) is { Known: true } address)
        {
            for (int i = 0; i < length; i++)
                if (TryReadByte((ulong)address.V + (ulong)i, out byte b)) bytes[i] = b;
        }
        return bytes;
    }

    private void StoreBytes(ulong address, ReadOnlySpan<byte?> bytes)
    {
        for (int i = 0; i < bytes.Length; i++) _mem[address + (ulong)i] = bytes[i];
    }

    private static Val ReadUnsigned(ReadOnlySpan<byte?> bytes)
    {
        long value = 0;
        for (int i = 0; i < bytes.Length; i++)
        {
            if (bytes[i] is not { } b) return Val.Unknown;
            value |= (long)b << (8 * i);
        }
        return Val.K(value);
    }

    private static void RepeatVector(ReadOnlySpan<byte?> src, Span<byte?> dest)
    {
        for (int i = 0; i < dest.Length; i += src.Length) src.CopyTo(dest[i..]);
    }

    private static void ShiftVectorBytes(ReadOnlySpan<byte?> src, Span<byte?> dest, int count, bool left)
    {
        int delta = left ? -count : count;
        for (int i = 0; i < dest.Length; i++)
        {
            int index = i % 16 + delta;
            dest[i] = index is >= 0 and < 16 ? src[i / 16 * 16 + index] : (byte)0;
        }
    }

    private static void ShiftVectorQwords(X86Intrinsic op, ReadOnlySpan<byte?> src, Span<byte?> dest, ulong count)
    {
        for (int i = 0; i < dest.Length; i += 8)
        {
            int offset = src.Length == 8 ? 0 : i;
            var value = ReadUnsigned(src.Slice(offset, 8));
            bool zero = count >= 64 && op is X86Intrinsic.ShiftQwordsLeft or X86Intrinsic.ShiftQwordsRight;
            if (!value.Known && !zero) continue;
            int shift = (int)(count & 63);
            ulong bits = (ulong)value.V;
            ulong shifted = zero ? 0 : op switch
            {
                X86Intrinsic.RotateQwordsLeft => BitOperations.RotateLeft(bits, shift),
                X86Intrinsic.RotateQwordsRight => BitOperations.RotateRight(bits, shift),
                X86Intrinsic.ShiftQwordsLeft => bits << shift,
                X86Intrinsic.ShiftQwordsRight => bits >> shift,
                _ => (ulong)(value.V >> (int)Math.Min(count, 63)),
            };
            for (int j = 0; j < 8; j++) dest[i + j] = (byte)(shifted >> (j * 8));
        }
    }
}
