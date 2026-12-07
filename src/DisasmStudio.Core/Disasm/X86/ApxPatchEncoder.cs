using System.Numerics;

namespace DisasmStudio.Core.Disasm.X86;

/// <summary>Assembles the REX2 and EVEX instruction forms described by the listing decoder's encoding table.</summary>
internal static class ApxPatchEncoder
{
    private readonly record struct Prefix(int Family, int Map, int Pp, int W, int Vl, int OperandWidth)
    {
        public int VectorWidth => 16 << Vl;
    }

    private readonly record struct Address(int Mod, int Rm, int Base, int Index, int IndexVector, int Sib, int DispSize, ulong Disp);

    internal static byte[]? Assemble(string line, ulong ip, out string? error)
    {
        var syntax = ApxPatchSyntax.Parse(line, out error);
        if (syntax is null) return null;
        if (TrySpecial(syntax, out var special)) return special;
        if (syntax.StackHint)
        {
            error = "pushp and popp require a 64-bit general-purpose register and a REX2 encoding";
            return null;
        }
        bool extended = syntax.Operands.Any(operand => operand.UsesExtendedGpr);
        bool unspecifiedMemory = syntax.Operands.Any(op => op.Kind == PatchOperandKind.Memory && op.Memory.Width == 0);
        byte[]? best = null;
        int bestMemoryWidth = 0;
        foreach (var (family, map, opcode, form) in EncodingTable.ForAssembly(syntax.Mnemonic))
        {
            if (family == 0 && (syntax.Evex || syntax.NoFlags || !syntax.Rex2 && !extended)) continue;
            if (family == 2 && (syntax.Rex2 || !syntax.Evex && !extended && form.Apx is null)) continue;
            if (syntax.NoFlags && form.Apx is not { Nf: 2, Scc: < 0 }) continue;
            if (syntax.Lock && (family != 0 || !form.Lock)) continue;

            foreach (var prefix in Prefixes(family, map, form))
            {
                var bytes = Encode(syntax, prefix, opcode, form);
                if (bytes is null || !Validate(syntax, bytes, ip, out int memoryWidth)) continue;
                if (best is not null && unspecifiedMemory && memoryWidth != bestMemoryWidth)
                {
                    error = $"ambiguous memory size, use an explicit size such as byte ptr or qword ptr: {line}";
                    return null;
                }
                if (best is null || bytes.Length < best.Length)
                {
                    best = bytes;
                    bestMemoryWidth = memoryWidth;
                }
            }
        }
        if (best is null) error = $"can't assemble: {line}";
        return best;
    }

    private static bool TrySpecial(ApxPatchSyntax syntax, out byte[]? bytes)
    {
        bytes = null;
        if (syntax.Evex || syntax.NoFlags || syntax.Lock || syntax.Operands.Length != 1) return false;
        var operand = syntax.Operands[0];
        if (syntax.Mnemonic == Mnemonic.Jmpabs && operand.Kind == PatchOperandKind.Immediate)
        {
            var code = new List<byte> { 0xD5, 0, 0xA1 };
            Write(code, operand.Value, 8);
            bytes = code.ToArray();
            return true;
        }
        if (syntax.StackHint && operand.Kind == PatchOperandKind.Register
            && operand.Register.IsGPR() && operand.Register.GetSize() == 8 && operand.Mask == 0)
        {
            int number = GprNumber(operand.Register);
            int opcode = syntax.Mnemonic == Mnemonic.Push ? 0x50 : 0x58;
            bytes = [0xD5, (byte)(8 | (number & 16) | ((number & 8) >> 3)), (byte)(opcode | (number & 7))];
            return true;
        }
        return false;
    }

    private static IEnumerable<Prefix> Prefixes(int family, int map, EncodingForm form)
    {
        // Legacy 66 changes operand size. The promoted scalar rows marked -2 encode it in EVEX.pp.
        int firstPp = Math.Max(0, form.Prefix);
        int lastPp = form.Prefix < 0 ? 1 : form.Prefix;
        for (int pp = firstPp; pp <= lastPp; pp++)
        for (int w = Math.Max(0, form.W); w <= (form.W < 0 ? 1 : form.W); w++)
        {
            int width = w != 0 ? 8 : (family == 0 || form.Prefix == -2) && pp == 1 ? 2 : 4;
            if (form.OperandSize != 0 && form.OperandSize != width) continue;
            // W is the acceleration hint on single-register REX2 push/pop, supplied by pushp/popp.
            if (family == 0 && w != 0 && form.Mnemonic is Mnemonic.Push or Mnemonic.Pop) continue;
            for (int vl = 0; vl < (family == 0 ? 1 : 3); vl++)
                if ((form.Lengths & (1 << vl)) != 0) yield return new(family, map, pp, w, vl, width);
        }
    }

    private static byte[]? Encode(ApxPatchSyntax syntax, Prefix prefix, int opcode, EncodingForm form)
    {
        int reg = (form.Tail >> 3) & 7, rm = form.Tail & 7, v = 0, dfv = 0, mask = 0, broadcast = 0;
        bool zero = false;
        int user = 0, field = 0, destinationWidth = prefix.OperandWidth;
        var memory = syntax.Operands.FirstOrDefault(operand => operand.Kind == PatchOperandKind.Memory).Memory;
        int addressWidth = memory.AddressWidth;
        if (form.AddressOverride != 0 && addressWidth != 4) return null;
        Address? address = null;
        var immediate = new List<byte>();
        foreach (var operand in form.Operands)
        {
            if (operand.Source == 'd')
            {
                if (user < syntax.Operands.Length && syntax.Operands[user].Kind == PatchOperandKind.DefaultFlags)
                    dfv = (int)syntax.Operands[user++].Value;
                continue;
            }
            if (operand.Source == '1' && form.Apx is { Nd: 0 } && user == syntax.Operands.Length) continue;
            if (user >= syntax.Operands.Length) return null;
            var value = syntax.Operands[user++];
            if (value.Mask != 0)
            {
                if (!operand.Mask || mask != 0 || prefix.Family == 0 || form.Apx is not null) return null;
                mask = value.Mask;
                zero = value.Zero;
            }
            if (value.Kind == PatchOperandKind.Memory)
            {
                if (operand.Source != 'm' || operand.MemorySize == -9 || address is not null) return null;
                int width = Decoder.Width(operand.MemorySize, prefix.OperandWidth, prefix.VectorWidth, prefix.W);
                if (value.Broadcast != 0)
                {
                    if (prefix.Family != 2 || form.Apx is not null || operand.BroadcastSize == 0
                        || width / operand.BroadcastSize != value.Broadcast) return null;
                    width = operand.BroadcastSize;
                    broadcast = value.Broadcast;
                }
                if (memory.Width != 0 && memory.Width != width) return null;
                if (!TryAddress(memory, operand.IndexVector, form.DisplacementScale(prefix.Family, width, value.Broadcast != 0),
                        (form.TailMask & 7) == 7 && (form.Tail & 7) == 4, out var encoded)) return null;
                address = encoded;
                rm = encoded.Rm;
                if (user == 1 && width != 0) destinationWidth = width;
                continue;
            }
            if (value.Kind == PatchOperandKind.Immediate)
            {
                if (operand.Source == '1' && value.Value == 1) continue;
                if (operand.Source != 'i' || field >= form.Fields.Length) return null;
                var kind = form.Fields[field++];
                int width = kind switch
                {
                    Field.Byte => 1, Field.Word => 2, Field.Dword => 4, Field.Qword => 8,
                    Field.Operand => Math.Min(4, prefix.OperandWidth), _ => 0,
                };
                bool signed = operand.SignExtend || kind == Field.Operand && destinationWidth == 8;
                if (form.Mnemonic == Mnemonic.Push)
                {
                    destinationWidth = prefix.OperandWidth == 2 ? 2 : 8;
                    signed |= width < destinationWidth;
                }
                if (width == 0 || !FitsImmediate(value.Value, width, destinationWidth, signed)) return null;
                Write(immediate, value.Value, width);
                continue;
            }
            if (value.Kind != PatchOperandKind.Register) return null;
            int registerWidth = operand.RegisterSize == OperandForm.AddressSize ? addressWidth
                : Decoder.Width(operand.RegisterSize, prefix.OperandWidth, prefix.VectorWidth, prefix.W);
            int number = RegisterNumber(operand, value.Register, registerWidth);
            if (number < 0) return null;
            if (user == 1 && value.Register.IsGPR()) destinationWidth = value.Register.GetSize();
            switch (operand.Source)
            {
                case 'f': if (operand.Bank != RegisterBank.Fixed && number != 0) return null; break;
                case 'o': if ((opcode & 7) != (number & 7)) return null; rm = number; break;
                case 'r': reg = number; break;
                case 'm': rm = number; break;
                case 'v': v = number; break;
                case 't': rm = number & 7; break;
                default: return null;
            }
        }
        if (user != syntax.Operands.Length || field != form.Fields.Length) return null;
        int mod = address?.Mod ?? 3;
        int modrm = mod << 6 | (reg & 7) << 3 | (rm & 7);
        if (form.ModRm && ((modrm & form.TailMask) != form.Tail ||
            form.Mod == 1 && mod != 3 || form.Mod == 2 && mod == 3 || syntax.Lock && mod == 3)) return null;
        int bas = address?.Base ?? rm;
        int index = address?.Index ?? 0;
        if (address is null && prefix.Family == 2 && form.Operands.Any(op => op.Source == 'm' && op.Bank == RegisterBank.Vector))
        {
            index = (rm & 16) >> 1;
            bas &= 15;
        }
        if (address?.IndexVector >= 0) v |= address.Value.IndexVector & 16;
        var code = new List<byte>(Decoder.MaxInstructionLength);
        WritePrefix(code, prefix, form.Apx, syntax, memory.Segment, addressWidth, reg, bas, index, v, dfv, mask, zero, broadcast != 0);
        code.Add((byte)opcode);
        if (form.ModRm) code.Add((byte)modrm);
        if (address is { } a)
        {
            if (a.Sib >= 0) code.Add((byte)a.Sib);
            Write(code, a.Disp, a.DispSize);
        }
        code.AddRange(immediate);
        return code.Count <= Decoder.MaxInstructionLength ? code.ToArray() : null;
    }

    private static void WritePrefix(List<byte> code, Prefix prefix, ApxForm? apx, ApxPatchSyntax syntax, Register segment,
        int addressWidth, int reg, int rm, int index, int v, int dfv, int mask, bool zero, bool broadcast)
    {
        if (segment != Register.None)
            code.Add(segment switch { Register.ES => 0x26, Register.CS => 0x2E, Register.SS => 0x36,
                Register.DS => 0x3E, Register.FS => 0x64, _ => 0x65 });
        if (addressWidth == 4) code.Add(0x67);
        if (prefix.Family == 0)
        {
            if (syntax.Lock) code.Add(0xF0);
            if (prefix.Pp != 0) code.Add(prefix.Pp switch { 1 => 0x66, 2 => 0xF3, _ => 0xF2 });
            code.Add(0xD5);
            code.Add((byte)(prefix.Map << 7 | (reg & 16) << 2 | (index & 16) << 1 | (rm & 16)
                | prefix.W << 3 | (reg & 8) >> 1 | (index & 8) >> 2 | (rm & 8) >> 3));
            return;
        }
        code.Add(0x62);
        code.Add((byte)((~reg & 8) << 4 | (~index & 8) << 3 | (~rm & 8) << 2 | (~reg & 16) | (rm & 16) >> 1 | prefix.Map));
        int selector = apx is { Scc: >= 0 } ? dfv : ~v & 15;
        code.Add((byte)(prefix.W << 7 | selector << 3 | (~index & 16) >> 2 | prefix.Pp));
        int control = apx is { } form
            ? (form.Nd << 4) | (form.Scc >= 0 ? form.Scc : (form.Nf == 1 || syntax.NoFlags ? 4 : 0))
            : (zero ? 128 : 0) | (broadcast ? 16 : 0) | mask;
        int v4 = apx is { Scc: >= 0 } ? 0 : (~v & 16) >> 1;
        code.Add((byte)(control | prefix.Vl << 5 | v4));
    }

    private static bool TryAddress(PatchMemory memory, char vsib, int tupleScale, bool requireSib, out Address address)
    {
        address = default;
        if (memory.AddressWidth == 4 && !FitsImmediate(memory.Displacement, 4, 4, false)) return false;
        long displacement = memory.AddressWidth == 4 ? unchecked((int)memory.Displacement) : unchecked((long)memory.Displacement);
        if (displacement is < int.MinValue or > int.MaxValue) return false;
        if (memory.Base is Register.RIP or Register.EIP)
        {
            if (requireSib || vsib != '\0') return false;
            address = new(0, 5, 0, 0, -1, -1, 4, memory.Displacement);
            return true;
        }
        bool hasBase = memory.Base != Register.None;
        int bas = hasBase ? GprNumber(memory.Base) : 5;
        int index = memory.Index == Register.None ? 4 : GprNumber(memory.Index);
        int vectorIndex = -1;
        if (vsib != '\0')
        {
            int vectorSize = vsib switch { 'z' => 64, 'y' => 32, _ => 16 };
            if (memory.Index is < Register.XMM0 or > Register.ZMM31 || memory.Index.GetSize() != vectorSize) return false;
            vectorIndex = memory.Index.GetFullRegister() - Register.ZMM0;
            index = vectorIndex & 15;
        }
        if (index < 0 || bas < 0) return false;
        bool sib = requireSib || !hasBase || (bas & 7) == 4 || memory.Index != Register.None;
        int mod = 0, dispSize = 0;
        if (!hasBase) dispSize = 4;
        else if (displacement != 0 || (bas & 7) == 5)
        {
            long quotient = displacement / tupleScale;
            if (displacement % tupleScale == 0 && quotient is >= sbyte.MinValue and <= sbyte.MaxValue)
            {
                mod = 1; dispSize = 1; displacement = quotient;
            }
            else { mod = 2; dispSize = 4; }
        }
        int sibByte = sib ? (BitOperations.TrailingZeroCount((uint)memory.Scale) << 6) | ((index & 7) << 3) | (bas & 7) : -1;
        address = new(mod, sib ? 4 : bas & 7, bas, index, vectorIndex, sibByte, dispSize, unchecked((ulong)displacement));
        return true;
    }

    private static int GprNumber(Register register)
    {
        if (!register.IsGPR()) return -1;
        var full = register.GetFullRegister();
        return full >= Register.R16 ? full - Register.R16 + 16 : full - Register.RAX;
    }

    private static int RegisterNumber(OperandForm form, Register register, int width)
    {
        for (int number = 0; number < 32; number++)
            if (form.ResolveRegister(number, width, true) == register) return number;
        return -1;
    }

    private static ulong Mask(ulong bits, int width) => width >= 8 ? bits : bits & ((1UL << (width * 8)) - 1);

    private static bool FitsImmediate(ulong value, int width, int destinationWidth, bool signed)
    {
        if (!signed) return Mask(value, width) == value || Decoder.SignExtend(value, width) == value;
        ulong signExtended = Decoder.SignExtend(value, width);
        return value == signExtended || value == Mask(signExtended, destinationWidth);
    }

    private static void Write(List<byte> code, ulong value, int width)
    {
        for (int i = 0; i < width; i++) code.Add(unchecked((byte)(value >> (8 * i))));
    }

    private static bool Validate(ApxPatchSyntax syntax, byte[] bytes, ulong ip, out int memoryWidth)
    {
        var decoder = Decoder.Create(64, new ByteArrayCodeReader(bytes));
        decoder.IP = ip;
        decoder.Decode(out var ins);
        memoryWidth = ins.MemorySize.Bytes;
        if (ins.IsInvalid || ins.Mnemonic != syntax.Mnemonic || ins.Length != bytes.Length
            || ins.SuppressesFlags != syntax.NoFlags || ins.HasLockPrefix != syntax.Lock
            || syntax.Rex2 && !ins.UsesRex2 || syntax.Evex && ins.UsesRex2) return false;
        int i = 0;
        foreach (var operand in syntax.Operands)
        {
            if (operand.Kind != PatchOperandKind.DefaultFlags && ins.GetOpKind(i) == OpKind.DefaultFlags) i++;
            var decoded = ins.GetOperand(i++);
            if (operand.Kind == PatchOperandKind.Register && (decoded.Kind != OpKind.Register || decoded.Register != operand.Register)
                || operand.Kind == PatchOperandKind.DefaultFlags && (decoded.Kind != OpKind.DefaultFlags || decoded.Value != operand.Value)
                || operand.Kind == PatchOperandKind.Immediate && !MatchesImmediate(decoded, operand.Value))
                return false;
            if (operand.Kind == PatchOperandKind.Memory)
            {
                var mem = operand.Memory;
                ulong disp = ins.IsIPRelativeMemoryOperand ? unchecked(ins.MemoryDisplacement64 - ins.NextIP) : ins.MemoryDisplacement64;
                if (decoded.Kind != OpKind.Memory || ins.MemoryBase != mem.Base || ins.MemoryIndex != mem.Index
                    || ins.MemoryIndexScale != mem.Scale || ins.AddressSize != mem.AddressWidth || ins.SegmentPrefix != mem.Segment
                    || Mask(disp, mem.AddressWidth) != Mask(mem.Displacement, mem.AddressWidth)
                    || mem.Width != 0 && memoryWidth != mem.Width || ins.BroadcastCount != operand.Broadcast) return false;
            }
            if (operand.Mask != 0 && (ins.Mask != RegisterExtensions.At(Register.K0, operand.Mask) || ins.Zeroing != operand.Zero))
                return false;
        }
        while (i < ins.OpCount && ins.GetOperand(i).OmitFromSyntax) i++;
        return i == ins.OpCount;
    }

    private static bool MatchesImmediate(Operand decoded, ulong value)
    {
        int width = decoded.Kind switch
        {
            OpKind.Immediate8 or OpKind.Immediate8_2nd => 1,
            OpKind.Immediate16 or OpKind.Immediate8to16 => 2,
            OpKind.Immediate32 or OpKind.Immediate8to32 => 4,
            OpKind.Immediate64 or OpKind.Immediate8to64 or OpKind.Immediate32to64 => 8,
            _ => 0,
        };
        return width != 0 && Mask(decoded.Value, width) == Mask(value, width);
    }
}
