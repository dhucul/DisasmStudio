using System.Buffers.Binary;
using System.Globalization;
using DisasmStudio.Core.Formats;

namespace DisasmStudio.Core.Disasm;

/// <summary>Decodes the base A64, A32 and Thumb branch encodings from their little-endian instruction bytes.</summary>
internal static class ArmBranchDecoder
{
    private static readonly string[] Conditions = ["eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"];

    public static ArmDecodedInstruction? Decode(Architecture architecture, ReadOnlySpan<byte> bytes, ulong address)
    {
        if (architecture == Architecture.Thumb)
        {
            if (bytes.Length < 2) return null;
            uint first = BinaryPrimitives.ReadUInt16LittleEndian(bytes);
            uint? second = bytes.Length >= 4 ? BinaryPrimitives.ReadUInt16LittleEndian(bytes[2..]) : null;
            return Thumb(first, second, address);
        }
        if (bytes.Length < 4) return null;
        uint word = BinaryPrimitives.ReadUInt32LittleEndian(bytes);
        return architecture switch
        {
            Architecture.Arm64 => A64(word, address),
            Architecture.Arm => A32(word, address),
            _ => null,
        };
    }

    private static ArmDecodedInstruction? A64(uint word, ulong address)
    {
        if ((word & 0x7C00_0000) == 0x1400_0000)
        {
            bool link = (word & 0x8000_0000) != 0;
            ulong target = Relative64(address, word & 0x03FF_FFFF, 26);
            return Direct(link ? "bl" : "b", 4, link ? FlowKind.Call : FlowKind.Jump, target);
        }
        if ((word & 0xFF00_0010) == 0x5400_0000)
        {
            ulong target = Relative64(address, (word >> 5) & 0x7_FFFF, 19);
            return Direct("b." + Conditions[word & 15], 4, FlowKind.CondJump, target) with { Operation = "b", Condition = (ArmCondition)(word & 15) };
        }
        if ((word & 0x7E00_0000) is 0x3400_0000 or 0x3600_0000)
        {
            bool bitTest = (word & 0x0200_0000) != 0;
            bool nonzero = (word & 0x0100_0000) != 0;
            bool wide = (word & 0x8000_0000) != 0;
            string mnemonic = bitTest ? (nonzero ? "tbnz" : "tbz") : (nonzero ? "cbnz" : "cbz");
            uint register = word & 31;
            string registerName = A64Register(register, wide);
            string prefix = registerName + ", ";
            var first = ArmOperand.Reg(registerName);
            ulong target = bitTest ? Relative64(address, (word >> 5) & 0x3FFF, 14) : Relative64(address, (word >> 5) & 0x7_FFFF, 19);
            var branchTarget = ArmOperand.Imm(unchecked((long)target));
            if (bitTest)
            {
                uint bit = ((word >> 19) & 31) + (wide ? 32u : 0u);
                prefix += Immediate(bit) + ", ";
                return Direct(mnemonic, 4, FlowKind.CondJump, target, prefix) with { Operands = [first, ArmOperand.Imm(bit), branchTarget] };
            }
            return Direct(mnemonic, 4, FlowKind.CondJump, target, prefix) with { Operands = [first, branchTarget] };
        }

        uint rn = (word >> 5) & 31;
        if (rn == 31) return null;
        return (word & 0xFFFF_FC1F) switch
        {
            0xD61F_0000 => Indirect("br", A64Register(rn, wide: true), 4, FlowKind.IndirectJump),
            0xD63F_0000 => Indirect("blr", A64Register(rn, wide: true), 4, FlowKind.IndirectCall),
            0xD65F_0000 => Indirect("ret", rn == 30 ? "" : A64Register(rn, wide: true), 4, FlowKind.Ret)
                with { Operands = [ArmOperand.Reg(A64Register(rn, wide: true))] },
            _ => null,
        };
    }

    private static ArmDecodedInstruction? A32(uint word, ulong address)
    {
        uint condition = word >> 28;
        if ((word & 0x0E00_0000) == 0x0A00_0000)
        {
            // A32 reads PC as the instruction address plus eight. BLX also carries the Thumb halfword bit.
            uint offset = (word & 0xFF_FFFF) << 2;
            if (condition == 15)
            {
                offset |= (word >> 23) & 2;
                return Direct("blx", 4, FlowKind.Call, Relative32(address + 8, offset, 26));
            }
            bool link = (word & 0x0100_0000) != 0;
            var flow = link ? FlowKind.Call : condition == 14 ? FlowKind.Jump : FlowKind.CondJump;
            string mnemonic = (link ? "bl" : "b") + A32Condition(condition);
            var branch = Direct(mnemonic, 4, flow, Relative32(address + 8, offset, 26));
            return branch with { Operation = link ? "bl" : "b", Condition = (ArmCondition)condition,
                Insn = branch.Insn with { IsPredicatedCall = link && condition != 14 } };
        }
        if (condition == 15) return null;
        if ((word & 0x0FFF_FFF0) is 0x012F_FF10 or 0x012F_FF30)
        {
            uint register = word & 15;
            if (register == 15) return null;
            bool link = (word & 0x20) != 0;
            var flow = link ? FlowKind.IndirectCall : condition != 14 ? FlowKind.CondJump
                : register == 14 ? FlowKind.Ret : FlowKind.IndirectJump;
            var branch = Indirect((link ? "blx" : "bx") + A32Condition(condition), ArmRegister(register), 4, flow);
            return branch with { Operation = link ? "blx" : "bx", Condition = (ArmCondition)condition,
                Insn = branch.Insn with { IsPredicatedCall = link && condition != 14 } };
        }
        return word == 0xE1A0_F00E ? Indirect("mov", "pc, lr", 4, FlowKind.Ret)
            with { Operands = [ArmOperand.Reg("pc"), ArmOperand.Reg("lr")] } : null;
    }

    private static ArmDecodedInstruction? Thumb(uint first, uint? second, ulong address)
    {
        ulong pc = address + 4;
        if ((first & 0xF800) == 0xE000)
            return Direct("b", 2, FlowKind.Jump, Relative32(pc, (first & 0x07FF) << 1, 12));
        if ((first & 0xF000) == 0xD000 && ((first >> 8) & 15) < 14)
            return Direct("b" + Conditions[(first >> 8) & 15], 2, FlowKind.CondJump, Relative32(pc, (first & 0xFF) << 1, 9))
                with { Operation = "b", Condition = (ArmCondition)((first >> 8) & 15) };
        if ((first & 0xF500) == 0xB100)
        {
            string mnemonic = (first & 0x0800) == 0 ? "cbz" : "cbnz";
            uint offset = ((first >> 3) & 31) << 1 | ((first >> 9) & 1) << 6;
            uint target = unchecked((uint)(pc + offset));
            string register = ArmRegister(first & 7);
            return Direct(mnemonic, 2, FlowKind.CondJump, target, register + ", ")
                with { Operands = [ArmOperand.Reg(register), ArmOperand.Imm(target)] };
        }
        if ((first & 0xFF07) == 0x4700)
        {
            uint register = (first >> 3) & 15;
            if (register == 15) return null;
            bool link = (first & 0x80) != 0;
            var flow = link ? FlowKind.IndirectCall : register == 14 ? FlowKind.Ret : FlowKind.IndirectJump;
            return Indirect(link ? "blx" : "bx", ArmRegister(register), 2, flow);
        }
        if ((first & 0xFF00) == 0xBD00)
        {
            var registers = Enumerable.Range(0, 8).Where(r => (first & (1u << r)) != 0).Select(r => ArmRegister((uint)r)).Append("pc").ToArray();
            return Indirect("pop", "{" + string.Join(", ", registers) + "}", 2, FlowKind.Ret)
                with { Operands = registers.Select(ArmOperand.Reg).ToArray() };
        }
        if ((first & 0xF800) != 0xF000 || second is not uint low || (low & 0x8000) == 0) return null;
        return ThumbWide(first, low, pc);
    }

    private static ArmDecodedInstruction? ThumbWide(uint high, uint low, ulong pc)
    {
        uint kind = low & 0xD000;
        uint sign = (high >> 10) & 1;
        uint j1 = (low >> 13) & 1;
        uint j2 = (low >> 11) & 1;
        uint bottom = (low & 0x07FF) << 1;
        if (kind == 0x8000)
        {
            uint condition = (high >> 6) & 15;
            if (condition >= 14) return null;
            uint offset = (sign << 20) | (j2 << 19) | (j1 << 18) | ((high & 0x003F) << 12) | bottom;
            return Direct("b" + Conditions[condition] + ".w", 4, FlowKind.CondJump, Relative32(pc, offset, 21))
                with { Operation = "b", Condition = (ArmCondition)condition };
        }

        bool exchange = kind == 0xC000;
        if (exchange && (low & 1) != 0) return null;
        uint i1 = 1 ^ j1 ^ sign;
        uint i2 = 1 ^ j2 ^ sign;
        uint displacement = (sign << 24) | (i1 << 23) | (i2 << 22) | ((high & 0x03FF) << 12) | bottom;
        ulong target = Relative32(exchange ? pc & ~3ul : pc, displacement, 25);
        return kind == 0x9000 ? Direct("b.w", 4, FlowKind.Jump, target) with { Operation = "b" }
            : Direct(exchange ? "blx" : "bl", 4, FlowKind.Call, target);
    }

    internal static int SignExtend(uint value, int bits) => (int)(value << (32 - bits)) >> (32 - bits);
    private static ulong Relative64(ulong address, uint immediate, int bits) => unchecked(address + (ulong)(SignExtend(immediate, bits) * 4L));
    private static uint Relative32(ulong pc, uint displacement, int bits) => unchecked((uint)pc + (uint)SignExtend(displacement, bits));
    internal static string A32Condition(uint condition) => condition == 14 ? "" : Conditions[condition];

    internal static string ArmRegister(uint register) => register switch
    {
        9 => "sb", 10 => "sl", 11 => "fp", 12 => "ip", 13 => "sp", 14 => "lr", 15 => "pc",
        _ => "r" + register.ToString(CultureInfo.InvariantCulture),
    };

    internal static string A64Register(uint register, bool wide, bool stackPointer = false) => register == 31
        ? (stackPointer ? (wide ? "sp" : "wsp") : (wide ? "xzr" : "wzr"))
        : (wide ? "x" : "w") + register.ToString(CultureInfo.InvariantCulture);

    private static string Immediate(ulong value) => value < 10 ? "#" + value.ToString(CultureInfo.InvariantCulture) : $"#0x{value:x}";

    private static ArmDecodedInstruction Direct(string mnemonic, int length, FlowKind flow, ulong target, string prefix = "") =>
        new(mnemonic, prefix + Immediate(target), new NeutralInsn(length, flow, target)) { Operands = [ArmOperand.Imm(unchecked((long)target))] };

    private static ArmDecodedInstruction Indirect(string mnemonic, string operand, int length, FlowKind flow) =>
        new(mnemonic, operand, new NeutralInsn(length, flow, null)) { Operands = operand.Length == 0 ? [] : [ArmOperand.Reg(operand)] };
}
