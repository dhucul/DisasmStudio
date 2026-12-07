using System.Globalization;

namespace DisasmStudio.Core.Disasm;

internal enum ArmCondition { Eq, Ne, Hs, Lo, Mi, Pl, Vs, Vc, Hi, Ls, Ge, Lt, Gt, Le, Al, Nv }
internal enum ArmOperandKind { Register, Immediate, Memory }
internal enum ArmShift { None, Lsl, Lsr, Asr, Ror, Rrx }
internal enum ArmExtend { None, Uxtb, Uxth, Uxtw, Uxtx, Sxtb, Sxth, Sxtw, Sxtx }

internal readonly record struct ArmRegister(string Name)
{
    public bool IsValid => !string.IsNullOrEmpty(Name);
    public override string ToString() => Name;
}

internal readonly record struct ArmMemory(ArmRegister Base, ArmRegister Index, long Displacement);

internal readonly record struct ArmOperand(ArmOperandKind Type, ArmRegister Register = default, long Immediate = 0,
    ArmMemory Memory = default, ArmShift Shift = ArmShift.None, int ShiftValue = 0, ArmExtend Extend = ArmExtend.None,
    bool SubtractIndex = false, ArmRegister ShiftRegister = default)
{
    public static ArmOperand Reg(string name) => new(ArmOperandKind.Register, Register: new(name));
    public static ArmOperand Imm(long immediate) => new(ArmOperandKind.Immediate, Immediate: immediate);
    public static ArmOperand Mem(string register, long displacement = 0, string? index = null) =>
        new(ArmOperandKind.Memory, Memory: new(new(register), index is null ? default : new(index), displacement));

    public string Format(bool writeBack = false)
    {
        if (Type == ArmOperandKind.Register) return Register.Name + Modifier();
        if (Type == ArmOperandKind.Immediate) return Number(Immediate) + Modifier();
        string offset = Memory.Index.IsValid ? ", " + (SubtractIndex ? "-" : "") + Memory.Index.Name + Modifier()
            : Memory.Displacement == 0 ? "" : ", " + Number(Memory.Displacement);
        return $"[{Memory.Base.Name}{offset}]{(writeBack ? "!" : "")}";
    }

    private string Modifier()
    {
        if (Extend != ArmExtend.None) return ", " + Extend.ToString().ToLowerInvariant() + (ShiftValue == 0 ? "" : " #" + ShiftValue);
        if (Shift == ArmShift.None) return "";
        if (Shift == ArmShift.Rrx) return ", rrx";
        return ", " + Shift.ToString().ToLowerInvariant() + " " + (ShiftRegister.IsValid ? ShiftRegister.Name : "#" + ShiftValue);
    }

    public static string Number(long value)
    {
        if (value is >= -9 and <= 9) return "#" + value.ToString(CultureInfo.InvariantCulture);
        return value < 0 ? $"#-0x{unchecked(0ul - (ulong)value):x}" : $"#0x{value:x}";
    }
}

internal readonly record struct ArmDecodedInstruction(string Mnemonic, string Operand, NeutralInsn Insn)
{
    public string Operation { get; init; } = Mnemonic;
    public ArmOperand[] Operands { get; init; } = [];
    public ArmCondition Condition { get; init; } = ArmCondition.Al;
    public bool WriteBack { get; init; }
    public bool UpdateFlags { get; init; }
    public bool SuppressFlagsInIt { get; init; }
    public byte ItState { get; init; }
    public string Text => Operand.Length == 0 ? Mnemonic : Mnemonic + " " + Operand;
}
