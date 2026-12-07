using System.Runtime.CompilerServices;

namespace DisasmStudio.Core.Disasm.X86;

public enum OpKind : byte
{
    None, Register, Memory, ImplicitMemory, NearBranch16, NearBranch32, NearBranch64, FarBranch16, FarBranch32,
    Immediate8, Immediate8_2nd, Immediate16, Immediate32, Immediate64, Immediate8to16, Immediate8to32, Immediate8to64, Immediate32to64,
    DefaultFlags,
}

public enum OpAccess : byte { None, Read, Write, ReadWrite, CondWrite, ReadCondWrite, CondRead, NoMemAccess, CondReadWrite }

public static class OpAccessExtensions
{
    public static bool MayWrite(this OpAccess access) => access is OpAccess.Write or OpAccess.ReadWrite
        or OpAccess.CondWrite or OpAccess.ReadCondWrite or OpAccess.CondReadWrite;
}

public enum FlowControl : byte { Next, Call, IndirectCall, UnconditionalBranch, IndirectBranch, ConditionalBranch, Return, Interrupt, Exception }
public enum ConditionCode : byte { None, o, no, b, ae, e, ne, be, a, s, ns, p, np, l, ge, le, g, t, f }
public enum Code : byte { Other, Jmp_rm32, Jmp_rm64, Mov_r32_rm32 }
[Flags]
public enum RflagsBits : uint
{
    None = 0, CF = 1 << 0, PF = 1 << 2, AF = 1 << 4, ZF = 1 << 6, SF = 1 << 7, OF = 1 << 11,
}

public readonly record struct MemoryWidth(int Bytes)
{
    public int GetSize() => Bytes;
}

public readonly record struct ConstantOffsets(
    int DisplacementOffset, int DisplacementSize, int ImmediateOffset, int ImmediateSize,
    int ImmediateOffset2, int ImmediateSize2)
{
    public bool HasDisplacement => DisplacementSize != 0;
    public bool HasImmediate => ImmediateSize != 0;
    public bool HasImmediate2 => ImmediateSize2 != 0;
}

internal readonly record struct Operand(
    OpKind Kind, OpAccess Access, Register Register = Register.None, ulong Value = 0,
    bool IsX87StackTop = false, bool OmitFromSyntax = false);

[InlineArray(5)]
internal struct OperandBuffer
{
    private Operand _first;
}

public struct Instruction
{
    private OperandBuffer _operands;
    private ulong _immediate;
    internal Register[]? ImplicitWrites;
    internal Register[]? ImplicitReads;
    internal Register ImplicitReadWriteRegister;

    public ulong IP { get; internal set; }
    public readonly ulong NextIP => IP + (uint)Length;
    public int Length { get; internal set; }
    public Mnemonic Mnemonic { get; internal set; }
    public readonly bool IsInvalid => Mnemonic == Mnemonic.Invalid;
    public readonly bool IsNop => Mnemonic is Mnemonic.Nop or Mnemonic.Reservednop;
    public FlowControl FlowControl { get; internal set; }
    public ConditionCode ConditionCode { get; internal set; }
    public readonly bool IsJccShortOrNear => FlowControl == FlowControl.ConditionalBranch && ConditionCode != ConditionCode.None;
    public RflagsBits RflagsModified { get; internal set; }
    public Code Code { get; internal set; }
    public ulong NearBranchTarget { get; internal set; }
    public readonly ushort NearBranch16 => (ushort)NearBranchTarget;
    public bool IsFarBranch { get; internal set; }
    public ulong FarBranchOffset { get; internal set; }
    public readonly ushort FarBranch16 => (ushort)FarBranchOffset;
    public ushort FarBranchSelector { get; internal set; }
    public Register MemoryBase { get; internal set; }
    public Register MemoryIndex { get; internal set; }
    public int MemoryIndexScale { get; internal set; }
    public MemoryWidth MemorySize { get; internal set; }
    public Register SegmentPrefix { get; internal set; }
    public Register MemorySegment { get; internal set; }
    public int AddressSize { get; internal set; }
    public readonly uint MemoryDisplacement32 => (uint)MemoryDisplacement64;
    public ulong MemoryDisplacement64 { get; internal set; }
    public readonly bool IsIPRelativeMemoryOperand => MemoryBase is Register.RIP or Register.EIP;
    public readonly ulong IPRelativeMemoryAddress => MemoryDisplacement64;
    public bool HasRepPrefix { get; internal set; }
    public bool HasRepnePrefix { get; internal set; }
    public bool HasLockPrefix { get; internal set; }
    public bool HasXacquirePrefix { get; internal set; }
    public bool HasXreleasePrefix { get; internal set; }
    public readonly bool HasNotrackPrefix => SegmentPrefix == Register.DS && !IsFarBranch
        && FlowControl is FlowControl.IndirectCall or FlowControl.IndirectBranch && Mnemonic is Mnemonic.Call or Mnemonic.Jmp;
    public bool UsesRex2 { get; internal set; }
    public bool UsesApxEvex { get; internal set; }
    public bool HasNewDataDestination { get; internal set; }
    public bool SuppressesFlags { get; internal set; }
    public bool ZeroExtendsDestination { get; internal set; }
    public bool HasStackAccelerationHint { get; internal set; }
    /// <summary>The four encoded fallback flags for APX conditional compare and test.</summary>
    public RflagsBits? DefaultFlags { get; internal set; }
    public int BroadcastCount { get; internal set; }
    public Register Mask { get; internal set; }
    public bool Zeroing { get; internal set; }
    internal bool UpdatesMask { get; set; }
    internal bool OmitOperands { get; set; }
    internal string? Rounding { get; set; }
    public ConstantOffsets Constants { get; internal set; }
    public int OpCount { get; private set; }
    public readonly OpKind Op0Kind => GetOpKind(0);
    public readonly OpKind Op1Kind => GetOpKind(1);
    public readonly Register Op0Register => GetOpRegister(0);
    public readonly Register Op1Register => GetOpRegister(1);
    public readonly byte Immediate8 => (byte)_immediate;
    public readonly uint Immediate32 => (uint)_immediate;
    public readonly ulong Immediate64 => _immediate;

    public readonly OpKind GetOpKind(int index) => GetOperand(index).Kind;
    public readonly Register GetOpRegister(int index) => GetOperand(index).Register;
    public readonly OpAccess GetOpAccess(int index) => GetOperand(index).Access;
    public readonly ulong GetImmediate(int index) => GetOperand(index).Value;
    internal readonly Operand GetOperand(int index) => (uint)index < (uint)OpCount ? _operands[index] : default;

    internal void Add(Operand operand)
    {
        _operands[OpCount++] = operand;
        if (operand.Kind is >= OpKind.Immediate8 and <= OpKind.Immediate32to64 and not OpKind.Immediate8_2nd)
            _immediate = operand.Value;
    }

    /// <summary>Enumerates registers read by explicit operands and known implicit operands.</summary>
    public readonly IEnumerable<Register> GetReadRegisters()
    {
        for (int index = 0; index < OpCount; index++)
        {
            var operand = GetOperand(index);
            if (operand.Kind == OpKind.Register && operand.Access is OpAccess.Read or OpAccess.CondRead
                    or OpAccess.ReadWrite or OpAccess.ReadCondWrite or OpAccess.CondReadWrite)
                yield return operand.Register;
            if (operand.Kind == OpKind.Memory && operand.Access != OpAccess.None)
            {
                if (MemoryBase != Register.None) yield return MemoryBase;
                if (MemoryIndex != Register.None) yield return MemoryIndex;
            }
        }
        if (ImplicitReadWriteRegister != Register.None) yield return ImplicitReadWriteRegister;
        if (Mask != Register.None) yield return Mask;
        if (ImplicitReads is not null)
            foreach (var register in ImplicitReads) yield return register;
    }

    public readonly IEnumerable<Register> GetWrittenRegisters()
    {
        for (int index = 0; index < OpCount; index++)
        {
            var operand = GetOperand(index);
            if (operand.Kind == OpKind.Register && operand.Access.MayWrite())
                yield return index == 0 && ZeroExtendsDestination ? operand.Register.GetFullRegister() : operand.Register;
        }
        if (ImplicitReadWriteRegister != Register.None) yield return ImplicitReadWriteRegister;
        if (UpdatesMask) yield return Mask;
        if (ImplicitWrites is not null)
            foreach (var register in ImplicitWrites) yield return register;
    }

    public override readonly string ToString() => new AsmFormatter().FormatText(this);
}
