using System.Buffers.Binary;
using DisasmStudio.Core.Formats;
using static DisasmStudio.Core.Disasm.ArmOperand;

namespace DisasmStudio.Core.Disasm;

internal static partial class ArmInstructionDecoder
{
    public static ArmDecodedInstruction? Decode(Architecture architecture, ReadOnlySpan<byte> bytes, ulong address)
    {
        if (ArmBranchDecoder.Decode(architecture, bytes, address) is { } branch) return branch;
        if (architecture == Architecture.Thumb)
        {
            if (bytes.Length < 2) return null;
            uint first = BinaryPrimitives.ReadUInt16LittleEndian(bytes);
            if (IsWideThumb(first))
            {
                if (bytes.Length < 4) return null;
                uint second = BinaryPrimitives.ReadUInt16LittleEndian(bytes[2..]);
                return DecodeThumb32(first, second, address) ?? ArmEncodingIndex.Decode(architecture, (first << 16) | second, 4);
            }
            return DecodeThumb16(first, address) ?? ArmEncodingIndex.Decode(architecture, first, 2);
        }
        if (bytes.Length < 4) return null;
        uint word = BinaryPrimitives.ReadUInt32LittleEndian(bytes);
        return architecture switch
        {
            Architecture.Arm64 => DecodeA64(word, address) ?? ArmEncodingIndex.Decode(architecture, word, 4),
            Architecture.Arm => DecodeA32(word, address) ?? ArmEncodingIndex.Decode(architecture, word, 4),
            _ => null,
        };
    }

    public static int InstructionSize(Architecture architecture, ReadOnlySpan<byte> bytes) => architecture == Architecture.Thumb
        ? (bytes.Length < 2 ? 0 : IsWideThumb(BinaryPrimitives.ReadUInt16LittleEndian(bytes)) ? 4 : 2)
        : 4;

    private static bool IsWideThumb(uint first) => first >> 11 is 0b11101 or 0b11110 or 0b11111;

    public static string Raw(Architecture architecture, ReadOnlySpan<byte> bytes)
    {
        uint word = bytes.Length == 2 ? BinaryPrimitives.ReadUInt16LittleEndian(bytes)
            : architecture == Architecture.Thumb
                ? ((uint)BinaryPrimitives.ReadUInt16LittleEndian(bytes) << 16) | BinaryPrimitives.ReadUInt16LittleEndian(bytes[2..])
                : BinaryPrimitives.ReadUInt32LittleEndian(bytes);
        return $"{ArmEncodingIndex.RawMnemonic(architecture, bytes.Length)} {ArmEncodingIndex.Hex(word, bytes.Length)}";
    }

    private static ArmDecodedInstruction Make(string operation, int length, ArmOperand[] operands,
        ArmCondition condition = ArmCondition.Al, bool flags = false, bool writeBack = false,
        FlowKind flow = FlowKind.Seq, string? mnemonic = null, string? text = null)
    {
        bool post = writeBack && operands.Length >= 2 && operands[^2].Type == ArmOperandKind.Memory;
        string rendered = text ?? string.Join(", ", operands.Select(op => op.Format(writeBack && !post)));
        return new ArmDecodedInstruction(mnemonic ?? operation, rendered, new NeutralInsn(length, flow, null))
        {
            Operation = operation,
            Operands = operands,
            Condition = condition,
            UpdateFlags = flags,
            WriteBack = writeBack,
        };
    }

    private static ArmOperand X(uint register, bool wide = true, bool sp = false) => Reg(ArmBranchDecoder.A64Register(register, wide, sp));
    private static ArmOperand R(uint register) => Reg(ArmBranchDecoder.ArmRegister(register));
    private static int Sx(uint value, int width) => ArmBranchDecoder.SignExtend(value, width);
    private static uint Field(uint word, int start, int bits) => (word >> start) & ((1u << bits) - 1);
    private static bool Bit(uint word, int bit) => (word & (1u << bit)) != 0;
    private static ArmShift ImmediateShift(uint kind, uint amount) => kind switch
    {
        0 => amount == 0 ? ArmShift.None : ArmShift.Lsl,
        1 => ArmShift.Lsr,
        2 => ArmShift.Asr,
        _ => amount == 0 ? ArmShift.Rrx : ArmShift.Ror,
    };
}
