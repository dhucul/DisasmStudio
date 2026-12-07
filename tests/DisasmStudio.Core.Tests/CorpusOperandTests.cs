using DisasmStudio.Core.Disasm.X86;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class CorpusOperandTests
{
    private static Instruction Decode(string hex, int bits = 64)
    {
        var bytes = Convert.FromHexString(hex);
        Decoder.Create(bits, new ByteArrayCodeReader(bytes)).Decode(out var ins);
        Assert.False(ins.IsInvalid);
        Assert.Equal(bytes.Length, ins.Length);
        return ins;
    }

    [Theory]
    [InlineData("C4E2592E6C2500", OpAccess.CondWrite)]
    [InlineData("F30FAE30", OpAccess.ReadWrite)]
    [InlineData("62F17C485B23", OpAccess.Write)]
    [InlineData("62F17C4A5B2E", OpAccess.ReadCondWrite)]
    [InlineData("62F17CCA5B2E", OpAccess.Write)]
    [InlineData("62F17C4E290B", OpAccess.CondWrite)]
    [InlineData("62F17C48290B", OpAccess.Write)]
    [InlineData("62F2754E6507", OpAccess.Write)] // mask selects a blend source
    [InlineData("62F16C4CC2DB7E", OpAccess.Write)] // compare-to-mask clears inactive bits
    [InlineData("62F26DCE77CB", OpAccess.ReadWrite)] // indices still come from destination
    [InlineData("62F26D4E77CB", OpAccess.ReadCondWrite)]
    [InlineData("62F2F54877C2", OpAccess.ReadWrite)]
    [InlineData("62F67708D6C2", OpAccess.Write)]
    [InlineData("62F65608D6E6", OpAccess.Write)]
    [InlineData("62F66608D7D4", OpAccess.Write)]
    [InlineData("62E57F086F3E", OpAccess.Write)]
    [InlineData("660FB21C24", OpAccess.Write)]
    [InlineData("660F033F", OpAccess.CondWrite)]
    [InlineData("0FBC03", OpAccess.CondWrite)]
    [InlineData("0FBD03", OpAccess.CondWrite)]
    [InlineData("0FADC3", OpAccess.ReadCondWrite)]
    [InlineData("660FA41C2400", OpAccess.ReadCondWrite)]
    [InlineData("F30F5100", OpAccess.ReadWrite)]
    [InlineData("660F124C8300", OpAccess.ReadWrite)]
    [InlineData("660F134C8300", OpAccess.Write)] // store does not read old memory
    [InlineData("0F38C9F8", OpAccess.ReadWrite)]
    [InlineData("F20F2A03", OpAccess.ReadWrite)]
    public void ReportsDestinationAccess(string hex, OpAccess expected) =>
        Assert.Equal(expected, Decode(hex).GetOpAccess(0));

    [Theory]
    [InlineData("62F2FD488A457E", 8)]
    [InlineData("62F27D488A427E", 4)]
    [InlineData("62F2FD4888677E", 8)]
    [InlineData("62F27D4888617E", 4)]
    [InlineData("62F27D4889677E", 4)]
    [InlineData("62F2FD4889617E", 8)]
    [InlineData("62F27D0862627E", 1)]
    [InlineData("62F2FD0862657E", 2)]
    [InlineData("62F2FD58C454247E", 8)]
    public void ScalesSignedDisp8ByElementWidth(string hex, int scale)
    {
        Assert.Equal((ulong)(126 * scale), Decode(hex).MemoryDisplacement64);
        Assert.Equal(unchecked((ulong)(-128L * scale)), Decode(hex[..^2] + "80").MemoryDisplacement64);
    }

    [Theory]
    [InlineData("62F2FD18C407", 2)]
    [InlineData("62F2FD38C407", 4)]
    [InlineData("62F2FD58C407", 8)]
    public void ConflictQBroadcastUsesQwords(string hex, int lanes)
    {
        var ins = Decode(hex);
        Assert.Equal(8, ins.MemorySize.Bytes);
        Assert.Equal(lanes, ins.BroadcastCount);
    }

    [Theory]
    [InlineData(32, "660FB71C24", Register.BX)]
    [InlineData(32, "660FBF0F", Register.CX)]
    [InlineData(64, "D5D802642500", Register.R20)]
    [InlineData(16, "0FB7D1", Register.DX)]
    [InlineData(32, "C4E3FBF0C101", Register.EAX)]
    [InlineData(64, "C4E3FBF0C101", Register.RAX)]
    public void DestinationFollowsOperandSize(int mode, string hex, Register dest) =>
        Assert.Equal(dest, Decode(hex, mode).Op0Register);

    [Theory]
    [InlineData("480F02C1", Register.RCX)]
    [InlineData("8EEE", Register.SI)]
    [InlineData("488EEE", Register.SI)]
    [InlineData("C5F9D7E9", Register.XMM1)]
    [InlineData("C5FDD7E9", Register.YMM1)]
    [InlineData("6254FD08F1E5", Register.R13)]
    [InlineData("480F03C1", Register.ECX)]
    [InlineData("F2660F38F1FA", Register.DX)]
    [InlineData("66F2480F38F1FA", Register.RDX)]
    public void RegisterSourceHasArchitecturalWidth(string hex, Register source) =>
        Assert.Equal(source, Decode(hex).Op1Register);

    [Theory]
    [InlineData("66F20F38F10A", 2)]
    [InlineData("F20F38F10A", 4)]
    [InlineData("0FAE06", 512)]
    [InlineData("480FAE0E", 512)]
    public void MemoryOperandHasArchitecturalWidth(string hex, int bytes) =>
        Assert.Equal(bytes, Decode(hex).MemorySize.Bytes);

    [Theory]
    [InlineData(32, "F627", Register.AL, Register.AX)]
    [InlineData(64, "F628", Register.AL, Register.AX)]
    [InlineData(32, "6698", Register.AL, Register.AX)]
    [InlineData(32, "98", Register.AX, Register.EAX)]
    [InlineData(64, "4898", Register.EAX, Register.RAX)]
    [InlineData(32, "669C", Register.ESP, Register.ESP)]
    [InlineData(64, "679D", Register.RSP, Register.RSP)]
    [InlineData(32, "6660", Register.ESP, Register.ESP)]
    [InlineData(64, "C9", Register.RSP, Register.RSP)]
    [InlineData(64, "C9", Register.RBP, Register.RBP)]
    [InlineData(32, "C8000000", Register.EBP, Register.EBP)]
    [InlineData(64, "66C8000000", Register.BP, Register.BP)]
    public void ReportsImplicitDataflow(int mode, string hex, Register read, Register written)
    {
        var ins = Decode(hex, mode);
        Assert.Contains(read, ins.GetReadRegisters());
        Assert.Contains(written, ins.GetWrittenRegisters());
    }

    [Theory]
    [InlineData("670F01C8", Register.EAX)]
    [InlineData("0F01FA", Register.RAX)]
    [InlineData("670FF7CA", Register.EDI)]
    [InlineData("660FF7CA", Register.RDI)]
    public void ImplicitPointerFollowsAddressSize(string hex, Register expected) =>
        Assert.Contains(expected, Decode(hex).GetReadRegisters());

    [Theory]
    [InlineData(64, "F30F012A", Register.SSP)]
    [InlineData(64, "0F05", Register.R11)]
    [InlineData(64, "0F05", Register.RCX)]
    [InlineData(32, "66C7F80000", Register.EAX)]
    [InlineData(32, "D6", Register.AL)]
    [InlineData(32, "660FB21C24", Register.SS)]
    public void ReportsImplicitWrite(int mode, string hex, Register written) =>
        Assert.Contains(written, Decode(hex, mode).GetWrittenRegisters());

    [Theory]
    [InlineData("D900", Register.ST0, false, true)] // FLD from memory
    [InlineData("D9EB", Register.ST0, false, true)] // FLDPI
    [InlineData("D918", Register.ST0, true, false)] // FSTP to memory
    [InlineData("DFD3", Register.ST0, true, false)] // register FSTP alias
    [InlineData("DF08", Register.ST0, true, false)] // FISTTP
    [InlineData("D810", Register.ST0, true, false)] // FCOM to memory operand
    [InlineData("DED9", Register.ST1, true, false)] // FCOMPP
    [InlineData("D9F8", Register.ST1, true, false)] // FPREM
    [InlineData("D9F3", Register.ST1, true, true)]  // FPATAN
    [InlineData("D9FB", Register.ST1, false, true)] // FSINCOS leaves two results
    public void ReportsLogicalX87StackEffects(string hex, Register reg, bool read, bool written)
    {
        var ins = Decode(hex);
        Assert.Equal(read, ins.GetReadRegisters().Contains(reg));
        Assert.Equal(written, ins.GetWrittenRegisters().Contains(reg));
    }

    [Theory]
    [InlineData("27", false, false)]
    [InlineData("2F", false, false)]
    [InlineData("37", true, true)]
    [InlineData("3F", true, true)]
    [InlineData("D40A", false, true)]
    [InlineData("D50A", true, true)]
    public void DecimalAdjustTracksAccumulatorBytes(string hex, bool readsHigh, bool writesHigh)
    {
        var ins = Decode(hex, 32);
        Assert.Contains(Register.AL, ins.GetReadRegisters());
        Assert.Contains(Register.AL, ins.GetWrittenRegisters());
        Assert.Equal(readsHigh, ins.GetReadRegisters().Contains(Register.AH));
        Assert.Equal(writesHigh, ins.GetWrittenRegisters().Contains(Register.AH));
    }

    [Theory]
    [InlineData("6660", Register.DI, Register.SP, true)]
    [InlineData("60", Register.EDI, Register.ESP, true)]
    [InlineData("6661", Register.DI, Register.SP, false)]
    [InlineData("61", Register.EDI, Register.ESP, false)]
    public void PushPopAllTrackSavedRegisters(string hex, Register index, Register savedSp, bool push)
    {
        var ins = Decode(hex, 32);
        Assert.Equal(push, ins.GetReadRegisters().Contains(index));
        Assert.Equal(!push, ins.GetWrittenRegisters().Contains(index));
        Assert.Contains(Register.ESP, ins.GetWrittenRegisters());
        if (push) Assert.Contains(savedSp, ins.GetReadRegisters());
        else if (savedSp == Register.SP) Assert.DoesNotContain(savedSp, ins.GetWrittenRegisters());
    }

    [Fact]
    public void ArplAlwaysUsesWordRegisters()
    {
        var ins = Decode("63CF", 32);
        Assert.Equal(Register.DI, ins.Op0Register);
        Assert.Equal(Register.CX, ins.Op1Register);
    }

    [Theory]
    [InlineData("660F38F813", Register.RDX)]
    [InlineData("67660F38F813", Register.EDX)]
    [InlineData("F20F38F837", Register.RSI)]
    [InlineData("67F30F38F8537E", Register.EDX)]
    public void DirectStoreReadsExplicitDestinationPointer(string hex, Register pointer)
    {
        var ins = Decode(hex);
        Assert.Equal(pointer, ins.Op0Register);
        Assert.Contains(pointer, ins.GetReadRegisters());
        Assert.DoesNotContain(pointer, ins.GetWrittenRegisters());
        Assert.Equal(OpKind.Memory, ins.Op1Kind);
        Assert.Equal(64, ins.MemorySize.Bytes);
    }
}
