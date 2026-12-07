using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Disasm.X86;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class X86DecoderBranchTests
{
    private static Instruction Decode(int bits, string hex)
    {
        var bytes = Convert.FromHexString(hex);
        var decoder = Decoder.Create(bits, new ByteArrayCodeReader(bytes));
        decoder.Decode(out var instruction);
        if (!instruction.IsInvalid) Assert.Equal(bytes.Length, instruction.Length);
        return instruction;
    }

    [Theory]
    [InlineData(32, "C4E36D4AC1AF", Register.YMM2)]
    [InlineData(64, "C4E36D4AC1AF", Register.YMM10)]
    [InlineData(32, "C4E3694AC170", Register.XMM7)]
    [InlineData(64, "C4E3694AC170", Register.XMM7)]
    public void BlendFourthRegisterRespectsDecodeMode(int bits, string hex, Register expected)
    {
        var ins = Decode(bits, hex);
        Assert.Equal(Mnemonic.Vblendvps, ins.Mnemonic);
        Assert.Equal(4, ins.OpCount);
        Assert.Equal(expected, ins.GetOpRegister(3));
    }

    [Theory]
    [InlineData(32, "C4E36948C1B2", 3, Register.XMM3)]
    [InlineData(64, "C4E36948C1B2", 3, Register.XMM11)]
    [InlineData(64, "C4E3E948C1B2", 2, Register.XMM11)]
    public void PermuteSeparatesRegisterAndImmediateInSharedByte(int bits, string hex, int operand, Register register)
    {
        var ins = Decode(bits, hex);
        Assert.Equal(Mnemonic.Vpermil2Ps, ins.Mnemonic);
        Assert.Equal(5, ins.OpCount);
        Assert.Equal(register, ins.GetOpRegister(operand));
        Assert.Equal(OpKind.Immediate8, ins.GetOpKind(4));
        Assert.Equal(2UL, ins.GetImmediate(4));
        Assert.Equal(new ConstantOffsets(0, 0, 5, 1, 0, 0), ins.Constants);
    }

    [Theory]
    [InlineData(64, "C4E265920C90", Register.YMM1, Register.YMM2, Register.YMM3)]
    [InlineData(32, "C4E265920C90", Register.YMM1, Register.YMM2, Register.YMM3)]
    [InlineData(64, "62F27D49920C90", Register.ZMM1, Register.ZMM2, Register.K1)]
    [InlineData(64, "62F27D41920C90", Register.ZMM1, Register.ZMM18, Register.K1)]
    [InlineData(64, "6762F27D49920C90", Register.ZMM1, Register.ZMM2, Register.K1)]
    public void GatherRecordsIndexAndUpdatedMask(int bits, string hex, Register dest, Register index, Register mask)
    {
        var ins = Decode(bits, hex);
        Assert.Equal(Mnemonic.Vgatherdps, ins.Mnemonic);
        Assert.Equal(dest, ins.Op0Register);
        Assert.Equal(index, ins.MemoryIndex);
        Assert.Contains(mask, ins.GetReadRegisters());
        Assert.Contains(mask, ins.GetWrittenRegisters());
    }

    [Theory]
    [InlineData(32, "67C4E265920C90")] // 16-bit addressing has no VSIB
    [InlineData(32, "6762F27D49920C90")]
    [InlineData(64, "C4E265920C88")] // index = destination
    [InlineData(64, "C4E265920C98")] // index = mask
    [InlineData(64, "C4E275920C90")] // destination = mask
    [InlineData(64, "62F27D49920C88")]
    [InlineData(64, "62F27D29930C88")] // XMM1 and YMM1 alias
    [InlineData(64, "62F27549920C90")] // non-reserved vvvv
    [InlineData(64, "62F27D48920C90")] // k0
    [InlineData(64, "62F27DC9920C90")] // zeroing
    [InlineData(64, "62F27D499208")]   // no SIB
    public void RejectsReservedGatherEncodings(int bits, string hex) =>
        Assert.True(Decode(bits, hex).IsInvalid);

    [Theory]
    [InlineData("62F17C1910C1")]   // VMOVUPS has no register rounding
    [InlineData("62F17C191000")]   // VMOVUPS has no memory broadcast
    [InlineData("62F17C891100")]   // masked store to memory cannot zero
    [InlineData("62F37D891FC100")] // compare-to-mask has no EVEX.z
    [InlineData("62F17E187AC1")]   // unsigned dword to double has no register rounding
    public void RejectsReservedEvexDecorators(string hex) => Assert.True(Decode(64, hex).IsInvalid);

    [Theory]
    [InlineData("62F17C8911C1", true)]
    [InlineData("62F17C091100", false)]
    public void RegisterZeroingAndMergingStoreAreValid(string hex, bool zero)
    {
        var ins = Decode(64, hex);
        Assert.Equal(Mnemonic.Vmovups, ins.Mnemonic);
        Assert.Equal(zero, ins.Zeroing);
        Assert.Equal(Register.K1, ins.Mask);
        Assert.Contains(Register.K1, ins.GetReadRegisters());
        Assert.DoesNotContain(Register.K1, ins.GetWrittenRegisters());
    }

    [Fact]
    public void ScatterMayReadTheSameVectorForDataAndIndex()
    {
        var ins = Decode(64, "62F27D49A20C88");
        Assert.Equal(Mnemonic.Vscatterdps, ins.Mnemonic);
        Assert.Equal(Register.ZMM1, ins.Op1Register);
        Assert.Equal(Register.ZMM1, ins.MemoryIndex);
        Assert.Contains(Register.K1, ins.GetReadRegisters());
        Assert.Contains(Register.K1, ins.GetWrittenRegisters());
        var prefetch = Decode(64, "62F27D49C62C88");
        Assert.Equal(Mnemonic.Vscatterpf0Dps, prefetch.Mnemonic);
        Assert.Contains(Register.K1, prefetch.GetReadRegisters());
        Assert.DoesNotContain(Register.K1, prefetch.GetWrittenRegisters());
    }

    [Theory]
    [InlineData("62F17C185AC1", Mnemonic.Vcvtps2Pd, Register.YMM1)]
    [InlineData("62F17E185BC1", Mnemonic.Vcvttps2Dq, Register.ZMM1)]
    public void SaeOnlyConversionsDoNotRenderRounding(string hex, Mnemonic mnemonic, Register source)
    {
        var ins = Decode(64, hex);
        Assert.Equal(mnemonic, ins.Mnemonic);
        Assert.Equal(Register.ZMM0, ins.Op0Register);
        Assert.Equal(source, ins.Op1Register);
        Assert.EndsWith("{sae}", ins.ToString());
    }

    [Theory]
    [InlineData("0F05", Mnemonic.Syscall, FlowControl.Call)]
    [InlineData("0F34", Mnemonic.Sysenter, FlowControl.Call)]
    [InlineData("0F07", Mnemonic.Sysret, FlowControl.Return)]
    [InlineData("480F07", Mnemonic.Sysretq, FlowControl.Return)]
    [InlineData("0F35", Mnemonic.Sysexit, FlowControl.Return)]
    [InlineData("480F35", Mnemonic.Sysexitq, FlowControl.Return)]
    [InlineData("F30F01EC", Mnemonic.Uiret, FlowControl.Return)]
    public void SystemTransfersSetBlockTermination(string hex, Mnemonic mnemonic, FlowControl flow)
    {
        var ins = Decode(64, hex);
        Assert.Equal(mnemonic, ins.Mnemonic);
        Assert.Equal(flow, ins.FlowControl);
        Assert.Equal(flow == FlowControl.Return, FlowAnalysis.IsBlockTerminator(ins));
    }

    [Theory]
    [InlineData("F0D7")]             // LOCK XLAT
    [InlineData("D500A101020304")]   // truncated absolute target
    [InlineData("D580AE20")]         // REX2 XSAVE
    [InlineData("D5C020C8")]         // invalid extended control register
    [InlineData("62F47D9C83C27B")]   // reserved APX payload bits
    [InlineData("62F47D1D83C27B")]
    public void RejectsInvalidLegacyAndApxForms(string hex) => Assert.True(Decode(64, hex).IsInvalid);

    [Theory]
    [InlineData("C4E13810C1")]   // all four unused vvvv bits must be one
    [InlineData("62F13C0810C1")]
    [InlineData("62F17C0058C1")] // V' cannot extend the source outside 64-bit mode
    [InlineData("62F27D41920C90")] // V' cannot extend a VSIB index either
    [InlineData("62F1780858C1")] // reserved EVEX extension bits outside 64-bit mode
    [InlineData("62F97C0858C1")]
    [InlineData("62F47C0830D9")]
    public void RejectsReservedVectorPrefixFieldsIn32BitMode(string hex) =>
        Assert.True(Decode(32, hex).IsInvalid);

    [Theory]
    [InlineData(32, "0F1A0448", Mnemonic.Bndldx)]
    [InlineData(64, "0F1A0448", Mnemonic.Bndldx)]
    [InlineData(32, "0F1A00", Mnemonic.Reservednop)] // MPX requires a SIB
    [InlineData(32, "670F1A04", Mnemonic.Reservednop)] // no 16-bit MPX address
    [InlineData(64, "0F1AC4", Mnemonic.Reservednop)] // register instead of memory
    [InlineData(64, "0F183500000000", Mnemonic.Prefetchit1)]
    [InlineData(64, "670F183500000000", Mnemonic.Reservednop)]
    [InlineData(64, "0F1830", Mnemonic.Reservednop)]
    [InlineData(32, "F30FA6C0", Mnemonic.Montmul)]
    [InlineData(32, "67F30FA6C0", Mnemonic.Montmul)]
    public void AddressConstraintsSelectTheMatchingForm(int bits, string hex, Mnemonic expected) =>
        Assert.Equal(expected, Decode(bits, hex).Mnemonic);

    [Theory]
    [InlineData("62F27D49680C90")] // wrong mandatory prefix for VP2INTERSECT
    [InlineData("62F17C6958C1")]   // reserved L'L=3 without rounding
    [InlineData("62F17C1858")]     // missing ModR/M for a rounded add
    [InlineData("0F38")]
    [InlineData("660F3A0FC1")]     // missing PALIGNR control byte
    [InlineData("D5000F")]
    public void RejectsInvalidOrTruncatedMapSelections(string hex) =>
        Assert.True(Decode(64, hex).IsInvalid);

    [Fact]
    public void NeighboringMapEncodingsRemainValid()
    {
        Assert.Equal(Mnemonic.Palignr, Decode(64, "660F3A0FC102").Mnemonic);
        Assert.Equal(Mnemonic.Vmovups, Decode(32, "C4E17810C1").Mnemonic);
        Assert.Equal(Mnemonic.Vmovups, Decode(32, "62F17C0810C1").Mnemonic);
        Assert.Equal(Register.ZMM16, Decode(64, "62F17C4058C1").Op1Register);
    }

    [Theory]
    [InlineData("62F3F518CF427E11", Mnemonic.Vgf2P8Affineinvqb, 2)]
    [InlineData("62F3F538CE427E11", Mnemonic.Vgf2P8Affineqb, 4)]
    [InlineData("62F3F558CF427E11", Mnemonic.Vgf2P8Affineinvqb, 8)]
    public void GfniBroadcastUsesOneEightByteMatrix(string hex, Mnemonic mnemonic, int copies)
    {
        var ins = Decode(64, hex);
        Assert.Equal(mnemonic, ins.Mnemonic);
        Assert.Equal(8, ins.MemorySize.Bytes);
        Assert.Equal(8UL * 0x7E, ins.MemoryDisplacement64);
        Assert.Equal(copies, ins.BroadcastCount);
        Assert.Equal(0x11UL, ins.GetImmediate(3));
    }

    [Theory]
    [InlineData("62F3FD1856F77E", Mnemonic.Vreducepd, Register.ZMM6)]
    [InlineData("62F37D1856F77E", Mnemonic.Vreduceps, Register.ZMM6)]
    [InlineData("62F3E51857D47E", Mnemonic.Vreducesd, Register.XMM2)]
    [InlineData("62F3451857F07E", Mnemonic.Vreducess, Register.XMM6)]
    public void ReduceRetainsImmediateAndSuppressAllExceptions(string hex, Mnemonic mnemonic, Register dest)
    {
        var ins = Decode(32, hex);
        Assert.Equal(mnemonic, ins.Mnemonic);
        Assert.Equal(dest, ins.Op0Register);
        Assert.Equal(0x7EUL, ins.GetImmediate(ins.OpCount - 1));
        Assert.EndsWith("{sae}", ins.ToString());
    }

    [Theory]
    [InlineData(64, "2EA17856341200000000", Register.CS, Register.DS)]
    [InlineData(64, "3667A178563412", Register.SS, Register.DS)]
    [InlineData(64, "6467A178563412", Register.FS, Register.FS)]
    [InlineData(64, "6567A378563412", Register.GS, Register.GS)]
    [InlineData(32, "2EA178563412", Register.CS, Register.CS)]
    public void AbsoluteOffsetUsesEffectiveSegment(int bits, string hex, Register prefix, Register segment)
    {
        var ins = Decode(bits, hex);
        Assert.Equal(Mnemonic.Mov, ins.Mnemonic);
        Assert.Equal(prefix, ins.SegmentPrefix);
        Assert.Equal(segment, ins.MemorySegment);
        Assert.Equal(0x12345678UL, ins.MemoryDisplacement64);
        Assert.Equal(prefix == segment, ins.ToString().Contains(':'));
    }

    [Theory]
    [InlineData(16, "EA34127856", OpKind.FarBranch16, FlowControl.UnconditionalBranch, 0x1234UL)]
    [InlineData(32, "9A443322117856", OpKind.FarBranch32, FlowControl.Call, 0x11223344UL)]
    [InlineData(32, "66EA34127856", OpKind.FarBranch16, FlowControl.UnconditionalBranch, 0x1234UL)]
    public void FarTransfersRetainSelectorAndOffset(int bits, string hex, OpKind operand, FlowControl flow, ulong offset)
    {
        var ins = Decode(bits, hex);
        Assert.Equal(operand, ins.Op0Kind);
        Assert.Equal(flow, ins.FlowControl);
        Assert.Equal((ushort)0x5678, ins.FarBranchSelector);
        Assert.Equal(offset, ins.FarBranchOffset);
        Assert.Null(FlowAnalysis.DirectBranchTarget(ins));
    }

    [Theory]
    [InlineData("D58020C0", Register.CR0)]
    [InlineData("D58020D0", Register.CR2)]
    [InlineData("D58020D8", Register.CR3)]
    [InlineData("D58020E0", Register.CR4)]
    [InlineData("D58420C0", Register.CR8)]
    [InlineData("D58021F8", Register.DR7)]
    public void Rex2SystemRegisterSelection(string hex, Register register)
    {
        var ins = Decode(64, hex);
        Assert.Equal(Mnemonic.Mov, ins.Mnemonic);
        Assert.Equal(register, ins.Op1Register);
        Assert.Equal(Register.RAX, ins.Op0Register);
    }

    [Theory]
    [InlineData("D58421C0")]         // DR8
    [InlineData("62F1780858C1")]     // extended memory index bit on a register operand (U=0, no ER)
    [InlineData("D58080")]
    public void RejectsReservedRegisterAndMapCombinations(string hex) => Assert.True(Decode(64, hex).IsInvalid);

    [Theory]
    [InlineData("62F47C08D1E0", 2, true)]
    [InlineData("62F47C18D1E0", 3, false)]
    public void ApxOneBitShiftsKeepTheImplicitCount(string hex, int operands, bool omitted)
    {
        var ins = Decode(64, hex);
        Assert.Equal(Mnemonic.Shl, ins.Mnemonic);
        Assert.Equal(operands, ins.OpCount);
        Assert.Equal(1UL, ins.GetImmediate(operands - 1));
        Assert.Equal(omitted, !ins.ToString().EndsWith(", 1", StringComparison.Ordinal));
    }

    [Fact]
    public void ConditionMetadataFollowsTheOpcode()
    {
        for (int condition = 0; condition < 16; condition++)
        {
            var set = Decode(32, $"0F{0x90 + condition:X2}C1");
            var mov = Decode(64, $"480F{0x40 + condition:X2}C1");
            Assert.Equal((ConditionCode)(condition + 1), set.ConditionCode);
            Assert.Equal(set.ConditionCode, mov.ConditionCode);
        }
        Assert.Equal(ConditionCode.t, Decode(64, "62F4CC0A39C3").ConditionCode);
    }
}
