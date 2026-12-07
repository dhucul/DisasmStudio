using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Disasm.X86;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class ApxDecoderTests
{
    [Fact]
    public void Rex2ExtendsOpcodeModRmAndEscapedRegisterFields()
    {
        var mov = Decode("D510B801000000");
        Assert.True(mov.UsesRex2);
        Assert.Equal(Register.R16D, mov.Op0Register);
        Assert.Equal(Register.R16, mov.Op0Register.GetFullRegister());
        Assert.Equal(OpKind.Immediate32, mov.Op1Kind);
        Assert.Equal(1UL, mov.GetImmediate(1));
        Assert.Equal(new ConstantOffsets(0, 0, 3, 4, 0, 0), mov.Constants);

        var movsxd = Decode("D55863C8");
        Assert.Equal(Register.R17, movsxd.Op0Register);
        Assert.Equal(Register.R16D, movsxd.Op1Register);
        Assert.Equal(Mnemonic.Movsxd, movsxd.Mnemonic);

        var count = Decode("F3D5D0B8C8");
        Assert.Equal(Register.R17D, count.Op0Register);
        Assert.Equal(Register.R16D, count.Op1Register);
        Assert.Equal(Mnemonic.Popcnt, count.Mnemonic);

        Assert.Equal(Register.SPL, Decode("D5008AE0").Op0Register);
        Assert.Equal(Register.R20B, Decode("D54088E0").Op1Register);
        Assert.Equal(Mnemonic.Aad, Decode("D50A", 32).Mnemonic);
    }

    [Fact]
    public void NewDataDestinationLeavesOriginalInputsReadOnlyAndCanSuppressFlags()
    {
        var add = Decode("62F47D1C83C27B");
        Assert.True(add.UsesApxEvex);
        Assert.True(add.HasNewDataDestination);
        Assert.True(add.ZeroExtendsDestination);
        Assert.True(add.SuppressesFlags);
        Assert.Equal(3, add.OpCount);
        Assert.Equal(Register.AX, add.Op0Register);
        Assert.Equal(Register.DX, add.Op1Register);
        Assert.Equal(OpAccess.Write, add.GetOpAccess(0));
        Assert.Equal(OpAccess.Read, add.GetOpAccess(1));
        Assert.Equal(OpKind.Immediate8to16, add.GetOpKind(2));
        Assert.Equal(123UL, add.GetImmediate(2));
        Assert.Equal(RflagsBits.None, add.RflagsModified);
        Assert.Equal(Register.RAX, Assert.Single(add.GetWrittenRegisters()));
        Assert.Equal("{nf} add ax, dx, 0x7b", new AsmFormatter().FormatText(add));

        var xor = Decode("62F47C0C30D9");
        Assert.Equal(Mnemonic.Xor, xor.Mnemonic);
        Assert.False(xor.HasNewDataDestination);
        Assert.Equal(OpAccess.ReadWrite, xor.GetOpAccess(0));
        Assert.Equal(Register.CL, xor.Op0Register);
        Assert.Equal(Register.BL, xor.Op1Register);
    }

    [Fact]
    public void ExtendedAddressesPreserveRegistersDisplacementAndOperandWidths()
    {
        var store = Decode("628CF80C429CAC23010000");
        Assert.Equal(Mnemonic.Cfcmovb, store.Mnemonic);
        Assert.Equal(Register.R28, store.MemoryBase);
        Assert.Equal(Register.R29, store.MemoryIndex);
        Assert.Equal(4, store.MemoryIndexScale);
        Assert.Equal(291UL, store.MemoryDisplacement64);
        Assert.Equal(8, store.MemorySize.Bytes);
        Assert.Equal(Register.R19, store.Op1Register);
        Assert.Equal(OpAccess.CondWrite, store.GetOpAccess(0));
        Assert.Equal(OpAccess.CondRead, store.GetOpAccess(1));
        Assert.Equal(ConditionCode.b, store.ConditionCode);
        Assert.False(store.SuppressesFlags);
        Assert.Equal(new ConstantOffsets(7, 4, 0, 0, 0, 0), store.Constants);

        var add = Decode("62FCF41083407B7F");
        Assert.Equal(Register.R17, add.Op0Register);
        Assert.Equal(Register.R16, add.MemoryBase);
        Assert.Equal(123UL, add.MemoryDisplacement64);
        Assert.Equal(OpKind.Immediate8to64, add.GetOpKind(2));
        Assert.Equal(new ConstantOffsets(6, 1, 7, 1, 0, 0), add.Constants);

        var vector = Decode("62FA7D49C62C00");
        Assert.Equal(Mnemonic.Vscatterpf0Dps, vector.Mnemonic);
        Assert.Equal(Register.R16, vector.MemoryBase);
        Assert.Equal(Register.ZMM0, vector.MemoryIndex);
        Assert.Equal(Register.K1, vector.Mask);
        Assert.Equal(OpAccess.NoMemAccess, vector.GetOpAccess(0));
    }

    [Fact]
    public void ConditionalCompareExposesItsPredicateAndEncodedFallbackFlags()
    {
        var compare = Decode("62F4CC0B39C3");
        Assert.Equal(Mnemonic.Ccmpf, compare.Mnemonic);
        Assert.Equal(ConditionCode.f, compare.ConditionCode);
        Assert.Equal(RflagsBits.OF | RflagsBits.CF, compare.DefaultFlags);
        Assert.Equal(OpKind.DefaultFlags, compare.Op0Kind);
        Assert.Equal(9UL, compare.GetImmediate(0));
        Assert.Equal(Register.RBX, compare.Op1Register);
        Assert.Equal(Register.RAX, compare.GetOpRegister(2));
        Assert.False(compare.SuppressesFlags);
        Assert.Equal("ccmpf {dfv=of,cf} rbx, rax", new AsmFormatter().FormatText(compare));

        var set = Decode("62F47F1840C0");
        Assert.Equal(Mnemonic.Setzuo, set.Mnemonic);
        Assert.True(set.ZeroExtendsDestination);
        Assert.False(set.HasNewDataDestination);
        Assert.Equal(Register.AL, set.Op0Register);
        Assert.Equal(Register.RAX, Assert.Single(set.GetWrittenRegisters()));
        var setMem = Decode("62FC7B18400408");
        Assert.False(setMem.ZeroExtendsDestination);
        Assert.Equal(OpAccess.Write, setMem.GetOpAccess(0));
        Assert.Equal(1, setMem.MemorySize.Bytes);
    }

    [Fact]
    public void PairOperationsAndAbsoluteBranchesKeepStackAndFlowMetadata()
    {
        var pushp = Decode("D51850");
        Assert.Equal(Register.R16, pushp.Op0Register);
        Assert.True(pushp.HasStackAccelerationHint);
        Assert.Equal("pushp r16", new AsmFormatter().FormatText(pushp));

        var push = Decode("62DC8410FFF0");
        Assert.Equal(Mnemonic.Push2P, push.Mnemonic);
        Assert.Equal(Register.R31, push.Op0Register);
        Assert.Equal(Register.R24, push.Op1Register);
        Assert.Equal(OpAccess.Read, push.GetOpAccess(1));
        Assert.False(push.HasNewDataDestination);
        Assert.Contains(Register.RSP, push.GetWrittenRegisters());

        var branch = Decode("D500A10807060504030201");
        Assert.Equal(Mnemonic.Jmpabs, branch.Mnemonic);
        Assert.Equal(FlowControl.UnconditionalBranch, branch.FlowControl);
        Assert.Equal(0x0102030405060708UL, FlowAnalysis.DirectBranchTarget(branch));
        Assert.Equal(new ConstantOffsets(0, 0, 3, 8, 0, 0), branch.Constants);
    }

    [Fact]
    public void PromotedInstructionsRetainImplicitRegistersAndDocumentedOperandOrder()
    {
        var divide = Decode("62F4FC08F7F1");
        Assert.Equal(Mnemonic.Div, divide.Mnemonic);
        Assert.Equal(Register.RCX, divide.Op0Register);
        Assert.Contains(Register.RAX, divide.GetReadRegisters());
        Assert.Contains(Register.RDX, divide.GetReadRegisters());
        Assert.Contains(Register.RAX, divide.GetWrittenRegisters());
        Assert.Contains(Register.RDX, divide.GetWrittenRegisters());

        // Intel XED assigns the destination to ModR/M r/m and the MSR address to ModR/M reg.
        var readMsr = Decode("62547F08F8F9");
        Assert.Equal(Mnemonic.Urdmsr, readMsr.Mnemonic);
        Assert.Equal(Register.R9, readMsr.Op0Register);
        Assert.Equal(Register.R15, readMsr.Op1Register);
        Assert.Equal(OpAccess.Write, readMsr.GetOpAccess(0));
        Assert.Equal(OpAccess.Read, readMsr.GetOpAccess(1));
    }

    [Theory]
    [InlineData("D5")]
    [InlineData("48D500B800000000")]
    [InlineData("D500EB10")]
    [InlineData("66D500A10100000000000000")]
    [InlineData("D508A10100000000000000")]
    [InlineData("6662F47C0830D9")]
    [InlineData("62F4780830D9")]
    [InlineData("62F47C0C10D9")]
    [InlineData("62F444188FC7")]
    public void RejectsTruncatedOrReservedApxEncodings(string bytes)
    {
        var decoder = Decoder.Create(64, new ByteArrayCodeReader(Convert.FromHexString(bytes)));
        decoder.Decode(out var instruction);
        Assert.True(instruction.IsInvalid);
    }

    private static Instruction Decode(string bytes, int bitness = 64)
    {
        var data = Convert.FromHexString(bytes);
        var decoder = Decoder.Create(bitness, new ByteArrayCodeReader(data));
        decoder.IP = 0x140001000;
        decoder.Decode(out var instruction);
        Assert.False(instruction.IsInvalid);
        Assert.Equal(data.Length, instruction.Length);
        return instruction;
    }
}
