using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Disasm.X86;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class X86OpcodeCoverageTests
{
    [Theory]
    [InlineData(32)]
    [InlineData(64)]
    public void ThreeDNowSelectorFollowsModRmAndAddressing(int bits)
    {
        var decoder = Decoder.Create(bits, new ByteArrayCodeReader(Convert.FromHexString("0F0F448B209E90")));
        decoder.Decode(out var add);
        decoder.Decode(out var next);

        Assert.Equal(Mnemonic.Pfadd, add.Mnemonic);
        Assert.Equal(6, add.Length);
        Assert.Equal(Register.MM0, add.Op0Register);
        Assert.Equal(OpKind.Memory, add.Op1Kind);
        Assert.Equal(bits == 32 ? Register.EBX : Register.RBX, add.MemoryBase);
        Assert.Equal(bits == 32 ? Register.ECX : Register.RCX, add.MemoryIndex);
        Assert.Equal(4, add.MemoryIndexScale);
        Assert.Equal(0x20UL, add.MemoryDisplacement64);
        Assert.Equal(8, add.MemorySize.Bytes);
        Assert.Equal(new ConstantOffsets(4, 1, 0, 0, 0, 0), add.Constants);
        Assert.Equal(Mnemonic.Nop, next.Mnemonic);

        var register = Decode(bits, "0F0FC19E");
        Assert.Equal(Mnemonic.Pfadd, register.Mnemonic);
        Assert.Equal(Register.MM1, register.Op1Register);
        Assert.True(Decode(bits, "0F0FC1").IsInvalid);
        Assert.True(Decode(bits, "0F0FC100").IsInvalid);
    }

    [Fact]
    public void LegacySelectorBytesKeepTheirOwnOperandRules()
    {
        var control = Decode(32, "0F2000");
        Assert.Equal(Mnemonic.Mov, control.Mnemonic);
        Assert.Equal(Register.EAX, control.Op0Register);
        Assert.Equal(Register.CR0, control.Op1Register);
        Assert.Equal(3, control.Length);

        var control64 = Decode(64, "480F2210");
        Assert.Equal(Register.CR2, control64.Op0Register);
        Assert.Equal(Register.RAX, control64.Op1Register);

        Assert.True(Decode(32, "8EC8").IsInvalid);
        Assert.Equal(Register.CS, Decode(32, "8CC8").Op1Register);
        Assert.Equal(Mnemonic.Xabort, Decode(32, "C6F801").Mnemonic);
        Assert.True(Decode(32, "C6FF26").IsInvalid);
        Assert.Equal(0, Decode(32, "0F01CB").OpCount);
        Assert.Equal(Mnemonic.Stac, Decode(32, "0F01CB").Mnemonic);
        Assert.Equal(Mnemonic.Seamret, Decode(64, "660F01CD").Mnemonic);
        Assert.Equal(Mnemonic.Lmsw, Decode(64, "0F013424").Mnemonic);
    }

    [Fact]
    public void EvexUsesTheFormSpecificCompressedDisplacement()
    {
        var compress = Decode(64, "62F27D0863627E");
        Assert.Equal(Mnemonic.Vpcompressb, compress.Mnemonic);
        Assert.Equal(0x7EUL, compress.MemoryDisplacement64);
        Assert.Equal(16, compress.MemorySize.Bytes);
        Assert.Equal(Register.XMM4, compress.Op1Register);

        var duplicate = Decode(32, "62F17E4812567E");
        Assert.Equal(Mnemonic.Vmovsldup, duplicate.Mnemonic);
        Assert.Equal(Register.ZMM2, duplicate.Op0Register);
        Assert.Equal(Register.ESI, duplicate.MemoryBase);
        Assert.Equal(0x1F80UL, duplicate.MemoryDisplacement64);
        Assert.Equal(64, duplicate.MemorySize.Bytes);

        var gather = Decode(32, "62F2FD4A9044897E");
        Assert.Equal(Mnemonic.Vpgatherdq, gather.Mnemonic);
        Assert.Equal(Register.YMM1, gather.MemoryIndex);
        Assert.Equal(4, gather.MemoryIndexScale);
        Assert.Equal(8, gather.MemorySize.Bytes);
        Assert.Equal(0x3F0UL, gather.MemoryDisplacement64);
    }

    [Fact]
    public void ModeControlsVexWAndRipRelativePrefetchHints()
    {
        Assert.Equal(Mnemonic.Vpextrd, Decode(32, "C4E3F916E0F8").Mnemonic);
        Assert.Equal(Mnemonic.Vpextrq, Decode(64, "C4E3F916E0F8").Mnemonic);
        Assert.Equal(Mnemonic.Kmovd, Decode(32, "C4E1FB92FB").Mnemonic);
        Assert.Equal(Mnemonic.Kmovq, Decode(64, "C4E1FB92FB").Mnemonic);
        Assert.Equal(Mnemonic.Reservednop, Decode(32, "0F183D00000000").Mnemonic);
        Assert.Equal(Mnemonic.Prefetchit0, Decode(64, "0F183D00000000").Mnemonic);
        Assert.Equal(Mnemonic.Reservednop, Decode(64, "0F1838").Mnemonic);

        var via = Decode(32, "F30FA6C8");
        Assert.Equal(Mnemonic.Xsha1, via.Mnemonic);
        Assert.True(via.HasRepPrefix);
    }

    [Theory]
    [InlineData(32)]
    [InlineData(64)]
    public void RecentVectorOpcodesExposeDecodedRegisters(int bits)
    {
        var convert = Decode(bits, "62F57E0839F8");
        Assert.Equal(Mnemonic.Vcvtps2Bf8, convert.Mnemonic);
        Assert.Equal(Register.XMM7, convert.Op0Register);
        Assert.Equal(Register.XMM0, convert.Op1Register);

        var add = Decode(bits, "62F57D0858C1");
        Assert.Equal(Mnemonic.Vaddbf16, add.Mnemonic);
        Assert.Equal(Register.XMM0, add.Op0Register);
        Assert.Equal(Register.XMM0, add.Op1Register);
        Assert.Equal(Register.XMM1, add.GetOpRegister(2));

        var intersect = Decode(bits, "62F25F0868D5");
        Assert.Equal(Mnemonic.Vp2Intersectd, intersect.Mnemonic);
        Assert.Contains(Register.K2, intersect.GetWrittenRegisters());
        Assert.Contains(Register.K3, intersect.GetWrittenRegisters());
    }

    [Fact]
    public void SystemAndBoundsOpcodesReachTheNormalDecoder()
    {
        var mpx = Decode(32, "660F1AC1");
        Assert.Equal(Mnemonic.Bndmov, mpx.Mnemonic);
        Assert.Equal(Register.BND0, mpx.Op0Register);
        Assert.Equal(Register.BND1, mpx.Op1Register);

        var erets = Decode(64, "F20F01CA");
        Assert.Equal(Mnemonic.Erets, erets.Mnemonic);
        Assert.Equal(FlowControl.Return, erets.FlowControl);

        var movrs = Decode(64, "62F47C088B0C24");
        Assert.Equal(Mnemonic.Movrs, movrs.Mnemonic);
        Assert.Equal(Register.ECX, movrs.Op0Register);
        Assert.Equal(Register.RSP, movrs.MemoryBase);
        Assert.Equal(4, movrs.MemorySize.Bytes);
    }

    [Theory]
    [InlineData("F20F01FD", Mnemonic.Rmpread, new[] { Register.EAX })]
    [InlineData("F20F01FC", Mnemonic.Rmpopt, new Register[0])]
    [InlineData("F30F01FC", Mnemonic.Rmpchkd, new[] { Register.RAX, Register.RCX })]
    public void AmdRmpOpcodesKeepImplicitRegisterMetadata(string hex, Mnemonic mnemonic, Register[] writes)
    {
        var instruction = Decode(64, hex);
        Assert.Equal(mnemonic, instruction.Mnemonic);
        Assert.Equal(4, instruction.Length);
        Assert.Equal(new[] { Register.RAX, Register.RCX }, instruction.GetReadRegisters());
        Assert.Equal(writes, instruction.GetWrittenRegisters());
        Assert.NotEqual(mnemonic, Decode(32, hex).Mnemonic);
    }

    private static Instruction Decode(int bits, string bytes)
    {
        var decoder = Decoder.Create(bits, new ByteArrayCodeReader(Convert.FromHexString(bytes)));
        decoder.Decode(out var instruction);
        return instruction;
    }
}
