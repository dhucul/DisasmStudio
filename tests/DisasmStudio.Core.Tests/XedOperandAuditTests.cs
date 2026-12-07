using DisasmStudio.Core.Analysis;
using DisasmStudio.Core.Disasm.X86;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class XedOperandAuditTests
{
    private static Instruction Decode(string hex, int mode = 64)
    {
        byte[] bytes = Convert.FromHexString(hex);
        Decoder.Create(mode, new ByteArrayCodeReader(bytes)).Decode(out var ins);
        Assert.False(ins.IsInvalid);
        Assert.Equal(bytes.Length, ins.Length);
        return ins;
    }

    [Theory]
    [InlineData("F00FB008", Register.AL)]
    [InlineData("66F00FB108", Register.AX)]
    [InlineData("F00FB108", Register.EAX)]
    [InlineData("F0480FB108", Register.RAX)]
    public void CompareExchangeAccountsForBothOutcomes(string hex, Register accumulator)
    {
        var ins = Decode(hex);
        Assert.Equal(OpAccess.ReadCondWrite, ins.GetOpAccess(0));
        Assert.Contains(accumulator, ins.GetReadRegisters());
        Assert.Contains(accumulator, ins.GetWrittenRegisters());
    }

    [Theory]
    [InlineData("660F433B", Register.DI)]
    [InlineData("0F433B", Register.EDI)]
    [InlineData("480F433B", Register.RDI)]
    public void LegacyConditionalMoveReadsMemoryEvenWhenTheWriteIsSkipped(string hex, Register destination)
    {
        var ins = Decode(hex);
        Assert.Equal(OpAccess.CondWrite, ins.GetOpAccess(0));
        Assert.Equal(OpAccess.Read, ins.GetOpAccess(1));
        Assert.Contains(destination, ins.GetWrittenRegisters());
        Assert.Contains(Register.RBX, ins.GetReadRegisters());
    }

    [Theory]
    [InlineData("664D0F3A61287E", Register.RAX, Register.RDX, Register.RCX)]
    [InlineData("66450F3A61287E", Register.EAX, Register.EDX, Register.ECX)]
    [InlineData("C4E3F961387E", Register.RAX, Register.RDX, Register.RCX)]
    [InlineData("C4E37961387E", Register.EAX, Register.EDX, Register.ECX)]
    [InlineData("C4E3F960387E", Register.RAX, Register.RDX, Register.XMM0)]
    public void PackedStringLengthAndIndexRegistersUseTheWBit(string hex, Register a, Register d, Register result)
    {
        var ins = Decode(hex);
        Assert.Contains(a, ins.GetReadRegisters());
        Assert.Contains(d, ins.GetReadRegisters());
        Assert.Equal(result, Assert.Single(ins.GetWrittenRegisters()));
    }

    [Theory]
    [InlineData("F348A5", 64, Register.RSI, Register.RDI, Register.RCX, 8)]
    [InlineData("67F348A5", 64, Register.ESI, Register.EDI, Register.ECX, 8)]
    [InlineData("F366A5", 32, Register.ESI, Register.EDI, Register.ECX, 2)]
    [InlineData("67F3A5", 32, Register.SI, Register.DI, Register.CX, 4)]
    public void RepeatedMovesSeparateAddressAndDataSize(string hex, int mode, Register si, Register di,
        Register counter, int bytes)
    {
        var ins = Decode(hex, mode);
        Assert.Equal(bytes, ins.MemorySize.Bytes);
        Assert.Equal(OpAccess.CondWrite, ins.GetOpAccess(0));
        Assert.Equal(OpAccess.CondRead, ins.GetOpAccess(1));
        foreach (var reg in new[] { si, di, counter })
        {
            Assert.Contains(reg, ins.GetReadRegisters());
            Assert.Contains(reg, ins.GetWrittenRegisters());
        }
    }

    [Theory]
    [InlineData("A4", Register.RSI, Register.RDI)]
    [InlineData("6C", Register.RDI, Register.None)]
    [InlineData("6E", Register.RSI, Register.None)]
    public void UnprefixedStringInstructionsDoNotChangeTheCount(string hex, Register pointer, Register second)
    {
        var ins = Decode(hex);
        Assert.Contains(pointer, ins.GetWrittenRegisters());
        if (second != Register.None) Assert.Contains(second, ins.GetWrittenRegisters());
        Assert.DoesNotContain(Register.RCX, ins.GetWrittenRegisters());
    }

    [Theory]
    [InlineData("67F30FA6C8", Register.EAX, Register.ECX, Register.ESI, Register.EDI)]
    [InlineData("F30FA6C8", Register.RAX, Register.ECX, Register.RSI, Register.RDI)]
    public void PadLockUsesSeparateOperandAndAddressWidths(string hex, Register a, Register count,
        Register input, Register buffer)
    {
        var ins = Decode(hex);
        Assert.Equal(Mnemonic.Xsha1, ins.Mnemonic);
        foreach (var reg in new[] { a, count, input, buffer }) Assert.Contains(reg, ins.GetReadRegisters());
        foreach (var reg in new[] { a, count, input }) Assert.Contains(reg, ins.GetWrittenRegisters());
        Assert.DoesNotContain(buffer, ins.GetWrittenRegisters());
    }

    [Theory]
    [InlineData("0F1838", Mnemonic.Reservednop, OpAccess.None)]
    [InlineData("0F1830", Mnemonic.Reservednop, OpAccess.None)]
    [InlineData("0F1C00", Mnemonic.Cldemote, OpAccess.NoMemAccess)]
    [InlineData("0F183D00000000", Mnemonic.Prefetchit0, OpAccess.NoMemAccess)]
    public void CacheHintsAndFallbackNopsHaveOneAddressOperand(string hex, Mnemonic mnemonic, OpAccess access)
    {
        var ins = Decode(hex);
        Assert.Equal(mnemonic, ins.Mnemonic);
        Assert.Equal(1, ins.OpCount);
        Assert.Equal(OpKind.Memory, ins.Op0Kind);
        Assert.Equal(access, ins.GetOpAccess(0));
        if (mnemonic == Mnemonic.Cldemote) Assert.Equal(1, ins.MemorySize.Bytes);
    }

    [Theory]
    [InlineData("66E80100", 32, Register.ESP)]
    [InlineData("67FFD0", 64, Register.RSP)]
    [InlineData("CB", 16, Register.SP)]
    [InlineData("F3C3", 64, Register.RSP)]
    [InlineData("6668ED7E", 64, Register.RSP)]
    public void StackRegisterFollowsFlatExecutionMode(string hex, int bits, Register pointer)
    {
        var ins = Decode(hex, bits);
        Assert.Contains(pointer, ins.GetReadRegisters());
        Assert.Contains(pointer, ins.GetWrittenRegisters());
    }

    [Theory]
    [InlineData("{evex} {evex} add r16d, r17d, r18d")]
    [InlineData("{rex2} {nf} add r16d, r17d")]
    [InlineData("{bogus} add r16d, r17d")]
    [InlineData("ccmpe {dfv=of,of} r16d, r17d")]
    [InlineData("ccmpe {dfv=,zf} r16d, r17d")]
    [InlineData("ccmpe {dfv=cf,} r16d, r17d")]
    [InlineData("ccmpe {dfv=cf")]
    [InlineData("ccmpe {dfv=cf},")]
    [InlineData("add r16d, r17d,")]
    [InlineData("mov r16d, zz:[r17]")]
    [InlineData("mov r16d, fs:[gs:r17]")]
    [InlineData("mov r16d, [r17-r18]")]
    [InlineData("mov r16d, [r17+r18*3]")]
    [InlineData("mov r16d, [r17+r18*2+r19*4]")]
    [InlineData("mov r16d, [r17+]")]
    [InlineData("mov r16d, [r17]{z}")]
    [InlineData("mov r16d, [r17]{1to0}")]
    [InlineData("mov r16d, [r17]{k0}")]
    [InlineData("mov r16d, [r17]{k1}{k2}")]
    [InlineData("mov r16d, [r17]{k1}trailing")]
    public void InvalidListingOperandsCannotProducePartialPatchBytes(string source)
    {
        var result = Patcher.Assemble(64, 0, "nop; " + source);
        Assert.False(result.Ok);
        Assert.Null(result.Bytes);
    }

    [Theory]
    [InlineData("66FF2B", 32, true, "jmp far dword ptr [ebx]")]
    [InlineData("FF23", 32, false, "jmp dword ptr [ebx]")]
    [InlineData("FF19", 32, true, "call far fword ptr [ecx]")]
    [InlineData("48FF19", 64, true, "call far tbyte ptr [rcx]")]
    public void NearAndFarIndirectTransfersRemainDistinct(string hex, int mode, bool far, string listing)
    {
        var ins = Decode(hex, mode);
        Assert.Equal(far, ins.IsFarBranch);
        Assert.Equal(listing, ins.ToString());
    }

    [Theory]
    [InlineData("F2F00103", "xacquire lock add [rbx], eax")]
    [InlineData("F3F00103", "xrelease lock add [rbx], eax")]
    [InlineData("F28708", "xacquire xchg [rax], ecx")]
    [InlineData("F38908", "xrelease mov [rax], ecx")]
    [InlineData("3EFFD0", "notrack call rax")]
    [InlineData("3EFFE0", "notrack jmp rax")]
    public void PrefixesIdentifyTheOperationTheyModify(string hex, string listing) =>
        Assert.Equal(listing, Decode(hex).ToString());

    [Theory]
    [InlineData("F38808", true)]
    [InlineData("F38908", true)]
    [InlineData("F3C60001", true)]
    [InlineData("F3C70001000000", true)]
    [InlineData("F38708", true)]
    [InlineData("F389C8", false)]
    [InlineData("F38B08", false)]
    [InlineData("F3A30000000000000000", false)]
    public void ReleaseHintsRequireAnEligibleMemoryWrite(string hex, bool release)
    {
        var ins = Decode(hex);
        Assert.Equal(release, ins.HasXreleasePrefix);
        Assert.Equal(release, ins.ToString().StartsWith("xrelease ", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("3EFF18")]
    [InlineData("3EE800000000")]
    public void FarAndDirectCallsDoNotGetNotrack(string hex) => Assert.False(Decode(hex).HasNotrackPrefix);

    [Theory]
    [InlineData("F30F1EC8", Register.EAX)]
    [InlineData("F3480F1EC8", Register.RAX)]
    public void ShadowStackReadsIncludeTheImplicitPointer(string hex, Register destination)
    {
        var ins = Decode(hex);
        Assert.Contains(Register.SSP, ins.GetReadRegisters());
        Assert.Contains(destination, ins.GetWrittenRegisters());
    }

    [Fact]
    public void SystemReturnReadsItsSavedState()
    {
        var ins = Decode("480F07");
        Assert.Equal(new[] { Register.RCX, Register.R11 }, ins.GetReadRegisters());
    }

    [Fact]
    public void RegisterOnlyArithmeticHasNoMemoryWidth()
    {
        var ins = Decode("01D1");
        Assert.Equal(0, ins.MemorySize.Bytes);
        Assert.Equal(4, Decode("0111").MemorySize.Bytes);
    }

    [Theory]
    [InlineData("r8b")]
    [InlineData("r15b")]
    public void FormattedLowByteRegisterCanBeAssembledAgain(string name)
    {
        var result = Patcher.Assemble(64, 0, $"ccmpe {{dfv=}} {name}, r18b");
        Assert.True(result.Ok, result.Error);
        var formatted = Decode(Convert.ToHexString(result.Bytes!)).ToString();
        Assert.Contains(name, formatted);
        Assert.Equal(result.Bytes, Patcher.Assemble(64, 0, formatted).Bytes);
    }
}

