using DisasmStudio.Core.Analysis;
using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Disasm.X86;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class X86DecoderTests
{
    [Fact]
    public void RipRelativeMemoryTracksAddressSizeAndRelocatableBytes()
    {
        var instruction = Decode(64, "488B0529000000", 0x1000);
        Assert.Equal(Register.RAX, instruction.Op0Register);
        Assert.Equal(Register.RIP, instruction.MemoryBase);
        Assert.Equal(0x1030UL, instruction.IPRelativeMemoryAddress);
        Assert.Equal(8, instruction.MemorySize.Bytes);
        Assert.Equal(new ConstantOffsets(3, 4, 0, 0, 0, 0), instruction.Constants);
        var formatter = new AsmFormatter(new Dictionary<ulong, string> { [0x1030] = "global_slot" });
        Assert.Equal("mov rax, [global_slot]", formatter.FormatText(instruction));
        Assert.Contains(new AsmToken("global_slot", AsmTokenKind.Symbol), formatter.Format(instruction));

        var address32 = Decode(64, "678B05FAFFFFFF", 0x1_0000_0000);
        Assert.Equal(Register.EIP, address32.MemoryBase);
        Assert.Equal(1UL, address32.IPRelativeMemoryAddress);
    }

    [Fact]
    public void MemoryWritesRetainBaseIndexScaleAndImmediateOffsets()
    {
        var store = Decode(64, "4BC744ACF8FFFFFFFF");
        Assert.Equal(Register.R12, store.MemoryBase);
        Assert.Equal(Register.R13, store.MemoryIndex);
        Assert.Equal(4, store.MemoryIndexScale);
        Assert.Equal(unchecked(0UL - 8), store.MemoryDisplacement64);
        Assert.Equal(OpAccess.Write, store.GetOpAccess(0));
        Assert.Equal(OpKind.Immediate32to64, store.Op1Kind);
        Assert.Equal(ulong.MaxValue, store.GetImmediate(1));
        Assert.Equal(new ConstantOffsets(4, 1, 5, 4, 0, 0), store.Constants);
        Assert.Equal("mov qword ptr [r12+r13*4-8], -1", new AsmFormatter().FormatText(store));

        var pop = Decode(32, "8F4504");
        Assert.Equal(OpAccess.Write, pop.GetOpAccess(0));
        var push = Decode(32, "FF7504");
        Assert.Equal(OpAccess.Read, push.GetOpAccess(0));
        var indexed16 = Decode(16, "8A42FE");
        Assert.Equal(Register.BP, indexed16.MemoryBase);
        Assert.Equal(Register.SI, indexed16.MemoryIndex);
        Assert.Equal(Register.SS, indexed16.MemorySegment);
        Assert.Equal(0xFFFEUL, indexed16.MemoryDisplacement64);
    }

    [Theory]
    [InlineData(16, "mov eax, 0x1234\njne 0xfffe\nret", "66B83412000075F6C3", OpKind.NearBranch16, 0xFFFEUL)]
    [InlineData(32, "mov eax, 0x1234\njne 0xffe\nret", "B83412000075F7C3", OpKind.NearBranch32, 0xFFEuL)]
    [InlineData(64, "mov r8d, 0x1234\njne 0xffe\nret", "41B83412000075F6C3", OpKind.NearBranch64, 0xFFEuL)]
    public void PatchAssemblerRoundTripsThroughStreamingDecoder(int bits, string source, string hex,
        OpKind branchKind, ulong branchTarget)
    {
        ulong address = bits == 16 ? 0x1_0000UL : 0x1000UL;
        var patch = Patcher.Assemble(bits, address, source);
        Assert.True(patch.Ok, patch.Error);
        Assert.Equal(hex, Convert.ToHexString(patch.Bytes!));
        var decoder = Decoder.Create(bits, new ByteArrayCodeReader(patch.Bytes!));
        decoder.IP = address;
        decoder.Decode(out var mov);
        decoder.Decode(out var jne);
        decoder.Decode(out var ret);
        Assert.Equal(Mnemonic.Mov, mov.Mnemonic);
        Assert.Equal(0x1234UL, mov.GetImmediate(1));
        Assert.Equal(branchKind, jne.Op0Kind);
        Assert.Equal(ConditionCode.ne, jne.ConditionCode);
        Assert.Equal(branchTarget, FlowAnalysis.DirectBranchTarget(jne));
        Assert.Equal(FlowControl.Return, ret.FlowControl);
        Assert.Equal(address + (ulong)patch.Bytes!.Length, decoder.IP);
    }

    [Fact]
    public void VectorPrefixesKeepExtendedRegistersAndCompressedDisplacement()
    {
        var vex = Decode(64, "C5EC58CB");
        Assert.Equal(Register.YMM1, vex.GetOpRegister(0));
        Assert.Equal(Register.YMM2, vex.GetOpRegister(1));
        Assert.Equal(Register.YMM3, vex.GetOpRegister(2));
        var evex = Decode(64, "62417C4858D4");
        Assert.Equal(Register.ZMM26, evex.GetOpRegister(0));
        Assert.Equal(Register.ZMM12, evex.GetOpRegister(2));
        var broadcast = Decode(64, "62F16CDB584804");
        Assert.Equal(16, broadcast.BroadcastCount);
        Assert.Equal(4, broadcast.MemorySize.Bytes);
        Assert.Equal(16UL, broadcast.MemoryDisplacement64);
        Assert.Equal(Register.K3, broadcast.Mask);
        Assert.True(broadcast.Zeroing);
    }

    [Fact]
    public void MandatoryVectorPrefixesAndX87WaitKeepInstructionBoundaries()
    {
        Assert.Equal(Mnemonic.Vmovups, Decode(64, "C5F81000").Mnemonic);
        Assert.Equal(Mnemonic.Vmovupd, Decode(64, "C5F91000").Mnemonic);
        var wait = Decode(32, "369BD930");
        Assert.Equal(Mnemonic.Wait, wait.Mnemonic);
        Assert.Equal(2, wait.Length);
        Assert.Equal(Mnemonic.Fsqrt, Decode(32, "D9FA").Mnemonic);
        var high = Decode(32, "0F16F2");
        Assert.Equal(Mnemonic.Movlhps, high.Mnemonic);
        Assert.Equal(Register.XMM6, high.Op0Register);
        Assert.Equal(Register.XMM2, high.Op1Register);
        Assert.Equal(Register.ST2, Decode(32, "DED2").Op1Register);
        var selector = Decode(32, "0F00A5656F0088");
        Assert.Equal(Mnemonic.Verr, selector.Mnemonic);
        Assert.Equal(7, selector.Length);
        Assert.Equal(2, selector.MemorySize.Bytes);
    }

    [Theory]
    [InlineData("C400", Mnemonic.Les)]
    [InlineData("C500", Mnemonic.Lds)]
    [InlineData("6200", Mnemonic.Bound)]
    public void LegacyMemoryFormsDoNotConsumeAVectorHeader(string hex, Mnemonic mnemonic)
    {
        var decoder = Decoder.Create(32, new ByteArrayCodeReader(Convert.FromHexString(hex + "90")));
        decoder.Decode(out var legacy);
        decoder.Decode(out var following);

        Assert.Equal(mnemonic, legacy.Mnemonic);
        Assert.Equal(2, legacy.Length);
        Assert.Equal(Register.EAX, legacy.MemoryBase);
        Assert.Equal(Mnemonic.Nop, following.Mnemonic);
        Assert.Equal(2UL, following.IP);
        Assert.True(Decode(64, hex).IsInvalid);
    }

    [Theory]
    [InlineData(16, "D7", Register.BX, Register.DS, "xlat [bx]")]
    [InlineData(32, "6764D7", Register.BX, Register.FS, "xlat fs:[bx]")]
    [InlineData(64, "4DD7", Register.RBX, Register.DS, "xlat [rbx]")]
    [InlineData(64, "6467D7", Register.EBX, Register.FS, "xlat fs:[ebx]")]
    public void XlatReportsImplicitTableAddressAndAlWrite(int bits, string hex, Register bas, Register segment, string text)
    {
        var instruction = Decode(bits, hex);
        Assert.Equal(1, instruction.OpCount);
        Assert.Equal(OpKind.Memory, instruction.Op0Kind);
        Assert.Equal(OpAccess.Read, instruction.GetOpAccess(0));
        Assert.Equal(bas, instruction.MemoryBase);
        Assert.Equal(Register.AL, instruction.MemoryIndex);
        Assert.Equal(segment, instruction.MemorySegment);
        Assert.Equal(1, instruction.MemorySize.Bytes);
        Assert.Equal(new[] { bas, Register.AL }, instruction.GetReadRegisters());
        Assert.Equal(Register.AL, Assert.Single(instruction.GetWrittenRegisters()));
        Assert.Equal(text, new AsmFormatter().FormatText(instruction));
    }

    [Fact]
    public void LegacyOperandOrderAndConditionalAccessFollowTheirEncodings()
    {
        var xchg = Decode(32, "6486C4");
        Assert.Equal(Register.AH, xchg.Op0Register);
        Assert.Equal(Register.AL, xchg.Op1Register);
        Assert.Equal(OpAccess.ReadWrite, xchg.GetOpAccess(0));
        Assert.Equal(OpAccess.ReadWrite, xchg.GetOpAccess(1));
        Assert.Equal("xchg ah, al", new AsmFormatter().FormatText(xchg));

        var arpl = Decode(32, "630A");
        Assert.Equal(Register.CX, arpl.Op1Register);
        Assert.Equal(2, arpl.MemorySize.Bytes);
        Assert.Equal(OpAccess.ReadCondWrite, arpl.GetOpAccess(0));
        Assert.Equal("arpl [edx], cx", new AsmFormatter().FormatText(arpl));
        var overrideSize = Decode(32, "6663CE");
        Assert.Equal(Register.SI, overrideSize.Op0Register);
        Assert.Equal(Register.CX, overrideSize.Op1Register);

        var compare8 = Decode(32, "F00FC70E");
        Assert.Equal(OpAccess.ReadCondWrite, compare8.GetOpAccess(0));
        Assert.Equal(8, compare8.MemorySize.Bytes);
        var sha = Decode(64, "450F38CBC2");
        Assert.Equal(2, sha.OpCount);
        Assert.Equal(OpAccess.ReadWrite, sha.GetOpAccess(0));
        Assert.Contains(Register.XMM0, sha.GetReadRegisters());
        Assert.Equal("sha256rnds2 xmm8, xmm10", new AsmFormatter().FormatText(sha));
    }

    [Fact]
    public void PrefetchAndReservedNopsRetainAddressesWithoutReportingDataAccess()
    {
        var prefetch = Decode(64, "0F0D0A");
        Assert.Equal(Register.RDX, prefetch.MemoryBase);
        Assert.Equal(1, prefetch.MemorySize.Bytes);
        Assert.Equal(OpAccess.NoMemAccess, prefetch.GetOpAccess(0));
        Assert.Equal(RflagsBits.None, prefetch.RflagsModified);
        Assert.Equal("prefetchw [rdx]", new AsmFormatter().FormatText(prefetch));

        var instruction = Decode(32, "0F1A6721");
        Assert.True(instruction.IsNop);
        Assert.Equal(2, instruction.OpCount);
        Assert.Equal(OpKind.Memory, instruction.Op0Kind);
        Assert.Equal(Register.EDI, instruction.MemoryBase);
        Assert.Equal(Register.ESP, instruction.Op1Register);
        Assert.Equal(OpAccess.None, instruction.GetOpAccess(0));
        Assert.Equal(OpAccess.None, instruction.GetOpAccess(1));
        Assert.Empty(instruction.GetReadRegisters());
        Assert.Equal("nop [edi+0x21], esp", new AsmFormatter().FormatText(instruction));
        Assert.Equal(Mnemonic.Rdsspd, Decode(64, "F30F1ECA").Mnemonic);
        Assert.Equal(Mnemonic.Rdsspq, Decode(64, "F3480F1ECA").Mnemonic);
        Assert.Equal(Mnemonic.Endbr64, Decode(64, "F30F1EFA").Mnemonic);
    }

    [Theory]
    [InlineData("DACC", Register.ST0, Register.ST4, OpAccess.CondWrite, OpAccess.CondRead, "fcmove st, st(4)")]
    [InlineData("D8D2", Register.ST0, Register.ST2, OpAccess.Read, OpAccess.Read, "fcom st, st(2)")]
    [InlineData("DBF0", Register.ST0, Register.ST0, OpAccess.Read, OpAccess.Read, "fcomi st, st(0)")]
    [InlineData("DEC2", Register.ST2, Register.ST0, OpAccess.ReadWrite, OpAccess.Read, "faddp st(2), st")]
    [InlineData("D8C2", Register.ST0, Register.ST2, OpAccess.ReadWrite, OpAccess.Read, "fadd st, st(2)")]
    [InlineData("DDCD", Register.ST0, Register.ST5, OpAccess.ReadWrite, OpAccess.ReadWrite, "fxch st, st(5)")]
    [InlineData("D9C9", Register.ST0, Register.ST1, OpAccess.ReadWrite, OpAccess.ReadWrite, "fxch")]
    public void X87RegisterFormsRetainStackOperands(string hex, Register first, Register second,
        OpAccess firstAccess, OpAccess secondAccess, string text)
    {
        var instruction = Decode(64, hex);
        Assert.Equal(2, instruction.OpCount);
        Assert.Equal(first, instruction.Op0Register);
        Assert.Equal(second, instruction.Op1Register);
        Assert.Equal(firstAccess, instruction.GetOpAccess(0));
        Assert.Equal(secondAccess, instruction.GetOpAccess(1));
        Assert.Equal(text, new AsmFormatter().FormatText(instruction));
    }

    [Fact]
    public void X87MemoryWidthsImplicitWritesAndFlagsArePreserved()
    {
        var add = Decode(64, "D80424");
        Assert.Equal(4, add.MemorySize.Bytes);
        Assert.Equal(Register.RSP, add.MemoryBase);
        Assert.Equal(Register.ST0, Assert.Single(add.GetWrittenRegisters()));
        Assert.Equal(14, Decode(16, "D967FF").MemorySize.Bytes);
        Assert.Equal(28, Decode(16, "66D967FF").MemorySize.Bytes);
        Assert.Equal(94, Decode(32, "66DD7720").MemorySize.Bytes);
        Assert.Equal(108, Decode(32, "DD7720").MemorySize.Bytes);
        Assert.Equal(RflagsBits.CF | RflagsBits.PF | RflagsBits.AF | RflagsBits.ZF | RflagsBits.SF | RflagsBits.OF,
            Decode(64, "DFE8").RflagsModified);
        Assert.Equal(OpAccess.Write, Decode(64, "D9DB").GetOpAccess(0));
        Assert.Equal(OpAccess.None, Decode(64, "DFC1").GetOpAccess(0));
    }

    [Fact]
    public void RejectsTruncatedInstructionsAndHonorsTheFifteenByteLimit()
    {
        Assert.True(Decode(64, "488B04").IsInvalid);
        Assert.True(Decode(64, "488B05290000").IsInvalid);
        Assert.True(Decode(64, "C5EC58").IsInvalid);
        var max = Decode(64, string.Concat(Enumerable.Repeat("66", 14)) + "90");
        Assert.False(max.IsInvalid);
        Assert.Equal(15, max.Length);
        var overlong = Decode(64, string.Concat(Enumerable.Repeat("66", 15)) + "90");
        Assert.True(overlong.IsInvalid);
        Assert.Equal(15, overlong.Length);
    }

    [Theory]
    [InlineData(16, "C7F8F8FF", 0x12000UL, 0x11FFCUL, OpKind.NearBranch32)]
    [InlineData(32, "66C7F8F8FF", 0x12000UL, 0x11FFDUL, OpKind.NearBranch32)]
    [InlineData(32, "C7F802000000", 0xFFFFFFFCUL, 4UL, OpKind.NearBranch32)]
    [InlineData(64, "66C7F8F8FF", 0x100012000UL, 0x100011FFDUL, OpKind.NearBranch64)]
    public void XbeginFallbackUsesFullInstructionPointer(int bits, string hex, ulong ip, ulong target, OpKind kind)
    {
        var instruction = Decode(bits, hex, ip);
        Assert.Equal(Mnemonic.Xbegin, instruction.Mnemonic);
        Assert.Equal(hex.Length / 2, instruction.Length);
        Assert.Equal(FlowControl.ConditionalBranch, instruction.FlowControl);
        Assert.Equal(target, FlowAnalysis.DirectBranchTarget(instruction));
        Assert.Equal(kind, instruction.Op0Kind);
    }

    [Theory]
    [InlineData(16, "E0FE", Register.CX, true)]
    [InlineData(16, "67E3FD", Register.ECX, false)]
    [InlineData(32, "E1FE", Register.ECX, true)]
    [InlineData(32, "67E2FD", Register.CX, true)]
    [InlineData(32, "67E3FD", Register.CX, false)]
    [InlineData(64, "E2FE", Register.RCX, true)]
    [InlineData(64, "67E2FD", Register.ECX, true)]
    [InlineData(64, "E3FE", Register.RCX, false)]
    public void CounterBranchesReportImplicitAccess(int bits, string hex, Register counter, bool decrement)
    {
        var instruction = Decode(bits, hex);
        Assert.Equal(0x1000UL, FlowAnalysis.DirectBranchTarget(instruction));
        Assert.Equal(counter, Assert.Single(instruction.GetReadRegisters()));
        if (decrement) Assert.Equal(counter, Assert.Single(instruction.GetWrittenRegisters()));
        else Assert.Empty(instruction.GetWrittenRegisters());
    }

    [Theory]
    [InlineData("8B00", Register.BX, Register.SI)]
    [InlineData("8B01", Register.BX, Register.DI)]
    [InlineData("8B02", Register.BP, Register.SI)]
    [InlineData("8B03", Register.BP, Register.DI)]
    [InlineData("8B04", Register.SI, Register.None)]
    [InlineData("8B05", Register.DI, Register.None)]
    [InlineData("8B063412", Register.None, Register.None)]
    [InlineData("8B07", Register.BX, Register.None)]
    [InlineData("8B4600", Register.BP, Register.None)]
    public void Address16ModRmSelectsBaseIndexAndDefaultSegment(string hex, Register bas, Register index)
    {
        var instruction = Decode(16, hex);
        Assert.Equal(Mnemonic.Mov, instruction.Mnemonic);
        Assert.Equal(bas, instruction.MemoryBase);
        Assert.Equal(index, instruction.MemoryIndex);
        Assert.Equal(bas == Register.BP ? Register.SS : Register.DS, instruction.MemorySegment);
        Assert.Equal(bas == Register.None ? 0x1234UL : 0UL, instruction.MemoryDisplacement64);
        Assert.Equal(hex.Length / 2, instruction.Length);
    }

    [Theory]
    [InlineData("62F17C1858C1", "rn-sae")]
    [InlineData("62F17C3858C1", "rd-sae")]
    [InlineData("62F17C5858C1", "ru-sae")]
    [InlineData("62F17C7858C1", "rz-sae")]
    public void EvexRegisterRoundingUsesZmmOperands(string hex, string rounding)
    {
        var instruction = Decode(64, hex);
        Assert.Equal(Mnemonic.Vaddps, instruction.Mnemonic);
        Assert.Equal(Register.ZMM0, instruction.Op0Register);
        Assert.Equal(Register.ZMM1, instruction.GetOpRegister(2));
        Assert.Contains("{" + rounding + "}", instruction.ToString());
    }

    [Theory]
    [InlineData("62F17C085A4002", Mnemonic.Vcvtps2Pd, 8, 0, OpAccess.Read)]
    [InlineData("62F17C285A4002", Mnemonic.Vcvtps2Pd, 16, 0, OpAccess.Read)]
    [InlineData("62F17C485A4002", Mnemonic.Vcvtps2Pd, 32, 0, OpAccess.Read)]
    [InlineData("62F17C185A4002", Mnemonic.Vcvtps2Pd, 4, 2, OpAccess.Read)]
    [InlineData("62F17C385A4002", Mnemonic.Vcvtps2Pd, 4, 4, OpAccess.Read)]
    [InlineData("62F17C585A4002", Mnemonic.Vcvtps2Pd, 4, 8, OpAccess.Read)]
    [InlineData("62F27E08314002", Mnemonic.Vpmovdb, 4, 0, OpAccess.Write)]
    [InlineData("62F27E28314002", Mnemonic.Vpmovdb, 8, 0, OpAccess.Write)]
    [InlineData("62F27E48314002", Mnemonic.Vpmovdb, 16, 0, OpAccess.Write)]
    public void EvexNarrowMemoryUsesActualAccessSize(string hex, Mnemonic mnemonic, int width, int broadcast, OpAccess access)
    {
        var instruction = Decode(64, hex);
        Assert.Equal(mnemonic, instruction.Mnemonic);
        int memoryOperand = mnemonic == Mnemonic.Vpmovdb ? 0 : 1;
        Assert.Equal(OpKind.Memory, instruction.GetOpKind(memoryOperand));
        Assert.Equal(access, instruction.GetOpAccess(memoryOperand));
        Assert.Equal(width, instruction.MemorySize.Bytes);
        Assert.Equal(broadcast, instruction.BroadcastCount);
        Assert.Equal((ulong)(width * 2), instruction.MemoryDisplacement64);
        Assert.Equal(1, instruction.Constants.DisplacementSize);
    }

    [Theory]
    [InlineData(-1, 1)]
    [InlineData(2, 0)]
    [InlineData(0, -1)]
    [InlineData(1, 1)]
    [InlineData(1, int.MaxValue)]
    public void DecoderReaderRejectsInvalidSlicesAtConstruction(int start, int length)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new ByteArrayCodeReader([0x90], start, length));
    }

    [Fact]
    public void DecoderReaderHandlesNullAndLegalEmptySlices()
    {
        Assert.Throws<ArgumentNullException>(() => new ByteArrayCodeReader(null!));
        Assert.Throws<ArgumentNullException>(() => new ByteArrayCodeReader(null!, 0, 0));
        Assert.Throws<ArgumentNullException>(() => Decoder.Create(64, null!));
        var decoder = Decoder.Create(64, new ByteArrayCodeReader([0x90, 0xC3], 0, 1));
        decoder.Decode(out var nop);
        Assert.Equal(Mnemonic.Nop, nop.Mnemonic);
        decoder.Decode(out var end);
        Assert.True(end.IsInvalid);
        Assert.Equal(0, end.Length);
        decoder = Decoder.Create(64, new ByteArrayCodeReader([0x90], 1, 0));
        decoder.Decode(out end);
        Assert.True(end.IsInvalid);
        Assert.Equal(0UL, decoder.IP);
    }

    [Theory]
    [InlineData(16, "FF18", Mnemonic.Call, FlowControl.IndirectCall, 4)]
    [InlineData(32, "FF28", Mnemonic.Jmp, FlowControl.IndirectBranch, 6)]
    [InlineData(64, "48FF18", Mnemonic.Call, FlowControl.IndirectCall, 10)]
    public void FarMemoryTransfersKeepPointerWidth(int bits, string hex, Mnemonic mnemonic, FlowControl flow, int width)
    {
        var instruction = Decode(bits, hex);
        Assert.Equal(mnemonic, instruction.Mnemonic);
        Assert.Equal(flow, instruction.FlowControl);
        Assert.Equal(OpKind.Memory, instruction.Op0Kind);
        Assert.Equal(width, instruction.MemorySize.Bytes);
        Assert.Null(FlowAnalysis.DirectBranchTarget(instruction));
    }

    private static Instruction Decode(int bits, string hex, ulong ip = 0x1000)
    {
        var decoder = Decoder.Create(bits, new ByteArrayCodeReader(Convert.FromHexString(hex)));
        decoder.IP = ip;
        decoder.Decode(out var instruction);
        return instruction;
    }
}
