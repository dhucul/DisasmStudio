using DisasmStudio.Core.Analysis;
using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Formats;
using DisasmStudio.Core.IL;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class ArmLifterTests
{
    [Theory]
    [InlineData(Architecture.Arm64, "A00080D2000C0091C0035FD6", 0x1004UL, "x0")]
    [InlineData(Architecture.Arm, "0500A0E3030080E21EFF2FE1", 0x1004UL, "r0")]
    [InlineData(Architecture.Thumb, "052003307047", 0x1002UL, "r0")]
    public void IntegerListingAndLifterUseTheSameInstructions(Architecture arch, string hex, ulong additionVa, string register)
    {
        WithImage(arch, hex, image =>
        {
            var result = AnalysisEngine.Analyze(image);
            var function = Assert.Single(result.Functions);
            var decompiled = Decompiler.Decompile(function, result);
            var text = decompiled.LowIl.Select(line => string.Concat(line.Tokens.Select(token => token.Text))).ToArray();
            Assert.Contains(text, line => line.Contains(register + " +", StringComparison.Ordinal));
            Assert.Contains(text, line => line.Contains("return", StringComparison.Ordinal));

            var emulation = Decompiler.Emulate(function, result);
            Assert.Equal(EmuStatus.Returned, emulation.Status);
            Assert.Equal(8, emulation.Values[additionVa].Value);
        });
    }

    [Fact]
    public void ThumbItUsesTheOriginalFlagsForBothGuardedInstructions()
    {
        // movs r0,#1; cmp r0,#1; ite eq; moveq r0,#7; movne r0,#8; bx lr
        WithImage(Architecture.Thumb, "012001280CBF072008207047", image =>
        {
            var result = AnalysisEngine.Analyze(image);
            var function = Assert.Single(result.Functions);
            var emulation = Decompiler.Emulate(function, result);
            Assert.Equal(EmuStatus.Returned, emulation.Status);
            Assert.Equal(7, emulation.Values[0x1006].Value);
            Assert.Equal(7, emulation.Values[0x1008].Value);
        });
    }

    [Fact]
    public void Aarch64LoadsStoresAndFloatingPointInstructionsRetainTheirWidths()
    {
        // stp x29, x30, [sp, #-16]!; ldp x29, x30, [sp], #16; fadd s0,s1,s2; ret
        WithImage(Architecture.Arm64, "FD7BBFA9FD7BC1A82028221EC0035FD6", image =>
        {
            using var disassembler = new ArmDisassembler(image, Architecture.Arm64, null);
            string At(ulong va) => string.Concat(disassembler.Format(va).Select(token => token.Text));
            Assert.Equal("stp x29, x30, [sp, #-0x10]!", At(0x1000));
            Assert.Equal("ldp x29, x30, [sp], #0x10", At(0x1004));
            Assert.Equal("fadd s0, s1, s2", At(0x1008));
            Assert.Equal("ret", At(0x100C));
            var result = AnalysisEngine.Analyze(image);
            var decompiled = Decompiler.Decompile(Assert.Single(result.Functions), result);
            Assert.Contains(decompiled.LowIl, line => line.Va == 0x1008 && string.Concat(line.Tokens.Select(t => t.Text)).Contains("fadd s0, s1, s2", StringComparison.Ordinal));
            Assert.Contains(decompiled.LowIl, line => line.Va == 0x100C && string.Concat(line.Tokens.Select(t => t.Text)).Contains("return", StringComparison.Ordinal));
        });
    }

    [Fact]
    public void IncompleteThumbInstructionsDoNotDecodeAsSixteenBitInstructions()
    {
        WithImage(Architecture.Thumb, "00F0", image =>
        {
            using var disassembler = new ArmDisassembler(image, Architecture.Thumb, null);
            Assert.False(disassembler.TryDecode(0x1000, out _));
            Assert.Empty(disassembler.Format(0x1000));
        });
    }

    private static void WithImage(Architecture architecture, string hex, Action<RawImage> action)
    {
        string path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, Convert.FromHexString(hex));
            using var image = RawImage.Load(path, 0x1000, architecture == Architecture.Arm64 ? 64 : 32, 0x1000, architecture, null);
            action(image);
        }
        finally { File.Delete(path); }
    }
}
