using DisasmStudio.Core.Analysis;
using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Formats;
using DisasmStudio.Core.IL;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class ApxLifterTests
{
    [Theory]
    [InlineData("62F47D1C83C27B", true)]
    [InlineData("62F47D1883C27B", false)]
    public void NewDestinationZeroExtendsAndNoFlagsPreservesTheBranch(string add, bool taken)
    {
        // mov rax,-1; mov edx,5; cmp edx,edx; add ax,dx,123; je other; ret; other: ret
        WithFunction("48C7C0FFFFFFFFBA0500000039D2" + add + "7401C3C3", (function, analysis) =>
        {
            var result = Decompiler.Emulate(function, analysis);
            Assert.Equal(EmuStatus.Returned, result.Status);
            Assert.Equal(new BranchFold(0x1015, taken), Assert.Single(result.Branches));
            var value = result.Values[0x100E];
            Assert.Equal("rax", value.Reg);
            Assert.Equal(128, value.Value);
            Assert.Equal(8, value.Width);
        });
    }

    [Fact]
    public void ConditionalCompareDefaultOverflowFeedsSetAndZeroUpper()
    {
        // mov rax,-1; ccmpf {dfv=of,cf} rbx,rax; setzuo al; ret
        WithFunction("48C7C0FFFFFFFF62F4CC0B39C362F47F1840C0C3", (function, analysis) =>
        {
            var result = Decompiler.Emulate(function, analysis);
            Assert.Equal(EmuStatus.Returned, result.Status);
            Assert.Equal(new ResolvedValue(0x100D, "rax", 1, 8), result.Values[0x100D]);
        });
    }

    [Theory]
    [InlineData("62D47D184254807B", "r8", true)]  // cmovb ax,dx,word ptr [r8+4*rax+123]
    [InlineData("628C5114428CAC23010000D5188BC5", "r28", false)] // cfcmovb r21w,r17w,[r28+4*r29+291]; mov rax,r21
    public void FaultingAndFaultSuppressingConditionalMovesLiftMemoryDifferently(string move, string addressRegister, bool eager)
    {
        WithFunction(move + "C3", (function, analysis) =>
        {
            var output = Decompiler.Decompile(function, analysis);
            foreach (ILLevel level in Enum.GetValues<ILLevel>())
            {
                var lines = output.Lines(level).Select(Line).ToArray();
                Assert.Contains(lines, line => line.Contains('?') && line.Contains("cc_b", StringComparison.Ordinal));
                Assert.Equal(eager, lines.Any(line => !line.Contains('?') && line.Contains(addressRegister, StringComparison.Ordinal)));
            }
        });
    }

    [Theory]
    [InlineData("F8", false)] // clc
    [InlineData("F9", true)]  // stc
    public void FaultSuppressingStoreWritesOnlyWhenTheConditionIsTrue(string carry, bool taken)
    {
        // mov r28d,0xeff; mov r29d,0; mov r19d,0x5a; cfcmovb [r28+r29*4+291],r19
        WithFunction("D511BCFF0E0000D511BD00000000D510BB5A000000" + carry +
            "628CF80C429CAC23010000C3" + "0000000000000000", (function, analysis) =>
        {
            var result = Decompiler.Emulate(function, analysis);
            Assert.Equal(EmuStatus.Returned, result.Status);
            if (taken) Assert.Equal((byte)0x5A, result.MemoryWrites[0x1022]);
            else Assert.Empty(result.MemoryWrites);
        });
    }

    [Fact]
    public void StackPairTransfersTheLastPushedValueFirst()
    {
        // mov r31d,0xaa; mov r24d,0xbb; push2p r31,r24; pop2 r31,r24; mov rax,r31; add rax,0; ret
        WithFunction("D511BFAA000000D511B8BB00000062DC8410FFF062DC04108FC0D5198BC74883C000C3", (function, analysis) =>
        {
            var output = Decompiler.Decompile(function, analysis);
            foreach (ILLevel level in Enum.GetValues<ILLevel>())
            {
                Assert.Equal(3, output.Lines(level).Count(line => line.Va == 0x100E));
                Assert.Equal(3, output.Lines(level).Count(line => line.Va == 0x1014));
            }

            var result = Decompiler.Emulate(function, analysis);
            Assert.Equal(EmuStatus.Returned, result.Status);
            Assert.Equal(new ResolvedValue(0x1014, "r24", 0xAA, 8), result.Values[0x1014]);
            Assert.Equal(0xBB, result.Values[0x101E].Value);
        });
    }

    [Fact]
    public void PseudocodeAndLowIlExposePopulationCountAndWideDivision()
    {
        WithFunction("62F47C0888C1C3", (function, analysis) =>
        {
            var output = Decompiler.Decompile(function, analysis);
            foreach (ILLevel level in Enum.GetValues<ILLevel>())
                Assert.Contains(output.Lines(level), line => Line(line).Contains("__x86_popcount32", StringComparison.Ordinal));
        });

        WithFunction("62F47C08F7F101D0C3", (function, analysis) =>
        {
            var output = Decompiler.Decompile(function, analysis);
            Assert.Contains(output.LowIl, line => Line(line).Contains("__x86_unsignedwidequotient32", StringComparison.Ordinal));
            Assert.Contains(output.PseudoC, line => Line(line).Contains("__x86_unsignedwideremainder32", StringComparison.Ordinal));
        });

        // edx:eax = 1:0; ecx = 2; div ecx; add eax,edx; ret
        WithFunction("BA01000000B800000000B90200000062F47C08F7F101D0C3", (function, analysis) =>
        {
            var result = Decompiler.Emulate(function, analysis);
            Assert.Equal(EmuStatus.Returned, result.Status);
            Assert.Equal(0x80000000L, result.Values[0x1015].Value);
        });
    }

    [Fact]
    public void Rex2PopulationCountUsesTheExtendedRegisters()
    {
        // mov r16d,15; popcnt r17d,r16d; mov eax,r17d; add eax,0; ret
        WithFunction("D510B80F000000F3D5D0B8C8D5108BC183C000C3", (function, analysis) =>
        {
            var output = Decompiler.Decompile(function, analysis);
            var lifted = output.LowIl.Where(line => line.Va == 0x1007).Select(Line).ToArray();
            Assert.Contains(lifted, line => line.Contains("= r16d", StringComparison.Ordinal));
            Assert.Contains(lifted, line => line.Contains("__x86_popcount32(", StringComparison.Ordinal));
            Assert.Contains(lifted, line => line.StartsWith("r17d = ", StringComparison.Ordinal));
            var result = Decompiler.Emulate(function, analysis);
            Assert.Equal(EmuStatus.Returned, result.Status);
            Assert.Equal(4, result.Values[0x1010].Value);
        });
    }

    [Theory]
    [InlineData("62F46418C0D301", 1, true)]   // rcl bl,bl,1
    [InlineData("62F46418C0E320", 0x80, true)] // shl bl,bl,32 (masked to zero)
    public void ShiftsPreserveOrProduceCarryAndZeroExtendTheNewDestination(string shift, long expected, bool carry)
    {
        // mov rbx,-128; stc; shift; mov rax,rbx; add rax,0 after testing carry
        WithFunction("48C7C380FFFFFFF9" + shift + "7201C3488BC34883C000C3", (function, analysis) =>
        {
            var result = Decompiler.Emulate(function, analysis);
            Assert.Equal(EmuStatus.Returned, result.Status);
            Assert.Equal(new BranchFold(0x100F, carry), Assert.Single(result.Branches));
            Assert.Equal(expected, result.Values[0x1015].Value);
        });
    }

    [Theory]
    [InlineData("0A", true)]
    [InlineData("0B", false)]
    public void AtomicCompareAddUsesTheOriginalMemoryValueAndCompareFlags(string expectedValue, bool equal)
    {
        // cmpzxadd dword ptr [rax+4*rbx+123],edx,ecx; je taken; ret; taken: ret; dd 10
        WithFunction("B8A50F0000BB00000000BA" + expectedValue + "000000B90300000062F27508E454987B7401C3C30A000000",
            (function, analysis) =>
        {
            var output = Decompiler.Decompile(function, analysis);
            foreach (ILLevel level in Enum.GetValues<ILLevel>())
                Assert.Single(output.Lines(level), line => Line(line).Contains("__x86_atomic_cmpe_add32", StringComparison.Ordinal));

            var result = Decompiler.Emulate(function, analysis);
            Assert.Equal(EmuStatus.Returned, result.Status);
            Assert.Equal(new BranchFold(0x101C, equal), Assert.Single(result.Branches));
            Assert.Equal(equal ? (byte)13 : (byte)10, result.MemoryWrites[0x1020]);
            Assert.Equal(4, result.MemoryWrites.Count);
        });
    }

    [Theory]
    [InlineData(0xE0, true)]  [InlineData(0xE1, false)] // overflow
    [InlineData(0xE2, false)] [InlineData(0xE3, true)]  // unsigned below
    [InlineData(0xE4, false)] [InlineData(0xE5, true)]  // equal
    [InlineData(0xE6, false)] [InlineData(0xE7, true)]  // unsigned below or equal
    [InlineData(0xE8, false)] [InlineData(0xE9, true)]  // sign
    [InlineData(0xEA, true)]  [InlineData(0xEB, false)] // even parity
    [InlineData(0xEC, true)]  [InlineData(0xED, false)] // signed less
    [InlineData(0xEE, true)]  [InlineData(0xEF, false)] // signed less or equal
    public void AtomicCompareAddStoresOneDwordForEveryCondition(int opcode, bool added)
    {
        // 0x80000000 - 1 produces signed overflow, no borrow, and even low-byte parity.
        // The memory dword follows RET, one byte beyond the RIP-relative instruction.
        WithFunction($"BA01000000B90100000062F27508{opcode:X2}1501000000C300000080", (function, analysis) =>
        {
            var result = Decompiler.Emulate(function, analysis);
            Assert.Equal(EmuStatus.Returned, result.Status);
            Assert.Equal(new ulong[] { 0x1015, 0x1016, 0x1017, 0x1018 }, result.MemoryWrites.Keys);
            Assert.Equal(new byte[] { (byte)(added ? 1 : 0), 0, 0, 0x80 }, result.MemoryWrites.Values);
        });
    }

    private static string Line(DecompLine line) => string.Concat(line.Tokens.Select(token => token.Text));

    internal static void WithFunction(string hex, Action<Function, AnalysisResult> action) =>
        WithFunction(Convert.FromHexString(hex), action);

    internal static void WithFunction(byte[] bytes, Action<Function, AnalysisResult> action)
    {
        string path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, bytes);
            using var image = RawImage.Load(path, 0x1000, 64, 0x1000, Architecture.X64, null);
            var analysis = AnalysisEngine.Analyze(image);
            action(Assert.Single(analysis.Functions, function => function.Va == 0x1000), analysis);
        }
        finally { File.Delete(path); }
    }
}
