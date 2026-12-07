using DisasmStudio.Core.IL;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class ApxHardwareLifterTests
{
    [Theory]
    [InlineData("629A78084984AC23010000", "__x86_load_tile_config", "mem512", "r28")]
    [InlineData("629A79084984AC23010000", "__x86_store_tile_config", "mem512", "r28")]
    [InlineData("629A7B084BB4AC23010000", "__x86_load_tile(", "tmm6 =", "r29 * 4")]
    [InlineData("629A79084BB4AC23010000", "__x86_load_tile_t1", "tmm6 =", "r29 * 4")]
    [InlineData("629A7A084BB4AC23010000", "__x86_store_tile", "tmm6", "r29 * 4")]
    [InlineData("628C78086694AC23010000", "__x86_shadow_stack_store32", "mem32", "r18d")]
    [InlineData("628CF808669CAC23010000", "__x86_shadow_stack_store64", "mem64", "r19")]
    [InlineData("628C79086594AC23010000", "__x86_user_shadow_stack_store32", "mem32", "r18d")]
    [InlineData("628CF908659CAC23010000", "__x86_user_shadow_stack_store64", "mem64", "r19")]
    [InlineData("628C7808F994AC23010000", "__x86_direct_store32", "mem32", "r18d")]
    [InlineData("628CF808F99CAC23010000", "__x86_direct_store64", "mem64", "r19")]
    [InlineData("67628C7908F894AC23010000", "__x86_direct_copy_64_bytes", "mem512", "r18d")]
    [InlineData("628C7B08F89CAC23010000", "__x86_enqueue_user_retry", "mem512", "enqueue_retry_")]
    [InlineData("628C7A08F89CAC23010000", "__x86_enqueue_supervisor_retry", "mem512", "enqueue_retry_")]
    [InlineData("62FF7F08F6C37B000000", "__x86_read_msr", "r19 =", "0x7B")]
    [InlineData("62FF7E08F6C37B000000", "__x86_write_msr_nonserializing", "0x7B", "r19")]
    [InlineData("62547F08F8F9", "__x86_read_user_msr", "r9 =", "r15")]
    [InlineData("62FF7E08F8C37B000000", "__x86_write_user_msr", "0x7B", "r19")]
    [InlineData("628C7A08F29CAC23010000", "__x86_invalidate_pcid", "mem128", "r19")]
    [InlineData("628C7A08F09CAC23010000", "__x86_invalidate_ept", "mem128", "vmx_status_")]
    [InlineData("628C7A08F19CAC23010000", "__x86_invalidate_vpid", "mem128", "vmx_status_")]
    [InlineData("62EB7D0817C001", "__x86_extract_dword", "r16d =", "xmm16")]
    [InlineData("62FB794819040801", "__x86_extract_128", "mem128", "zmm0")]
    [InlineData("62FA79485A0408", "__x86_broadcast_128", "mem128", "zmm0 =")]
    [InlineData("62F9F94872040800", "__x86_rotate_qwords_right", "mem512", "zmm0 =")]
    [InlineData("62F9F948720C0800", "__x86_rotate_qwords_left", "mem512", "zmm0 =")]
    [InlineData("62F9F94873140800", "__x86_shift_qwords_right", "mem512", "zmm0 =")]
    [InlineData("62F9F94872240800", "__x86_shift_qwords_arithmetic_right", "mem512", "zmm0 =")]
    [InlineData("62F9F94873340800", "__x86_shift_qwords_left", "mem512", "zmm0 =")]
    [InlineData("62F97948731C0800", "__x86_shift_128bit_lanes_right_bytes", "mem512", "zmm0 =")]
    [InlineData("62F97948733C0800", "__x86_shift_128bit_lanes_left_bytes", "mem512", "zmm0 =")]
    [InlineData("62FA7D49C62C00", "__x86_prefetch_scatter_i32_t0_masked", "r16, zmm0, 1", "k1")]
    public void ArchitecturalOperationsAppearAtEveryLevel(string hex, string helper, string first, string second)
    {
        ApxLifterTests.WithFunction(hex + "C3", (function, analysis) =>
        {
            var lifted = Decompiler.Decompile(function, analysis);
            foreach (var level in Enum.GetValues<ILLevel>())
            {
                var line = LineText(Assert.Single(lifted.Lines(level), line =>
                    line.Va == 0x1000 && LineText(line).Contains(helper, StringComparison.Ordinal)));
                Assert.Contains(first, line);
                Assert.Contains(second, line);
                Assert.DoesNotContain(lifted.Lines(level), line => LineText(line).Contains("__asm", StringComparison.Ordinal));
            }
        });
    }

    [Fact]
    public void EnqueueClearsCarryAndLeavesRetryDependentOnTheDevice()
    {
        const string enqueue = "F9628C7B08F89CAC23010000"; // stc; enqcmd r19,[r28+4*r29+291]
        ApxLifterTests.WithFunction(enqueue + "7201C3C3", (function, analysis) =>
        {
            var result = Decompiler.Emulate(function, analysis);
            Assert.Equal(EmuStatus.Returned, result.Status);
            Assert.Equal(new BranchFold(0x100C, false), Assert.Single(result.Branches));
        });
        ApxLifterTests.WithFunction(enqueue + "7401C3C3", (function, analysis) =>
        {
            var result = Decompiler.Emulate(function, analysis);
            Assert.Equal(EmuStatus.UnknownBranch, result.Status);
            Assert.Equal(0x100CUL, result.StoppedAt);
        });
    }

    [Fact]
    public void DirectCopyReadsAll64SourceBytesBeforeItWritesAny()
    {
        // r9d = 0x1140; eax = 0x10a5; ebx = 0; movdir64b r9,[rax+4*rbx+123].
        var bytes = ImageWithData("41B940110000B8A510000031DB62747D08F84C987BC3", 0x120, 64);
        ApxLifterTests.WithFunction(bytes, (function, analysis) =>
        {
            var result = Decompiler.Emulate(function, analysis);
            Assert.Equal(EmuStatus.Returned, result.Status);
            Assert.Equal(Enumerable.Range(1, 64).Select(i => (byte)i).ToArray(), result.MemoryWrites.Values.ToArray());
            Assert.Equal(0x1140UL, result.MemoryWrites.Keys.First());
        });
    }

    [Theory]
    [InlineData("05", 8)]
    [InlineData("00", 0)]
    public void ByteShiftsStayWithin128BitLanesAndMaskedExtractSkipsDisabledLanes(string mask, int writes)
    {
        // Load k1 through r16d. Shift each 128-bit lane of [r16+r17] left one byte,
        // then extract the second lane to a new address under k1.
        var bytes = ImageWithData("D510B8" + mask + "00000062F97D0892C8D510B800110000D510B900000000" +
            "62F97948733C0801D510B88011000062FB794919040801C3", 0x100, 64);
        ApxLifterTests.WithFunction(bytes, (function, analysis) =>
        {
            var result = Decompiler.Emulate(function, analysis);
            Assert.Equal(EmuStatus.Returned, result.Status);
            Assert.Equal(writes, result.MemoryWrites.Count);
            if (writes == 0) return;
            Assert.Equal(new byte[] { 0, 17, 18, 19, 24, 25, 26, 27 }, result.MemoryWrites.Values.ToArray());
            Assert.DoesNotContain(0x1184UL, result.MemoryWrites.Keys);
        });
    }

    private static string LineText(DecompLine line) => string.Concat(line.Tokens.Select(token => token.Text));

    private static byte[] ImageWithData(string code, int sourceOffset, int width)
    {
        var bytes = new byte[0x200];
        Convert.FromHexString(code).CopyTo(bytes, 0);
        for (int i = 0; i < width; i++) bytes[sourceOffset + i] = (byte)(i + 1);
        return bytes;
    }
}
