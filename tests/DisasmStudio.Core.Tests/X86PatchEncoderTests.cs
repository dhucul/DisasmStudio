using DisasmStudio.Core.Analysis;
using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Formats;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class X86PatchEncoderTests
{
    [Theory]
    [InlineData(16, "inc eax; push esi; cdq; ret", "664066566699C3")]
    [InlineData(32, "MOV EAX, 1; add ecx,-128; test eax, 1", "B80100000083C180A901000000")]
    [InlineData(64, "mov r15, r9; xor r8d, ecx; inc r12d", "4D89CF4131C841FFC4")]
    [InlineData(64, "mov rax, -9223372036854775808", "48B80000000000000080")]
    [InlineData(64, "mov r15, 123456789ABCDEF0h; push r14; pop r14", "49BFF0DEBC9A785634124156415E")]
    [InlineData(64, "add rax, 1; cmp r15, 128", "4805010000004981FF80000000")]
    [InlineData(64, "jmp 0x0f82; nop", "EB8090")]
    [InlineData(64, "jz 1082h", "0F847C000000")]
    [InlineData(64, "jnz 200000000h", "7406FF2508000000E90B000000CCCCCC0000000002000000")]
    [InlineData(64, "call 200000000h; nop", "FF150A00000090E90C000000CCCCCCCC0000000002000000")]
    public void EncodesInstructionsAcceptedByThePatchEditor(int bitness, string source, string hex)
    {
        var result = Patcher.Assemble(bitness, 0x1000, source);
        Assert.Null(result.Error);
        Assert.Equal(Convert.FromHexString(hex), result.Bytes);
    }

    [Theory]
    [InlineData(17, "push rax")]
    [InlineData(32, null)]
    [InlineData(64, " ; ")]
    [InlineData(64, "mov eax, --1")]
    [InlineData(64, "mov rax, -0xffffffffffffffff")]
    [InlineData(32, "mov eax, -+1")]
    [InlineData(32, "mov r8d, 1")]
    [InlineData(64, "push eax")]
    [InlineData(64, "cmp r8, 0x80000000")]
    [InlineData(32, "nop; mov eax, 0x100000000")]
    public void RejectsInvalidOperandsWithoutReturningAPartialPatch(int bitness, string? source)
    {
        var result = Patcher.Assemble(bitness, 0x1000, source);
        Assert.False(result.Ok);
        Assert.Null(result.Bytes);
        Assert.NotNull(result.Error);
    }

    [Theory]
    [InlineData(16, "jmp 10000h", 0UL, FlowKind.Jump)]
    [InlineData(32, "jmp 100000000h", 0UL, FlowKind.Jump)]
    [InlineData(16, "je 1082h", 0x1082UL, FlowKind.CondJump)]
    [InlineData(32, "call 1082h", 0x1082UL, FlowKind.Call)]
    [InlineData(64, "jne 0xf82", 0xF82UL, FlowKind.CondJump)]
    public void EncodedBranchesRoundTripThroughTheListingDecoder(int bitness, string source, ulong target, FlowKind flow)
    {
        var patch = Patcher.Assemble(bitness, 0x1000, source);
        Assert.True(patch.Ok, patch.Error);
        WithImage(bitness, patch.Bytes!, image =>
        {
            using var decoder = NeutralDisasm.For(image, null);
            Assert.True(decoder.TryDecode(0x1000, out var decoded));
            Assert.Equal(new NeutralInsn(patch.Bytes!.Length, flow, target), decoded);
            Assert.True(new Disassembler(image).TryDecodeAt(0x1000, out var baseline));
            Assert.Equal(target, FlowAnalysis.DirectBranchTarget(baseline));
        });
    }

    [Theory]
    [InlineData("E2FE", 2, FlowKind.CondJump, 0x1000UL)]
    [InlineData("66E90000", 4, FlowKind.Jump, 0x1004UL)]
    [InlineData("C3", 1, FlowKind.Ret, null)]
    public void ListingPreservesLoopPrefixedAndReturnFlow(string hex, int size, FlowKind flow, ulong? target)
    {
        WithImage(32, Convert.FromHexString(hex), image =>
        {
            using var decoder = NeutralDisasm.For(image, null);
            Assert.True(decoder.TryDecode(0x1000, out var instruction));
            Assert.Equal(new NeutralInsn(size, flow, target), instruction);
        });
    }

    [Fact]
    public void FarCallAndUntakenConditionalResumePastBothPointerSlots()
    {
        const ulong first = 0x100000000, second = 0x200000000;
        byte[] bytes = Patcher.Assemble(64, 0x1003, "call 100000000h; jne 200000000h; nop").Bytes!;
        int Destination(int offset) => offset + 4 + BitConverter.ToInt32(bytes, offset);
        Assert.Equal(first, BitConverter.ToUInt64(bytes, Destination(2)));
        Assert.Equal(second, BitConverter.ToUInt64(bytes, Destination(10)));
        Assert.Equal(0x74, bytes[6]);
        Assert.Equal(14, 8 + bytes[7]);
        Assert.Equal(0x90, bytes[14]);
        Assert.Equal(0xE9, bytes[15]);
        Assert.Equal(bytes.Length, Destination(16));
    }

    private static void WithImage(int bitness, byte[] bytes, Action<RawImage> action)
    {
        string path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, bytes);
            var architecture = bitness == 64 ? Architecture.X64 : Architecture.X86;
            using var image = RawImage.Load(path, 0x1000, bitness, 0x1000, architecture, null);
            action(image);
        }
        finally { File.Delete(path); }
    }
}
