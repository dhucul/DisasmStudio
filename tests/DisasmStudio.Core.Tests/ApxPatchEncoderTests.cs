using DisasmStudio.Core.Analysis;
using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Disasm.X86;
using DisasmStudio.Core.Formats;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class ApxPatchEncoderTests
{
    [Theory]
    [InlineData("mov r16d, 1", "D510B801000000")]
    [InlineData("movsxd r17, r16d", "D55863C8")]
    [InlineData("popcnt r17d, r16d", "F3D5D0B8C8")]
    [InlineData("{rex2} push r15", "D50157")]
    [InlineData("pushp r16; popp r16", "D51850D51858")]
    [InlineData("push2p r31, r24", "62DC8410FFF0")]
    [InlineData("jmpabs 0x0102030405060708", "D500A10807060504030201")]
    [InlineData("jmp abs 72623859790382856", "D500A10807060504030201")]
    [InlineData("{nf} add ax, dx, 123", "62F47D1C83C27B")]
    [InlineData("add r17, qword ptr [r16 + 123], 127", "62FCF41083407B7F")]
    [InlineData("ccmpo {dfv=} rbx, rax", "62F4840039C3")]
    [InlineData("ccmpf {dfv=of,cf} rbx, rax", "62F4CC0B39C3")]
    [InlineData("ctestb {dfv=of} byte ptr [r8 + 4*rax + 123], 123", "62D44402F644807B7B")]
    [InlineData("cfcmovb qword ptr [r28 + 4*r29 + 291], r19", "628CF80C429CAC23010000")]
    [InlineData("setzuo al", "62F47F1840C0")]
    [InlineData("vscatterpf0dps dword ptr [r16 + zmm0] {k1}", "62FA7D49C62C00")]
    [InlineData("vextractf32x4 xmmword ptr [r16 + r17], zmm0, 1", "62FB794819040801")]
    [InlineData("{evex} urdmsr r9, r15", "62547F08F8F9")]
    public void AssemblesReferenceBytes(string source, string bytes)
    {
        var result = Patcher.Assemble(64, 0x1000, source);
        Assert.True(result.Ok, result.Error);
        Assert.Equal(Convert.FromHexString(bytes), result.Bytes);
    }

    [Theory]
    [InlineData(32, "nop; mov r16d, 1")]
    [InlineData(16, "{nf} add ax, dx, 123")]
    [InlineData(64, "{rex2} {evex} add r16, r17")]
    [InlineData(64, "{nf} mov r16, r17")]
    [InlineData(64, "mov r16b, ah")]
    [InlineData(64, "mov r16d, r17w")]
    [InlineData(64, "add [r16], 1")]
    [InlineData(64, "{nf} add r16, r17, 0x80000000")]
    [InlineData(64, "add r16, r17, 0x100000000")]
    [InlineData(64, "push2 rsp, r16")]
    [InlineData(64, "pop2 r16, r16")]
    [InlineData(64, "pushp r16w")]
    [InlineData(64, "ccmpe {dfv=pf} r16, r17")]
    [InlineData(64, "mov r16, [r17+r18d]")]
    [InlineData(64, "mov r16, [r17+r18*3]")]
    public void RejectsInvalidApxOperandsWithoutReturningAPartialPatch(int bitness, string source)
    {
        var result = Patcher.Assemble(bitness, 0x1000, "nop; " + source);
        Assert.False(result.Ok);
        Assert.Null(result.Bytes);
        Assert.NotNull(result.Error);
    }

    [Fact]
    public void PreservesSegmentAddressSizeAndExtendedIndex()
    {
        var result = Patcher.Assemble(64, 0x1000, "mov r16d, fs:[r28d + 4*r29d - 16]");
        Assert.True(result.Ok, result.Error);
        var decoder = Decoder.Create(64, new ByteArrayCodeReader(result.Bytes!));
        decoder.Decode(out var instruction);
        Assert.True(instruction.UsesRex2);
        Assert.Equal(Register.FS, instruction.SegmentPrefix);
        Assert.Equal(4, instruction.AddressSize);
        Assert.Equal(Register.R28D, instruction.MemoryBase);
        Assert.Equal(Register.R29D, instruction.MemoryIndex);
        Assert.Equal(4, instruction.MemoryIndexScale);
        Assert.Equal(unchecked((uint)-16), instruction.MemoryDisplacement32);
    }

    [Fact]
    public void PatchedSequenceRedecodesAtItsImageAddressAndSupportsUndo()
    {
        const ulong va = 0x140001000;
        string path = Path.GetTempFileName();
        try
        {
            var original = Patcher.Nop(24);
            original[^1] = 0xC3;
            File.WriteAllBytes(path, original);
            using var image = RawImage.Load(path, va, 64);
            var assembly = Patcher.Assemble(64, va, "{nf} add r16, r17, 5; mov r18, [rip-4]");
            Assert.True(assembly.Ok, assembly.Error);
            Assert.True(image.PatchVa(va, Patcher.PadNop(assembly.Bytes!, original.Length - 1)));
            var disassembler = new Disassembler(image);
            Assert.True(disassembler.TryDecodeAt(va, out var add));
            Assert.True(add.HasNewDataDestination);
            Assert.True(add.SuppressesFlags);
            Assert.Equal(Register.R16, add.Op0Register);
            Assert.True(disassembler.TryDecodeAt(add.NextIP, out var mov));
            Assert.Equal(Register.R18, mov.Op0Register);
            Assert.Equal(mov.NextIP - 4, mov.IPRelativeMemoryAddress);
            Assert.True(disassembler.TryDecodeAt(va + 23, out var ret));
            Assert.Equal(Mnemonic.Ret, ret.Mnemonic);
            Assert.True(image.Undo());
            Assert.Equal(original, image.ReadBytesAtVa(va, original.Length));
        }
        finally { File.Delete(path); }
    }
}
