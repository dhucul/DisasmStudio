using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Formats;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class ArmBranchDecoderTests
{
    [Theory]
    [InlineData(Architecture.Arm64, "FEFFFF17", 0x1000UL, 4, FlowKind.Jump, 0xFF8UL, "b #0xff8")]
    [InlineData(Architecture.Arm64, "02000094", 0x1000UL, 4, FlowKind.Call, 0x1008UL, "bl #0x1008")]
    [InlineData(Architecture.Arm64, "C1FFFF54", 0x1000UL, 4, FlowKind.CondJump, 0xFF8UL, "b.ne #0xff8")]
    [InlineData(Architecture.Arm64, "430000B4", 0x1000UL, 4, FlowKind.CondJump, 0x1008UL, "cbz x3, #0x1008")]
    [InlineData(Architecture.Arm64, "430048B7", 0x1000UL, 4, FlowKind.CondJump, 0x1008UL, "tbnz x3, #0x29, #0x1008")]
    [InlineData(Architecture.Arm64, "80003FD6", 0x1000UL, 4, FlowKind.IndirectCall, null, "blr x4")]
    [InlineData(Architecture.Arm64, "C0035FD6", 0x1000UL, 4, FlowKind.Ret, null, "ret")]
    [InlineData(Architecture.Arm, "FCFFFFEA", 0x1000UL, 4, FlowKind.Jump, 0xFF8UL, "b #0xff8")]
    [InlineData(Architecture.Arm, "0200001A", 0x1000UL, 4, FlowKind.CondJump, 0x1010UL, "bne #0x1010")]
    [InlineData(Architecture.Arm, "010000FB", 0x1000UL, 4, FlowKind.Call, 0x100EUL, "blx #0x100e")]
    [InlineData(Architecture.Arm, "FFFFFFEA", 0xFFFFFFFCUL, 4, FlowKind.Jump, 0UL, "b #0")]
    [InlineData(Architecture.Arm, "1EFF2FE1", 0x1000UL, 4, FlowKind.Ret, null, "bx lr")]
    [InlineData(Architecture.Arm, "0EF0A0E1", 0x1000UL, 4, FlowKind.Ret, null, "mov pc, lr")]
    [InlineData(Architecture.Thumb, "FCE7", 0x1000UL, 2, FlowKind.Jump, 0xFFCUL, "b #0xffc")]
    [InlineData(Architecture.Thumb, "FDD1", 0x1000UL, 2, FlowKind.CondJump, 0xFFEUL, "bne #0xffe")]
    [InlineData(Architecture.Thumb, "09B3", 0x1000UL, 2, FlowKind.CondJump, 0x1046UL, "cbz r1, #0x1046")]
    [InlineData(Architecture.Thumb, "81BD", 0x1000UL, 2, FlowKind.Ret, null, "pop {r0, r7, pc}")]
    [InlineData(Architecture.Thumb, "9847", 0x1000UL, 2, FlowKind.IndirectCall, null, "blx r3")]
    [InlineData(Architecture.Thumb, "00F002F8", 0x1000UL, 4, FlowKind.Call, 0x1008UL, "bl #0x1008")]
    [InlineData(Architecture.Thumb, "00F002E8", 0x1002UL, 4, FlowKind.Call, 0x1008UL, "blx #0x1008")]
    [InlineData(Architecture.Thumb, "FFF7FCBF", 0x1000UL, 4, FlowKind.Jump, 0xFFCUL, "b.w #0xffc")]
    [InlineData(Architecture.Thumb, "40F00280", 0x1000UL, 4, FlowKind.CondJump, 0x1008UL, "bne.w #0x1008")]
    [InlineData(Architecture.Thumb, "7FF4FEAF", 0x1000UL, 4, FlowKind.CondJump, 0x1000UL, "bne.w #0x1000")]
    public void ListingAndAnalysisDecodeBranches(Architecture architecture, string hex, ulong address, int length,
        FlowKind flow, ulong? target, string text)
    {
        string path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, Convert.FromHexString(hex));
            using var image = RawImage.Load(path, address, architecture == Architecture.Arm64 ? 64 : 32, address, architecture, null);
            using var disassembler = new ArmDisassembler(image, architecture, null);
            Assert.True(disassembler.TryDecode(address, out var instruction));
            Assert.Equal(new NeutralInsn(length, flow, target), instruction);
            Assert.Equal(text, string.Concat(disassembler.Format(address).Select(token => token.Text)));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void StillFormatsOrdinaryInstructionsAndNamedBranchTargets()
    {
        string path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, Convert.FromHexString("020000941F2003D5C0035FD6"));
            using var image = RawImage.Load(path, 0x1000, 64, 0x1000, Architecture.Arm64, null);
            using var disassembler = new ArmDisassembler(image, Architecture.Arm64, new Dictionary<ulong, string> { [0x1008] = "sub_1008" });
            Assert.Equal("bl sub_1008", string.Concat(disassembler.Format(0x1000).Select(token => token.Text)));
            Assert.Equal("nop", string.Concat(disassembler.Format(0x1004).Select(token => token.Text)));
            Assert.True(disassembler.TryDecode(0x1004, out var instruction));
            Assert.Equal(new NeutralInsn(4, FlowKind.Seq, null), instruction);
        }
        finally { File.Delete(path); }
    }
}
