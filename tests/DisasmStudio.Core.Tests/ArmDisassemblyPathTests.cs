using DisasmStudio.Core.Analysis;
using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Formats;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class ArmDisassemblyPathTests
{
    // Instruction bytes assembled independently with LLVM for each architecture.
    [Theory]
    [InlineData(Architecture.Thumb, "1100", "movs r1, r2")]
    [InlineData(Architecture.Thumb, "8800", "lsls r0, r1, #2")]
    [InlineData(Architecture.Thumb, "2308", "lsrs r3, r4, #0x20")]
    [InlineData(Architecture.Thumb, "2310", "asrs r3, r4, #0x20")]
    [InlineData(Architecture.Thumb, "8818", "adds r0, r1, r2")]
    [InlineData(Architecture.Thumb, "C81E", "subs r0, r1, #3")]
    [InlineData(Architecture.Thumb, "0521", "movs r1, #5")]
    [InlineData(Architecture.Thumb, "0529", "cmp r1, #5")]
    [InlineData(Architecture.Thumb, "0531", "adds r1, #5")]
    [InlineData(Architecture.Thumb, "0539", "subs r1, #5")]
    [InlineData(Architecture.Thumb, "1140", "ands r1, r2")]
    [InlineData(Architecture.Thumb, "5140", "eors r1, r2")]
    [InlineData(Architecture.Thumb, "9140", "lsls r1, r2")]
    [InlineData(Architecture.Thumb, "D140", "lsrs r1, r2")]
    [InlineData(Architecture.Thumb, "1141", "asrs r1, r2")]
    [InlineData(Architecture.Thumb, "5141", "adcs r1, r2")]
    [InlineData(Architecture.Thumb, "9141", "sbcs r1, r2")]
    [InlineData(Architecture.Thumb, "D141", "rors r1, r2")]
    [InlineData(Architecture.Thumb, "1142", "tst r1, r2")]
    [InlineData(Architecture.Thumb, "5142", "rsbs r1, r2, #0")]
    [InlineData(Architecture.Thumb, "9142", "cmp r1, r2")]
    [InlineData(Architecture.Thumb, "D142", "cmn r1, r2")]
    [InlineData(Architecture.Thumb, "1143", "orrs r1, r2")]
    [InlineData(Architecture.Thumb, "5143", "muls r1, r2")]
    [InlineData(Architecture.Thumb, "9143", "bics r1, r2")]
    [InlineData(Architecture.Thumb, "D143", "mvns r1, r2")]
    [InlineData(Architecture.Thumb, "B844", "add r8, r7")]
    [InlineData(Architecture.Thumb, "8045", "cmp r8, r0")]
    [InlineData(Architecture.Thumb, "B846", "mov r8, r7")]
    [InlineData(Architecture.Thumb, "8850", "str r0, [r1, r2]")]
    [InlineData(Architecture.Thumb, "8852", "strh r0, [r1, r2]")]
    [InlineData(Architecture.Thumb, "8854", "strb r0, [r1, r2]")]
    [InlineData(Architecture.Thumb, "8856", "ldrsb r0, [r1, r2]")]
    [InlineData(Architecture.Thumb, "8858", "ldr r0, [r1, r2]")]
    [InlineData(Architecture.Thumb, "885A", "ldrh r0, [r1, r2]")]
    [InlineData(Architecture.Thumb, "885C", "ldrb r0, [r1, r2]")]
    [InlineData(Architecture.Thumb, "885E", "ldrsh r0, [r1, r2]")]
    [InlineData(Architecture.Thumb, "8860", "str r0, [r1, #8]")]
    [InlineData(Architecture.Thumb, "8868", "ldr r0, [r1, #8]")]
    [InlineData(Architecture.Thumb, "C880", "strh r0, [r1, #6]")]
    [InlineData(Architecture.Thumb, "C878", "ldrb r0, [r1, #3]")]
    [InlineData(Architecture.Thumb, "0148", "ldr r0, [pc, #4]")]
    [InlineData(Architecture.Thumb, "0298", "ldr r0, [sp, #8]")]
    [InlineData(Architecture.Thumb, "0190", "str r0, [sp, #4]")]
    [InlineData(Architecture.Thumb, "02A8", "add r0, sp, #8")]
    [InlineData(Architecture.Thumb, "02B0", "add sp, #8")]
    [InlineData(Architecture.Thumb, "82B0", "sub sp, #8")]
    [InlineData(Architecture.Thumb, "5AB2", "sxtb r2, r3")]
    [InlineData(Architecture.Thumb, "1AB2", "sxth r2, r3")]
    [InlineData(Architecture.Thumb, "DAB2", "uxtb r2, r3")]
    [InlineData(Architecture.Thumb, "9AB2", "uxth r2, r3")]
    [InlineData(Architecture.Thumb, "1ABA", "rev r2, r3")]
    [InlineData(Architecture.Thumb, "5ABA", "rev16 r2, r3")]
    [InlineData(Architecture.Thumb, "DABA", "revsh r2, r3")]
    [InlineData(Architecture.Thumb, "44B5", "push {r2, r6, lr}")]
    [InlineData(Architecture.Thumb, "44BC", "pop {r2, r6}")]
    [InlineData(Architecture.Thumb, "12C2", "stm r2!, {r1, r4}")]
    [InlineData(Architecture.Thumb, "12CA", "ldm r2!, {r1, r4}")]
    [InlineData(Architecture.Thumb, "14CA", "ldm r2, {r2, r4}")]
    [InlineData(Architecture.Thumb, "03BE", "bkpt #3", FlowKind.Interrupt)]
    [InlineData(Architecture.Thumb, "05DF", "svc #5", FlowKind.Interrupt)]
    [InlineData(Architecture.Thumb, "06DE", "udf #6", FlowKind.Interrupt)]
    [InlineData(Architecture.Thumb, "00BF", "nop")]
    [InlineData(Architecture.Thumb, "10BF", "yield")]
    [InlineData(Architecture.Thumb, "20BF", "wfe")]
    [InlineData(Architecture.Thumb, "30BF", "wfi")]
    [InlineData(Architecture.Thumb, "40BF", "sev")]
    [InlineData(Architecture.Thumb, "1CBF", "itt ne")]
    [InlineData(Architecture.Thumb, "0CBF", "ite eq")]
    [InlineData(Architecture.Thumb, "41F23425", "movw r5, #0x1234")]
    [InlineData(Architecture.Thumb, "CAF6CD35", "movt r5, #0xabcd")]
    [InlineData(Architecture.Thumb, "01F22310", "addw r0, r1, #0x123")]
    [InlineData(Architecture.Thumb, "A1F22310", "subw r0, r1, #0x123")]
    [InlineData(Architecture.Thumb, "01F0FF20", "and.w r0, r1, #0xff00ff00")]
    [InlineData(Architecture.Thumb, "81F05510", "eor.w r0, r1, #0x550055")]
    [InlineData(Architecture.Thumb, "41F01130", "orr.w r0, r1, #0x11111111")]
    [InlineData(Architecture.Thumb, "A1F10040", "sub.w r0, r1, #0x80000000")]
    [InlineData(Architecture.Thumb, "21EAC200", "bic.w r0, r1, r2, lsl #3")]
    [InlineData(Architecture.Thumb, "61EA0200", "orn.w r0, r1, r2")]
    [InlineData(Architecture.Thumb, "41EB0200", "adc.w r0, r1, r2")]
    [InlineData(Architecture.Thumb, "61EB0200", "sbc.w r0, r1, r2")]
    [InlineData(Architecture.Thumb, "C1EB0200", "rsb.w r0, r1, r2")]
    [InlineData(Architecture.Thumb, "11EA020F", "tst.w r1, r2")]
    [InlineData(Architecture.Thumb, "91EA020F", "teq.w r1, r2")]
    [InlineData(Architecture.Thumb, "11EB020F", "cmn.w r1, r2")]
    [InlineData(Architecture.Thumb, "B1EB020F", "cmp.w r1, r2")]
    [InlineData(Architecture.Thumb, "D0E801F0", "tbb [r0, r1]", FlowKind.IndirectJump)]
    [InlineData(Architecture.Thumb, "D8E812F0", "tbh [r8, r2, lsl #1]", FlowKind.IndirectJump)]
    [InlineData(Architecture.Thumb, "2DE90241", "push.w {r1, r8, lr}")]
    [InlineData(Architecture.Thumb, "BDE80281", "pop.w {r1, r8, pc}", FlowKind.Ret)]
    [InlineData(Architecture.Thumb, "F2E90201", "ldrd r0, r1, [r2, #8]!")]
    [InlineData(Architecture.Thumb, "62E80201", "strd r0, r1, [r2], #-8")]
    [InlineData(Architecture.Thumb, "01FB0230", "mla r0, r1, r2, r3")]
    [InlineData(Architecture.Thumb, "01FB1230", "mls r0, r1, r2, r3")]
    [InlineData(Architecture.Thumb, "B1FBF2F0", "udiv r0, r1, r2")]
    [InlineData(Architecture.Thumb, "91FBF2F0", "sdiv r0, r1, r2")]
    [InlineData(Architecture.Thumb, "92F80510", "ldrb.w r1, [r2, #5]")]
    [InlineData(Architecture.Thumb, "42F82310", "str.w r1, [r2, r3, lsl #2]")]
    [InlineData(Architecture.Thumb, "D2F808F0", "ldr.w pc, [r2, #8]", FlowKind.IndirectJump)]
    [InlineData(Architecture.Thumb, "31F9020E", "ldrsht r0, [r1, #2]")]
    [InlineData(Architecture.Thumb, "42F8041D", "str r1, [r2, #-4]!")]
    [InlineData(Architecture.Thumb, "52F8041B", "ldr r1, [r2], #4")]
    [InlineData(Architecture.Thumb, "AFF30080", "nop.w")]
    [InlineData(Architecture.Arm64, "1F2003D5", "nop")]
    [InlineData(Architecture.Arm64, "3F2003D5", "yield")]
    [InlineData(Architecture.Arm64, "5F2003D5", "wfe")]
    [InlineData(Architecture.Arm64, "7F2003D5", "wfi")]
    [InlineData(Architecture.Arm64, "9F2003D5", "sev")]
    [InlineData(Architecture.Arm64, "BF2003D5", "sevl")]
    [InlineData(Architecture.Arm64, "610000D4", "svc #3", FlowKind.Interrupt)]
    [InlineData(Architecture.Arm64, "820000D4", "hvc #4", FlowKind.Interrupt)]
    [InlineData(Architecture.Arm64, "A30000D4", "smc #5", FlowKind.Interrupt)]
    [InlineData(Architecture.Arm64, "C00020D4", "brk #6", FlowKind.Interrupt)]
    [InlineData(Architecture.Arm64, "E00040D4", "hlt #7", FlowKind.Interrupt)]
    [InlineData(Architecture.Arm64, "E00F0091", "add x0, sp, #3")]
    [InlineData(Architecture.Arm64, "41080071", "subs w1, w2, #2")]
    [InlineData(Architecture.Arm64, "3F1000F1", "cmp x1, #4")]
    [InlineData(Architecture.Arm64, "3F1000B1", "cmn x1, #4")]
    [InlineData(Architecture.Arm64, "20C8228B", "add x0, x1, w2, sxtw #2")]
    [InlineData(Architecture.Arm64, "200882CB", "sub x0, x1, x2, asr #2")]
    [InlineData(Architecture.Arm64, "E10F02CB", "neg x1, x2, lsl #3")]
    [InlineData(Architecture.Arm64, "4100030A", "and w1, w2, w3")]
    [InlineData(Architecture.Arm64, "4100230A", "bic w1, w2, w3")]
    [InlineData(Architecture.Arm64, "410023AA", "orn x1, x2, x3")]
    [InlineData(Architecture.Arm64, "410023CA", "eon x1, x2, x3")]
    [InlineData(Architecture.Arm64, "3F1C40F2", "tst x1, #0xff")]
    [InlineData(Architecture.Arm64, "209C0092", "and x0, x1, #0xff00ff00ff00ff")]
    [InlineData(Architecture.Arm64, "E2030091", "mov x2, sp")]
    [InlineData(Architecture.Arm64, "5F000091", "mov sp, x2")]
    [InlineData(Architecture.Arm64, "20FC4593", "asr x0, x1, #5")]
    [InlineData(Architecture.Arm64, "20701D53", "lsl w0, w1, #3")]
    [InlineData(Architecture.Arm64, "207C0753", "lsr w0, w1, #7")]
    [InlineData(Architecture.Arm64, "201C4093", "sxtb x0, w1")]
    [InlineData(Architecture.Arm64, "201C0053", "uxtb w0, w1")]
    [InlineData(Architecture.Arm64, "207C4093", "sxtw x0, w1")]
    [InlineData(Architecture.Arm64, "E0179F9A", "cset x0, eq")]
    [InlineData(Architecture.Arm64, "E0039F5A", "csetm w0, ne")]
    [InlineData(Architecture.Arm64, "201482DA", "csneg x0, x1, x2, ne")]
    [InlineData(Architecture.Arm64, "4160831A", "csel w1, w2, w3, vs")]
    [InlineData(Architecture.Arm64, "2008C29A", "udiv x0, x1, x2")]
    [InlineData(Architecture.Arm64, "200CC21A", "sdiv w0, w1, w2")]
    [InlineData(Architecture.Arm64, "2020C29A", "lsl x0, x1, x2")]
    [InlineData(Architecture.Arm64, "2024C29A", "lsr x0, x1, x2")]
    [InlineData(Architecture.Arm64, "2028C21A", "asr w0, w1, w2")]
    [InlineData(Architecture.Arm64, "202CC29A", "ror x0, x1, x2")]
    [InlineData(Architecture.Arm64, "207C029B", "mul x0, x1, x2")]
    [InlineData(Architecture.Arm64, "20FC021B", "mneg w0, w1, w2")]
    [InlineData(Architecture.Arm64, "200C029B", "madd x0, x1, x2, x3")]
    [InlineData(Architecture.Arm64, "208C021B", "msub w0, w1, w2, w3")]
    [InlineData(Architecture.Arm64, "E087C0A9", "ldp x0, x1, [sp, #8]!")]
    [InlineData(Architecture.Arm64, "4084BF28", "stp w0, w1, [x2], #-4")]
    [InlineData(Architecture.Arm64, "40844069", "ldpsw x0, x1, [x2, #4]")]
    [InlineData(Architecture.Arm64, "E00740AC", "ldnp q0, q1, [sp]")]
    [InlineData(Architecture.Arm64, "4004006C", "stnp d0, d1, [x2]")]
    [InlineData(Architecture.Arm64, "827C5FC8", "ldxr x2, [x4]")]
    [InlineData(Architecture.Arm64, "82FC5F08", "ldaxrb w2, [x4]")]
    [InlineData(Architecture.Arm64, "417C00C8", "stxr w0, x1, [x2]")]
    [InlineData(Architecture.Arm64, "41FC0048", "stlxrh w0, w1, [x2]")]
    [InlineData(Architecture.Arm64, "E0FFDF48", "ldarh w0, [sp]")]
    [InlineData(Architecture.Arm64, "41FC9FC8", "stlr x1, [x2]")]
    [InlineData(Architecture.Arm64, "41C09F78", "ldursh x1, [x2, #-4]")]
    [InlineData(Architecture.Arm64, "41D01F38", "sturb w1, [x2, #-3]")]
    [InlineData(Architecture.Arm64, "4078E33C", "ldr q0, [x2, x3, lsl #4]")]
    [InlineData(Architecture.Arm64, "41C8A338", "ldrsb x1, [x2, w3, sxtw]")]
    [InlineData(Architecture.Arm64, "41586378", "ldrh w1, [x2, w3, uxtw #1]")]
    [InlineData(Architecture.Arm64, "400400FD", "str d0, [x2, #8]")]
    [InlineData(Architecture.Arm64, "E08B5FF8", "ldtr x0, [sp, #-8]")]
    [InlineData(Architecture.Arm64, "40184038", "ldtrb w0, [x2, #1]")]
    [InlineData(Architecture.Arm64, "40284078", "ldtrh w0, [x2, #2]")]
    [InlineData(Architecture.Arm64, "40F89F38", "ldtrsb x0, [x2, #-1]")]
    [InlineData(Architecture.Arm64, "40E8DF78", "ldtrsh w0, [x2, #-2]")]
    [InlineData(Architecture.Arm64, "40C89FB8", "ldtrsw x0, [x2, #-4]")]
    [InlineData(Architecture.Arm64, "404800F8", "sttr x0, [x2, #4]")]
    [InlineData(Architecture.Arm64, "40F81F38", "sttrb w0, [x2, #-1]")]
    [InlineData(Architecture.Arm64, "40E81F78", "sttrh w0, [x2, #-2]")]
    [InlineData(Architecture.Arm, "00F020E3", "nop")]
    [InlineData(Architecture.Arm, "01F020E3", "yield")]
    [InlineData(Architecture.Arm, "02F020E3", "wfe")]
    [InlineData(Architecture.Arm, "03F020E3", "wfi")]
    [InlineData(Architecture.Arm, "04F020E3", "sev")]
    [InlineData(Architecture.Arm, "740020E1", "bkpt #4", FlowKind.Interrupt)]
    [InlineData(Architecture.Arm, "910200E0", "mul r0, r1, r2")]
    [InlineData(Architecture.Arm, "913220E0", "mla r0, r1, r2, r3")]
    [InlineData(Architecture.Arm, "120381E0", "add r0, r1, r2, lsl r3")]
    [InlineData(Architecture.Arm, "6420A3E0", "adc r2, r3, r4, rrx")]
    [InlineData(Architecture.Arm, "220051E1", "cmp r1, r2, lsr #32")]
    [InlineData(Architecture.Arm, "B41062E1", "strh r1, [r2, #-4]!")]
    [InlineData(Architecture.Arm, "F31092E0", "ldrsh r1, [r2], r3")]
    [InlineData(Architecture.Arm, "031102E6", "str r1, [r2], -r3, lsl #2")]
    [InlineData(Architecture.Arm, "030022E9", "stmdb r2!, {r0, r1}")]
    [InlineData(Architecture.Arm, "030092E9", "ldmib r2, {r0, r1}")]
    [InlineData(Architecture.Arm, "1EFF2F01", "bxeq lr", FlowKind.CondJump)]
    [InlineData(Architecture.Arm, "0EF0A011", "movne pc, lr", FlowKind.CondJump)]
    [InlineData(Architecture.Arm, "00F09105", "ldreq pc, [r1]", FlowKind.CondJump)]
    [InlineData(Architecture.Arm, "0180BD18", "popne {r0, pc}", FlowKind.CondJump)]
    [InlineData(Architecture.Thumb, "B4E900C0", "rfeia r4!", FlowKind.Ret)]
    [InlineData(Architecture.Thumb, "34E800C0", "rfedb r4!", FlowKind.Ret)]
    [InlineData(Architecture.Thumb, "ADE913C0", "srsia sp!, #0x13")]
    [InlineData(Architecture.Thumb, "2DE813C0", "srsdb sp!, #0x13")]
    [InlineData(Architecture.Arm, "000AB4F8", "rfeia r4!", FlowKind.Ret)]
    [InlineData(Architecture.Arm, "000A14F8", "rfeda r4", FlowKind.Ret)]
    [InlineData(Architecture.Arm, "000A34F9", "rfedb r4!", FlowKind.Ret)]
    [InlineData(Architecture.Arm, "000A94F9", "rfeib r4", FlowKind.Ret)]
    [InlineData(Architecture.Arm, "1305EDF8", "srsia sp!, #0x13")]
    [InlineData(Architecture.Arm, "13054DF8", "srsda sp, #0x13")]
    [InlineData(Architecture.Arm, "13056DF9", "srsdb sp!, #0x13")]
    [InlineData(Architecture.Arm, "1305CDF9", "srsib sp, #0x13")]
    [InlineData(Architecture.Arm64, "FF0B5FD6", "retaa", FlowKind.Ret)]
    [InlineData(Architecture.Arm64, "FF0F5FD6", "retab", FlowKind.Ret)]
    [InlineData(Architecture.Arm64, "E0039FD6", "eret", FlowKind.Ret)]
    [InlineData(Architecture.Arm64, "FF0B9FD6", "eretaa", FlowKind.Ret)]
    [InlineData(Architecture.Arm64, "FF0F9FD6", "eretab", FlowKind.Ret)]
    [InlineData(Architecture.Arm64, "E003BFD6", "drps", FlowKind.Ret)]
    [InlineData(Architecture.Arm64, "E50B5FD6", "retaasppcr x5", FlowKind.Ret)]
    [InlineData(Architecture.Arm64, "E60F5FD6", "retabsppcr x6", FlowKind.Ret)]
    [InlineData(Architecture.Arm64, "7F081FD6", "braaz x3", FlowKind.IndirectJump)]
    [InlineData(Architecture.Arm64, "7F0C1FD6", "brabz x3", FlowKind.IndirectJump)]
    [InlineData(Architecture.Arm64, "7F083FD6", "blraaz x3", FlowKind.IndirectCall)]
    [InlineData(Architecture.Arm64, "7F0C3FD6", "blrabz x3", FlowKind.IndirectCall)]
    [InlineData(Architecture.Arm64, "7F081FD7", "braa x3, sp", FlowKind.IndirectJump)]
    [InlineData(Architecture.Arm64, "650C1FD7", "brab x3, x5", FlowKind.IndirectJump)]
    [InlineData(Architecture.Arm64, "7F083FD7", "blraa x3, sp", FlowKind.IndirectCall)]
    [InlineData(Architecture.Arm64, "650C3FD7", "blrab x3, x5", FlowKind.IndirectCall)]
    [InlineData(Architecture.Arm64, "4140C31A", "crc32b w1, w2, w3", FlowKind.Seq)]
    [InlineData(Architecture.Arm64, "2100A0D4", ".inst 0xd4a00021  // dcps1", FlowKind.Interrupt)]
    [InlineData(Architecture.Arm64, "2200A0D4", ".inst 0xd4a00022  // dcps2", FlowKind.Interrupt)]
    [InlineData(Architecture.Arm64, "2300A0D4", ".inst 0xd4a00023  // dcps3", FlowKind.Interrupt)]
    [InlineData(Architecture.Arm, "23FF2F11", ".inst 0x112fff23  // bxj", FlowKind.CondJump)]
    [InlineData(Architecture.Arm, "23FF2FE1", ".inst 0xe12fff23  // bxj", FlowKind.IndirectJump)]
    [InlineData(Architecture.Arm, "6E006011", ".inst 0x1160006e  // eret", FlowKind.CondJump)]
    [InlineData(Architecture.Thumb, "58B6", ".inst.n 0xb658  // setend")]
    [InlineData(Architecture.Thumb, "62B6", ".inst.n 0xb662  // cpsie")]
    [InlineData(Architecture.Thumb, "73B6", ".inst.n 0xb673  // cpsid")]
    [InlineData(Architecture.Thumb, "C3F3008F", ".inst.w 0xf3c38f00  // bxj", FlowKind.IndirectJump)]
    [InlineData(Architecture.Thumb, "DEF3008F", ".inst.w 0xf3de8f00  // eret", FlowKind.Ret)]
    [InlineData(Architecture.Arm64, "6820201E", "fcmp s3, #0.0")]
    [InlineData(Architecture.Arm64, "7820201E", "fcmpe s3, #0.0")]
    [InlineData(Architecture.Arm64, "6020241E", "fcmp s3, s4")]
    [InlineData(Architecture.Arm64, "1F000055", ".inst 0x5500001f  // retaasppc", FlowKind.Ret)]
    [InlineData(Architecture.Arm64, "1F002055", ".inst 0x5520001f  // retabsppc", FlowKind.Ret)]
    public void ListingReportsOperandsAndControlFlow(Architecture architecture, string hex, string expected,
        FlowKind flow = FlowKind.Seq)
    {
        string path = Path.GetTempFileName();
        try
        {
            byte[] bytes = Convert.FromHexString(hex);
            File.WriteAllBytes(path, bytes);
            using var image = RawImage.Load(path, 0x1000, architecture == Architecture.Arm64 ? 64 : 32,
                0x1000, architecture, null);
            using var decoder = NeutralDisasm.For(image, null);
            Assert.True(decoder.TryDecode(0x1000, out var decoded));
            Assert.Equal(expected, string.Concat(decoder.Format(0x1000).Select(token => token.Text)));
            Assert.Equal(new NeutralInsn(bytes.Length, flow, null), decoded);
        }
        finally { File.Delete(path); }
    }

    [Theory]
    [InlineData("1EFF2F01", true)] // bxeq lr
    [InlineData("0080BD18", true)] // popne {pc}
    [InlineData("0200001B", false)] // blne to the non-returning loop at 0x1010
    public void PredicatedTransfersKeepTheFalsePath(string first, bool unknownTarget)
    {
        string path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, Convert.FromHexString(first + "0100A0E31EFF2FE100000000FEFFFFEA"));
            using var image = RawImage.Load(path, 0x1000, 32, 0x1000, Architecture.Arm, null);
            var result = ArmAnalyzer.Analyze(image);
            var function = result.FunctionByVa[0x1000];
            Assert.False(function.IsNoReturn);
            Assert.False(result.Linear.IsDataAt(result.Linear.IndexOf(0x1004)));
            CfgBuilder.Build(image, function, noReturn: result.NoReturn);
            Assert.Contains(function.Blocks.SelectMany(b => b.InstrVas), va => va == 0x1008);
            if (unknownTarget)
            {
                var entry = Assert.Single(function.Blocks, b => b.Start == 0x1000);
                Assert.Contains(entry.Out, e => e.Kind == EdgeKind.FallThrough && e.ToBlockStart == 0x1004);
            }
            else Assert.True(result.NoReturn.IsNoReturnFunction(0x1010));
        }
        finally { File.Delete(path); }
    }

    [Theory]
    [InlineData("D0E820F0")]
    [InlineData("D2E840F0")]
    [InlineData("D5E880F0")]
    public void ThumbRejectsReservedTableBranchBits(string hex)
    {
        string path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, Convert.FromHexString(hex));
            using var image = RawImage.Load(path, 0x1000, 32, 0x1000, Architecture.Thumb, null);
            using var decoder = NeutralDisasm.For(image, null);
            Assert.False(decoder.TryDecode(0x1000, out _));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void RawArchitectureGuessObservesAlignmentDensityAndSampleLimit()
    {
        Assert.Null(ArmHeuristics.Detect([]));
        byte[] shortFile = Enumerable.Repeat((byte)0xB5, 255).ToArray();
        Assert.Null(ArmHeuristics.Detect(shortFile));
        byte[] bytes = new byte[8192];
        bytes[0] = 0xB5;
        bytes[2] = 0xEB;
        bytes[1] = 0xBD;
        Assert.Null(ArmHeuristics.Detect(bytes));
        bytes[5] = 0xB5;
        bytes[7] = 0xBD;
        Assert.Equal(Architecture.Thumb, ArmHeuristics.Detect(bytes));
        foreach (int i in new[] { 11, 15, 19, 23 }) bytes[i] = 0xEB;
        Assert.Equal(Architecture.Arm, ArmHeuristics.Detect(bytes));
        bytes[25] = 0xB5;
        Assert.Equal(Architecture.Thumb, ArmHeuristics.Detect(bytes));
        byte[] large = new byte[0x41000];
        Array.Fill(large, (byte)0xBD, 0x40000, 0x1000);
        Assert.Null(ArmHeuristics.Detect(large));
    }
}
