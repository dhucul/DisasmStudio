using System.Numerics;
using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Disasm.X86;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class X86RemainingDisassemblyPathTests
{
    private static Instruction Decode(string hex)
    {
        var bytes = Convert.FromHexString(hex);
        var decoder = Decoder.Create(64, new ByteArrayCodeReader(bytes));
        decoder.Decode(out var ins);
        Assert.False(ins.IsInvalid);
        Assert.Equal(bytes.Length, ins.Length);
        return ins;
    }

    [Theory]
    [InlineData("D50050", Mnemonic.Push, false)]
    [InlineData("D50850", Mnemonic.Push, true)]
    [InlineData("D5005F", Mnemonic.Pop, false)]
    [InlineData("D5085F", Mnemonic.Pop, true)]
    public void Rex2StackHintsAtOpcodeBoundaries(string hex, Mnemonic mnemonic, bool hint)
    {
        var ins = Decode(hex);
        Assert.Equal(mnemonic, ins.Mnemonic);
        Assert.Equal(hint, ins.HasStackAccelerationHint);
    }

    [Theory]
    [InlineData("664190", Register.AX, Register.R8W)]
    [InlineData("4190", Register.EAX, Register.R8D)]
    [InlineData("4990", Register.RAX, Register.R8)]
    [InlineData("D50190", Register.EAX, Register.R8D)]
    [InlineData("D51090", Register.EAX, Register.R16D)]
    [InlineData("D51990", Register.RAX, Register.R24)]
    public void ExtendedOpcode90ReadsAndWritesBothRegisters(string hex, Register accumulator, Register extended)
    {
        var ins = Decode(hex);
        Assert.Equal(Mnemonic.Xchg, ins.Mnemonic);
        Assert.Equal(2, ins.OpCount);
        Assert.Equal(OpAccess.ReadWrite, ins.GetOpAccess(0));
        Assert.Equal(OpAccess.ReadWrite, ins.GetOpAccess(1));
        Assert.Contains(accumulator, new[] { ins.Op0Register, ins.Op1Register });
        Assert.Contains(extended, new[] { ins.Op0Register, ins.Op1Register });
        Assert.Equal(RflagsBits.None, ins.RflagsModified);
    }

    [Theory]
    [InlineData("4890", Mnemonic.Nop)]
    [InlineData("D50890", Mnemonic.Nop)]
    [InlineData("F390", Mnemonic.Pause)]
    [InlineData("F34190", Mnemonic.Pause)]
    public void Opcode90AliasesHaveNoRegisterEffects(string hex, Mnemonic mnemonic)
    {
        var ins = Decode(hex);
        Assert.Equal(mnemonic, ins.Mnemonic);
        Assert.Equal(0, ins.OpCount);
        Assert.Empty(ins.GetWrittenRegisters());
    }

    [Theory]
    [InlineData("C5444AF1")] // KADDW cannot select K8-K15
    [InlineData("C4627B49C8")] // TILEZERO cannot select TMM8-TMM15
    [InlineData("D50040")]
    [InlineData("D5007F00")]
    [InlineData("D500A00000000000000000")]
    [InlineData("D500EB00")]
    [InlineData("D58031")]
    [InlineData("D5808F00000000")]
    [InlineData("40D50050")]
    [InlineData("6206944095C6")] // BSRMOVF with R extending the fixed BSR0 field
    [InlineData("6286944095C6")] // BSRMOVF with R' extending the same field
    public void ReservedPrefixesAndOpcodeGroupsAreRejected(string hex)
    {
        var decoder = Decoder.Create(64, new ByteArrayCodeReader(Convert.FromHexString(hex)));
        decoder.Decode(out var ins);
        Assert.True(ins.IsInvalid);
    }

    [Theory]
    [InlineData("C4E271921C90", Register.XMM2)]
    [InlineData("C4E275921C90", Register.YMM2)]
    [InlineData("62F27D49921C90", Register.ZMM2)]
    public void GatherKeepsTheEncodedIndexWidth(string hex, Register index)
    {
        var ins = Decode(hex);
        Assert.Equal(Mnemonic.Vgatherdps, ins.Mnemonic);
        Assert.Equal(index, ins.MemoryIndex);
        Assert.Equal(Register.RAX, ins.MemoryBase);
        Assert.Equal(4, ins.MemoryIndexScale);
    }

    [Theory]
    [InlineData("0F1A1C48", Register.BND3)]
    [InlineData("0F1A2448", Register.None)]
    public void BoundsLoadOnlyNamesArchitecturalBoundsRegisters(string hex, Register expected)
    {
        var ins = Decode(hex);
        if (expected == Register.None)
            Assert.NotEqual(Mnemonic.Bndldx, ins.Mnemonic);
        else
        {
            Assert.Equal(Mnemonic.Bndldx, ins.Mnemonic);
            Assert.Equal(expected, ins.Op0Register);
        }
    }

    [Fact]
    public void FixedBsrFieldAcceptsUnextendedRegisterEncoding()
    {
        var ins = Decode("6296944095C6");
        Assert.Equal(Mnemonic.Bsrmovf, ins.Mnemonic);
        Assert.Contains(Register.BSR0, ins.GetWrittenRegisters());
    }

    [Fact]
    public void MaskPairWritesAreCheckedForEveryDestination()
    {
        for (int reg = 0; reg < 8; reg++)
        {
            var ins = Decode($"62F25F0868{0xC1 | reg << 3:X2}");
            Assert.Equal(Mnemonic.Vp2Intersectd, ins.Mnemonic);
            Assert.Equal(new[] { (Register)((int)Register.K0 + reg), (Register)((int)Register.K0 + (reg ^ 1)) }, ins.GetWrittenRegisters());
        }
    }

    [Theory]
    [InlineData("6202FD18C8F7", Mnemonic.Vexp2Pd, 64)]
    [InlineData("62F17E281000", Mnemonic.Vmovss, 16)]
    public void EncodedLengthAndEffectiveVectorWidth(string hex, Mnemonic mnemonic, int width)
    {
        var ins = Decode(hex);
        Assert.Equal(mnemonic, ins.Mnemonic);
        Assert.Equal(width, ins.Op0Register.GetSize());
    }

    [Theory]
    [InlineData("640FBE0424", Register.FS)]
    [InlineData("650FBE4500", Register.GS)]
    [InlineData("260FBE4500", Register.SS)]
    [InlineData("360FBE00", Register.DS)]
    public void ModRmMemorySelectsEffectiveSegment(string hex, Register segment) =>
        Assert.Equal(segment, Decode(hex).MemorySegment);

    [Fact]
    public void ConditionalJumpEvaluationAndMinimalFlagChangeAgreeWithTruthTable()
    {
        // For each opcode pair, the odd opcode negates the even opcode.
        // Each state index packs CF, PF, ZF, SF and OF into bits 0 through 4.
        ulong[] states = new ulong[32];
        bool[,] taken = new bool[16, 32];
        for (int i = 0; i < states.Length; i++)
        {
            bool carry = (i & 1) != 0, parity = (i & 2) != 0, zero = (i & 4) != 0;
            bool sign = (i & 8) != 0, overflow = (i & 16) != 0;
            states[i] = 0x8000_0202UL | (carry ? 1UL : 0) | (parity ? 4UL : 0)
                | (zero ? 64UL : 0) | (sign ? 128UL : 0) | (overflow ? 2048UL : 0);
            bool[] positive = [overflow, carry, zero, carry || zero, sign, parity,
                sign != overflow, zero || sign != overflow];
            for (int op = 0; op < 16; op++)
                taken[op, i] = positive[op / 2] ^ ((op & 1) != 0);
        }

        string[] descriptions = ["OF", "CF", "ZF", "CF/ZF", "SF", "PF", "SF/OF", "ZF/SF/OF"];
        for (int op = 0; op < 16; op++)
        {
            var condition = Decode($"{0x70 + op:X2}00").ConditionCode;
            Assert.True(JccEval.CanToggle(condition));
            Assert.Equal(descriptions[op / 2], JccEval.FlipDescription(condition));
            for (int i = 0; i < states.Length; i++)
            {
                Assert.Equal(taken[op, i], JccEval.Evaluate(condition, states[i]));
                ulong toggled = JccEval.FlipToInvert(condition, states[i]);
                int next = Array.IndexOf(states, toggled);
                Assert.InRange(next, 0, 31);
                Assert.NotEqual(taken[op, i], taken[op, next]);
                int minimum = Enumerable.Range(0, 32).Where(j => taken[op, j] != taken[op, i])
                    .Min(j => BitOperations.PopCount(states[j] ^ states[i]));
                Assert.Equal(minimum, BitOperations.PopCount(states[i] ^ toggled));
            }
        }
    }

    [Theory]
    [InlineData(ConditionCode.None)]
    [InlineData(ConditionCode.t)]
    [InlineData(ConditionCode.f)]
    public void UnsupportedConditionsPreserveFlags(ConditionCode condition)
    {
        Assert.False(JccEval.CanToggle(condition));
        Assert.Null(JccEval.Evaluate(condition, ulong.MaxValue));
        Assert.Equal(ulong.MaxValue, JccEval.FlipToInvert(condition, ulong.MaxValue));
        Assert.Empty(JccEval.FlipDescription(condition));
    }

    [Theory]
    [InlineData("C0C020")]
    [InlineData("C0C820")]
    [InlineData("C0D009")]
    [InlineData("66C1D811")]
    [InlineData("C0E020")]
    [InlineData("C0F020")]
    [InlineData("C0E820")]
    [InlineData("C0F820")]
    [InlineData("0FA4C820")]
    [InlineData("480FACC840")]
    public void ZeroEffectiveShiftCountsPreserveFlags(string hex) =>
        Assert.Equal(RflagsBits.None, Decode(hex).RflagsModified);
}
