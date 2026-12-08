using DisasmStudio.Debug;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class DebuggerConditionTests
{
    [Theory]
    [InlineData(true, "[eax + 4]", 2UL, 4)]
    [InlineData(true, "word ptr [0 - 1]", 0xFFFFFFFFUL, 2)]
    [InlineData(false, "[rax + 4]", 0x100000002UL, 8)]
    [InlineData(false, "byte [0 - 1]", ulong.MaxValue, 1)]
    public void DereferenceUsesTheStoppedTargetsAddressWidth(bool is32, string input, ulong address, int size)
    {
        var regs = new RegisterSet { Is32 = is32 };
        regs.Add(is32 ? "eax" : "rax", 0xFFFFFFFE);
        var reads = new List<(ulong Address, int Size)>();
        var context = new EvalContext { Regs = regs, ReadMem = (va, width) => { reads.Add((va, width)); return 7; } };
        Assert.True(ConditionExpr.TryParse(input, out var expression, out var error), error);
        Assert.Equal(7UL, expression!.Evaluate(context));
        Assert.Equal((address, size), Assert.Single(reads));
    }

    [Theory]
    [InlineData("2 + 3 * 4 == 14 && (9 / 3) % 2 != 0", 1UL)]
    [InlineData("AL + ah + ax", 0x127AUL)]
    [InlineData("CF && !ZF && r8b == 15", 1UL)]
    [InlineData("(~0 >> 63) | ((1 << 64) ^ (1 >> 64))", 1UL)]
    [InlineData("3 <= 3 && 4 >= 3 && 2 < 3 && 4 > 2", 1UL)]
    [InlineData("(-1 & 3) - 1", 2UL)]
    [InlineData("1 / 0 + 9 % 0", 0UL)]
    [InlineData("0 && qword ptr [1]", 0UL)]
    [InlineData("1 || dword [1]", 1UL)]
    public void ConditionsRespectPrecedenceAliasesAndShortCircuit(string input, ulong expected)
    {
        var regs = new RegisterSet { Is32 = false };
        regs.Add("rax", 0x1234); regs.Add("r8", 0x10F); regs.Add("rflags", 1);
        var context = new EvalContext { Regs = regs, ReadMem = (_, _) => throw new InvalidOperationException("Unexpected read") };
        Assert.True(ConditionExpr.TryParse(input, out var expression, out var error), error);
        Assert.Equal(expected, expression!.Evaluate(context));
    }

    [Theory]
    [InlineData("0x")]
    [InlineData("0x10000000000000000")]
    [InlineData("18446744073709551616")]
    [InlineData("word 1")]
    [InlineData("[eax")]
    [InlineData("(eax")]
    [InlineData("eax rax")]
    [InlineData("unknown")]
    [InlineData("eax +")]
    [InlineData("@")]
    public void MalformedConditionReturnsADiagnostic(string input)
    {
        Assert.False(ConditionExpr.TryParse(input, out var expression, out var diagnostic));
        Assert.Null(expression);
        Assert.False(string.IsNullOrWhiteSpace(diagnostic));
    }

    [Fact]
    public void NarrowestExceptionPolicyWinsOnBothChances()
    {
        var filter = ExceptionFilter.CreateDefault();
        filter.Rules.Add(new ExceptionRule { CodeLow = 10, CodeHigh = 14, BreakFirstChance = false, PassToProgram = false });
        filter.SetCode(12, "first", true, true, true);
        filter.SetCode(12, "updated", true, false, false);
        Assert.Equal((false, false), filter.Decide(10, true));
        Assert.Equal((true, false), filter.Decide(14, false));
        Assert.Equal((true, false), filter.Decide(12, true));
        Assert.Equal((false, false), filter.Decide(12, false));
        Assert.Equal((true, true), filter.Decide(15, true));
        Assert.Equal((false, true), filter.Decide(0xE0434352, true));
        Assert.Equal((true, true), filter.Decide(0xE0434352, false));
    }
}
