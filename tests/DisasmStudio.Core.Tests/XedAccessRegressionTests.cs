using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Disasm.X86;
using DisasmStudio.Debug;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class XedAccessRegressionTests
{
    private static Instruction Decode(string hex, int bits = 64)
    {
        var bytes = Convert.FromHexString(hex);
        var decoder = Decoder.Create(bits, new ByteArrayCodeReader(bytes));
        decoder.IP = 0x1000;
        decoder.Decode(out var ins);
        Assert.False(ins.IsInvalid);
        Assert.Equal(bytes.Length, ins.Length);
        return ins;
    }

    [Theory]
    [InlineData("0FAE20", OpAccess.ReadWrite)]
    [InlineData("480FAE20", OpAccess.ReadWrite)]
    [InlineData("0FAE30", OpAccess.ReadWrite)]
    [InlineData("480FAE30", OpAccess.ReadWrite)]
    [InlineData("0FC720", OpAccess.Write)] // XSAVEC replaces the header
    public void ReportsSaveAreaHeaderAccess(string hex, OpAccess expected)
    {
        var ins = Decode(hex);
        Assert.Equal(expected, ins.GetOpAccess(0));
        Assert.Equal(0, ins.MemorySize.Bytes); // CPUID and enabled components determine size.
    }

    [Theory]
    [InlineData("C4E269900408")]
    [InlineData("C4E2E9900408")]
    [InlineData("C4E269910408")]
    [InlineData("C4E2E9910408")]
    [InlineData("C4E269920408")]
    [InlineData("C4E2E9920408")]
    [InlineData("C4E269930408")]
    [InlineData("C4E2E9930408")]
    public void Avx2GatherUsesOldDestinationOnlyForInactiveLanes(string hex)
    {
        var ins = Decode(hex);
        Assert.Equal(OpAccess.CondReadWrite, ins.GetOpAccess(0));
        Assert.Equal(OpAccess.Read, ins.GetOpAccess(1));
        Assert.Equal(OpAccess.ReadWrite, ins.GetOpAccess(2));
        Assert.Contains(ins.Op0Register, ins.GetReadRegisters());
        Assert.Contains(ins.Op0Register, ins.GetWrittenRegisters());
        Assert.Contains(ins.GetOpRegister(2), ins.GetWrittenRegisters());
    }

    [Theory]
    [InlineData("0F0FC1A7", OpAccess.ReadWrite)] // PFRSQIT1 refines the destination estimate
    [InlineData("0F0FC197", OpAccess.Write)] // PFRSQRT takes its estimate from the source
    [InlineData("0F0FC1BB", OpAccess.Write)] // PSWAPD swaps halves of the source
    public void ThreeDNowReportsDestinationDependency(string hex, OpAccess access)
    {
        var ins = Decode(hex);
        Assert.Equal(access, ins.GetOpAccess(0));
        Assert.Equal(access == OpAccess.ReadWrite, ins.GetReadRegisters().Contains(Register.MM0));
        Assert.Contains(Register.MM1, ins.GetReadRegisters());
    }

    [Theory]
    [InlineData(64, "F3410FAEF2", Register.R10)]
    [InlineData(64, "F36764D598AEF7", Register.R23D)]
    [InlineData(32, "F30FAEF3", Register.EBX)]
    [InlineData(32, "67F30FAEF3", Register.BX)]
    public void UmonitorExposesSelectedAddressRegister(int bits, string hex, Register reg)
    {
        var ins = Decode(hex, bits);
        Assert.Equal(Mnemonic.Umonitor, ins.Mnemonic);
        Assert.Equal(1, ins.OpCount);
        Assert.Equal(reg, ins.Op0Register);
        Assert.Equal(reg, Assert.Single(ins.GetReadRegisters()));
        Assert.Empty(ins.GetWrittenRegisters());
    }

    [Theory]
    [InlineData("660F01CC", 32)]
    [InlineData("660F01CC", 64)]
    [InlineData("660F01CF", 64)]
    public void ModuleCallsHaveNoLocalBranchTarget(string hex, int bits)
    {
        var ins = Decode(hex, bits);
        Assert.Equal(FlowControl.Call, ins.FlowControl);
        Assert.Equal(0, ins.OpCount);
        Assert.Null(FlowAnalysis.DirectBranchTarget(ins));
        Assert.False(FlowAnalysis.IsDirectCall(ins));
        Assert.False(FlowAnalysis.IsBlockTerminator(ins));
    }

    [Fact]
    public void MemoryFormClearsShadowStackBusyToken()
    {
        var ins = Decode("F30FAE30");
        Assert.Equal(Mnemonic.Clrssbsy, ins.Mnemonic);
        Assert.Equal(8, ins.MemorySize.Bytes);
        Assert.Equal(OpAccess.ReadWrite, ins.GetOpAccess(0));
        Assert.Contains(Register.SSP, ins.GetWrittenRegisters());
    }

    [Theory]
    [InlineData("660F18C5", Register.BP)]
    [InlineData("0F18FF", Register.EDI)]
    [InlineData("480F18FF", Register.RDI)]
    public void RegisterHintSelectorIsNotAnOperand(string hex, Register expected)
    {
        var ins = Decode(hex);
        Assert.True(ins.IsNop);
        Assert.Equal(1, ins.OpCount);
        Assert.Equal(expected, ins.Op0Register);
        Assert.Empty(ins.GetReadRegisters());
        Assert.Empty(ins.GetWrittenRegisters());
    }

    [Theory]
    [InlineData("0FFF1E")]
    [InlineData("0FB9C1")]
    public void UndefinedInstructionsDecodeModRmWithoutReadingIt(string hex)
    {
        var ins = Decode(hex);
        Assert.Equal(FlowControl.Exception, ins.FlowControl);
        Assert.Equal(2, ins.OpCount);
        Assert.Empty(ins.GetReadRegisters());
        Assert.Empty(ins.GetWrittenRegisters());
    }

    [Theory]
    [InlineData("660FAE30", Mnemonic.Clwb)]
    [InlineData("660FAE38", Mnemonic.Clflushopt)]
    [InlineData("0FAE38", Mnemonic.Clflush)]
    [InlineData("0F0138", Mnemonic.Invlpg)]
    public void AddressOperandsDesignateTheAffectedLineOrPage(string hex, Mnemonic name)
    {
        var ins = Decode(hex);
        Assert.Equal(name, ins.Mnemonic);
        Assert.Equal(1, ins.MemorySize.Bytes);
        Assert.Contains(Register.RAX, ins.GetReadRegisters());
        if (name == Mnemonic.Invlpg) Assert.Equal(OpAccess.NoMemAccess, ins.GetOpAccess(0));
    }

    [Theory]
    [InlineData(32, "0F05", "", "ECX")]
    [InlineData(32, "0F07", "ECX", "")]
    [InlineData(64, "0F07", "ECX R11", "")]
    [InlineData(64, "480F07", "R11 RCX", "")]
    [InlineData(32, "0F34", "", "ESP")]
    [InlineData(64, "670F34", "", "RSP")]
    [InlineData(32, "0F35", "ECX EDX", "ESP")]
    [InlineData(64, "0F35", "ECX EDX", "RSP")]
    [InlineData(64, "480F35", "RCX RDX", "RSP")]
    [InlineData(32, "0F01C5", "EAX EBX ECX EDX", "EAX EBX ECX EDX")]
    [InlineData(64, "670F01C5", "EAX RBX RCX RDX", "EAX RBX RCX RDX")]
    [InlineData(64, "F30F3AF0C000", "EAX", "")]
    [InlineData(32, "0F37", "EAX EBX", "EAX")]
    [InlineData(64, "0F01D4", "EAX", "")]
    [InlineData(64, "C6F812", "", "EAX")]
    [InlineData(64, "0F01FC", "RAX", "")]
    [InlineData(64, "670F01FC", "EAX", "")]
    [InlineData(32, "670F01DA", "AX", "")]
    [InlineData(64, "670F01DF", "EAX ECX", "")]
    [InlineData(64, "F30F01EA", "SSP", "")]
    [InlineData(64, "F20F01C6", "RCX RDI RSI", "RCX")]
    [InlineData(64, "F30F01C6", "RCX RDI RSI", "RCX")]
    [InlineData(64, "0F01C7", "RBX RCX", "RAX")]
    [InlineData(64, "660F01CF", "RAX", "RAX")]
    [InlineData(64, "660F01CE", "RAX", "RAX")]
    [InlineData(64, "F30F01EC", "RSP", "RSP")]
    [InlineData(64, "F20F01CA", "RSP", "RIP RSP")]
    [InlineData(64, "F30F01CA", "RSP", "CS RIP RSP SS")]
    [InlineData(64, "F30F01FF", "RAX", "EAX")]
    [InlineData(32, "F20F01FF", "EAX ECX EDX", "EAX")]
    [InlineData(64, "67F20F01FF", "EAX ECX EDX", "EAX")]
    [InlineData(64, "F30F01FE", "RAX RCX RDX", "EAX")]
    [InlineData(64, "F20F01FE", "RAX RCX", "EAX")]
    public void ReportsImplicitGeneralRegisters(int bits, string hex, string reads, string writes)
    {
        var ins = Decode(hex, bits);
        static string Names(IEnumerable<Register> regs) =>
            string.Join(" ", regs.Distinct().Select(r => r.ToString()).Order(StringComparer.Ordinal));
        Assert.Equal(reads, Names(ins.GetReadRegisters()));
        Assert.Equal(writes, Names(ins.GetWrittenRegisters()));
    }

    [Theory]
    [InlineData(64, "6762F27508E4549804", "rax", "rbx", 0x14)]
    [InlineData(32, "67894004", "ebx", "esi", 0x08)] // [bx+si+4]
    [InlineData(64, "C4E271E4549804", "rax", "rbx", 0x200000014)]
    public void ResolvesWrittenMemoryFromSnapshotRegisterAliases(int bits, string hex, string bas, string index, long expected)
    {
        var ins = Decode(hex, bits);
        var regs = new RegisterSet { Is32 = bits == 32 };
        regs.Add(bas, bits == 32 ? 0xFFFFFFFCUL : 0x1FFFFFFFCUL);
        regs.Add(index, bits == 32 ? 8UL : 5UL);
        Assert.True(WriteTarget.TryResolve(ins, regs, out ulong ea, out _));
        Assert.Equal((ulong)expected, ea);
    }

    [Theory]
    [InlineData("8903", 0x3456)] // base register and absent index
    [InlineData("89042578563412", 0x12345678)] // absolute disp32 and no address registers
    [InlineData("890500000000", 0x1006)] // RIP-relative target already includes NextIP
    public void ResolvesStoresWithoutAnIndex(string hex, ulong expected)
    {
        var regs = new RegisterSet { Is32 = false };
        regs.Add("rbx", 0x3456);
        Assert.True(WriteTarget.TryResolve(Decode(hex), regs, out var ea, out var size));
        Assert.Equal(expected, ea);
        Assert.Equal(4, size);
    }

    [Theory]
    [InlineData("8903")] // missing base
    [InlineData("8B03")] // scalar memory read
    [InlineData("648903")] // FS selector without its base
    [InlineData("62F27D49A00408")] // scatter has no single scalar index
    [InlineData("F30FAEF0")] // monitor does not write
    public void RejectsUnresolvableOrReadOnlyWriteTargets(string hex)
    {
        var ins = Decode(hex);
        var regs = new RegisterSet { Is32 = false };
        if (hex != "8903") regs.Add("rbx", 3);
        regs.Add("rax", 0x1000);
        Assert.False(WriteTarget.TryResolve(ins, regs, out _, out _));
    }
}

