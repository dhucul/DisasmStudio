using System.Collections;
using System.Reflection;
using System.Runtime.InteropServices;
using DisasmStudio.Core.Analysis;
using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Export;
using DisasmStudio.Core.Formats;
using DisasmStudio.Core.IL;
using DisasmStudio.Debug;
using DisasmStudio.Debug.Unpacking;
using DisasmStudio.Core.Disasm.X86;
using Xunit;
using Architecture = DisasmStudio.Core.Formats.Architecture;

namespace DisasmStudio.Core.Tests;

public sealed class LogicAuditTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "DisasmStudio.Tests", Guid.NewGuid().ToString("N"));
    public LogicAuditTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { Directory.Delete(_dir, true); }
    private RawImage Image(byte[] bytes, int bits = 64, ulong address = 0x1000, Architecture arch = Architecture.X64)
    {
        string path = Path.Combine(_dir, Guid.NewGuid() + ".bin"); File.WriteAllBytes(path, bytes);
        return RawImage.Load(path, address, bits, address, arch, null);
    }
    [Theory]
    [InlineData("83F8027313", 2)]             // cmp eax,2; jae default
    [InlineData("83F8027713", 3)]             // cmp eax,2; ja default
    [InlineData("83F8007313", 0)]             // no unsigned index is below zero
    [InlineData("83F902771383F8018BC1", 3)]   // EAX receives the checked ECX after an unrelated comparison
    [InlineData("83F902731383F8018BC1", 2)]
    public void SwitchUsesTheGuardOnTheValueReachingTheDispatch(string prefix, int count)
    {
        byte[] bytes = Enumerable.Repeat((byte)0xCC, 64).ToArray();
        var code = Convert.FromHexString(prefix + "FF248530100000");
        code.CopyTo(bytes, 0);
        for (int i = 0; i < 4; i++)
        {
            bytes[24 + i] = 0xC3;
            BitConverter.GetBytes(0x1018 + i).CopyTo(bytes, 48 + i * 4);
        }
        using var image = Image(bytes, 32, arch: Architecture.X86);
        var result = AnalysisEngine.Analyze(image);
        var site = 0x1000UL + (ulong)prefix.Length / 2;
        Assert.Equal(Enumerable.Range(0, count).Select(i => 0x1018UL + (uint)i),
            result.JumpTables.GetValueOrDefault(site) ?? []);
    }

    [Fact]
    public void SwitchRecoveryAcceptsAnEmptyListing()
    {
        // VA zero is also the listing's sentinel for an invalid row.
        byte[] bytes = Convert.FromHexString("FF248510000000C3C3CCCCCCCCCCCCCC0700000008000000");
        using var image = Image(bytes, 32, 0, Architecture.X86);
        Assert.False(JumpTableRecovery.TryRecover(image, new LinearIndex(), new Disassembler(image),
            image.EntryVa, out var targets));
        Assert.Empty(targets);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RelativeSwitchRequiresTheComputedDestinationAtTheJump(bool overwrite)
    {
        byte[] bytes = Enumerable.Repeat((byte)0xCC, 80).ToArray();
        // RBX = table base; RAX = signed table[RCX]; RAX += RBX.
        Convert.FromHexString("488D1D390000004863048B4801D8").CopyTo(bytes, 0);
        int jump = 14;
        if (overwrite) { bytes[jump++] = 0x31; bytes[jump++] = 0xC0; }  // xor eax,eax
        bytes[jump] = 0xFF; bytes[jump + 1] = 0xE0;
        bytes[32] = bytes[33] = 0xC3;
        BitConverter.GetBytes(-32).CopyTo(bytes, 64);
        BitConverter.GetBytes(-31).CopyTo(bytes, 68);
        using var image = Image(bytes);
        var linear = new LinearIndex();
        foreach (int offset in new[] { 0, 7, 11, 14 }) linear.Add(image.EntryVa + (uint)offset);
        if (overwrite) linear.Add(image.EntryVa + (uint)jump);
        bool recovered = JumpTableRecovery.TryRecover(image, linear, new Disassembler(image),
            image.EntryVa + (uint)jump, out var targets);
        Assert.Equal(!overwrite, recovered);
        Assert.Equal(overwrite ? Array.Empty<ulong>() : new ulong[] { 0x1020, 0x1021 }, targets);
    }

    [Fact]
    public void KernelAddressSurvivesAnalysisAndListingRepair()
    {
        const ulong address = 0xFFFF800000001000;
        using var image = Image([0x90, 0xC3, 0xCC, 0xCC], address: address);
        var result = AnalysisEngine.Analyze(image);
        var repaired = result.Linear.CloneWithRegion(address, address + 1, [address]);
        Assert.Equal(address, repaired.VaAt(0));
        Assert.True(repaired.IsReachableCodeAt(0));
        Assert.Equal(address + 1, repaired.VaAt(1));
        Assert.Equal(address + 2, repaired.VaAt(repaired.IndexOf(address + 2)));
        Assert.True(repaired.IsDataAt(repaired.IndexOf(address + 2)));
    }

    private static RegExpr R(Register r) => new(X86Model.FromRegister(r));
    private static LiftedFunction Function(params Stmt[] statements)
    {
        var block = new LiftedBlock { Start = 0x1000, Out = [] }; block.Stmts.AddRange(statements);
        var fn = new LiftedFunction { Va = 0x1000, Name = "test", Blocks = [block] }; fn.ByStart[block.Start] = block; return fn;
    }
    private static LiftedFunction Lift(IBinaryImage image)
    {
        var fn = new Function { Va = image.EntryVa, Name = "test" }; CfgBuilder.Build(image, fn);
        return new Lifter(image, new Dictionary<ulong, string>(), new Dictionary<ulong, ulong[]>()).Lift(fn);
    }

    [Fact]
    public void FailedNativeResumePreservesDiagnosticsAndOutputPaths()
    {
        Assert.False(DisasmStudio.Debug.Native.TryResumeThread(IntPtr.Zero, out int error));
        Assert.NotEqual(0, error);
        var result = new DisasmStudio.Debug.Unpacking.NonInvasiveDumpResult(true, 0, 64, 0, 0, 0, 0, 0, 0,
            null, "saved.bin", null, "capture complete\n");
        Assert.Same(result, result.WithResumeStatus(123, 0, null));
        var messages = new List<string>();
        var failed = result.WithResumeStatus(123, unchecked((int)0xC0000008), messages.Add);
        Assert.False(failed.Ok);
        Assert.Equal("saved.bin", failed.OutputPath);
        Assert.Contains("C0000008", failed.Error);
        Assert.Contains(Assert.Single(messages), failed.Log);
        Assert.Contains("capture complete", failed.Log);
        var priorFailure = result with { Ok = false, Error = "capture failed" };
        Assert.Contains("capture failed", priorFailure.WithResumeStatus(123, -1, null).Error);
    }

    [Fact]
    public void X86FrameLocalsStayLocalAndArgumentsFollowStackOrder()
    {
        using var image = Image([
            0x55, 0x89, 0xE5,                    // push ebp; mov ebp,esp
            0x8B, 0x45, 0x10,                    // mov eax,[ebp+0x10]
            0x03, 0x45, 0x08,                    // add eax,[ebp+8]
            0x89, 0x45, 0xFC,                    // mov [ebp-4],eax (disp8)
            0x8B, 0x85, 0xFC, 0xFF, 0xFF, 0xFF,  // mov eax,[ebp-4] (disp32)
            0xC9, 0xC3], 32, arch: Architecture.X86);
        var result = AnalysisEngine.Analyze(image);
        var fn = Decompiler.Decompile(result.FunctionByVa[image.EntryVa], result);
        string signature = string.Concat(fn.PseudoC[0].Tokens.Select(t => t.Text));
        Assert.EndsWith("(int arg_8, int arg_10) {", signature);
        Assert.Contains(fn.PseudoC, line => string.Concat(line.Tokens.Select(t => t.Text)) == "int var_4;");
    }

    [Theory]
    [InlineData(32, false)] // [ebp-4]
    [InlineData(64, true)]  // address override: [ebp-4] in 64-bit code
    [InlineData(64, false)] // [rbp-4]
    public void BasedDisplacementUsesEffectiveAddressWidth(int bits, bool addressOverride)
    {
        byte[] load = [0x8B, 0x45, 0xFC, 0xC3];
        using var image = Image(addressOverride ? [0x67, .. load] : load, bits,
            arch: bits == 64 ? Architecture.X64 : Architecture.X86);
        var stmt = Assert.IsType<AssignStmt>(Lift(image).Blocks[0].Stmts[0]);
        var addr = Assert.IsType<LoadExpr>(stmt.Src).Addr;
        if (addressOverride)
        {
            var widen = Assert.IsType<UnaryExpr>(addr);
            Assert.Equal(UnOp.ZeroExtend, widen.Op);
            Assert.Equal(8, widen.Width);
            addr = widen.E;
        }
        var address = Assert.IsType<BinExpr>(addr);
        Assert.Equal(addressOverride ? 4 : bits / 8, address.Width);
        Assert.Equal(-4, Assert.IsType<Const>(address.R).Value);
    }

    [Fact]
    public void X86AbsoluteLoadKeepsUnsignedAddress()
    {
        using var image = Image([0xA1, 0xFC, 0xFF, 0xFF, 0xFF, 0xC3], 32, arch: Architecture.X86);
        var stmt = Assert.IsType<AssignStmt>(Lift(image).Blocks[0].Stmts[0]);
        Assert.Equal(0xFFFFFFFCL, Assert.IsType<Const>(Assert.IsType<LoadExpr>(stmt.Src).Addr).Value);
    }

    [Fact]
    public void RegisterCopiesKeepOneCastAndPreserveSignExtension()
    {
        using var image = Image([
            0x0F, 0xBE, 0xD1, // movsx edx,cl
            0x89, 0xD0,       // mov eax,edx
            0xC3], 32, arch: Architecture.X86);
        var result = AnalysisEngine.Analyze(image);
        var fn = Decompiler.Decompile(result.FunctionByVa[image.EntryVa], result);
        Assert.Contains(fn.PseudoC, line =>
            string.Concat(line.Tokens.Select(t => t.Text)) == "return (uint32_t)(int8_t)(cl);");
    }

    [Fact]
    public void OverlappingInstructionStreamsMeetAtTheirActualSuccessor()
    {
        // jne enters the immediate of mov eax,0x90909090. Both paths reach ret.
        using var image = Image([0x75, 1, 0xB8, 0x90, 0x90, 0x90, 0x90, 0xC3]);
        var fn = new Function { Va = image.EntryVa, Name = "overlap" };
        CfgBuilder.Build(image, fn);
        var direct = Assert.Single(fn.Blocks, b => b.Start == 0x1002);
        var alternate = Assert.Single(fn.Blocks, b => b.Start == 0x1003);
        Assert.Single(direct.InstrVas);
        Assert.Equal(4, alternate.InstrVas.Count);
        Assert.Equal(new CfgEdge(0x1007, EdgeKind.FallThrough), Assert.Single(direct.Out));
        Assert.Equal(Assert.Single(direct.Out), Assert.Single(alternate.Out));
    }

    [Theory]
    [InlineData("equal", true)]
    [InlineData("carry", true)]
    [InlineData("taken", true)]
    [InlineData("repeated", true)]
    [InlineData("masked-shift", true)]
    [InlineData("wide-shift", false)]
    [InlineData("sub-zero", true)]
    [InlineData("sub-zero-value", false)]
    [InlineData("unknown", false)]
    [InlineData("call", false)]
    [InlineData("join", false)]
    public void OversizedGraphsOnlyDropProvenImpossiblePaths(string setup, bool recover)
    {
        byte[] prefix = setup switch
        {
            "equal" => [0x31, 0xC0, 0x75, 6], // xor eax,eax; jne large
            "carry" => [0x85, 0xC0, 0x72, 6], // test eax,eax; jb large
            "taken" => [0xF9, 0x72, 2, 0xEB, 6], // stc; jb small; jmp large
            "repeated" => [0x73, 2, 0x73, 6], // jae small; jae large
            "masked-shift" => [0xF8, 0xC0, 0xE1, 32, 0x72, 6], // clc; shl cl,32; jb large
            "wide-shift" => [0xF8, 0x48, 0xC1, 0xE0, 32, 0x72, 6], // a 64-bit shift by 32 changes CF
            "sub-zero" => [0x83, 0xE8, 0, 0x70, 6], // sub eax,0; jo large
            "sub-zero-value" => [0x83, 0xE8, 0, 0x74, 6], // ZF still depends on eax
            "unknown" => [0x72, 6],
            "call" => [0xF8, 0xE8, 2, 0, 0, 0, 0x72, 6], // returning call loses CF
            _ => [0x74, 3, 0xF9, 0xEB, 1, 0xF8, 0x72, 6], // both stc and clc reach jb
        };
        var bytes = new List<byte>(prefix) { 0xB8, 42, 0, 0, 0, 0xC3 };
        for (int i = 0; i < 6010; i++) bytes.AddRange([0x74, 0]);
        bytes.Add(0xC3);
        using var image = Image(bytes.ToArray());
        var analysis = AnalysisEngine.Analyze(image);
        var fn = analysis.FunctionByVa[image.EntryVa];
        var dc = Decompiler.Decompile(fn, analysis);
        var lines = dc.PseudoC.Select(l => string.Concat(l.Tokens.Select(t => t.Text))).ToList();
        Assert.True(fn.Blocks.Count > 6000); // keep the full analysis graph available to other views
        if (recover)
        {
            Assert.Contains("return 0x2A;", lines);
            Assert.DoesNotContain(lines, line => line.Contains("goto"));
            Assert.Contains(Decompiler.DecompileToCompilableC(fn, analysis),
                line => string.Concat(line.Tokens.Select(t => t.Text)) == "return 0x2A;");
        }
        else Assert.Contains("too large", Assert.Single(lines));
    }

    [Fact]
    public void SmallGraphsOnlyRemoveImpossibleExternalEdges()
    {
        foreach (bool known in new[] { false, true })
        {
            using var image = Image([known ? (byte)0xF8 : (byte)0x90, 0x72, 0x40, 0xC3]);
            var analysis = AnalysisEngine.Analyze(image);
            var decompiled = Decompiler.Decompile(analysis.FunctionByVa[image.EntryVa], analysis);
            bool hasExternal = decompiled.PseudoC.Any(l => l.Tokens.Any(t => t.Text == "loc_1043"));
            Assert.Equal(!known, hasExternal);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void BoundedSwitchPreservesEverySelector(bool sharedDestination)
    {
        // Start with a mov immediate overlapping the true entry so the initial sweep misses cmp.
        byte[] bytes = new byte[0x30];
        new byte[] { 0xB8, 0x83, 0xF8, 3, 0x77, 7, 0xFF, 0x24, 0x85, 0x20, 0x10, 0, 0,
            0xC3, 0xC3, 0xC3 }.CopyTo(bytes, 0);
        uint[] cases = [0x100E, 0x100E, sharedDestination ? 0x100Eu : 0x100Fu, 0x100E];
        for (int i = 0; i < cases.Length; i++) BitConverter.GetBytes(cases[i]).CopyTo(bytes, 0x20 + i * 4);
        string path = Path.Combine(_dir, "switch.bin");
        File.WriteAllBytes(path, bytes);
        using var image = RawImage.Load(path, 0x1000, 32, 0x1001, Architecture.X86, null);
        var aligned = new LinearIndex();
        foreach (ulong va in new ulong[] { 0x1001, 0x1004, 0x1006 }) aligned.Add(va);
        Assert.True(JumpTableRecovery.TryRecover(image, aligned, new Disassembler(image), 0x1006, out var fromSweep));
        Assert.Equal(cases.Select(t => (ulong)t), fromSweep);
        var analysis = AnalysisEngine.Analyze(image);
        Assert.Equal(cases.Select(t => (ulong)t), analysis.JumpTables[0x1006]);
        var fn = analysis.FunctionByVa[image.EntryVa];
        var decompiled = Decompiler.Decompile(fn, analysis);
        Assert.Equal(4, decompiled.PseudoC.Count(l => l.Tokens.Any(t => t.Text == "case")));
        Assert.Equal(cases.Distinct().Count(), fn.Blocks.Single(b => b.Start == 0x1006).Out.Count);
    }

    [Fact]
    public void IndirectReentryCanReachBothOutcomesOfTheSameBranch()
    {
        using var image = Image([
            0xB8, 0x0B, 0x10, 0, 0,    // mov eax,0x100B
            0x85, 0xC9, 0x74, 2,       // test ecx,ecx; jz 0x100B
            0xFF, 0xE0,                // jmp eax (re-enters 0x100B with ZF clear)
            0x75, 6,                   // jne second return
            0xB8, 1, 0, 0, 0, 0xC3,    // mov eax,1; ret
            0xB8, 2, 0, 0, 0, 0xC3], 32, arch: Architecture.X86);
        var analysis = AnalysisEngine.Analyze(image);
        var fn = Decompiler.Decompile(analysis.FunctionByVa[image.EntryVa], analysis);
        var lines = fn.PseudoC.Select(l => string.Concat(l.Tokens.Select(t => t.Text))).ToArray();
        Assert.Contains("return 1;", lines);
        Assert.Contains("return 2;", lines);
    }

    [Fact]
    public void IndirectExitKeepsRegisterWriteInConditionalArm()
    {
        using var image = Image([
            0x85, 0xC9, 0x74, 7,    // test ecx,ecx; jz ret
            0xBA, 42, 0, 0, 0,      // mov edx,42
            0xFF, 0xE0, 0xC3], 32, arch: Architecture.X86); // jmp eax; ret
        var analysis = AnalysisEngine.Analyze(image);
        var fn = Decompiler.Decompile(analysis.FunctionByVa[image.EntryVa], analysis);
        var lines = fn.PseudoC.Select(l => string.Concat(l.Tokens.Select(t => t.Text))).ToList();
        int write = lines.IndexOf("edx = 0x2A;");
        Assert.True(write >= 0 && write < lines.IndexOf("goto *(eax);"));
    }

    [Fact]
    public void AddressOverrideWrapsBeforeWideningLeaResult()
    {
        using var image = Image([
            0x31, 0xC0,                      // xor eax,eax
            0x67, 0x48, 0x8D, 0x40, 0xFC,    // lea rax,[eax-4]
            0xBA, 0xFC, 0xFF, 0xFF, 0xFF,    // mov edx,0xFFFFFFFC
            0x48, 0x39, 0xD0, 0x74, 1,       // cmp rax,rdx; je second ret
            0xC3, 0xC3]);
        var low = Lift(image);
        var mid = MediumLifter.Transform(low, image, ArchModel.For(image));
        Assert.True(Assert.Single(IlEmulator.Run(low, image).Branches).Taken);
        Assert.True(Assert.Single(IlEmulator.Run(mid, image).Branches).Taken);
    }

    [Fact]
    public void FlagsUseValuesAtCompareNotAtBranch()
    {
        using var image = Image([0xB8,0,0,0,0,0x83,0xF8,0,0xB8,1,0,0,0,0x74,1,0xC3,0xC3]);
        var low = Lift(image);
        Assert.True(Assert.Single(IlEmulator.Run(low, image).Branches).Taken);
        var mid = MediumLifter.Transform(low, image, ArchModel.For(image));
        Assert.True(Assert.Single(IlEmulator.Run(mid, image).Branches).Taken);
    }

    [Fact]
    public void SignExtendingMovePreservesNegativeByte()
    {
        using var image = Image([0xB8,0x80,0,0,0,0x0F,0xBE,0xC0,0x83,0xF8,0x80,0x74,1,0xC3,0xC3]);
        Assert.True(Assert.Single(IlEmulator.Run(Lift(image), image).Branches).Taken);
    }

    [Fact]
    public void PartialRegisterSubstitutionPreservesParent()
    {
        using var image = Image([0xC3]);
        var low = Function(new AssignStmt { Dest=R(Register.EAX), Src=new Const(0x123400,4) },
            new AssignStmt { Dest=R(Register.AL), Src=new Const(0x56,1) },
            new AssignStmt { Va=3, Dest=R(Register.EBX), Src=new BinExpr(BinOp.Add,R(Register.EAX),new Const(0,4),4) },
            new ReturnStmt { Value=R(Register.EBX) });
        var mid = MediumLifter.Transform(low,image,ArchModel.For(image));
        // The transformed return must still depend on the merged register, not on the last byte literal.
        Assert.IsNotType<Const>(Assert.IsType<ReturnStmt>(mid.Blocks[0].Stmts[^1]).Value);
        Assert.Equal(0x123456, IlEmulator.Run(low,image).Values[3].Value);
        var ret = Assert.IsType<ReturnStmt>(mid.Blocks[0].Stmts[^1]);
        mid.Blocks[0].Stmts.Insert(mid.Blocks[0].Stmts.Count-1,new AssignStmt { Va=4, Dest=R(Register.ECX), Src=new BinExpr(BinOp.Add,ret.Value!,new Const(0,4),4) });
        Assert.Equal(0x123456,IlEmulator.Run(mid,image).Values[4].Value);
    }

    [Fact]
    public void HighByteReadAndWriteUseBitOffsetEight()
    {
        using var image = Image([0xB8,0x34,0x12,0,0,0xB4,0x56,0x83,0xC0,0,0xC3]);
        Assert.Equal(0x5634, IlEmulator.Run(Lift(image),image).Values[0x1007].Value);
    }

    [Fact]
    public void SelfReferentialAssignmentIsNotSubstitutedAgain()
    {
        using var image = Image([0xC3]);
        var low = Function(new AssignStmt { Dest=R(Register.EAX), Src=new BinExpr(BinOp.Add,R(Register.EAX),new Const(1,4),4) },
            new ReturnStmt { Value=R(Register.EAX) });
        var mid = MediumLifter.Transform(low,image,ArchModel.For(image));
        Assert.Equal(R(Register.EAX),Assert.IsType<ReturnStmt>(mid.Blocks[0].Stmts[^1]).Value);
        Assert.Single(mid.Blocks[0].Stmts.OfType<AssignStmt>());
    }

    [Theory]
    [InlineData(0)] [InlineData(1)] [InlineData(2)]
    public void UnknownMemoryEffectsNeverReviveOriginalBytes(int effect)
    {
        using var image = Image(Enumerable.Repeat((byte)0x41,32).ToArray());
        Stmt unknown = effect switch {
            0 => new AssignStmt { Dest=new LoadExpr(new Const(0x1010,8),1), Src=R(Register.CL) },
            1 => new AssignStmt { Dest=new LoadExpr(R(Register.RCX),1), Src=new Const(1,1) },
            _ => new CallStmt { Call=new CallExpr(new Const(0x2000,8),[],null) }
        };
        var low = Function(unknown,new AssignStmt { Va=2, Dest=R(Register.EAX), Src=new LoadExpr(new Const(0x1010,8),1) },new ReturnStmt());
        Assert.False(IlEmulator.Run(low,image).Values.ContainsKey(2));
    }

    [Theory]
    [InlineData(1,8,0)] [InlineData(2,16,0)] [InlineData(4,32,1)] [InlineData(8,64,1)]
    public void ShiftCountsAndFoldingAgree(int width,int count,long expected)
    {
        using var image=Image([0xC3]);
        var low=Function(new AssignStmt { Va=1,Dest=R(Register.RAX),Src=new BinExpr(BinOp.Shl,new Const(1,width),new Const(count,4),width) },new ReturnStmt { Value=R(Register.RAX) });
        Assert.Equal(expected,IlEmulator.Run(low,image).Values[1].Value);
        var mid=MediumLifter.Transform(low,image,ArchModel.For(image));
        Assert.Equal(expected,Assert.IsType<Const>(Assert.IsType<ReturnStmt>(mid.Blocks[0].Stmts[^1]).Value).Value);
    }

    [Fact]
    public void ConstantAdditionWrapsToDestinationWidth()
    {
        using var image=Image([0xC3]);
        var low=Function(new AssignStmt { Dest=R(Register.EAX),Src=new BinExpr(BinOp.Add,new Const(0xFFFFFFFF,4),new Const(1,4),4) },new ReturnStmt { Value=R(Register.EAX) });
        var mid=MediumLifter.Transform(low,image,ArchModel.For(image));
        Assert.Equal(0,Assert.IsType<Const>(Assert.IsType<ReturnStmt>(mid.Blocks[0].Stmts[^1]).Value).Value);
    }

    [Fact]
    public void ZeroIsAValid8051Entry()
    {
        using var image=Image([0x74,1,0x22],16,0,Architecture.I8051);
        Assert.True(AnalysisEngine.Analyze(image).FunctionByVa.ContainsKey(0));
    }

    [Fact]
    public void InvalidatingAnalysisRebuildsPatchedCfg()
    {
        using var image=Image([0x75,1,0x90,0xC3]);
        var analysis=AnalysisEngine.Analyze(image);
        var fn=analysis.FunctionByVa[0x1000]; CfgBuilder.Build(image,fn);
        Assert.Equal(2,fn.Blocks[0].Out.Count);
        image.PatchVa(0x1000,[0xEB]); analysis.InvalidateCode(); CfgBuilder.Build(image,fn);
        Assert.Single(fn.Blocks[0].Out);
        Assert.Equal(EdgeKind.Jump,fn.Blocks[0].Out[0].Kind);
    }

    [Fact]
    public async Task ExhaustedUnpackerCompletesWithoutWaitingForAnotherStop()
    {
        var session=new UnpackSession("unused",new UnpackOptions(OepMethod.TailJumpScan,null,false,Path.Combine(_dir,"out.exe")));
        typeof(UnpackSession).GetMethod("OnStopped",BindingFlags.Instance|BindingFlags.NonPublic)!.Invoke(session,[new StopInfo(StopReason.EntryPoint,1,0,0)]);
        var completion=(TaskCompletionSource<UnpackResult>)typeof(UnpackSession).GetField("_tcs",BindingFlags.Instance|BindingFlags.NonPublic)!.GetValue(session)!;
        Assert.True(completion.Task.IsCompletedSuccessfully);
        Assert.False((await completion.Task).Ok);
    }

    [Fact]
    public void BulkBreakpointsPreserveExistingSoftwareAndTemporaryTraps()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var page=new TestMemory(); var eng=page.Engine;
        Assert.True(eng.TrySetBreakpoint(page.Va+16));
        Assert.True(eng.SetTemporaryBreakpoint(page.Va+24));
        Assert.Single(eng.SetBreakpoints([page.Va+32]));
        Assert.Equal(0xCC,page.ByteAt(16)); Assert.Equal(0xCC,page.ByteAt(24)); Assert.Equal(0xCC,page.ByteAt(32));
    }

    [Fact]
    public void LivePatchPreservesTrapAndSurvivesRemoval()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var page=new TestMemory(); var eng=page.Engine; ulong va=page.Va+16;
        Assert.True(eng.TrySetBreakpoint(va)); Assert.True(eng.WriteMemory(va,[0xC3]));
        Assert.Equal(0xCC,page.ByteAt(16)); Assert.Equal(0xC3,eng.ReadMemory(va,1)[0]);
        eng.RemoveBreakpoint(va); Assert.Equal(0xC3,page.ByteAt(16));
    }

    [Fact]
    public void ResumeClaimsStopOnceAndInspectionsDelayIt()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var page=new TestMemory(); var eng=page.Engine;
        using (var inspection=eng.TryAcquireInspection()) { Assert.NotNull(inspection); Assert.False(eng.TryResume(ResumeMode.Go)); }
        Assert.True(eng.TryResume(ResumeMode.Go)); Assert.False(eng.TryResume(ResumeMode.StepInto));
        Assert.False(eng.IsStopped); Assert.False(eng.WriteMemory(page.Va,[0xC3])); Assert.Empty(eng.ReadMemory(page.Va,1));
        Assert.Equal(0x90,page.ByteAt(0));
    }

    [Theory]
    [InlineData(false)] [InlineData(true)]
    public void MemoryStepReprotectsEveryPageAndCompletesUserRearm(bool matchingWatch)
    {
        if (!OperatingSystem.IsWindows()) return;
        using var memory=new TestMemory(8192); var eng=memory.Engine;
        Assert.True(eng.TrySetBreakpoint(memory.Va+16));
        typeof(DebuggerEngine).GetMethod("DisarmAddr",BindingFlags.Instance|BindingFlags.NonPublic)!.Invoke(eng,[memory.Va+16]);
        Assert.True(eng.TrySetMemoryBreakpoint(memory.Va,8192,MemAccess.Write));
        Native.VirtualProtectEx(new IntPtr(-1),memory.Va,8192,Native.PAGE_EXECUTE_READWRITE,out _);
        var stepType=typeof(DebuggerEngine).GetNestedType("MemStepState",BindingFlags.NonPublic)!;
        var steps=(IDictionary)Field(eng,"_memStep");
        steps[(uint)1]=Activator.CreateInstance(stepType,BindingFlags.Instance|BindingFlags.Public|BindingFlags.NonPublic,null,
            [new HashSet<ulong>{memory.Va,memory.Va+4096},matchingWatch,memory.Va,memory.Va,1,Array.Empty<IntPtr>()],null)!;
        var userSteps=(IDictionary)Field(eng,"_stepping");
        userSteps[(uint)1]=Activator.CreateInstance(typeof(DebuggerEngine).GetNestedType("StepState",BindingFlags.NonPublic)!,memory.Va+16,true)!;
        StopInfo? stopped=null; eng.Stopped+=s=>stopped=s;
        var ev=new Native.DEBUG_EVENT { dwDebugEventCode=Native.EXCEPTION_DEBUG_EVENT,dwThreadId=1,
            Exception=new Native.EXCEPTION_DEBUG_INFO { ExceptionRecord=new Native.EXCEPTION_RECORD { ExceptionCode=Native.EXCEPTION_SINGLE_STEP } } };
        typeof(DebuggerEngine).GetMethod("HandleException",BindingFlags.Instance|BindingFlags.NonPublic)!.Invoke(eng,[ev,Native.DBG_CONTINUE]);
        Assert.Empty(steps); Assert.Empty(userSteps);
        Assert.Equal(matchingWatch?StopReason.MemoryBreakpoint:StopReason.Step,stopped!.Value.Reason);
        Assert.Equal(0xCC,memory.ByteAt(16));
        foreach(ulong va in new[]{memory.Va,memory.Va+4096}) {
            Native.VirtualQueryEx(new IntPtr(-1),va,out var mbi,(nuint)Marshal.SizeOf<Native.MEMORY_BASIC_INFORMATION>());
            Assert.NotEqual(Native.PAGE_EXECUTE_READWRITE,mbi.Protect);
        }
    }

    [Fact]
    public void WholeProgramExportsUseSuppliedLiveDecoder()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var memory=new TestMemory(); using var image=Image([0x90,0xC3]);
        var eng=memory.Engine;
        typeof(DebuggerEngine).GetProperty(nameof(DebuggerEngine.ImageBase))!.SetValue(eng,memory.Va);
        eng.WriteMemory(memory.Va,[0x90,0xC3]);
        var result=LiveAnalysis.Build(eng,AnalysisEngine.Analyze(image)).Result;
        using var writer=new StringWriter();
        SourceExporter.WriteAsm(writer,result,decoder:new LiveDisassembler(eng));
        Assert.Contains("nop",writer.ToString()); Assert.Contains("ret",writer.ToString()); Assert.DoesNotContain("??",writer.ToString());
        writer.GetStringBuilder().Clear(); SourceExporter.WriteC(writer,result,decoder:new LiveDisassembler(eng));
        Assert.DoesNotContain("no code recovered",writer.ToString()); Assert.Contains("return",writer.ToString());
    }

    private static object Field(object target,string field)=>target.GetType().GetField(field,BindingFlags.Instance|BindingFlags.NonPublic)!.GetValue(target)!;
    private sealed class TestMemory : IDisposable
    {
        [DllImport("kernel32.dll")] private static extern IntPtr VirtualAlloc(IntPtr address,nuint size,uint type,uint protect);
        [DllImport("kernel32.dll")] private static extern bool VirtualFree(IntPtr address,nuint size,uint type);
        private readonly IntPtr _page;
        public ulong Va=>(ulong)_page.ToInt64();
        public DebuggerEngine Engine { get; }=new() { SmcTrackingEnabled=false };
        public TestMemory(int length=4096)
        {
            _page=VirtualAlloc(IntPtr.Zero,(nuint)length,0x3000,0x40); Assert.NotEqual(IntPtr.Zero,_page);
            Marshal.Copy(Enumerable.Repeat((byte)0x90,length).ToArray(),0,_page,length);
            foreach(var (name,value) in new (string,object)[]{("_proc",new IntPtr(-1)),("_eventHeld",true),("_isStopped",true)})
                typeof(DebuggerEngine).GetField(name,BindingFlags.Instance|BindingFlags.NonPublic)!.SetValue(Engine,value);
        }
        public byte ByteAt(int offset)=>Marshal.ReadByte(_page,offset);
        public void Dispose()=>VirtualFree(_page,0,0x8000);
    }
}
