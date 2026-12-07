using System.IO;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Windows;
using System.Windows.Threading;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using DisasmStudio.Wpf.ViewModels;
using DisasmStudio.Core.Analysis;
using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Formats;
using DisasmStudio.Core.IL;
using DisasmStudio.ManagedDebug;
using DisasmStudio.Wpf;
using DisasmStudio.Wpf.Controls;
using DisasmStudio.Wpf.Services;
using DisasmStudio.Core.Disasm.X86;
using Xunit;

[assembly: CollectionBehavior(DisableTestParallelization = true)]
namespace DisasmStudio.Wpf.Tests;

public sealed class LifecycleTests
{
    private static object? Field(object owner,string name) => owner.GetType().GetField(name,BindingFlags.Instance|BindingFlags.NonPublic)!.GetValue(owner);
    private static object? Call(object owner,string name,params object?[] args) => owner.GetType().GetMethod(name,BindingFlags.Instance|BindingFlags.NonPublic)!.Invoke(owner,args);

    [Fact]
    public Task CachedNavigationSupersedesPendingDecompilation() => Sta.Run(async () =>
    {
        using var file=new TestImage();
        var result=AnalysisEngine.Analyze(file.Image);
        var a=result.AddFunction(0x1000).Fn; var b=result.AddFunction(0x1002).Fn;
        CfgBuilder.Build(file.Image,a); CfgBuilder.Build(file.Image,b);
        var view=new DecompilerView();
        view.SetFunction(result,a); await view.PendingBuild;
        var decoder=new BlockingDecoder(file.Image,0x1002); view.LiveDecoder=decoder;
        view.SetFunction(result,b); var pending=view.PendingBuild;
        await decoder.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        view.SetFunction(result,a);
        decoder.Release.Set(); await pending.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(a.Va,Assert.IsType<DecompiledFunction>(Field(view,"_dc")).Va);
        view.Clear();
    });

    [Fact]
    public void HeadlessCallsLeaveTheCallersConsoleWriterInstalled()
    {
        var previous = Console.Out;
        using var capture = new StringWriter();
        Console.SetOut(capture);
        var installed = Console.Out;
        try
        {
            using var file = new TestImage();
            Assert.Equal(0, Headless.Run(["analyze", file.Path, "--raw", "--out", file.Path + ".txt"], true));
            Assert.Same(installed, Console.Out);
        }
        finally { Console.SetOut(previous); }
    }

    [Theory]
    [InlineData("--functons")]
    [InlineData("second-file")]
    public void InvalidCommandLineCannotPublishOutput(string argument)
    {
        using var file = new TestImage();
        string output = file.Path + ".txt";
        File.WriteAllText(output, "original");
        Assert.Equal(1, Headless.Run(["analyze", file.Path, "--raw", argument, "--out", output], false));
        Assert.Equal("original", File.ReadAllText(output));
        Assert.NotEqual(0, Headless.Run(["analyze", file.Path, "--raw", "--arch", "unknown", "--out", output], false));
        Assert.Equal("original", File.ReadAllText(output));
    }

    [Fact]
    public void ZeroCliLimitsKeepCountsAndStopAtTheRequestedRoot()
    {
        using var file = new TestImage([0xE8, 1, 0, 0, 0, 0xC3, 0xC3]);
        string output = file.Path + ".txt";
        Assert.Equal(0, Headless.Run(["analyze", file.Path, "--raw", "--json", "--out", output, "--limit", "0"], false));
        using var json = System.Text.Json.JsonDocument.Parse(File.ReadAllText(output));
        Assert.True(json.RootElement.GetProperty("counts").GetProperty("functions").GetInt32() > 0);
        Assert.Equal(0, json.RootElement.GetProperty("functions").GetArrayLength());
        Assert.Equal(0, Headless.Run(["callgraph", file.Path, "--raw", "--out", output, "--depth", "0"], false));
        Assert.Equal(2, File.ReadAllLines(output).Length);
        Assert.Equal(0, Headless.Run(["callgraph", file.Path, "--raw", "--out", output, "--depth", "1"], false));
        Assert.Contains("→", File.ReadAllText(output));
        Assert.Equal(2, Headless.Run(["analyze", file.Path, "--raw", "--out", "bad\0path"], false));
    }

    [Fact]
    public void BulkResourceExportPreservesExistingFilesAndWritesEmptyResources()
    {
        using var temp = new TestImage();
        string dir = Path.GetDirectoryName(temp.Path)!;
        File.WriteAllText(Path.Combine(dir, "existing.bin"), "keep");
        var resources = new DisasmStudio.Managed.ManagedResourceEntry[]
        {
            new("existing.bin", default, 1, () => [1]),
            new("existing.bin", default, 1, () => [2]),
            new("empty.bin", default, 0, () => []),
            new("external", default, 0, () => []) { IsEmbedded = false },
            new("CON.txt.", default, 1, () => [3]),
            new("bad", default, 1, () => throw new InvalidDataException())
        };
        Assert.Equal((4, 1), MainWindow.ExtractManagedResources(resources, dir));
        Assert.Equal("keep", File.ReadAllText(Path.Combine(dir, "existing.bin")));
        Assert.Equal(new byte[] { 1 }, File.ReadAllBytes(Path.Combine(dir, "existing_2.bin")));
        Assert.Equal(new byte[] { 2 }, File.ReadAllBytes(Path.Combine(dir, "existing_3.bin")));
        Assert.Empty(File.ReadAllBytes(Path.Combine(dir, "empty.bin")));
        Assert.True(File.Exists(Path.Combine(dir, "_CON.txt")));
        Assert.False(File.Exists(Path.Combine(dir, "external")));
        Assert.False(File.Exists(Path.Combine(dir, "bad")));
        Assert.Empty(Directory.GetFiles(dir, "*.tmp"));
    }

    [Fact]
    public async Task NativeDebuggerCanContinueItsOwnFixtureAndReportExit()
    {
        var engine = new DisasmStudio.Debug.DebuggerEngine { StopAtLoaderBreakpoint = true };
        var exit = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        int stops = 0;
        engine.StartFailed += failure => exit.TrySetException(new InvalidOperationException(failure.ToString()));
        engine.Stopped += stop =>
        {
            if (stop.Reason == DisasmStudio.Debug.StopReason.ProcessExited) return;
            Interlocked.Increment(ref stops);
            engine.Go();
        };
        engine.Exited += code => exit.TrySetResult(code);
        try
        {
            engine.Launch(Path.Combine(AppContext.BaseDirectory, "DisasmStudio.ManagedDbgHost.exe"), AppContext.BaseDirectory);
            Assert.Equal(2, await exit.Task.WaitAsync(TimeSpan.FromSeconds(20)));
            Assert.True(stops > 0);
        }
        finally { engine.Stop(); Assert.True(engine.WaitForCompletion(5000)); }
    }

    [Theory]
    [InlineData(false, 2)]
    [InlineData(true, 0)]
    public async Task ManagedHostReportsExitAfterContinueOrStop(bool stop, int expectedCode)
    {
        const string module = "DisasmStudio.ManagedDbgHost.dll";
        string target = Path.Combine(AppContext.BaseDirectory, Path.ChangeExtension(module, ".exe"));
        using var stream = File.OpenRead(Path.Combine(AppContext.BaseDirectory, module));
        using var pe = new PEReader(stream);
        int entry = pe.PEHeaders.CorHeader!.EntryPointTokenOrRelativeVirtualAddress;
        using var client = new ManagedDebugClient(target, showConsole: false);
        var exit = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        var stops = new List<MdbgEvent>();
        var errors = new List<string?>();
        client.EventReceived += ev =>
        {
            if (ev.Ev == Mdbg.Stopped)
            {
                stops.Add(ev);
                if (stop) client.StopTarget(); else client.Go();
            }
            if (ev.Ev == Mdbg.Error) errors.Add(ev.Message);
            if (ev.Ev == Mdbg.Exited) exit.TrySetResult(ev.Code);
        };
        client.Start();
        Assert.Throws<InvalidOperationException>(client.Start);
        client.Launch(target, null, AppContext.BaseDirectory, [new BpLoc(module, entry, 0, 1)]);
        int code = await exit.Task.WaitAsync(TimeSpan.FromSeconds(20));
        Assert.Empty(errors);
        Assert.Contains(stops, ev => ev.Reason == Mdbg.ReasonBreakpoint &&
            ev.Frames is { Length: > 0 } && ev.Frames[0].Token == entry && ev.Frames[0].IlOffset == 0);
        Assert.Equal(expectedCode, code); // Normal Main returns 2. The explicit Stop requests exit code 0.
    }

    [Fact]
    public Task ManagedSessionRejectsLateStopsAfterExit() => Sta.Run(async () =>
    {
        using var session = new ManagedDebugSession(Dispatcher.CurrentDispatcher, "unused", false);
        int exits = 0, stops = 0;
        session.Exited += _ => exits++;
        session.Stopped += _ => stops++;
        foreach (string name in new[] { Mdbg.Stopped, Mdbg.Exited, Mdbg.ResumeFailed, Mdbg.Stopped, Mdbg.Exited })
            Call(session, "OnEvent", new MdbgEvent { Ev = name });
        await Dispatcher.Yield(DispatcherPriority.ContextIdle);
        Assert.Equal(1, stops);
        Assert.Equal(1, exits);
        Assert.False(session.IsRunning);
        Assert.False(session.IsStopped);
        Assert.Null(session.LastStop);
    });

    [Fact]
    public Task FailedLaunchLeavesSessionStoppedAndCanReleaseItsPipe() => Sta.Run(() =>
    {
        var missing = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".exe");
        using var session = new ManagedDebugSession(Dispatcher.CurrentDispatcher, missing, false);
        Assert.Throws<System.ComponentModel.Win32Exception>(() => session.Launch("unused", null, null, null));
        Assert.False(session.IsRunning);
        Assert.Null(Field(Field(session, "_client")!, "_pipe"));
        session.Dispose();
        Assert.Throws<ObjectDisposedException>(() => session.Launch("unused", null, null, null));
        return Task.CompletedTask;
    });

    [Fact]
    public Task ManagedViewsTrackEditsAndUndoAcrossReanalysis() => Sta.Run(async () =>
    {
        using var temp = new TestImage();
        string path = temp.Path + ".dll";
        // A single empty module exercises the regular file-open path in each analysis pass.
        var metadata = new MetadataBuilder();
        metadata.AddModule(0, metadata.GetOrAddString("Fixture.dll"), metadata.GetOrAddGuid(Guid.NewGuid()), default, default);
        metadata.AddAssembly(metadata.GetOrAddString("Fixture"), new Version(1, 0, 0, 0), default, default, 0, 0);
        metadata.AddTypeDefinition(TypeAttributes.NotPublic, default, metadata.GetOrAddString("<Module>"), default,
            MetadataTokens.FieldDefinitionHandle(1),
            MetadataTokens.MethodDefinitionHandle(1));
        var builder = new ManagedPEBuilder(
            new PEHeaderBuilder(imageCharacteristics:
                Characteristics.ExecutableImage | Characteristics.Dll),
            new MetadataRootBuilder(metadata), new BlobBuilder());
        var blob = new BlobBuilder();
        builder.Serialize(blob);
        File.WriteAllBytes(path, blob.ToArray());
        using var image = PeImage.Load(path);
        var window = new MainWindow();
        try
        {
            await Analyze(window, image);
            await (Task)Field(window, "_managedLoad")!;
            Assert.NotNull(Field(window, "_managed"));
            var (clr, _) = image.DataDirectory(14);
            var header = image.ReadBytesAtVa(image.ImageBase + clr, 16);
            ulong signature = image.ImageBase + BitConverter.ToUInt32(header, 8);
            Assert.True(image.PatchVa(signature, [0]));
            async Task Refresh()
            {
                Call(window, "QueueAnalysisRefresh");
                await (Task)Call(window, "StartAnalysis", image, null, 0, false, null, null, null)!;
                await (Task)Field(window, "_managedLoad")!;
            }
            await Refresh();
            Assert.Null(Field(window, "_managed"));
            Assert.True(image.Undo());
            await Refresh();
            Assert.NotNull(Field(window, "_managed"));
        }
        finally { window.Close(); }
    });

    [Fact]
    public Task RetiredManagedSessionDropsAlreadyQueuedEvents() => Sta.Run(async () =>
    {
        using var session=new ManagedDebugSession(Dispatcher.CurrentDispatcher,"unused",false);
        int calls=0; session.Stopped+=_=>calls++; session.Exited+=_=>calls++;
        Call(session,"OnEvent",new MdbgEvent { Ev=Mdbg.Stopped });
        Call(session,"OnEvent",new MdbgEvent { Ev=Mdbg.Exited });
        session.Retire();
        await Dispatcher.Yield(DispatcherPriority.ContextIdle);
        Assert.Equal(0,calls); Assert.False(session.IsStopped);
    });

    [Fact]
    public Task FailedManagedResumeRestoresUiStop() => Sta.Run(async () =>
    {
        using var session=new ManagedDebugSession(Dispatcher.CurrentDispatcher,"unused",false);
        Call(session,"OnEvent",new MdbgEvent { Ev=Mdbg.Stopped });
        await Dispatcher.Yield(DispatcherPriority.ContextIdle);
        session.Go(); Assert.False(session.IsStopped);
        Call(session,"OnEvent",new MdbgEvent { Ev=Mdbg.ResumeFailed, Message="test failure" });
        await Dispatcher.Yield(DispatcherPriority.ContextIdle);
        Assert.True(session.IsStopped); Assert.NotNull(session.LastStop);
    });

    [Fact]
    public Task ImageReplacementWaitsForExportReader() => Sta.Run(async () =>
    {
        using var file=new TestImage(); using var replacement=new TestImage();
        var window=new MainWindow();
        try
        {
            await Analyze(window,file.Image);
            var entered=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var release=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            string output=Path.Combine(Path.GetDirectoryName(file.Path)!,"export.txt");
            Action<TextWriter,IProgress<int>,CancellationToken> exportBody=(writer,progress,token)=>
            {
                entered.SetResult(); release.Task.GetAwaiter().GetResult();
                writer.Write(file.Image.ReadBytesAtVa(0x1000,1)[0]);
            };
            var export=(Task)Call(window,"RunExport",output,"test",exportBody)!;
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await Analyze(window,replacement.Image);
            Assert.True(file.Image.BackingLength>0);
            release.SetResult(); await export;
            Assert.Equal("144",File.ReadAllText(output));
        }
        finally { window.Close(); }
    });

    [Fact]
    public Task PendingDocumentLoadBlocksDebugAndRejectsStaleCommit() => Sta.Run(async () =>
    {
        using var oldFile=new TestImage(); using var newFile=new TestImage(); var window=new MainWindow();
        try
        {
            var type=typeof(MainWindow).GetNestedType("DocumentLoad",BindingFlags.NonPublic)!;
            using var first=(IDisposable)Activator.CreateInstance(type,window)!;
            long generation=(long)type.GetProperty("Generation")!.GetValue(first)!;
            Assert.False((bool)Call(window,"CanStartDebug")!);
            using var second=(IDisposable)Activator.CreateInstance(type,window)!;
            await Analyze(window,newFile.Image);
            await (Task)Call(window,"StartAnalysis",oldFile.Image,null,0,true,null,null,generation)!;
            Assert.Same(newFile.Image,Field(window,"_image"));
        }
        finally { window.Close(); }
    });

    private static Task Analyze(MainWindow window,IBinaryImage image) => (Task)Call(window,"StartAnalysis",image,null,0,true,null,null,null)!;

    [Fact]
    public Task ByteRangeFoldsKeepTheNextCodeLabelAndRevealExactAddresses() => Sta.Run(() =>
    {
        using var file = new TestImage();
        var result = AnalysisEngine.Analyze(file.Image);
        var index = new LinearIndex();
        index.Add(0x1000);
        index.Add(0x1001, LinearLineKind.Data);
        index.Add(0x1002, LinearLineKind.Data);
        index.Add(0x1003);
        result.Linear = index;
        result.SetName(0x1003, "next_code");
        var view = new LinearDisassemblyView();

        view.SetResult(result);
        var data = Assert.IsType<ListingDataRange>(Call(view, "DataRangeAt", 1L));
        Assert.Equal("Unclassified bytes", data.Label);
        Assert.Equal(0x1003UL, data.EndVa);
        var rows = Assert.IsType<ListingRowVisibility>(Field(view, "_visibility"));
        Assert.Equal(1L, rows.HiddenCount);
        long nextCode = Assert.IsType<long>(Call(view, "DisplayIndexOfInstr", 3L));
        Assert.True(rows.ToVisible(nextCode - 1) >= 0);
        Assert.True(rows.ToVisible(nextCode) >= 0);

        view.GoToVa(0x1000, focus: false);
        Call(view, "MoveCaretByVisibleRows", 1L, false);
        Assert.Equal(0x1001UL, view.CaretVa);
        Call(view, "MoveCaretByVisibleRows", 1L, false);
        Assert.Equal(0x1003UL, view.CaretVa);

        view.GoToVa(0x1002, focus: false);
        Assert.Equal(0x1002UL, view.CaretVa);
        Assert.Equal(0L, Assert.IsType<ListingRowVisibility>(Field(view, "_visibility")).HiddenCount);

        Call(view, "ToggleCollapse", 0x1001UL, true);
        Call(view, "ToggleCollapse", 0x1000UL, false);
        rows = Assert.IsType<ListingRowVisibility>(Field(view, "_visibility"));
        Assert.Equal(nextCode - Assert.IsType<long>(Call(view, "DisplayIndexOfInstr", 0L)), rows.HiddenCount);
        view.GoToVa(0x1002, focus: false);
        Assert.Equal(0x1002UL, view.CaretVa);
        Assert.Equal(0L, Assert.IsType<ListingRowVisibility>(Field(view, "_visibility")).HiddenCount);
        view.SetResult(null);
        return Task.CompletedTask;
    });

    [Fact]
    public Task FunctionAssemblyFollowsBlockOrderAndLabelsBranchOverlaps() => Sta.Run(() =>
    {
        using var jumps = new TestImage([0xEB, 0x04, 0x90, 0xC3, 0xCC, 0xCC, 0xEB, 0xFA]);
        var result = AnalysisEngine.Analyze(jumps.Image);
        var view = new FunctionAssemblyView();
        view.ShowFunction(result, result.FunctionByVa[0x1000], 0x1000);
        var instructions = (System.Collections.IDictionary)Field(view, "_instructions")!;
        Assert.Equal(new[] { 0x1000UL, 0x1006UL, 0x1002UL, 0x1003UL }, instructions.Keys.Cast<ulong>());

        using var overlap = new TestImage([0xEB, 0xFF, 0xF3, 0x58, 0xC3]);
        var alternative = AnalysisEngine.Analyze(overlap.Image);
        view.ShowFunction(alternative, alternative.FunctionByVa[0x1000], 0x1001);
        var list = Assert.IsType<System.Windows.Controls.ListBox>(Field(view, "_listing"));
        Assert.Contains(list.Items.Cast<object>(), row =>
            ((string)row.GetType().GetProperty("Text")!.GetValue(row)!).Contains("Overlapping control-flow entry from 0x1000"));
        view.Clear();
        return Task.CompletedTask;
    });

    [Fact]
    public void RangeEvidenceLinksToThePrecedingJumpAndRelocatedPointer()
    {
        using var file = new TestImage([0xFF, 0x26, 0xB3, 0xBC, 0xC3, 0x02, 0x10, 0, 0]);
        var result = AnalysisEngine.Analyze(file.Image);
        var index = new LinearIndex();
        index.Add(0x1000);
        index.Add(0x1002, LinearLineKind.Data);
        index.Add(0x1004);
        index.Add(0x1005, LinearLineKind.PointerData);
        result.Linear = index;
        result.Xrefs.Add(0x1005, 0x1002, XrefKind.Data);
        using var decoder = NeutralDisasm.For(file.Image, result.Names);

        var evidence = ListingRangeEvidence.Read(result, decoder, new(1, 2, 0x1002, 0x1004, LinearLineKind.Data, true));
        Assert.Equal(new ListingEvidenceLink(0x1000, "Indirect jump"), evidence.Previous);
        Assert.Contains(new ListingEvidenceLink(0x1005, "Relocated pointer"), evidence.References);
    }

    [Fact]
    public Task ByteEditRebuildsDerivedAnalysis() => Sta.Run(async () =>
    {
        using var file=new TestImage(); var window=new MainWindow();
        try
        {
            await Analyze(window,file.Image);
            var before=Assert.IsType<AnalysisResult>(Field(window,"_result"));
            file.Image.PatchVa(0x1000,[0xC3]);
            Call(window,"OnHexEdited",0x1000UL);
            Assert.True((bool)Field(window,"_analysisStale")!);
            var deadline=DateTime.UtcNow.AddSeconds(10);
            while((bool)Field(window,"_analysisStale")! && DateTime.UtcNow<deadline) await Task.Delay(20);
            Assert.False((bool)Field(window,"_analysisStale")!);
            Assert.NotSame(before,Field(window,"_result"));
            var after=Assert.IsType<AnalysisResult>(Field(window,"_result"));
            var fn=after.FunctionByVa[0x1000]; CfgBuilder.Build(file.Image,fn);
            Assert.Single(fn.Blocks[0].InstrVas);
        }
        finally
        {
            typeof(MainWindow).GetField("_sessionDirty",BindingFlags.Instance|BindingFlags.NonPublic)!.SetValue(window,false);
            window.Close();
        }
    });

    [Fact]
    public Task SessionStopCancelsExportBeforePublication() => Sta.Run(async () =>
    {
        using var file=new TestImage(); var window=new MainWindow();
        var session=new DebugSession(Dispatcher.CurrentDispatcher,null);
        typeof(DisasmStudio.Debug.DebuggerEngine).GetField("_eventHeld",BindingFlags.Instance|BindingFlags.NonPublic)!.SetValue(session.Engine,true);
        typeof(DisasmStudio.Debug.DebuggerEngine).GetField("_isStopped",BindingFlags.Instance|BindingFlags.NonPublic)!.SetValue(session.Engine,true);
        typeof(MainWindow).GetField("_dbg",BindingFlags.Instance|BindingFlags.NonPublic)!.SetValue(window,session);
        typeof(MainWindow).GetField("_dbgViewLive",BindingFlags.Instance|BindingFlags.NonPublic)!.SetValue(window,true);
        var release=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            string output=Path.Combine(Path.GetDirectoryName(file.Path)!,"export.txt"); File.WriteAllText(output,"original");
            var entered=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Action<TextWriter,IProgress<int>,CancellationToken> body=(writer,progress,token)=>
            { entered.SetResult(); release.Task.GetAwaiter().GetResult(); writer.Write("incomplete"); };
            var export=(Task)Call(window,"RunExport",output,"test",body)!;
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            session.Stop(); release.SetResult(); await export;
            Assert.Equal("original",File.ReadAllText(output));
        }
        finally { release.TrySetResult(); window.Close(); }
    });

    [Fact]
    public void ManagedHostLookupSkipsCorruptAndWrongBitnessCandidates()
    {
        using var file = new TestImage();
        string baseDir = Path.Combine(Path.GetDirectoryName(file.Path)!, "src", "ui", "bin", "Debug", "app");
        string x64Dir = Directory.CreateDirectory(Path.Combine(baseDir, "mdbghost", "win-x64")).FullName;
        const string hostName = "DisasmStudio.ManagedDbgHost.exe";
        File.WriteAllBytes(Path.Combine(x64Dir, hostName), [0x4D, 0x5A]);
        string flat = Path.Combine(baseDir, hostName);
        File.Copy(Path.Combine(AppContext.BaseDirectory, "DisasmStudio.exe"), flat);
        Assert.Equal(flat, ManagedDebugHostLocator.Find(64, baseDir));
        Assert.Null(ManagedDebugHostLocator.Find(32, baseDir));
        Assert.Null(ManagedDebugHostLocator.Find(17, baseDir));
        File.WriteAllText(Path.ChangeExtension(flat, ".deps.json"), "{}");
        Assert.Null(ManagedDebugHostLocator.Find(64, baseDir));
    }

    [Fact]
    public Task ManagedBreakpointsKeepSparseIdsAndStayWithTheirDocument() => Sta.Run(async () =>
    {
        using var first = new TestImage();
        using var second = new TestImage();
        var window = new MainWindow();
        try
        {
            await Analyze(window, first.Image);
            var points = (Dictionary<int, BpLoc>)Field(window, "_managedBps")!;
            points[2] = new BpLoc("saved.dll", 20, 0, 2);
            Call(window, "OnManagedBreakpointToggle", (10, 0));
            Call(window, "OnManagedBreakpointToggle", (30, 0));
            Assert.Equal(20, points[2].Token);
            Assert.Equal(3, points.Count);
            Assert.True((bool)Field(window, "_sessionDirty")!);
            await Analyze(window, second.Image);
            Assert.Empty(points);
        }
        finally
        {
            typeof(MainWindow).GetField("_sessionDirty", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(window, false);
            window.Close();
        }
    });

    [Fact]
    public Task StaleEmulationCannotEditReplacementDocument() => Sta.Run(async () =>
    {
        using var first = new TestImage();
        using var second = new TestImage();
        var window = new MainWindow();
        try
        {
            await Analyze(window, first.Image);
            var source = (AnalysisResult)Field(window, "_result")!;
            var binding = Call(window, "CaptureEmulationSource", source);
            var execution = new EmulationResult();
            execution.MemoryWrites[0x1000] = 0xCC;
            execution.Branches.Add(new BranchFold(0x1000, true));
            await Analyze(window, second.Image);
            Assert.Equal(false, Call(window, "ApplyEmulationPatch", binding, execution));
            Assert.Equal(false, Call(window, "ApplyEmulationComments", binding, execution));
            var current = (AnalysisResult)Field(window, "_result")!;
            Assert.False(current.Comments.ContainsKey(0x1000));
            Assert.False(first.Image.IsDirty);
            Assert.False(second.Image.IsDirty);
        }
        finally { window.Close(); }
    });

    [Fact]
    public Task EmulationCanPatchOnlyItsStaticImageAndLiveCommentsExpireAtResume() => Sta.Run(async () =>
    {
        using var file = new TestImage();
        var window = new MainWindow();
        var session = new DebugSession(Dispatcher.CurrentDispatcher, null);
        var active = typeof(MainWindow).GetField("_dbg", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var stopped = typeof(DisasmStudio.Debug.DebuggerEngine).GetField("_isStopped", BindingFlags.Instance | BindingFlags.NonPublic)!;
        try
        {
            await Analyze(window, file.Image);
            var result = (AnalysisResult)Field(window, "_result")!;
            var edit = new EmulationResult();
            edit.MemoryWrites[0x1000] = 0xCC;
            active.SetValue(window, session);
            stopped.SetValue(session.Engine, true);
            var live = Call(window, "CaptureEmulationSource", result);
            Assert.Equal(true, Call(window, "IsCurrentEmulation", live));
            Assert.Equal(false, Call(window, "ApplyEmulationPatch", live, edit));
            Assert.False(file.Image.IsDirty);
            stopped.SetValue(session.Engine, false);
            Assert.Equal(false, Call(window, "IsCurrentEmulation", live));
            stopped.SetValue(session.Engine, true);
            typeof(DisasmStudio.Debug.DebuggerEngine).GetField("_stopGeneration", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(session.Engine, 1L);
            Assert.Equal(false, Call(window, "ApplyEmulationComments", live, edit));
            active.SetValue(window, null);
            Assert.Equal(true, Call(window, "ApplyEmulationPatch", Call(window, "CaptureEmulationSource", result), edit));
            Assert.Equal(0xCC, file.Image.ReadByteAtOffset(0));
            Assert.True(file.Image.CanUndo);
        }
        finally
        {
            active.SetValue(window, null);
            session.Stop();
            typeof(MainWindow).GetField("_sessionDirty", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(window, false);
            window.Close();
        }
    });

    [Fact]
    public Task LoopCommentIncludesBothObservedOutcomes() => Sta.Run(async () =>
    {
        using var file = new TestImage(Convert.FromHexString("B90200000083E90175FBC3"));
        var window = new MainWindow();
        try
        {
            await Analyze(window, file.Image);
            var result = (AnalysisResult)Field(window, "_result")!;
            var execution = DisasmStudio.Core.IL.Decompiler.Emulate(result.FunctionByVa[0x1000], result);
            Assert.Equal(new[] { true, false }, execution.Branches.Where(b => b.Va == 0x1008).Select(b => b.Taken));
            Assert.Equal(true, Call(window, "ApplyEmulationComments", Call(window, "CaptureEmulationSource", result), execution));
            Assert.Equal("observed both outcomes (emulated)", result.Comments[0x1008]);
        }
        finally
        {
            typeof(MainWindow).GetField("_sessionDirty", BindingFlags.Instance | BindingFlags.NonPublic)!.SetValue(window, false);
            window.Close();
        }
    });

    [Fact]
    public Task ClearingEntropyDataRestoresTheEmptyFrame() => Sta.Run(async () =>
    {
        var prior = RenderOptions.ProcessRenderMode;
        try
        {
            RenderOptions.ProcessRenderMode = RenderMode.SoftwareOnly;
            using var file = new TestImage(Enumerable.Range(0, 256).Select(i => (byte)i).ToArray());
            var graph = new EntropyView();
            var frames = new List<byte[]>();
            foreach (var data in new EntropyData?[] { null, EntropyData.Build(file.Image), null })
            {
                graph.SetData(data);
                graph.Measure(new Size(96, 48));
                graph.Arrange(new Rect(0, 0, 96, 48));
                graph.UpdateLayout();
                var bitmap = new RenderTargetBitmap(96, 48, 96, 96, PixelFormats.Pbgra32);
                bitmap.Render(graph);
                var pixels = new byte[96 * 48 * 4];
                bitmap.CopyPixels(pixels, 96 * 4, 0);
                frames.Add(pixels);
                await Task.Delay(250);
            }
            Assert.False(frames[0].SequenceEqual(frames[1]));
            Assert.Equal(frames[0], frames[2]);
        }
        finally { RenderOptions.ProcessRenderMode = prior; }
    });

    private sealed class BlockingDecoder(IBinaryImage image,ulong blockAt) : IInstructionDecoder
    {
        public TaskCompletionSource Entered { get; }=new(TaskCreationOptions.RunContinuationsAsynchronously);
        public ManualResetEventSlim Release { get; }=new(false);
        private readonly Disassembler _decoder=new(image);
        public bool TryDecodeAt(ulong va,out Instruction instruction)
        {
            if(va==blockAt) { Entered.TrySetResult(); if(!Release.Wait(TimeSpan.FromSeconds(5))) throw new TimeoutException(); }
            return _decoder.TryDecodeAt(va,out instruction);
        }
    }
    private sealed class TestImage : IDisposable
    {
        public string Path { get; }
        public RawImage Image { get; }
        public TestImage(byte[]? bytes = null)
        {
            string dir=System.IO.Path.Combine(System.IO.Path.GetTempPath(),"DisasmStudio.Tests",Guid.NewGuid().ToString("N")); Directory.CreateDirectory(dir);
            Path=System.IO.Path.Combine(dir,"test.bin"); File.WriteAllBytes(Path,bytes ?? [0x90,0xC3,0x90,0xC3]); Image=RawImage.Load(Path,0x1000,64);
        }
        public void Dispose() { Image.Dispose(); Directory.Delete(System.IO.Path.GetDirectoryName(Path)!,true); }
    }
    private static class Sta
    {
        private static readonly TaskCompletionSource<Dispatcher> Ready=new(TaskCreationOptions.RunContinuationsAsynchronously);
        static Sta()
        {
            var thread=new Thread(() =>
            {
                try { var app=new App { ShutdownMode=ShutdownMode.OnExplicitShutdown }; app.InitializeComponent(); Ready.SetResult(Dispatcher.CurrentDispatcher); Dispatcher.Run(); }
                catch(Exception ex) { Ready.TrySetException(ex); }
            }) { IsBackground=true };
            thread.SetApartmentState(ApartmentState.STA); thread.Start();
        }
        public static async Task Run(Func<Task> action)
        {
            var dispatcher=await Ready.Task.WaitAsync(TimeSpan.FromSeconds(10));
            var done=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _ = dispatcher.BeginInvoke(new Action(async () => { try { await action(); done.SetResult(); } catch(Exception ex) { done.SetException(ex); } }));
            await done.Task.WaitAsync(TimeSpan.FromSeconds(30));
        }
    }
}
