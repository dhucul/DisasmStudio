using System.IO;
using System.Reflection.PortableExecutable;
using DisasmStudio.ManagedDebug;
using DisasmStudio.Wpf.Services;

namespace DisasmStudio.Wpf.Diagnostics;

/// <summary>Hidden self-test for the managed (.NET) source-level debug path: drives the REAL
/// <see cref="ManagedDebugClient"/> (the same code the Run button uses) against a .NET assembly — locate the
/// host, launch, arm a breakpoint at the entry method, hit it, report the frame/locals, continue to exit.
/// Prints to the launching terminal and exits. Reproduces the GUI Run flow without a window.</summary>
internal static class ManagedDebugSmoke
{
    public static int Run(string path)
    {
        StreamWriter? file = null;
        try { file = new StreamWriter(Path.Combine(Path.GetTempPath(), "ds_smoke_mdbg.txt"), append: false) { AutoFlush = true }; }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        using var log = file;
        var gate = new object();
        void Line(string text)
        {
            lock (gate)
            {
                Console.WriteLine(text);
                log?.WriteLine(text);
            }
        }

        // Accept either the managed .dll or the apphost .exe; the managed module is the .dll.
        string dll = path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(Path.ChangeExtension(path, ".dll"))
            ? Path.ChangeExtension(path, ".dll")! : path;
        if (!File.Exists(dll)) { Line($"not found: {dll}"); return 2; }

        int epToken;
        try
        {
            using var fs = File.OpenRead(dll);
            using var pe = new PEReader(fs);
            var cor = pe.PEHeaders.CorHeader;
            if (cor is null) { Line($"{Path.GetFileName(dll)} is not a managed assembly (no COR header)."); return 2; }
            epToken = cor.EntryPointTokenOrRelativeVirtualAddress;
        }
        catch (Exception ex) { Line("PE read failed: " + ex.Message); return 2; }

        string module = Path.GetFileName(dll);
        Line($"entry method token = 0x{epToken:X8} in {module}");
        if ((epToken & 0xFF000000) != 0x06000000)   // table byte must be 0x06 (MethodDef)
            Line($"WARNING: entry token 0x{epToken:X8} is not a MethodDef (0x06……) — a library with no entry point can't be launched.");

        // Same target/bitness/host selection as MainWindow.StartManagedDebug.
        string exe = Path.ChangeExtension(dll, ".exe");
        string target; string? args = null; int bitness;
        if (File.Exists(exe)) { target = exe; bitness = PeBitness(exe) ?? 64; }
        else { target = "dotnet"; args = $"\"{dll}\""; bitness = 64; }
        bool framework = !File.Exists(Path.ChangeExtension(dll, ".runtimeconfig.json"));   // no runtimeconfig ⇒ .NET Framework
        if (framework && target == "dotnet") { Line("refusing: a .NET Framework library (no .exe) can't be launched (mirrors StartManagedDebug)."); return 2; }
        string? host = ManagedDebugHostLocator.Find(bitness);
        Line($"launch target = {target}{(args is null ? "" : " " + args)}");
        Line($"bitness = {bitness}  framework = {framework}  host = {host ?? "<NOT FOUND>"}");
        if (host is null)
        {
            Line("FAIL: managed-debug host exe not found for this bitness (build/publish DisasmStudio.ManagedDbgHost).");
            return 3;
        }

        var sw = System.Diagnostics.Stopwatch.StartNew();
        void Log(string m) => Line($"  [{sw.ElapsedMilliseconds,6}ms] {m}");

        using var client = new ManagedDebugClient(host, showConsole: false);
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int stops = 0, modules = 0, pid = 0; bool exited = false, hitEntry = false; string? err = null;
        client.EventReceived += ev =>
        {
            switch (ev.Ev)
            {
                case Mdbg.Launched: pid = ev.Pid; Log($"launched pid={pid}"); break;
                case Mdbg.ModuleLoaded: modules++; if (modules <= 6) Log($"module {ev.Module}"); break;
                case Mdbg.Stopped:
                    stops++;
                    var top = ev.Frames is { Length: > 0 } fr ? fr[0] : null;
                    hitEntry |= ev.Reason == Mdbg.ReasonBreakpoint && top is not null && top.Token == epToken
                        && top.IlOffset == 0 && string.Equals(top.Module, module, StringComparison.OrdinalIgnoreCase);
                    string detail = string.IsNullOrEmpty(ev.Message) ? "" : $"  «{ev.Message}»";
                    Log($"STOPPED {ev.Reason} top={(top is null ? "-" : $"{top.Module}!0x{top.Token:X8}+IL{top.IlOffset}")} locals={ev.Locals?.Length}{detail}");
                    client.Go();
                    break;
                case Mdbg.Exited: Log($"EXITED code={ev.Code}"); exited = true; done.TrySetResult(); break;
                case Mdbg.Error: err = ev.Message; Log($"ERROR {ev.Message}"); done.TrySetResult(); break;
            }
        };

        client.Start();
        client.Launch(target, args, Path.GetDirectoryName(dll), [new BpLoc(module, epToken, 0, 1)], framework);

        // Ask this particular debug session to stop a long-running fixture. A delayed lookup
        // by numeric PID could otherwise select a different process after an early exit.
        if (!done.Task.Wait(TimeSpan.FromSeconds(3)) && Volatile.Read(ref pid) != 0)
            client.StopTarget();
        if (!done.Task.Wait(TimeSpan.FromSeconds(87)))
            Log("TIMEOUT: no exit within 90s");

        Log("disposing client…");
        var dsw = System.Diagnostics.Stopwatch.StartNew();
        client.Dispose();
        Log($"client.Dispose() returned after {dsw.ElapsedMilliseconds}ms");

        Line($"\nstops={stops} hitEntry={hitEntry} exited={exited} error={err ?? "(none)"}  total={sw.ElapsedMilliseconds}ms");
        return exited && hitEntry && err is null ? 0 : 1;
    }

    private static int? PeBitness(string path)
    {
        try
        {
            using var fs = File.OpenRead(path);
            using var pe = new PEReader(fs);
            return pe.PEHeaders.PEHeader?.Magic == PEMagic.PE32Plus ? 64 : 32;
        }
        catch { return null; }
    }
}
