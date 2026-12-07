using System.Diagnostics;
using Microsoft.Win32.SafeHandles;
using System.IO;
using System.Runtime.InteropServices;
using DisasmStudio.ManagedDebug;

namespace DisasmStudio.ManagedDbgHost;

/// <summary>
/// The out-of-process managed debugger drives ICorDebug for one
/// target process and turns callbacks into <see cref="MdbgEvent"/>s. Launches suspended, registers for
/// runtime startup, attaches, arms source-level breakpoints (method token + IL offset) as modules load, and
/// on a stop reports the managed call stack (module + token + IL offset per frame) so the app can map each
/// frame back to a decompiled C# line. The host process bitness matches the target (chosen by the app).
/// </summary>
internal sealed class ManagedDebugEngine
{
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool TerminateProcess(SafeProcessHandle process, uint exitCode);
    private const uint ProcessTerminate = 0x0001;
    private readonly Action<MdbgEvent> _emit;
    private ICorDebug? _cordebug; // Retain the debugger and its callback for the lifetime of this host process.
    private ICorDebugController? _process;
    private ManagedDebugCallback? _callback;
    private Process? _osProc;
    private SafeProcessHandle? _terminateHandle;
    private readonly TaskCompletionSource<Process?> _targetReady = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _exiting;
    private int _pid;

    private readonly object _gate = new();
    private readonly ManualResetEvent _lifecycleRequested = new(false);
    private volatile bool _stopRequested;
    private ICorDebugController? _stoppedController;   // non-null while the target is stopped
    private long _stopGeneration;
    private ICorDebugThread? _stoppedThread;

    private readonly Dictionary<string, ICorDebugModule> _modules = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<ICorDebugModule, IMetaDataImport> _metadataImports = new(ReferenceEqualityComparer.Instance);
    private readonly List<BpLoc> _pending = [];                          // breakpoints not yet armed (module not loaded)
    private readonly Dictionary<int, ICorDebugFunctionBreakpoint> _armed = [];   // id -> live breakpoint
    private readonly HashSet<int> _cancelledBpIds = [];

    public ManagedDebugEngine(Action<MdbgEvent> emit)
    {
        _emit = emit;
    }

    // ---- lifecycle ----

    public void Launch(string target, string? args, string? cwd, BpLoc[]? pending, bool framework)
    {
        if (_stopRequested) return;
        if (pending is { Length: > 0 }) lock (_gate) _pending.AddRange(pending);

        string cmdline = string.IsNullOrEmpty(args) ? Quote(target) : $"{Quote(target)} {args}";
        string workdir = cwd ?? Path.GetDirectoryName(target) ?? Environment.CurrentDirectory;

        if (framework) { LaunchFramework(target, cmdline, workdir); return; }

        (int ProcessId, nint ResumeHandle) proc;
        try
        {
            proc = DbgShim.CreateSuspended(cmdline, workdir);
        }
        catch (Exception ex) when (ex.HResult == unchecked((int)0x800702E4)   // ERROR_ELEVATION_REQUIRED
                                   || (ex.Message?.Contains("0x800702E4", StringComparison.OrdinalIgnoreCase) ?? false))
        {
            // The target's manifest asks for administrator rights, but this host (and DisasmStudio) is not
            // elevated. CreateProcess can't elevate — the app must relaunch elevated. Signal that, don't crash.
            _emit(new MdbgEvent { Ev = Mdbg.Error, Message = "ELEVATION_REQUIRED" });
            return;
        }
        RememberTarget(proc.ProcessId);
        if (_stopRequested)
        {
            try { Marshal.ThrowExceptionForHR(DbgShim.CloseResumeHandle(proc.ResumeHandle)); }
            finally { KillTarget(); }
            return;
        }
        if (_detachRequested)
        {
            try { Marshal.ThrowExceptionForHR(DbgShim.ResumeProcess(proc.ResumeHandle)); }
            finally { Marshal.ThrowExceptionForHR(DbgShim.CloseResumeHandle(proc.ResumeHandle)); }
            return;
        }

        ICorDebug? cordebug = null;
        int startupResult = unchecked((int)0x80004005);
        Exception? callbackError = null;
        using var ready = new AutoResetEvent(false);
        DbgShim.StartupCallback startup = (pointer, _, result) =>
        {
            startupResult = result;
            try
            {
                if (pointer != 0 && result == 0)
                    cordebug = (ICorDebug)Marshal.GetObjectForIUnknown(pointer);
            }
            catch (Exception ex) { callbackError = ex; }
            finally { ready.Set(); }
        };
        nint token = 0;
        try
        {
            try
            {
                // Register before resuming so the CLR can't finish starting before we're listening.
                Marshal.ThrowExceptionForHR(DbgShim.RegisterForRuntimeStartup(proc.ProcessId, startup, 0, out token));
                Marshal.ThrowExceptionForHR(DbgShim.ResumeProcess(proc.ResumeHandle));
                int wait = WaitHandle.WaitAny([ready, _lifecycleRequested], TimeSpan.FromSeconds(30));
                if (wait == WaitHandle.WaitTimeout)
                    throw new TimeoutException("the target's .NET (Core/5+) runtime did not start within 30s — is it a supported .NET Core app?");
                if (wait == 1)
                {
                    if (_stopRequested) KillTarget();
                    return;
                }
            }
            finally
            {
                try
                {
                    if (token != 0) Marshal.ThrowExceptionForHR(DbgShim.UnregisterForRuntimeStartup(token));
                }
                finally
                {
                    GC.KeepAlive(startup);
                    Marshal.ThrowExceptionForHR(DbgShim.CloseResumeHandle(proc.ResumeHandle));
                }
            }
            if (cordebug is null || startupResult != 0)
                throw new InvalidOperationException($"runtime startup failed (hr=0x{startupResult:X8}). Is the target a .NET Core/5+ app matching this host's bitness?", callbackError);
        }
        catch
        {
            KillTarget();   // we resumed the target but couldn't attach — don't leave it running orphaned
            throw;
        }

        if (_stopRequested) { KillTarget(); return; }
        if (_detachRequested) return;   // target was resumed, but the user cancelled attachment
        try
        {
            InitializeDebugger(cordebug);
            cordebug.DebugActiveProcess(proc.ProcessId, false, out var process);
            _process = (ICorDebugController)process;
        }
        catch
        {
            KillTarget();
            throw;
        }
        if (_stopRequested)
        {
            try { _process.Terminate(0); } catch { }
            KillTarget();
            return;
        }
        if (_detachRequested)
        {
            try { _process.Stop(0); } catch { }
            try { _process.Detach(); } catch { }
            return;
        }

        _emit(new MdbgEvent { Ev = Mdbg.Launched, Pid = _pid });
    }

    /// <summary>Launch a .NET Framework (desktop CLR) target. dbgshim/CoreCLR can't debug it, so obtain ICorDebug
    /// from the OS desktop runtime via ICLRMetaHost, then launch + attach in one step with ICorDebug.CreateProcess
    /// (the desktop CLR does not use dbgshim's runtime-startup notification). Everything after this — module loads,
    /// breakpoints, stepping, stacks, locals — is the same ICorDebug machinery as the Core path.</summary>
    private void LaunchFramework(string target, string cmdline, string workdir)
    {
        if (_stopRequested) return;
        ICorDebug cordebug;
        string version = "v4.0.30319";
        try
        {
            cordebug = CorDebugApi.CreateDesktopDebugger(target, ref version);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException($"could not initialize the .NET Framework debugger (desktop CLR {version}): " + ex.Message);
        }

        InitializeDebugger(cordebug);
        ProcessInformation pi = default;
        try
        {
            _process = (ICorDebugController)CorDebugApi.LaunchDesktop(cordebug, target, cmdline, workdir, ref pi);
        }
        catch (Exception ex) when (ex.HResult == unchecked((int)0x800702E4)   // ERROR_ELEVATION_REQUIRED
                                   || (ex.Message?.Contains("0x800702E4", StringComparison.OrdinalIgnoreCase) ?? false))
        {
            _emit(new MdbgEvent { Ev = Mdbg.Error, Message = "ELEVATION_REQUIRED" });
            return;
        }
        finally
        {
            if (pi.ThreadHandle != 0) CloseHandle(pi.ThreadHandle);
            if (pi.ProcessHandle != 0) CloseHandle(pi.ProcessHandle);
        }

        RememberTarget(pi.ProcessId);
        if (_stopRequested)
        {
            try { _process.Terminate(0); } catch { }
            KillTarget();
            return;
        }
        if (_detachRequested)
        {
            try { _process.Stop(0); } catch { }
            try { _process.Detach(); } catch { }
            return;
        }
        _emit(new MdbgEvent { Ev = Mdbg.Launched, Pid = _pid });
    }

    private void InitializeDebugger(ICorDebug debugger)
    {
        _cordebug = debugger;
        _callback = new ManagedDebugCallback(OnModule, OnStop, OnExit,
            message => _emit(new MdbgEvent { Ev = Mdbg.Error, Message = message }));
        debugger.Initialize();
        debugger.SetManagedHandler(_callback);
    }

    private void OnModule(ICorDebugModule module)
    {
        string full = CorDebugApi.ModuleName(module);
        string name = Path.GetFileName(full);

        // Publish the module AND take-and-clear its pending breakpoints in ONE critical section, so a concurrent
        // SetBreakpoint (pipe thread) can't slip its "module absent → add to pending" between the two and be lost.
        List<BpLoc> toArm;
        lock (_gate)
        {
            _modules[name] = module;
            bool Matches(BpLoc b) => string.Equals(b.Module, name, StringComparison.OrdinalIgnoreCase);
            toArm = _pending.Where(Matches).ToList();
            _pending.RemoveAll(Matches);
        }
        // Mark the target's own modules as "my code" and the framework as not — so JMC stepping steps into the
        // user's methods and steps over Console.WriteLine etc.
        try { ((ICorDebugModule2)module).SetJmcStatus(IsUserModule(full, name), 0, 0); } catch { }
        _emit(new MdbgEvent { Ev = Mdbg.ModuleLoaded, Module = name, Path = full });
        foreach (var bp in toArm) TryArm(module, bp);
    }

    private bool TryArm(ICorDebugModule module, BpLoc bp)
    {
        try
        {
            module.GetFunctionFromToken(bp.Token, out var function);
            function.GetIlCode(out var code);
            code.CreateBreakpoint(bp.IlOffset, out var fbp);
            lock (_gate)
            {
                if (_cancelledBpIds.Remove(bp.Id))
                {
                    try { fbp.Activate(false); } catch { }
                    return false;
                }
                if (_armed.Remove(bp.Id, out var old)) { try { old.Activate(false); } catch { } }   // id reused → drop the old bp
                _armed[bp.Id] = fbp;
            }
            return true;
        }
        catch (Exception ex)
        {
            _emit(new MdbgEvent { Ev = Mdbg.Error, Message = $"failed to arm breakpoint {bp.Module}!0x{bp.Token:X8}+{bp.IlOffset}: {ex.Message}" });
            return false;
        }
    }

    private void OnStop(ICorDebugController controller, ICorDebugThread thread, string reason)
    {
        string? detail = reason == Mdbg.ReasonException ? DescribeException(thread) : null;
        lock (_gate) { _stoppedController = controller; _stoppedThread = thread; _stopGeneration++; }
        _emit(BuildStopped(thread, reason, detail));
    }

    // ---- exception detail (read the in-flight managed exception's type + message) ----

    /// <summary>Best-effort "<c>Namespace.Type: message</c>" for the thread's current managed exception, for the
    /// exception-stop display — so the user sees e.g. "System.IO.FileNotFoundException: …" instead of a bare
    /// method token. Reads the exception object's exact type from its own module's metadata and walks the base
    /// chain to read System.Exception's private <c>_message</c>. Any failure degrades to the type name, then null.</summary>
    private string? DescribeException(ICorDebugThread thread)
    {
        ICorDebugObjectValue? ex = TryGetExceptionObject(thread);
        if (ex is null) return null;

        string? type = null;
        try
        {
            ex.GetClass(out var cls);
            cls.GetModule(out var module);
            cls.GetToken(out int token);
            type = CorDebugApi.TypeName(ImportOf(module), token);
        }
        catch { }

        string? message = null;
        try { message = ReadExceptionMessage(ex); } catch { }

        if (string.IsNullOrEmpty(type)) type = "exception";
        return string.IsNullOrEmpty(message) ? type : $"{type}: {message}";
    }

    private static ICorDebugObjectValue? TryGetExceptionObject(ICorDebugThread thread)
    {
        try
        {
            thread.GetCurrentException(out var value);
            return Dereference(value) as ICorDebugObjectValue;
        }
        catch { return null; }
    }

    /// <summary>Read System.Exception._message off the object. It's declared on System.Exception (mscorlib /
    /// CoreLib), so walk the exact-type base chain — each level carries its own module — until one declares it.</summary>
    private string? ReadExceptionMessage(ICorDebugObjectValue ex)
    {
        ((ICorDebugValue2)ex).GetExactType(out var exactType);
        ICorDebugType? t = exactType;
        for (; t is not null; t = SafeBase(t))
        {
            ICorDebugClass cls;
            try { t.GetClass(out cls); } catch { break; }
            int field;
            try
            {
                cls.GetModule(out var module);
                cls.GetToken(out int token);
                field = FindField(ImportOf(module), token, "_message");
            }
            catch { continue; }
            if (field == 0) continue;
            ex.GetFieldValue(cls, field, out var value);
            return Dereference(value) is ICorDebugStringValue text ? ReadCorString(text) : null;
        }
        return null;
    }

    private static ICorDebugType? SafeBase(ICorDebugType type)
    {
        try { type.GetBase(out var parent); return parent; }
        catch { return null; }
    }

    private IMetaDataImport ImportOf(ICorDebugModule module)
    {
        lock (_gate)
        {
            if (_metadataImports.TryGetValue(module, out var existing)) return existing;
            module.GetMetaDataInterface(typeof(IMetaDataImport).GUID, out object metadata);
            var import = (IMetaDataImport)metadata;
            _metadataImports[module] = import;
            return import;
        }
    }

    /// <summary>Token of the named field declared directly on <paramref name="td"/>, or 0 if it has none.</summary>
    private static int FindField(IMetaDataImport metadata, int type, string name)
    {
        nint handle = 0;
        try
        {
            metadata.EnumFieldsWithName(ref handle, type, name, out int field, 1, out uint count);
            return count == 1 ? field : 0;
        }
        finally { if (handle != 0) metadata.CloseEnum(handle); }
    }

    private static ICorDebugValue? Dereference(ICorDebugValue? value)
    {
        if (value is not ICorDebugReferenceValue reference) return value;
        reference.IsNull(out bool isNull);
        if (isNull) return null;
        reference.Dereference(out var target);
        return target;
    }

    private void RememberTarget(int pid)
    {
        _pid = pid;
        try
        {
            _osProc = Process.GetProcessById(pid);
            _ = _osProc.SafeHandle; // Hold the original process identity through its exit notification.
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            _osProc?.Dispose();
            _osProc = null;
        }
        // Acquire fallback rights while the launched process is known. Looking up a PID
        // during teardown could select a different process that has since reused it.
        if (_osProc is null) _terminateHandle = OpenProcess(ProcessTerminate, false, pid);
        _targetReady.TrySetResult(_osProc);
    }

    private void OnExit()
    {
        if (Interlocked.Exchange(ref _exiting, 1) == 0) _ = PublishExitAsync();
    }

    private async Task PublishExitAsync()
    {
        int code = -1;
        // CLR exit notification can precede process termination. Return from the callback
        // so the runtime can finish exiting before reading the OS process's exit code.
        var target = await _targetReady.Task.ConfigureAwait(false);
        if (target is not null)
        {
            try
            {
                await target.WaitForExitAsync().ConfigureAwait(false);
                code = target.ExitCode;
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                _emit(new MdbgEvent { Ev = Mdbg.Error, Message = "Could not read the exit code: " + ex.Message });
            }
        }
        _emit(new MdbgEvent { Ev = Mdbg.Exited, Code = code });
    }

    // ---- resume / step / control (called from the pipe-command thread) ----

    public void Go() => ResumeStopped(null);

    public void Step(string kind, int[]? range) => ResumeStopped(thread =>
    {
        thread.CreateStepper(out var stepper);
        try
        {
            try { ((ICorDebugStepper2)stepper).SetJmc(true); } catch { }
            try { stepper.SetUnmappedStopMask(0); } catch { } // STOP_NONE
            if (kind == Mdbg.StepOut) stepper.StepOut();
            else if (range is { Length: 2 } && range[1] > range[0])
            {
                stepper.SetRangeIl(true);
                stepper.StepRange(kind == Mdbg.StepInto, new StepRange(range[0], range[1]), 1);
            }
            else stepper.Step(kind == Mdbg.StepInto);
            return () => { try { stepper.Deactivate(); } catch { } };
        }
        catch { try { stepper.Deactivate(); } catch { } throw; }
    });

    private void ResumeStopped(Func<ICorDebugThread, Action>? prepareStep)
    {
        ICorDebugController? controller; ICorDebugThread? thread; long generation;
        lock (_gate)
        {
            controller = _stoppedController; thread = _stoppedThread; generation = _stopGeneration;
            if (controller is null || thread is null) return;
            _stoppedController = null; _stoppedThread = null;
        }
        Action? cancelStep = null;
        try
        {
            cancelStep = prepareStep?.Invoke(thread); // failure leaves the target frozen
            controller.Continue(false);
        }
        catch (Exception ex)
        {
            cancelStep?.Invoke();
            bool restored = false;
            lock (_gate)
            {
                if (_stopGeneration == generation && !_stopRequested && !_detachRequested && _stoppedController is null)
                {
                    _stoppedController = controller; _stoppedThread = thread; restored = true;
                }
            }
            if (restored) _emit(new MdbgEvent { Ev = Mdbg.ResumeFailed, Message = "Resume failed: " + ex.Message });
        }
    }

    private static readonly string[] FrameworkNamePrefixes =
        ["System.", "Microsoft.", "netstandard", "mscorlib", "WindowsBase", "PresentationCore", "PresentationFramework"];

    private static bool IsUserModule(string path, string name)
    {
        string p = path.Replace('/', '\\');
        if (p.IndexOf("\\dotnet\\", StringComparison.OrdinalIgnoreCase) >= 0
            || p.IndexOf("Microsoft.NETCore.App", StringComparison.OrdinalIgnoreCase) >= 0
            || p.IndexOf("\\shared\\", StringComparison.OrdinalIgnoreCase) >= 0)
            return false;   // framework-dependent: BCL sits under the shared runtime
        // Self-contained/single-file apps ship the BCL in the app folder, so also exclude by assembly name.
        foreach (var prefix in FrameworkNamePrefixes)
            if (name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return false;
        return true;
    }

    public void Pause()
    {
        var p = _process;
        if (p is null) return;
        lock (_gate) { if (_stoppedController is not null) return; }   // already stopped → don't double the stop count
        try
        {
            p.Stop(0);   // synchronous async-break (adds one to the stop count; balanced by the next Go/Continue)
            ICorDebugThread? thread = null;
            try
            {
                p.EnumerateThreads(out var threads);
                thread = CorDebugApi.Enumerate<ICorDebugThread>(threads.Next).FirstOrDefault();
            }
            catch { }
            bool own;
            lock (_gate)
            {
                // A real callback stop may have landed in the same instant — if so it owns the stop; otherwise, if
                // there's no thread to present, don't leave the target frozen. Either way, undo our extra Stop.
                if (_stoppedController is not null || thread is null) own = false;
                else { _stoppedController = p; _stoppedThread = thread; _stopGeneration++; own = true; }
            }
            if (own) _emit(BuildStopped(thread!, Mdbg.ReasonPause));
            else { try { p.Continue(false); } catch { } }
        }
        catch (Exception ex) { _emit(new MdbgEvent { Ev = Mdbg.Error, Message = "pause failed: " + ex.Message }); }
    }

    public void SetBreakpoint(BpLoc bp)
    {
        ICorDebugModule? module;
        lock (_gate)
        {
            _cancelledBpIds.Remove(bp.Id);
            // Check-and-add atomically vs OnModule's publish-and-take, so this bp can't be lost to a race with a
            // module load happening on the callback thread at the same instant.
            if (!_modules.TryGetValue(bp.Module, out module)) { _pending.Add(bp); return; }
        }
        TryArm(module, bp);   // module already loaded — arm now (outside the lock; does COM calls)
    }

    public void RemoveBreakpoint(int id)
    {
        ICorDebugFunctionBreakpoint? fbp;
        lock (_gate)
        {
            _cancelledBpIds.Add(id);
            _pending.RemoveAll(b => b.Id == id);
            _armed.Remove(id, out fbp);
        }
        try { fbp?.Activate(false); } catch { }
    }

    private volatile bool _detachRequested;   // user asked to detach — never terminate the debuggee, even at Quit

    public void Stop()
    {
        if (Volatile.Read(ref _exiting) != 0) return;
        // A Detach can race the launch (before _process exists) and be dropped; the flag makes the subsequent
        // Quit → Stop honor it — detach, don't terminate the debuggee the user asked to keep running.
        if (_detachRequested) { _lifecycleRequested.Set(); try { _process?.Stop(0); } catch { } try { _process?.Detach(); } catch { } return; }
        _stopRequested = true;
        _lifecycleRequested.Set();
        try { _process?.Stop(0); } catch { }
        try { _process?.Terminate(0); } catch { }
        if (_process is null) KillTarget();   // launch failed before attach → kill the orphaned target
    }

    public void Detach()
    {
        if (_stopRequested) return;
        _detachRequested = true;
        _lifecycleRequested.Set();
        try { _process?.Stop(0); } catch { }
        try { _process?.Detach(); } catch { }
    }

    /// <summary>Terminate the target via the OS handle — the fallback when we resumed it but never attached
    /// (so <see cref="_process"/> is null and Terminate/Detach are no-ops).</summary>
    private void KillTarget()
    {
        if (Volatile.Read(ref _exiting) != 0) return;
        if (_pid == 0) return;
        var handle = _osProc?.SafeHandle ?? _terminateHandle;
        if (handle is null || handle.IsInvalid)
        {
            _emit(new MdbgEvent { Ev = Mdbg.Error, Message = "No retained handle is available to stop the launched process." });
            return;
        }
        if (_osProc?.HasExited == true) return;
        if (!TerminateProcess(handle, 1))
            _emit(new MdbgEvent { Ev = Mdbg.Error, Message = $"Could not stop the launched process (Win32 error {Marshal.GetLastWin32Error()})." });
    }

    // ---- stack / locals snapshot ----

    private MdbgEvent BuildStopped(ICorDebugThread thread, string reason, string? detail = null)
    {
        var frames = new List<MdbgFrame>();
        try
        {
            thread.EnumerateChains(out var chains);
            foreach (var chain in CorDebugApi.Enumerate<ICorDebugChain>(chains.Next))
            {
                chain.EnumerateFrames(out var chainFrames);
                foreach (var f in CorDebugApi.Enumerate<ICorDebugFrame>(chainFrames.Next))
                {
                    int tok = SafeToken(f);
                    if (tok == 0) continue;                       // internal/native frame with no method token
                    string mod = SafeModuleName(f);
                    int il = SafeIlOffset(f);
                    frames.Add(new MdbgFrame(mod, tok, il, ""));  // method label resolved app-side from (mod,tok)
                    if (frames.Count >= 64) break;
                }
                if (frames.Count >= 64) break;
            }
        }
        catch { /* best-effort stack */ }

        MdbgLocal[]? locals = null;
        try { locals = ReadLocals(thread); } catch { }

        int threadId = 0;
        try { thread.GetId(out threadId); } catch { }
        return new MdbgEvent
        {
            Ev = Mdbg.Stopped,
            Reason = reason,
            Thread = threadId,
            Frames = frames.ToArray(),
            Locals = locals,
            Message = detail,   // exception "Type: message" on an exception stop; null otherwise
        };
    }

    private static int SafeToken(ICorDebugFrame f)
    {
        try { f.GetFunctionToken(out int token); return token; } catch { return 0; }
    }

    private static string SafeModuleName(ICorDebugFrame f)
    {
        try
        {
            f.GetFunction(out var function);
            function.GetModule(out var module);
            return Path.GetFileName(CorDebugApi.ModuleName(module));
        }
        catch { return ""; }
    }

    private static int SafeIlOffset(ICorDebugFrame f)
    {
        try
        {
            ((ICorDebugIlFrame)f).GetIp(out int offset, out _);
            return offset;
        }
        catch { return -1; }
    }

    private static MdbgLocal[]? ReadLocals(ICorDebugThread thread)
    {
        thread.GetActiveFrame(out var frame);
        if (frame is not ICorDebugIlFrame il) return null;

        il.EnumerateArguments(out var args);
        il.EnumerateLocalVariables(out var locals);
        var list = new List<MdbgLocal>();
        Add(list, args, "arg", isArg: true);
        Add(list, locals, "local", isArg: false);
        return list.ToArray();

        static void Add(List<MdbgLocal> list, ICorDebugValueEnum values, string prefix, bool isArg)
        {
            int index = 0;
            foreach (var value in CorDebugApi.Enumerate<ICorDebugValue>(values.Next))
            {
                string type, val;
                try { value.GetType(out var elementType); type = elementType.ToString(); } catch { type = "?"; }
                try { val = FormatValue(value); } catch { val = "<?>"; }
                list.Add(new MdbgLocal($"{prefix}_{index++}", val, type, isArg));
            }
        }
    }

    /// <summary>Best-effort display string for a managed value: null / string / array-summary / primitive /
    /// object placeholder. Falls back to the element-type name on any failure.</summary>
    private static string FormatValue(ICorDebugValue original)
    {
        var value = Dereference(original);
        switch (value)
        {
            case null: return "null";
            case ICorDebugStringValue text: return "\"" + ReadCorString(text) + "\"";
            case ICorDebugArrayValue array:
                array.GetElementType(out var elementType);
                array.GetCount(out uint count);
                return $"{elementType}[{count}]";
            case ICorDebugBoxValue box:
                box.GetObject(out var boxed);
                return DescribeObject(boxed);
            case ICorDebugObjectValue obj: return DescribeObject(obj);
            case ICorDebugGenericValue primitive:
                value.GetType(out var primitiveType);
                value.GetSize(out int size);
                return ReadPrimitive(primitive, primitiveType, size);
            default:
                value.GetType(out var type);
                return type.ToString();
        }
    }

    private static string DescribeObject(ICorDebugObjectValue value)
    {
        value.IsValueClass(out bool isValueClass);
        return isValueClass ? "{struct}" : "{object}";
    }

    private static string ReadPrimitive(ICorDebugGenericValue g, CorElementType et, int size)
    {
        IntPtr buf = Marshal.AllocHGlobal(Math.Max(size, 8));
        try
        {
            g.GetValue(buf);
            return et switch
            {
                CorElementType.Boolean => (Marshal.ReadByte(buf) != 0).ToString(),
                CorElementType.Char => ((char)(ushort)Marshal.ReadInt16(buf)).ToString(),
                CorElementType.I1 => ((sbyte)Marshal.ReadByte(buf)).ToString(),
                CorElementType.U1 => Marshal.ReadByte(buf).ToString(),
                CorElementType.I2 => Marshal.ReadInt16(buf).ToString(),
                CorElementType.U2 => ((ushort)Marshal.ReadInt16(buf)).ToString(),
                CorElementType.I4 => Marshal.ReadInt32(buf).ToString(),
                CorElementType.U4 => ((uint)Marshal.ReadInt32(buf)).ToString(),
                CorElementType.I8 => Marshal.ReadInt64(buf).ToString(),
                CorElementType.U8 => ((ulong)Marshal.ReadInt64(buf)).ToString(),
                CorElementType.R4 => BitConverter.Int32BitsToSingle(Marshal.ReadInt32(buf)).ToString(),
                CorElementType.R8 => BitConverter.Int64BitsToDouble(Marshal.ReadInt64(buf)).ToString(),
                CorElementType.I or CorElementType.U => Marshal.ReadIntPtr(buf).ToString(),
                _ => et.ToString(),
            };
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    private static string Truncate(string s) => s.Length <= 200 ? s : s[..200] + "…";

    /// <summary>Read inspectable strings into a buffer that includes room for the CLR's null terminator.</summary>
    private static unsafe string ReadCorString(ICorDebugStringValue value)
    {
        const int MaxInspectableString = 64 * 1024;
        value.GetLength(out int length);
        if (length <= 0) return "";
        if (length > MaxInspectableString) return $"<string length {length:N0}; preview suppressed>";
        var buffer = new char[length + 1];
        fixed (char* text = buffer)
            value.GetString(buffer.Length, out _, (nint)text);
        return Truncate(new string(buffer, 0, length));
    }

    private static string Quote(string s) => s.Contains(' ') && !s.StartsWith('"') ? $"\"{s}\"" : s;
}
