using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Threading.Channels;
using System.Reflection.PortableExecutable;
using DisasmStudio.ManagedDebug;

namespace DisasmStudio.Wpf.Services;

/// <summary>Locates the out-of-process managed-debug host exe matching the target's bitness. In a deployed
/// layout the per-RID hosts live under <c>mdbghost/win-{x86,x64}/</c>; in a dev build the x64 host is the
/// sibling project's build output (an x86 target needs a win-x86 publish — see Phase 5).</summary>
internal static class ManagedDebugHostLocator
{
    private const string HostExe = "DisasmStudio.ManagedDbgHost.exe";

    public static string? Find(int bitness, string? baseDir = null)
    {
        if (bitness is not (32 or 64)) return null;
        string rid = bitness == 32 ? "win-x86" : "win-x64";
        var machine = bitness == 32 ? Machine.I386 : Machine.Amd64;
        foreach (var candidate in Candidates(baseDir ?? AppContext.BaseDirectory, rid))
        {
            if (!File.Exists(candidate)) continue;
            // An apphost plus a deps file is a multi-file build. A stale bare launcher cannot run it.
            if (File.Exists(Path.ChangeExtension(candidate, ".deps.json")) &&
                !File.Exists(Path.ChangeExtension(candidate, ".dll"))) continue;
            try
            {
                using var stream = File.OpenRead(candidate);
                using var pe = new PEReader(stream);
                if (pe.PEHeaders.CoffHeader.Machine == machine && pe.PEHeaders.PEHeader is not null)
                    return candidate;
            }
            catch (Exception ex) when (ex is BadImageFormatException or IOException or UnauthorizedAccessException)
            {
                // A stale build output must not mask a usable host later in the search.
            }
        }
        return null;
    }

    private static IEnumerable<string> Candidates(string baseDir, string rid)
    {
        yield return Path.Combine(baseDir, "mdbghost", rid, HostExe);   // deploy: per-RID
        yield return Path.Combine(baseDir, HostExe);                    // flat (single bitness)
        // Dev: sibling project output (base = src/DisasmStudio.Wpf/bin/<cfg>/net10.0).
        foreach (var cfg in new[] { "Debug", "Release" })
        {
            string hostBin = Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", "DisasmStudio.ManagedDbgHost", "bin", cfg, "net10.0"));
            if (rid == "win-x64") yield return Path.Combine(hostBin, HostExe);   // plain dev build is x64
            yield return Path.Combine(hostBin, rid, "publish", HostExe);         // per-RID publish
        }
    }
}

/// <summary>Owns the named-pipe connection to one managed-debug host process: spawns it, exchanges
/// newline-delimited JSON (<see cref="MdbgCommand"/> out, <see cref="MdbgEvent"/> in), and raises
/// <see cref="EventReceived"/> on a background thread (the session marshals to the UI).</summary>
internal sealed class ManagedDebugClient : IDisposable
{
    private readonly string _hostPath;
    private readonly bool _showConsole;   // give the host (and thus the debuggee) a console — only for console targets
    private NamedPipeServerStream? _pipe;
    private Process? _host;
    private CancellationTokenSource? _connectCts;
    private readonly object _writeLock = new();
    private readonly Channel<string> _commands = Channel.CreateUnbounded<string>(new() { SingleReader = true });
    private bool _connected;
    private volatile bool _disposed;
    private volatile bool _sawExit;                       // a real "exited" event arrived (suppress the synthetic one)
    private volatile bool _detached;

    public event Action<MdbgEvent>? EventReceived;

    public ManagedDebugClient(string hostPath, bool showConsole)
    {
        _hostPath = hostPath;
        _showConsole = showConsole;
    }

    public void Start()
    {
        lock (_writeLock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_host is not null) throw new InvalidOperationException("The managed-debug host has already started.");
            string pipeName = "disasmstudio-mdbg-" + Guid.NewGuid().ToString("N");
            var psi = new ProcessStartInfo(_hostPath) { UseShellExecute = false, CreateNoWindow = !_showConsole };
            psi.ArgumentList.Add("--pipe");
            psi.ArgumentList.Add(pipeName);
            var pipe = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            try { _host = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start the managed-debug host."); }
            catch { pipe.Dispose(); throw; }
            _pipe = pipe;
            _connectCts = new CancellationTokenSource();
            _ = ConnectAndReadAsync(pipe, _host, _connectCts.Token);
        }
    }

    private async Task ConnectAndReadAsync(NamedPipeServerStream pipe, Process host, CancellationToken lifetime)
    {
        // Even an immediately connected host must never execute event handlers on the Start caller's thread.
        await Task.CompletedTask.ConfigureAwait(ConfigureAwaitOptions.ForceYielding);
        try
        {
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(lifetime))
            {
                deadline.CancelAfter(TimeSpan.FromSeconds(15));
                var connect = pipe.WaitForConnectionAsync(deadline.Token);
                var exited = host.WaitForExitAsync(deadline.Token);
                try
                {
                    if (await Task.WhenAny(connect, exited).ConfigureAwait(false) == exited && !pipe.IsConnected)
                    {
                        await exited.ConfigureAwait(false);
                        throw new IOException($"Managed-debug host exited before connecting (code {host.ExitCode}).");
                    }
                    await connect.ConfigureAwait(false);
                }
                finally
                {
                    deadline.Cancel();
                    try { await Task.WhenAll(connect, exited).ConfigureAwait(false); } catch (OperationCanceledException) { }
                }
            }
            lock (_writeLock)
            {
                if (_disposed) return;
                _connected = true;
            }
            using var io = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
            using var reader = new StreamReader(pipe, leaveOpen: true);
            using var writer = new StreamWriter(pipe, leaveOpen: true) { AutoFlush = true };
            var receive = ReadEventsAsync(reader, io.Token);
            var send = WriteCommandsAsync(writer, io.Token);
            try
            {
                var first = await Task.WhenAny(receive, send).ConfigureAwait(false);
                await first.ConfigureAwait(false);
            }
            finally
            {
                io.Cancel();
                try { await Task.WhenAll(receive, send).ConfigureAwait(false); } catch (OperationCanceledException) { }
            }
        }
        catch (OperationCanceledException)
        {
            if (!_disposed && !_sawExit) Raise(new MdbgEvent { Ev = Mdbg.Error, Message = "Managed-debug host connection timed out." });
        }
        catch (Exception ex)
        {
            if (!_disposed && !_sawExit) Raise(new MdbgEvent { Ev = Mdbg.Error, Message = ex.Message });
        }
        finally
        {
            lock (_writeLock) { _connected = false; _commands.Writer.TryComplete(); }
            if (!_disposed && !_sawExit) Raise(new MdbgEvent { Ev = Mdbg.Exited, Code = -1 });
        }
    }

    private async Task WriteCommandsAsync(StreamWriter writer, CancellationToken token)
    {
        await foreach (var line in _commands.Reader.ReadAllAsync(token).ConfigureAwait(false))
            await writer.WriteLineAsync(line.AsMemory(), token).ConfigureAwait(false);
    }

    private async Task ReadEventsAsync(StreamReader reader, CancellationToken token)
    {
        while (await reader.ReadLineAsync(token).ConfigureAwait(false) is { } line)
        {
            if (_disposed || _sawExit) continue;
            MdbgEvent? ev;
            try { ev = MdbgJson.FromLine<MdbgEvent>(line); }
            catch (System.Text.Json.JsonException) { continue; }
            if (ev is null) continue;
            if (ev.Ev == Mdbg.Exited) _sawExit = true;
            Raise(ev);
        }
    }

    private void Raise(MdbgEvent ev)
    {
        var handlers = EventReceived;
        if (handlers is null) return;
        foreach (Action<MdbgEvent> handler in handlers.GetInvocationList())
        {
            try { handler(ev); }
            catch (Exception ex) { System.Diagnostics.Debug.WriteLine($"Managed debug event subscriber failed: {ex}"); }
        }
    }

    private void Send(MdbgCommand cmd)
    {
        string line = MdbgJson.ToLine(cmd);
        lock (_writeLock)
        {
            if (!_disposed && !_sawExit) _commands.Writer.TryWrite(line);
        }
    }

    public void Launch(string target, string? args, string? cwd, IReadOnlyList<BpLoc>? bps, bool framework = false)
        => Send(new MdbgCommand { Cmd = Mdbg.Launch, Target = target, Args = args, Cwd = cwd, Breakpoints = bps?.ToArray(), Framework = framework });
    public void SetBreakpoint(BpLoc bp) => Send(new MdbgCommand { Cmd = Mdbg.SetBreakpoint, Bp = bp });
    public void RemoveBreakpoint(int id) => Send(new MdbgCommand { Cmd = Mdbg.RemoveBreakpoint, Id = id });
    public void Go() => Send(new MdbgCommand { Cmd = Mdbg.Go });
    public void StepInto(int[]? range) => Send(new MdbgCommand { Cmd = Mdbg.StepInto, Range = range });
    public void StepOver(int[]? range) => Send(new MdbgCommand { Cmd = Mdbg.StepOver, Range = range });
    public void StepOut() => Send(new MdbgCommand { Cmd = Mdbg.StepOut });
    public void Pause() => Send(new MdbgCommand { Cmd = Mdbg.Pause });
    public void StopTarget() => Send(new MdbgCommand { Cmd = Mdbg.Stop });
    public void Detach() { _detached = true; Send(new MdbgCommand { Cmd = Mdbg.Detach }); }

    public void Dispose()
    {
        lock (_writeLock)
        {
            if (_disposed) return;
            _disposed = true;
            if (_connected) _commands.Writer.TryWrite(MdbgJson.ToLine(new MdbgCommand { Cmd = Mdbg.Quit }));
            else
            {
                _connectCts?.Cancel();
                _pipe?.Dispose();
            }
            _commands.Writer.TryComplete();
        }
        Exception? shutdownFailure = null;
        try
        {
            if (_host is { HasExited: false } && !_host.WaitForExit(5000) && !_detached)
            {
                _host.Kill(entireProcessTree: true);
                if (!_host.WaitForExit(5000)) throw new TimeoutException("The managed-debug host did not exit after termination.");
            }
        }
        catch (Exception ex) { shutdownFailure = ex; }
        _connectCts?.Cancel();
        _pipe?.Dispose();
        _host?.Dispose();
        try { _connectCts?.Dispose(); } catch { }
        if (shutdownFailure is not null)
            throw new IOException("The managed-debug host could not be shut down.", shutdownFailure);
    }
}
