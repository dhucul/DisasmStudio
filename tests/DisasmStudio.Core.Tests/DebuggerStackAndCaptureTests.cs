using DisasmStudio.Debug;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class DebuggerStackAndCaptureTests
{
    [Theory]
    [InlineData(true, 0)]
    [InlineData(false, 0)]
    [InlineData(false, 30)]
    [InlineData(true, 4094)]
    public void StackWalkRecognizesCallsAtReadablePageEdges(bool is32, int callOffset)
    {
        const ulong code = 0x20000, stack = 0x40000, ip = 0x9000;
        var regs = new RegisterSet { Is32 = is32 };
        regs.Add(is32 ? "esp" : "rsp", stack);
        regs.Add(is32 ? "eip" : "rip", ip);
        byte[] pages = Enumerable.Repeat((byte)0x90, 8192).ToArray();
        byte[] call = [0xE8, 0, 0, 0, 0];
        call.CopyTo(pages, callOffset);
        ulong afterCall = code + (uint)(callOffset + call.Length);
        byte[] Slot(ulong value) => is32 ? BitConverter.GetBytes((uint)value) : BitConverter.GetBytes(value);
        byte[] words = [.. Slot(0), .. Slot(code + 100), .. Slot(afterCall), .. Slot(afterCall), .. Slot(ip), 0x11];
        byte[] Read(ulong va, int count)
        {
            if (va == stack) return words;
            if (va < code || va - code >= (ulong)pages.Length) return [];
            return pages.AsSpan((int)(va - code), Math.Min(count, pages.Length - (int)(va - code))).ToArray();
        }
        var frames = CallStack.Walk(regs, Read, address => address >= code && address < code + (ulong)pages.Length);
        Assert.Equal(new[] { ip, afterCall }, frames);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public void CaptureTeardownRestoresPreviousExceptionPolicy(bool previous, bool all)
    {
        var engine = new DebuggerEngine { PassFirstChanceExceptions = previous };
        var capture = Capture(engine);
        if (all) capture.StartAll(); else capture.StartFunction(0x1000);
        Assert.True(capture.Active);
        Assert.True(engine.PassFirstChanceExceptions);
        capture.BeginDraining(true);
        Assert.True(capture.Draining);
        capture.StopCapture();
        Assert.False(capture.Active);
        Assert.False(capture.Draining);
        Assert.Equal(previous, engine.PassFirstChanceExceptions);
        engine.PassFirstChanceExceptions = !previous;
        capture.StopCapture();
        Assert.Equal(!previous, engine.PassFirstChanceExceptions);
    }

    [Fact]
    public void OnlyAnOpenCaptureLogHasACurrentPart()
    {
        var engine = new DebuggerEngine();
        var capture = Capture(engine);
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            Assert.Null(capture.CurrentLogPart);
            capture.SetLogFile(Path.Combine(dir.FullName, "absent", "events.txt"));
            Assert.Null(capture.CurrentLogPart);
            capture.SetLogFile(Path.Combine(dir.FullName, "events.txt"));
            Assert.Equal(Path.Combine(dir.FullName, "events.001.txt"), capture.CurrentLogPart);
            Assert.True(File.Exists(capture.CurrentLogPart));
            capture.FlushLog();
            capture.StopCapture();
            Assert.Null(capture.CurrentLogPart);
        }
        finally { capture.StopCapture(); dir.Delete(true); }
    }

    [Theory]
    [InlineData(true, "0x00000001", "0x1")]
    [InlineData(false, "0x0000000100000001", "0x100000001")]
    public void CaptureDisplaysRawAndAnnotatedArguments(bool is32, string padded, string compact)
    {
        var record = new CaptureRecord { CallerName = "caller", CalleeName = "callee", CalleeVa = 0x100000001,
            Args = [("a", 0x100000001, ""), ("b", 7, "value")] };
        Assert.Contains("caller -> callee (" + padded + ")", FunctionCapture.Format(record, is32));
        Assert.Equal("callee(a=" + compact + ", b=value)", FunctionCapture.ArgComment(record, is32));
        record.IsReturn = true; record.RetValue = record.CalleeVa;
        Assert.Equal("RET   callee = " + padded, FunctionCapture.Format(record, is32));
        record.RetDeref = "value";
        Assert.EndsWith("  value", FunctionCapture.Format(record, is32));
    }

    private static FunctionCapture Capture(DebuggerEngine engine) =>
        new(engine, new DereferenceResolver(engine, new Dictionary<ulong, string>(), []),
            [(0x1000, "callee")], false, false, false);
}
