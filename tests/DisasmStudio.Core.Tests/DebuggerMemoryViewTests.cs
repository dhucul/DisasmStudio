using System.Text;
using DisasmStudio.Debug;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class DebuggerMemoryViewTests
{
    private const ulong TextAddress = 0x20000;
    private const ulong StackAddress = 0x30000;

    [Theory]
    [InlineData("4100420043004400")]           // read ended before the terminator
    [InlineData("410042004300440000")]         // only half the terminator
    [InlineData("41004200010044000000")]       // embedded control
    [InlineData("4100420000D844000000")]       // unpaired surrogate
    public void IncompleteOrInvalidWideArgumentsAreOmitted(string hex)
    {
        var regs = new RegisterSet { Is32 = true };
        regs.Add("ecx", TextAddress);
        var bytes = Convert.FromHexString(hex);
        Assert.Empty(ArgStringScanner.ScanMemory((va, _) => va == TextAddress ? bytes : [], regs, 4));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void StackAndRegisterArgumentsResolveOncePerString(bool is32)
    {
        var regs = new RegisterSet { Is32 = is32 };
        regs.Add(is32 ? "esp" : "rsp", StackAddress);
        regs.Add(is32 ? "eax" : "rax", 0x10000);
        regs.Add(is32 ? "ebx" : "rbx", 0x10000);
        byte[] Pointer(ulong va) => is32 ? BitConverter.GetBytes((uint)va) : BitConverter.GetBytes(va);
        int slotReads = 0;
        byte[] Read(ulong va, int length)
        {
            if (va == 0x10000) { slotReads++; return Pointer(TextAddress); }
            if (va == TextAddress) return Encoding.Unicode.GetBytes("ABΩ🌲\t\0");
            if (va == StackAddress) return [..Pointer(TextAddress), ..Pointer(0x40000), 1];
            return va == 0x40000 ? "tail\n\0"u8.ToArray() : [];
        }
        var strings = ArgStringScanner.ScanMemory(Read, regs, 4);
        Assert.Collection(strings,
            wide => { Assert.Equal(TextAddress, wide.Va); Assert.Equal("ABΩ🌲\t", wide.Text); Assert.True(wide.Wide && wide.Referenced); },
            narrow => { Assert.Equal(0x40000UL, narrow.Va); Assert.Equal("tail\n", narrow.Text); Assert.False(narrow.Wide); });
        Assert.Equal(1, slotReads);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ValueAnnotationsHandleShortReadsAndSinglePointerHops(bool is32)
    {
        const ulong slot = 0x12000;
        var memory = new Dictionary<ulong, byte[]>
        {
            [TextAddress] = "note\0"u8.ToArray(),
            [slot] = is32 ? BitConverter.GetBytes((uint)TextAddress) : BitConverter.GetBytes(TextAddress),
            [TextAddress + 16] = [1, 2, 3]
        };
        var resolver = new DereferenceResolver(is32,
            (va, count) => memory.GetValueOrDefault(va, []).Take(count).ToArray(),
            va => va == 0x18008, new Dictionary<ulong, string> { [0x15000] = "entry" },
            [new(0x10000, "first.dll"), new(0x18000, "second.dll")]);
        Assert.Equal("", resolver.Describe(0));
        Assert.Equal("entry", resolver.Describe(0x15000));
        Assert.Equal("second.dll+0x8", resolver.Describe(0x18008));
        Assert.Equal("", resolver.Describe(TextAddress + 16));
        Assert.Equal("\"note\"", resolver.Describe(TextAddress));
        Assert.Equal("-> \"note\"", resolver.Describe(slot));
    }

    [Theory]
    [InlineData(20, false)]
    [InlineData(48, false)]
    [InlineData(49, true)]
    public void WideAnnotationShowsTheSameCharacterLimitAsAscii(int length, bool truncated)
    {
        string text = new('W', length);
        byte[] bytes = Encoding.Unicode.GetBytes(text + "\0");
        var resolver = new DereferenceResolver(false, (_, count) => bytes.Take(count).ToArray(),
            _ => false, new Dictionary<ulong, string>(), []);
        string expected = "L\"" + text[..Math.Min(48, length)] + (truncated ? "…" : "") + "\"";
        Assert.Equal(expected, resolver.Describe(TextAddress));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void EmptyResultBudgetPerformsNoMemoryReads(int limit)
    {
        var regs = new RegisterSet { Is32 = false };
        regs.Add("rcx", TextAddress);
        int reads = 0;
        var items = ArgStringScanner.ScanMemory((_, _) => { reads++; return "sample\0"u8.ToArray(); }, regs, limit);
        Assert.Empty(items);
        Assert.Equal(0, reads);
    }

    [Theory]
    [InlineData(true, 0x100000000UL)]
    [InlineData(false, 0x800000000000UL)]
    public void FullMemoryImageHasAnExclusiveUpperBound(bool is32, ulong expectedEnd)
    {
        var engine = new DebuggerEngine();
        typeof(DebuggerEngine).GetProperty(nameof(DebuggerEngine.Is32))!.SetValue(engine, is32);
        var image = new FullMemoryImage(engine);
        Assert.Equal(0UL, image.MinVa);
        Assert.Equal(is32 ? 32 : 64, image.Bitness);
        Assert.Equal(expectedEnd, image.MaxVa);
    }
}
