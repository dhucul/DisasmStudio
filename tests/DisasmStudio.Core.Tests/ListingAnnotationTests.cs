using DisasmStudio.Core.Analysis;
using DisasmStudio.Core.Formats;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class ListingAnnotationTests
{
    private static string Annotate(int bits, string api, string listing)
    {
        const ulong start = 0x1000;
        var bytes = new List<byte>();
        var lines = new LinearIndex();
        foreach (var row in listing.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            // A leading ! marks data, ? an unreached decode, and - unlisted bytes.
            var kind = row[0] switch
            {
                '!' => LinearLineKind.Data,
                '?' => LinearLineKind.UnreachableDecode,
                _ => LinearLineKind.Code,
            };
            if (row[0] != '-') lines.Add(start + (uint)bytes.Count, kind);
            bytes.AddRange(Convert.FromHexString(row.TrimStart('!', '?', '-')));
        }
        ulong call = start + (uint)bytes.Count;
        lines.Add(call);
        bytes.AddRange([0xE8, 0, 0, 0, 0]);
        string path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, bytes.ToArray());
            using var image = RawImage.Load(path, start, bits);
            var comments = new Dictionary<ulong, string>();
            ApiAnnotator.Annotate(image, lines, [(call, api)], new Dictionary<ulong, string> { [0x1100] = "handle" },
                new Dictionary<ulong, FoundString> { [0x1200] = new(0x1200, 2, true, "ok") }, comments);
            return comments[call];
        }
        finally { File.Delete(path); }
    }

    [Theory]
    [InlineData("B911000000 85C9", "hObject=0x11")] // TEST only reads ECX
    [InlineData("B911000000 39C1", "hObject=0x11")]
    [InlineData("B911000000 B102", "hObject")] // CL is a partial write
    [InlineData("B911000000 B502", "hObject")] // CH aliases RCX too
    [InlineData("B911000000 91", "hObject")] // XCHG also writes its second operand
    [InlineData("B911000000 0FA2", "hObject")] // CPUID implicitly writes ECX
    [InlineData("B911000000 CC", "hObject")]
    [InlineData("B911000000 660F01CC", "hObject")] // TDX module calls have a leaf-specific ABI
    [InlineData("B911000000 660F01CF", "hObject")]
    [InlineData("B911000000 EB00", "hObject")]
    [InlineData("B911000000 !90", "hObject")]
    [InlineData("B911000000 ?90", "hObject")]
    [InlineData("B911000000 -90", "hObject")]
    [InlineData("31C9", "hObject=0")]
    [InlineData("488D0DF9000000", "hObject=handle")]
    [InlineData("488B0DF9000000", "hObject=[handle]")]
    [InlineData("488D0DF9010000", "hObject=L\"ok\"")]
    public void X64UsesLastProvableRegisterValue(string listing, string arg) =>
        Assert.Equal($"CloseHandle({arg})", Annotate(64, "CloseHandle", listing));

    [Theory]
    [InlineData("6A2A 90", "hObject=0x2A")]
    [InlineData("6AFF", "hObject=0xFFFFFFFF")]
    [InlineData("6A2A 58", "hObject")]
    [InlineData("6A2A 83C404", "hObject")]
    [InlineData("6A2A C7042407000000", "hObject")]
    [InlineData("6A2A 50", "hObject")]
    [InlineData("6A2A 666A01", "hObject")]
    [InlineData("6A2A !90", "hObject")]
    public void X86PreservesPushSlotIdentity(string listing, string arg) =>
        Assert.Equal($"CloseHandle({arg})", Annotate(32, "_CloseHandle@4", listing));

    [Theory]
    [InlineData("C744242004000000", "flProtect=PAGE_READWRITE")]
    [InlineData("C744242004000000 C644242101", "flProtect")]
    [InlineData("C744242004000000 89442420", "flProtect")]
    [InlineData("C744242004000000 4883EC08", "flProtect")]
    [InlineData("C744242004000000 C644442000", "flProtect")]
    [InlineData("C744242004000000 8B442420", "flProtect=PAGE_READWRITE")]
    public void X64RecoversOnlyIntactStackSlots(string listing, string arg) =>
        Assert.Equal($"VirtualAllocEx(hProcess, lpAddress, dwSize, flAllocationType, {arg})",
            Annotate(64, "VirtualAllocEx", listing));

    [Fact]
    public void X86ResolvesFlagsAndArgumentsInCallOrder() =>
        Assert.Equal("OpenProcess(dwDesiredAccess=PROCESS_VM_READ|PROCESS_CREATE_THREAD, bInheritHandle=0, dwProcessId=0x2A)",
            Annotate(32, "OpenProcess", "6A2A 6A00 6A12"));

    [Theory]
    [InlineData("REGSAM", 0x20019, "KEY_READ")]
    [InlineData("FILE_SHARE", 0, "0")]
    [InlineData("FILE_SHARE", 9, "FILE_SHARE_READ|0x8")]
    [InlineData("CREATE_DISPOSITION", 3, "OPEN_EXISTING")]
    [InlineData("CREATE_DISPOSITION", 17, "0x11")]
    public void DecodesFlagSetsAndEnums(string key, int raw, string value) =>
        Assert.Equal(value, FlagDecoder.For(key)!.Decode((uint)raw));

    [Fact]
    public void UnknownAndAbsentFlagKeysHaveNoDecoder()
    {
        Assert.Null(FlagDecoder.For(null));
        Assert.Null(FlagDecoder.For("unknown"));
    }
}
