using DisasmStudio.Core.Analysis;
using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Export;
using DisasmStudio.Core.Formats;
using DisasmStudio.Core.IL;
using DisasmStudio.Core.Unpacking;
using DisasmStudio.Core.Unpacking.Lzma;
using DisasmStudio.Core.Disasm.X86;
using System.Reflection;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class RegressionTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "DisasmStudio.Tests", Guid.NewGuid().ToString("N"));

    public RegressionTests() => Directory.CreateDirectory(_directory);

    public void Dispose()
    {
        try { Directory.Delete(_directory, recursive: true); }
        catch { /* the OS may still be releasing a mapped test file */ }
    }

    [Fact]
    public void LzmaRejectsTruncatedRangeStream()
    {
        byte[] properties = [0x5D, 0x00, 0x10, 0x00, 0x00];
        Assert.Throws<EndOfStreamException>(() => LzmaCodec.Decode(properties, [], -1));
    }

    [Fact]
    public void LzmaRejectsOversizedDictionary()
    {
        byte[] properties = [0x5D, 0x00, 0x00, 0x00, 0x20]; // 512 MiB, over the 256 MiB limit
        Assert.Throws<InvalidDataException>(() => LzmaCodec.Decode(properties, [0, 0, 0, 0, 0], -1));
    }

    [Fact]
    public void LzmaRejectsOversizedDeclaredOutputBeforeAllocation()
    {
        byte[] properties = [0x5D, 0x00, 0x10, 0x00, 0x00];
        Assert.Throws<InvalidDataException>(() =>
            LzmaCodec.Decode(properties, [0, 0, 0, 0, 0], 512L * 1024 * 1024 + 1));
    }

    [Fact]
    public void DemanglerBoundsRecursiveTypePrefixes()
    {
        string hostile = "_Z1f" + new string('P', 100_000) + "i";
        Assert.Equal(hostile, Demangler.Demangle(hostile));
    }

    [Fact]
    public void UpxLzmaDecodesCompactTwoByteProperties()
    {
        // Official UPX method-14 decoder test vector: compact properties 1A 03 followed by a raw range stream.
        byte[] packed = [0x1A, 0x03, 0x00, 0x7F, 0xED, 0x3C, 0x00, 0x00, 0x00];
        byte[] plain = InvokeUpxLzma(packed, 16)!;

        Assert.Equal(Enumerable.Repeat((byte)0xFF, 16), plain);
    }

    [Fact]
    public void UpxLzmaRejectsInvalidCompactProperties()
    {
        Assert.Null(InvokeUpxLzma([0x1F, 0x03, 0x00], 16)); // pb=7 is outside LZMA's 0..4 range
    }

    [Fact]
    public void UpxLzmaRejectsTruncatedOrTrailingInput()
    {
        byte[] packed = [0x1A, 0x03, 0x00, 0x7F, 0xED, 0x3C, 0x00, 0x00, 0x00];
        var truncated = Assert.Throws<TargetInvocationException>(
            () => InvokeUpxLzma(packed[..^1], 16));
        Assert.IsType<EndOfStreamException>(truncated.InnerException);

        var trailing = Assert.Throws<TargetInvocationException>(
            () => InvokeUpxLzma([.. packed, 0x00], 16));
        Assert.IsType<InvalidDataException>(trailing.InnerException);
    }

    [Fact]
    public void UpxStaticUnpackVerifiesAndReconstructsAnalysisImage()
    {
        byte[] packed = MinimalStaticallyUnpackableUpxPe();

        StaticUnpackResult result = new UpxStaticUnpacker().Unpack(packed);

        Assert.True(result.Applicable);
        Assert.True(result.Ok, result.Error);
        Assert.False(result.CanExecute);
        byte[] output = Assert.IsType<byte[]>(result.Image);
        Assert.Equal(0x400, output.Length);
        Assert.True(PeView.TryParse(output, out var rebuilt));
        Assert.Equal(0x1000u, rebuilt.EntryRva);
        Assert.Single(rebuilt.Sections);
    }

    [Fact]
    public void UpxStaticUnpackRebuildsExecutionReadyImageEndToEnd()
    {
        byte[] packed = MinimalRunnableUpxPe();

        StaticUnpackResult result = new UpxStaticUnpacker().Unpack(packed);

        Assert.True(result.Applicable);
        Assert.True(result.Ok, result.Error);
        Assert.True(result.CanExecute, result.Log);
        byte[] output = Assert.IsType<byte[]>(result.Image);
        Assert.Equal(0xE00, output.Length);
        Assert.True(PeView.TryParse(output, out PeView rebuilt));
        Assert.Equal((0x2200u, 40u), rebuilt.DataDir(PeConstants.DirImport));
        Assert.Equal((0x3000u, 0x104u), rebuilt.DataDir(PeConstants.DirResource));
        Assert.Equal((0x4000u, 8u), rebuilt.DataDir(PeConstants.DirBaseReloc));
        Assert.Equal("KERNEL32.DLL\0",
            System.Text.Encoding.ASCII.GetString(output, 0x780, 13));
        Assert.Equal("ExitProcess\0",
            System.Text.Encoding.ASCII.GetString(output, 0x762, 12));
        Assert.Equal(new byte[] { 1, 2, 3, 4 }, output[0xB00..0xB04]);
        Assert.Equal(new byte[] { 0, 0, 0, 0, 8, 0, 0, 0 }, output[0xC00..0xC08]);
    }

    [Fact]
    public void UpxStaticUnpackRejectsNrvReadPastCompressedBlock()
    {
        byte[] packed = MinimalStaticallyUnpackableUpxPe();
        const int header = 0x1E0;
        uint shortened = BitConverter.ToUInt32(packed, header + 20) - 1;
        Put32(packed, header + 20, shortened);
        Put32(packed, header + 12,
            Adler32ForTest(packed.AsSpan(0x200, (int)shortened)));

        StaticUnpackResult result = new UpxStaticUnpacker().Unpack(packed);

        Assert.False(result.Ok);
        Assert.Null(result.Image);
    }

    [Fact]
    public void UpxStaticUnpackRejectsSectionOverlappingHeaders()
    {
        byte[] packed = MinimalStaticallyUnpackableUpxPe(originalRawOffset: 0x100);

        StaticUnpackResult result = new UpxStaticUnpacker().Unpack(packed);

        Assert.False(result.Ok);
        Assert.Contains("raw-data range", result.Log);
    }

    [Fact]
    public void UpxStaticUnpackHonorsPreCancelledToken()
    {
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        byte[] packed = MinimalStaticallyUnpackableUpxPe();

        Assert.Throws<OperationCanceledException>(
            () => StaticUnpackerRegistry.FindApplicable(packed, cancellation.Token));
        Assert.Throws<OperationCanceledException>(
            () => new UpxStaticUnpacker().Unpack(packed, cancellation.Token));
    }

    [Fact]
    public void UpxRuntimeRebuildRestoresOrdinaryImports()
    {
        byte[] packed = MinimalMappedPe();
        const int packedRaw = 0x200;
        "KERNEL32.DLL\0"u8.CopyTo(packed.AsSpan(packedRaw + 0x20));
        Assert.True(PeView.TryParse(packed, out PeView packedPe));

        byte[] recovered = new byte[0x500];
        const int extra = 0x20;
        Put32(recovered, extra, 0x300);
        Put32(recovered, extra + 4, 0);
        Put32(recovered, 0x300, 0x20);
        Put32(recovered, 0x304, 0x100);
        recovered[0x308] = 1;
        "ExitProcess\0"u8.CopyTo(recovered.AsSpan(0x309));
        Put32(recovered, 0x200 + 12, 0x1180);
        BitConverter.GetBytes(0x1160UL).CopyTo(recovered, 0x100);

        object?[] arguments =
        [
            packed, packedPe, recovered, extra, 0x1000u, 0x1200u, 40u, true,
            new System.Text.StringBuilder(), CancellationToken.None,
        ];
        Assert.True(InvokeUpxPrivate("TryRebuildImports", arguments));

        Assert.Equal(0x28, Assert.IsType<int>(arguments[3]));
        Assert.Equal(0x1100u, BitConverter.ToUInt32(recovered, 0x200 + 16));
        Assert.Equal("KERNEL32.DLL\0",
            System.Text.Encoding.ASCII.GetString(recovered, 0x180, 13));
        Assert.Equal("ExitProcess\0",
            System.Text.Encoding.ASCII.GetString(recovered, 0x162, 12));
        Assert.Equal(0x1160UL, BitConverter.ToUInt64(recovered, 0x100));
        Assert.Equal(0UL, BitConverter.ToUInt64(recovered, 0x108));
    }

    [Fact]
    public void UpxRuntimeRebuildReservesNullImportDescriptor()
    {
        byte[] packed = MinimalMappedPe();
        const int packedRaw = 0x200;
        "FIRST.DLL\0"u8.CopyTo(packed.AsSpan(packedRaw + 0x20));
        "SECOND.DLL\0"u8.CopyTo(packed.AsSpan(packedRaw + 0x30));
        Assert.True(PeView.TryParse(packed, out PeView packedPe));

        byte[] recovered = new byte[0x500];
        const int extra = 0x20;
        Put32(recovered, extra, 0x300);
        Put32(recovered, 0x300, 0x20);
        Put32(recovered, 0x304, 0x100);
        Put32(recovered, 0x309, 0x30);
        Put32(recovered, 0x30D, 0x120);

        object?[] arguments =
        [
            packed, packedPe, recovered, extra, 0x1000u, 0x1200u, 40u, true,
            new System.Text.StringBuilder(), CancellationToken.None,
        ];
        Assert.False(InvokeUpxPrivate("TryRebuildImports", arguments));
    }

    [Fact]
    public void UpxRuntimeRebuildRejectsPackedStringCrossingSectionEnd()
    {
        byte[] packed = [.. MinimalMappedPe(), .. new byte[0x100]];
        "NO-NULL!"u8.CopyTo(packed.AsSpan(0x3F8));
        Assert.True(PeView.TryParse(packed, out PeView packedPe));

        byte[] recovered = new byte[0x500];
        const int extra = 0x20;
        Put32(recovered, extra, 0x300);
        Put32(recovered, 0x300, 0x1F8);
        Put32(recovered, 0x304, 0x100);

        object?[] arguments =
        [
            packed, packedPe, recovered, extra, 0x1000u, 0x1200u, 40u, true,
            new System.Text.StringBuilder(), CancellationToken.None,
        ];
        Assert.False(InvokeUpxPrivate("TryRebuildImports", arguments));
    }

    [Fact]
    public void UpxExecutionReadyValidationRejectsDirectoryInVirtualOnlyTail()
    {
        byte[] output = MinimalMappedPe();
        int opt = 0x80 + PeConstants.OptHeaderFromSig;
        int section = opt + 0xF0;
        Put32(output, section + PeConstants.Sec_VirtualSize, 0x400);
        Put32(output, opt + PeConstants.DataDirBase64 + PeConstants.DirImport * 8, 0x2200);
        Put32(output, opt + PeConstants.DataDirBase64 + PeConstants.DirImport * 8 + 4, 40);
        Assert.True(PeView.TryParse(output, out PeView outputPe));

        object?[] arguments =
        [
            new byte[0x1400], output, outputPe, 0x1000u,
            new System.Text.StringBuilder(), CancellationToken.None,
        ];
        Assert.False(InvokeUpxPrivate("ValidateSerializedDirectories", arguments));
    }

    [Fact]
    public void UpxRuntimeRebuildRestoresRelocationValuesAndBlocks()
    {
        byte[] recovered = new byte[0x500];
        const int extra = 0x20;
        Put32(recovered, extra, 0x300);
        recovered[extra + 4] = 0;
        recovered[0x300] = 0xF0;
        recovered[0x301] = 0x04;
        recovered[0x302] = 0x01; // delta 0x104: initial -4 -> target offset 0x100
        recovered[0x303] = 0;
        new byte[] { 0, 0, 0, 0, 0, 0, 0x12, 0x34 }.CopyTo(recovered, 0x100);

        object?[] arguments =
        [
            recovered, extra, 0x1000u, 0x1200u, 0x100u, 0x140000000UL, true,
            0x10, new System.Text.StringBuilder(), CancellationToken.None,
        ];
        Assert.True(InvokeUpxPrivate("TryRebuildRelocations", arguments));

        Assert.Equal(0x25, Assert.IsType<int>(arguments[1]));
        Assert.Equal(0x140002234UL, BitConverter.ToUInt64(recovered, 0x100));
        Assert.Equal(0x1000u, BitConverter.ToUInt32(recovered, 0x200));
        Assert.Equal(12u, BitConverter.ToUInt32(recovered, 0x204));
        Assert.Equal((ushort)0xA100, BitConverter.ToUInt16(recovered, 0x208));
    }

    [Fact]
    public void UpxRuntimeRebuildRestoresMovedResourcePayload()
    {
        byte[] packed = MinimalMappedPe();
        const int raw = 0x200;
        Put16(packed, raw + 14, 1);
        Put32(packed, raw + 16, 10);
        Put32(packed, raw + 20, 0x80000018);
        Put16(packed, raw + 0x18 + 14, 1);
        Put32(packed, raw + 0x18 + 16, 1);
        Put32(packed, raw + 0x18 + 20, 0x80000030);
        Put16(packed, raw + 0x30 + 14, 1);
        Put32(packed, raw + 0x30 + 16, 1033);
        Put32(packed, raw + 0x30 + 20, 0x48);
        Put32(packed, raw + 0x48, 0x2060);
        Put32(packed, raw + 0x4C, 4);
        Put32(packed, raw + 0x5C, 0x1280);
        new byte[] { 1, 2, 3, 4 }.CopyTo(packed, raw + 0x60);
        Assert.True(PeView.TryParse(packed, out PeView packedPe));

        byte[] recovered = new byte[0x500];
        Array originalSections = UpxOriginalSections(
            (0x1200u, 0x200u, 0x200u, 0x200u, 0x4000_0040u));
        object?[] arguments =
        [
            packed, packedPe, recovered, 0x1000u, 0x1200u, 0x100u, 0x2000u, 0x100u,
            (ushort)0, new System.Text.StringBuilder(), originalSections, CancellationToken.None,
        ];
        Assert.True(InvokeUpxPrivate("TryRebuildResources", arguments));

        Assert.Equal(0x1280u, BitConverter.ToUInt32(recovered, 0x200 + 0x48));
        Assert.Equal(new byte[] { 1, 2, 3, 4 }, recovered[0x280..0x284]);

        Put32(packed, raw + 0x5C, 0x1100);
        arguments[2] = new byte[0x500];
        Assert.False(InvokeUpxPrivate("TryRebuildResources", arguments));

        Put32(packed, raw + 0x5C, 0x1220);
        arguments[2] = new byte[0x500];
        Assert.False(InvokeUpxPrivate("TryRebuildResources", arguments));
    }

    private static byte[]? InvokeUpxLzma(byte[] packed, int outputLength)
    {
        MethodInfo decode = typeof(UpxStaticUnpacker).GetMethod(
            "DecodeUpxLzma", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new MissingMethodException(typeof(UpxStaticUnpacker).FullName, "DecodeUpxLzma");
        return (byte[]?)decode.Invoke(
            null, [packed, 0, packed.Length, outputLength, CancellationToken.None]);
    }

    private static bool InvokeUpxPrivate(string methodName, object?[] arguments)
    {
        MethodInfo method = typeof(UpxStaticUnpacker).GetMethod(
            methodName, BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new MissingMethodException(typeof(UpxStaticUnpacker).FullName, methodName);
        return Assert.IsType<bool>(method.Invoke(null, arguments));
    }

    private static Array UpxOriginalSections(
        params (uint VirtualAddress, uint VirtualSize, uint RawOffset, uint RawSize, uint Characteristics)[] sections)
    {
        Type sectionType = typeof(UpxStaticUnpacker).GetNestedType(
            "OriginalSection", BindingFlags.NonPublic)
            ?? throw new MissingMemberException(typeof(UpxStaticUnpacker).FullName, "OriginalSection");
        Array result = Array.CreateInstance(sectionType, sections.Length);
        for (int i = 0; i < sections.Length; i++)
        {
            var section = sections[i];
            object value = Activator.CreateInstance(
                sectionType,
                [
                    section.VirtualAddress, section.VirtualSize, section.RawOffset,
                    section.RawSize, section.Characteristics,
                ])!;
            result.SetValue(value, i);
        }
        return result;
    }

    [Fact]
    public void ByteSearchRejectsMismatchedMask()
    {
        string path = Write("search.bin", [0x10, 0x20, 0x30]);
        using var image = RawImage.Load(path, 0, 32);
        Assert.Throws<ArgumentException>(() => ByteSearch.Find(image, 0, [0x10, 0x20], [true], true));
    }

    [Fact]
    public void ByteSearchFindsAddressZero()
    {
        string path = Write("base-zero.bin", [0x48, 0x8B, 0x01]);
        using var image = RawImage.Load(path, 0, 64);
        Assert.Equal(0UL, ByteSearch.Find(image, 0, [0x48, 0x8B], null, true));
    }

    [Fact]
    public void ReverseSearchStreamsRepeatedMatchesAndRespectsTheWrapBoundary()
    {
        byte[] bytes = Enumerable.Repeat((byte)0x90, 65540).ToArray();
        bytes[65535] = 0xAB;
        bytes[65536] = 0xCD;
        using var image = RawImage.Load(Write("search-wrap.bin", bytes), 0, 64);
        long before = GC.GetAllocatedBytesForCurrentThread();
        var hit = ByteSearch.Find(image, 65533, [0x90, 0x90], null, false);
        Assert.Equal(65533UL, hit);
        Assert.True(GC.GetAllocatedBytesForCurrentThread() - before < 1024 * 1024);
        Assert.Equal(65535UL, ByteSearch.Find(image, 0, [0xAB, 0xCD], null, false));
        Assert.Equal(65535UL, ByteSearch.Find(image, 65539, [0xAB, 0xCD], null, true));
    }

    [Fact]
    public void CallGraphKeepsCallerAtAddressZero()
    {
        string path = Write("callgraph-zero.bin", [0xC3, 0xC3]);
        using var image = RawImage.Load(path, 0, 64);
        var caller = new Function { Va = 0, Name = "zero" };
        var xrefs = new XrefDatabase();
        xrefs.Add(0, 1, XrefKind.Call);
        var result = new AnalysisResult
        {
            Image = image,
            Linear = new LinearIndex(),
            Functions = [caller],
            FunctionByVa = new Dictionary<ulong, Function> { [0] = caller },
            Xrefs = xrefs,
            Strings = [],
            JumpTables = new Dictionary<ulong, ulong[]>(),
            StringPointerSlots = new Dictionary<ulong, ulong>(),
            Warnings = [],
            Names = new Dictionary<ulong, string> { [0] = "zero" },
            Comments = new Dictionary<ulong, string>(),
        };

        CallGraph graph = CallGraph.Build(result);
        Assert.Equal(0UL, graph.ContainingFunction(0));
        Assert.Equal([1UL], graph.Callees(0));
        Assert.Equal([0UL], graph.Callers(1));
    }

    [Fact]
    public void PatchVaRejectsPartialSpanWithoutChangingBytes()
    {
        string path = Write("patch.bin", [1, 2, 3, 4]);
        using var image = RawImage.Load(path, 0x1000, 32);
        Assert.False(image.PatchVa(0x1002, [9, 9, 9]));
        Assert.Equal(new byte[] { 1, 2, 3, 4 }, image.ReadBytesAtVa(0x1000, 4));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void StringScannerRejectsInvalidMinimumLength(int minimum)
    {
        string path = Write("strings.bin", "hello\0"u8.ToArray());
        using var image = RawImage.Load(path, 0, 32);
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            StringScanner.Scan(image, minLength: minimum, includeExecutable: true));
    }

    [Fact]
    public void StringScannerRejectsNegativeResultLimit()
    {
        string path = Write("strings-limit.bin", "hello\0"u8.ToArray());
        using var image = RawImage.Load(path, 0, 32);
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            StringScanner.Scan(image, maxResults: -1, includeExecutable: true));
    }

    [Fact]
    public void ExecutableStringScanDoesNotSpendLimitOnUnreferencedCandidates()
    {
        byte[] bytes = Enumerable.Range(0, 24)
            .SelectMany(i => System.Text.Encoding.ASCII.GetBytes($"text{i:D2}\0"))
            .ToArray();
        string path = Write("referenced-string.bin", bytes);
        using var image = RawImage.Load(path, 0, 32);
        ulong wanted = (ulong)(23 * 7);
        var found = StringScanner.Scan(image, new HashSet<ulong> { wanted },
            minLength: 4, maxResults: 1);
        Assert.Collection(found, value => Assert.Equal(wanted, value.Va));
    }

    [Fact]
    public void Arm64PeRoutesToArm64DecoderArchitecture()
    {
        string path = Write("arm64.exe", MinimalArm64Pe());
        using var image = PeImage.Load(path);
        Assert.Equal(Architecture.Arm64, image.Arch);
        Assert.Equal("arm64", image.ArchName);
        Assert.Equal(64, image.Bitness);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ImportTailJumpRequiresAnExactSlot(bool indexed)
    {
        // jmp [0x1020] versus jmp [eax*4+0x1020]
        byte[] bytes = indexed ? [0xFF,0x24,0x85,0x20,0x10,0,0] : [0xFF,0x25,0x20,0x10,0,0];
        using var raw = RawImage.Load(Write("tail.bin", bytes), 0x1000, 32);
        using var image = new ImportedImage(raw, new ImportEntry("kernel32.dll", "GetCurrentProcessId", 0x1020));
        var result = AnalysisEngine.Analyze(image);
        var fn = Decompiler.Decompile(result.FunctionByVa[0x1000], result);
        Assert.Equal(!indexed, fn.PseudoC.Any(l => string.Concat(l.Tokens.Select(t => t.Text)) == "return GetCurrentProcessId();"));
        Assert.Equal(indexed, fn.LowIl.Any(l => l.Tokens.FirstOrDefault().Text == "goto"));
    }

    [Theory]
    [InlineData((byte)0xC3, true)]
    [InlineData((byte)0x0F, false)]
    public void SpeculativeThunkRequiresDecodableDestination(byte lastByte, bool viable)
    {
        var bytes = Enumerable.Repeat((byte)0xCC, 0x32).ToArray();
        bytes[0] = 0xC3;
        Convert.FromHexString("BE01000000E915000000").CopyTo(bytes, 0x11); // mov esi,1; jmp 0x1030
        bytes[0x30] = 0x4D; // dec ebp
        bytes[0x31] = lastByte;
        using var image = RawImage.Load(Write("gap-thunk.bin", bytes), 0x1000, 32);
        var analysis = AnalysisEngine.Analyze(image);
        Assert.Equal(viable, analysis.FunctionByVa.ContainsKey(0x1011));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void LoneJumpOutOfImageRequiresDiscoveredEntry(bool entered)
    {
        var bytes = Enumerable.Repeat((byte)0xCC, 0x18).ToArray();
        Convert.FromHexString(entered ? "EB0E" : "C3").CopyTo(bytes, 0);
        Convert.FromHexString("E90000007F").CopyTo(bytes, 0x10);
        using var image = RawImage.Load(Write("gap-jump-outside-image.bin", bytes), 0x1000, 32);
        var linear = AnalysisEngine.Analyze(image).Linear;

        long line = linear.IndexOf(0x1010);
        Assert.Equal(entered, linear.VaAt(line) == 0x1010 && linear.IsReachableCodeAt(line));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ImmediateOfAPushDoesNotSupplyEvidenceForAGuessedThunk(bool entered)
    {
        var bytes = Enumerable.Repeat((byte)0xCC, 0x33).ToArray();
        bytes[0] = 0xC3;
        bytes[0x10] = 0x68;
        // xor eax,[ecx]; add [eax],al; jmp 1030.
        Convert.FromHexString("33010000E916000000").CopyTo(bytes, 0x11);
        Convert.FromHexString("0F04").CopyTo(bytes, 0x1A);
        bytes[0x30] = 0xC3;
        using var image = RawImage.Load(Write("gap-thunk-side-effect.bin", bytes), 0x1000, 32, entered ? 0x1011UL : 0x1000UL, []);
        var result = AnalysisEngine.Analyze(image);

        Assert.Equal(entered, result.FunctionByVa.ContainsKey(0x1011));
        Assert.Equal(entered, result.Linear.IsReachableCodeAt(result.Linear.IndexOf(0x1011)));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AGuessCannotUseTheTailJumpOfAnExistingBlock(bool entered)
    {
        var bytes = Enumerable.Repeat((byte)0xCC, 0x31).ToArray();
        Convert.FromHexString(entered ? "741EEB18" : "EB1ECCCC").CopyTo(bytes, 0);
        Convert.FromHexString("89C089D2EB0E").CopyTo(bytes, 0x1C);
        bytes[0x30] = 0xC3;
        using var image = RawImage.Load(Write("shared-tail-jump.bin", bytes), 0x1000, 32, 0x1000, []);
        var linear = AnalysisEngine.Analyze(image).Linear;

        Assert.Equal(entered, linear.IsReachableCodeAt(linear.IndexOf(0x101C)));
        Assert.True(linear.IsReachableCodeAt(linear.IndexOf(0x1020)));
    }

    [Fact]
    public void OpaqueDispatchPreservesRegisterAndFrameRelativeWrites()
    {
        // lea esi,[esi+8]; shr esi,0x40 (effective count zero); mov [ebp+0x40],esp; jmp [esi]
        using var image = RawImage.Load(Write("handoff.bin", Convert.FromHexString("8D7608C1EE40896540FF26")), 0x1000, 32);
        var analysis = AnalysisEngine.Analyze(image);
        var fn = Decompiler.Decompile(analysis.FunctionByVa[0x1000], analysis);
        var lines = fn.PseudoC.Select(l => string.Concat(l.Tokens.Select(t => t.Text))).ToList();
        Assert.Contains("esi = esi + 8;", lines);
        Assert.DoesNotContain(lines, l => l.Contains(">>"));
        Assert.Contains("*(ebp + 0x40) = esp;", lines);
        Assert.Contains("goto *(*(esi));", lines);
    }

    [Fact]
    public void IndirectDispatchThroughAnotherBlockPreservesState()
    {
        // mov eax,[ebp+8]; lea esi,[esi+12]; jmp +1; int3; jmp [esi]
        using var image = RawImage.Load(Write("dispatch-edge.bin", Convert.FromHexString("8B45088D760CEB01CCFF26")), 0x1000, 32);
        var analysis = AnalysisEngine.Analyze(image);
        var f = analysis.FunctionByVa[0x1000];
        var lines = Decompiler.Decompile(f, analysis).PseudoC.Select(l => string.Concat(l.Tokens.Select(t => t.Text))).ToList();
        Assert.Contains("eax = *(ebp + 8);", lines);
        Assert.Contains("esi = esi + 0xC;", lines);
        Assert.Contains("goto *(*(esi));", lines);
        Assert.Equal(EmuStatus.UnknownBranch, Decompiler.Emulate(f, analysis).Status);
        Assert.Contains(Decompiler.DecompileToCompilableC(f, analysis),
            l => string.Concat(l.Tokens.Select(t => t.Text)).Contains("return __indirect_jump("));
    }

    [Theory]
    [InlineData("8B01FF6044", true)]                 // jump through vtable slot
    [InlineData("8B492C8B018B4044FFE0", true)]       // forwarded receiver, slot loaded into eax
    [InlineData("8B410483C1048B4044FFE0", true)]     // embedded receiver
    [InlineData("8B410483C1088B4044FFE0", false)]    // receiver adjustment doesn't match
    [InlineData("8B0164FF6044", false)]             // FS segment
    [InlineData("8B01FF648804", false)]             // indexed jump
    [InlineData("8B0166FF6044", false)]             // 16-bit near jump
    [InlineData("508B01FF6044", false)]             // stack changes before the jump
    public void VirtualDispatchWrapperPreservesReceiverAndSlot(string hex, bool recognized)
    {
        using var image = RawImage.Load(Write("dispatch.bin", Convert.FromHexString(hex)), 0x1000, 32);
        var result = AnalysisEngine.Analyze(image);
        var fn = Decompiler.Decompile(result.FunctionByVa[0x1000], result);
        var lines = fn.PseudoC.Select(l => string.Concat(l.Tokens.Select(t => t.Text))).ToArray();
        Assert.Equal(recognized, lines.Any(l => l.StartsWith("return ")));
        if (recognized)
        {
            Assert.Contains(lines, l => l.Contains("0x44"));
            Assert.Contains(lines, l => l.StartsWith("return ") && l.EndsWith("(ecx);"));
            Assert.DoesNotContain(lines, l => l.Contains("__asm"));
        }
    }

    [Theory]
    [InlineData(true, 3, 12, false)]
    [InlineData(false, 3, 12, true)]
    [InlineData(true, 4, 12, true)]
    [InlineData(true, 3, 16, true)]
    public void RebasedPeCodePointersNeedRelocatedStorage(bool dynamicBase, int type, int directorySize, bool heuristic)
    {
        byte[] pe = MinimalMappedPe();
        Array.Resize(ref pe, 0x600);
        const int opt = 0x98;
        Put16(pe, 0x84, PeConstants.Machine_x86);
        Put16(pe, 0x86, 2);
        Array.Clear(pe, opt, 0xF0);
        Put16(pe, opt, PeConstants.Pe32Magic);
        Put16(pe, opt + 70, (ushort)(dynamicBase ? 0x40 : 0));
        Put32(pe, opt + PeConstants.Opt_ImageBase32, 0x400000);
        Put32(pe, opt + 16, 0x1000);
        Put32(pe, opt + PeConstants.Opt_SizeOfHeaders, 0x200);
        Put32(pe, opt + PeConstants.Opt_SizeOfImage, 0x3000);
        Put32(pe, opt + PeConstants.NumberOfRvaAndSizesOffset(false), 16);
        int dir = opt + PeConstants.DataDirBaseOffset(false) + 5 * 8;
        Put32(pe, dir, 0x2100);
        Put32(pe, dir + 4, (uint)directorySize + 12);
        PutOriginalSection(pe, opt + 0xF0 + 40, ".text", 0x1000, 0x200, 0x400, 0x200, 0x60000020);
        Put32(pe, 0x200, 0x401000);
        Put32(pe, 0x204, 0x401010);
        Put32(pe, 0x208, 0x401010); // duplicate target with a relocated slot
        Put32(pe, 0x211, 0x4010A0); // unaligned stored pointer with a HIGHLOW fixup
        Put32(pe, 0x215, 0x4010B0); // unaligned value without a fixup
        Put32(pe, 0x300, 0x2000);
        Put32(pe, 0x304, 12);
        Put16(pe, 0x308, (ushort)((type << 12) | 8));
        Put16(pe, 0x30A, 0x3011);
        Put32(pe, 0x30C, 0x1000);
        Put32(pe, 0x310, 12);
        Put16(pe, 0x314, 0x3001);
        Put16(pe, 0x316, 0x3050);
        // mov esi,0x401050; sbb eax,0x401071; movsx eax,word [0x401082]; ret
        Convert.FromHexString("BE501040001D711040000FBF0582104000C3").CopyTo(pe, 0x400);
        Put32(pe, 0x450, 0x4010CE); // pointer stored in .text, first byte also decodes as INTO
        Convert.FromHexString("FFF589E583EC20C9C3").CopyTo(pe, 0x4A0);
        Convert.FromHexString("FFF589E583EC20C9C3").CopyTo(pe, 0x4B0);
        pe[0x4CE] = 0xC3;
        using var image = PeImage.Load(Write("relocated-slots.exe", pe));
        var pointers = PointerScanner.CollectCodePointers(image);
        Assert.Contains(0x401010UL, pointers);
        Assert.Equal(heuristic, pointers.Contains(0x401000UL));
        Assert.Equal(!heuristic, pointers.Contains(0x4010A0UL));
        Assert.DoesNotContain(0x4010B0UL, pointers);
        var analysis = AnalysisEngine.Analyze(image);
        Assert.Contains(analysis.Xrefs.To(0x401050), x => x.Kind == XrefKind.Data);
        Assert.Equal(heuristic, analysis.FunctionByVa.ContainsKey(0x401050));
        foreach (ulong operand in new ulong[] { 0x401071, 0x401082 })
        {
            Assert.Contains(analysis.Xrefs.To(operand), x => x.Kind == XrefKind.Data);
            Assert.Equal(heuristic, analysis.FunctionByVa.ContainsKey(operand));
        }
        if (!heuristic) Assert.Contains(0x4010CEUL, analysis.FunctionByVa.Keys);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void RelocatedPointerTableInsidePeCodeGetsDataRowsAndExportLabel(bool linkedSlot, bool independentEntries)
    {
        byte[] pe = MinimalMappedPe();
        Array.Resize(ref pe, 0x600);
        const int opt = 0x98;
        Put16(pe, 0x84, PeConstants.Machine_x86);
        Put16(pe, 0x86, 2);
        Array.Clear(pe, opt, 0xF0);
        Put16(pe, opt, PeConstants.Pe32Magic);
        Put16(pe, opt + 70, 0x40);
        Put32(pe, opt + PeConstants.Opt_ImageBase32, 0x400000);
        Put32(pe, opt + 16, 0x1000);
        Put32(pe, opt + PeConstants.Opt_SizeOfHeaders, 0x200);
        Put32(pe, opt + PeConstants.Opt_SizeOfImage, 0x3000);
        Put32(pe, opt + PeConstants.NumberOfRvaAndSizesOffset(false), 16);
        int dir = opt + PeConstants.DataDirBaseOffset(false) + 5 * 8;
        Put32(pe, dir, 0x2100);
        Put32(pe, dir + 4, 32);
        PutOriginalSection(pe, opt + 0xF0 + 40, ".text", 0x1000, 0x200, 0x400, 0x200, 0x60000020);

        // Jump over an unaligned table. Bytes resembling a function prologue precede it.
        Array.Fill<byte>(pe, 0xCC, 0x400, 0x200);
        Convert.FromHexString("EB12558BEC").CopyTo(pe, 0x400);
        Put32(pe, 0x405, 0x401014);
        Put32(pe, 0x409, 0x401017);
        Put32(pe, 0x40D, 0x402000);
        Put32(pe, 0x430, 0x401014);
        Put32(pe, 0x434, 0x401017);
        Put32(pe, 0x438, 0x402000);
        Convert.FromHexString("558BEC5DC3").CopyTo(pe, 0x414);
        // Real branches into both relocated decodes and directly into the carry test.
        if (independentEntries)
            Convert.FromHexString("0F84920000000F88AB0000000F8BC90000000F81D0000000C3").CopyTo(pe, 0x418);
        else
            Convert.FromHexString("6800204000EBFFF358C3").CopyTo(pe, 0x419);
        // The preliminary sweep discovers an apparent call into the table from unseeded bytes.
        Convert.FromHexString("E8C0FFFFFF").CopyTo(pe, 0x440);
        // The first two bytes of this relocated pointer look like a jump. The preceding MOV
        // must not turn the pointer into the second instruction of an inferred thunk.
        Convert.FromHexString("89C0").CopyTo(pe, 0x451);
        Put32(pe, 0x453, 0x4020EB);
        Convert.FromHexString("33C0C3").CopyTo(pe, 0x475);
        // A different MOV really does consume a relocated dword and jumps to known code.
        Convert.FromHexString("B800204000EB8D").CopyTo(pe, 0x480);
        // A speculative sweep can decode through this RET into an isolated pointer.
        Convert.FromHexString("0FA2C3BC00204000C3").CopyTo(pe, 0x4A0);
        if (linkedSlot) Put32(pe, 0x460, 0x4010A4);
        // A relocated pointer between PUSH and RET bytes is ambiguous until a branch reaches it.
        Convert.FromHexString("89D26814104000C3").CopyTo(pe, 0x4AE);
        // An opcode-shaped prefix immediately before a relocated absolute address.
        Convert.FromHexString("40E914104000").CopyTo(pe, 0x4CF);
        // A guessed thunk reaches CMC/XOR/JC. A separate entry can take the carry edge.
        Convert.FromHexString("89C0EB0C").CopyTo(pe, 0x4E0);
        Convert.FromHexString("F531C07201C33FC3").CopyTo(pe, 0x4F0);
        // The same short jump appears after a pointer, with and without a real entry.
        Put32(pe, 0x4FC, 0x402000);
        Convert.FromHexString("89C0EBFFF358C3").CopyTo(pe, 0x500);
        Put32(pe, 0x300, 0x1000);
        Put32(pe, 0x304, 32);
        Put16(pe, 0x308, 0x3005);
        Put16(pe, 0x30A, 0x3009);
        Put16(pe, 0x30C, 0x300D);
        Put16(pe, 0x30E, 0x3053);
        Put16(pe, 0x310, 0x3081);
        Put16(pe, 0x312, 0x30A4);
        if (linkedSlot) Put16(pe, 0x314, 0x3060);
        Put16(pe, 0x316, 0x30B1);
        Put16(pe, 0x318, 0x30D1);
        Put16(pe, 0x31A, 0x30FC);
        if (!independentEntries) Put16(pe, 0x31C, 0x301A);

        using var image = PeImage.Load(Write("embedded-table.exe", pe));
        var analysis = AnalysisEngine.Analyze(image);
        var linear = analysis.Linear;
        foreach (ulong slot in new ulong[] { 0x401005, 0x401009, 0x40100D })
        {
            long line = linear.IndexOf(slot);
            Assert.Equal(slot, linear.VaAt(line));
            Assert.Equal(LinearLineKind.PointerData, linear.KindAt(line));
            Assert.True(linear.IsDataAt(line));
            Assert.False(linear.IsReachableCodeAt(line));
        }
        Assert.False(linear.IsPointerDataAt(linear.IndexOf(0x401030)));
        Assert.True(linear.IsReachableCodeAt(linear.IndexOf(0x401014)));
        Assert.Equal("Pointer table (3 entries)", analysis.Comments[0x401005]);
        Assert.False(analysis.Names.ContainsKey(0x401005));
        Assert.False(analysis.FunctionByVa.ContainsKey(0x401005));
        long isolated = linear.IndexOf(0x401053);
        Assert.Equal(0x401053UL, linear.VaAt(isolated));
        Assert.Equal(LinearLineKind.PointerData, linear.KindAt(isolated));
        Assert.Equal("Relocated pointer", analysis.Comments[0x401053]);
        Assert.True(linear.IsReachableCodeAt(linear.IndexOf(0x401080)));
        Assert.True(linear.IsReachableCodeAt(linear.IndexOf(0x4010A0)));
        Assert.True(linear.IsReachableCodeAt(linear.IndexOf(0x4010A2)));
        Assert.True(linear.IsDataAt(linear.IndexOf(0x4010A3)));
        Assert.Equal(LinearLineKind.PointerData, linear.KindAt(linear.IndexOf(0x4010A4)));
        long push = linear.IndexOf(0x4010B0);
        Assert.Equal(independentEntries, linear.VaAt(push) == 0x4010B0 && linear.IsReachableCodeAt(push));
        if (!independentEntries) Assert.Equal(LinearLineKind.PointerData, linear.KindAt(linear.IndexOf(0x4010B1)));
        long jump = linear.IndexOf(0x4010D0);
        Assert.Equal(independentEntries, linear.VaAt(jump) == 0x4010D0 && linear.IsReachableCodeAt(jump));
        if (!independentEntries) Assert.Equal(LinearLineKind.PointerData, linear.KindAt(linear.IndexOf(0x4010D1)));
        Assert.True(new Disassembler(image).TryDecodeAt(0x4010D0, out var encodedJump));
        Assert.Equal(independentEntries, analysis.Xrefs.To(encodedJump.NearBranchTarget)
            .Any(xref => xref.From == 0x4010D0 && xref.Kind == XrefKind.Jump));
        Assert.True(linear.IsReachableCodeAt(linear.IndexOf(0x4010F3)));
        long carryTarget = linear.IndexOf(0x4010F6);
        Assert.Equal(independentEntries, linear.VaAt(carryTarget) == 0x4010F6 && linear.IsReachableCodeAt(carryTarget));
        foreach (ulong address in new ulong[] { 0x401100, 0x401102, 0x401103 })
        {
            long line = linear.IndexOf(address);
            Assert.Equal(independentEntries, linear.VaAt(line) == address && linear.IsReachableCodeAt(line));
        }
        long interior = linear.IndexOf(0x401101);
        Assert.False(linear.VaAt(interior) == 0x401101 && linear.IsReachableCodeAt(interior));
        Assert.Contains(new Xref(0x401009, 0x401017, XrefKind.Data), analysis.Xrefs.To(0x401017));
        if (!independentEntries)
        {
            Assert.True(linear.IsReachableCodeAt(linear.IndexOf(0x401018)));
            Assert.True(linear.IsDataAt(linear.IndexOf(0x401019)));
        }

        using var writer = new StringWriter();
        DisasmStudio.Core.Export.SourceExporter.WriteAsm(writer, analysis);
        Assert.Contains("00401005    dd ", writer.ToString());
        Assert.Contains("Pointer table (3 entries)", writer.ToString());
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void CodePointerScanDistinguishesVolatileAccessRvasFromPointers(bool is64, bool truncated)
    {
        byte[] pe = MinimalMappedPe();
        Array.Resize(ref pe, 0x10600);
        const int opt = 0x98;
        const uint imageBase = 0x10000;
        Put16(pe, 0x84, is64 ? PeConstants.Machine_x64 : PeConstants.Machine_x86);
        Put16(pe, 0x86, 2);
        Array.Clear(pe, opt, 0xF0);
        Put16(pe, opt, is64 ? PeConstants.Pe32PlusMagic : PeConstants.Pe32Magic);
        Put32(pe, opt + (is64 ? PeConstants.Opt_ImageBase64 : PeConstants.Opt_ImageBase32), imageBase);
        Put32(pe, opt + PeConstants.Opt_SizeOfHeaders, 0x200);
        Put32(pe, opt + PeConstants.Opt_SizeOfImage, 0x21000);
        Put32(pe, opt + PeConstants.NumberOfRvaAndSizesOffset(is64), 16);
        int directory = opt + PeConstants.DataDirBaseOffset(is64) + 10 * 8;
        Put32(pe, directory, 0x2000); // load config at start of .data
        Put32(pe, directory + 4, 64);
        int reloc = opt + PeConstants.DataDirBaseOffset(is64) + 5 * 8;
        Put32(pe, reloc, 0x21A0);
        Put32(pe, reloc + 4, 24);
        Put32(pe, 0x3A0, 0x20000); // page RVA numerically equal to the .text VA
        Put32(pe, 0x3A4, 12);
        Put32(pe, 0x3AC, 0x20020); // malformed block, resume pointer discovery here
        Put32(pe, 0x3B0, 0x20028); // its invalid size field is an aligned absolute pointer
        PutOriginalSection(pe, opt + 0xF0 + 40, ".text", 0x10000, 0x10200, 0x400, 0x10200, 0x60000020);
        int field = is64 ? 0x100 : 0xA0;
        Put32(pe, 0x200, (uint)(field + (is64 ? 8 : 4)));
        Put32(pe, 0x200 + field, imageBase + 0x2120);
        Put32(pe, 0x320, 24); // volatile metadata header
        Put32(pe, 0x328, 0x2180);
        Put32(pe, 0x32C, truncated ? 0x1000u : 4u);
        Put32(pe, 0x380, 0x20010); // RVA whose unrebased value also lies in .text
        Put32(pe, 0x388, 0x20018); // ordinary absolute pointer outside the table
        using var image = PeImage.Load(Write("volatile-access.exe", pe));
        var pointers = PointerScanner.CollectCodePointers(image);
        Assert.Equal(truncated, pointers.Contains(0x20010UL));
        Assert.Contains(0x20018UL, pointers);
        Assert.DoesNotContain(0x20000UL, pointers);
        Assert.Contains(0x20028UL, pointers);
    }

    [Fact]
    public void KnownPackedPeOpensByAnalyzingItsEntryStub()
    {
        string path = Write("packed.exe", MinimalUpxPe());
        using var image = PeImage.Load(path);

        AnalysisResult result = AnalysisEngine.Analyze(image);

        Assert.Same(image, result.Image);
        Assert.NotSame(image, result.AnalysisImage);
        Assert.True(result.PackedAnalysisRestricted);
        Assert.Equal("UPX", result.PackerVerdict?.Name);
        Assert.Contains(result.Warnings, warning => warning.Contains("UPX", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(image.EntryVa, result.FunctionByVa.Keys);
        Assert.True(result.Linear.Count < 20_000,
            $"Packed payload should not become a multi-hundred-thousand-line code listing (actual {result.Linear.Count:N0}).");
    }

    [Fact]
    public void AssumeUnpackedSkipsEntryStubNarrowing()
    {
        // Same packed file as above, but analysed as already-unpacked (the "run to OEP" re-analysis path).
        // Detection must still report UPX, while the loader-stub restriction is skipped.
        string path = Write("packed-unpacked.exe", MinimalUpxPe());
        using var image = PeImage.Load(path);

        AnalysisResult result = AnalysisEngine.Analyze(image, new AnalysisOptions { AssumeUnpacked = true });

        Assert.Same(image, result.Image);
        Assert.Same(image, result.AnalysisImage);      // NOT narrowed to the stub window
        Assert.False(result.PackedAnalysisRestricted);
        Assert.Equal("UPX", result.PackerVerdict?.Name);
        Assert.Contains(result.Warnings, w => w.Contains("analysed as unpacked", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void MemoryImageEntryOverrideSeedsAnalysisAtTheOep()
    {
        // The shape a "run to OEP" dump has: memory layout, headers still naming the packer stub as the entry.
        const ulong imageBase = 0x140000000UL;
        const uint oepRva = 0x1000, stubRva = 0x3000;
        ulong oepVa = imageBase + oepRva;

        Assert.True(PeMemoryImage.TryLoadFromBytes(UnpackedMemoryImagePe(oepRva, stubRva), imageBase,
            "(unpacked process)", out var image, entryVaOverride: oepVa));

        Assert.Equal(oepVa, image.EntryVa);   // the override wins over AddressOfEntryPoint (the stub)

        AnalysisResult result = AnalysisEngine.Analyze(image, new AnalysisOptions { AssumeUnpacked = true });

        // The override is what seeds naming, recursive descent and the function list.
        Assert.True(result.Names.TryGetValue(oepVa, out string? entryName));
        Assert.Equal("start", entryName);
        Assert.Contains(oepVa, result.FunctionByVa.Keys);
        Assert.False(result.PackedAnalysisRestricted);
    }

    [Fact]
    public void MemoryImageWithoutEntryOverrideStillReportsTheHeaderEntry()
    {
        const ulong imageBase = 0x140000000UL;
        const uint oepRva = 0x1000, stubRva = 0x3000;

        Assert.True(PeMemoryImage.TryLoadFromBytes(UnpackedMemoryImagePe(oepRva, stubRva), imageBase,
            "(process)", out var image));

        Assert.Equal(imageBase + stubRva, image.EntryVa);   // unchanged for every existing caller
    }

    /// <summary>A reader over a byte block mapped at <paramref name="baseVa"/>, returning [] outside it — the
    /// short/empty reads a real process gives at the edge of a committed region.</summary>
    private static MemReader BlockReader(ulong baseVa, byte[] bytes) => (va, n) =>
    {
        if (va < baseVa || n <= 0) return [];
        long off = (long)(va - baseVa);
        if (off >= bytes.LongLength) return [];
        int take = (int)Math.Min(n, bytes.LongLength - off);
        return bytes.AsSpan((int)off, take).ToArray();
    };

    // push rbp; mov rbp,rsp — what OepValidator recognises as a function prologue.
    private static readonly byte[] Prologue = [0x55, 0x48, 0x89, 0xE5];

    [Fact]
    public void RefineToPrologueSnapsPastATrampolineToTheRealEntry()
    {
        // Three filler instructions then the prologue: the shape the section guard produces when a packer
        // lands a few instructions short of the entry point proper.
        const ulong baseVa = 0x140001000;
        byte[] code = [0x90, 0x90, 0x90, .. Prologue, 0xC3];

        ulong refined = OepScanner.RefineToPrologue(BlockReader(baseVa, code), baseVa, is64: true);

        Assert.Equal(baseVa + 3, refined);
    }

    [Fact]
    public void RefineToPrologueLeavesARealEntryAlone()
    {
        const ulong baseVa = 0x140001000;
        byte[] code = [.. Prologue, 0xC3];

        Assert.Equal(baseVa, OepScanner.RefineToPrologue(BlockReader(baseVa, code), baseVa, is64: true));
    }

    [Fact]
    public void RefineToPrologueWillNotCrossTheSectionLimit()
    {
        // The prologue sits at +3, but the section ends at +3 — snapping there would be picking up whatever
        // follows the section, not this function's entry.
        const ulong baseVa = 0x140001000;
        byte[] code = [0x90, 0x90, 0x90, .. Prologue, 0xC3];

        ulong refined = OepScanner.RefineToPrologue(BlockReader(baseVa, code), baseVa, is64: true, limit: baseVa + 3);

        Assert.Equal(baseVa, refined);
    }

    // sub rsp, 28h — a real x64 frame allocation. Decoded as 32-bit the REX prefix splits off as its own
    // instruction ("dec eax"), so this is one of the byte sequences whose meaning genuinely depends on the mode.
    private static readonly byte[] X64FrameAlloc = [0x48, 0x83, 0xEC, 0x28];

    [Fact]
    public void LooksLikeOepHonoursTheBitnessFlag()
    {
        // Pins the flag's polarity. Passing a 32-bit-ness value into these is64 parameters compiles silently and
        // inverts the decode, so the meaning is asserted rather than left to the parameter name.
        Assert.True(OepValidator.LooksLikeOep(X64FrameAlloc, is64: true));    // sub rsp, 28h
        Assert.False(OepValidator.LooksLikeOep(X64FrameAlloc, is64: false));  // dec eax — not a prologue
    }

    [Fact]
    public void RefineToPrologueDecodesInTheRequestedBitness()
    {
        // One filler byte, then an x64 prologue. In 64-bit the walk steps nop -> +1 and accepts. Decoded as
        // 32-bit the same bytes step nop -> dec eax -> and would accept at +2 instead, so a wrong bitness moves
        // the answer rather than merely failing — which is what makes it dangerous in a rebuilt PE's entry.
        const ulong baseVa = 0x140001000;
        byte[] code = [0x90, .. X64FrameAlloc, 0xC3];

        Assert.Equal(baseVa + 1, OepScanner.RefineToPrologue(BlockReader(baseVa, code), baseVa, is64: true));
        Assert.Equal(baseVa + 2, OepScanner.RefineToPrologue(BlockReader(baseVa, code), baseVa, is64: false));
    }

    [Fact]
    public void RefineToPrologueGivesUpRatherThanInventingAnEntry()
    {
        // Nothing prologue-like within the probe window: the candidate must come back untouched.
        const ulong baseVa = 0x140001000;
        byte[] code = new byte[64];   // all 0x00 — add [rax], al; never a prologue

        Assert.Equal(baseVa, OepScanner.RefineToPrologue(BlockReader(baseVa, code), baseVa, is64: true));
    }

    [Fact]
    public void PackedAnalysisBoundaryIsUsedByLazyDecompiler()
    {
        string path = Write("packed-jump.exe", MinimalUpxPe(jumpOutsideWindow: true));
        using var image = PeImage.Load(path);
        AnalysisResult result = AnalysisEngine.Analyze(image);
        Function entry = result.FunctionByVa[image.EntryVa];

        DecompiledFunction decompiled = Decompiler.Decompile(entry, result);

        Assert.NotEmpty(entry.Blocks);
        Assert.All(entry.Blocks.SelectMany(block => block.InstrVas),
            va => Assert.True(result.AnalysisImage.IsExecutableVa(va),
                $"Lazy CFG escaped the packed analysis range at {va:X}."));
        string pseudoC = string.Concat(decompiled.PseudoC.SelectMany(line => line.Tokens).Select(token => token.Text));
        Assert.DoesNotContain("decompilation error", pseudoC, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Arm64PackedPeUsesEntryStubAnalysis()
    {
        string path = Write("packed-arm64.exe", MinimalUpxPe(machine: 0xAA64));
        using var image = PeImage.Load(path);

        AnalysisResult result = AnalysisEngine.Analyze(image);

        Assert.Same(image, result.Image);
        Assert.NotSame(image, result.AnalysisImage);
        Assert.True(result.PackedAnalysisRestricted);
        Assert.Equal(Architecture.Arm64, result.AnalysisImage.Arch);
        Assert.Contains(image.EntryVa, result.FunctionByVa.Keys);
    }

    [Fact]
    public void PackedPeWithoutFileBackedEntryFallsBackSafely()
    {
        string path = Write("packed-no-entry.dll", MinimalUpxPe(includeEntry: false));
        using var image = PeImage.Load(path);

        AnalysisResult result = AnalysisEngine.Analyze(image);

        Assert.Same(image, result.AnalysisImage);
        Assert.False(result.PackedAnalysisRestricted);
        Assert.Equal("UPX", result.PackerVerdict?.Name);
        Assert.DoesNotContain(result.Warnings,
            warning => warning.Contains("limited to", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void HeuristicPackedPeAlsoUsesEntryStubAnalysis()
    {
        string path = Write("renamed-packer.exe", MinimalUpxPe(knownSectionNames: false, highEntropy: true));
        using var image = PeImage.Load(path);

        AnalysisResult result = AnalysisEngine.Analyze(image);

        Assert.Null(result.PackerVerdict?.Name);
        Assert.True(result.PackerVerdict?.IsPacked == true);
        Assert.True(result.PackedAnalysisRestricted);
        Assert.NotSame(image, result.AnalysisImage);
    }

    [Fact]
    public void MinimalElf32HeaderLoads()
    {
        byte[] elf = new byte[0x34];
        elf[0] = 0x7F; elf[1] = (byte)'E'; elf[2] = (byte)'L'; elf[3] = (byte)'F';
        elf[4] = 1; elf[5] = 1;
        Put16(elf, 0x12, 0x03);
        Put16(elf, 0x28, 0x34);
        string path = Write("minimal32.elf", elf);

        using var image = ElfImage.Load(path);
        Assert.Equal(32, image.Bitness);
        Assert.Equal(Architecture.X86, image.Arch);
        Assert.Empty(image.Sections);
    }

    [Fact]
    public void UnknownMachOCpuIsRejected()
    {
        byte[] mach = new byte[0x20];
        Put32(mach, 0, 0xFEEDFACF);
        Put32(mach, 4, 0x1234);
        Put32(mach, 0x0C, 2);
        string path = Write("unknown-cpu.macho", mach);
        Assert.Throws<BinaryFormatException>(() => MachOImage.Load(path));
    }

    [Fact]
    public void X64CallingConventionMatchesContainerAbi()
    {
        var windows = new X86Model(is64: true, sysv: false);
        var sysv = new X86Model(is64: true, sysv: true);
        Assert.Equal(["rcx", "rdx", "r8", "r9"], windows.ArgRegs.Select(r => r.Name));
        Assert.Equal(["rdi", "rsi", "rdx", "rcx", "r8", "r9"], sysv.ArgRegs.Select(r => r.Name));
        Assert.DoesNotContain(windows.CallerSaved, r => r.Name == "rdi");
        Assert.Contains(sysv.CallerSaved, r => r.Name == "rdi");
        Assert.True(windows.IsCalleeSaved(X86Model.FromRegister(Register.RDI)));
        Assert.False(sysv.IsCalleeSaved(X86Model.FromRegister(Register.RDI)));
    }

    [Fact]
    public void SignedDivisionOverflowAtUnknownWidthDoesNotThrow()
    {
        string path = Write("emulator.bin", [0xC3]);
        using var image = RawImage.Load(path, 0, 64);
        var rax = new RegExpr(new RegId("rax", 0, (int)Register.RAX));
        var block = new LiftedBlock { Start = 0, End = 1, Out = [] };
        block.Stmts.Add(new AssignStmt
        {
            Va = 0,
            Dest = rax,
            Src = new BinExpr(BinOp.SDiv, new Const(long.MinValue, 0), new Const(-1, 0), 0),
        });
        block.Stmts.Add(new ReturnStmt { Va = 0, Value = rax });
        var lifted = new LiftedFunction { Va = 0, Name = "overflow", Blocks = [block] };
        lifted.ByStart[0] = block;

        EmulationResult result = IlEmulator.Run(lifted, image);
        Assert.Equal(EmuStatus.Returned, result.Status);
        Assert.Empty(result.Values);
    }

    [Fact]
    public void X86ReturnCarriesReturnRegisterValue()
    {
        string path = Write("return.bin", [0xB8, 0x2A, 0, 0, 0, 0xC3]); // mov eax,42; ret
        using var image = RawImage.Load(path, 0, 64);
        var function = new Function { Va = 0, Name = "return_42" };
        CfgBuilder.Build(image, function);

        var lifted = new Lifter(image, new Dictionary<ulong, string>(),
            new Dictionary<ulong, ulong[]>()).Lift(function);
        var ret = Assert.IsType<ReturnStmt>(lifted.Blocks.Single().Stmts.Last());
        var value = Assert.IsType<RegExpr>(ret.Value);
        Assert.Equal(Register.RAX, (Register)value.Reg.Tag);
    }

    [Fact]
    public void AlignmentGapStaysDataAndReachableNopsStillDecode()
    {
        string path = Write("alignment.bin", Convert.FromHexString("C3CC66900F1F4000900F1F00C3"));
        NamedSymbol[] symbols = [new(0x1008, "next", NamedSymbolKind.Function)];
        using var image = RawImage.Load(path, 0x1000, 32, 0x1000, symbols);
        var result = AnalysisEngine.Analyze(image);
        var linear = result.Linear;

        long line = linear.IndexOf(0x1001);
        Assert.Equal(0x1001UL, linear.VaAt(line));
        Assert.Equal(LinearLineKind.AlignmentPadding, linear.KindAt(line));
        Assert.Equal(7, linear.PaddingLengthAt(line));
        Assert.True(linear.IsDataAt(line));
        Assert.True(linear.IsReachableCodeAt(linear.IndexOf(0x1008)));
        Assert.True(linear.IsReachableCodeAt(linear.IndexOf(0x1009)));
        Assert.Equal(7, linear.CloneWithRegion(0x1008, 0x1009, [0x1008]).PaddingLengthAt(line));

        using var writer = new StringWriter();
        DisasmStudio.Core.Export.SourceExporter.WriteAsm(writer, result);
        Assert.Contains("00001001    db 0xCC, 0x66, 0x90, 0x0F, 0x1F, 0x40, 0x00   ; alignment padding", writer.ToString());
    }

    [Theory]
    [InlineData("__CxxFrameHandler3", "", true)]
    [InlineData("__CxxFrameHandler3", "8B5424088D420C8B8A6CFFFFFF33C8E82F0000008B4AFC33C8E825000000", true)]
    [InlineData("ReturningTarget", "", false)]
    public void MsvcHandlerEntryPaddingPreservesItsOriginalFunctionAddress(string import, string cookieChecks, bool isPadding)
    {
        byte[] bytes = Enumerable.Repeat((byte)0xCC, 0x68).ToArray();
        var handler = Convert.FromHexString("9090" + cookieChecks + "B850100000E900000000");
        Put32(handler, handler.Length - 4, (uint)(0x40 - handler.Length));
        handler.CopyTo(bytes, 0);
        Convert.FromHexString("FF2560100000").CopyTo(bytes, 0x40);
        bytes[0x48] = 0xC3;
        string path = Write("handler-entry.bin", bytes);
        using var raw = RawImage.Load(path, 0x1000, 32);
        using var image = new ImportedImage(raw, new ImportEntry("vcruntime140.dll", import, 0x1060));

        var result = AnalysisEngine.Analyze(image);
        var linear = result.Linear;
        Assert.Equal(0x1000UL, linear.VaAt(0));
        Assert.Contains(0x1000UL, result.FunctionByVa.Keys);
        Assert.Equal(isPadding ? LinearLineKind.HandlerEntryPadding : LinearLineKind.Code, linear.KindAt(0));
        Assert.Equal(isPadding ? 2 : 0, linear.PaddingLengthAt(0));
        Assert.Equal(0x1002UL, linear.VaAt(linear.IndexOf(0x1002)));
        Assert.True(linear.IsReachableCodeAt(linear.IndexOf(0x1002)));
    }

    [Fact]
    public void CxxThrowImportThunkStopsFallthroughIntoAlignment()
    {
        byte[] bytes = Enumerable.Repeat((byte)0xCC, 0x40).ToArray();
        Convert.FromHexString("E81B000000909090C3").CopyTo(bytes, 0);
        Convert.FromHexString("FF2530100000").CopyTo(bytes, 0x20);
        string path = Write("throw-padding.bin", bytes);
        NamedSymbol[] symbols = [new(0x1008, "next", NamedSymbolKind.Function)];
        using var raw = RawImage.Load(path, 0x1000, 32, 0x1000, symbols);
        using var image = new ImportedImage(raw, new ImportEntry("vcruntime140.dll", "_CxxThrowException@8", 0x1030));

        var result = AnalysisEngine.Analyze(image);
        Assert.True(result.NoReturn.IsNoReturnCall(0x1000, 0x1020));
        var linear = result.Linear;
        long line = linear.IndexOf(0x1005);
        Assert.Equal(0x1005UL, linear.VaAt(line));
        Assert.Equal(LinearLineKind.AlignmentPadding, linear.KindAt(line));
        Assert.Equal(3, linear.PaddingLengthAt(line));
        Assert.True(linear.IsReachableCodeAt(linear.IndexOf(0x1008)));
    }

    [Fact]
    public void DisassemblyShowsBothStartsWhenAJumpEntersAnOverlappingInstruction()
    {
        // jmp 1001; from 1001 the same bytes are push ebx, then pop eax and ret.
        string path = Write("overlap.bin", Convert.FromHexString("EBFFF358C3"));
        using var image = RawImage.Load(path, 0x1000, 32, 0x1000, []);
        var result = AnalysisEngine.Analyze(image);

        Assert.Equal(new ulong[] { 0x1000, 0x1001, 0x1003, 0x1004 },
            Enumerable.Range(0, (int)result.Linear.Count).Select(i => result.Linear.VaAt(i)));
        Assert.Equal("Overlapping control-flow entry from 0x1000", result.Comments[0x1001]);
        Assert.False(result.Linear.IsDataAt(1));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void RuntimeEvidenceValidatesTheImageAndPreservesOverlappingStarts(bool correctIdentity)
    {
        byte[] pe = MinimalMappedPe();
        const int opt = 0x98;
        Put32(pe, opt + 16, 0x2000);
        Array.Clear(pe, opt + PeConstants.DataDirBase64 + PeConstants.DirImport * 8, 8);
        PutOriginalSection(pe, opt + 0xF0, ".text", 0x2000, 0x200, 0x200, 0x200, 0x60000020);
        Array.Fill<byte>(pe, 0xCC, 0x200, 0x200);
        // JMP 2006 owns 2000-2001. Entering at 2001 instead executes ADD AL,0xCC.
        Convert.FromHexString("EB04CC90CCCC8B06C3").CopyTo(pe, 0x200);
        Convert.FromHexString("34120000").CopyTo(pe, 0x220);
        string binary = Write("observed.exe", pe);
        using var image = PeImage.Load(binary);
        var checksum = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(pe));
        var evidence = new RuntimeCodeEvidence(correctIdentity ? checksum : new string('0', 64), image.ImageBase,
            [new(0x2001, "04CC", "04CC"), new(0x2003, "90", "90"), new(0x2004, "C3", "C3")],
            [new(0x2001, "04CC90CC", "04CC90CC", 0x2006), new(0x2005, "CC8B06C3", "CC8B06C3", 0x2006),
                new(0x2020, "34120000", "34120000", 0x2006), new(0x2024, "12340000", "12340000", 0x2006)]);
        string metadata = Write("observed.json", System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(evidence));
        var result = AnalysisEngine.Analyze(image, new AnalysisOptions { RuntimeCodeEvidencePath = metadata });

        bool ShowsCode(uint rva)
        {
            ulong address = image.ImageBase + rva;
            long row = result.Linear.IndexOf(address);
            return result.Linear.VaAt(row) == address && result.Linear.IsReachableCodeAt(row);
        }

        int ObservedLength(uint rva)
        {
            ulong address = image.ImageBase + rva;
            long row = result.Linear.IndexOf(address);
            return result.Linear.VaAt(row) == address ? result.Linear.ObservedDataLengthAt(row) : 0;
        }
        Assert.True(ShowsCode(0x2000));
        Assert.True(ShowsCode(0x2006));
        Assert.Equal(correctIdentity, ShowsCode(0x2001));
        Assert.Equal(correctIdentity, ShowsCode(0x2003));
        Assert.False(ShowsCode(0x2004));
        Assert.Equal(correctIdentity ? 1 : 0, ObservedLength(0x2004));
        Assert.Equal(correctIdentity ? 1 : 0, ObservedLength(0x2005));
        Assert.Equal(correctIdentity ? 4 : 0, ObservedLength(0x2020));
        Assert.Equal(0, ObservedLength(0x2024));
        Assert.Equal(correctIdentity, result.Xrefs.To(image.ImageBase + 0x2020)
            .Any(x => x.From == image.ImageBase + 0x2006 && x.Kind == XrefKind.Data));
        if (correctIdentity) Assert.Contains("Overlapping instruction", result.Comments[image.ImageBase + 0x2001]);
    }

    [Theory]
    [InlineData("33D2", "8A91", 2, true)]   // xor edx,edx; mov dl,[ecx+disp32]
    [InlineData("31D2", "8A91", 2, true)]
    [InlineData("33C0", "8A91", 2, false)]  // cleared a different register
    [InlineData("33D2", "8AB1", 2, false)]  // DH instead of DL
    [InlineData("33C9", "8A89", 1, false)]  // destroyed the bounded index
    [InlineData("33D2", "8A91", 2, false, true)]
    public void PartialByteSwitchLoadRequiresAZeroExtendedSelector(string clear, string mov, int index, bool valid, bool reached = false)
    {
        byte[] bytes = Enumerable.Repeat((byte)0xCC, 0x60).ToArray();
        Convert.FromHexString("83F9027717" + clear + mov + "40100000FF24").CopyTo(bytes, 0);
        bytes[15] = (byte)(0x85 | index << 3);
        Put32(bytes, 16, 0x1030);
        for (int i = 0; i < 3; i++)
        {
            bytes[0x18 + 2 * i] = 0xC3;
            Put32(bytes, 0x30 + 4 * i, (uint)(0x1018 + 2 * i));
            bytes[0x40 + i] = (byte)(2 - i);
        }
        if (reached) Convert.FromHexString("EB27").CopyTo(bytes, 0x18); // case target jumps to the second selector byte
        using var image = RawImage.Load(Write("partial-selector.bin", bytes), 0x1000, 32);
        var result = AnalysisEngine.Analyze(image);
        Assert.Equal(3, result.JumpTables[0x100D].Length);
        if (reached)
        {
            long row = result.Linear.IndexOf(0x1041);
            Assert.Equal(0x1041UL, result.Linear.VaAt(row));
            Assert.True(result.Linear.IsReachableCodeAt(row));
        }
        Assert.Equal(valid, result.Linear.KindAt(result.Linear.IndexOf(0x1040)) == LinearLineKind.SwitchSelectorData);
        Assert.Equal(valid, result.Xrefs.To(0x1040).Any(x => x.From == 0x1007 && x.Kind == XrefKind.Data)
            && result.Comments.TryGetValue(0x1040, out var label) && label.Contains("Switch selector table"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void BranchFromInsideAnOperandNeedsAnIndependentStartToReferencePadding(bool realOverlap)
    {
        byte[] bytes = Enumerable.Repeat((byte)0xCC, 0x20).ToArray();
        // Sweep sees JNZ at 1004. The entry jumps to MOV EAX,imm32 at 1003 instead.
        Convert.FromHexString("EB01B0B875090000").CopyTo(bytes, 0);
        if (realOverlap) Convert.FromHexString("75FAC3").CopyTo(bytes, 8);
        else bytes[8] = 0xC3;
        bytes[0x10] = 0xC3;
        NamedSymbol[] symbols = [new(0x1010, "next", NamedSymbolKind.Function)];
        using var image = RawImage.Load(Write("padding-reference.bin", bytes), 0x1000, 32, 0x1000, symbols);
        var result = AnalysisEngine.Analyze(image);
        long line = result.Linear.IndexOf(0x100F);
        Assert.Equal(realOverlap, result.Xrefs.To(0x100F).Any(x => x.From == 0x1004 && x.Kind == XrefKind.CondJump));
        Assert.Equal(realOverlap ? LinearLineKind.Code : LinearLineKind.AlignmentPadding, result.Linear.KindAt(line));
        if (realOverlap) Assert.Equal(0x100FUL, result.Linear.VaAt(line));
        else Assert.Null(result.NameFor(0x100F));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void DirectJumpToHandlerNopKeepsTheTargetInstruction(int offset)
    {
        byte[] bytes = Enumerable.Repeat((byte)0xCC, 0x68).ToArray();
        bytes[0] = 0xEB; bytes[1] = (byte)(0x0E + offset);
        Convert.FromHexString("9090B850100000E924000000").CopyTo(bytes, 0x10);
        Convert.FromHexString("FF2560100000").CopyTo(bytes, 0x40);
        NamedSymbol[] symbols = [new(0x1010, "handler", NamedSymbolKind.Function)];
        using var raw = RawImage.Load(Write("reached-handler.bin", bytes), 0x1000, 32, 0x1000, symbols);
        using var image = new ImportedImage(raw, new ImportEntry("vcruntime140.dll", "CxxFrameHandler3", 0x1060));
        var result = AnalysisEngine.Analyze(image);
        ulong target = 0x1010UL + (uint)offset;
        long row = result.Linear.IndexOf(target);
        Assert.Equal(target, result.Linear.VaAt(row));
        Assert.True(result.Linear.IsReachableCodeAt(row));
        Assert.Contains(result.Xrefs.To(target), x => x.From == 0x1000 && x.Kind == XrefKind.Jump);
    }

    [Theory]
    [InlineData(2, true)]
    [InlineData(9, false)]
    public void GuardedByteLookupIsLabeledOnlyWhenItSelectsTheRecoveredTargets(byte lastSelector, bool confirmed)
    {
        byte[] bytes = Enumerable.Repeat((byte)0xCC, 0x60).ToArray();
        // cmp ecx,2; ja 101C; movzx ecx,byte ptr [ecx+1040]; jmp [ecx*4+1030]
        Convert.FromHexString("83F90277170FB68940100000FF248D30100000").CopyTo(bytes, 0);
        foreach (int offset in new[] { 0x18, 0x1A, 0x1C }) bytes[offset] = 0xC3;
        Put32(bytes, 0x30, 0x1018);
        Put32(bytes, 0x34, 0x101A);
        Put32(bytes, 0x38, 0x101C);
        // An out-of-bounds selector can still land on a valid pointer to the same case.
        Put32(bytes, 0x54, 0x101C);
        bytes[0x40] = 0;
        bytes[0x41] = 1;
        bytes[0x42] = lastSelector;
        using var image = RawImage.Load(Write("switch-selector.bin", bytes), 0x1000, 32, 0x1000, []);
        var result = AnalysisEngine.Analyze(image);

        Assert.Equal(new[] { 0x1018UL, 0x101AUL, 0x101CUL }, result.JumpTables[0x100C]);
        long row = result.Linear.IndexOf(0x1040);
        Assert.Equal(confirmed, result.Linear.KindAt(row) == LinearLineKind.SwitchSelectorData);
        if (confirmed)
        {
            Assert.Equal(3, result.Linear.SwitchSelectorLengthAt(row));
            Assert.Contains(result.Xrefs.To(0x1040), x => x.From == 0x1005 && x.Kind == XrefKind.Data);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SelectorTablePaddingPreservesAnObservedInstruction(bool observed)
    {
        byte[] pe = MinimalMappedPe();
        Array.Resize(ref pe, 0x600);
        const int opt = 0x98;
        Put16(pe, 0x84, PeConstants.Machine_x86);
        Put16(pe, 0x86, 2);
        Array.Clear(pe, opt, 0xF0);
        Put16(pe, opt, PeConstants.Pe32Magic);
        Put16(pe, opt + 70, 0x40);
        Put32(pe, opt + PeConstants.Opt_ImageBase32, 0x400000);
        Put32(pe, opt + 16, 0x1000);
        Put32(pe, opt + PeConstants.Opt_SizeOfHeaders, 0x200);
        Put32(pe, opt + PeConstants.Opt_SizeOfImage, 0x3000);
        Put32(pe, opt + PeConstants.NumberOfRvaAndSizesOffset(false), 16);
        int dir = opt + PeConstants.DataDirBaseOffset(false) + PeConstants.DirBaseReloc * 8;
        Put32(pe, dir, 0x2100);
        Put32(pe, dir + 4, 16);
        PutOriginalSection(pe, opt + 0xF0 + 40, ".text", 0x1000, 0x200, 0x400, 0x200, 0x60000020);
        Array.Fill<byte>(pe, 0xCC, 0x400, 0x200);

        // cmp ecx,2; ja default; movzx ecx,[ecx+selectors]; jmp [ecx*4+targets]
        Convert.FromHexString("83F90277170FB68930104000FF248D34104000").CopyTo(pe, 0x400);
        foreach (int offset in new[] { 0x418, 0x41A, 0x41C }) pe[offset] = 0xC3;
        Convert.FromHexString("00010290").CopyTo(pe, 0x430);
        Put32(pe, 0x434, 0x401018);
        Put32(pe, 0x438, 0x40101A);
        Put32(pe, 0x43C, 0x40101C);
        Put32(pe, 0x300, 0x1000);
        Put32(pe, 0x304, 16);
        Put16(pe, 0x308, 0x3034);
        Put16(pe, 0x30A, 0x3038);
        Put16(pe, 0x30C, 0x303C);

        using var image = PeImage.Load(Write("selector-padding.exe", pe));
        AnalysisOptions? options = null;
        if (observed)
        {
            string identity = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(pe));
            var trace = new RuntimeCodeEvidence(identity, image.ImageBase, [new(0x1033, "90", "90")]);
            options = new AnalysisOptions
            {
                RuntimeCodeEvidencePath = Write("selector-padding.json", System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(trace)),
            };
        }
        var linear = AnalysisEngine.Analyze(image, options).Linear;
        Assert.Equal(LinearLineKind.SwitchSelectorData, linear.KindAt(linear.IndexOf(0x401030)));
        long padding = linear.IndexOf(0x401033);
        Assert.Equal(0x401033UL, linear.VaAt(padding));
        Assert.Equal(observed ? LinearLineKind.Code : LinearLineKind.AlignmentPadding, linear.KindAt(padding));
        Assert.Equal(LinearLineKind.PointerData, linear.KindAt(linear.IndexOf(0x401034)));
    }

    [Theory]
    [InlineData(true, true, false)]
    [InlineData(true, true, true)]
    [InlineData(false, true, false)]
    [InlineData(true, false, false)]
    public void DispatchRecordsRequireAnObservedCursorAndRelocatedBoundaries(bool observed, bool successorRelocated, bool overlap)
    {
        byte[] pe = MinimalMappedPe();
        Array.Resize(ref pe, 0x600);
        const int opt = 0x98;
        Put16(pe, 0x84, PeConstants.Machine_x86);
        Put16(pe, 0x86, 2);
        Array.Clear(pe, opt, 0xF0);
        Put16(pe, opt, PeConstants.Pe32Magic);
        Put16(pe, opt + 70, 0x40);
        Put32(pe, opt + PeConstants.Opt_ImageBase32, 0x400000);
        Put32(pe, opt + 16, 0x1000);
        Put32(pe, opt + PeConstants.Opt_SizeOfHeaders, 0x200);
        Put32(pe, opt + PeConstants.Opt_SizeOfImage, 0x3000);
        Put32(pe, opt + PeConstants.NumberOfRvaAndSizesOffset(false), 16);
        int dir = opt + PeConstants.DataDirBaseOffset(false) + PeConstants.DirBaseReloc * 8;
        Put32(pe, dir, 0x2100);
        Put32(pe, dir + 4, 12);
        PutOriginalSection(pe, opt + 0xF0 + 40, ".text", 0x1000, 0x200, 0x400, 0x200, 0x60000020);
        Array.Fill<byte>(pe, 0xCC, 0x400, 0x200);

        Convert.FromHexString("FF26").CopyTo(pe, 0x400);
        Convert.FromHexString("8B46048B5E088D760CFF26").CopyTo(pe, 0x410);
        pe[0x41C] = 0xC3;
        Put32(pe, 0x430, 0x401010);
        Put32(pe, 0x434, 0x90909090);
        Put32(pe, 0x438, 0x30);
        Put32(pe, 0x43C, 0x40101C);
        Put32(pe, 0x300, 0x1000);
        Put32(pe, 0x304, 12);
        Put16(pe, 0x308, 0x3030);
        Put16(pe, 0x30A, (ushort)(successorRelocated ? 0x303C : 0));

        using var image = PeImage.Load(Write("dispatch-record.exe", pe));
        string identity = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(pe));
        var instructions = new List<RuntimeCodeEvidence.Observation>
        {
            new(0x1010, "8B4604", "8B4604"), new(0x1013, "8B5E08", "8B5E08"),
            new(0x1016, "8D760C", "8D760C"), new(0x1019, "FF26", "FF26"), new(0x101C, "C3", "C3"),
        };
        if (overlap) instructions.Add(new(0x1036, "90", "90"));
        var trace = new RuntimeCodeEvidence(identity, image.ImageBase, instructions.ToArray(),
            observed ? [new(0x1030, "10104000", "10104000", 0x1000)] : []);
        var options = new AnalysisOptions
        {
            RuntimeCodeEvidencePath = Write("dispatch-record.json", System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(trace)),
        };
        var linear = AnalysisEngine.Analyze(image, options).Linear;
        Assert.Equal(observed && successorRelocated && !overlap,
            linear.KindAt(linear.IndexOf(0x401034)) == LinearLineKind.DispatchOperandData);
        Assert.Equal(observed && successorRelocated,
            linear.KindAt(linear.IndexOf(0x401038)) == LinearLineKind.DispatchOperandData);
        if (overlap)
        {
            Assert.Equal(0x401036UL, linear.VaAt(linear.IndexOf(0x401036)));
            Assert.Equal(LinearLineKind.Code, linear.KindAt(linear.IndexOf(0x401036)));
        }
    }

    [Theory]
    [InlineData(32)]
    [InlineData(64)]
    public void OverlappingLaneShowsWhichInstructionTheBranchEnters(int bitness)
    {
        // JE enters the immediate field of MOV, where the bytes are PUSH/POP pairs.
        string path = Write("overlap-lane.bin", Convert.FromHexString("7401B850585058C3"));
        using var image = RawImage.Load(path, 0x1000, bitness, 0x1000, []);
        var result = AnalysisEngine.Analyze(image);

        Assert.True(result.Linear.IsReachableCodeAt(result.Linear.IndexOf(0x1002)));
        Assert.True(result.Linear.IsReachableCodeAt(result.Linear.IndexOf(0x1003)));
        Assert.True(result.Linear.IsReachableCodeAt(result.Linear.IndexOf(0x1004)));
        Assert.Equal("Overlapping control-flow entry from 0x1000", result.Comments[0x1003]);
        Assert.Equal("Overlapping instruction", result.Comments[0x1004]);
    }

    [Theory]
    [InlineData(32, false)]
    [InlineData(32, true)]
    [InlineData(64, false)]
    [InlineData(64, true)]
    public void CarryClearingXorSuppressesAFalseOverlapBeforeTheAlternateEntryIsVisited(
        int bitness, bool independentEntry)
    {
        byte[] bytes = Enumerable.Repeat((byte)0xCC, 0x25).ToArray();
        // Optional JE enters JB with unknown carry. XOR clears carry on the
        // adjacent path. A separate thunk jumps into the FADD's last byte.
        Convert.FromHexString((independentEntry ? "7402" : "9090") + "31DB720AC3").CopyTo(bytes, 0);
        Convert.FromHexString("D8418B5E08668B4405008D760CC3").CopyTo(bytes, 0x10);
        Convert.FromHexString("E9EDFFFFFF").CopyTo(bytes, 0x20);
        string path = Write("false-carry-overlap.bin", bytes);
        NamedSymbol[] symbols = [new(0x1020, "alternate_entry", NamedSymbolKind.Function)];
        using var image = RawImage.Load(path, 0x1000, bitness, 0x1000, symbols);

        var linear = AnalysisEngine.Analyze(image).Linear;
        long apparentEntry = linear.IndexOf(0x1010);
        Assert.Equal(independentEntry, linear.VaAt(apparentEntry) == 0x1010 && linear.IsReachableCodeAt(apparentEntry));
        long realEntry = linear.IndexOf(0x1012);
        Assert.Equal(0x1012UL, linear.VaAt(realEntry));
        Assert.True(linear.IsReachableCodeAt(realEntry));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void GapRecoveryRejectsAReturnSkippedByComplementaryBranches(bool independentEntry)
    {
        byte[] bytes = Enumerable.Repeat((byte)0xCC, 0x2B).ToArray();
        Convert.FromHexString((independentEntry ? "740E" : "9090") + "EB26").CopyTo(bytes, 0);
        // MOV EDI,EDI; SHR BL,64; MOV BP,BP; JNE 102A; JE 1024.
        // A linear sweep can read RET imm16 at 1023 using two bytes of the
        // final JE. Either branch outcome reaches the real RET at 102A.
        Convert.FromHexString("89FFC0EB406689ED0F850C0000007404900FA2C20F8400000000C3").CopyTo(bytes, 0x10);
        string path = Write("return-skipped-by-complementary-branches.bin", bytes);
        using var image = RawImage.Load(path, 0x1000, 32, 0x1000, []);

        var linear = AnalysisEngine.Analyze(image).Linear;
        long entry = linear.IndexOf(0x1010);
        Assert.Equal(independentEntry, linear.VaAt(entry) == 0x1010 && linear.IsReachableCodeAt(entry));
        Assert.True(linear.IsDataAt(linear.IndexOf(0x1023)));
        Assert.True(linear.IsReachableCodeAt(linear.IndexOf(0x102A)));
    }

    [Theory]
    [InlineData(32)]
    [InlineData(64)]
    public void DeferredCallKeepsAnOverlappingEntryAndLeavesSkippedBytesAsData(int bitness)
    {
        // CALL to 1007, inside the immediate of MOV at 1005. Both paths join
        // at RET at 100A, while the two bytes after that return stay data.
        string path = Write("overlapping-call.bin", Convert.FromHexString("E802000000B8CCEB01CCC30300"));
        using var image = RawImage.Load(path, 0x1000, bitness, 0x1000, []);
        var linear = AnalysisEngine.Analyze(image).Linear;

        foreach (ulong address in new ulong[] { 0x1000, 0x1005, 0x1007, 0x100A })
        {
            long line = linear.IndexOf(address);
            Assert.Equal(address, linear.VaAt(line));
            Assert.True(linear.IsReachableCodeAt(line));
        }
        Assert.True(linear.IsDataAt(linear.IndexOf(0x100B)));
    }

    [Fact]
    public void CodeDiscoveryStopsBeforeAnInstructionThatRunsPastExecutableFileBytes()
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        const int textSection = 0x98 + 0xF0 + 40;
        Put32(pe, textSection + PeConstants.Sec_SizeOfRawData, 2);
        // The CALL opcode is file-backed but its displacement is outside the section.
        Convert.FromHexString("90E8FAFFFFFF").CopyTo(pe, 0x400);
        using var image = PeImage.Load(Write("truncated-executable-instruction.exe", pe));

        var code = CodeMap.Compute(image, [image.EntryVa], new Dictionary<ulong, ulong[]>());

        Assert.True(code.IsCode(0x401000));
        Assert.False(code.IsCode(0x401001));
    }

    [Theory]
    [InlineData(0x20, false, false)]
    [InlineData(1, false, true)]
    [InlineData(0x20, true, true)]
    public void RepeatedBranchConditionsKeepSkippedBytesOutOfTheListing(
        byte shiftCount, bool alternateEntry, bool reachesLegacyInstruction)
    {
        // js exit; shl si, count; jns next; four inline bytes; next: jns exit; more inline bytes; exit: ret
        var bytes = Convert.FromHexString("780F66C1E62079043FBFA83979033FCCCCC3");
        bytes[5] = shiftCount;
        var symbols = alternateEntry ? new[] { new NamedSymbol(0x1006, "alternate", NamedSymbolKind.Function) } : [];
        string path = Write("branch-flags.bin", bytes);
        using var image = RawImage.Load(path, 0x1000, 32, 0x1000, symbols);
        var result = AnalysisEngine.Analyze(image);

        var line = result.Linear.IndexOf(0x1008);
        Assert.Equal(reachesLegacyInstruction, result.Linear.VaAt(line) == 0x1008 && result.Linear.IsReachableCodeAt(line));
        if (!reachesLegacyInstruction)
        {
            Assert.True(result.Linear.IsDataAt(line));
            long next = result.Linear.IndexOf(0x100C);
            Assert.Equal(0x100CUL, result.Linear.VaAt(next));
            Assert.True(result.Linear.IsReachableCodeAt(next));
        }
        Assert.True(new Disassembler(image).TryDecodeAt(0x1008, out var decoded));
        Assert.Equal(Mnemonic.Aas, decoded.Mnemonic);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void UnsignedAboveImpliesNotEqualOnThatEdge(bool alternateEntry)
    {
        // JA implies ZF=0. The inline bytes after JNE remain unclaimed unless
        // the JNE also has an independent entry with unknown flags.
        string path = Write("branch-implies-other-condition.bin", Convert.FromHexString("7702C3CC75023FC3C3"));
        var symbols = alternateEntry ? new[] { new NamedSymbol(0x1004, "alternate", NamedSymbolKind.Function) } : [];
        using var image = RawImage.Load(path, 0x1000, 32, 0x1000, symbols);
        var result = AnalysisEngine.Analyze(image);

        long line = result.Linear.IndexOf(0x1006);
        Assert.Equal(alternateEntry, result.Linear.IsReachableCodeAt(line));
        Assert.True(result.Linear.IsReachableCodeAt(result.Linear.IndexOf(0x1008)));
    }

    [Theory]
    [InlineData(0x72, false)]
    [InlineData(0x72, true)]
    [InlineData(0x76, false)]
    [InlineData(0x76, true)]
    public void SharedConditionalBlockMergesIncomingFlagStates(byte branchOpcode, bool independentEntry)
    {
        // Entry 1000 reaches 1008 with ZF=1. Entry 1010 reaches it via JB or JBE.
        // Both must take JBE at 1008; an independent entry at 1008 permits its fallthrough.
        byte[] bytes = Convert.FromHexString("7406C3CCCCCCCCCC76023FC3C3CCCCCC76F6C3");
        bytes[0x10] = branchOpcode;
        string path = Write("merged-conditions.bin", bytes);
        using var image = RawImage.Load(path, 0x1000, 32);
        var tables = new Dictionary<ulong, ulong[]>();
        ulong[] seeds = independentEntry ? [0x1008, 0x1010, 0x1000] : [0x1010, 0x1000];

        var code = CodeMap.Compute(image, seeds, tables);
        CodeMap.GapScan(image, code, tables);

        Assert.Equal(independentEntry, code.IsCode(0x100A));
        Assert.True(code.IsCode(0x100C));
    }

    [Theory]
    [InlineData("CDCC")]
    [InlineData("07F1")]
    public void ATrapAloneDoesNotEstablishAnEntryInAnUnclaimedGap(string candidate)
    {
        string path = Write("gap-trap.bin", Convert.FromHexString("C3CCCCCC" + candidate + "000000CC"));
        using var image = RawImage.Load(path, 0x1000, 32);
        var tables = new Dictionary<ulong, ulong[]>();
        var code = CodeMap.Compute(image, [0x1000], tables);
        CodeMap.GapScan(image, code, tables);
        Assert.False(code.IsCode(0x1004));

        var withEntry = CodeMap.Compute(image, [0x1000, 0x1004], tables);
        Assert.True(withEntry.IsCode(0x1004));
    }

    [Theory]
    [InlineData("C3", false)]
    [InlineData("FF2520104000", true)]
    [InlineData("FF1520104000", true)]
    public void SweepOnlyPointerReadDoesNotWidenAnAlreadyReachedEntry(string fallthrough, bool indirectTransfer)
    {
        byte[] pe = MinimalMappedPe();
        Array.Resize(ref pe, 0x600);
        const int opt = 0x98;
        Put16(pe, 0x84, PeConstants.Machine_x86);
        Put16(pe, 0x86, 2);
        Array.Clear(pe, opt, 0xF0);
        Put16(pe, opt, PeConstants.Pe32Magic);
        Put16(pe, opt + 70, 0x40);
        Put32(pe, opt + PeConstants.Opt_ImageBase32, 0x400000);
        Put32(pe, opt + 16, 0x1000);
        Put32(pe, opt + PeConstants.Opt_SizeOfHeaders, 0x200);
        Put32(pe, opt + PeConstants.Opt_SizeOfImage, 0x3000);
        Put32(pe, opt + PeConstants.NumberOfRvaAndSizesOffset(false), 16);
        int dir = opt + PeConstants.DataDirBaseOffset(false) + 5 * 8;
        Put32(pe, dir, 0x2100);
        Put32(pe, dir + 4, 16);
        PutOriginalSection(pe, opt + 0xF0 + 40, ".text", 0x1000, 0x200, 0x400, 0x200, 0x60000020);
        Array.Fill<byte>(pe, 0xCC, 0x400, 0x200);

        // JB reaches the stub with CF set. A real indirect transfer also reaches it independently.
        Convert.FromHexString("720E" + fallthrough).CopyTo(pe, 0x400);
        // stub: jb exit; aas; ret; exit: ret
        Convert.FromHexString("72023FC3C3").CopyTo(pe, 0x410);
        Put32(pe, 0x420, 0x401010);
        // The initial sweep decodes a load that no branch reaches.
        Convert.FromHexString("A1201040000F0B").CopyTo(pe, 0x430);
        Put32(pe, 0x300, 0x1000);
        Put32(pe, 0x304, 16);
        Put16(pe, 0x308, 0x3031);
        Put16(pe, 0x30A, 0x3020);
        if (indirectTransfer) Put16(pe, 0x30C, 0x3004);

        using var image = PeImage.Load(Write("code-pointer-path.exe", pe));
        var analysis = AnalysisEngine.Analyze(image);
        var linear = analysis.Linear;
        Assert.True(linear.IsReachableCodeAt(linear.IndexOf(0x401010)));
        Assert.True(linear.IsReachableCodeAt(linear.IndexOf(0x401014)));
        Assert.Equal(indirectTransfer, linear.IsReachableCodeAt(linear.IndexOf(0x401012)));
        Assert.Equal(LinearLineKind.PointerData, linear.KindAt(linear.IndexOf(0x401020)));
        Assert.Contains(analysis.Xrefs.To(0x401020), x => x.From == 0x401030 && x.Kind == XrefKind.Data);
        if (fallthrough.StartsWith("FF25")) Assert.Equal(new[] { 0x401010UL }, analysis.JumpTables[0x401002]);
        if (fallthrough.StartsWith("FF15"))
            Assert.Contains(analysis.Xrefs.To(0x401010), x => x.From == 0x401002 && x.Kind == XrefKind.Call);
    }

    [Fact]
    public void X86GapScanRecoversFramelessFunctionsThatAllocateBeforeSavingRegisters()
    {
        string path = Write("frameless-x86-gap.bin", Convert.FromHexString(
            "C3CCCCCC" + "83EC3C535657" + "EB02CCCC" + "31C05F5E5B83C43CC3"));
        using var image = RawImage.Load(path, 0x1000, 32);
        var tables = new Dictionary<ulong, ulong[]>();
        var code = CodeMap.Compute(image, [0x1000], tables);
        var recovered = CodeMap.GapScan(image, code, tables);

        Assert.Contains(0x1004UL, recovered);
        Assert.True(code.IsCode(0x1004));
        Assert.True(code.IsCode(0x100E));
        Assert.False(code.IsCode(0x100C));
    }

    [Theory]
    [InlineData(32, "81EC400000005355", true)]
    [InlineData(32, "83ECFC5356", false)]
    [InlineData(32, "83EC3C5353", false)]
    [InlineData(64, "83EC3C5356", false)]
    public void FramelessPrologueRecoveryChecksStackAllocationAndDistinctRegisterSaves(int bitness, string prologue, bool expected)
    {
        string path = Write("frameless-guards.bin", Convert.FromHexString("C3CCCCCC" + prologue + "31C0C3CC"));
        using var image = RawImage.Load(path, 0x1000, bitness);
        var tables = new Dictionary<ulong, ulong[]>();
        var code = CodeMap.Compute(image, [0x1000], tables);
        var recovered = CodeMap.GapScan(image, code, tables);

        Assert.Equal(expected, recovered.Contains(0x1004UL));
    }

    [Fact]
    public void NoReturnAnalysisPropagatesThroughDirectCallsAndStopsCfgFallthrough()
    {
        byte[] bytes =
        [
            0xE8, 0x0B, 0x00, 0x00, 0x00,             // 1000: call 1010
            0xB8, 0x2A, 0x00, 0x00, 0x00,             // unreachable mov eax,42
            0xC3,                                     // unreachable ret
            0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
            0xEB, 0xFE,                               // 1010: jmp 1010
        ];
        string path = Write("noreturn-direct.bin", bytes);
        using var image = RawImage.Load(path, 0x1000, 64);

        NoReturnInfo info = NoReturnAnalyzer.Analyze(image, [0x1000, 0x1010]);

        Assert.Contains(0x1000UL, info.Functions);
        Assert.Contains(0x1010UL, info.Functions);
        Assert.Contains(0x1000UL, info.CallSites);

        var caller = new Function { Va = 0x1000, Name = "caller", IsNoReturn = true };
        CfgBuilder.Build(image, caller, noReturn: info);
        BasicBlock block = Assert.Single(caller.Blocks);
        Assert.Equal([0x1000UL], block.InstrVas);
        Assert.Empty(block.Out);

        var code = CodeMap.Compute(image, [0x1000], new Dictionary<ulong, ulong[]>(), info);
        Assert.True(code.IsCode(0x1000));
        Assert.True(code.IsCode(0x1010));
        Assert.False(code.IsCode(0x1005));

        CodeMap.GapScan(image, code, new Dictionary<ulong, ulong[]>(), info);
        for (ulong va = 0x1005; va <= 0x100A; va++)
            Assert.False(code.IsCode(va)); // gap recovery must not resurrect any no-return fallthrough byte
    }

    [Fact]
    public void AnalysisEnginePublishesNoReturnFunctionsAndClassifiesFallthroughAsData()
    {
        byte[] bytes =
        [
            0xE8, 0x0B, 0x00, 0x00, 0x00,             // 1000: call 1010
            0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3,       // unreachable
            0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
            0xEB, 0xFE,                               // 1010: jmp 1010
        ];
        string path = Write("noreturn-engine.bin", bytes);
        NamedSymbol[] symbols =
        [
            new(0x1000, "caller", NamedSymbolKind.Function),
            new(0x1010, "halt_forever", NamedSymbolKind.Function),
        ];
        using var image = RawImage.Load(path, 0x1000, 64, 0x1000, symbols);

        AnalysisResult result = AnalysisEngine.Analyze(image);

        Assert.True(result.FunctionByVa[0x1000].IsNoReturn);
        Assert.True(result.FunctionByVa[0x1010].IsNoReturn);
        Assert.Contains(0x1000UL, result.NoReturn.CallSites);
        long fallthroughLine = result.Linear.IndexOf(0x1005);
        Assert.Equal(0x1005UL, result.Linear.VaAt(fallthroughLine));
        Assert.True(result.Linear.IsDataAt(fallthroughLine));
    }

    [Fact]
    public void NoReturnAnalysisRetainsFallthroughWhenCalleeCanReturn()
    {
        byte[] bytes =
        [
            0xE8, 0x0B, 0x00, 0x00, 0x00,             // 1000: call 1010
            0xC3,                                     // 1005: ret
            0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
            0xC3,                                     // 1010: ret
        ];
        string path = Write("returns-direct.bin", bytes);
        using var image = RawImage.Load(path, 0x1000, 64);

        NoReturnInfo info = NoReturnAnalyzer.Analyze(image, [0x1000, 0x1010]);

        Assert.Empty(info.Functions);
        Assert.Empty(info.CallSites);
        var caller = new Function { Va = 0x1000, Name = "caller" };
        CfgBuilder.Build(image, caller, noReturn: info);
        Assert.Equal([0x1000UL, 0x1005UL], Assert.Single(caller.Blocks).InstrVas);
    }

    [Theory]
    [InlineData("redirect", false, true)]
    [InlineData("redirect", true, true)]
    [InlineData("lea-redirect", false, true)]
    [InlineData("lea-redirect", true, true)]
    [InlineData("lea-redirect-to-continuation", false, false)]
    [InlineData("nested", false, true)]
    [InlineData("nested", true, true)]
    [InlineData("tail-call", false, false)]
    [InlineData("redirect-to-continuation", false, false)]
    public void DiscardedReturnAddressKeepsOnlyDiscoveredContinuations(string transfer, bool independentEdge, bool noFall)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        Convert.FromHexString((independentEdge ? "7405" : "9090") + "E829000000").CopyTo(pe, 0x400);
        Convert.FromHexString("EBFFC0C3").CopyTo(pe, 0x460);
        if (transfer == "nested")
        {
            Convert.FromHexString("8F4424FCC1E020E904000000").CopyTo(pe, 0x430);
            Convert.FromHexString("66C1E720E817000000").CopyTo(pe, 0x440);
            Convert.FromHexString("8D642404EBFFC0C3").CopyTo(pe, 0x460);
        }
        else
        {
            string stackAdjust = transfer switch
            {
                "tail-call" => "90909090",
                "lea-redirect" or "lea-redirect-to-continuation" => "8D642404",
                _ => "8F4424FC",
            };
            string push = transfer is "redirect-to-continuation" or "lea-redirect-to-continuation"
                ? "6807104000" : "6860104000";
            Convert.FromHexString(stackAdjust + push + "C3").CopyTo(pe, 0x430);
            Put16(pe, 0x30A, 0x3035);
        }

        using var image = PeImage.Load(Write("discarded-return.exe", pe));
        var result = AnalysisEngine.Analyze(image);
        Assert.Equal(noFall, result.NoReturn.IsNoReturnCall(0x401002, 0x401030));
        Assert.Equal(!noFall || independentEdge, result.Linear.IsReachableCodeAt(result.Linear.IndexOf(0x401007)));
        if (transfer is "redirect" or "lea-redirect" or "nested")
        {
            ulong overlap = transfer == "nested" ? 0x401065UL : 0x401061UL;
            long line = result.Linear.IndexOf(overlap);
            Assert.Equal(overlap, result.Linear.VaAt(line));
            Assert.True(result.Linear.IsReachableCodeAt(line));
        }
    }

    [Theory]
    [InlineData("C39AD70F81ED8E02C3", false)]
    [InlineData("C39AD70F81ED8E02C3", true)]
    [InlineData("CFCA66C1C3", false)]
    [InlineData("CFCA66C1C3", true)]
    public void FarTransferAfterKnownTerminatorRequiresAnIndependentEntry(string bytes, bool independentEntry)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        Convert.FromHexString((independentEntry ? "7401" : "9090") + bytes).CopyTo(pe, 0x400);
        using var image = PeImage.Load(Write("far-transfer-after-terminator.exe", pe));

        var linear = AnalysisEngine.Analyze(image).Linear;
        long line = linear.IndexOf(0x401003);
        Assert.Equal(independentEntry, linear.VaAt(line) == 0x401003 && linear.IsReachableCodeAt(line));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RelocatedWordReadCorroboratesImpossibleBranchWithoutMaskingAnotherEntry(bool independentEntry)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        // MOVSX reads the word at 401020. AND clears carry before JB. The optional JZ enters JB directly.
        Convert.FromHexString("0FBF1520104000" + (independentEntry ? "7403" : "9090") + "83E17F7212C3")
            .CopyTo(pe, 0x400);
        Convert.FromHexString("7A360F0B").CopyTo(pe, 0x420);
        Put16(pe, 0x30A, 0x3003);
        using var image = PeImage.Load(Write("relocated-word-branch.exe", pe));

        var linear = AnalysisEngine.Analyze(image).Linear;
        long line = linear.IndexOf(0x401020);
        Assert.Equal(independentEntry, linear.VaAt(line) == 0x401020 && linear.IsReachableCodeAt(line));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CarrySetBranchKeepsOnlyIndependentEntriesIntoSkippedBytes(bool independentEntry)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        // STC; JB skips four bytes and lands on another JB. The optional JZ skips STC.
        Convert.FromHexString((independentEntry ? "7401" : "9090") + "F97204860FA2C37207C3").CopyTo(pe, 0x400);
        pe[0x412] = 0xC3;
        using var image = PeImage.Load(Write("carry-skips-inline-data.exe", pe));

        var linear = AnalysisEngine.Analyze(image).Linear;
        long skipped = linear.IndexOf(0x401005);
        Assert.Equal(independentEntry, linear.VaAt(skipped) == 0x401005 && linear.IsReachableCodeAt(skipped));
        long target = linear.IndexOf(0x401009);
        Assert.Equal(0x401009UL, linear.VaAt(target));
        Assert.True(linear.IsReachableCodeAt(target));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void OverlappingJumpInInfeasibleGapRequiresAnIndependentEntry(bool independentEntry)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        // Only the first JZ reaches the second JZ, with ZF set. The apparent thunk starts at 401008.
        Convert.FromHexString("7404" + (independentEntry ? "EB04" : "9090") + "C3CC74188BC0EBFFC0C3")
            .CopyTo(pe, 0x400);
        pe[0x420] = 0xC3;
        using var image = PeImage.Load(Write("overlapping-gap-thunk.exe", pe));

        var linear = AnalysisEngine.Analyze(image).Linear;
        foreach (ulong address in new ulong[] { 0x401008, 0x40100A, 0x40100B })
        {
            long line = linear.IndexOf(address);
            Assert.Equal(independentEntry, linear.VaAt(line) == address && linear.IsReachableCodeAt(line));
        }
    }

    [Theory]
    [InlineData("E919000000C20368C3", 0x401007UL, false)]
    [InlineData("E919000000C20368C3", 0x401007UL, true)]
    [InlineData("C36ECBC3", 0x401003UL, false)]
    [InlineData("C36ECBC3", 0x401003UL, true)]
    public void WeakGapDecodeAfterTerminatorKeepsIndependentBranchEntry(string bytes, ulong address, bool independentEntry)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        string prefix = independentEntry ? (address == 0x401007 ? "7405" : "7401") : "9090";
        Convert.FromHexString(prefix + bytes).CopyTo(pe, 0x400);
        pe[0x420] = 0xC3;
        using var image = PeImage.Load(Write("weak-gap-after-terminator.exe", pe));

        var linear = AnalysisEngine.Analyze(image).Linear;
        long line = linear.IndexOf(address);
        Assert.Equal(independentEntry, linear.VaAt(line) == address && linear.IsReachableCodeAt(line));
    }

    [Theory]
    [InlineData(false, true, true)]
    [InlineData(true, true, true)]
    [InlineData(false, false, true)]
    [InlineData(false, true, false)]
    public void TailDispatchKeepsThePointerTableAndIndependentEntry(bool independentEntry, bool carryGuard,
        bool consecutivePointers)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        // The apparent continuation begins with XOR CL,imm8, splitting the first pointer.
        Convert.FromHexString((independentEntry ? "7405" : "9090") + "E82900000082F1").CopyTo(pe, 0x400);
        Put32(pe, 0x409, 0x402000);
        Put32(pe, 0x40D, 0x402010);
        Put16(pe, 0x308, 0x3009);
        Put16(pe, 0x30A, consecutivePointers ? (ushort)0x300D : (ushort)0);
        // LEA ESP,[ESP+4]; TEST [EBX],AL; JB/JNZ the RET; JMP [ESI].
        Convert.FromHexString("8D6424048403" + (carryGuard ? "72" : "75") + "04FF26CCCCC3")
            .CopyTo(pe, 0x430);
        using var image = PeImage.Load(Write("tail-dispatch-pointers.exe", pe));

        var result = AnalysisEngine.Analyze(image);
        bool skipsContinuation = carryGuard && consecutivePointers;
        Assert.Equal(skipsContinuation, result.NoReturn.IsNoReturnCall(0x401002, 0x401030));
        long fall = result.Linear.IndexOf(0x401007);
        Assert.Equal(!skipsContinuation || independentEntry,
            result.Linear.VaAt(fall) == 0x401007 && result.Linear.IsReachableCodeAt(fall));
        if (skipsContinuation && !independentEntry)
            Assert.Equal(LinearLineKind.PointerData, result.Linear.KindAt(result.Linear.IndexOf(0x401009)));
    }

    [Theory]
    [InlineData("D97788", false)]
    [InlineData("D97788", true)]
    [InlineData("8E9088DB0F85", false)]
    [InlineData("8E9088DB0F85", true)]
    public void ImpossibleCarryBranchPastTerminatorKeepsIndependentEntry(string bytes, bool independentEntry)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        Convert.FromHexString("740EEB1A").CopyTo(pe, 0x400);
        Convert.FromHexString("31C0720C" + (independentEntry ? "EB0A" : "C3")).CopyTo(pe, 0x410);
        Convert.FromHexString("FF26" + bytes + "0F0B").CopyTo(pe, 0x41E);
        using var image = PeImage.Load(Write("carry-past-terminator.exe", pe));

        var linear = AnalysisEngine.Analyze(image).Linear;
        long line = linear.IndexOf(0x401020);
        Assert.Equal(independentEntry, linear.VaAt(line) == 0x401020 && linear.IsReachableCodeAt(line));
    }

    [Theory]
    [InlineData("42C3", 0x401012UL, false)]
    [InlineData("42C3", 0x401012UL, true)]
    [InlineData("0FA2C3", 0x401013UL, false)]
    [InlineData("0FA2C3", 0x401013UL, true)]
    public void SpeculativeReturnDoesNotGiveTheFollowingBranchAnEntry(string prefix, ulong address, bool independentEntry)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        pe[0x400] = independentEntry ? (byte)0xEB : (byte)0xC3;
        if (independentEntry) pe[0x401] = (byte)(address - 0x401002);
        Convert.FromHexString(prefix + "7401C3C3").CopyTo(pe, 0x410);
        using var image = PeImage.Load(Write("speculative-return.exe", pe));

        var linear = AnalysisEngine.Analyze(image).Linear;
        long line = linear.IndexOf(address);
        Assert.Equal(independentEntry, linear.VaAt(line) == address && linear.IsReachableCodeAt(line));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void FrameStoreCannotEstablishAThunkInAGap(bool independentEntry)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        Convert.FromHexString((independentEntry ? "740E" : "9090") + "E919000000").CopyTo(pe, 0x400);
        Convert.FromHexString("8945FCEB0B0F04").CopyTo(pe, 0x410);
        pe[0x420] = 0xC3;
        using var image = PeImage.Load(Write("speculative-frame-store.exe", pe));

        var linear = AnalysisEngine.Analyze(image).Linear;
        long line = linear.IndexOf(0x401010);
        Assert.Equal(independentEntry, linear.VaAt(line) == 0x401010 && linear.IsReachableCodeAt(line));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void SelfMoveBeforeAnOverlappingJumpNeedsAnEntryOrFrame(bool independentEntry, bool frameAtOverlap)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        Convert.FromHexString(independentEntry ? "EB0E" : "C3").CopyTo(pe, 0x400);
        string body = frameAtOverlap ? "F589E583EC085DC3" : "F0C3";
        Convert.FromHexString("89C0EBFF" + body).CopyTo(pe, 0x410);
        using var image = PeImage.Load(Write("self-move-overlapping-jump.exe", pe));

        var linear = AnalysisEngine.Analyze(image).Linear;
        long line = linear.IndexOf(0x401013);
        Assert.Equal(independentEntry || frameAtOverlap,
            linear.VaAt(line) == 0x401013 && linear.IsReachableCodeAt(line));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void GapAfterJumpDoesNotUseFnopAndCallToEstablishAnEntry(bool independentEntry)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        Convert.FromHexString((independentEntry ? "7405" : "9090") + "E919000000D9D0E812000000C3")
            .CopyTo(pe, 0x400);
        pe[0x420] = 0xC3;
        using var image = PeImage.Load(Write("fnop-after-jump.exe", pe));

        var linear = AnalysisEngine.Analyze(image).Linear;
        foreach (ulong address in new ulong[] { 0x401007, 0x401009 })
        {
            long line = linear.IndexOf(address);
            Assert.Equal(independentEntry, linear.VaAt(line) == address && linear.IsReachableCodeAt(line));
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void X87GapAfterRelocatedPointerPairRequiresAnEntry(bool independentEntry)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        Convert.FromHexString(independentEntry ? "EB16" : "C3").CopyTo(pe, 0x400);
        Put32(pe, 0x410, 0x402000);
        Put32(pe, 0x414, 0x402010);
        Put16(pe, 0x308, 0x3010);
        Put16(pe, 0x30A, 0x3014);
        Convert.FromHexString("DA4FFFC3").CopyTo(pe, 0x418);
        using var image = PeImage.Load(Write("x87-after-pointers.exe", pe));

        var linear = AnalysisEngine.Analyze(image).Linear;
        long line = linear.IndexOf(0x401018);
        Assert.Equal(independentEntry, linear.VaAt(line) == 0x401018 && linear.IsReachableCodeAt(line));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CompareAndXorClearCarryWithoutDiscardingAnIndependentBranchEntry(bool independentEdge)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        // The optional JZ enters JB directly. CMP ESI,ESI and XOR ECX,8450h
        // clear carry on the ordinary path even though the target has no relocation.
        Convert.FromHexString((independentEdge ? "7408" : "9090") + "39F681F1508400007204C3").CopyTo(pe, 0x400);
        Convert.FromHexString("0F0B").CopyTo(pe, 0x410);
        using var image = PeImage.Load(Write("compare-xor-branch.exe", pe));

        var linear = AnalysisEngine.Analyze(image).Linear;
        long line = linear.IndexOf(0x401010);
        Assert.Equal(independentEdge, linear.VaAt(line) == 0x401010 && linear.IsReachableCodeAt(line));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void UnclaimedRelocatedPushDoesNotGiveTheReturnAnEntry(bool independentEdge)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        Convert.FromHexString(independentEdge ? "EB33" : "C3").CopyTo(pe, 0x400);
        Convert.FromHexString("6860104000C3").CopyTo(pe, 0x430);
        pe[0x460] = 0xC3;
        Put16(pe, 0x30A, 0x3031);
        using var image = PeImage.Load(Write("unclaimed-push-return.exe", pe));

        var linear = AnalysisEngine.Analyze(image).Linear;
        Assert.Equal(LinearLineKind.PointerData, linear.KindAt(linear.IndexOf(0x401031)));
        long line = linear.IndexOf(0x401035);
        Assert.Equal(independentEdge, linear.VaAt(line) == 0x401035 && linear.IsReachableCodeAt(line));
    }

    [Theory]
    [InlineData("83C000", (byte)0x72, false)]
    [InlineData("83E800", (byte)0x72, false)]
    [InlineData("83F800", (byte)0x72, false)]
    [InlineData("83E000", (byte)0x75, false)]
    [InlineData("A900000000", (byte)0x75, false)]
    [InlineData("83E800", (byte)0x72, true)]
    public void ZeroImmediateFlagsProtectARelocationAndKeepAnIndependentEntry(string instruction, byte jump,
        bool independentEntry)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        byte[] alu = Convert.FromHexString(instruction);
        alu.CopyTo(pe, 0x400);
        int next = 0x400 + alu.Length;
        pe[next] = jump;
        pe[next + 1] = (byte)(0x410 - (next + 2));
        pe[next + 2] = independentEntry ? (byte)0xEB : (byte)0xC3;
        pe[next + 3] = (byte)(0x410 - (next + 4));
        pe[0x410] = 0xE9;
        Put32(pe, 0x411, 0x402000);
        Put16(pe, 0x30A, 0x3011);
        using var image = PeImage.Load(Write("zero-immediate-branch.exe", pe));

        var linear = AnalysisEngine.Analyze(image).Linear;
        ulong va = independentEntry ? 0x401010UL : 0x401011UL;
        long line = linear.IndexOf(va);
        Assert.Equal(va, linear.VaAt(line));
        Assert.Equal(independentEntry ? LinearLineKind.Code : LinearLineKind.PointerData, linear.KindAt(line));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(3)]
    public void FarReturnBeforeImportPointerKeepsIndependentOverlappingEntry(int branchDistance)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        string initial = branchDistance == 0 ? "9090" : $"74{branchDistance:X2}";
        Convert.FromHexString(initial + "C3CAC2FF2550204000C3").CopyTo(pe, 0x400);
        Put16(pe, 0x30A, 0x3007);

        int imports = 0x98 + PeConstants.DataDirBaseOffset(false) + PeConstants.DirImport * 8;
        Put32(pe, imports, 0x2000);
        Put32(pe, imports + 4, 40);
        Put32(pe, 0x200, 0x2040);
        Put32(pe, 0x20C, 0x2060);
        Put32(pe, 0x210, 0x2050);
        Put32(pe, 0x240, 0x2070);
        Put32(pe, 0x250, 0x2070);
        "kernel32.dll\0"u8.CopyTo(pe.AsSpan(0x260));
        "GetCurrentProcessId\0"u8.CopyTo(pe.AsSpan(0x272));
        using var image = PeImage.Load(Write("far-return-import-pointer.exe", pe));
        Assert.Contains(0x402050UL, image.ImportsByIatVa.Keys);

        var linear = AnalysisEngine.Analyze(image).Linear;
        foreach (ulong address in new ulong[] { 0x401003, 0x401005 })
        {
            long line = linear.IndexOf(address);
            Assert.Equal(branchDistance != 0 && address == 0x401002UL + (ulong)branchDistance,
                linear.VaAt(line) == address && linear.IsReachableCodeAt(line));
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TestClearsCarryBeforeX87DataAfterARelocatedPushReturn(bool independentEntry)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        Convert.FromHexString("740EE917000000").CopyTo(pe, 0x400);
        Convert.FromHexString("85C07210" + (independentEntry ? "EB0E" : "C3")).CopyTo(pe, 0x410);
        Convert.FromHexString("6840104000C3DA476AC3").CopyTo(pe, 0x41E);
        pe[0x440] = 0xC3;
        Put16(pe, 0x30A, 0x301F);
        using var image = PeImage.Load(Write("test-carry-after-push-return.exe", pe));

        var linear = AnalysisEngine.Analyze(image).Linear;
        long line = linear.IndexOf(0x401024);
        Assert.Equal(independentEntry, linear.VaAt(line) == 0x401024 && linear.IsReachableCodeAt(line));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void TestClearsCarryBeforeUnmappedCallIntoRelocatedData(bool independentEntry, bool leadIn)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        Convert.FromHexString((independentEntry ? "7402" : "9090") + "85C0721AC3").CopyTo(pe, 0x400);
        int call = 0x420;
        if (leadIn)
        {
            Convert.FromHexString("05CDD30BFF").CopyTo(pe, call);
            call += 5;
        }
        Convert.FromHexString("E80000007F40E800000000D809").CopyTo(pe, call);
        Put32(pe, call + 7, (uint)(0x450 - (call + 11)));
        pe[0x450] = 0xC3;
        int slot = call + 13;
        Put32(pe, slot, 0x402000);
        Put16(pe, 0x30A, (ushort)(0x3000 + slot - 0x400));
        using var image = PeImage.Load(Write("carry-before-unmapped-call.exe", pe));

        var linear = AnalysisEngine.Analyze(image).Linear;
        long entry = linear.IndexOf(0x401020);
        Assert.Equal(independentEntry, linear.VaAt(entry) == 0x401020 && linear.IsReachableCodeAt(entry));
        if (!independentEntry)
            Assert.Equal(LinearLineKind.PointerData, linear.KindAt(linear.IndexOf(0x401000 + (ulong)(slot - 0x400))));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void XorClearsCarryBeforeConditionalEntryToRelocatedData(bool independentEntry)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        Convert.FromHexString((independentEntry ? "7402" : "9090") + "31FF721AC3").CopyTo(pe, 0x400);
        Convert.FromHexString("7C0EC3").CopyTo(pe, 0x420);
        Convert.FromHexString("1C49").CopyTo(pe, 0x430);
        Put32(pe, 0x432, 0x402000);
        Put16(pe, 0x30A, 0x3032);
        using var image = PeImage.Load(Write("carry-before-conditional-data-entry.exe", pe));

        var linear = AnalysisEngine.Analyze(image).Linear;
        long entry = linear.IndexOf(0x401030);
        Assert.Equal(independentEntry, linear.VaAt(entry) == 0x401030 && linear.IsReachableCodeAt(entry));
        if (!independentEntry)
            Assert.Equal(LinearLineKind.PointerData, linear.KindAt(linear.IndexOf(0x401032)));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void OrWithAllOnesRulesOutCarryBranchButKeepsIndependentEntry(bool independentEntry)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        Convert.FromHexString("740EE917000000").CopyTo(pe, 0x400);
        Convert.FromHexString("0DFFFFFFFF7209" + (independentEntry ? "EB07" : "C3")).CopyTo(pe, 0x410);
        Convert.FromHexString("FF26245E0F0B").CopyTo(pe, 0x41E);
        using var image = PeImage.Load(Write("or-all-ones-carry-branch.exe", pe));

        var linear = AnalysisEngine.Analyze(image).Linear;
        long line = linear.IndexOf(0x401020);
        Assert.Equal(independentEntry, linear.VaAt(line) == 0x401020 && linear.IsReachableCodeAt(line));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ThunkGuessAfterReturnKeepsTheRealEntryInsideItsBytes(bool independentEntry)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        // JECXZ independently reaches the short JMP inside the alternate MOV encoding.
        Convert.FromHexString((independentEntry ? "740E" : "9090") + "E30FE906000000").CopyTo(pe, 0x400);
        Convert.FromHexString("C3B90000EB0BEB09").CopyTo(pe, 0x40F);
        pe[0x420] = 0xC3;
        using var image = PeImage.Load(Write("thunk-crosses-proven-entry.exe", pe));

        var linear = AnalysisEngine.Analyze(image).Linear;
        long guess = linear.IndexOf(0x401010);
        Assert.Equal(independentEntry, linear.VaAt(guess) == 0x401010 && linear.IsReachableCodeAt(guess));
        long reached = linear.IndexOf(0x401013);
        Assert.Equal(0x401013UL, linear.VaAt(reached));
        Assert.True(linear.IsReachableCodeAt(reached));
    }

    [Theory]
    [InlineData("C3", false, false)]
    [InlineData("EBF9", true, true)]
    [InlineData("EB20", false, true)]
    public void SweepOperandInsideKnownInstructionNeedsAnIndependentEntry(string continuation,
        bool overlappingSource, bool reachableTarget)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        // The jump reaches CMP at 401004. The sweep instead reads a MOV at 401002
        // and a second CMP at 401009, sharing the relocated immediate at 40100A.
        Convert.FromHexString("EB02C704813D0020403D30104000" + continuation).CopyTo(pe, 0x400);
        Convert.FromHexString("0F0B").CopyTo(pe, 0x430);
        Put16(pe, 0x30A, 0x300A);
        using var image = PeImage.Load(Write("conflicting-operand-source.exe", pe));

        var result = AnalysisEngine.Analyze(image);
        Assert.Contains(result.Xrefs.To(0x401030), x => x.From == 0x401009 && x.Kind == XrefKind.Data);
        var linear = result.Linear;
        long source = linear.IndexOf(0x401009);
        Assert.Equal(overlappingSource, linear.VaAt(source) == 0x401009 && linear.IsReachableCodeAt(source));
        long target = linear.IndexOf(0x401030);
        Assert.Equal(reachableTarget, linear.VaAt(target) == 0x401030 && linear.IsReachableCodeAt(target));
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    public void StackDiscardingDispatchProtectsARelocatedContinuation(bool independentEntry, bool relocatedPointer)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        Convert.FromHexString((independentEntry ? "7405" : "9090") + "E829000000357D").CopyTo(pe, 0x400);
        Put32(pe, 0x409, 0x402000);
        pe[0x40D] = 0xC3;
        Put16(pe, 0x30A, relocatedPointer ? (ushort)0x3009 : (ushort)0);
        Convert.FromHexString("8F4424FC66110366936693FF26").CopyTo(pe, 0x430);
        using var image = PeImage.Load(Write("stack-dispatch-inline-pointer.exe", pe));

        var result = AnalysisEngine.Analyze(image);
        Assert.Equal(relocatedPointer, result.NoReturn.IsNoReturnCall(0x401002, 0x401030));
        long fall = result.Linear.IndexOf(0x401007);
        Assert.Equal(independentEntry || !relocatedPointer,
            result.Linear.VaAt(fall) == 0x401007 && result.Linear.IsReachableCodeAt(fall));
        if (relocatedPointer && !independentEntry)
            Assert.Equal(LinearLineKind.PointerData, result.Linear.KindAt(result.Linear.IndexOf(0x401009)));
    }

    [Theory]
    [InlineData(false, false, true)]
    [InlineData(true, false, true)]
    [InlineData(false, true, true)]
    [InlineData(false, false, false)]
    public void NonlocalReturnPreservesAnIndependentEntryIntoAnInlineWord(
        bool independentEntry, bool restoresReturnSlot, bool relocatedRead)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        // MOVSX reads the inline word. The optional branch reaches the same
        // address without going through CALL.
        Convert.FromHexString("0FBF050E104000" + (independentEntry ? "7405" : "9090")
            + "E822000000251D000000C3").CopyTo(pe, 0x400);
        Convert.FromHexString("8F4424FC8B450C8D1440" + (restoresReturnSlot ? "83EC04C3" : "5DC3")).CopyTo(pe, 0x430);
        if (relocatedRead) Put16(pe, 0x30A, 0x3003);
        using var image = PeImage.Load(Write("nonlocal-return-inline-word.exe", pe));

        var result = AnalysisEngine.Analyze(image);
        bool discardsReturn = relocatedRead && !restoresReturnSlot;
        Assert.Equal(discardsReturn, result.NoReturn.IsNoReturnCall(0x401009, 0x401030));
        long line = result.Linear.IndexOf(0x40100E);
        Assert.Equal(independentEntry || !discardsReturn,
            result.Linear.VaAt(line) == 0x40100E && result.Linear.IsReachableCodeAt(line));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void OrClearsCarryButKeepsAnIndependentEntryToDecimalAdjust(bool independentEntry)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        Convert.FromHexString((independentEntry ? "7402" : "9090") + "09C3721AC3").CopyTo(pe, 0x400);
        Convert.FromHexString("FF2627FF0FC3").CopyTo(pe, 0x41E);
        using var image = PeImage.Load(Write("carry-before-decimal-adjust.exe", pe));

        var linear = AnalysisEngine.Analyze(image).Linear;
        long line = linear.IndexOf(0x401020);
        Assert.Equal(independentEntry, linear.VaAt(line) == 0x401020 && linear.IsReachableCodeAt(line));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void CarryClearingTestKeepsRelocatedDescriptorsOutOfAnImpossiblePath(bool independentEntry, bool farCall)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        Convert.FromHexString((independentEntry ? "7402" : "9090") + "85C0721AC3").CopyTo(pe, 0x400);
        if (farCall)
        {
            Convert.FromHexString("9A001040000100FF05A5").CopyTo(pe, 0x420);
            Put32(pe, 0x42A, 0x402000);
            Put16(pe, 0x30A, 0x302A);
        }
        else
        {
            Convert.FromHexString("DA2C8B").CopyTo(pe, 0x420);
            Put32(pe, 0x432, 0x402000);
            Put32(pe, 0x436, 0x402010);
            Put16(pe, 0x308, 0x3032);
            Put16(pe, 0x30A, 0x3036);
        }
        using var image = PeImage.Load(Write("relocated-descriptor-carry.exe", pe));

        var linear = AnalysisEngine.Analyze(image).Linear;
        long line = linear.IndexOf(0x401020);
        Assert.Equal(independentEntry, linear.VaAt(line) == 0x401020 && linear.IsReachableCodeAt(line));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void GapRecoveryKeepsAnInterruptReturnOffcutBesideAPointerTableAsData(bool independentEntry)
    {
        byte[] pe = MinimalRelocatedX86TextPe();
        Convert.FromHexString(independentEntry ? "EB1F" : "C3").CopyTo(pe, 0x400);
        Put32(pe, 0x418, 0x402000);
        Put32(pe, 0x41C, 0x402010);
        Put16(pe, 0x308, 0x3018);
        Put16(pe, 0x30A, 0x301C);
        Convert.FromHexString("34CF").CopyTo(pe, 0x420);
        using var image = PeImage.Load(Write("interrupt-return-table-offcut.exe", pe));

        var linear = AnalysisEngine.Analyze(image).Linear;
        long line = linear.IndexOf(0x401021);
        Assert.Equal(independentEntry, linear.VaAt(line) == 0x401021 && linear.IsReachableCodeAt(line));
    }

    private static byte[] MinimalRelocatedX86TextPe()
    {
        byte[] pe = MinimalMappedPe();
        Array.Resize(ref pe, 0x600);
        const int opt = 0x98;
        Put16(pe, 0x84, PeConstants.Machine_x86);
        Put16(pe, 0x86, 2);
        Array.Clear(pe, opt, 0xF0);
        Put16(pe, opt, PeConstants.Pe32Magic);
        Put16(pe, opt + 70, 0x40);
        Put32(pe, opt + PeConstants.Opt_ImageBase32, 0x400000);
        Put32(pe, opt + 16, 0x1000);
        Put32(pe, opt + PeConstants.Opt_SizeOfHeaders, 0x200);
        Put32(pe, opt + PeConstants.Opt_SizeOfImage, 0x3000);
        Put32(pe, opt + PeConstants.NumberOfRvaAndSizesOffset(false), 16);
        int dir = opt + PeConstants.DataDirBaseOffset(false) + 5 * 8;
        Put32(pe, dir, 0x2100);
        Put32(pe, dir + 4, 12);
        PutOriginalSection(pe, opt + 0xF0 + 40, ".text", 0x1000, 0x200, 0x400, 0x200, 0x60000020);
        Put32(pe, 0x300, 0x1000);
        Put32(pe, 0x304, 12);
        Put16(pe, 0x308, 0x3090);
        Array.Fill(pe, (byte)0xCC, 0x400, 0x200);
        Put32(pe, 0x490, 0x402000);
        return pe;
    }

    [Fact]
    public void KnownExitProcessImportTerminatesControlFlow()
    {
        byte[] bytes = Enumerable.Repeat((byte)0xCC, 0x28).ToArray();
        new byte[] { 0xFF, 0x15, 0x1A, 0x00, 0x00, 0x00, 0xC3 }.CopyTo(bytes, 0);
        string path = Write("noreturn-import.bin", bytes);
        using var raw = RawImage.Load(path, 0x1000, 64);
        using var image = new ImportedImage(raw, new ImportEntry("kernel32.dll", "ExitProcess", 0x1020));

        NoReturnInfo info = NoReturnAnalyzer.Analyze(image, [0x1000]);

        Assert.Contains(0x1000UL, info.Functions);
        Assert.Contains(0x1000UL, info.CallSites);
        var caller = new Function { Va = 0x1000, Name = "caller", IsNoReturn = true };
        CfgBuilder.Build(image, caller, noReturn: info);
        Assert.Equal([0x1000UL], Assert.Single(caller.Blocks).InstrVas);
    }

    [Theory]
    [InlineData(false, (byte)0x50, "kernel32.dll", true)]
    [InlineData(true, (byte)0x50, "kernel32.dll", false)]
    [InlineData(false, (byte)0x51, "kernel32.dll", false)]
    [InlineData(false, (byte)0x50, "other.dll", false)]
    public void CurrentProcessTerminationIsProvenOnlyAlongTheHandlePath(bool bypassGetter, byte handlePush,
        string module, bool expectedNoReturn)
    {
        byte[] bytes = Enumerable.Repeat((byte)0xCC, 0x38).ToArray();
        Convert.FromHexString((bypassGetter ? "7408" : "9090") + "6A00FF153010000050FF1534100000C3").CopyTo(bytes, 0);
        bytes[0xA] = handlePush;
        using var raw = RawImage.Load(Write("current-process-termination.bin", bytes), 0x1000, 32);
        using var image = new ImportedImage(raw, new ImportEntry("kernel32.dll", "GetCurrentProcess", 0x1030),
            new ImportEntry(module, "TerminateProcess", 0x1034));

        var info = NoReturnAnalyzer.Analyze(image, [0x1000]);
        Assert.Equal(expectedNoReturn, info.IsNoReturnFunction(0x1000));
        Assert.False(info.IsNoReturnCall(0x100B, null));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void StlThrowThunkLeavesPaddingUnlessAnIndependentBranchReachesIt(bool reachedByBranch)
    {
        byte[] bytes = Enumerable.Repeat((byte)0xCC, 0x24).ToArray();
        Convert.FromHexString((reachedByBranch ? "7405" : "9090") + "E809000000").CopyTo(bytes, 0);
        Convert.FromHexString("FF2520100000").CopyTo(bytes, 0x10);
        using var raw = RawImage.Load(Write("stl-throw-thunk.bin", bytes), 0x1000, 32);
        using var image = new ImportedImage(raw, new ImportEntry("msvcp140.dll", "?_Xlength_error@std@@YAXPBD@Z", 0x1020));

        var result = AnalysisEngine.Analyze(image);
        Assert.True(result.NoReturn.IsNoReturnCall(0x1002, 0x1010));
        long line = result.Linear.IndexOf(0x1007);
        Assert.Equal(0x1007UL, result.Linear.VaAt(line));
        Assert.Equal(reachedByBranch ? LinearLineKind.Code : LinearLineKind.AlignmentPadding, result.Linear.KindAt(line));
    }

    [Theory]
    [InlineData("ExitProcess")]
    [InlineData("__imp_ExitProcess@4")]
    [InlineData("libc!abort")]
    [InlineData("exit@@GLIBC_2.2.5")]
    [InlineData("std::terminate()")]
    public void KnownNoReturnNamesTolerateCommonDecoration(string name)
    {
        Assert.True(KnownNoReturnNames.IsKnown(name));
        Assert.True(ApiDatabase.Lookup("ExitProcess")!.NoReturn);
        Assert.False(ApiDatabase.Lookup("TerminateProcess")!.NoReturn);
    }

    [Fact]
    public void NoReturnInfoDoesNotExposeMutableSets()
    {
        var info = new NoReturnInfo([0x1000], [0x1010]);

        Assert.False(info.Functions is HashSet<ulong>);
        Assert.False(info.CallSites is HashSet<ulong>);
        Assert.Throws<NotSupportedException>(() => ((ISet<ulong>)info.Functions).Add(0x2000));
        Assert.Throws<NotSupportedException>(() => ((ISet<ulong>)info.CallSites).Clear());
    }

    [Fact]
    public void ReturningSoftwareInterruptDoesNotMakeFunctionNoReturn()
    {
        string path = Write("returning-interrupt.bin", [0xCD, 0x80, 0xC3]); // int 80h; ret
        using var image = RawImage.Load(path, 0x1000, 64);

        NoReturnInfo info = NoReturnAnalyzer.Analyze(image, [0x1000]);

        Assert.Empty(info.Functions);
        Assert.Empty(info.CallSites);
    }

    [Theory]
    [InlineData((byte)0x29, true)]
    [InlineData((byte)0x80, false)]
    public void WindowsFastFailInterruptHasNoNormalReturn(byte vector, bool noReturn)
    {
        byte[] pe = MinimalMappedPe();
        const int opt = 0x98;
        Put32(pe, opt + 16, 0x2000);
        Array.Clear(pe, opt + PeConstants.DataDirBase64 + PeConstants.DirImport * 8, 8);
        PutOriginalSection(pe, opt + 0xF0, ".text", 0x2000, 0x200, 0x200, 0x200, 0x60000020);
        new byte[] { 0xCD, vector, 0xC3 }.CopyTo(pe, 0x200);
        using var image = PeImage.Load(Write("pe-interrupt.exe", pe));

        var info = NoReturnAnalyzer.Analyze(image, [image.EntryVa]);
        Assert.Equal(noReturn, info.IsNoReturnFunction(image.EntryVa));
    }

    [Fact]
    public void GapScanIgnoresUnreachedNoReturnCallSiteDecodedInsideCodeBytes()
    {
        byte[] bytes =
        [
            0xC7, 0x80, 0x00, 0x00, 0x00, 0xE8, 0x00, 0x00, 0x00, 0x00,
            0x48, 0x89, 0xC8, 0xC3, // 100A: mov rax,rcx; ret
            0xCC,                   // confirmed boundary for gap-run recovery
        ];
        string path = Write("noreturn-speculative-call.bin", bytes);
        using var image = RawImage.Load(path, 0x1000, 64);
        var code = new CodeBitmap(image);
        code.Mark(0x1000, 10); // the E8 at 1005 is an operand byte, not a reached call instruction
        var speculative = new NoReturnInfo([], [0x1005]);

        CodeMap.GapScan(image, code, new Dictionary<ulong, ulong[]>(), speculative);

        Assert.True(code.IsCode(0x100A));
        Assert.True(code.IsCode(0x100D));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(0xC)]
    [InlineData(0xD)]
    public void LegacyLeaAlignmentRespectsEntriesAtEitherInstructionStart(int targetOffset)
    {
        byte[] bytes = Convert.FromHexString("C3CCCCCCCCCCCCCCCC0FA2C38D64240031C0C3CC");
        if (targetOffset != 0)
        {
            bytes[0] = 0xEB;
            bytes[1] = (byte)(targetOffset - 2);
        }
        using var image = RawImage.Load(Write("legacy-lea-alignment.bin", bytes), 0x1000, 32, 0x1000, []);
        var linear = AnalysisEngine.Analyze(image).Linear;

        Assert.True(linear.IsReachableCodeAt(linear.IndexOf(0x1010)));
        if (targetOffset == 0)
        {
            Assert.True(linear.IsReachableCodeAt(linear.IndexOf(0x1009)));
            Assert.Equal(LinearLineKind.AlignmentPadding, linear.KindAt(linear.IndexOf(0x100C)));
        }
        else
        {
            ulong target = 0x1000UL + (ulong)targetOffset;
            long line = linear.IndexOf(target);
            Assert.Equal(target, linear.VaAt(line));
            Assert.True(linear.IsReachableCodeAt(line));
        }
    }

    [Theory]
    [InlineData("8BFF", false)]
    [InlineData("8BFF8DA42400000000", false)]
    [InlineData("0500000000", false)]
    [InlineData("05000000008DA42400000000", false)]
    [InlineData("8BFF", true)]
    [InlineData("05000000008DA42400000000", true)]
    public void LegacyReturnFillAlignsOnlyWithoutAControlFlowEntry(string fillHex, bool reachedByBranch)
    {
        byte[] fill = Convert.FromHexString(fillHex);
        int fillOffset = 0x20 - fill.Length;
        byte[] bytes = Enumerable.Repeat((byte)0xCC, 0x24).ToArray();
        bytes[0] = 0xC3;
        if (reachedByBranch)
        {
            bytes[0] = 0xEB;
            bytes[1] = (byte)(fillOffset - 2);
        }
        Convert.FromHexString("0FA2C3").CopyTo(bytes, fillOffset - 3);
        fill.CopyTo(bytes, fillOffset);
        Convert.FromHexString("31C0C3").CopyTo(bytes, 0x20);
        using var image = RawImage.Load(Write("legacy-ret-fill.bin", bytes), 0x1000, 32, 0x1000, []);

        var linear = AnalysisEngine.Analyze(image).Linear;
        ulong va = 0x1000UL + (ulong)fillOffset;
        long line = linear.IndexOf(va);
        Assert.Equal(va, linear.VaAt(line));
        Assert.Equal(reachedByBranch ? LinearLineKind.Code : LinearLineKind.AlignmentPadding, linear.KindAt(line));
        Assert.True(linear.IsReachableCodeAt(linear.IndexOf(0x1020)));
    }

    [Fact]
    public void AlignedFramelessEntrySurvivesAnExistingStartAfterStackAllocation()
    {
        const ulong baseVa = 0xF0EC00;
        var bytes = Enumerable.Repeat((byte)0xCC, 0x90).ToArray();
        Convert.FromHexString("7424EB16").CopyTo(bytes, 0); // je 1026; jmp 101A
        Convert.FromHexString("C30500000000").CopyTo(bytes, 0x1A);
        // The first four bytes of SUB also spell the mapped address 0xF0EC81.
        Convert.FromHexString("81ECF00000008D442450535B81C4F0000000C3").CopyTo(bytes, 0x20);
        using var image = RawImage.Load(Write("frameless-after-alignment.bin", bytes), baseVa, 32, baseVa, []);

        var linear = AnalysisEngine.Analyze(image).Linear;
        Assert.Equal(LinearLineKind.AlignmentPadding, linear.KindAt(linear.IndexOf(baseVa + 0x1B)));
        Assert.Equal(baseVa + 0x20, linear.VaAt(linear.IndexOf(baseVa + 0x20)));
        Assert.True(linear.IsReachableCodeAt(linear.IndexOf(baseVa + 0x20)));
        Assert.True(linear.IsReachableCodeAt(linear.IndexOf(baseVa + 0x26)));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AJumpIntoAnInstructionOperandNeedsAnIndependentEntry(bool reachesJump)
    {
        // Entry reaches a MOV at 1010. The optional path through 1004 reaches POP and RET
        // encoded in the MOV immediate. Those starts coexist when the path is discovered.
        string entry = reachesJump ? "740EEB00" : "EB0ECCCC";
        byte[] bytes = Convert.FromHexString(entry + "E909000000CCCCCCCCCCCCCCB80058C300C3");
        using var image = RawImage.Load(Write("jump-into-operand.bin", bytes), 0x1000, 32, 0x1000, []);
        var linear = AnalysisEngine.Analyze(image).Linear;

        Assert.True(linear.IsReachableCodeAt(linear.IndexOf(0x1010)));
        foreach (ulong address in new ulong[] { 0x1004, 0x1012 })
        {
            long line = linear.IndexOf(address);
            Assert.Equal(reachesJump, linear.VaAt(line) == address && linear.IsReachableCodeAt(line));
        }
    }


    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void GapRecoveryRequiresAPathBeyondAnIndirectJump(bool branchToFollowingBytes)
    {
        string entry = branchToFollowingBytes ? "EB06CCCC" : "C3CCCCCC";
        // mov eax,eax; jmp dword ptr [esi]; mov eax,eax; ret; int3.
        byte[] bytes = Convert.FromHexString(entry + "89C0FF2689C0C3CC");
        using var image = RawImage.Load(Write("gap-indirect-transfer.bin", bytes), 0x1000, 32, 0x1000, []);
        var result = AnalysisEngine.Analyze(image);

        long following = result.Linear.IndexOf(0x1008);
        Assert.Equal(branchToFollowingBytes, result.Linear.VaAt(following) == 0x1008 && result.Linear.IsReachableCodeAt(following));
        if (!branchToFollowingBytes) Assert.True(result.Linear.IsReachableCodeAt(result.Linear.IndexOf(0x1006)));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AGuessedFarReturnDoesNotGiveFollowingBytesAnEntry(bool branchToFollowingBytes)
    {
        string entry = branchToFollowingBytes ? "EB03CCCC" : "C3CCCCCC";
        byte[] bytes = Convert.FromHexString(entry + "CB89C0C3CC");
        using var image = RawImage.Load(Write("gap-far-return.bin", bytes), 0x1000, 32, 0x1000, []);
        var linear = AnalysisEngine.Analyze(image).Linear;

        long following = linear.IndexOf(0x1005);
        Assert.Equal(branchToFollowingBytes, linear.VaAt(following) == 0x1005 && linear.IsReachableCodeAt(following));
        if (!branchToFollowingBytes) Assert.True(linear.IsReachableCodeAt(linear.IndexOf(0x1004)));
    }

    [Theory]
    [InlineData(false, "", false)]
    [InlineData(true, "", false)]
    [InlineData(false, "E9", false)]
    [InlineData(true, "E9", false)]
    [InlineData(false, "90E9", true)]
    [InlineData(true, "90E9", true)]
    [InlineData(false, "90669089C0E9", true)]
    [InlineData(true, "90669089C0E9", true)]
    public void LogicalBranchKeepsRelocatedDataUnlessAnIndependentEdgeReachesIt(
        bool independentEdge, string prefixHex, bool branchOnNotZero)
    {
        byte[] pe = MinimalMappedPe();
        Array.Resize(ref pe, 0x600);
        const int opt = 0x98;
        Put16(pe, 0x84, PeConstants.Machine_x86);
        Put16(pe, 0x86, 2);
        Array.Clear(pe, opt, 0xF0);
        Put16(pe, opt, PeConstants.Pe32Magic);
        Put16(pe, opt + 70, 0x40);
        Put32(pe, opt + PeConstants.Opt_ImageBase32, 0x400000);
        Put32(pe, opt + 16, 0x1000);
        Put32(pe, opt + PeConstants.Opt_SizeOfHeaders, 0x200);
        Put32(pe, opt + PeConstants.Opt_SizeOfImage, 0x3000);
        Put32(pe, opt + PeConstants.NumberOfRvaAndSizesOffset(false), 16);
        int dir = opt + PeConstants.DataDirBaseOffset(false) + 5 * 8;
        Put32(pe, dir, 0x2100);
        Put32(pe, dir + 4, 12);
        PutOriginalSection(pe, opt + 0xF0 + 40, ".text", 0x1000, 0x200, 0x400, 0x200, 0x60000020);
        Put32(pe, 0x300, 0x1000);
        Put32(pe, 0x304, 12);
        byte[] prefix = Convert.FromHexString(prefixHex);
        int pointerOffset = 0x10 + prefix.Length;
        Put16(pe, 0x308, (ushort)(0x3000 | pointerOffset));
        Array.Fill<byte>(pe, 0xCC, 0x400, 0x200);
        // TEST clears carry and self-XOR sets zero. Only the optional JMP reaches 401010.
        Convert.FromHexString((branchOnNotZero ? "31C0750C" : "85C0720C") + (independentEdge ? "EB0A" : "C3")).CopyTo(pe, 0x400);
        prefix.CopyTo(pe, 0x410);
        Put32(pe, 0x400 + pointerOffset, 0x402000);
        pe[0x404 + pointerOffset] = 0xC3;

        using var image = PeImage.Load(Write("literal-carry-branch.exe", pe));
        var linear = AnalysisEngine.Analyze(image).Linear;
        ulong expected = independentEdge ? 0x401010UL : 0x401000UL + (ulong)pointerOffset;
        long line = linear.IndexOf(expected);
        Assert.Equal(expected, linear.VaAt(line));
        Assert.Equal(independentEdge ? LinearLineKind.Code : LinearLineKind.PointerData, linear.KindAt(line));
    }

    [Fact]
    public void ShortJumpSkippedInstructionRendersAsUnreachableDisassembly()
    {
        byte[] bytes =
        [
            0xEB, 0x02,             // 1000: jmp short 1004
            0x33, 0xC0,             // 1002: xor eax,eax (not reached)
            0x48, 0x83, 0xC4, 0x28, // 1004: add rsp,28h
            0xC3,                   // 1008: ret
        ];
        string path = Write("unreachable-short-jump.bin", bytes);
        using var image = RawImage.Load(path, 0x1000, 64);

        AnalysisResult result = AnalysisEngine.Analyze(image);
        long line = result.Linear.IndexOf(0x1002);

        Assert.Equal(0x1002UL, result.Linear.VaAt(line));
        Assert.False(result.Linear.IsDataAt(line));
        Assert.True(result.Linear.IsUnreachableAt(line));
        Assert.False(result.Linear.IsReachableCodeAt(line));
        Assert.Equal(LinearLineKind.UnreachableDecode, result.Linear.KindAt(line));

        Function function = result.FunctionByVa[0x1000];
        CfgBuilder.Build(image, function, noReturn: result.NoReturn);
        Assert.DoesNotContain(function.Blocks.SelectMany(b => b.InstrVas), va => va == 0x1002);

        using var writer = new StringWriter();
        SourceExporter.WriteAsm(writer, result);
        string exportedLine = Assert.Single(writer.ToString().Split(Environment.NewLine),
            x => x.Contains(LinearIndex.UnreachableComment, StringComparison.Ordinal));
        Assert.Contains("xor", exportedLine.ToLowerInvariant());
        Assert.Contains("may be inline data", exportedLine);
    }

    [Fact]
    public void LinearIndexKeepsAddressAndKindIndependentAcrossBit63()
    {
        const ulong highVa = (1UL << 62) + 0x1234;
        var index = new LinearIndex();

        index.AddUnreachable(highVa);
        index.Add(highVa + 2, isData: true);

        Assert.Equal(highVa, index.VaAt(0));
        Assert.True(index.IsUnreachableAt(0));
        Assert.Equal(highVa + 2, index.VaAt(1));
        Assert.True(index.IsDataAt(1));
        index.Add(1UL << 63);
        index.Add(ulong.MaxValue, isData: true);
        Assert.Equal(1UL << 63, index.VaAt(2));
        Assert.False(index.IsDataAt(2));
        Assert.Equal(3L, index.IndexOf(ulong.MaxValue));
        Assert.Equal(ulong.MaxValue, index.VaAt(3));
        Assert.True(index.IsDataAt(3));
    }

    [Fact]
    public void LinearIndexClonePreservesUnreachableKindOutsideReplacement()
    {
        var index = new LinearIndex();
        index.Add(0x1000);
        index.AddUnreachable(0x1002);
        index.Add(0x1004, isData: true);

        LinearIndex clone = index.CloneWithRegion(0x1000, 0x1001, [0x1000]);

        long line = clone.IndexOf(0x1002);
        Assert.Equal(0x1002UL, clone.VaAt(line));
        Assert.Equal(LinearLineKind.UnreachableDecode, clone.KindAt(line));
    }

    [Fact]
    public void UnreachableCandidateDoesNotHideOverlappingReachableInstruction()
    {
        byte[] bytes =
        [
            0xEB, 0x02, // 1000: jmp 1004
            0xEB, 0x00, // 1002: candidate, but a separate symbol enters at 1003
            0xC3,
            0xCC,
        ];
        NamedSymbol[] symbols = [new(0x1003, "overlap", NamedSymbolKind.Function)];
        string path = Write("unreachable-overlap.bin", bytes);
        using var image = RawImage.Load(path, 0x1000, 64, 0x1000, symbols);

        AnalysisResult result = AnalysisEngine.Analyze(image);
        long dataLine = result.Linear.IndexOf(0x1002);
        long codeLine = result.Linear.IndexOf(0x1003);

        Assert.Equal(0x1002UL, result.Linear.VaAt(dataLine));
        Assert.True(result.Linear.IsDataAt(dataLine));
        Assert.False(result.Linear.IsUnreachableAt(dataLine));
        Assert.Equal(0x1003UL, result.Linear.VaAt(codeLine));
        Assert.True(result.Linear.IsReachableCodeAt(codeLine));
    }

    [Fact]
    public void UnreachableCandidateRequiresRecoveredJumpTarget()
    {
        byte[] bytes =
        [
            0xEB, 0x02, // 1000: jmp 1004
            0x33, 0xC0, // clean skipped decode
            0x0F,       // truncated/invalid target
        ];
        string path = Write("unreachable-invalid-target.bin", bytes);
        using var image = RawImage.Load(path, 0x1000, 64);

        AnalysisResult result = AnalysisEngine.Analyze(image);
        long line = result.Linear.IndexOf(0x1002);

        Assert.Equal(0x1002UL, result.Linear.VaAt(line));
        Assert.True(result.Linear.IsDataAt(line));
        Assert.False(result.Linear.IsUnreachableAt(line));
    }

    [Fact]
    public void Arm64NoReturnCallSuppressesLinearFallthrough()
    {
        byte[] bytes =
        [
            0x04, 0x00, 0x00, 0x94, // 1000: bl 1010
            0x40, 0x05, 0x80, 0x52, // unreachable mov w0,#42
            0xC0, 0x03, 0x5F, 0xD6, // unreachable ret
            0x1F, 0x20, 0x03, 0xD5, // unreachable nop
            0x00, 0x00, 0x00, 0x14, // 1010: b 1010
        ];
        string path = Write("noreturn-arm64.bin", bytes);
        using var image = RawImage.Load(path, 0x1000, 64, 0x1000, Architecture.Arm64, null);

        AnalysisResult result = ArmAnalyzer.Analyze(image);

        Assert.True(result.FunctionByVa[0x1000].IsNoReturn);
        Assert.True(result.FunctionByVa[0x1010].IsNoReturn);
        long fallthroughLine = result.Linear.IndexOf(0x1004);
        Assert.Equal(0x1004UL, result.Linear.VaAt(fallthroughLine));
        Assert.True(result.Linear.IsDataAt(fallthroughLine));
    }

    [Fact]
    public void I8051NoReturnCallSuppressesLinearFallthrough()
    {
        byte[] bytes =
        [
            0x12, 0x00, 0x08, // 1000: lcall 1008
            0x74, 0x2A,       // unreachable mov A,#2Ah
            0x22,             // unreachable ret
            0x00, 0x00,
            0x80, 0xFE,       // 1008: sjmp 1008
        ];
        string path = Write("noreturn-8051.bin", bytes);
        using var image = RawImage.Load(path, 0x1000, 16, 0x1000, Architecture.I8051, null);

        AnalysisResult result = I8051Analyzer.Analyze(image);

        Assert.True(result.FunctionByVa[0x1000].IsNoReturn);
        Assert.True(result.FunctionByVa[0x1008].IsNoReturn);
        long fallthroughLine = result.Linear.IndexOf(0x1003);
        Assert.Equal(0x1003UL, result.Linear.VaAt(fallthroughLine));
        Assert.True(result.Linear.IsDataAt(fallthroughLine));
    }

    [Fact]
    public void I8051RelativeTargetIncludesImageBase()
    {
        string path = Write("jump.8051", [0x80, 0x02]); // sjmp +2 -> offset 4
        using var image = RawImage.Load(path, 0x1000, 16, 0x1000, Architecture.I8051, null);
        using var disassembler = new I8051Disassembler(image, null);
        Assert.True(disassembler.TryDecode(0x1000, out var instruction));
        Assert.Equal(0x1004UL, instruction.DirectTarget);
    }

    [Theory]
    [InlineData(32)]
    [InlineData(64)]
    public void X86DecodeUsesVirtualNeighborsAcrossSnapshotSegments(int bits)
    {
        string path = Path.Combine(_directory, "split.dssnap");
        // The MOV immediate spans adjacent VAs stored out of order. The CALL ends at a gap.
        ProcessSnapshotImage.Write(path, bits, 0x1000, 0x1000,
        [
            new(0x1001, [0x78, 0x56, 0x34, 0x12, 0xE8], 0x20, "body"),
            new(0x3000, [0x90, 0x90, 0x90, 0x90], 0x20, "apart"),
            new(0x1000, [0xB8], 0x20, "head"),
        ]);
        var image = ProcessSnapshotImage.Load(path);
        var decoder = new Disassembler(image);
        Assert.False(decoder.TryDecodeAt(0x1005, out _));
        Assert.True(decoder.TryDecodeAt(0x1000, out var mov));
        Assert.Equal(Mnemonic.Mov, mov.Mnemonic);
        Assert.Equal(0x12345678UL, mov.GetImmediate(1));
        Assert.Equal(5, mov.Length);
        Assert.True(image.PatchVa(0x1002, [0xFF]));
        Assert.True(decoder.TryDecodeAt(0x1000, out mov));
        Assert.Equal(0x1234FF78UL, mov.GetImmediate(1));
        Assert.True(decoder.TryDecodeAt(0x1001, out var overlap));
        Assert.Equal(Mnemonic.Js, overlap.Mnemonic);
    }

    [Theory]
    [InlineData(Architecture.Arm64, "430048B7", 0x1008, "tbnz x3, #0x29, ")]
    [InlineData(Architecture.Arm64, "430000B4", 0x1008, "cbz x3, ")]
    [InlineData(Architecture.Thumb, "09B3", 0x1046, "cbz r1, ")]
    public void NamedArmBranchesKeepTestedOperands(Architecture arch, string hex, int target, string prefix)
    {
        string path = Write("branch.raw", Convert.FromHexString(hex));
        using var image = RawImage.Load(path, 0x1000, arch == Architecture.Arm64 ? 64 : 32, 0x1000, arch, null);
        using var decoder = NeutralDisasm.For(image, new Dictionary<ulong, string> { [(ulong)target] = "mod.loop" });
        var tokens = decoder.Format(0x1000);
        Assert.Equal(prefix + "mod.loop", string.Concat(tokens.Select(token => token.Text)));
        Assert.Equal(new AsmToken("mod.loop", AsmTokenKind.Symbol), tokens[^1]);
        Assert.Contains(tokens, token => token.Kind == AsmTokenKind.Register);
    }

    // Classic MCS-51 opcode lengths by high and low nibble (Keil 8051 Instruction Set Manual).
    [Theory]
    [InlineData(0x0, "1231121111111111")]
    [InlineData(0x1, "3231121111111111")]
    [InlineData(0x2, "3211221111111111")]
    [InlineData(0x3, "3211221111111111")]
    [InlineData(0x4, "2223221111111111")]
    [InlineData(0x5, "2223221111111111")]
    [InlineData(0x6, "2223221111111111")]
    [InlineData(0x7, "2221232222222222")]
    [InlineData(0x8, "2221132222222222")]
    [InlineData(0x9, "3221221111111111")]
    [InlineData(0xA, "2221112222222222")]
    [InlineData(0xB, "2221333333333333")]
    [InlineData(0xC, "2221121111111111")]
    [InlineData(0xD, "2221131122222222")]
    [InlineData(0xE, "1211121111111111")]
    [InlineData(0xF, "1211121111111111")]
    public void Classic8051OpcodeBoundaries(int high, string lengths)
    {
        using var image = RawImage.Load(Write("opcodes.raw", [0, 0, 0]), 0, 16, 0, Architecture.I8051, null);
        using var decoder = NeutralDisasm.For(image, null);
        for (int low = 0; low < 16; low++)
        {
            byte opcode = (byte)((high << 4) | low);
            int length = lengths[low] - '0';
            ulong start = (ulong)(3 - length);
            Assert.True(image.PatchVa(start, [opcode]));
            Assert.True(decoder.TryDecode(start, out var instruction), $"Truncated valid opcode {opcode:X2}");
            Assert.Equal(length, instruction.Length);
            Assert.Equal(opcode == 0xA5, decoder.Format(start)[0].Text == ".db");
            if (length > 1)
            {
                Assert.True(image.PatchVa(start + 1, [opcode]));
                Assert.False(decoder.TryDecode(start + 1, out _), $"Accepted truncated opcode {opcode:X2}");
            }
        }
    }

    [Theory]
    [InlineData(0x01, FlowKind.Jump, "AJMP")]
    [InlineData(0x11, FlowKind.Call, "ACALL")]
    public void Classic8051PageBranchesUseNextPcAndAllThreePageBits(int low, FlowKind flow, string mnemonic)
    {
        byte[] bytes = new byte[0x801];
        using var image = RawImage.Load(Write("page.raw", bytes), 0, 16, 0, Architecture.I8051, null);
        using var decoder = NeutralDisasm.For(image, null);
        for (int page = 0; page < 8; page++)
        {
            Assert.True(image.PatchVa(0x7FF, [(byte)((page << 5) | low), 0x42]));
            Assert.True(decoder.TryDecode(0x7FF, out var instruction));
            Assert.Equal(new NeutralInsn(2, flow, (ulong)(0x842 | page << 8)), instruction);
            Assert.Equal(mnemonic, decoder.Format(0x7FF)[0].Text);
        }
    }

    private string Write(string name, byte[] bytes)
    {
        string path = Path.Combine(_directory, name);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    private static byte[] MinimalArm64Pe()
    {
        byte[] pe = new byte[0x200];
        pe[0] = (byte)'M'; pe[1] = (byte)'Z';
        Put32(pe, 0x3C, 0x80);
        Put32(pe, 0x80, 0x00004550);
        Put16(pe, 0x84, 0xAA64);
        Put16(pe, 0x94, 0xF0);
        Put16(pe, 0x98, 0x20B);
        BitConverter.GetBytes(0x140000000UL).CopyTo(pe, 0xB0);
        Put32(pe, 0xD4, 0x200);
        return pe;
    }

    private static byte[] MinimalUpxPe(ushort machine = 0x8664, bool includeEntry = true,
        bool knownSectionNames = true, bool highEntropy = false, bool jumpOutsideWindow = false)
    {
        const int headers = 0x200;
        const int packedSize = 0x80_000;
        const uint packedRva = 0x81_000;
        byte[] pe = new byte[headers + packedSize];
        if (highEntropy)
            for (int i = headers; i < pe.Length; i++) pe[i] = (byte)(i - headers);
        pe[0] = (byte)'M'; pe[1] = (byte)'Z';
        Put32(pe, 0x3C, 0x80);
        Put32(pe, 0x80, 0x00004550);
        Put16(pe, 0x84, machine);
        Put16(pe, 0x86, 2);
        Put16(pe, 0x94, 0xF0);
        Put16(pe, 0x96, 0x0022);
        Put16(pe, 0x98, 0x20B);
        uint entryRva = includeEntry ? packedRva + packedSize - 0x1000 : 0;
        Put32(pe, 0xA8, entryRva);
        BitConverter.GetBytes(0x140000000UL).CopyTo(pe, 0xB0);
        Put32(pe, 0xB8, 0x1000);
        Put32(pe, 0xBC, 0x200);
        Put32(pe, 0xD0, packedRva + packedSize);
        Put32(pe, 0xD4, headers);

        int upx0 = 0x188;
        (knownSectionNames ? "UPX0"u8 : "STUB0"u8).CopyTo(pe.AsSpan(upx0));
        Put32(pe, upx0 + 8, 0x80_000);
        Put32(pe, upx0 + 12, 0x1000);
        Put32(pe, upx0 + 20, headers);
        Put32(pe, upx0 + 36, 0xE0000080);

        int upx1 = upx0 + 40;
        (knownSectionNames ? "UPX1"u8 : "CRYPT"u8).CopyTo(pe.AsSpan(upx1));
        Put32(pe, upx1 + 8, packedSize);
        Put32(pe, upx1 + 12, packedRva);
        Put32(pe, upx1 + 16, packedSize);
        Put32(pe, upx1 + 20, headers);
        Put32(pe, upx1 + 36, 0xE0000040);

        if (includeEntry)
        {
            // A tiny valid loader stub at the entry; the preceding bytes stand in for the compressed payload.
            int entryOffset = headers + packedSize - 0x1000;
            if (machine == 0xAA64)
            {
                // ret
                pe[entryOffset] = 0xC0; pe[entryOffset + 1] = 0x03;
                pe[entryOffset + 2] = 0x5F; pe[entryOffset + 3] = 0xD6;
            }
            else if (jumpOutsideWindow)
            {
                // jmp to the beginning of UPX1, well before the retained 64 KiB look-behind window.
                pe[entryOffset] = 0xE9;
                long displacement = (long)packedRva - ((long)entryRva + 5);
                Put32(pe, entryOffset + 1, unchecked((uint)(int)displacement));
            }
            else pe[entryOffset] = 0xC3;
        }
        return pe;
    }

    private static byte[] MinimalStaticallyUnpackableUpxPe(uint originalRawOffset = 0x200)
    {
        const int storedHeader = 0x300;
        byte[] plain = new byte[0x500];
        Put32(plain, storedHeader, PeConstants.PeSignature);
        Put16(plain, storedHeader + 4, PeConstants.Machine_x64);
        Put16(plain, storedHeader + 6, 1);
        Put16(plain, storedHeader + 20, 0xF0);
        Put16(plain, storedHeader + 22,
            PeConstants.IMAGE_FILE_EXECUTABLE_IMAGE);
        int opt = storedHeader + PeConstants.OptHeaderFromSig;
        Put16(plain, opt, PeConstants.Pe32PlusMagic);
        Put32(plain, opt + 4, 0x200);
        Put32(plain, opt + PeConstants.Opt_AddressOfEntryPoint, 0x1000);
        Put32(plain, opt + 20, 0x1000);
        BitConverter.GetBytes(0x140000000UL).CopyTo(plain, opt + PeConstants.Opt_ImageBase64);
        Put32(plain, opt + PeConstants.Opt_SectionAlignment, 0x1000);
        Put32(plain, opt + PeConstants.Opt_FileAlignment, 0x200);
        Put32(plain, opt + PeConstants.Opt_SizeOfImage, 0x2000);
        Put32(plain, opt + PeConstants.Opt_SizeOfHeaders, 0x200);
        Put32(plain, opt + PeConstants.Opt_NumberOfRvaAndSizes64, 16);
        int section = opt + 0xF0;
        ".text"u8.CopyTo(plain.AsSpan(section));
        Put32(plain, section + PeConstants.Sec_VirtualSize, 0x200);
        Put32(plain, section + PeConstants.Sec_VirtualAddress, 0x1000);
        Put32(plain, section + PeConstants.Sec_SizeOfRawData, 0x200);
        Put32(plain, section + PeConstants.Sec_PointerToRawData, originalRawOffset);
        Put32(plain, section + PeConstants.Sec_Characteristics,
            PeConstants.SCN_CNT_CODE | PeConstants.SCN_MEM_EXECUTE | PeConstants.SCN_MEM_READ);
        Put32(plain, plain.Length - 4, storedHeader);

        byte[] compressed = NrvLiteralStream(plain);
        byte[] packed = new byte[0x200 + compressed.Length];
        packed[0] = (byte)'M'; packed[1] = (byte)'Z';
        Put32(packed, PeConstants.DosLfanewOffset, 0x80);
        Put32(packed, 0x80, PeConstants.PeSignature);
        Put16(packed, 0x84, PeConstants.Machine_x64);
        Put16(packed, 0x86, 2);
        Put16(packed, 0x94, 0xF0);
        Put16(packed, 0x96, PeConstants.IMAGE_FILE_EXECUTABLE_IMAGE);
        int packedOpt = 0x80 + PeConstants.OptHeaderFromSig;
        Put16(packed, packedOpt, PeConstants.Pe32PlusMagic);
        Put32(packed, packedOpt + PeConstants.Opt_AddressOfEntryPoint, 0x2000);
        BitConverter.GetBytes(0x140000000UL).CopyTo(packed, packedOpt + PeConstants.Opt_ImageBase64);
        Put32(packed, packedOpt + PeConstants.Opt_SectionAlignment, 0x1000);
        Put32(packed, packedOpt + PeConstants.Opt_FileAlignment, 0x200);
        Put32(packed, packedOpt + PeConstants.Opt_SizeOfImage, 0x3000);
        Put32(packed, packedOpt + PeConstants.Opt_SizeOfHeaders, 0x200);
        int upx0 = packedOpt + 0xF0;
        "UPX0"u8.CopyTo(packed.AsSpan(upx0));
        Put32(packed, upx0 + PeConstants.Sec_VirtualSize, 0x1000);
        Put32(packed, upx0 + PeConstants.Sec_VirtualAddress, 0x1000);
        Put32(packed, upx0 + PeConstants.Sec_Characteristics, 0xE0000080);
        int upx1 = upx0 + PeConstants.SectionHeaderSize;
        "UPX1"u8.CopyTo(packed.AsSpan(upx1));
        Put32(packed, upx1 + PeConstants.Sec_VirtualSize, (uint)compressed.Length);
        Put32(packed, upx1 + PeConstants.Sec_VirtualAddress, 0x2000);
        Put32(packed, upx1 + PeConstants.Sec_SizeOfRawData, (uint)compressed.Length);
        Put32(packed, upx1 + PeConstants.Sec_PointerToRawData, 0x200);
        Put32(packed, upx1 + PeConstants.Sec_Characteristics, 0xE0000040);

        int header = 0x1E0;
        "UPX!"u8.CopyTo(packed.AsSpan(header));
        packed[header + 4] = 13;
        packed[header + 5] = 36;
        packed[header + 6] = 3; // M_NRV2B_8
        packed[header + 7] = 9;
        Put32(packed, header + 8, Adler32ForTest(plain));
        Put32(packed, header + 12, Adler32ForTest(compressed));
        Put32(packed, header + 16, (uint)plain.Length);
        Put32(packed, header + 20, (uint)compressed.Length);
        Put32(packed, header + 24, 0x400);
        compressed.CopyTo(packed, 0x200);
        return packed;
    }

    private static byte[] MinimalRunnableUpxPe()
    {
        const int storedHeader = 0x4400;
        const int originalSectionCount = 4;
        const int originalFileSize = 0xE00;
        byte[] plain = new byte[storedHeader + PeConstants.OptHeaderFromSig + 0xF0 +
                                originalSectionCount * PeConstants.SectionHeaderSize + 14];
        plain[0] = 0xC3;

        Put32(plain, storedHeader, PeConstants.PeSignature);
        Put16(plain, storedHeader + 4, PeConstants.Machine_x64);
        Put16(plain, storedHeader + 6, originalSectionCount);
        Put16(plain, storedHeader + 20, 0xF0);
        Put16(plain, storedHeader + 22, PeConstants.IMAGE_FILE_EXECUTABLE_IMAGE);
        int opt = storedHeader + PeConstants.OptHeaderFromSig;
        Put16(plain, opt, PeConstants.Pe32PlusMagic);
        Put32(plain, opt + 4, 0x200);
        Put32(plain, opt + PeConstants.Opt_AddressOfEntryPoint, 0x1000);
        Put32(plain, opt + 20, 0x1000);
        BitConverter.GetBytes(0x140000000UL).CopyTo(plain, opt + PeConstants.Opt_ImageBase64);
        Put32(plain, opt + PeConstants.Opt_SectionAlignment, 0x1000);
        Put32(plain, opt + PeConstants.Opt_FileAlignment, 0x200);
        Put32(plain, opt + PeConstants.Opt_SizeOfImage, 0x5000);
        Put32(plain, opt + PeConstants.Opt_SizeOfHeaders, 0x400);
        Put32(plain, opt + PeConstants.Opt_NumberOfRvaAndSizes64, 16);
        int dirs = opt + PeConstants.DataDirBase64;
        Put32(plain, dirs + PeConstants.DirImport * 8, 0x2200);
        Put32(plain, dirs + PeConstants.DirImport * 8 + 4, 40);
        Put32(plain, dirs + PeConstants.DirResource * 8, 0x3000);
        Put32(plain, dirs + PeConstants.DirResource * 8 + 4, 0x104);
        Put32(plain, dirs + PeConstants.DirBaseReloc * 8, 0x4000);
        Put32(plain, dirs + PeConstants.DirBaseReloc * 8 + 4, 8);

        int section = opt + 0xF0;
        PutOriginalSection(
            plain, section, ".text", 0x1000, 0x200, 0x400, 0x200,
            PeConstants.SCN_CNT_CODE | PeConstants.SCN_MEM_EXECUTE | PeConstants.SCN_MEM_READ);
        PutOriginalSection(
            plain, section + 40, ".rdata", 0x2000, 0x400, 0x600, 0x400,
            PeConstants.SCN_CNT_INITIALIZED_DATA | PeConstants.SCN_MEM_READ);
        PutOriginalSection(
            plain, section + 80, ".rsrc", 0x3000, 0x200, 0xA00, 0x200,
            PeConstants.SCN_CNT_INITIALIZED_DATA | PeConstants.SCN_MEM_READ);
        PutOriginalSection(
            plain, section + 120, ".reloc", 0x4000, 0x200, 0xC00, 0x200,
            PeConstants.SCN_CNT_INITIALIZED_DATA | PeConstants.SCN_MEM_READ);

        Put32(plain, 0x1200 + 12, 0x2180);
        Put32(plain, 0x1200 + 16, 0x2100);
        BitConverter.GetBytes(0x2160UL).CopyTo(plain, 0x1100);

        const int importStream = 0x4000;
        Put32(plain, importStream, 0x20);
        Put32(plain, importStream + 4, 0x1100);
        plain[importStream + 8] = 1;
        "ExitProcess\0"u8.CopyTo(plain.AsSpan(importStream + 9));

        int extra = section + originalSectionCount * PeConstants.SectionHeaderSize;
        Put32(plain, extra, importStream);
        Put32(plain, extra + 4, 0);
        Put16(plain, extra + 8, 0);
        Put32(plain, extra + 10, storedHeader);

        byte[] compressed = NrvLiteralStream(plain);
        int packedResourceRaw = (0x400 + compressed.Length + 0x1FF) & ~0x1FF;
        byte[] packed = new byte[packedResourceRaw + 0x200];
        packed[0] = (byte)'M';
        packed[1] = (byte)'Z';
        Put32(packed, PeConstants.DosLfanewOffset, 0x80);
        Put32(packed, 0x80, PeConstants.PeSignature);
        Put16(packed, 0x84, PeConstants.Machine_x64);
        Put16(packed, 0x86, 3);
        Put16(packed, 0x94, 0xF0);
        Put16(packed, 0x96, PeConstants.IMAGE_FILE_EXECUTABLE_IMAGE);
        int packedOpt = 0x80 + PeConstants.OptHeaderFromSig;
        Put16(packed, packedOpt, PeConstants.Pe32PlusMagic);
        Put32(packed, packedOpt + PeConstants.Opt_AddressOfEntryPoint, 0x5000);
        BitConverter.GetBytes(0x140000000UL).CopyTo(packed, packedOpt + PeConstants.Opt_ImageBase64);
        Put32(packed, packedOpt + PeConstants.Opt_SectionAlignment, 0x1000);
        Put32(packed, packedOpt + PeConstants.Opt_FileAlignment, 0x200);
        Put32(packed, packedOpt + PeConstants.Opt_SizeOfImage, 0xB000);
        Put32(packed, packedOpt + PeConstants.Opt_SizeOfHeaders, 0x400);
        Put32(packed, packedOpt + PeConstants.Opt_NumberOfRvaAndSizes64, 16);
        int packedDirs = packedOpt + PeConstants.DataDirBase64;
        Put32(packed, packedDirs + PeConstants.DirImport * 8, 0xA080);
        Put32(packed, packedDirs + PeConstants.DirImport * 8 + 4, 0x40);
        Put32(packed, packedDirs + PeConstants.DirResource * 8, 0xA100);
        Put32(packed, packedDirs + PeConstants.DirResource * 8 + 4, 0x100);

        int upx0 = packedOpt + 0xF0;
        PutPackedSection(packed, upx0, "UPX0", 0x1000, 0x4000, 0, 0, 0xE0000080);
        PutPackedSection(
            packed, upx0 + 40, "UPX1", 0x5000, 0x5000, 0x400,
            (uint)(packedResourceRaw - 0x400), 0xE0000040);
        PutPackedSection(
            packed, upx0 + 80, ".rsrc", 0xA000, 0x200,
            (uint)packedResourceRaw, 0x200, 0xC0000040);

        const int packHeader = 0x3E0;
        "UPX!"u8.CopyTo(packed.AsSpan(packHeader));
        packed[packHeader + 4] = 13;
        packed[packHeader + 5] = 36;
        packed[packHeader + 6] = 3;
        packed[packHeader + 7] = 9;
        Put32(packed, packHeader + 8, Adler32ForTest(plain));
        Put32(packed, packHeader + 12, Adler32ForTest(compressed));
        Put32(packed, packHeader + 16, (uint)plain.Length);
        Put32(packed, packHeader + 20, (uint)compressed.Length);
        Put32(packed, packHeader + 24, originalFileSize);
        compressed.CopyTo(packed, 0x400);

        int packedResource = packedResourceRaw + 0x100;
        Put16(packed, packedResource + 14, 1);
        Put32(packed, packedResource + 16, 10);
        Put32(packed, packedResource + 20, 0x80000018);
        Put16(packed, packedResource + 0x18 + 14, 1);
        Put32(packed, packedResource + 0x18 + 16, 1);
        Put32(packed, packedResource + 0x18 + 20, 0x80000030);
        Put16(packed, packedResource + 0x30 + 14, 1);
        Put32(packed, packedResource + 0x30 + 16, 1033);
        Put32(packed, packedResource + 0x30 + 20, 0x48);
        Put32(packed, packedResource + 0x48, 0xA160);
        Put32(packed, packedResource + 0x4C, 4);
        Put32(packed, packedResource + 0x5C, 0x3100);
        new byte[] { 1, 2, 3, 4 }.CopyTo(packed, packedResource + 0x60);
        "KERNEL32.DLL\0"u8.CopyTo(packed.AsSpan(packedResourceRaw + 0xA0));
        return packed;
    }

    private static void PutOriginalSection(
        byte[] bytes, int offset, string name, uint virtualAddress, uint virtualSize,
        uint rawOffset, uint rawSize, uint characteristics)
    {
        System.Text.Encoding.ASCII.GetBytes(name).CopyTo(bytes, offset);
        Put32(bytes, offset + PeConstants.Sec_VirtualSize, virtualSize);
        Put32(bytes, offset + PeConstants.Sec_VirtualAddress, virtualAddress);
        Put32(bytes, offset + PeConstants.Sec_SizeOfRawData, rawSize);
        Put32(bytes, offset + PeConstants.Sec_PointerToRawData, rawOffset);
        Put32(bytes, offset + PeConstants.Sec_Characteristics, characteristics);
    }

    private static void PutPackedSection(
        byte[] bytes, int offset, string name, uint virtualAddress, uint virtualSize,
        uint rawOffset, uint rawSize, uint characteristics) =>
        PutOriginalSection(
            bytes, offset, name, virtualAddress, virtualSize, rawOffset, rawSize, characteristics);

    /// <summary>A packed PE laid out the way <c>DumpImage</c> produces it (file offset == RVA), with the
    /// header's entry still pointing at the loader stub in UPX1 and a recovered function prologue at
    /// <paramref name="oepRva"/> in UPX0 — the shape of an image dumped from a process stopped at its OEP.</summary>
    private static byte[] UnpackedMemoryImagePe(uint oepRva, uint stubRva)
    {
        byte[] pe = new byte[0x4000];
        pe[0] = (byte)'M';
        pe[1] = (byte)'Z';
        Put32(pe, PeConstants.DosLfanewOffset, 0x80);
        Put32(pe, 0x80, PeConstants.PeSignature);
        Put16(pe, 0x84, PeConstants.Machine_x64);
        Put16(pe, 0x86, 2);
        Put16(pe, 0x94, 0xF0);
        Put16(pe, 0x96, PeConstants.IMAGE_FILE_EXECUTABLE_IMAGE);
        int opt = 0x80 + PeConstants.OptHeaderFromSig;
        Put16(pe, opt, PeConstants.Pe32PlusMagic);
        Put32(pe, opt + PeConstants.Opt_AddressOfEntryPoint, stubRva);   // the packer stub, not the OEP
        BitConverter.GetBytes(0x140000000UL).CopyTo(pe, opt + PeConstants.Opt_ImageBase64);
        Put32(pe, opt + PeConstants.Opt_SectionAlignment, 0x1000);
        Put32(pe, opt + PeConstants.Opt_FileAlignment, 0x1000);   // == SectionAlignment: a memory layout
        Put32(pe, opt + PeConstants.Opt_SizeOfImage, 0x4000);
        Put32(pe, opt + PeConstants.Opt_SizeOfHeaders, 0x1000);
        Put32(pe, opt + PeConstants.Opt_NumberOfRvaAndSizes64, 16);

        int upx0 = opt + 0xF0;
        "UPX0"u8.CopyTo(pe.AsSpan(upx0));
        Put32(pe, upx0 + PeConstants.Sec_VirtualSize, 0x2000);
        Put32(pe, upx0 + PeConstants.Sec_VirtualAddress, 0x1000);
        Put32(pe, upx0 + PeConstants.Sec_SizeOfRawData, 0x2000);
        Put32(pe, upx0 + PeConstants.Sec_PointerToRawData, 0x1000);
        Put32(pe, upx0 + PeConstants.Sec_Characteristics, 0xE0000080);

        int upx1 = upx0 + 40;
        "UPX1"u8.CopyTo(pe.AsSpan(upx1));
        Put32(pe, upx1 + PeConstants.Sec_VirtualSize, 0x1000);
        Put32(pe, upx1 + PeConstants.Sec_VirtualAddress, 0x3000);
        Put32(pe, upx1 + PeConstants.Sec_SizeOfRawData, 0x1000);
        Put32(pe, upx1 + PeConstants.Sec_PointerToRawData, 0x3000);
        Put32(pe, upx1 + PeConstants.Sec_Characteristics, 0xE0000040);

        // The recovered program at the OEP: push rbp; mov rbp,rsp; xor eax,eax; pop rbp; ret
        new byte[] { 0x55, 0x48, 0x89, 0xE5, 0x31, 0xC0, 0x5D, 0xC3 }.CopyTo(pe, (int)oepRva);
        pe[(int)stubRva] = 0xC3;   // the spent loader stub
        return pe;
    }

    [Fact]
    public void PeHeaderEditsPreserveTheLoadedMappingAndBoundDirectoryReads()
    {
        byte[] pe = MinimalMappedPe();
        using var image = PeImage.Load(Write("layout.exe", pe));
        int coff = BitConverter.ToInt32(pe, 0x3C) + 4;
        int optional = coff + 20;
        ulong address = image.Sections[0].StartVa, imageBase = image.ImageBase;
        int offset = image.VaToOffset(address), bits = image.Bitness;
        var arch = image.Arch;
        image.Patch(coff, [0, 0]);
        image.Patch(optional, [0, 0]);
        image.Patch(optional + (bits == 64 ? 24 : 28), new byte[bits / 8]);
        Assert.Equal(arch, image.Arch);
        Assert.Equal(bits, image.Bitness);
        Assert.Equal(imageBase, image.ImageBase);
        Assert.Equal(offset, image.VaToOffset(address));
        Assert.Equal(0, image.ReadByteAtOffset(coff));
        image.Patch(optional + (bits == 64 ? 108 : 92), [255, 255, 255, 255]);
        Assert.Equal((0u, 0u), image.DataDirectory(16));
        Assert.Equal((0u, 0u), image.DataDirectory(int.MaxValue));
    }

    [Fact]
    public void PeRejectsConflictingBitnessAndTruncatedOptionalHeader()
    {
        byte[] pe = MinimalMappedPe();
        int coff = BitConverter.ToInt32(pe, 0x3C) + 4;
        ushort machine = BitConverter.ToUInt16(pe, coff);
        BitConverter.GetBytes((ushort)(machine == 0x014c ? 0x8664 : 0x014c)).CopyTo(pe, coff);
        Assert.Throws<BinaryFormatException>(() => PeImage.Load(Write("conflict.exe", pe)));
        BitConverter.GetBytes(machine).CopyTo(pe, coff);
        Array.Clear(pe, coff + 16, 2);
        Assert.Throws<BinaryFormatException>(() => PeImage.Load(Write("short-header.exe", pe)));
    }

    private static byte[] MinimalMappedPe()
    {
        byte[] pe = new byte[0x400];
        pe[0] = (byte)'M';
        pe[1] = (byte)'Z';
        Put32(pe, PeConstants.DosLfanewOffset, 0x80);
        Put32(pe, 0x80, PeConstants.PeSignature);
        Put16(pe, 0x84, PeConstants.Machine_x64);
        Put16(pe, 0x86, 1);
        Put16(pe, 0x94, 0xF0);
        Put16(pe, 0x96, PeConstants.IMAGE_FILE_EXECUTABLE_IMAGE);
        int opt = 0x80 + PeConstants.OptHeaderFromSig;
        Put16(pe, opt, PeConstants.Pe32PlusMagic);
        BitConverter.GetBytes(0x140000000UL).CopyTo(pe, opt + PeConstants.Opt_ImageBase64);
        Put32(pe, opt + PeConstants.Opt_SectionAlignment, 0x1000);
        Put32(pe, opt + PeConstants.Opt_FileAlignment, 0x200);
        Put32(pe, opt + PeConstants.Opt_SizeOfImage, 0x3000);
        Put32(pe, opt + PeConstants.Opt_SizeOfHeaders, 0x200);
        Put32(pe, opt + PeConstants.Opt_NumberOfRvaAndSizes64, 16);
        Put32(pe, opt + PeConstants.DataDirBase64 + PeConstants.DirImport * 8, 0x2000);
        Put32(pe, opt + PeConstants.DataDirBase64 + PeConstants.DirImport * 8 + 4, 0x100);
        int section = opt + 0xF0;
        ".data"u8.CopyTo(pe.AsSpan(section));
        Put32(pe, section + PeConstants.Sec_VirtualSize, 0x200);
        Put32(pe, section + PeConstants.Sec_VirtualAddress, 0x2000);
        Put32(pe, section + PeConstants.Sec_SizeOfRawData, 0x200);
        Put32(pe, section + PeConstants.Sec_PointerToRawData, 0x200);
        Put32(pe, section + PeConstants.Sec_Characteristics,
            PeConstants.SCN_CNT_INITIALIZED_DATA | PeConstants.SCN_MEM_READ);
        return pe;
    }

    private static byte[] NrvLiteralStream(byte[] plain)
    {
        var compressed = new List<byte>(plain.Length + (plain.Length + 7) / 8);
        for (int offset = 0; offset < plain.Length; offset += 8)
        {
            compressed.Add(0xFF);
            int count = Math.Min(8, plain.Length - offset);
            for (int i = 0; i < count; i++) compressed.Add(plain[offset + i]);
        }
        // The decoder asks for the next control bit before noticing that the requested output is complete.
        compressed.Add(0xFF);
        return compressed.ToArray();
    }

    private static uint Adler32ForTest(byte[] bytes) => Adler32ForTest(bytes.AsSpan());

    private static uint Adler32ForTest(ReadOnlySpan<byte> bytes)
    {
        const uint mod = 65521;
        uint a = 1, sum = 0;
        foreach (byte value in bytes)
        {
            a = (a + value) % mod;
            sum = (sum + a) % mod;
        }
        return sum << 16 | a;
    }

    private static void Put16(byte[] bytes, int offset, ushort value) =>
        BitConverter.GetBytes(value).CopyTo(bytes, offset);

    private static void Put32(byte[] bytes, int offset, uint value) =>
        BitConverter.GetBytes(value).CopyTo(bytes, offset);

    private sealed class ImportedImage(RawImage inner, params ImportEntry[] imports) : IBinaryImage, IDisposable
    {
        private readonly IReadOnlyDictionary<ulong, ImportEntry> _byIat = imports.ToDictionary(import => import.IatVa);

        public void Dispose() { } // the test owns and disposes the wrapped RawImage
        public string FilePath => inner.FilePath;
        public BinaryFormat Format => inner.Format;
        public string FormatName => inner.FormatName;
        public int Bitness => inner.Bitness;
        public string ArchName => inner.ArchName;
        public Architecture Arch => inner.Arch;
        public ulong ImageBase => inner.ImageBase;
        public ulong EntryVa => inner.EntryVa;
        public bool IsDll => inner.IsDll;
        public IReadOnlyList<Section> Sections => inner.Sections;
        public IReadOnlyList<NamedSymbol> Symbols => inner.Symbols;
        public IReadOnlyList<ImportEntry> Imports => imports;
        public Section? HeaderRegion => inner.HeaderRegion;
        public ResourceTree? Resources => inner.Resources;
        public IReadOnlyList<ulong> FunctionStarts => inner.FunctionStarts;
        public IReadOnlyDictionary<ulong, ImportEntry> ImportsByIatVa => _byIat;
        public ulong MinVa => inner.MinVa;
        public ulong MaxVa => inner.MaxVa;
        public int VaToOffset(ulong va) => inner.VaToOffset(va);
        public bool IsMappedVa(ulong va) => inner.IsMappedVa(va);
        public bool IsExecutableVa(ulong va) => inner.IsExecutableVa(va);
        public Section? SectionAt(ulong va) => inner.SectionAt(va);
        public byte ReadByteAtOffset(int offset) => inner.ReadByteAtOffset(offset);
        public int BackingLength => inner.BackingLength;
        public byte[] ReadBytesAtVa(ulong va, int count) => inner.ReadBytesAtVa(va, count);
        public int ReadVa(ulong va, Span<byte> dest) => inner.ReadVa(va, dest);
        public void Patch(int offset, ReadOnlySpan<byte> bytes) => inner.Patch(offset, bytes);
        public bool PatchVa(ulong va, ReadOnlySpan<byte> bytes) => inner.PatchVa(va, bytes);
        public void RevertPatch(int offset, int count) => inner.RevertPatch(offset, count);
        public bool IsPatchedAt(int offset) => inner.IsPatchedAt(offset);
        public bool IsDirty => inner.IsDirty;
        public int PatchCount => inner.PatchCount;
        public IReadOnlyDictionary<int, byte> Patches => inner.Patches;
        public bool Undo() => inner.Undo();
        public bool CanUndo => inner.CanUndo;
        public void SavePatchedAs(string path) => inner.SavePatchedAs(path);
    }
}
