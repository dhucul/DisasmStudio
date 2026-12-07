using DisasmStudio.Core.Analysis;
using DisasmStudio.Core.Analysis.Signatures;
using DisasmStudio.Core.Formats;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class ListingPathRegressionTests
{
    [Theory]
    [InlineData("_Z1fPiS_", "f(int *, int *)")]
    [InlineData("_ZN1A1fEP1BS1_", "A::f(B *, B *)")]
    [InlineData("_ZNK1A1fEv", "A::f() const")]
    [InlineData("_ZNVR1A1fEi", "A::f(int) volatile &")]
    [InlineData("_ZNO1A1fEv", "A::f() &&")]
    [InlineData("_Z1fIiEdi", "double f<int>(int)")]
    [InlineData("_ZN1A1fIiEEdi", "double A::f<int>(int)")]
    [InlineData("_Z1fPKPi", "f(int * const *)")]
    [InlineData("_ZN1N1TIiiE2mfES0_IddE", "N::T<int, int>::mf(N::T<double, double>)")]
    [InlineData("_Z1fSaIiES_", "f(std::allocator<int>, std::allocator<int>)")]
    [InlineData("_ZSt5state", "std::state")]
    [InlineData("_ZNSt3_In4wardE", "std::_In::ward")]
    [InlineData("_ZN1AC1Ev", "A::A()")]
    [InlineData("_ZN1AD2Ev", "A::~A()")]
    [InlineData("_ZN3BoxIiE3getEv", "Box<int>::get()")]
    [InlineData("_Z1fSsSiSoSd", "f(std::string, std::istream, std::ostream, std::iostream)")]
    [InlineData("_Z1fPKiRVdOx", "f(const int *, volatile double &, long long &&)")]
    [InlineData("__Z1fbcahtijlmxynofdewz", "f(bool, char, signed char, unsigned char, unsigned short, int, unsigned int, long, unsigned long, long long, unsigned long long, __int128, unsigned __int128, float, double, long double, wchar_t, ...)")]
    [InlineData("_Z1f3AbcS_", "f(Abc, Abc)")]
    [InlineData("_Z1fPFivE", "f(int (*)())")]
    [InlineData("_Z1fPFidE", "f(int (*)(double))")]
    [InlineData("_Z2év", "é()")]
    public void DisplaysEncodedSignature(string symbol, string signature) =>
        Assert.Equal(signature, Demangler.Demangle(symbol));

    [Theory]
    [InlineData("_ZN1A1f")]
    [InlineData("_ZNEv")]
    [InlineData("_Z1fiS_")]
    [InlineData("_Z1f1ASZ_")]
    [InlineData("_Z1f1ASZZZZZZZZZZZZ_")]
    [InlineData("_Z4294967297fv")]
    [InlineData("_ZN3BoxIi")]
    [InlineData("_ZN3BoxIE3getEv")]
    [InlineData("_Z1fPFid")]
    [InlineData("_Z1fPF i")]
    [InlineData("_Z1fPFiE")]
    [InlineData("_Z1fvi")]
    [InlineData("_Z1é")]
    [InlineData("_ZStSt1f")]
    [InlineData("_Z1fPVS_")]
    public void IncompleteOrInvalidEncodingKeepsOriginalSymbol(string symbol) =>
        Assert.Equal(symbol, Demangler.Demangle(symbol));

    [Theory]
    [InlineData("48-8b:AA,??\tff", "488BAA00FF", "11101")]
    [InlineData("??a0", "00A0", "01")]
    [InlineData("0F", "0F", "1")]
    [InlineData("", "", "")]
    [InlineData(" -,:", "", "")]
    [InlineData("0", "", "")]
    [InlineData("????", "", "")]
    [InlineData("4?", "", "")]
    [InlineData("G0", "", "")]
    public void HexSearchParsesWholeBytes(string input, string hex, string mask)
    {
        Assert.Equal(hex.Length > 0, ByteSearch.TryParseHex(input, out var bytes, out var fixedBytes));
        Assert.Equal(hex, Convert.ToHexString(bytes));
        Assert.Equal(mask, string.Concat(fixedBytes.Select(b => b ? '1' : '0')));
    }

    [Fact]
    public void NarrowTextUsesLatin1AndWideTextUsesUtf16()
    {
        Assert.Empty(ByteSearch.ParseText("", false));
        Assert.Equal("00E93F", Convert.ToHexString(ByteSearch.ParseText("\0éĀ", false)));
        Assert.Equal("0000E9000001", Convert.ToHexString(ByteSearch.ParseText("\0éĀ", true)));
    }

    [Fact]
    public void SearchWrapAndMaskAgreeWithOrderedMatches()
    {
        string path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, [1, 2, 1, 3, 1, 4]);
            using var image = RawImage.Load(path, 100, 64);
            ulong[] hits = [100, 102, 104];
            foreach (ulong start in new ulong[] { 0, 99, 100, 101, 102, 103, 104, 105, 106, ulong.MaxValue })
            {
                Assert.Equal(hits.FirstOrDefault(h => h >= start, hits[0]),
                    ByteSearch.Find(image, start, [1, 0], [true, false], true));
                Assert.Equal(hits.LastOrDefault(h => h <= start, hits[^1]),
                    ByteSearch.Find(image, start, [1, 0], [true, false], false));
            }
            Assert.Null(ByteSearch.Find(image, 103, [0], null, false));
            Assert.Null(ByteSearch.Find(image, 103, [], null, true));
            Assert.Null(ByteSearch.Find(image, 103, new byte[7], null, true));
            Assert.Null(ByteSearch.Find(image, 103, [1], null, true, new CancellationToken(true)));
        }
        finally { File.Delete(path); }
    }

    [Theory]
    [InlineData("|32|DEADBEEF")]
    [InlineData("   |32|DEADBEEF")]
    [InlineData("name|32|0 AFF")]
    [InlineData("name|64|F")]
    [InlineData("name|64|....")]
    [InlineData("name|16|AF")]
    [InlineData("name|x|AF")]
    [InlineData("#name|64|AF")]
    [InlineData("name|64|AF|tail")]
    public void MalformedSignaturesCannotRenameFunctions(string line) =>
        Assert.Null(Signature.Parse(line));

    [Fact]
    public void SignatureLibrarySelectsMostSpecificUniqueNameAcrossBuckets()
    {
        var lib = new SignatureLibrary();
        lib.LoadText("weak|32|..BB....\nfirst|32|AABB....\nsecond|32|..BBCC..\nother_mode|64|AABBCCDD");
        byte[] code = [0xAA, 0xBB, 0xCC, 0xDD];
        Assert.Null(lib.Match(code, 32));
        Assert.Null(lib.Match([], 32));
        Assert.Null(lib.Match(code.AsSpan(0, 2), 32));
        Assert.Equal("other_mode", lib.Match(code, 64)?.Name);
        lib.LoadText("best|32|AABBCC..\nbest|32|AABBCC..");
        Assert.Equal("best|32|AABBCC..", lib.Match(code, 32)?.Serialize());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void SignatureApplicationPreservesNamesAndComments(bool flirt)
    {
        string path = Path.GetTempFileName();
        try
        {
            byte[] prologue = [0x55, 0x8B, 0xEC, 0x5D, 0xC3];
            File.WriteAllBytes(path, prologue);
            using var image = RawImage.Load(path, 100, 32);
            var lib = new SignatureLibrary();
            if (flirt)
                Assert.Equal(1, lib.LoadFlirtPatterns(new StringReader("558BEC5DC3".PadRight(64, '.') + " 00 0000 0005 :0000 library_fn\n---"), 32));
            else
                lib.Add(SignatureMatcher.Build(image, 100, 32, "library_fn")!);
            var fn = new Function { Va = 100, Name = "existing_symbol" };
            var names = new Dictionary<ulong, string>();
            var comments = new Dictionary<ulong, string> { [100] = "user note" };
            Assert.Equal(0, SignatureMatcher.Apply(image, [fn], names, comments, lib));
            Assert.Equal("existing_symbol", fn.Name);
            fn.Name = "sub_64";
            Assert.Equal(1, SignatureMatcher.Apply(image, [fn], names, comments, lib));
            Assert.Equal("library_fn", names[100]);
            Assert.Equal(names[100], fn.Name);
            Assert.Contains("user note", comments[100]);
            Assert.Contains("library_fn", comments[100]);
            Assert.Equal(0, SignatureMatcher.Apply(image, [fn], names, comments, lib));
        }
        finally { File.Delete(path); }
    }
    [Fact]
    public void FlirtCountAgreesWithPatternsRetainedAfterReadError()
    {
        var lib = new SignatureLibrary();
        using var reader = new InterruptedPatternReader("558BEC5DC3".PadRight(64, '.') + " 00 0000 0005 :0000 callee");
        Assert.Throws<IOException>(() => lib.LoadFlirtPatterns(reader, 32));
        Assert.Equal(1, lib.Count);
    }

    private sealed class InterruptedPatternReader(string pattern) : StringReader(pattern)
    {
        public override string? ReadLine() => base.ReadLine() ?? throw new IOException("Interrupted pattern input");
    }

    [Theory]
    [InlineData("E83B000000C3", 1, "callee", true)]
    [InlineData("E83B000000C3", 2, "callee", false)]
    [InlineData("E83B000000C3", 1, "different", false)]
    [InlineData("8B0540100000C3", 2, "callee", true)]
    [InlineData("8B8040100000C3", 2, "callee", false)]
    public void FlirtResolvesOnlyExactReferencesToNamedTargets(string callerHex, int offset, string reference, bool matches)
    {
        byte[] caller = Convert.FromHexString(callerHex);
        byte[] body = new byte[69];
        caller.CopyTo(body, 0);
        Convert.FromHexString("558BEC5DC3").CopyTo(body, 64);
        string file = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(file, body);
            using var image = RawImage.Load(file, 0x1000, 32);
            var lib = new SignatureLibrary();
            string head = callerHex.PadRight(64, '.');
            string calleeHead = "558BEC5DC3".PadRight(64, '.');
            string patterns = $"{head} 00 0000 {caller.Length:X4} :0000 wrapper ^{offset:X4} {reference}\n"
                + $"{calleeHead} 00 0000 0005 :0000 callee\n---";
            Assert.Equal(2, lib.LoadFlirtPatterns(new StringReader(patterns), 32));
            var listing = new LinearIndex();
            listing.Add(0x1000);
            listing.Add((ulong)(0x1000 + caller.Length - 1));
            listing.Add(0x1040);
            var functions = new[] { new Function { Va = 0x1000, Name = "sub_1000" },
                new Function { Va = 0x1040, Name = "sub_1040" } };
            var names = new Dictionary<ulong, string>();
            var comments = new Dictionary<ulong, string>();
            // Invoke the listing-aware overload used by AnalysisEngine with a fixture-local library.
            var apply = typeof(SignatureMatcher).GetMethod("Apply", System.Reflection.BindingFlags.NonPublic
                | System.Reflection.BindingFlags.Static)!;
            Assert.Equal(matches ? 2 : 1, (int)apply.Invoke(null, [image, functions, names, comments, lib, listing])!);
            Assert.Equal("callee", names[0x1040]);
            Assert.Equal(matches ? "wrapper" : "sub_1000", functions[0].Name);
        }
        finally { File.Delete(file); }
    }

    [Fact]
    public void GeneratedSignaturesMaskOperandsAndIgnoreUndecodableTail()
    {
        string path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, Convert.FromHexString("558BEC8B45FC83C0015DC3E8"));
            using var image = RawImage.Load(path, 0x200, 32);
            var signature = SignatureMatcher.Build(image, 0x200, 32, "load");
            Assert.Equal("load|32|558BEC8B45..83C0..5DC3", signature?.Serialize());
            Assert.True(signature!.Matches(Convert.FromHexString("558BEC8B450883C07F5DC3")));
            Assert.Null(SignatureMatcher.Build(image, 0x209, 32, "tail"));
        }
        finally { File.Delete(path); }
    }
}
