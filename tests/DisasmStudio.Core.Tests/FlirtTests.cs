using DisasmStudio.Core.Analysis;
using DisasmStudio.Core.Analysis.Signatures;
using DisasmStudio.Core.Formats;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class FlirtTests
{
    [Theory]
    [InlineData(32, false, false, true)]
    [InlineData(32, true, false, false)]
    [InlineData(32, false, true, false)]
    [InlineData(64, false, false, false)]
    public void FlirtPatternChecksArchitectureCrcAndTail(int bitness, bool badCrc, bool badTail, bool matches)
    {
        var bytes = new byte[42];
        Array.Fill<byte>(bytes, 0x90, 0, 32);
        "123456789"u8.CopyTo(bytes.AsSpan(32));
        bytes[41] = 0xC3;
        // CRC-16/X-25 of 123456789 is 0x906E, written 6E90 in a FLAIR pattern.
        string head = Convert.ToHexString(bytes.AsSpan(0, 32));
        string crc = badCrc ? "FFFF" : "6E90";
        string tail = badTail ? "CC" : "C3";
        string text = $"{head} 09 {crc} 002A :0000 library_fn {tail}\n---\n";
        var library = new SignatureLibrary();
        using var patterns = new StringReader(text);
        Assert.Equal(1, library.LoadFlirtPatterns(patterns, 32));

        string path = Path.Combine(Path.GetTempPath(), $"flirt-{Guid.NewGuid():N}.bin");
        File.WriteAllBytes(path, bytes);
        try
        {
            using var image = RawImage.Load(path, 0x1000, bitness, 0x1000, []);
            var fn = new Function { Va = 0x1000, Name = "sub_1000" };
            var names = new Dictionary<ulong, string> { [fn.Va] = fn.Name };
            var comments = new Dictionary<ulong, string>();
            Assert.Equal(matches ? 1 : 0, SignatureMatcher.Apply(image, [fn], names, comments, library));
            Assert.Equal(matches ? "library_fn" : "sub_1000", fn.Name);
        }
        finally { File.Delete(path); }
    }
}
