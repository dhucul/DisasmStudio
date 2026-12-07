using DisasmStudio.Core.Formats;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class MappedFileAuditTests
{
    [Fact]
    public void SaveReadsTheOpenMappingAfterItsPathWasReplaced()
    {
        string dir = Directory.CreateTempSubdirectory().FullName;
        try
        {
            string source = Path.Combine(dir, "original");
            string destination = Path.Combine(dir, "saved");
            byte[] bytes = new byte[65539];
            bytes[^1] = 0xC3;
            File.WriteAllBytes(source, bytes);
            using var mapping = MappedFile.Open(source);
            File.Move(source, source + ".old");
            File.WriteAllBytes(source, [0x11, 0x22]);
            File.WriteAllBytes(destination, [0x11]);
            mapping.Patch(65535, [0xAA, 0xBB]);
            mapping.SaveAs(destination);
            bytes[65535] = 0xAA;
            bytes[65536] = 0xBB;
            Assert.Equal(bytes, File.ReadAllBytes(destination));
            Assert.Equal(new byte[] { 0x11, 0x22 }, File.ReadAllBytes(source));
            mapping.Dispose();
            Assert.Throws<ObjectDisposedException>(() => mapping.SaveAs(destination));
            Assert.Equal(bytes, File.ReadAllBytes(destination));
            Assert.Equal(0, mapping.ReadByte(65535));
            Assert.Empty(mapping.ReadBytes(65535, 3));
            Assert.Equal(0, mapping.ReadInto(65535, new byte[3]));
            Assert.Empty(mapping.ReadAsciiZ(65535));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task ConcurrentEditsAndSavePublishWholePatchGroups()
    {
        string dir = Directory.CreateTempSubdirectory().FullName;
        try
        {
            string file = Path.Combine(dir, "source");
            string output = Path.Combine(dir, "saved");
            byte[] group = Enumerable.Repeat((byte)0xAB, 1024).ToArray();
            File.WriteAllBytes(file, new byte[group.Length]);
            using var mapping = MappedFile.Open(file);
            using var start = new ManualResetEventSlim(false);
            var edits = Task.Run(() =>
            {
                start.Wait();
                for (int i = 0; i < 8; i++)
                {
                    mapping.Patch(0, group);
                    Assert.True(mapping.Undo());
                }
            });
            start.Set();
            try
            {
                for (int i = 0; i < 8; i++)
                {
                    mapping.SaveAs(output);
                    var bytes = File.ReadAllBytes(output);
                    Assert.Equal(group.Length, bytes.Length);
                    Assert.True(bytes.All(value => value == bytes[0]));
                }
            }
            finally { await edits; }
            Assert.False(mapping.IsDirty);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void RangeRevertIgnoresNegativeOffsetsAndClampsAtEnd()
    {
        string path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, [1, 2, 3]);
            using var mapping = MappedFile.Open(path);
            mapping.Patch(0, [4, 5, 6]);
            mapping.RevertPatch(-1, 2);
            Assert.Equal(3, mapping.PatchCount);
            mapping.RevertPatch(1, int.MaxValue);
            Assert.Equal(new byte[] { 4, 2, 3 }, mapping.ReadBytes(0, 3));
            Assert.Equal(1, mapping.PatchCount);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void AsciiReadsClampToAvailableBytes()
    {
        string path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, [0, 65, 66]);
            using var mapping = MappedFile.Open(path);
            Assert.Equal("AB", mapping.ReadAsciiZ(1, int.MaxValue));
            Assert.Empty(mapping.ReadAsciiZ(1, -1));
            Assert.Empty(mapping.ReadAsciiZ(0));
        }
        finally { File.Delete(path); }
    }
}
