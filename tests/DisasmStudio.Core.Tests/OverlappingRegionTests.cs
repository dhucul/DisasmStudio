using System.Reflection;
using DisasmStudio.Core.Analysis;
using DisasmStudio.Core.Formats;
using Xunit;

namespace DisasmStudio.Core.Tests;

public class OverlappingRegionTests
{
    public class Sections : DispatchProxy
    {
        protected override object? Invoke(MethodInfo? method, object?[]? args) =>
            method?.Name == "get_Sections" ? new Section[]
            {
                new() { Name = "b", StartVa = 0x1002, FileOffset = 4, FileSize = 4, VirtualSize = 4, IsExecutable = true },
                new() { Name = "a", StartVa = 0x1000, FileOffset = 0, FileSize = 4, VirtualSize = 4, IsExecutable = true }
            } : throw new NotSupportedException();
    }

    [Fact]
    public void MarksAcrossOverlapAreIndependentOfLookupOrder()
    {
        var bitmap = new CodeBitmap(DispatchProxy.Create<IBinaryImage, Sections>());
        bitmap.Mark(0x1001, 4);
        Assert.False(bitmap.IsCode(0x1005));
        Assert.True(bitmap.IsCode(0x1002));
        Assert.True(bitmap.IsCode(0x1004));
        Assert.Equal(0x1005UL, bitmap.NextGap(0x1001, 0x1006));
        Assert.Equal(0x1001UL, bitmap.NextCode(0x1000, 0x1006));
    }
}
