using DisasmStudio.Core.Analysis;

namespace DisasmStudio.Wpf.Controls;

internal readonly record struct ListingDataRange(
    long StartLine, long EndLine, ulong StartVa, ulong EndVa, LinearLineKind Kind, bool Executable)
{
    internal string Label => Kind switch
    {
        LinearLineKind.PointerData => "Relocated pointer data",
        LinearLineKind.SwitchSelectorData => "Switch selector table",
        LinearLineKind.ObservedData => "Data observed at runtime",
        LinearLineKind.DispatchOperandData => "Dispatch record operands",
        LinearLineKind.AlignmentPadding => "Alignment padding",
        LinearLineKind.HandlerEntryPadding => "Handler entry padding",
        LinearLineKind.UnreachableDecode => "Unreached decode",
        _ => Executable ? "Unclassified bytes" : "Data",
    };

    internal static void AddRanges(List<ListingDataRange> ranges, LinearIndex index,
        long start, long end, ulong sectionEndVa, bool executable)
    {
        for (long line = start; line < end;)
        {
            if (index.IsReachableCodeAt(line)) { line++; continue; }

            long first = line;
            var kind = index.KindAt(line++);
            while (line < end && index.KindAt(line) == kind) line++;
            ulong firstVa = index.VaAt(first);
            ulong endVa = line < end ? index.VaAt(line) : sectionEndVa;
            if (endVa > firstVa)
                ranges.Add(new(first, line, firstVa, endVa, kind, executable));
        }
    }
}

/// <summary>Maps visible rows through the union of collapsed section and byte ranges.</summary>
internal sealed class ListingRowVisibility
{
    private readonly (long Start, long End, long HiddenBefore)[] _ranges;
    internal long HiddenCount { get; }

    internal ListingRowVisibility(List<(long Start, long End)> ranges)
    {
        ranges.Sort(static (a, b) => a.Start.CompareTo(b.Start));
        var merged = new List<(long Start, long End, long HiddenBefore)>();
        foreach (var (start, end) in ranges)
        {
            if (end <= start) continue;
            if (merged.Count > 0 && merged[^1].End >= start)
            {
                var previous = merged[^1];
                merged[^1] = (previous.Start, Math.Max(previous.End, end), previous.HiddenBefore);
            }
            else
            {
                long hidden = merged.Count == 0 ? 0 : TotalThrough(merged[^1]);
                merged.Add((start, end, hidden));
            }
        }
        _ranges = merged.ToArray();
        HiddenCount = _ranges.Length == 0 ? 0 : TotalThrough(_ranges[^1]);
    }

    internal long ToDisplay(long visible)
    {
        int lo = 0, hi = _ranges.Length;
        while (lo < hi)
        {
            int mid = (lo + hi) / 2;
            var range = _ranges[mid];
            if (range.Start - range.HiddenBefore <= visible) lo = mid + 1;
            else hi = mid;
        }
        return visible + (lo == 0 ? 0 : TotalThrough(_ranges[lo - 1]));
    }

    internal long ToVisible(long display, bool usePreviousIfHidden = false)
    {
        int lo = 0, hi = _ranges.Length;
        while (lo < hi)
        {
            int mid = (lo + hi) / 2;
            if (_ranges[mid].Start <= display) lo = mid + 1;
            else hi = mid;
        }
        if (lo == 0) return display;
        var range = _ranges[lo - 1];
        if (display < range.End) return usePreviousIfHidden ? range.Start - range.HiddenBefore - 1 : -1;
        return display - TotalThrough(range);
    }

    private static long TotalThrough((long Start, long End, long HiddenBefore) range) =>
        range.HiddenBefore + range.End - range.Start;
}
