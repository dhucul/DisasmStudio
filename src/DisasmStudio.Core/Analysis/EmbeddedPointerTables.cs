using DisasmStudio.Core.Formats;

namespace DisasmStudio.Core.Analysis;

/// <summary>Relocated PE32 pointers in executable sections outside discovered code.</summary>
internal sealed class EmbeddedPointerTables
{
    private readonly List<(ulong Start, ulong End)> _ranges = [];

    internal const int EntrySize = 4;
    internal bool IsEmpty => _ranges.Count == 0;

    internal static EmbeddedPointerTables Discover(IBinaryImage image, CodeBitmap code,
        HashSet<ulong>? fixups, CancellationToken token, bool includeIsolated = false)
    {
        var tables = new EmbeddedPointerTables();
        if (fixups is null || token.IsCancellationRequested) return tables;

        var slots = new List<(ulong Va, ulong SectionStart)>();
        var referenced = new HashSet<ulong>();
        foreach (ulong slot in fixups.Order())
        {
            if (token.IsCancellationRequested) break;
            if (image.SectionAt(slot) is not { IsExecutable: true, FileSize: > 0 } section ||
                slot - section.StartVa + EntrySize > (section.VirtualSize == 0
                    ? (ulong)section.FileSize : Math.Min(section.VirtualSize, (ulong)section.FileSize)) ||
                code.NextCode(slot, slot + EntrySize) != slot + EntrySize ||
                image.ReadBytesAtVa(slot, EntrySize) is not { Length: EntrySize } bytes)
                continue;
            ulong target = BitConverter.ToUInt32(bytes);
            if (!image.IsMappedVa(target)) continue;

            slots.Add((slot, section.StartVa));
            if (!includeIsolated && fixups.Contains(target) && target != slot) referenced.Add(target);
        }

        ulong start = 0, end = 0;
        bool linked = false;
        foreach (var (slot, sectionStart) in slots)
        {
            if (slot < end) continue;
            if (slot != end || start < sectionStart)
            {
                tables.AddRange(start, end, includeIsolated || linked);
                start = slot;
                linked = false;
            }
            linked |= referenced.Contains(slot);
            end = slot + EntrySize;
        }
        tables.AddRange(start, end, includeIsolated || linked);
        return tables;
    }

    private void AddRange(ulong start, ulong end, bool includeIsolated)
    {
        // Before recovery, require a group or a reference from another unclaimed pointer.
        // After recovery, any remaining unclaimed mapped pointer can be shown on its own.
        if (end - start >= (ulong)(includeIsolated ? EntrySize : 3 * EntrySize)) _ranges.Add((start, end));
    }

    internal (ulong Start, ulong End)? AtOrAfter(ulong va)
    {
        int lo = 0, hi = _ranges.Count;
        while (lo < hi)
        {
            int mid = lo + (hi - lo) / 2;
            if (_ranges[mid].End <= va) lo = mid + 1;
            else hi = mid;
        }
        return lo < _ranges.Count ? _ranges[lo] : null;
    }

    internal bool Contains(ulong va) => AtOrAfter(va) is { } table && table.Start <= va;
}
