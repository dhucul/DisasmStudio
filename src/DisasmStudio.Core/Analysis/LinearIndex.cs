namespace DisasmStudio.Core.Analysis;

public enum LinearLineKind { Code, Data, UnreachableDecode, PointerData, AlignmentPadding, HandlerEntryPadding, SwitchSelectorData, ObservedData, DispatchOperandData }

/// <summary>
/// The ordered start VA of every line in the linear view — code instructions and data runs — stored
/// as fixed-size chunks so even a many-million-line image never allocates one giant array on the LOH.
/// Each entry packs the data flag in the unused top bit; rare unreachable-decode lines use a sparse side set, so a line
/// costs ~8 bytes and classification is free. Line <c>k</c> → <see cref="VaAt"/> is O(1) and the view
/// decodes/renders only the rows on screen.
/// </summary>
public sealed class LinearIndex
{
    private const int ChunkBits = 20;            // 1,048,576 entries per chunk
    private const int ChunkSize = 1 << ChunkBits;
    private const int ChunkMask = ChunkSize - 1;
    private const ulong DataFlag = 1UL << 63;
    private const ulong AddrMask = ~DataFlag;

    public static string? PaddingComment(LinearLineKind kind) => kind switch
    {
        LinearLineKind.AlignmentPadding => "alignment padding",
        LinearLineKind.HandlerEntryPadding => "exception-handler entry padding",
        _ => null,
    };

    public const string UnreachableComment =
        "unreached decode candidate (no recovered control-flow path; may be inline data)";

    private readonly List<ulong[]> _chunks = [];
    private readonly HashSet<long> _unreachableLines = [];
    private readonly HashSet<long> _pointerLines = [];
    private readonly Dictionary<long, int> _switchSelectorLines = [];
    private readonly Dictionary<long, int> _observedDataLines = [];
    private readonly HashSet<long> _dispatchOperandLines = [];
    private readonly Dictionary<long, (int Length, LinearLineKind Kind)> _padding = [];
    private int _countInLast;

    public long Count { get; private set; }

    public void Add(ulong va, bool isData = false) =>
        Add(va, isData ? LinearLineKind.Data : LinearLineKind.Code);

    public void AddUnreachable(ulong va) => Add(va, LinearLineKind.UnreachableDecode);

    internal void AddPadding(ulong va, int length, LinearLineKind kind = LinearLineKind.AlignmentPadding)
    {
        Add(va, kind);
        _padding.Add(Count - 1, (length, kind));
    }

    public int PaddingLengthAt(long line) => _padding.GetValueOrDefault(line).Length;

    internal void AddSwitchSelectorData(ulong va, int length)
    {
        Add(va, LinearLineKind.SwitchSelectorData);
        _switchSelectorLines[Count - 1] = length;
    }

    public int SwitchSelectorLengthAt(long line) => _switchSelectorLines.GetValueOrDefault(line);

    internal void AddObservedData(ulong va, int length)
    {
        Add(va, LinearLineKind.ObservedData);
        _observedDataLines[Count - 1] = length;
    }

    public int ObservedDataLengthAt(long line) => _observedDataLines.GetValueOrDefault(line);

    public void Add(ulong va, LinearLineKind kind)
    {
        if ((va & DataFlag) != 0)
            throw new ArgumentOutOfRangeException(nameof(va), "Linear-index VAs must be below 2^63.");
        if (!Enum.IsDefined(kind)) throw new ArgumentOutOfRangeException(nameof(kind));

        if (_chunks.Count == 0 || _countInLast == ChunkSize)
        {
            _chunks.Add(new ulong[ChunkSize]);
            _countInLast = 0;
        }
        if (kind == LinearLineKind.UnreachableDecode) _unreachableLines.Add(Count);
        if (kind == LinearLineKind.PointerData) _pointerLines.Add(Count);
        if (kind == LinearLineKind.SwitchSelectorData) _switchSelectorLines.Add(Count, 1);
        if (kind == LinearLineKind.ObservedData) _observedDataLines.Add(Count, 1);
        if (kind == LinearLineKind.DispatchOperandData) _dispatchOperandLines.Add(Count);
        _chunks[^1][_countInLast++] = kind is LinearLineKind.Data or LinearLineKind.PointerData or LinearLineKind.AlignmentPadding
            or LinearLineKind.HandlerEntryPadding or LinearLineKind.SwitchSelectorData or LinearLineKind.ObservedData or LinearLineKind.DispatchOperandData
            ? va | DataFlag : va;
        Count++;
    }

    private ulong RawAt(long line) => _chunks[(int)(line >> ChunkBits)][(int)(line & ChunkMask)];

    public ulong VaAt(long line) => line < 0 || line >= Count ? 0 : RawAt(line) & AddrMask;

    /// <summary>True if line <paramref name="line"/> is a data run (rendered as db/dd/dq/string) rather than an instruction.</summary>
    public bool IsDataAt(long line) => line >= 0 && line < Count && (RawAt(line) & DataFlag) != 0;

    public bool IsPointerDataAt(long line) => _pointerLines.Contains(line);

    /// <summary>True for a presentation-only decode candidate that is not recovered CFG/code-map code.</summary>
    public bool IsUnreachableAt(long line) =>
        line >= 0 && line < Count && _unreachableLines.Contains(line);

    public bool IsReachableCodeAt(long line) =>
        line >= 0 && line < Count && !IsDataAt(line) && !IsUnreachableAt(line);

    public LinearLineKind KindAt(long line)
    {
        if (line < 0 || line >= Count) throw new ArgumentOutOfRangeException(nameof(line));
        return _padding.TryGetValue(line, out var padding) ? padding.Kind
            : IsPointerDataAt(line) ? LinearLineKind.PointerData
            : _switchSelectorLines.ContainsKey(line) ? LinearLineKind.SwitchSelectorData
            : _observedDataLines.ContainsKey(line) ? LinearLineKind.ObservedData
            : _dispatchOperandLines.Contains(line) ? LinearLineKind.DispatchOperandData
            : IsDataAt(line) ? LinearLineKind.Data
            : IsUnreachableAt(line) ? LinearLineKind.UnreachableDecode
            : LinearLineKind.Code;
    }

    /// <summary>A copy with all entries in [<paramref name="start"/>, <paramref name="end"/>) replaced by
    /// <paramref name="codeStarts"/> (instruction starts of the re-decoded region). Used for local patch
    /// repair — no re-sweep of the whole image, just a copy of the (cheap) index.</summary>
    public LinearIndex CloneWithRegion(ulong start, ulong end, IReadOnlyList<ulong> codeStarts)
    {
        var ni = new LinearIndex();
        void CopyLine(long line)
        {
            if (_padding.TryGetValue(line, out var padding)) ni.AddPadding(VaAt(line), padding.Length, padding.Kind);
            else if (_switchSelectorLines.TryGetValue(line, out int length)) ni.AddSwitchSelectorData(VaAt(line), length);
            else if (_observedDataLines.TryGetValue(line, out int observedLength)) ni.AddObservedData(VaAt(line), observedLength);
            else ni.Add(VaAt(line), KindAt(line));
        }
        long i = 0;
        for (; i < Count && VaAt(i) < start; i++)
            CopyLine(i);
        foreach (var s in codeStarts) ni.Add(s);          // re-decoded region is code
        while (i < Count && VaAt(i) < end) i++;            // drop the old region's entries
        for (; i < Count; i++)
            CopyLine(i);
        return ni;
    }

    /// <summary>Line index of <paramref name="va"/> — the nearest entry at or below it, or 0 (the first line)
    /// when <paramref name="va"/> precedes every entry. Callers needing an exact hit must compare
    /// <see cref="VaAt"/> of the result to <paramref name="va"/>.</summary>
    public long IndexOf(ulong va)
    {
        if (Count == 0) return 0;
        long lo = 0, hi = Count - 1, best = 0;
        while (lo <= hi)
        {
            long mid = (lo + hi) >> 1;
            ulong m = VaAt(mid);
            if (m == va) return mid;
            if (m < va) { best = mid; lo = mid + 1; }
            else hi = mid - 1;
        }
        return best;
    }
}
