using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using DisasmStudio.Core.Analysis;
using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Formats;
using DisasmStudio.Wpf.Services;

namespace DisasmStudio.Wpf.Controls;

/// <summary>
/// The linear disassembly listing. Like the hex view it draws directly (no ItemsControl) and only
/// decodes/formats the rows currently on screen, so it scrolls smoothly over a many-million-line
/// image. Named addresses (functions, loc_ labels) get their own header line; the line↔content map
/// is computed with binary search so an arbitrary scrollbar jump is O(log n) — nothing is
/// materialised up front. Crisp at any 4K/5K scale via DPI-correct text + pixel-snapped separators.
/// </summary>
public sealed class LinearDisassemblyView : Grid
{
    private readonly Surface _surface;
    private readonly ScrollBar _scroll;

    private AnalysisResult? _result;
    private INeutralDisassembler? _dis;
    private ulong? _ipVa;  // debuggee's current instruction, or null when not debugging

    // Label lines (function starts + named locs), as parallel sorted arrays.
    private long[] _labelInstrLines = [];
    private ulong[] _labelVa = [];

    // Section folds and byte ranges share a display projection. Byte ranges start collapsed.
    private (ulong Va, long StartLine, long EndLine, string Name)[] _regions = [];
    private ListingDataRange[] _dataRanges = [];
    private readonly Dictionary<ulong, ListingRangeEvidence> _rangeEvidence = [];
    private LinearIndex? _foldIndex;
    private HashSet<ulong> _collapsed = [];
    private HashSet<ulong> _expandedData = [];
    // Remembered fold state per image, so swapping the shown result — e.g. the debugger following the IP into
    // another module and back — restores the folds of the image you return to instead of dropping them. LRU-bounded
    // (MaxRememberedFoldImages) so opening many files, or stepping through many modules, can't retain images forever.
    private readonly Dictionary<IBinaryImage, (HashSet<ulong> Sections, HashSet<ulong> Data)> _foldsByImage = [];
    private readonly List<IBinaryImage> _collapseLru = [];   // least-recently-used first
    private const int MaxRememberedFoldImages = 8;
    private ListingRowVisibility _visibility = new([]);

    private long _topDisplay;       // first visible display line
    private long _caretInstr = -1;  // caret instruction index, or -1
    private long _selAnchor = -1;   // selection anchor; range = [min,max] of anchor & caret
    private bool _dragging;
    private bool _draggingDivider;
    private double _disasmGapChars = 28;   // bytes→disasm gap in chars; draggable via the column divider

    private readonly Typeface _typeface =
        new(AppFonts.Code, FontStyles.Normal, FontWeights.Normal, FontStretches.Normal);
    private const double FontSize = 13.0;
    private double _rowHeight = 16;
    private double _charWidth = 8;
    private int _addrDigits = 8;

    // Untoggled jump arrows are drawn faint so a toggled (green/red) one clearly stands out.
    private static readonly Brush DimEdgeJump = FrozenDim(SyntaxTheme.EdgeJump, 0.4);
    private static Brush FrozenDim(Brush b, double opacity) { var c = b.Clone(); c.Opacity = opacity; c.Freeze(); return c; }
    private static readonly Pen SeparatorPen = FrozenPen(SyntaxTheme.Separator, 1);
    private static readonly Pen DataRangePen = FrozenPen(SyntaxTheme.BlockBorder, 1);
    private static readonly Pen DimJumpPen = FrozenPen(DimEdgeJump, 0.6);
    private static readonly Pen TakenCorePen = FrozenPen(SyntaxTheme.EdgeTaken, 2.3);
    private static readonly Pen NotTakenCorePen = FrozenPen(Palette.RedBrush, 2.3);
    private static readonly Pen TakenGlowPen = FrozenPen(FrozenDim(SyntaxTheme.EdgeTaken, 0.3), 5, rounded: true);
    private static readonly Pen NotTakenGlowPen = FrozenPen(FrozenDim(Palette.RedBrush, 0.3), 5, rounded: true);
    private static Pen FrozenPen(Brush brush, double width, bool rounded = false)
    {
        var pen = new Pen(brush, width);
        if (rounded) pen.StartLineCap = pen.EndLineCap = PenLineCap.Round;
        if (rounded) pen.LineJoin = PenLineJoin.Round;
        pen.Freeze();
        return pen;
    }

    private AnalysisResult? _arrowCacheResult;
    private long _arrowCacheTop;
    private int _arrowCacheRows;
    private long _arrowCacheHidden = -1;
    private List<(int SrcOff, int TgtOff, Brush Brush, bool Marked)>? _arrowCache;

    public event Action<ulong>? NavigateRequested;
    public event Action? GoToRequested;
    public event Action<ulong>? SelectionChanged;
    public event Action<ulong>? ShowXrefsRequested;
    public event Action<ulong>? OpenInGraphRequested;
    public event Action<ulong>? OpenFunctionAssemblyRequested;
    public event Action<ulong>? OpenInDecompilerRequested;
    public event Action<ulong>? SaveAsmRequested;
    public event Action<ulong>? PatchRequested;
    public event Action<ulong>? BreakpointToggleRequested;
    /// <summary>Set a hardware breakpoint / watchpoint at the address (right-click → Hardware breakpoint…).</summary>
    public event Action<ulong>? HardwareBreakpointRequested;
    /// <summary>Edit the condition / hit-count / enabled state of the breakpoint at the address.</summary>
    public event Action<ulong>? EditBreakpointRequested;
    public event Action<ulong>? RunToCursorRequested;
    public event Action? RunToReturnRequested;
    public event Action<ulong>? CaptureFunctionRequested;
    /// <summary>Rename the symbol at the address (right-click → Rename, or the N key).</summary>
    public event Action<ulong>? RenameRequested;
    /// <summary>Set/clear an inline comment at the address (right-click → Set comment, or ';').</summary>
    public event Action<ulong>? CommentRequested;
    /// <summary>Toggle a bookmark at the address (right-click → Toggle bookmark).</summary>
    public event Action<ulong>? BookmarkToggleRequested;
    /// <summary>Toggle the conditional jump at the address so it goes the other way — flips the deciding CPU flags
    /// while stopped on it in the debugger, or a static what-if otherwise; the line recolours green ("taken") /
    /// red ("not taken") (right-click → Toggle jump, or Space).</summary>
    public event Action<ulong>? ToggleJumpRequested;
    /// <summary>Register the caret address as a function start so it can be decompiled (right-click → Create
    /// function here, or the C key).</summary>
    public event Action<ulong>? CreateFunctionRequested;
    /// <summary>Root the static call graph at the function containing the address (right-click → Show in call graph).</summary>
    public event Action<ulong>? ShowInCallGraphRequested;
    /// <summary>Emulate the function containing the address to resolve constants / decrypt data (right-click → Emulate).</summary>
    public event Action<ulong>? EmulateFunctionRequested;
    /// <summary>A transient one-line status message (e.g. why "Follow target" did nothing).</summary>
    public event Action<string>? StatusRequested;

    /// <summary>Set the debuggee's current instruction (highlighted + centred); null clears it. Does not take
    /// keyboard focus — this fires on every debugger stop/step, and stealing focus here would yank it away
    /// from whatever pane the user is typing in (e.g. the memory dump's address box).</summary>
    public void SetCurrentIp(ulong? va)
    {
        _ipVa = va;
        if (va is { } current) GoToVa(current, focus: false);
        else _surface.InvalidateVisual();
    }
    /// <summary>Predicate the gutter uses to mark addresses that have a breakpoint.</summary>
    public Func<ulong, bool>? IsBreakpointAt { get; set; }
    /// <summary>Predicate the gutter uses to colour a hardware breakpoint's dot differently from a software one.</summary>
    public Func<ulong, bool>? IsHardwareBreakpointAt { get; set; }
    /// <summary>Predicate the renderer uses to tint instructions that have executed (coverage overlay).</summary>
    public Func<ulong, bool>? IsInstrHit { get; set; }
    /// <summary>Predicate for whether an address is bookmarked (drives the context-menu label + gutter mark).</summary>
    public Func<ulong, bool>? IsBookmarkAt { get; set; }
    /// <summary>Predicate for whether an address already starts a function (greys out "Create function here").</summary>
    public Func<ulong, bool>? IsFunctionStart { get; set; }
    /// <summary>Per-jump colour mark: true = green ("taken"), false = red ("not taken"), null = untoggled (blue).
    /// Drives the branch-line colour; flipped by the "Toggle jump" action.</summary>
    public Func<ulong, bool?>? JumpMark { get; set; }

    public LinearDisassemblyView()
    {
        ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        _surface = new Surface(this);
        SetColumn(_surface, 0);
        Children.Add(_surface);

        _scroll = new ScrollBar { Orientation = Orientation.Vertical, SmallChange = 1 };
        _scroll.Scroll += OnScroll;
        SetColumn(_scroll, 1);
        Children.Add(_scroll);

        BuildContextMenu();
        MeasureFont();
    }

    /// <summary>Repaint (e.g. a data byte changed underneath, no index change).</summary>
    public void Refresh() { InvalidateArrowCache(); _surface.InvalidateVisual(); }

    private void InvalidateArrowCache() => _arrowCache = null;

    /// <summary>Rebuild labels and repaint after the result's index was spliced (local patch repair),
    /// keeping the current scroll/caret rather than resetting like <see cref="SetResult"/>.</summary>
    public void RefreshAfterPatch()
    {
        if (_result is null) return;
        InvalidateArrowCache();
        _rangeEvidence.Clear();
        BuildLabelLines(_result);
        BuildRegions(_result);
        long count = _result.Linear.Count;
        _caretInstr = count == 0 ? -1 : Math.Clamp(_caretInstr, 0, count - 1);
        _selAnchor = count == 0 ? -1 : Math.Clamp(_selAnchor, 0, count - 1);
        _topDisplay = Math.Clamp(_topDisplay, 0, Math.Max(0, VisibleCount - VisibleRows));
        ConfigureScroll();
        _surface.InvalidateVisual();
    }

    public void SetResult(AnalysisResult? result) => SetResult(result, null);

    /// <summary>Show <paramref name="result"/>, decoding through <paramref name="decoder"/> (the live
    /// process-memory decoder while debugging) or the static file decoder when null.</summary>
    public void SetResult(AnalysisResult? result, IInstructionDecoder? decoder)
    {
        InvalidateArrowCache();
        _rangeEvidence.Clear();
        // Collapse state is per-image: on a same-image re-analysis (loading/unloading a section) keep the active
        // folds; when the image changes (a new file, or the debugger following the IP into another module) stash the
        // folds of the image we're leaving and restore whatever we last had for the one we're switching to — so a
        // round-trip back to the main image doesn't lose its folds. A never-seen image starts with none.
        if (!ReferenceEquals(result?.Image, _result?.Image))
        {
            // Recall the image we're switching to first (marks it most-recently-used) so stashing the one we're
            // leaving can't evict the very folds we're about to restore, then save the outgoing set.
            var restored = result?.Image is { } entering ? RecallCollapse(entering) : (Sections: [], Data: []);
            if (_result?.Image is { } leaving) RememberCollapse(leaving);
            (_collapsed, _expandedData) = restored;
            _foldIndex = null;
        }
        _dis?.Dispose();
        _dis = null;
        _result = result;
        _caretInstr = -1;
        _selAnchor = -1;
        _topDisplay = 0;
        if (result is null)
        {
            _labelInstrLines = [];
            _labelVa = [];
            _regions = [];
            _dataRanges = [];
            _visibility = new([]);
        }
        else
        {
            _dis = NeutralDisasm.For(result.Image, result.Names, decoder);
            _addrDigits = Math.Max(8, result.Image.MaxVa.ToString("X").Length);
            BuildLabelLines(result);
            BuildRegions(result);
        }
        ConfigureScroll();
        _surface.InvalidateVisual();
    }

    /// <summary>Stash the fold state of the image we're switching away from and mark it most-recently-used, evicting
    /// the least-recently-used image once the remembered set exceeds its cap. Storing the live set reference is safe:
    /// the image isn't shown again until <see cref="RecallCollapse"/> hands the same set back as the active one.</summary>
    private void RememberCollapse(IBinaryImage image)
    {
        _foldsByImage[image] = (_collapsed, _expandedData);
        _collapseLru.Remove(image);
        _collapseLru.Add(image);
        while (_collapseLru.Count > MaxRememberedFoldImages)
        {
            _foldsByImage.Remove(_collapseLru[0]);
            _collapseLru.RemoveAt(0);
        }
    }

    /// <summary>The remembered fold state for <paramref name="image"/> (marking it most-recently-used), or a fresh
    /// empty set for an image we haven't shown before.</summary>
    private (HashSet<ulong> Sections, HashSet<ulong> Data) RecallCollapse(IBinaryImage image)
    {
        if (!_foldsByImage.TryGetValue(image, out var folds)) return ([], []);
        _collapseLru.Remove(image);
        _collapseLru.Add(image);
        return folds;
    }

    /// <summary>Centre the view on a VA and select that instruction.</summary>
    public void GoToVa(ulong va, bool focus = true)
    {
        if (_result is null || _result.Linear.Count == 0) return;
        long line = _result.Linear.IndexOf(va);
        _caretInstr = line;
        _selAnchor = line;
        RevealLine(line);
        long disp = DisplayIndexOfInstr(line);
        long vis = ToVisible(disp);
        if (vis < 0) vis = 0;   // defensive: target still hidden → top
        long firstThird = Math.Max(0, VisibleRows / 3);
        _topDisplay = Math.Clamp(vis - firstThird, 0, Math.Max(0, VisibleCount - VisibleRows));
        SyncScrollValue();
        if (focus) _surface.Focus();
        _surface.InvalidateVisual();
        SelectionChanged?.Invoke(va);
    }

    // ---- label-line index ----
    private void BuildLabelLines(AnalysisResult result)
    {
        var lines = new List<long>();
        var vas = new List<ulong>();
        // A label is any named address that lands exactly on a line in the listing — code symbols
        // (sub_/loc_/imports) and the data landmarks for a folded-in section or the PE header (HEADER, .rdata…).
        var seen = new HashSet<long>();
        foreach (var (va, _) in result.Names)
        {
            long line = result.Linear.IndexOf(va);
            if (result.Linear.VaAt(line) != va) continue; // not a line boundary in the listing
            if (!seen.Add(line)) continue;
            lines.Add(line);
            vas.Add(va);
        }
        // Sort both by line.
        var order = Enumerable.Range(0, lines.Count).OrderBy(i => lines[i]).ToArray();
        _labelInstrLines = order.Select(i => lines[i]).ToArray();
        _labelVa = order.Select(i => vas[i]).ToArray();
    }

    // ---- collapsible section regions ----
    private void BuildRegions(AnalysisResult result)
    {
        if (ReferenceEquals(_foldIndex, result.Linear)) { RebuildHidden(); return; }
        var regions = new List<(ulong, long, long, string)>();
        var data = new List<ListingDataRange>();
        var sections = new List<(ulong Start, ulong End, string Name, bool Executable)>();
        long n = result.Linear.Count;

        if (result.Image.HeaderRegion is { FileSize: > 0 } h)
            sections.Add((h.StartVa, h.StartVa + (ulong)h.FileSize, "HEADER", false));
        foreach (var s in result.Image.Sections)
            if (s.FileSize > 0)
                sections.Add((s.StartVa, s.StartVa + (s.VirtualSize > 0 ? Math.Min(s.VirtualSize, (ulong)s.FileSize) : (ulong)s.FileSize),
                    s.Name, s.IsExecutable));

        sections.Sort(static (a, b) => a.Start.CompareTo(b.Start));
        for (int i = 0; i < sections.Count && n > 0; i++)
        {
            var (startVa, endVa, name, executable) = sections[i];
            if (i + 1 < sections.Count) endVa = Math.Min(endVa, sections[i + 1].Start);
            long sl = result.Linear.IndexOf(startVa);
            if (result.Linear.VaAt(sl) != startVa || endVa <= startVa) continue;
            long el = result.Linear.IndexOf(endVa);
            if (result.Linear.VaAt(el) < endVa) el++;
            if (el > sl + 1) regions.Add((startVa, sl, el, name));
            ListingDataRange.AddRanges(data, result.Linear, sl, el, endVa, executable);
        }

        _regions = regions.ToArray();
        _dataRanges = data.ToArray();
        _foldIndex = result.Linear;
        _collapsed.RemoveWhere(va => !Array.Exists(_regions, r => r.Va == va));
        RebuildHidden();
    }

    /// <summary>Recompute the hidden display-row ranges for the currently-collapsed regions. A collapsed region
    /// keeps its first row (rendered as the summary) and hides the rest: (header+1 .. region end).</summary>
    private void RebuildHidden()
    {
        InvalidateArrowCache();
        var ranges = new List<(long Start, long End)>();
        foreach (var (va, sl, el, _) in _regions)
            if (_collapsed.Contains(va)) HideContents(sl, el);
        foreach (var data in _dataRanges)
            if (!_expandedData.Contains(data.StartVa)) HideContents(data.StartLine, data.EndLine);
        _visibility = new(ranges);

        void HideContents(long first, long end)
        {
            if (end > first + 1)
                ranges.Add((DisplayIndexOfInstr(first) + 1, end + LabelsUpTo(end - 1)));
        }
    }

    private long HiddenTotal => _visibility.HiddenCount;

    /// <summary>Visible display rows (total display rows minus the rows hidden inside collapsed regions).</summary>
    private long VisibleCount => Math.Max(0, DisplayCount - HiddenTotal);

    /// <summary>Map a visible row index to the underlying display-row index (skips collapsed ranges).</summary>
    private long ToDisplay(long visible) => _visibility.ToDisplay(visible);

    /// <summary>Map a display-row index to its visible index, or -1 if that row is hidden in a collapsed region.</summary>
    private long ToVisible(long display) => _visibility.ToVisible(display);

    /// <summary>The collapsible region whose header (first) line is exactly <paramref name="instrLine"/>, or null.</summary>
    private int RegionStartAt(long instrLine)
    {
        for (int i = 0; i < _regions.Length; i++) if (_regions[i].StartLine == instrLine) return i;
        return -1;
    }

    /// <summary>Index of the region whose content range [Start, End) contains <paramref name="instrLine"/>, or -1.</summary>
    private int RegionContaining(long instrLine)
    {
        for (int i = 0; i < _regions.Length; i++)
            if (instrLine >= _regions[i].StartLine && instrLine < _regions[i].EndLine) return i;
        return -1;
    }

    private ListingDataRange? DataRangeAt(long line)
    {
        int lo = 0, hi = _dataRanges.Length;
        while (lo < hi)
        {
            int mid = (lo + hi) / 2;
            var range = _dataRanges[mid];
            if (line < range.StartLine) hi = mid;
            else if (line >= range.EndLine) lo = mid + 1;
            else return range;
        }
        return null;
    }

    private ListingRangeEvidence RangeEvidence(ListingDataRange range)
    {
        if (!_rangeEvidence.TryGetValue(range.StartVa, out var evidence))
        {
            evidence = ListingRangeEvidence.Read(_result!, _dis!, range);
            _rangeEvidence.Add(range.StartVa, evidence);
        }
        return evidence;
    }

    private void RevealLine(long line)
    {
        int section = RegionContaining(line);
        bool changed = section >= 0 && _collapsed.Remove(_regions[section].Va);
        if (DataRangeAt(line) is { } data) changed |= _expandedData.Add(data.StartVa);
        if (!changed) return;
        RebuildHidden();
        ConfigureScroll();
    }

    private void ToggleCollapse(ulong va, bool data = false)
    {
        // Anchor the content currently at the top so the viewport doesn't jump when a region above it
        // collapses/expands (the visible-row index would otherwise point at different content).
        long topLine = _result is not null ? ContentAt(ToDisplay(_topDisplay)).InstrLine : 0;

        var folds = data ? _expandedData : _collapsed;
        if (!folds.Add(va)) folds.Remove(va);
        RebuildHidden();

        long anchorVis = _visibility.ToVisible(DisplayIndexOfInstr(topLine), usePreviousIfHidden: true);
        if (_caretInstr >= 0 && ToVisible(DisplayIndexOfInstr(_caretInstr)) < 0)
        {
            long caretVis = _visibility.ToVisible(DisplayIndexOfInstr(_caretInstr), usePreviousIfHidden: true);
            _caretInstr = ContentAt(ToDisplay(Math.Max(0, caretVis))).InstrLine;
            _selAnchor = _caretInstr;
            SelectionChanged?.Invoke(_result!.Linear.VaAt(_caretInstr));
        }
        _topDisplay = Math.Clamp(Math.Max(0, anchorVis), 0, Math.Max(0, VisibleCount - VisibleRows));
        ConfigureScroll();
        _surface.InvalidateVisual();
    }

    private long DisplayCount => _result is null ? 0 : _result.Linear.Count + _labelInstrLines.Length;

    /// <summary>Count of label lines whose instruction line is &lt;= j.</summary>
    private long LabelsUpTo(long j)
    {
        long lo = 0, hi = _labelInstrLines.Length;
        while (lo < hi) { long mid = (lo + hi) >> 1; if (_labelInstrLines[mid] <= j) lo = mid + 1; else hi = mid; }
        return lo;
    }

    private long DisplayIndexOfInstr(long j) => j + LabelsUpTo(j);

    /// <summary>Resolve a display line to either a label header or an instruction.</summary>
    private (bool IsLabel, long InstrLine) ContentAt(long display)
    {
        if (_result is null || _result.Linear.Count == 0) return (false, 0);
        long n = _result.Linear.Count;
        // Smallest instruction index j with DisplayIndexOfInstr(j) >= display.
        long lo = 0, hi = n - 1, found = n - 1;
        while (lo <= hi)
        {
            long mid = (lo + hi) >> 1;
            if (DisplayIndexOfInstr(mid) >= display) { found = mid; hi = mid - 1; }
            else lo = mid + 1;
        }
        long di = DisplayIndexOfInstr(found);
        if (di == display) return (false, found);
        return (true, found); // the label line that sits just before instruction `found`
    }

    private int VisibleRows => Math.Max(1, (int)(_surface.ActualHeight / _rowHeight));

    private void MeasureFont()
    {
        double dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;
        var ft = new FormattedText("0", CultureInfo.InvariantCulture, FlowDirection.LeftToRight,
            _typeface, FontSize, Brushes.White, dpi);
        _charWidth = ft.WidthIncludingTrailingWhitespace;
        _rowHeight = Math.Ceiling(ft.Height) + 4;
    }

    private void ConfigureScroll()
    {
        if (_result is null) { _scroll.Maximum = 0; return; }
        _scroll.Minimum = 0;
        _scroll.Maximum = Math.Max(0, VisibleCount - VisibleRows);
        _scroll.LargeChange = VisibleRows;
        _scroll.ViewportSize = VisibleRows;
        SyncScrollValue();
    }

    private void SyncScrollValue() => _scroll.Value = _topDisplay;

    private void OnScroll(object sender, ScrollEventArgs e)
    {
        _topDisplay = (long)Math.Max(0, e.NewValue);
        _surface.InvalidateVisual();
    }

    private void ScrollByLines(long delta)
    {
        _topDisplay = Math.Clamp(_topDisplay + delta, 0, Math.Max(0, VisibleCount - VisibleRows));
        SyncScrollValue();
        _surface.InvalidateVisual();
    }

    // ---- geometry ----
    private double GutterW => 3.5 * _charWidth;
    private double AddrX => GutterW + 4;
    private double BytesX => AddrX + (_addrDigits + 2) * _charWidth;
    private double DisasmX => BytesX + _disasmGapChars * _charWidth;

    private bool NearDivider(double x) => Math.Abs(x - DisasmX) <= 5;
    private double DataMarkerX => 1.65 * _charWidth;

    /// <summary>How many opcode bytes fit in the bytes column at the current divider width.</summary>
    private int BytesColMax() => Math.Max(1, (int)((DisasmX - BytesX - _charWidth) / (3 * _charWidth)));

    private void SetDisasmGap(double mouseX)
    {
        _disasmGapChars = Math.Clamp((mouseX - BytesX) / _charWidth, 26, 160);
        _surface.InvalidateVisual();
    }

    private void MoveCaret(long newInstr, bool extend = false)
    {
        if (_result is null || _result.Linear.Count == 0) return;   // empty index: Clamp(_,0,-1) would throw
        _caretInstr = Math.Clamp(newInstr, 0, _result.Linear.Count - 1);
        if (!extend || _selAnchor < 0) _selAnchor = _caretInstr;   // collapse selection unless extending
        EnsureCaretVisible();
        _surface.InvalidateVisual();
        SelectionChanged?.Invoke(_result.Linear.VaAt(_caretInstr));
    }

    private void MoveCaretByVisibleRows(long delta, bool extend)
    {
        if (VisibleCount == 0) return;
        long from = _caretInstr < 0 ? -1 : _visibility.ToVisible(DisplayIndexOfInstr(_caretInstr), usePreviousIfHidden: true);
        long next = delta switch
        {
            long.MinValue => 0,
            long.MaxValue => VisibleCount - 1,
            _ => Math.Clamp(from + delta, 0, VisibleCount - 1),
        };
        long line = ContentAt(ToDisplay(next)).InstrLine;
        if (delta < 0 && line == _caretInstr && next > 0)
            line = ContentAt(ToDisplay(next - 1)).InstrLine;
        MoveCaret(line, extend);
    }

    /// <summary>Selected instruction-line range [Lo, Hi], or (-1,-1) when nothing is selected.</summary>
    private (long Lo, long Hi) SelRange()
    {
        if (_caretInstr < 0) return (-1, -1);
        long a = _selAnchor < 0 ? _caretInstr : _selAnchor;
        return (Math.Min(a, _caretInstr), Math.Max(a, _caretInstr));
    }

    private void EnsureCaretVisible()
    {
        long caretVis = ToVisible(DisplayIndexOfInstr(_caretInstr));
        if (caretVis < 0)
        {
            RevealLine(_caretInstr);
            caretVis = ToVisible(DisplayIndexOfInstr(_caretInstr));
            if (caretVis < 0) return;
        }
        if (caretVis < _topDisplay) _topDisplay = caretVis;
        else if (caretVis >= _topDisplay + VisibleRows) _topDisplay = caretVis - VisibleRows + 1;
        _topDisplay = Math.Clamp(_topDisplay, 0, Math.Max(0, VisibleCount - VisibleRows));
        SyncScrollValue();
    }

    private void FollowCaret()
    {
        if (_result is null || _dis is null || _caretInstr < 0) return;
        if (_result.Linear.IsUnreachableAt(_caretInstr))
        {
            StatusRequested?.Invoke("Follow: this is an unreached decode candidate, not recovered control flow.");
            return;
        }
        if (_result.Linear.IsDataAt(_caretInstr)) { StatusRequested?.Invoke("Follow: data line — nothing to follow."); return; }
        ulong va = _result.Linear.VaAt(_caretInstr);
        if (!_dis.TryDecode(va, out var instr)) { StatusRequested?.Invoke("Follow: this line can't be decoded."); return; }
        if (instr.DirectTarget is ulong t)
        {
            if (_result.Image.IsMappedVa(t)) { NavigateRequested?.Invoke(t); StatusRequested?.Invoke($"Followed → {NameOrAddr(t)}"); }
            else StatusRequested?.Invoke($"Follow: target {t:X} is outside the loaded image.");
            return;
        }
        StatusRequested?.Invoke(instr.Flow is FlowKind.IndirectJump or FlowKind.IndirectCall
            ? "Follow: indirect target — can't be resolved statically (run the debugger to follow it live)."
            : "Follow: no branch or call on this line.");
    }

    /// <summary>The direct branch/call target under the caret, or null when this line has nothing to follow
    /// (data, an indirect/non-branch instruction, or a target outside the image).</summary>
    private ulong? CaretFollowTarget()
    {
        if (_result is null || _dis is null || _caretInstr < 0
            || !_result.Linear.IsReachableCodeAt(_caretInstr)) return null;
        ulong va = _result.Linear.VaAt(_caretInstr);
        if (!_dis.TryDecode(va, out var instr)) return null;
        return instr.DirectTarget is ulong t && _result.Image.IsMappedVa(t) ? t : null;
    }

    private string NameOrAddr(ulong va) => _result?.NameFor(va) is { Length: > 0 } n ? n : va.ToString("X" + _addrDigits);

    /// <summary>VA of the instruction under the caret (the highlighted line), or 0 when nothing is selected.
    /// The host reads this to sync the other views (graph/decompiler) to whatever the user has highlighted.</summary>
    public ulong CaretVa => _result is not null && _caretInstr >= 0 ? _result.Linear.VaAt(_caretInstr) : 0;
    public bool HasCaretAddress => _result is not null && _caretInstr >= 0 && _caretInstr < _result.Linear.Count;

    /// <summary>True when the instruction at <paramref name="va"/> is a conditional jump — the only kind whose
    /// line the "Toggle jump" colour mark applies to.</summary>
    private bool IsCondJumpAt(ulong va)
    {
        if (_result is null || _dis is null) return false;
        long line = _result.Linear.IndexOf(va);
        return _result.Linear.VaAt(line) == va
            && _result.Linear.IsReachableCodeAt(line)
            && _dis.TryDecode(va, out var i)
            && i.Flow == FlowKind.CondJump;
    }

    // ---- hit testing ----
    private bool OnClick(Point p, bool extend = false)
    {
        if (_result is null || VisibleCount == 0) return false;
        long display = ToDisplay(Math.Clamp(_topDisplay + (long)(p.Y / _rowHeight), 0, Math.Max(0, VisibleCount - 1)));
        var (isLabel, instrLine) = ContentAt(display);

        if (!extend && !isLabel && p.X <= GutterW)
        {
            int ri = RegionStartAt(instrLine);
            if (ri >= 0 && (p.X < DataMarkerX || _collapsed.Contains(_regions[ri].Va)))
            {
                ToggleCollapse(_regions[ri].Va);
                return true;
            }
            if (DataRangeAt(instrLine) is { } data && data.StartLine == instrLine)
            {
                ToggleCollapse(data.StartVa, data: true);
                return true;
            }
            if (ri >= 0) { ToggleCollapse(_regions[ri].Va); return true; }
        }

        _caretInstr = instrLine;
        if (!extend || _selAnchor < 0) _selAnchor = instrLine;   // shift-click extends; plain click collapses
        _surface.InvalidateVisual();
        SelectionChanged?.Invoke(_result.Linear.VaAt(instrLine));
        return false;
    }

    private bool ExpandFoldAtCaret()
    {
        int section = RegionStartAt(_caretInstr);
        if (section >= 0 && _collapsed.Contains(_regions[section].Va))
        {
            ToggleCollapse(_regions[section].Va);
            return true;
        }
        if (DataRangeAt(_caretInstr) is not { } data || _expandedData.Contains(data.StartVa)) return false;
        ToggleCollapse(data.StartVa, data: true);
        return true;
    }

    /// <summary>True if <paramref name="p"/> falls in the left gutter margin on a decoded instruction line — the breakpoint
    /// strip, where a click toggles a breakpoint (Visual Studio–style). Outputs that instruction line. Section
    /// headers (collapse markers), label rows and data lines are not breakpoint rows, so folding/selection on
    /// them is unaffected.</summary>
    private bool InBreakpointGutter(Point p, out long instrLine)
    {
        instrLine = -1;
        if (_result is null || _dis is null || p.X > GutterW) return false;
        long display = ToDisplay(Math.Clamp(_topDisplay + (long)(p.Y / _rowHeight), 0, Math.Max(0, VisibleCount - 1)));
        var (isLabel, line) = ContentAt(display);
        if (isLabel || RegionStartAt(line) >= 0 || !_result.Linear.IsReachableCodeAt(line)) return false;
        instrLine = line;
        return true;
    }

    private void ToggleBreakpointAtLine(long instrLine)
    {
        if (_result is null) return;
        _caretInstr = instrLine;
        if (_selAnchor < 0) _selAnchor = instrLine;
        _surface.InvalidateVisual();
        ulong va = _result.Linear.VaAt(instrLine);
        BreakpointToggleRequested?.Invoke(va);
        SelectionChanged?.Invoke(va);
    }

    /// <summary>Extend the selection to the line under the cursor (drag), auto-scrolling at the edges.</summary>
    private void DragTo(Point p)
    {
        if (_result is null) return;
        if (p.Y < 0) ScrollByLines(-1);
        else if (p.Y >= _surface.ActualHeight) ScrollByLines(1);
        double cy = Math.Clamp(p.Y, 0, Math.Max(0, _surface.ActualHeight - 1));
        OnClick(new Point(p.X, cy), extend: true);
    }

    private void SelectAll()
    {
        if (_result is null || _result.Linear.Count == 0) return;
        _selAnchor = 0;
        _caretInstr = _result.Linear.Count - 1;
        _surface.InvalidateVisual();
    }

    /// <summary>Copy the selected lines (address + disassembly / data + comment) to the clipboard, as text.</summary>
    private void CopySelection()
    {
        if (_result is null || _dis is null) return;
        var (lo, hi) = SelRange();
        if (lo < 0) return;
        long cap = Math.Min(hi, lo + 200_000);   // bound a runaway select-all copy
        var sb = new System.Text.StringBuilder();
        for (long line = lo; line <= cap; line++) sb.AppendLine(LineToText(line));
        try { Clipboard.SetText(sb.ToString()); } catch { /* clipboard busy */ }
    }

    private string LineToText(long line)
    {
        ulong va = _result!.Linear.VaAt(line);
        string addr = va.ToString("X" + _addrDigits);
        if (_result.Linear.IsDataAt(line))
        {
            var (bytes, kind) = ReadDataLine(line, va);
            var (d, v, _) = ClassifyData(bytes, kind);
            string dataText = $"{addr}  {Hex(bytes)}  {d}{v}";
            if (DataComment(va, kind) is string dataComment) dataText += "   ; " + dataComment;
            return dataText;
        }
        if (!_dis!.TryDecode(va, out var instr)) return $"{addr}  ??";
        string text = string.Concat(_dis.Format(va).Select(t => t.Text));
        string? comment = _result.Linear.IsUnreachableAt(line) ? LinearIndex.UnreachableComment : null;
        if (_result.Comments.TryGetValue(va, out var c))
            comment = comment is null ? c : comment + "; " + c;
        if (comment is not null) text += "   ; " + comment;
        return $"{addr}  {Hex(_result.Image.ReadBytesAtVa(va, instr.Length))}  {text}";
    }

    private static string Hex(byte[] b) => string.Join(" ", b.Select(x => x.ToString("x2")));

    // ---- rendering ----
    private void Render(DrawingContext dc, double width, double height)
    {
        dc.DrawRectangle(SyntaxTheme.Background, null, new Rect(0, 0, width, height));
        dc.DrawRectangle(SyntaxTheme.GutterBg, null, new Rect(0, 0, GutterW, height));
        if (_result is null || _dis is null) return;

        double dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;
        int rows = (int)(height / _rowHeight) + 1;
        var (selLo, selHi) = SelRange();

        for (int r = 0; r < rows; r++)
        {
            long visible = _topDisplay + r;
            if (visible >= VisibleCount) break;
            long display = ToDisplay(visible);
            double y = r * _rowHeight;
            var (isLabel, instrLine) = ContentAt(display);
            ulong va = _result.Linear.VaAt(instrLine);

            if (isLabel)
            {
                DrawLabel(dc, va, y, width, dpi);
                continue;
            }

            // The left marker folds the section. The right marker folds its byte range.
            int ri = RegionStartAt(instrLine);
            if (ri >= 0)
            {
                bool collapsed = _collapsed.Contains(_regions[ri].Va);
                Draw(dc, collapsed ? "+" : "−", 2, y, SyntaxTheme.Comment, dpi);
                if (collapsed)
                {
                    long hiddenLines = _regions[ri].EndLine - _regions[ri].StartLine - 1;
                    Draw(dc, $"{va.ToString("X" + _addrDigits)}  ", AddrX, y, SyntaxTheme.Address, dpi);
                    Draw(dc, $"{_regions[ri].Name}  —  {hiddenLines:N0} lines collapsed", BytesX, y, SyntaxTheme.Comment, dpi);
                    continue;
                }
            }

            if (!_result.Linear.IsReachableCodeAt(instrLine) && DataRangeAt(instrLine) is { } data)
            {
                bool collapsed = !_expandedData.Contains(data.StartVa);
                bool first = instrLine == data.StartLine;
                bool last = collapsed || instrLine == data.EndLine - 1;
                DrawDataRangeFrame(dc, y, width, first, last,
                    collapsed && instrLine >= selLo && instrLine <= selHi);
                if (first) Draw(dc, collapsed ? "+" : "−", DataMarkerX, y, SyntaxTheme.Symbol, dpi);
                if (collapsed)
                {
                    Draw(dc, data.StartVa.ToString("X" + _addrDigits), AddrX, y, SyntaxTheme.Address, dpi);
                    string end = (data.EndVa - 1).ToString("X" + _addrDigits);
                    double x = Draw(dc, $"{data.Label}  ·  {data.EndVa - data.StartVa:N0} bytes  ·  end {end}",
                        BytesX, y, SyntaxTheme.Text, dpi);
                    var evidence = RangeEvidence(data);
                    if (evidence.References.Count > 0)
                    {
                        var reference = evidence.References[0];
                        string label = reference.Label switch
                        {
                            "Relocated pointer" => "Pointer",
                            "Resolved jump-table reference" => "Switch xref",
                            _ => reference.Label,
                        };
                        x = Draw(dc, $"  ·  {label} {reference.Address.ToString("X" + _addrDigits)}", x, y, SyntaxTheme.Symbol, dpi);
                    }
                    if (evidence.Previous is { } previous)
                        Draw(dc, $"  ·  {previous.Label} {previous.Address.ToString("X" + _addrDigits)}", x, y, SyntaxTheme.Comment, dpi);
                    continue;
                }
            }

            // Coverage tint first, so the current-IP amber and the selection paint on top of it.
            if (IsInstrHit?.Invoke(va) == true)
                dc.DrawRectangle(SyntaxTheme.CoveredInstr, null, new Rect(GutterW, y, width - GutterW, _rowHeight));
            if (_ipVa is { } ip && va == ip)
                dc.DrawRectangle(SyntaxTheme.CurrentIp, null, new Rect(GutterW, y, width - GutterW, _rowHeight));
            if (IsBreakpointAt?.Invoke(va) == true)
            {
                var dot = IsHardwareBreakpointAt?.Invoke(va) == true ? SyntaxTheme.HwBreakpointDot : SyntaxTheme.BreakpointDot;
                dc.DrawEllipse(dot, null, new Point(GutterW - _charWidth, y + _rowHeight / 2), 4, 4);
            }

            if (selLo >= 0 && instrLine >= selLo && instrLine <= selHi)
                dc.DrawRectangle(SyntaxTheme.Selection, null, new Rect(GutterW, y, width - GutterW, _rowHeight));

            if (_result.Linear.IsDataAt(instrLine)) DrawData(dc, instrLine, va, y, dpi);
            else DrawInstruction(dc, instrLine, va, y, dpi);
        }

        DrawBranchArrows(dc, rows);

        // Draggable column divider between the bytes and disassembly columns.
        double dx = Math.Round(DisasmX) - 2.5;
        dc.DrawLine(SeparatorPen, new Point(dx, 0), new Point(dx, height));
    }

    private void DrawDataRangeFrame(DrawingContext dc, double y, double width, bool first, bool last, bool selected)
    {
        double left = Math.Round(GutterW) + 0.5;
        double right = Math.Round(width) - 2.5;
        if (right <= left) return;
        double top = y + 0.5;
        double bottom = y + _rowHeight - 0.5;
        dc.DrawRectangle(selected ? SyntaxTheme.Selection : SyntaxTheme.BlockBg, null,
            new Rect(left, y, right - left, _rowHeight));
        dc.DrawLine(DataRangePen, new Point(left, top), new Point(left, bottom));
        dc.DrawLine(DataRangePen, new Point(right, top), new Point(right, bottom));
        if (first) dc.DrawLine(DataRangePen, new Point(left, top), new Point(right, top));
        if (last) dc.DrawLine(DataRangePen, new Point(left, bottom), new Point(right, bottom));
    }

    private void DrawLabel(DrawingContext dc, ulong va, double y, double width, double dpi)
    {
        bool isFunc = _result!.FunctionByVa.ContainsKey(va);
        // Pixel-snapped 1px separator above a function header.
        double ly = Math.Round(y) + 0.5;
        dc.DrawLine(SeparatorPen, new Point(GutterW, ly), new Point(width, ly));

        string name = _result.NameFor(va) ?? $"loc_{va:X}";
        var brush = isFunc ? SyntaxTheme.FuncName : SyntaxTheme.Symbol;
        Draw(dc, name + ":", AddrX, y, brush, dpi);
    }

    private void DrawInstruction(DrawingContext dc, long line, ulong va, double y, double dpi)
    {
        Draw(dc, va.ToString("X" + _addrDigits), AddrX, y, SyntaxTheme.Address, dpi);

        if (!_dis!.TryDecode(va, out var instr))
        {
            Draw(dc, "??", DisasmX, y, SyntaxTheme.Comment, dpi);
            return;
        }

        // Bytes — as many as fit in the (draggable) bytes column; '+' if more remain.
        int maxBytes = BytesColMax();
        var bytes = _result!.Image.ReadBytesAtVa(va, Math.Min(instr.Length, maxBytes));
        var hex = new System.Text.StringBuilder();
        foreach (var b in bytes) hex.Append(b.ToString("x2")).Append(' ');
        if (instr.Length > maxBytes) hex.Append('+');
        Draw(dc, hex.ToString(), BytesX, y, SyntaxTheme.Bytes, dpi);

        // Disassembly tokens.
        double x = DisasmX;
        foreach (var tok in _dis.Format(va))
            x = Draw(dc, tok.Text, x, y, SyntaxTheme.BrushFor(tok.Kind), dpi);

        // Inline comment (reachability status, referenced string, etc.).
        string? comment = _result.Linear.IsUnreachableAt(line) ? LinearIndex.UnreachableComment : null;
        if (_result.Comments.TryGetValue(va, out var existing))
            comment = comment is null ? existing : comment + "; " + existing;
        if (comment is not null)
            Draw(dc, "   ; " + comment, x + _charWidth, y, SyntaxTheme.Comment, dpi);
    }

    // A data run (padding / jump table / literal) classified out of the code: render as a string,
    // an aligned pointer (dd/dq, named if known), or a db byte row.
    private void DrawData(DrawingContext dc, long line, ulong va, double y, double dpi)
    {
        Draw(dc, va.ToString("X" + _addrDigits), AddrX, y, SyntaxTheme.Address, dpi);

        var (bytes, kind) = ReadDataLine(line, va);
        if (bytes.Length == 0) { Draw(dc, "??", DisasmX, y, SyntaxTheme.Comment, dpi); return; }

        int maxBytes = BytesColMax();
        var hexCol = new System.Text.StringBuilder();
        for (int i = 0; i < bytes.Length && i < maxBytes; i++) hexCol.Append(bytes[i].ToString("x2")).Append(' ');
        if (bytes.Length > maxBytes) hexCol.Append('+');
        Draw(dc, hexCol.ToString(), BytesX, y, SyntaxTheme.Bytes, dpi);

        var (directive, value, valueBrush) = ClassifyData(bytes, kind);
        double x = Draw(dc, directive, DisasmX, y, SyntaxTheme.Keyword, dpi);
        x = Draw(dc, value, x, y, valueBrush, dpi);

        // Inline comment (PE header field name, section banner, referenced string, …).
        if (DataComment(va, kind) is string comment)
            Draw(dc, "   ; " + comment, x + _charWidth, y, SyntaxTheme.Comment, dpi);
    }

    private string? DataComment(ulong va, LinearLineKind kind) =>
        _result!.Comments.GetValueOrDefault(va) ??
        (kind == LinearLineKind.ObservedData ? "Observed in a runtime memory operand" : LinearIndex.PaddingComment(kind));

    private (byte[] Bytes, LinearLineKind Kind) ReadDataLine(long line, ulong va)
    {
        var index = _result!.Linear;
        var kind = index.KindAt(line);
        long len = kind switch
        {
            LinearLineKind.PointerData => _result.Image.Bitness / 8,
            LinearLineKind.SwitchSelectorData => index.SwitchSelectorLengthAt(line),
            LinearLineKind.ObservedData => index.ObservedDataLengthAt(line),
            LinearLineKind.DispatchOperandData => sizeof(uint),
            LinearLineKind.AlignmentPadding or LinearLineKind.HandlerEntryPadding => index.PaddingLengthAt(line),
            _ => line + 1 < index.Count ? (long)(index.VaAt(line + 1) - va) : 1,
        };
        return (_result.Image.ReadBytesAtVa(va, (int)Math.Clamp(len, 1, 256)), kind);
    }

    /// <summary>Decide how a data run renders: padding bytes / db "string" / a sized scalar dw|dd|dq
    /// (pointers named if known) / a db byte row.</summary>
    private (string Directive, string Value, Brush Brush) ClassifyData(byte[] bytes, LinearLineKind kind)
    {
        if (kind == LinearLineKind.DispatchOperandData && bytes.Length == sizeof(uint))
            return ("dd ", $"0x{BitConverter.ToUInt32(bytes):X8}", SyntaxTheme.Number);
        if (kind != LinearLineKind.PointerData && bytes.Length > 0 && Array.TrueForAll(bytes, b => b == 0xCC))
            return ("db ", bytes.Length == 1 ? "0xCC" : $"{bytes.Length} dup(0xCC)", SyntaxTheme.Bytes);
        if (kind is LinearLineKind.AlignmentPadding or LinearLineKind.HandlerEntryPadding or LinearLineKind.SwitchSelectorData)
            return ("db ", string.Join(", ", bytes.Select(b => $"0x{b:X2}")), SyntaxTheme.Bytes);

        // ARM firmware is full of numeric tables whose bytes fall in the printable range; requiring a run
        // longer than a word keeps a lone printable dword rendering as dd instead of a spurious 4-char string.
        int minStr = _result!.Image.IsArm ? 5 : 3;
        if (kind != LinearLineKind.PointerData && TryFormatString(bytes, minStr, out string str)) return ("db ", str, SyntaxTheme.Symbol);

        // A 1/2/4/8-byte run renders as a sized scalar; 4/8-byte values that point into the image are named.
        switch (bytes.Length)
        {
            case 8 or 4:
                {
                    ulong v = bytes.Length == 8 ? BitConverter.ToUInt64(bytes, 0) : BitConverter.ToUInt32(bytes, 0);
                    string? name = _result!.Image.IsMappedVa(v) ? _result.NameFor(v) : null;
                    string val = name ?? "0x" + v.ToString(bytes.Length == 8 ? "X" : "X8");
                    return (bytes.Length == 8 ? "dq " : "dd ", val, name is not null ? SyntaxTheme.Symbol : SyntaxTheme.Number);
                }
            case 2: return ("dw ", $"0x{BitConverter.ToUInt16(bytes, 0):X4}", SyntaxTheme.Number);
            case 1: return ("db ", $"0x{bytes[0]:X2}", SyntaxTheme.Number);
        }

        var sb = new System.Text.StringBuilder();
        for (int i = 0; i < bytes.Length && i < 16; i++) { if (i > 0) sb.Append(", "); sb.Append("0x").Append(bytes[i].ToString("X2")); }
        if (bytes.Length > 16) sb.Append(", …");
        return ("db ", sb.ToString(), SyntaxTheme.Bytes);
    }

    private static bool TryFormatString(byte[] b, int minLen, out string text)
    {
        text = "";
        bool ascii = b.Length >= minLen;
        for (int i = 0; ascii && i < b.Length; i++)
            if (b[i] is not (>= 0x20 and < 0x7F or 0x09) && !(b[i] == 0 && i == b.Length - 1)) ascii = false;
        if (ascii) { text = Quote(b, wide: false); return true; }

        if (b.Length >= Math.Max(6, minLen * 2) && b.Length % 2 == 0)
        {
            bool wide = true;
            for (int i = 0; wide && i < b.Length; i += 2)
                if (b[i + 1] != 0 || b[i] is not (>= 0x20 and < 0x7F or 0x09 or 0)) wide = false;
            if (wide) { text = Quote(b, wide: true); return true; }
        }
        return false;
    }

    private static string Quote(byte[] b, bool wide)
    {
        var sb = new System.Text.StringBuilder(wide ? "L\"" : "\"");
        for (int i = 0; i < b.Length; i += wide ? 2 : 1)
        {
            byte c = b[i];
            if (c == 0) break;
            sb.Append(c is >= 0x20 and < 0x7F ? (char)c : '.');
        }
        sb.Append('"');
        return sb.ToString();
    }

    private void DrawBranchArrows(DrawingContext dc, int rows)
    {
        if (_result is null || _dis is null) return;

        double xCode = GutterW - 2;        // arrows hug the right edge of the gutter (nearest the code)
        const double MinX = 4;             // don't cross into the fold-marker column at the far left
        const double LaneStep = 4;         // horizontal gap between nested arrow lanes
        const int Margin = 600;            // rows scanned beyond the view so a toggled arrow keeps drawing (anchored
                                           // to its real target) while you scroll past its source
        double bottomY = rows * _rowHeight;

        // 1) Collect every jump whose vertical span crosses the visible window — including jumps whose source has
        //    scrolled off-screen, so each connector keeps running to its real target as you scroll. A conditional
        //    jump routes to where control actually goes — its branch target when taken/untoggled, the fall-through
        //    (next instruction) when toggled to "not taken". Colour: green = taken, red = falls through, blue =
        //    untoggled. Off-screen endpoints are clamped to the view edge (the target edge gets an ↑/↓ head).
        var arrows = new List<(int SrcOff, int TgtOff, Brush Brush, bool Marked)>();
        long hiddenTotal = HiddenTotal;
        if (_arrowCache is not null && ReferenceEquals(_arrowCacheResult, _result) &&
            _arrowCacheTop == _topDisplay && _arrowCacheRows == rows && _arrowCacheHidden == hiddenTotal)
        {
            arrows.AddRange(_arrowCache);
        }
        else
        {
            long scanLo = Math.Max(0, _topDisplay - Margin);
            long scanHi = Math.Min(VisibleCount, _topDisplay + rows + Margin);
            for (long visible = scanLo; visible < scanHi; visible++)
            {
                var (isLabel, instrLine) = ContentAt(ToDisplay(visible));
                if (isLabel || !_result.Linear.IsReachableCodeAt(instrLine)) continue;
                int ri = RegionStartAt(instrLine);
                if (ri >= 0 && _collapsed.Contains(_regions[ri].Va)) continue;   // collapsed header — no arrow
                ulong va = _result.Linear.VaAt(instrLine);
                int srcOff = (int)(visible - _topDisplay);
                if (!_dis.TryDecode(va, out var instr)) continue;
                if (instr.DirectTarget is not ulong branchTarget) continue;
                if (instr.Flow == FlowKind.Call) continue;   // arrows for jumps only

                bool? mark = JumpMark?.Invoke(va);
                ulong target = mark == false ? va + (ulong)instr.Length : branchTarget;   // not-taken reroutes to fall-through
                Brush brush = mark switch
                {
                    true => SyntaxTheme.EdgeTaken,      // green: taken
                    false => Palette.RedBrush,          // red: falls through
                    _ => SyntaxTheme.EdgeJump,          // blue: untoggled
                };
                long targetInstr = _result.Linear.IndexOf(target);
                if (_result.Linear.VaAt(targetInstr) != target) continue;      // target not a clean instruction boundary
                long targetVis = ToVisible(DisplayIndexOfInstr(targetInstr));
                if (targetVis < 0) continue;                                   // hidden inside a collapsed region
                long relTgt = targetVis - _topDisplay;
                // Clamp an off-screen target to just-above (-1) / just-below (rows) so a very distant target can't
                // overflow the int; on-screen targets keep their exact row offset.
                int tgtOff = relTgt < 0 ? -1 : relTgt >= rows ? rows : (int)relTgt;
                if (Math.Max(srcOff, tgtOff) < 0 || Math.Min(srcOff, tgtOff) >= rows) continue;   // span misses the view
                arrows.Add((srcOff, tgtOff, brush, mark is not null));
            }
            _arrowCacheResult = _result;
            _arrowCacheTop = _topDisplay;
            _arrowCacheRows = rows;
            _arrowCacheHidden = hiddenTotal;
            _arrowCache = [.. arrows];
        }

        // 2) Give each arrow a lane so nested/overlapping jumps don't draw on top of each other (greedy interval
        //    colouring; shorter spans take the inner lanes nearest the code). Intervals are clamped to the window.
        var order = new List<int>();
        for (int k = 0; k < arrows.Count; k++) order.Add(k);
        order.Sort((x, y) => Math.Abs(arrows[x].TgtOff - arrows[x].SrcOff) - Math.Abs(arrows[y].TgtOff - arrows[y].SrcOff));
        var lanes = new List<List<(int Lo, int Hi)>>();
        var laneOf = new int[arrows.Count];
        foreach (int k in order)
        {
            int aLo = Math.Max(0, Math.Min(arrows[k].SrcOff, arrows[k].TgtOff));
            int aHi = Math.Min(rows, Math.Max(arrows[k].SrcOff, arrows[k].TgtOff));
            int lane = 0;
            for (; lane < lanes.Count; lane++)
            {
                bool clash = false;
                foreach (var iv in lanes[lane]) if (aLo <= iv.Hi && iv.Lo <= aHi) { clash = true; break; }
                if (!clash) break;
            }
            if (lane == lanes.Count) lanes.Add(new List<(int, int)>());
            lanes[lane].Add((aLo, aHi));
            laneOf[k] = lane;
        }

        // 3) Draw. Each endpoint connects into the code (on-screen) or runs to the view edge (off-screen); the
        //    target edge gets an ↑/↓ head, an on-screen target gets a → head into the code. A toggled jump is
        //    drawn as a bright core over a translucent glow so it stands out; untoggled ones are thin and faint.
        void DrawPath(Pen pen, int srcOff, int tgtOff, double laneX)
        {
            double srcY;
            if (srcOff < 0) srcY = 0;                            // source above → spine enters from the top
            else if (srcOff >= rows) srcY = bottomY;             // source below → enters from the bottom
            else { srcY = srcOff * _rowHeight + _rowHeight / 2; dc.DrawLine(pen, new Point(xCode, srcY), new Point(laneX, srcY)); }

            double tgtY;
            if (tgtOff < 0)          // target above → up-head at the top edge
            {
                tgtY = 0;
                dc.DrawLine(pen, new Point(laneX, tgtY), new Point(laneX - 3, tgtY + 5));
                dc.DrawLine(pen, new Point(laneX, tgtY), new Point(laneX + 3, tgtY + 5));
            }
            else if (tgtOff >= rows) // target below → down-head at the bottom edge
            {
                tgtY = bottomY;
                dc.DrawLine(pen, new Point(laneX, tgtY), new Point(laneX - 3, tgtY - 5));
                dc.DrawLine(pen, new Point(laneX, tgtY), new Point(laneX + 3, tgtY - 5));
            }
            else                     // target on-screen → elbow into the code with a right-pointing head
            {
                tgtY = tgtOff * _rowHeight + _rowHeight / 2;
                dc.DrawLine(pen, new Point(laneX, tgtY), new Point(xCode, tgtY));
                dc.DrawLine(pen, new Point(xCode, tgtY), new Point(xCode - 4, tgtY - 3));
                dc.DrawLine(pen, new Point(xCode, tgtY), new Point(xCode - 4, tgtY + 3));
            }

            dc.DrawLine(pen, new Point(laneX, srcY), new Point(laneX, tgtY));   // vertical lane spine
        }

        for (int k = 0; k < arrows.Count; k++)
        {
            var a = arrows[k];
            double laneX = Math.Max(MinX, xCode - LaneStep * (laneOf[k] + 1));
            if (a.Marked)
            {
                bool taken = ReferenceEquals(a.Brush, SyntaxTheme.EdgeTaken);
                DrawPath(taken ? TakenGlowPen : NotTakenGlowPen, a.SrcOff, a.TgtOff, laneX);
                DrawPath(taken ? TakenCorePen : NotTakenCorePen, a.SrcOff, a.TgtOff, laneX);
            }
            else DrawPath(DimJumpPen, a.SrcOff, a.TgtOff, laneX);
        }
    }

    private double Draw(DrawingContext dc, string text, double x, double y, Brush brush, double dpi)
    {
        var ft = new FormattedText(text, CultureInfo.InvariantCulture, FlowDirection.LeftToRight,
            _typeface, FontSize, brush, dpi);
        dc.DrawText(ft, new Point(x, y + 1));
        return x + ft.WidthIncludingTrailingWhitespace;
    }

    private void BuildContextMenu()
    {
        var menu = new ContextMenu();
        var copy = new MenuItem { Header = "Copy", InputGestureText = "Ctrl+C" };
        copy.Click += (_, _) => CopySelection();
        var selectAll = new MenuItem { Header = "Select all", InputGestureText = "Ctrl+A" };
        selectAll.Click += (_, _) => SelectAll();
        var foldData = new MenuItem();
        foldData.Click += (_, _) =>
        {
            if (DataRangeAt(_caretInstr) is { } data) ToggleCollapse(data.StartVa, data: true);
        };
        var rangeEvidence = new MenuItem { Header = "Go to range evidence" };
        var xref = new MenuItem { Header = "Show xrefs to this address" };
        xref.Click += (_, _) => { if (HasCaretAddress) ShowXrefsRequested?.Invoke(CaretVa); };
        var graph = new MenuItem { Header = "Open function in graph" };
        graph.Click += (_, _) => { if (HasCaretAddress) OpenInGraphRequested?.Invoke(CaretVa); };
        var functionAssembly = new MenuItem { Header = "Open function assembly" };
        functionAssembly.Click += (_, _) => { if (HasCaretAddress) OpenFunctionAssemblyRequested?.Invoke(CaretVa); };
        var callGraph = new MenuItem { Header = "Show in call graph" };
        callGraph.Click += (_, _) => { if (HasCaretAddress) ShowInCallGraphRequested?.Invoke(CaretVa); };
        var createFn = new MenuItem { Header = "Create function here", InputGestureText = "C" };
        createFn.Click += (_, _) => { if (HasCaretAddress) CreateFunctionRequested?.Invoke(CaretVa); };
        var decompile = new MenuItem { Header = "Decompile function" };
        decompile.Click += (_, _) => { if (HasCaretAddress) OpenInDecompilerRequested?.Invoke(CaretVa); };
        var emulate = new MenuItem { Header = "Emulate function (deobfuscate)…" };
        emulate.Click += (_, _) => { if (HasCaretAddress) EmulateFunctionRequested?.Invoke(CaretVa); };
        var saveAsm = new MenuItem { Header = "Save function as ASM…" };
        saveAsm.Click += (_, _) => { if (HasCaretAddress) SaveAsmRequested?.Invoke(CaretVa); };
        var rename = new MenuItem { Header = "Rename…", InputGestureText = "N" };
        rename.Click += (_, _) => { if (HasCaretAddress) RenameRequested?.Invoke(CaretVa); };
        var comment = new MenuItem { Header = "Set comment…", InputGestureText = ";" };
        comment.Click += (_, _) => { if (HasCaretAddress) CommentRequested?.Invoke(CaretVa); };
        var bookmark = new MenuItem { Header = "Toggle bookmark" };
        bookmark.Click += (_, _) => { if (HasCaretAddress) BookmarkToggleRequested?.Invoke(CaretVa); };
        var follow = new MenuItem { Header = "Follow target", InputGestureText = "Enter" };
        follow.Click += (_, _) => FollowCaret();
        // Reflect the caret's actual target each time the menu opens: show where Follow goes, and grey it
        // out when there's nothing to follow — so it's clear up front whether the action will do anything.
        var patch = new MenuItem { Header = "Patch instruction…" };
        patch.Click += (_, _) => { if (HasCaretAddress) PatchRequested?.Invoke(CaretVa); };
        var toggleBp = new MenuItem { Header = "Toggle breakpoint", InputGestureText = "F2 / F9" };
        toggleBp.Click += (_, _) => { if (HasCaretAddress) BreakpointToggleRequested?.Invoke(CaretVa); };
        var toggleJump = new MenuItem { Header = "Toggle jump", InputGestureText = "Space" };
        toggleJump.Click += (_, _) => { if (HasCaretAddress && IsCondJumpAt(CaretVa)) ToggleJumpRequested?.Invoke(CaretVa); };
        var hwBp = new MenuItem { Header = "Hardware breakpoint…" };
        hwBp.Click += (_, _) => { if (HasCaretAddress) HardwareBreakpointRequested?.Invoke(CaretVa); };
        var editBp = new MenuItem { Header = "Edit breakpoint…" };
        editBp.Click += (_, _) => { if (HasCaretAddress) EditBreakpointRequested?.Invoke(CaretVa); };
        // Reflect the caret's actual target each time the menu opens: show where Follow goes, grey it out when
        // there's nothing to follow, and enable "Edit breakpoint…" only when a breakpoint exists at the caret.
        menu.Opened += (_, _) =>
        {
            var data = DataRangeAt(_caretInstr);
            foldData.Visibility = data is { } candidate && !_collapsed.Contains(candidate.StartVa)
                ? Visibility.Visible : Visibility.Collapsed;
            foldData.Header = data is { } range && _expandedData.Contains(range.StartVa)
                ? "Collapse byte range" : "Expand byte range";
            rangeEvidence.Items.Clear();
            if (data is { } shown && _dis is not null)
            {
                var evidence = RangeEvidence(shown);
                if (evidence.Previous is { } previous) AddEvidence(previous);
                foreach (var reference in evidence.References) AddEvidence(reference);
            }
            rangeEvidence.Visibility = rangeEvidence.Items.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
            functionAssembly.IsEnabled = HasCaretAddress && _result!.Linear.IsReachableCodeAt(_caretInstr);
            ulong? t = CaretFollowTarget();
            follow.IsEnabled = t is not null;
            follow.Header = t is ulong tt ? $"Follow target → {NameOrAddr(tt)}" : "Follow target";
            editBp.IsEnabled = HasCaretAddress && IsBreakpointAt?.Invoke(CaretVa) == true;
            rename.Header = HasCaretAddress ? $"Rename {NameOrAddr(CaretVa)}…" : "Rename…";
            bookmark.Header = HasCaretAddress && IsBookmarkAt?.Invoke(CaretVa) == true ? "Remove bookmark" : "Toggle bookmark";
            bool alreadyFn = HasCaretAddress && IsFunctionStart?.Invoke(CaretVa) == true;
            createFn.IsEnabled = HasCaretAddress && !alreadyFn;
            createFn.Header = alreadyFn ? "Create function here (already a function)" : "Create function here";
            // "Toggle jump" flips a conditional jump's line colour between green and red; enabled on any
            // conditional jump (a stable item you click repeatedly to toggle back and forth).
            toggleJump.IsEnabled = HasCaretAddress && IsCondJumpAt(CaretVa);
        };
        var runTo = new MenuItem { Header = "Run to cursor" };
        runTo.Click += (_, _) => { if (HasCaretAddress) RunToCursorRequested?.Invoke(CaretVa); };
        var runToRet = new MenuItem { Header = "Continue to return", InputGestureText = "Ctrl+F9" };
        runToRet.Click += (_, _) => RunToReturnRequested?.Invoke();
        var captureFn = new MenuItem { Header = "Capture this function" };
        captureFn.Click += (_, _) => { if (HasCaretAddress) CaptureFunctionRequested?.Invoke(CaretVa); };
        menu.Items.Add(copy);
        menu.Items.Add(selectAll);
        menu.Items.Add(foldData);
        menu.Items.Add(rangeEvidence);
        menu.Items.Add(new Separator());
        menu.Items.Add(follow);
        menu.Items.Add(xref);
        menu.Items.Add(functionAssembly);
        menu.Items.Add(graph);
        menu.Items.Add(callGraph);
        menu.Items.Add(createFn);
        menu.Items.Add(decompile);
        menu.Items.Add(emulate);
        menu.Items.Add(saveAsm);
        menu.Items.Add(new Separator());
        menu.Items.Add(rename);
        menu.Items.Add(comment);
        menu.Items.Add(bookmark);
        menu.Items.Add(new Separator());
        menu.Items.Add(toggleBp);
        menu.Items.Add(toggleJump);
        menu.Items.Add(hwBp);
        menu.Items.Add(editBp);
        menu.Items.Add(runTo);
        menu.Items.Add(runToRet);
        menu.Items.Add(captureFn);
        menu.Items.Add(patch);
        _surface.ContextMenu = menu;

        void AddEvidence(ListingEvidenceLink link)
        {
            var item = new MenuItem { Header = $"{link.Label}  {link.Address.ToString("X" + _addrDigits)}" };
            item.Click += (_, _) => NavigateRequested?.Invoke(link.Address);
            rangeEvidence.Items.Add(item);
        }
    }

    private sealed class Surface : FrameworkElement
    {
        private readonly LinearDisassemblyView _owner;
        public Surface(LinearDisassemblyView owner) { _owner = owner; ClipToBounds = true; Focusable = true; }

        protected override void OnRenderSizeChanged(SizeChangedInfo info) { base.OnRenderSizeChanged(info); _owner.ConfigureScroll(); }
        protected override void OnDpiChanged(DpiScale oldDpi, DpiScale newDpi) { _owner.MeasureFont(); _owner.ConfigureScroll(); InvalidateVisual(); }

        protected override void OnMouseWheel(MouseWheelEventArgs e) { _owner.ScrollByLines(-Math.Sign(e.Delta) * 3); e.Handled = true; }

        protected override void OnMouseLeftButtonDown(MouseButtonEventArgs e)
        {
            Focus();
            var p = e.GetPosition(this);
            if (_owner.NearDivider(p.X))   // grab the column divider instead of selecting
            {
                _owner._draggingDivider = true;
                CaptureMouse();
                e.Handled = true;
                return;
            }
            // A click in the left gutter margin is the breakpoint strip: a single-click toggles a breakpoint on
            // that code line. Consume it so the margin never selects or follows (and a double-click can't slip a
            // follow through). Header/label/data rows aren't breakpoint rows, so they fall through to OnClick.
            if (_owner.InBreakpointGutter(p, out long bpLine))
            {
                if (e.ClickCount == 1) _owner.ToggleBreakpointAtLine(bpLine);
                e.Handled = true;
                return;
            }
            bool folded = _owner.OnClick(p, extend: (Keyboard.Modifiers & ModifierKeys.Shift) != 0);
            if (!folded && e.ClickCount == 2)
            {
                if (!_owner.ExpandFoldAtCaret()) _owner.FollowCaret();
            }
            else if (!folded) { _owner._dragging = true; CaptureMouse(); }
            e.Handled = true;
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            var p = e.GetPosition(this);
            if (_owner._draggingDivider && e.LeftButton == MouseButtonState.Pressed) { _owner.SetDisasmGap(p.X); return; }
            if (_owner._dragging && e.LeftButton == MouseButtonState.Pressed) { _owner.DragTo(p); return; }
            Cursor = _owner.NearDivider(p.X) ? Cursors.SizeWE
                   : _owner.InBreakpointGutter(p, out _) ? Cursors.Hand   // breakpoint margin
                   : Cursors.Arrow;
        }

        protected override void OnMouseLeftButtonUp(MouseButtonEventArgs e)
        {
            if (_owner._draggingDivider) { _owner._draggingDivider = false; ReleaseMouseCapture(); }
            if (_owner._dragging) { _owner._dragging = false; ReleaseMouseCapture(); }
        }

        protected override void OnMouseRightButtonDown(MouseButtonEventArgs e)
        {
            Focus();
            // Don't collapse an existing multi-line selection when right-clicking inside it.
            var (lo, hi) = _owner.SelRange();
            long visible = Math.Clamp(_owner._topDisplay + (long)(e.GetPosition(this).Y / _owner._rowHeight), 0, Math.Max(0, _owner.VisibleCount - 1));
            var (_, instr) = _owner.ContentAt(_owner.ToDisplay(visible));
            if (!(lo >= 0 && instr >= lo && instr <= hi)) _owner.OnClick(e.GetPosition(this));
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (_owner._result is null) return;
            bool ext = (Keyboard.Modifiers & ModifierKeys.Shift) != 0;
            bool ctrl = (Keyboard.Modifiers & ModifierKeys.Control) != 0;
            switch (e.Key)
            {
                case Key.Down: _owner.MoveCaretByVisibleRows(1, ext); break;
                case Key.Up: _owner.MoveCaretByVisibleRows(-1, ext); break;
                case Key.PageDown: _owner.MoveCaretByVisibleRows(_owner.VisibleRows, ext); break;
                case Key.PageUp: _owner.MoveCaretByVisibleRows(-_owner.VisibleRows, ext); break;
                case Key.Home: _owner.MoveCaretByVisibleRows(long.MinValue, ext); break;
                case Key.End: _owner.MoveCaretByVisibleRows(long.MaxValue, ext); break;
                case Key.Enter: if (!_owner.ExpandFoldAtCaret()) _owner.FollowCaret(); break;
                case Key.C when ctrl: _owner.CopySelection(); break;
                case Key.C when !ctrl: if (_owner.HasCaretAddress) _owner.CreateFunctionRequested?.Invoke(_owner.CaretVa); break;
                case Key.A when ctrl: _owner.SelectAll(); break;
                case Key.G when ctrl: _owner.GoToRequested?.Invoke(); break;
                case Key.F2 or Key.F9: if (_owner.HasCaretAddress) _owner.BreakpointToggleRequested?.Invoke(_owner.CaretVa); break;
                case Key.Space: if (_owner.HasCaretAddress && _owner.IsCondJumpAt(_owner.CaretVa)) _owner.ToggleJumpRequested?.Invoke(_owner.CaretVa); break;
                case Key.N when !ctrl: if (_owner.HasCaretAddress) _owner.RenameRequested?.Invoke(_owner.CaretVa); break;
                case Key.OemSemicolon: if (_owner.HasCaretAddress) _owner.CommentRequested?.Invoke(_owner.CaretVa); break;
                default: return;
            }
            e.Handled = true;
        }

        protected override void OnRender(DrawingContext dc) => _owner.Render(dc, ActualWidth, ActualHeight);
    }
}
