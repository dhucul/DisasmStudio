using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using DisasmStudio.Core.Analysis;
using DisasmStudio.Core.Disasm;
using DisasmStudio.Wpf.Services;

namespace DisasmStudio.Wpf.Controls;

public sealed class FunctionAssemblyView : DockPanel
{
    private readonly TextBlock _heading = new() { Margin = new Thickness(10, 7, 10, 7) };
    private readonly ListBox _listing;
    private readonly Dictionary<ulong, Row> _instructions = [];
    private AnalysisResult? _result;
    private Function? _function;
    private LinearIndex? _index;
    private INeutralDisassembler? _decoder;
    private bool _selecting;

    public event Action<ulong>? Focused;
    public event Action<ulong>? FollowRequested;
    public event Action<ulong>? ShowInLinearRequested;

    public FunctionAssemblyView()
    {
        Background = SyntaxTheme.Background;
        _heading.Foreground = SyntaxTheme.Text;
        SetDock(_heading, Dock.Top);
        Children.Add(_heading);

        var text = new FrameworkElementFactory(typeof(TextBlock));
        text.SetValue(TextBlock.FontFamilyProperty, AppFonts.Code);
        text.SetValue(TextBlock.FontSizeProperty, 13.0);
        text.SetValue(TextBlock.MarginProperty, new Thickness(7, 1, 7, 1));
        text.SetBinding(TextBlock.TextProperty, new Binding(nameof(Row.Text)));
        text.SetBinding(TextBlock.ForegroundProperty, new Binding(nameof(Row.Foreground)));
        _listing = new ListBox
        {
            Background = SyntaxTheme.Background, BorderThickness = new Thickness(0),
            ItemTemplate = new DataTemplate { VisualTree = text },
        };
        ScrollViewer.SetCanContentScroll(_listing, true);
        ScrollViewer.SetHorizontalScrollBarVisibility(_listing, ScrollBarVisibility.Auto);
        VirtualizingPanel.SetVirtualizationMode(_listing, VirtualizationMode.Recycling);
        _listing.SelectionChanged += (_, _) =>
        {
            if (!_selecting && _listing.SelectedItem is Row row) Focused?.Invoke(row.Address);
        };
        _listing.MouseDoubleClick += (_, e) =>
        {
            if (e.OriginalSource is DependencyObject element
                && ItemsControl.ContainerFromElement(_listing, element) is ListBoxItem { Content: Row row })
                Follow(row);
        };
        _listing.PreviewKeyDown += (_, e) =>
        {
            if (e.Key != Key.Enter || _listing.SelectedItem is not Row row) return;
            Follow(row);
            e.Handled = true;
        };
        Children.Add(_listing);
        Clear();
    }

    public void Clear()
    {
        _listing.ItemsSource = null;
        _instructions.Clear();
        _decoder?.Dispose();
        _decoder = null;
        _result = null;
        _function = null;
        _index = null;
        _heading.Text = "Select an instruction in a function to view its assembly.";
    }

    public void ShowFunction(AnalysisResult result, Function function, ulong address)
    {
        if (!ReferenceEquals(_result, result) || !ReferenceEquals(_function, function)
            || !ReferenceEquals(_index, result.Linear) || !function.BlocksBuilt)
        {
            Clear();
            _result = result;
            _function = function;
            _index = result.Linear;
            CfgBuilder.Build(result.AnalysisImage, function, result.JumpTables, noReturn: result.NoReturn);
            _decoder = NeutralDisasm.For(result.AnalysisImage, result.Names);
            var rows = BuildRows(result, function, _decoder);
            _heading.Text = rows.Count > 0 ? $"{function.Name}   ·   {function.Va:X8}"
                : $"{function.Name}   ·   No recovered instructions";
            _listing.ItemsSource = rows;
        }
        if (!Select(address) && _function is not null) Select(_function.EntryVa);
    }

    internal bool TrySelect(AnalysisResult result, ulong address) => ReferenceEquals(_result, result)
        && ReferenceEquals(_index, result.Linear) && _function?.BlocksBuilt == true && Select(address);

    private List<Row> BuildRows(AnalysisResult result, Function function, INeutralDisassembler decoder)
    {
        var rows = new List<Row>();
        var blocks = function.Blocks.ToDictionary(block => block.Start);
        var seen = new HashSet<ulong>();
        var pending = new Stack<ulong>();
        pending.Push(function.EntryVa);

        while (pending.TryPop(out ulong entry))
        {
            if (!seen.Add(entry) || !blocks.TryGetValue(entry, out var block) || !IsListed(result.Linear, entry)) continue;
            string title = entry == function.EntryVa ? "Entry" : "Block";
            if (result.Comments.TryGetValue(entry, out string? comment)
                && comment.StartsWith("Overlapping", StringComparison.Ordinal)) title = comment;
            rows.Add(new(entry, SyntaxTheme.Symbol, () => $"{entry:X8}   {title}"));

            int instructions = 0;
            foreach (ulong va in block.InstrVas)
            {
                if (!IsListed(result.Linear, va)) break;
                var row = new Row(va, SyntaxTheme.Text, () => $"{va:X8}      {string.Concat(decoder.Format(va).Select(token => token.Text))}");
                _instructions.Add(va, row);
                rows.Add(row);
                instructions++;
            }
            // Only follow edges whose terminating instruction was included.
            if (instructions != block.InstrVas.Count) continue;
            foreach (var edge in block.Out.OrderByDescending(edge => edge.Kind != EdgeKind.FallThrough))
                pending.Push(edge.ToBlockStart);
        }
        return rows;
    }

    private static bool IsListed(LinearIndex index, ulong va)
    {
        long line = index.IndexOf(va);
        return index.VaAt(line) == va && index.IsReachableCodeAt(line);
    }

    private bool Select(ulong va)
    {
        if (!_instructions.TryGetValue(va, out var row)) return false;
        _selecting = true;
        try { _listing.SelectedItem = row; _listing.ScrollIntoView(row); }
        finally { _selecting = false; }
        return true;
    }

    private void Follow(Row row)
    {
        if (_decoder is not null && _decoder.TryDecode(row.Address, out var instruction)
            && instruction.DirectTarget is ulong target && _result?.Image.IsMappedVa(target) == true)
        {
            if (Select(target)) Focused?.Invoke(target);
            else FollowRequested?.Invoke(target);
        }
        else ShowInLinearRequested?.Invoke(row.Address);
    }

    private sealed class Row(ulong address, Brush foreground, Func<string> format)
    {
        private string? _text;
        public ulong Address => address;
        public Brush Foreground => foreground;
        public string Text => _text ??= format();
    }
}
