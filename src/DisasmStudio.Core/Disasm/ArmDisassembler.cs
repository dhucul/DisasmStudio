using DisasmStudio.Core.Formats;

namespace DisasmStudio.Core.Disasm;

/// <summary>
/// The ARM-family decoder used by the listing, CFG and source export.
/// </summary>
public sealed class ArmDisassembler : INeutralDisassembler, IDisposable
{
    private static readonly AsmToken[] Empty = [];

    private readonly IBinaryImage _image;
    private readonly IReadOnlyDictionary<ulong, string>? _names;
    private readonly Architecture _arch;

    public ArmDisassembler(IBinaryImage image, Architecture arch, IReadOnlyDictionary<ulong, string>? names)
    {
        _image = image;
        _names = names;
        _arch = arch;
    }

    public void Dispose() { }

    public bool TryDecode(ulong va, out NeutralInsn insn)
    {
        insn = Decode(va)?.Insn ?? default;
        return insn.Length > 0;
    }

    public IReadOnlyList<AsmToken> Format(ulong va)
    {
        var d = Decode(va);
        return d is null ? Empty : Tokenize(d.Value.Mnemonic, d.Value.Operand, d.Value.Insn.DirectTarget);
    }

    private ArmDecodedInstruction? Decode(ulong va)
    {
        Span<byte> bytes = stackalloc byte[4];
        int length = _image.ReadVa(va, bytes);
        return ArmInstructionDecoder.Decode(_arch, bytes[..length], va);
    }

    /// <summary>Tokenise the mnemonic and operand text into coloured runs. For a direct branch/call whose
    /// target has a known name, the operand is replaced by that symbol so the listing reads <c>bl sub_1234</c>.</summary>
    private IReadOnlyList<AsmToken> Tokenize(string mnemonic, string operand, ulong? directTarget)
    {
        var toks = new List<AsmToken>(8) { new(mnemonic, AsmTokenKind.Mnemonic) };
        if (string.IsNullOrEmpty(operand)) return toks;
        string? symbol = null;
        if (directTarget is ulong target) _names?.TryGetValue(target, out symbol);
        toks.Add(new(" ", AsmTokenKind.Text));

        // Every direct branch renders the destination as its final immediate.
        int n = symbol is null ? operand.Length : operand.LastIndexOf('#');
        for (int p = 0; p < n;)
        {
            char c = operand[p];
            if (IsWordChar(c))
            {
                int s = p;
                while (p < n && IsWordChar(operand[p])) p++;
                string w = operand[s..p];
                toks.Add(new(w, ClassifyWord(w)));
            }
            else
            {
                toks.Add(new(c.ToString(), c == ' ' ? AsmTokenKind.Text : AsmTokenKind.Punctuation));
                p++;
            }
        }
        if (symbol is not null) toks.Add(new(symbol, AsmTokenKind.Symbol));
        return toks;
    }

    private static bool IsWordChar(char c) => char.IsLetterOrDigit(c) || c == '_' || c == '.';

    private static readonly HashSet<string> RegAliases =
        ["sp", "lr", "pc", "ip", "fp", "sb", "sl", "xzr", "wzr", "wsp"];
    private static readonly HashSet<string> ShiftKeywords =
        ["lsl", "lsr", "asr", "ror", "rrx", "uxtb", "uxth", "sxtb", "sxth", "uxtw", "sxtw", "uxtx", "sxtx"];

    private static AsmTokenKind ClassifyWord(string w)
    {
        if (RegAliases.Contains(w)) return AsmTokenKind.Register;
        if (ShiftKeywords.Contains(w)) return AsmTokenKind.Keyword;
        char c0 = w[0];
        // rN / xN / wN / dN / qN / sN / vN / bN / hN → a core or SIMD register.
        if (w.Length >= 2 && c0 is 'r' or 'x' or 'w' or 'd' or 'q' or 's' or 'v' or 'b' or 'h'
            && char.IsDigit(w[1])) return AsmTokenKind.Register;
        if (char.IsDigit(c0)) return AsmTokenKind.Number;   // 0x…, decimal
        return AsmTokenKind.Text;
    }
}
