using System.Globalization;

namespace DisasmStudio.Core.Disasm.X86;

internal enum PatchOperandKind { Register, Immediate, Memory, DefaultFlags }

internal readonly record struct PatchMemory(Register Base, Register Index, int Scale, ulong Displacement, int Width, Register Segment)
{
    public int AddressWidth => Base.GetSize() == 4 || Index.IsGPR() && Index.GetSize() == 4 ? 4 : 8;
}

internal readonly record struct PatchOperand(PatchOperandKind Kind, Register Register = Register.None, ulong Value = 0,
    PatchMemory Memory = default, int Mask = 0, bool Zero = false, int Broadcast = 0)
{
    public bool UsesExtendedGpr => Register.IsExtendedGpr() || Memory.Base.IsExtendedGpr() || Memory.Index.IsExtendedGpr();
}

internal sealed record ApxPatchSyntax(Mnemonic Mnemonic, PatchOperand[] Operands, bool Rex2, bool Evex, bool NoFlags,
    bool Lock, bool StackHint)
{
    public static ApxPatchSyntax? Parse(string line, out string? error)
    {
        error = null;
        bool rex2 = false, evex = false, nf = false, locked = false;
        var text = line.AsSpan().Trim();
        while (!text.IsEmpty && text[0] == '{')
        {
            int end = text.IndexOf('}');
            if (end < 0) return Bad(line, out error);
            switch (text[1..end].ToString().ToLowerInvariant())
            {
                case "rex2" when !rex2: rex2 = true; break;
                case "evex" when !evex: evex = true; break;
                case "nf" when !nf: nf = true; break;
                default: return Bad(line, out error);
            }
            text = text[(end + 1)..].TrimStart();
        }
        if (text.StartsWith("lock ", StringComparison.OrdinalIgnoreCase) || text.StartsWith("lock\t", StringComparison.OrdinalIgnoreCase))
        {
            locked = true;
            text = text[4..].TrimStart();
        }
        if (text.IsEmpty || (rex2 && (evex || nf))) return Bad(line, out error);
        int split = text.IndexOfAny(' ', '\t');
        string name = (split < 0 ? text : text[..split]).ToString().ToLowerInvariant();
        text = split < 0 ? [] : text[split..].Trim();
        if (name == "jmp" && text.StartsWith("abs ", StringComparison.OrdinalIgnoreCase))
        {
            name = "jmpabs";
            text = text[4..].TrimStart();
        }
        bool stackHint = name is "pushp" or "popp";
        if (stackHint) name = name[..^1];
        if (!char.IsAsciiLetter(name[0]) || !TryMnemonic(name, out var mnemonic)) return Bad(line, out error);

        var operands = new List<PatchOperand>();
        if (text.StartsWith("{dfv=", StringComparison.OrdinalIgnoreCase))
        {
            int end = text.IndexOf('}');
            if (end < 0 || !TryOperand(text[..(end + 1)].ToString(), out var flags)) return Bad(line, out error);
            operands.Add(flags);
            text = text[(end + 1)..].TrimStart();
            if (!text.IsEmpty && text[0] == ',') text = text[1..].TrimStart();
            if (text.IsEmpty) return Bad(line, out error);
        }
        while (!text.IsEmpty)
        {
            int end = OperandEnd(text);
            if (!TryOperand(text[..end].Trim().ToString(), out var operand)) return Bad(line, out error);
            operands.Add(operand);
            if (end == text.Length) break;
            text = text[(end + 1)..].TrimStart();
            if (text.IsEmpty) return Bad(line, out error);
        }
        return new(mnemonic, operands.ToArray(), rex2, evex, nf, locked, stackHint);
    }

    private static ApxPatchSyntax? Bad(string line, out string error)
    {
        error = $"can't assemble: {line}";
        return null;
    }

    private static bool TryMnemonic(string name, out Mnemonic mnemonic)
    {
        // The decoder names these condition-code aliases after Intel's opcode table.
        name = name switch
        {
            "cmpaxadd" => "cmpnbexadd", "cmpexadd" => "cmpzxadd", "cmpgexadd" => "cmpnlxadd",
            "cmpgxadd" => "cmpnlexadd", "cmpnexadd" => "cmpnzxadd", _ => name,
        };
        if (Enum.TryParse(name, true, out mnemonic)) return true;
        foreach (string stem in new[] { "cfcmov", "cmov", "ccmp", "ctest", "setzu", "set" })
        {
            if (!name.StartsWith(stem, StringComparison.Ordinal)) continue;
            string suffix = name[stem.Length..] switch
            {
                "c" or "nae" => "b", "nc" or "nb" => "ae", "z" => "e", "nz" => "ne",
                "na" => "be", "nbe" => "a", "pe" => "p", "po" => "np", "nge" => "l",
                "nl" => "ge", "ng" => "le", "nle" => "g", _ => "",
            };
            if (suffix.Length != 0) return Enum.TryParse(stem + suffix, true, out mnemonic);
        }
        return false;
    }

    private static int OperandEnd(ReadOnlySpan<char> text)
    {
        bool braces = false;
        for (int i = 0; i < text.Length; i++)
        {
            if (text[i] == '{') braces = true;
            else if (text[i] == '}') braces = false;
            else if (text[i] == ',' && !braces) return i;
        }
        return text.Length;
    }

    private static bool TryOperand(string text, out PatchOperand operand)
    {
        operand = default;
        if (text.StartsWith("{dfv=", StringComparison.OrdinalIgnoreCase) && text.EndsWith('}'))
        {
            int flags = 0;
            var names = text[5..^1].Trim();
            foreach (string name in names.Split(',', StringSplitOptions.TrimEntries))
            {
                int bit = name.ToLowerInvariant() switch { "of" => 8, "sf" => 4, "zf" => 2, "cf" => 1, "" => 0, _ => -1 };
                if (bit < 0 || (bit == 0 && names.Length != 0) || (flags & bit) != 0) return false;
                flags |= bit;
            }
            operand = new(PatchOperandKind.DefaultFlags, Value: (ulong)flags);
            return true;
        }

        int mask = 0, broadcast = 0;
        bool zero = false;
        int decorator = text.IndexOf('{');
        if (decorator >= 0)
        {
            var suffix = text.AsSpan(decorator);
            while (!suffix.IsEmpty)
            {
                int end = suffix.IndexOf('}');
                if (suffix[0] != '{' || end < 0) return false;
                var token = suffix[1..end].Trim();
                if (token.Equals("z", StringComparison.OrdinalIgnoreCase) && !zero) zero = true;
                else if (token.StartsWith("1to", StringComparison.OrdinalIgnoreCase) && broadcast == 0
                    && int.TryParse(token[3..], NumberStyles.None, CultureInfo.InvariantCulture, out broadcast) && broadcast > 1) { }
                else if (TryRegister(token.ToString(), out var k) && k is >= Register.K1 and <= Register.K7 && mask == 0)
                    mask = k - Register.K0;
                else return false;
                suffix = suffix[(end + 1)..].TrimStart();
            }
            text = text[..decorator].TrimEnd();
        }
        if (zero && mask == 0) return false;
        if (TryRegister(text, out var reg) && broadcast == 0)
            operand = new(PatchOperandKind.Register, reg, Mask: mask, Zero: zero);
        else if (text.Contains('[') && !zero && TryMemory(text, out var memory))
            operand = new(PatchOperandKind.Memory, Memory: memory, Mask: mask, Broadcast: broadcast);
        else if (mask == 0 && broadcast == 0 && !zero && TryNumber(text, out ulong n))
            operand = new(PatchOperandKind.Immediate, Value: n);
        else return false;
        return true;
    }

    private static bool TryMemory(string text, out PatchMemory memory)
    {
        memory = default;
        int open = text.IndexOf('[');
        if (!text.EndsWith(']')) return false;
        string prefix = text[..open].Trim().ToLowerInvariant();
        string inner = text[(open + 1)..^1].Trim();
        Register segment = Register.None;
        if (prefix.EndsWith(':'))
        {
            int start = prefix.LastIndexOf(' ') + 1;
            if (!TrySegment(prefix[start..^1], out segment)) return false;
            prefix = prefix[..start].TrimEnd();
        }
        int colon = inner.IndexOf(':');
        if (colon >= 0)
        {
            if (segment != Register.None || !TrySegment(inner[..colon].Trim(), out segment)) return false;
            inner = inner[(colon + 1)..].TrimStart();
        }
        int width = prefix switch
        {
            "" or "ptr" => 0, "byte" or "byte ptr" => 1, "word" or "word ptr" => 2, "dword" or "dword ptr" => 4,
            "qword" or "qword ptr" => 8, "xmmword" or "xmmword ptr" or "oword ptr" => 16,
            "ymmword" or "ymmword ptr" or "yword ptr" => 32, "zmmword" or "zmmword ptr" or "zword ptr" => 64,
            _ => -1,
        };
        if (width < 0 || inner.Length == 0) return false;
        Register bas = Register.None, index = Register.None;
        int scale = 1;
        ulong displacement = 0;
        var terms = inner.AsSpan();
        while (!terms.IsEmpty)
        {
            bool negative = terms[0] == '-';
            if (negative || terms[0] == '+') terms = terms[1..].TrimStart();
            int end = terms.IndexOfAny('+', '-');
            if (end < 0) end = terms.Length;
            string term = terms[..end].Trim().ToString();
            if (TryNumber(term, out ulong n))
                displacement = unchecked(negative ? displacement - n : displacement + n);
            else if (negative || !AddAddressRegister(term, ref bas, ref index, ref scale))
                return false;
            terms = terms[end..];
        }
        if (index is Register.RSP or Register.ESP || (bas is Register.RIP or Register.EIP && index != Register.None)
            || (bas != Register.None && index.IsGPR() && bas.GetSize() != index.GetSize())) return false;
        memory = new(bas, index, scale, displacement, width, segment);
        return true;
    }

    private static bool AddAddressRegister(string term, ref Register bas, ref Register index, ref int scale)
    {
        int star = term.IndexOf('*');
        if (star >= 0)
        {
            if (index != Register.None) return false;
            string left = term[..star].Trim(), right = term[(star + 1)..].Trim();
            if (!TryRegister(left, out var scaled)) { (left, right) = (right, left); if (!TryRegister(left, out scaled)) return false; }
            if (!TryNumber(right, out ulong n) || n is not (1 or 2 or 4 or 8) || !CanIndex(scaled)) return false;
            (index, scale) = (scaled, (int)n);
            return true;
        }
        if (!TryRegister(term, out var reg)) return false;
        if (bas == Register.None && (reg.IsGPR() && reg.GetSize() is 4 or 8 || reg is Register.RIP or Register.EIP))
        {
            bas = reg;
            return true;
        }
        if (index != Register.None || !CanIndex(reg)) return false;
        index = reg;
        return true;
    }

    private static bool CanIndex(Register register) => register.IsGPR() && register.GetSize() is 4 or 8
        || register is >= Register.XMM0 and <= Register.ZMM31;

    private static bool TrySegment(string text, out Register segment) =>
        TryRegister(text, out segment) && segment is >= Register.ES and <= Register.GS;

    private static bool TryRegister(string text, out Register register)
    {
        register = Register.None;
        if (text.Length == 0 || !char.IsAsciiLetter(text[0])) return false;
        if (text.Length is 3 or 4 && (text[0] is 'r' or 'R') && (text[^1] is 'b' or 'B')
            && int.TryParse(text.AsSpan(1, text.Length - 2), out int number) && number is >= 8 and <= 15)
            text = $"r{number}l";
        return Enum.TryParse(text, true, out register) && register != Register.None;
    }

    internal static bool TryNumber(string text, out ulong value)
    {
        var number = text.AsSpan().Trim();
        bool negative = !number.IsEmpty && number[0] == '-';
        if (!number.IsEmpty && (negative || number[0] == '+')) number = number[1..].TrimStart();
        var style = NumberStyles.None;
        if (number.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            number = number[2..]; style = NumberStyles.AllowHexSpecifier;
        }
        else if (number.EndsWith("h", StringComparison.OrdinalIgnoreCase))
        {
            number = number[..^1]; style = NumberStyles.AllowHexSpecifier;
        }
        if (!ulong.TryParse(number, style, CultureInfo.InvariantCulture, out value)) return false;
        if (negative && value > 0x8000_0000_0000_0000UL) return false;
        if (negative) value = unchecked(0UL - value);
        return true;
    }
}
