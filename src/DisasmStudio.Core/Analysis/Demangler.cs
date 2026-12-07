using System.Runtime.InteropServices;
using System.Text;

namespace DisasmStudio.Core.Analysis;

/// <summary>
/// Demangles C++ symbol names to readable signatures. MSVC names (<c>?…</c>) go through the OS's
/// official <c>UnDecorateSymbolName</c>; Itanium names (<c>_Z…</c>, used by GCC/Clang/MinGW and ELF)
/// go through a compact managed demangler covering the common forms. Anything it can't parse is
/// returned unchanged, so the result is always either a clean name or the original. Results are cached.
/// </summary>
public static class Demangler
{
    private static readonly object _lock = new();
    private static readonly Dictionary<string, string> _cache = [];
    private const int MaxCacheEntries = 16_384;

    public static string Demangle(string name)
    {
        if (string.IsNullOrEmpty(name)) return name;
        bool msvc = name[0] == '?';
        bool itanium = name.StartsWith("_Z", StringComparison.Ordinal) || name.StartsWith("__Z", StringComparison.Ordinal);
        if (!msvc && !itanium) return name;

        lock (_lock)
        {
            if (_cache.TryGetValue(name, out var hit)) return hit;
            string result = (msvc ? Msvc(name) : Itanium(name)) ?? name;
            if (_cache.Count >= MaxCacheEntries) _cache.Clear();
            _cache[name] = result;
            return result;
        }
    }

    // ---- MSVC ----
    [DllImport("dbghelp.dll", CharSet = CharSet.Ansi, ExactSpelling = true)]
    private static extern int UnDecorateSymbolName(string name, StringBuilder output, int maxLen, uint flags);

    private static string? Msvc(string name)
    {
        if (!OperatingSystem.IsWindows()) return null;
        const uint flags = 0x0002 | 0x0004 | 0x0080 | 0x0200; // NO_MS_KEYWORDS|NO_FUNCTION_RETURNS|NO_ACCESS_SPECIFIERS|NO_MEMBER_TYPE
        try
        {
            var sb = new StringBuilder(4096);
            int n = UnDecorateSymbolName(name, sb, sb.Capacity, flags);
            string s = sb.ToString();
            return n > 0 && s.Length > 0 && s != name ? s : null;
        }
        catch { return null; }
    }

    // ---- Itanium ----
    private static string? Itanium(string name)
    {
        int start = name.StartsWith("__Z", StringComparison.Ordinal) ? 3 : 2;
        try
        {
            var p = new Itan(name, start);
            string n = p.Encoding();
            return string.IsNullOrEmpty(n) || p.Failed ? null : n;
        }
        catch { return null; }
    }

    /// <summary>A small recursive-descent Itanium demangler — common forms only; bails on the rest.</summary>
    private sealed class Itan(string s, int i)
    {
        private int _i = i;
        private const int MaxDepth = 64;
        private int _depth;
        private readonly List<string> _subs = [];
        public bool Failed { get; private set; }

        private char Cur => _i < s.Length ? s[_i] : '\0';

        public string Encoding()
        {
            string suffix = "";
            string name = Cur == 'N' ? Nested(out suffix)
                : s.AsSpan(_i).StartsWith("St", StringComparison.Ordinal) ? StandardName()
                : Unqualified();
            if (Cur == 'I' && !Failed)
            {
                _subs.Add(name);
                name += TemplateArgs();
            }
            if (Failed) return "";
            if (_i == s.Length) return suffix.Length == 0 ? name : Invalid();
            // Function template encodings include the return type before the parameter list.
            string result = name.EndsWith('>') ? Type() + " " : "";
            string arguments = Parameters();
            return result + name + "(" + arguments + ")" + suffix;
        }

        private string Parameters(bool insideFunctionType = false)
        {
            var args = new List<string>();
            while (_i < s.Length && !(insideFunctionType && Cur == 'E') && !Failed)
                args.Add(Type());
            if (args.Count == 1 && args[0] == "void") return "";
            if (args.Count == 0 || args.Contains("void")) return Invalid();
            return string.Join(", ", args);
        }

        private string Invalid()
        {
            Failed = true;
            return "";
        }

        private string StandardName()
        {
            _i += 2; // St <unqualified-name>
            return "std::" + Unqualified();
        }

        private string Nested(out string suffix)
        {
            _i++; // N [cv-qualifiers] [ref-qualifier] <prefix> <name> E
            bool restrict = Take('r'), vol = Take('V'), constant = Take('K');
            suffix = (constant ? " const" : "") + (vol ? " volatile" : "") + (restrict ? " restrict" : "")
                + (Take('R') ? " &" : Take('O') ? " &&" : "");
            string prefix = "", component = "";
            while (Cur != 'E' && _i < s.Length && !Failed)
            {
                bool substitution = Cur == 'S';
                if (Cur == 'I')
                {
                    if (prefix.Length == 0) return Invalid();
                    string args = TemplateArgs();
                    prefix += args;
                }
                else
                {
                    component = substitution ? Substitution() : Unqualified(component);
                    prefix = prefix.Length == 0 ? component : prefix + "::" + component;
                }
                // The complete function name is excluded from the substitution dictionary.
                if (!substitution && Cur != 'E') _subs.Add(prefix);
            }
            return prefix.Length > 0 && Take('E') ? prefix : Invalid();
        }

        private bool Take(char c)
        {
            if (Cur != c) return false;
            _i++;
            return true;
        }

        private string Unqualified(string? enclosingClass = null)
        {
            char c = Cur;
            if (c == 'C' && _i + 1 < s.Length && s[_i + 1] is '1' or '2' or '3') { _i += 2; return string.IsNullOrEmpty(enclosingClass) ? Invalid() : enclosingClass; }
            if (c == 'D' && _i + 1 < s.Length && s[_i + 1] is '0' or '1' or '2') { _i += 2; return string.IsNullOrEmpty(enclosingClass) ? Invalid() : "~" + enclosingClass; }
            if (char.IsAsciiDigit(c)) return SourceName();
            Failed = true;
            return "";
        }

        private string SourceName()
        {
            int digits = _i;
            while (char.IsAsciiDigit(Cur)) _i++;
            if (s[digits] == '0' || !int.TryParse(s.AsSpan(digits, _i - digits), out int length)
                || length > 3L * (s.Length - _i)) return Invalid();
            int start = _i;
            // The encoded length counts UTF-8 bytes. The managed input is UTF-16.
            while (length > 0 && _i < s.Length && Rune.TryGetRuneAt(s, _i, out var rune))
            {
                length -= rune.Utf8SequenceLength;
                _i += rune.Utf16SequenceLength;
            }
            return length == 0 ? s[start.._i] : Invalid();
        }

        private string TemplateArgs()
        {
            _i++; // I
            var args = new List<string>();
            while (Cur != 'E' && _i < s.Length && !Failed) args.Add(Type());
            return args.Count > 0 && Take('E') ? "<" + string.Join(", ", args) + ">" : Invalid();
        }

        private string Substitution()
        {
            _i++; // S
            switch (Cur)
            {
                case 't': _i++; return "std";
                case 's': _i++; return "std::string";
                case 'a': _i++; return "std::allocator";
                case 'b': _i++; return "std::basic_string";
                case 'i': _i++; return "std::istream";
                case 'o': _i++; return "std::ostream";
                case 'd': _i++; return "std::iostream";
            }
            int index = 0;
            if (Cur != '_')
            {
                int start = _i;
                while (Cur is (>= '0' and <= '9') or (>= 'A' and <= 'Z'))
                {
                    int digit = Cur <= '9' ? Cur - '0' : Cur - 'A' + 10;
                    if ((long)index * 36 + digit >= _subs.Count) return Invalid();
                    index = index * 36 + digit;
                    _i++;
                }
                if (_i == start) return Invalid();
                index++;
            }
            return Take('_') && index < _subs.Count ? _subs[index] : Invalid();
        }

        private string Type()
        {
            if (_depth >= MaxDepth) { Failed = true; return ""; }
            _depth++;
            try { return TypeCore(); }
            finally { _depth--; }
        }

        private string TypeCore()
        {
            char c = Cur;
            string type;
            bool templatePrefix = false;
            switch (c)
            {
                case 'P':
                    _i++;
                    type = Cur == 'F' ? FunctionType(pointer: true) : Type() + " *";
                    break;
                case 'R': _i++; type = Type() + " &"; break;
                case 'O': _i++; type = Type() + " &&"; break;
                case 'K': case 'V': case 'r':
                    _i++;
                    string qualifier = c == 'K' ? "const" : c == 'V' ? "volatile" : "restrict";
                    type = Qualified(Type(), qualifier);
                    break;
                case 'N':
                    type = Nested(out var suffix);
                    if (suffix.Length != 0) return Invalid();
                    break;
                case 'S':
                    if (s.AsSpan(_i).StartsWith("St", StringComparison.Ordinal))
                    {
                        type = StandardName();
                        templatePrefix = true;
                        break;
                    }
                    type = Substitution();
                    if (Cur != 'I') return type;
                    type += TemplateArgs();
                    break;
                case 'F': type = FunctionType(pointer: false); break;
                default:
                    if (char.IsAsciiDigit(c))
                    {
                        type = SourceName();
                        templatePrefix = true;
                        break;
                    }
                    string builtin = Builtin(c);
                    if (builtin.Length == 0) return Invalid();
                    _i++;
                    return builtin;
            }
            if (!Failed) _subs.Add(type);
            if (!Failed && templatePrefix && Cur == 'I')
            {
                type += TemplateArgs();
                if (!Failed) _subs.Add(type);
            }
            return type;
        }

        private static string Qualified(string type, string qualifier)
        {
            // A qualifier on a pointer belongs to its declarator, including function pointers.
            if (type.EndsWith('*') || type.EndsWith(" const", StringComparison.Ordinal)
                || type.EndsWith(" volatile", StringComparison.Ordinal) || type.EndsWith(" restrict", StringComparison.Ordinal))
                return type + " " + qualifier;
            int pointer = type.IndexOf(" (*", StringComparison.Ordinal);
            if (pointer >= 0 && type.EndsWith(')')) return type.Insert(pointer + 3, " " + qualifier);
            return qualifier + " " + type;
        }

        private string FunctionType(bool pointer)
        {
            _i++; // F <return-type> <parameter-types> E
            string result = Type();
            string args = Parameters(insideFunctionType: true);
            if (!Take('E') || Failed) return Invalid();
            string parameters = "(" + args + ")";
            string type = result + " " + parameters;
            if (!pointer) return type;
            _subs.Add(type); // the function type precedes the pointer type in the dictionary
            return result + " (*)" + parameters;
        }

        private static string Builtin(char c) => c switch
        {
            'v' => "void", 'b' => "bool", 'c' => "char", 'a' => "signed char", 'h' => "unsigned char",
            's' => "short", 't' => "unsigned short", 'i' => "int", 'j' => "unsigned int",
            'l' => "long", 'm' => "unsigned long", 'x' => "long long", 'y' => "unsigned long long",
            'n' => "__int128", 'o' => "unsigned __int128", 'f' => "float", 'd' => "double", 'e' => "long double",
            'w' => "wchar_t", 'z' => "...", 'D' => "", _ => "",
        };
    }
}
