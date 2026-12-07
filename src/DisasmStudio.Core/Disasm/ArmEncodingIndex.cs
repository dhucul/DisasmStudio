using System.Globalization;
using System.Numerics;
using System.Text;
using DisasmStudio.Core.Formats;

namespace DisasmStudio.Core.Disasm;

/// <summary>Recognizes allocated encodings outside the detailed operand decoder.</summary>
internal static class ArmEncodingIndex
{
    private const string ResourceName = "DisasmStudio.Core.ArmEncodings.tsv";
    private static readonly Lazy<Form[][]> Forms = new(Load);

    private sealed record Form(uint Mask, uint Value, (uint Mask, uint Value)[] Excluded, string Mnemonic, string? Template)
    {
        public bool Matches(uint word)
        {
            if ((word & Mask) != Value) return false;
            foreach (var exclusion in Excluded)
                if ((word & exclusion.Mask) == exclusion.Value) return false;
            return true;
        }
    }

    public static ArmDecodedInstruction? Decode(Architecture architecture, uint word, int size)
    {
        int mode = architecture switch { Architecture.Arm64 => 0, Architecture.Arm => 1, Architecture.Thumb when size == 2 => 2, _ => 3 };
        int bucket = mode * 256 + (int)(word >> (size == 2 ? 8 : 24));
        foreach (var form in Forms.Value[bucket])
        {
            if (!form.Matches(word)) continue;
            var flow = form.Mnemonic switch
            {
                "ret" or "retaa" or "retab" or "eret" or "eretaa" or "eretab" or "retaasppc" or "retabsppc"
                    or "retaasppcr" or "retabsppcr" or "drps" => FlowKind.Ret,
                "blraa" or "blraaz" or "blrab" or "blrabz" => FlowKind.IndirectCall,
                "braa" or "braaz" or "brab" or "brabz" or "bxj" or "tbb" or "tbh" => FlowKind.IndirectJump,
                "brk" or "hlt" or "udf" or "bkpt" or "hvc" or "smc" or "svc"
                    or "dcps1" or "dcps2" or "dcps3" => FlowKind.Interrupt,
                _ => FlowKind.Seq,
            };
            if (architecture == Architecture.Arm && (word >> 28) < (uint)ArmCondition.Al
                && flow is FlowKind.IndirectJump or FlowKind.Ret or FlowKind.Interrupt)
                flow = FlowKind.CondJump;
            var instruction = new NeutralInsn(size, flow, null);
            if (form.Template is null)
                return new ArmDecodedInstruction(RawMnemonic(architecture, size), $"{Hex(word, size)}  // {form.Mnemonic}", instruction);

            string rendered = Render(form.Mnemonic, form.Template, word);
            int space = rendered.IndexOf(' ');
            return new ArmDecodedInstruction(space < 0 ? rendered : rendered[..space], space < 0 ? "" : rendered[(space + 1)..], instruction)
                with { Operation = form.Mnemonic };
        }
        return null;
    }

    private static string Render(string mnemonic, string template, uint word)
    {
        var text = new StringBuilder(mnemonic);
        for (int start = 0; start < template.Length;)
        {
            int opening = template.IndexOf('{', start);
            if (opening < 0) { text.Append(template.AsSpan(start)); break; }
            text.Append(template.AsSpan(start, opening - start));
            int end = template.IndexOf('}', opening);
            var field = template.AsSpan(opening + 1, end - opening - 1);
            int separator = field[2..].IndexOf(',') + 2;
            int lsb = int.Parse(field[2..separator], CultureInfo.InvariantCulture);
            int width = int.Parse(field[(separator + 1)..], CultureInfo.InvariantCulture);
            uint value = (word >> lsb) & ((1u << width) - 1);
            text.Append(field[0] switch
            {
                'c' => ArmBranchDecoder.A32Condition(value),
                'r' => ArmBranchDecoder.ArmRegister(value),
                'x' => ArmBranchDecoder.A64Register(value, true),
                'w' => ArmBranchDecoder.A64Register(value, false),
                'p' => ArmBranchDecoder.A64Register(value, true, stackPointer: true),
                'u' => ArmBranchDecoder.A64Register(value, false, stackPointer: true),
                _ => field[0] + value.ToString(CultureInfo.InvariantCulture),
            });
            start = end + 1;
        }
        return text.ToString().TrimEnd();
    }

    public static string RawMnemonic(Architecture architecture, int size) => architecture != Architecture.Thumb ? ".inst" : size == 2 ? ".inst.n" : ".inst.w";
    public static string Hex(uint word, int size) => size == 2 ? $"0x{word:x4}" : $"0x{word:x8}";

    private static Form[][] Load()
    {
        var buckets = new List<Form>[4 * 256];
        for (int i = 0; i < buckets.Length; i++) buckets[i] = [];
        using var stream = typeof(ArmEncodingIndex).Assembly.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidOperationException("The ARM encoding index is missing from the build.");
        using var reader = new StreamReader(stream);
        while (reader.ReadLine() is { } line)
        {
            if (line.StartsWith('#')) continue;
            var parts = line.Split('\t');
            int mode = parts[0] switch { "A64" => 0, "A32" => 1, "T16" => 2, "T32" => 3, _ => throw new InvalidDataException("Unknown ARM encoding mode.") };
            uint mask = ParseHex(parts[1]), value = ParseHex(parts[2]);
            var excluded = parts[3].Split(',', StringSplitOptions.RemoveEmptyEntries).Select(term =>
            {
                int separator = term.IndexOf(':');
                return (ParseHex(term.AsSpan(0, separator)), ParseHex(term.AsSpan(separator + 1)));
            }).ToArray();
            string? template = parts[5] switch { "-" => null, "~" => "", _ => parts[5] };
            var form = new Form(mask, value, excluded, parts[4], template);
            int shift = mode == 2 ? 8 : 24;
            uint highMask = mask >> shift, highValue = value >> shift;
            for (int high = 0; high < 256; high++)
                if ((high & highMask) == highValue) buckets[mode * 256 + high].Add(form);
        }
        return buckets.Select(bucket => bucket.OrderByDescending(form => BitOperations.PopCount(form.Mask))
            .ThenBy(form => form.Template is null).ToArray()).ToArray();
    }

    private static uint ParseHex(ReadOnlySpan<char> text) => uint.Parse(text, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
}
