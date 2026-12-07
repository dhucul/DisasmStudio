using System.Globalization;
using static DisasmStudio.Core.Disasm.X86.RegisterExtensions;

namespace DisasmStudio.Core.Disasm.X86;

internal enum RegisterBank : byte { None, Fixed, General, Vector, Segment, Control, Debug, Mmx, Fpu, Mask, Tile, Bounds }
internal enum Field : byte { None, Byte, Word, Dword, Qword, Operand, RelByte, RelWord, RelDword, Far, Address, RegisterNibble }

internal readonly record struct OperandForm(
    char Source, OpAccess Access, RegisterBank Bank, Register FixedRegister, int RegisterSize,
    int MemorySize, int BroadcastSize, bool SignExtend, char IndexVector, bool Mask, bool Zeroing, bool Rounding, bool Sae)
{
    internal const int Variable = -1, WSize = -2, VectorSize = -3, HalfVector = -4, QuarterVector = -5,
        DoubleVector = -6, AddressSize = -10, HalfVectorMemory = -11, QuarterVectorMemory = -12, WordOrDword = -13;

    private static int RegisterWidth(string type) => type switch
    {
        "rv" or "axv" => Variable,
        "ry" => WSize,
        "rz" => WordOrDword,
        "ra" => AddressSize,
        "xmm" or "xxx" => 16,
        "ymm" => 32,
        "zmm" => 64,
        "xy" or "xyz" => VectorSize,
        "xxy" => HalfVector,
        "xx" => QuarterVector,
        "yyz" => DoubleVector,
        _ => type.StartsWith('r') ? Number(type.AsSpan(1)) : 0
    };

    private static int Number(ReadOnlySpan<char> text)
    {
        int end = 0;
        while (end < text.Length && char.IsAsciiDigit(text[end])) end++;
        return end == 0 ? 0 : int.Parse(text[..end], CultureInfo.InvariantCulture) / 8;
    }

    private static int MemoryWidth(string type) => type switch
    {
        "mv" => Variable,
        "my" => WSize,
        "mxy" or "mxyz" => VectorSize,
        "mxxy" => HalfVectorMemory,
        "mxx" or "mxxx" => QuarterVectorMemory,
        "myyz" => DoubleVector,
        "m16_16" => 4,
        "m16_32" => 6,
        "m16_64" => 10,
        "m14_28" => -7,
        "m94_108" => -8,
        "m384" => 48,
        _ => type.Length > 1 && type.StartsWith('m') ? Number(type.AsSpan(1)) : 0,
    };

    internal static OperandForm Parse(string text)
    {
        var fields = text.Split(':');
        var source = fields[0][0];
        var access = fields[1] switch
        {
            "w" => OpAccess.Write, "x" => OpAccess.ReadWrite, "a" => OpAccess.None,
            "c" => OpAccess.CondWrite, "d" => OpAccess.CondRead, "q" => OpAccess.ReadCondWrite, "u" => OpAccess.CondReadWrite,
            "h" => OpAccess.NoMemAccess, _ => OpAccess.Read,
        };
        var parts = fields[2].Split('/');
        var type = parts[0];
        var decorators = fields.Length > 3 ? fields[3] : "";
        bool implicitMemory = type.Contains('(');
        string registerType = type.Split('@')[0];
        if (implicitMemory) type = type.Split('(')[0];
        string? memory = parts.FirstOrDefault(part => part.StartsWith('m') && part != "mm");
        if (type == "tmem") memory = "m"; // Tile configuration determines its size at run time.
        if (implicitMemory) memory = type;
        var bank = registerType switch
        {
            "axv" => RegisterBank.General,
            "sreg" => RegisterBank.Segment,
            "creg" => RegisterBank.Control,
            "dreg" => RegisterBank.Debug,
            "mm" => RegisterBank.Mmx,
            "sti" => RegisterBank.Fpu,
            "k" => RegisterBank.Mask,
            "tmm" => RegisterBank.Tile,
            "bnd" => RegisterBank.Bounds,
            "xmm" or "ymm" or "zmm" or "xy" or "xyz" or "xxx" or "xxy" or "xx" or "yyz" => RegisterBank.Vector,
            _ => RegisterBank.None,
        };
        Register register = Register.None;
        if (bank == RegisterBank.None && (registerType is "rv" or "ry" or "rz" or "ra" || registerType.Length > 1 &&
                registerType[0] == 'r' && char.IsAsciiDigit(registerType[1])))
            bank = RegisterBank.General;
        if (bank == RegisterBank.None && !implicitMemory && Enum.TryParse(type, true, out Register fixedRegister) && type != "1")
        {
            register = fixedRegister;
            bank = RegisterBank.Fixed;
        }
        char vectorIndex = '\0';
        if (type.StartsWith("vm"))
        {
            memory ??= "m" + new string(type.Skip(2).TakeWhile(char.IsAsciiDigit).ToArray());
            vectorIndex = type[^1];
        }
        if (implicitMemory) source = 'n';
        if (type == "1") source = '1';
        return new OperandForm(source, access, bank, register, RegisterWidth(registerType),
            memory is null ? -9 : MemoryWidth(memory), parts.Length > 2 && parts[2].StartsWith('b') ? Number(parts[2].AsSpan(1)) : 0,
            type.StartsWith("imms"), vectorIndex, decorators.Contains("{k"), decorators.Contains("z}"), decorators.Contains("{er}"), decorators.Contains("{sae}"));
    }

    internal Register ResolveRegister(int number, int registerWidth, bool rex) => Bank switch
    {
        RegisterBank.Fixed => FixedRegister,
        RegisterBank.General when number < 32 => General(number, registerWidth, rex),
        RegisterBank.Vector when number < 32 => Vector(number, registerWidth),
        RegisterBank.Mmx => At(Register.MM0, (number & 7)),
        RegisterBank.Fpu => At(Register.ST0, (number & 7)),
        RegisterBank.Mask when number < 8 => At(Register.K0, number),
        RegisterBank.Tile when number < 8 => At(Register.TMM0, number),
        RegisterBank.Bounds when number < 4 => At(Register.BND0, number),
        RegisterBank.Segment when number < 6 => At(Register.ES, number),
        RegisterBank.Control when number < 16 => At(Register.CR0, number),
        RegisterBank.Debug when number < 16 => At(Register.DR0, number),
        _ => Register.None,
    };
}

internal readonly record struct ApxForm(int Nd, int Nf, int Scc)
{
    internal static ApxForm Parse(string encoded)
    {
        var values = encoded.Split(',');
        return new(int.Parse(values[0], CultureInfo.InvariantCulture), int.Parse(values[1], CultureInfo.InvariantCulture),
            int.Parse(values[2], CultureInfo.InvariantCulture));
    }
}

internal readonly record struct ImplicitRegisterSet(Register[] Default, Register[][]? Variants = null)
{
    internal Register[] Resolve(int operandWidth, int addressWidth) => Variants is null ? Default
        : Variants[WidthIndex(operandWidth) * 3 + WidthIndex(addressWidth)];

    private static int WidthIndex(int width) => width switch { 2 => 0, 8 => 2, _ => 1 };
}

[Flags]
internal enum DecodeConstraint : byte
{
    None = 0, RequiresSib = 1, ForbidsZeroing = 2, FixedRegExtension = 4, MaskRegisterPair = 8, Forbids66 = 16,
}

internal readonly record struct EncodingConstraints(int ModMask, int AddressModes, int B, int EffectiveVl, DecodeConstraint Flags,
    int Disp8Scale)
{
    internal static EncodingConstraints Parse(string text)
    {
        var columns = text.Split(',');
        int N(int i) => int.Parse(columns[i], CultureInfo.InvariantCulture);
        return new(N(0), N(1), N(2), N(3), (DecodeConstraint)N(4), N(5));
    }
}

internal sealed record EncodingForm(
    int Modes, int Prefix, int W, int Lengths, int OperandSize, int AddressOverride, int TailMask,
    int Tail, int Mod, bool ModRm, bool Lock, Mnemonic Mnemonic, string Flow, RflagsBits FlagWrites,
    Field[] Fields, string Tuple, OperandForm[] Operands, ImplicitRegisterSet ImplicitWrites,
    ImplicitRegisterSet ImplicitReads, ApxForm? Apx, EncodingConstraints? Constraints)
{
    internal int Specificity => (Prefix > 0 ? 64 : 0) + (OperandSize > 0 ? 32 : 0) + (W == 1 ? 16 : 0)
        + (AddressOverride != 0 ? 8 : 0) + System.Numerics.BitOperations.PopCount((uint)TailMask)
        + (Mod != 0 ? 2 : 0) + (Prefix == 0 ? 1 : 0) + (Apx is not null ? 128 : 0)
        + (Constraints is { B: >= 0 } ? 2 : 0);

    internal int DisplacementScale(int family, int memoryWidth, bool broadcast) =>
        family == 2 && Apx is null
            ? !broadcast && Constraints is { Disp8Scale: > 0 } rules ? rules.Disp8Scale : Math.Max(1, memoryWidth)
            : 1;
}

internal static class EncodingTable
{
    private static readonly EncodingForm[]?[] Forms = Load();

    private static class DecodeIndex
    {
        internal static readonly OpcodeDecisionTable Decisions = new(Forms);
    }

    internal static ReadOnlySpan<EncodingForm> DecodeCandidates(in InstructionPrefix prefix, int opcode, int mode, int modrm) =>
        DecodeIndex.Decisions.Match(prefix, opcode, mode, modrm);

    private static readonly Lazy<ILookup<Mnemonic, (int Family, int Map, int Opcode, EncodingForm Form)>> Assemblable =
        new(() => Forms.SelectMany((bucket, index) => (bucket ?? [])
                .Select(form => (Family: index / 4096, Map: index / 256 % 16, Opcode: index % 256, Form: form)))
            .Where(entry => (entry.Form.Modes & 4) != 0
                && (entry.Family == 2 || entry.Family == 0 && entry.Map <= 1))
            .ToLookup(entry => entry.Form.Mnemonic));

    internal static IEnumerable<(int Family, int Map, int Opcode, EncodingForm Form)> ForAssembly(Mnemonic mnemonic) =>
        Assemblable.Value[mnemonic];

    private static EncodingForm[]?[] Load()
    {
        using var resource = typeof(EncodingTable).Assembly.GetManifestResourceStream("DisasmStudio.Core.X86Encodings.tsv")
            ?? throw new InvalidOperationException("The x86 encoding table is missing.");
        using var reader = new StreamReader(resource);
        var buckets = new List<EncodingForm>?[4 * 16 * 256];
        var registerSets = new Dictionary<string, ImplicitRegisterSet>();
        ImplicitRegisterSet Registers(string names)
        {
            if (!registerSets.TryGetValue(names, out var set))
                registerSets[names] = set = ParseRegisters(names);
            return set;
        }
        while (reader.ReadLine() is { } line)
        {
            if (line.Length == 0 || line[0] == '#') continue;
            var column = line.Split('\t');
            int N(int index) => int.Parse(column[index], CultureInfo.InvariantCulture);
            int start = (N(0) * 16 + N(1)) * 256 + N(2);
            var fields = column[18] == "-" ? [] : column[18].Split(',').Select(ParseField).ToArray();
            var operands = column[20] == "-" ? [] : column[20].Split(',').Select(OperandForm.Parse).ToArray();
            var form = new EncodingForm(N(4), N(5), N(6), N(7), N(8), N(9), N(10), N(11), N(12), N(13) != 0,
                N(14) != 0, Enum.Parse<Mnemonic>(column[15], true), column[16], (RflagsBits)N(17),
                fields, column[19], operands, Registers(column[21]), Registers(column.Length > 22 ? column[22] : "-"),
                column.Length > 23 && column[23] != "-" ? ApxForm.Parse(column[23]) : null,
                column.Length > 24 ? EncodingConstraints.Parse(column[24]) : null);
            for (int i = 0; i <= 255 - N(3); i++)
                (buckets[start + i] ??= []).Add(form);
        }
        return buckets.Select(bucket => bucket?.OrderByDescending(form => form.Specificity).ToArray()).ToArray();
    }

    private static ImplicitRegisterSet ParseRegisters(string names)
    {
        if (names == "-") return new([]);
        string[] parts = names.Split(',');
        Register[] ForWidth(int width, int addressWidth) => parts.Select(name => name switch
        {
            "axv" => General(0, width, false),
            "cxv" => General(1, width, false),
            "dxv" => General(2, width, false),
            "bxv" => General(3, width, false),
            "spv" => General(4, width, false),
            "bpv" => General(5, width, false),
            "axy" => General(0, Math.Max(4, width), false),
            "cxy" => General(1, Math.Max(4, width), false),
            "zax" => General(0, addressWidth, false),
            "zsi" => General(6, addressWidth, false),
            "zdi" => General(7, addressWidth, false),
            "dxy" => General(2, Math.Max(4, width), false),
            _ => Enum.TryParse(name, true, out Register register) ? register : Register.None,
        }).Where(register => register != Register.None).Distinct().ToArray();
        var dword = ForWidth(4, 4);
        if (!parts.Any(name => name is "axv" or "cxv" or "dxv" or "bxv" or "spv" or "bpv" or "axy" or "cxy" or "dxy" or "zax" or "zsi" or "zdi"))
            return new(dword);
        int[] sizes = [2, 4, 8];
        return new(dword, (from operand in sizes from address in sizes select ForWidth(operand, address)).ToArray());
    }

    private static Field ParseField(string name) => name switch
    {
        "ib" => Field.Byte,
        "iw" => Field.Word,
        "id" => Field.Dword,
        "iq" => Field.Qword,
        "iv" => Field.Operand,
        "cb" => Field.RelByte,
        "cw" => Field.RelWord,
        "cd" => Field.RelDword,
        "cp" => Field.Far,
        "moff" => Field.Address,
        "/is4" => Field.RegisterNibble,
        _ => throw new InvalidDataException($"Unknown x86 constant field {name}."),
    };
}
