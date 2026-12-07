namespace DisasmStudio.Core.Disasm;

/// <summary>Encodes the patch editor's instruction set using the x86 operand and displacement rules.</summary>
internal sealed class X86PatchEncoder(int bitness, ulong start)
{
    internal readonly record struct Register(int Number, int Width);
    private readonly record struct BinaryForm(byte RegisterOpcode, byte AccumulatorOpcode, int ImmediateGroup);
    private readonly record struct PointerReference(int Displacement, ulong Target);

    private static readonly Dictionary<string, Register> GeneralRegisters = Registers();

    private static readonly Dictionary<string, BinaryForm> Binaries = new(StringComparer.Ordinal)
    {
        ["add"] = new(0x01, 0x05, 0), ["or"] = new(0x09, 0x0D, 1), ["and"] = new(0x21, 0x25, 4),
        ["sub"] = new(0x29, 0x2D, 5), ["xor"] = new(0x31, 0x35, 6), ["cmp"] = new(0x39, 0x3D, 7),
        ["mov"] = new(0x89, 0, 0), ["test"] = new(0x85, 0xA9, 0),
    };

    private static readonly Dictionary<string, int> Conditions = new(StringComparer.Ordinal)
    {
        ["jo"] = 0, ["jno"] = 1, ["jb"] = 2, ["jc"] = 2, ["jnae"] = 2, ["jae"] = 3, ["jnb"] = 3, ["jnc"] = 3,
        ["je"] = 4, ["jz"] = 4, ["jne"] = 5, ["jnz"] = 5, ["jbe"] = 6, ["jna"] = 6, ["ja"] = 7, ["jnbe"] = 7,
        ["js"] = 8, ["jns"] = 9, ["jp"] = 10, ["jpe"] = 10, ["jnp"] = 11, ["jpo"] = 11,
        ["jl"] = 12, ["jnge"] = 12, ["jge"] = 13, ["jnl"] = 13, ["jle"] = 14, ["jng"] = 14, ["jg"] = 15, ["jnle"] = 15,
    };

    private readonly List<byte> _bytes = [];
    private readonly List<PointerReference> _pointers = [];

    private int _farJumpEnd = -1;

    public static bool TryRegister(string text, out Register register) => GeneralRegisters.TryGetValue(text, out register);

    public string? Apx(string line)
    {
        if (bitness != 64) return "APX assembly requires 64-bit mode";
        var bytes = X86.ApxPatchEncoder.Assemble(line, unchecked(start + (ulong)_bytes.Count), out var error);
        if (bytes is not null) _bytes.AddRange(bytes);
        return error;
    }

    public string? Implicit(string name)
    {
        switch (name)
        {
            case "nop": Add(0x90); break;
            case "ret": case "retn": Add(0xC3); break;
            case "int3": case "cc": Add(0xCC); break;
            case "leave": Add(0xC9); break;
            case "cdq": Prefix(32, 0); Add(0x99); break;
            case "cqo" when bitness == 64: Add(0x48); Add(0x99); break;
            case "cqo": return "cqo requires 64-bit mode";
            case "pause": Add(0xF3); Add(0x90); break;
            case "hlt": Add(0xF4); break;
            case "ud2": Add(0x0F); Add(0x0B); break;
            case "stc": Add(0xF9); break;
            case "clc": Add(0xF8); break;
            case "cld": Add(0xFC); break;
            case "std": Add(0xFD); break;
            case "cmc": Add(0xF5); break;
            default: return $"unsupported: {name}";
        }
        return null;
    }

    public bool Branch(string name, ulong target)
    {
        bool call = name == "call", jump = name == "jmp";
        int condition = -1;
        if (!call && !jump && !Conditions.TryGetValue(name, out condition)) return false;
        long relative = Relative(target, 2);
        if (!call && relative is >= sbyte.MinValue and <= sbyte.MaxValue)
        {
            Add(jump ? 0xEB : 0x70 + condition);
            Write(relative, 1);
            return true;
        }

        int width = bitness == 16 ? 2 : 4;
        relative = Relative(target, width + (condition < 0 ? 1 : 2));
        if (relative is >= int.MinValue and <= int.MaxValue)
        {
            if (condition >= 0) { Add(0x0F); Add(0x80 + condition); }
            else Add(call ? 0xE8 : 0xE9);
            Write(relative, width);
            return true;
        }

        // Long-mode branches beyond rel32 use a RIP-relative pointer after the instruction stream.
        // Conditional branches invert the condition to skip the indirect jump on fall-through.
        if (condition >= 0) { Add(0x70 + (condition ^ 1)); Add(6); }
        Add(0xFF);
        Add(call ? 0x15 : 0x25);
        _pointers.Add(new(_bytes.Count, target));
        Write(0, 4);
        if (jump) _farJumpEnd = _bytes.Count;
        return true;
    }

    public string? Unary(string name, Register operand)
    {
        if (!CanEncode(operand)) return InvalidRegister();
        if (name is "push" or "pop")
        {
            if (bitness == 64 && operand.Width != 64) return "push and pop require a 64-bit register in this mode";
            Prefix(bitness == 64 ? 32 : operand.Width, operand.Number);
            Add((name == "push" ? 0x50 : 0x58) + (operand.Number & 7));
            return null;
        }
        int group = name switch { "inc" => 0, "dec" => 1, "not" => 2, "neg" => 3, _ => -1 };
        if (group < 0) return $"unsupported: {name}";
        Prefix(operand.Width, operand.Number);
        if (group <= 1 && bitness != 64) Add(0x40 + group * 8 + operand.Number);
        else
        {
            Add(group <= 1 ? 0xFF : 0xF7);
            Add(ModRm(group, operand.Number));
        }
        return null;
    }

    public string? Binary(string name, Register dest, Register src)
    {
        if (!CanEncode(dest) || !CanEncode(src)) return InvalidRegister();
        if (!Binaries.TryGetValue(name, out var form)) return $"unsupported: {name}";
        Prefix(dest.Width, dest.Number, src.Number);
        Add(form.RegisterOpcode);
        Add(ModRm(src.Number, dest.Number));
        return null;
    }

    public string? Immediate(string name, Register dest, long immediate)
    {
        if (!CanEncode(dest)) return InvalidRegister();
        if (dest.Width == 32 && (immediate < int.MinValue || immediate > uint.MaxValue))
            return "immediate does not fit a 32-bit operand";
        if (dest.Width == 64 && name != "mov" && immediate is < int.MinValue or > int.MaxValue)
            return "immediate does not fit a sign-extended 32-bit operand";
        if (!Binaries.TryGetValue(name, out var form)) return $"unsupported: {name}";
        Prefix(dest.Width, dest.Number);
        if (name == "mov")
        {
            Add(0xB8 + (dest.Number & 7));
            Write(immediate, dest.Width / 8);
        }
        else if (dest.Number == 0)
        {
            Add(form.AccumulatorOpcode);
            Write(immediate, 4);
        }
        else
        {
            int bits = unchecked((int)immediate);
            bool test = name == "test";
            bool shortImmediate = !test && bits is >= sbyte.MinValue and <= sbyte.MaxValue;
            Add(test ? 0xF7 : shortImmediate ? 0x83 : 0x81);
            Add(ModRm(form.ImmediateGroup, dest.Number));
            Write(bits, shortImmediate ? 1 : 4);
        }
        return null;
    }

    public byte[] Finish()
    {
        if (_pointers.Count == 0) return _bytes.ToArray();
        // A returned call or an untaken conditional must resume after the literal pool.
        int skip = -1;
        if (_bytes.Count != _farJumpEnd)
        {
            Add(0xE9);
            skip = _bytes.Count;
            Write(0, 4);
        }
        while (((start + (ulong)_bytes.Count) & 7) != 0) Add(0xCC);
        foreach (var reference in _pointers)
        {
            ResolveDisplacement(reference.Displacement);
            Write(unchecked((long)reference.Target), 8);
        }
        if (skip >= 0) ResolveDisplacement(skip);
        return _bytes.ToArray();
    }

    private void ResolveDisplacement(int offset)
    {
        int displacement = _bytes.Count - offset - 4;
        for (int i = 0; i < 4; i++) _bytes[offset + i] = unchecked((byte)(displacement >> (i * 8)));
    }

    private bool CanEncode(Register register) => bitness == 64 || (register.Width == 32 && register.Number < 8);
    private string InvalidRegister() => $"register is unavailable in {bitness}-bit mode";

    private void Prefix(int width, int rm, int reg = 0)
    {
        if (bitness == 16) Add(0x66);
        if (bitness == 64)
        {
            int rex = (width == 64 ? 8 : 0) | ((reg & 8) >> 1) | ((rm & 8) >> 3);
            if (rex != 0) Add(0x40 | rex);
        }
    }

    private static int ModRm(int reg, int rm) => 0xC0 | ((reg & 7) << 3) | (rm & 7);

    private long Relative(ulong target, int length)
    {
        ulong delta = unchecked(target - (start + (ulong)_bytes.Count + (ulong)length));
        return bitness switch { 16 => unchecked((short)delta), 32 => unchecked((int)delta), _ => unchecked((long)delta) };
    }

    private void Add(int value) => _bytes.Add(unchecked((byte)value));

    private void Write(long value, int width)
    {
        for (int n = 0; n < width; n++) Add(unchecked((int)(value >> (n * 8))));
    }

    private static Dictionary<string, Register> Registers()
    {
        string[] dword = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
        string[] qword = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"];
        var result = new Dictionary<string, Register>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < 16; i++)
        {
            result.Add(i < 8 ? dword[i] : $"r{i}d", new(i, 32));
            result.Add(i < 8 ? qword[i] : $"r{i}", new(i, 64));
        }
        return result;
    }
}
