using System.Globalization;
using DisasmStudio.Core.Disasm;

namespace DisasmStudio.Core.Analysis;

/// <summary>Assembles the instructions accepted by the x86/x64 patch editor.</summary>
public static class Patcher
{
    public readonly record struct AsmResult(byte[]? Bytes, string? Error)
    {
        public bool Ok => Bytes is not null;
    }

    public static byte[] Nop(int length)
    {
        var bytes = new byte[Math.Max(0, length)];
        Array.Fill(bytes, (byte)0x90);
        return bytes;
    }

    public static byte[] PadNop(byte[] code, int targetLen)
    {
        if (code.Length >= targetLen) return code;
        var bytes = Nop(targetLen);
        code.CopyTo(bytes, 0);
        return bytes;
    }

    /// <summary>Assemble instructions separated by semicolons or newlines at <paramref name="rip"/>.</summary>
    public static AsmResult Assemble(int bitness, ulong rip, string? text)
    {
        if (bitness is not (16 or 32 or 64)) return new(null, "expected 16-, 32- or 64-bit mode");
        if (string.IsNullOrWhiteSpace(text)) return new(null, "expected an instruction");
        var output = new X86PatchEncoder(bitness, rip);
        var lines = text.Split([';', '\n', '\r'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (lines.Length == 0) return new(null, "expected an instruction");
        foreach (string line in lines)
        {
            var parts = line.Split([' ', '\t'], 2, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            string name = parts[0].ToLowerInvariant();
            string[] operands = parts.Length == 1 ? [] : parts[1].Split(',', StringSplitOptions.TrimEntries);
            bool explicitEncoding = name.StartsWith('{') || name is "jmpabs" or "pushp" or "popp"
                || name == "jmp" && operands.Length == 1 && operands[0].StartsWith("abs ", StringComparison.OrdinalIgnoreCase);
            string? error = explicitEncoding ? output.Apx(line) : Encode(output, name, operands, line);
            if (error is not null && !explicitEncoding && bitness == 64)
                error = output.Apx(line);
            if (error is not null) return new(null, error);
        }
        return new(output.Finish(), null);
    }

    private static string? Encode(X86PatchEncoder output, string name, string[] operands, string line)
    {
        if (operands.Length == 0) return output.Implicit(name);
        if (operands.Length == 1)
        {
            if (TryAddress(operands[0], out ulong target) && output.Branch(name, target)) return null;
            return X86PatchEncoder.TryRegister(operands[0], out var register) ? output.Unary(name, register) : $"can't assemble: {line}";
        }
        if (operands.Length != 2 || !X86PatchEncoder.TryRegister(operands[0], out var dest)) return $"can't assemble: {line}";
        if (X86PatchEncoder.TryRegister(operands[1], out var src) && dest.Width == src.Width) return output.Binary(name, dest, src);
        return TryImmediate(operands[1], out long immediate) ? output.Immediate(name, dest, immediate) : $"can't assemble: {line}";
    }

    private static bool TryImmediate(string text, out long value)
    {
        bool parsed = DisasmStudio.Core.Disasm.X86.ApxPatchSyntax.TryNumber(text, out ulong bits);
        value = unchecked((long)bits);
        return parsed;
    }

    private static bool TryAddress(string text, out ulong value)
    {
        if (text.EndsWith("h", StringComparison.OrdinalIgnoreCase)) text = text[..^1];
        else if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) text = text[2..];
        return ulong.TryParse(text, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value);
    }
}
