using System.Globalization;
using DisasmStudio.Core.Disasm.X86;

namespace DisasmStudio.Core.Disasm;

/// <summary>Token classes used by the assembly listing and decompiler views.</summary>
public enum AsmTokenKind { Text, Mnemonic, Register, Number, Punctuation, Keyword, Prefix, Symbol, Type, Variable, Comment }

public readonly record struct AsmToken(string Text, AsmTokenKind Kind);

/// <summary>Formats Intel assembly and resolves operand addresses against the view's symbol names.</summary>
public sealed class AsmFormatter(IReadOnlyDictionary<ulong, string>? names = null)
{
    private static readonly string[] Mnemonics = Enum.GetNames<Mnemonic>().Select(name => name.ToLowerInvariant()).ToArray();
    private readonly List<AsmToken> _tokens = [];

    /// <summary>Format into reusable token runs, valid until the next call on this formatter.</summary>
    public IReadOnlyList<AsmToken> Format(in Instruction instruction)
    {
        _tokens.Clear();
        if (instruction.IsInvalid) return _tokens;
        if (instruction.HasXacquirePrefix) Prefix("xacquire");
        if (instruction.HasXreleasePrefix) Prefix("xrelease");
        if (instruction.HasNotrackPrefix) Prefix("notrack");
        if (instruction.HasLockPrefix) Prefix("lock");
        if (instruction.HasRepnePrefix) Prefix("repne");
        if (instruction.HasRepPrefix)
            Prefix(instruction.Mnemonic is Mnemonic.Cmpsb or Mnemonic.Cmpsw or Mnemonic.Cmpsd or Mnemonic.Cmpsq
                or Mnemonic.Scasb or Mnemonic.Scasw or Mnemonic.Scasd or Mnemonic.Scasq ? "repe" : "rep");
        if (instruction.SuppressesFlags) Prefix("{nf}");
        string name = instruction.Mnemonic switch
        {
            Mnemonic.Xlatb => "xlat",
            Mnemonic.Reservednop => "nop",
            Mnemonic.Push when instruction.HasStackAccelerationHint => "pushp",
            Mnemonic.Pop when instruction.HasStackAccelerationHint => "popp",
            _ => Mnemonics[(int)instruction.Mnemonic],
        };
        Write(name, AsmTokenKind.Mnemonic);
        if (instruction.DefaultFlags is { } flags)
        {
            Space();
            Write(FormatDefaultFlags(flags), AsmTokenKind.Keyword);
        }
        if (instruction.OmitOperands) return _tokens;

        int written = 0;
        for (int index = 0; index < instruction.OpCount; index++)
        {
            var op = instruction.GetOperand(index);
            if (op.OmitFromSyntax || op.Kind is OpKind.ImplicitMemory or OpKind.DefaultFlags
                || instruction.OpCount > 1 && IsStringOperation(instruction))
                continue;
            if (written++ != 0) Punctuation(",");
            Space();
            switch (op.Kind)
            {
                case OpKind.Register:
                    if (op.Register is >= Register.ST0 and <= Register.ST7)
                        Write(op.IsX87StackTop ? "st" : $"st({(int)op.Register - (int)Register.ST0})", AsmTokenKind.Register);
                    else RegisterName(op.Register);
                    break;
                case OpKind.Memory:
                    FormatMemory(instruction, index);
                    break;
                case OpKind.NearBranch16 or OpKind.NearBranch32 or OpKind.NearBranch64:
                    Address(instruction.NearBranchTarget);
                    break;
                case OpKind.FarBranch16 or OpKind.FarBranch32:
                    Number(instruction.FarBranchSelector, hex: true);
                    Punctuation(":");
                    Address(instruction.FarBranchOffset);
                    break;
                default:
                    if (names?.TryGetValue(op.Value, out var symbol) == true) Write(symbol, AsmTokenKind.Symbol);
                    else if (op.Kind is OpKind.Immediate8to16 or OpKind.Immediate8to32 or OpKind.Immediate8to64
                            or OpKind.Immediate32to64 && (long)op.Value < 0)
                    {
                        Punctuation("-");
                        Number(unchecked(0UL - op.Value));
                    }
                    else Number(op.Value);
                    break;
            }
            if (index == 0 && instruction.Mask != Register.None)
            {
                Punctuation("{"); RegisterName(instruction.Mask); Punctuation("}");
                if (instruction.Zeroing) Write("{z}", AsmTokenKind.Keyword);
            }
        }
        if (instruction.Rounding is { } rounding)
        {
            Punctuation(","); Space();
            Write("{" + rounding + "}", AsmTokenKind.Keyword);
        }
        return _tokens;
    }

    public string FormatText(in Instruction instruction) => string.Concat(Format(instruction).Select(token => token.Text));

    private static bool IsStringOperation(in Instruction instruction)
    {
        for (int i = 0; i < instruction.OpCount; i++)
            if (instruction.GetOpKind(i) == OpKind.ImplicitMemory) return true;
        return false;
    }

    private void FormatMemory(in Instruction instruction, int operand)
    {
        if (instruction.IsFarBranch)
        {
            Write("far", AsmTokenKind.Keyword);
            Space();
        }
        int size = instruction.MemorySize.Bytes;
        if (size != 0 && QualifyMemory(instruction, operand, size))
        {
            var qualifier = size switch
            {
                1 => "byte", 2 => "word", 4 => "dword", 6 => "fword", 8 => "qword",
                10 => "tbyte", 16 => "xmmword", 32 => "ymmword", 64 => "zmmword", _ => null,
            };
            if (qualifier is not null)
            {
                Write(qualifier, AsmTokenKind.Keyword);
                Space(); Write("ptr", AsmTokenKind.Keyword); Space();
            }
        }
        if (instruction.SegmentPrefix != Register.None && instruction.SegmentPrefix == instruction.MemorySegment)
        {
            RegisterName(instruction.SegmentPrefix);
            Punctuation(":");
        }
        Punctuation("[");
        var bas = instruction.MemoryBase;
        var index = instruction.Mnemonic == Mnemonic.Xlatb ? Register.None : instruction.MemoryIndex;
        if (instruction.IsIPRelativeMemoryOperand || bas == Register.None && index == Register.None)
            Address(instruction.MemoryDisplacement64);
        else
        {
            if (bas != Register.None) RegisterName(bas);
            if (index != Register.None)
            {
                if (bas != Register.None) Punctuation("+");
                RegisterName(index);
                if (instruction.MemoryIndexScale > 1 || bas == Register.None && index.IsGPR())
                {
                    Punctuation("*");
                    Number((ulong)instruction.MemoryIndexScale);
                }
            }
            ulong displacement = instruction.MemoryDisplacement64;
            if (displacement != 0)
            {
                if (names?.TryGetValue(displacement, out var name) == true)
                {
                    Punctuation("+");
                    Write(name, AsmTokenKind.Symbol);
                }
                else
                {
                    long signed = instruction.AddressSize switch { 2 => (short)displacement, 4 => (int)displacement, _ => (long)displacement };
                    Punctuation(signed < 0 ? "-" : "+");
                    Number(signed < 0 ? unchecked(0UL - (ulong)signed) : (ulong)signed);
                }
            }
        }
        Punctuation("]");
        if (instruction.BroadcastCount > 0)
            Write("{1to" + instruction.BroadcastCount.ToString(CultureInfo.InvariantCulture) + "}", AsmTokenKind.Keyword);
    }

    private static bool QualifyMemory(in Instruction instruction, int operand, int size)
    {
        if (instruction.Mnemonic is Mnemonic.Lea or Mnemonic.Xlatb || instruction.GetOpAccess(operand) == OpAccess.NoMemAccess)
            return false;
        if (instruction.BroadcastCount != 0) return true;
        for (int i = 0; i < instruction.OpCount; i++)
            if (i != operand && instruction.GetOpRegister(i).GetSize() == size) return false;
        return true;
    }

    private static readonly (RflagsBits Bit, string Name)[] DefaultFlagNames =
        [(RflagsBits.OF, "of"), (RflagsBits.SF, "sf"), (RflagsBits.ZF, "zf"), (RflagsBits.CF, "cf")];

    private static string FormatDefaultFlags(RflagsBits value) =>
        "{dfv=" + string.Join(",", DefaultFlagNames.Where(flag => (value & flag.Bit) != 0).Select(flag => flag.Name)) + "}";

    private void Address(ulong address)
    {
        if (names?.TryGetValue(address, out var name) == true) Write(name, AsmTokenKind.Symbol);
        else Number(address, hex: true);
    }

    private void Prefix(string prefix) { Write(prefix, AsmTokenKind.Prefix); Space(); }
    private void Space() => Write(" ", AsmTokenKind.Text);
    private void Punctuation(string value) => Write(value, AsmTokenKind.Punctuation);
    private void RegisterName(Register register) => Write(register.DisplayName(), AsmTokenKind.Register);
    private void Number(ulong value, bool hex = false) => Write(!hex && value < 10
        ? value.ToString(CultureInfo.InvariantCulture) : "0x" + value.ToString("x", CultureInfo.InvariantCulture), AsmTokenKind.Number);
    private void Write(string text, AsmTokenKind kind) => _tokens.Add(new(text, kind));
}
