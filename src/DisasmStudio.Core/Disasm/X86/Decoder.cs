using static DisasmStudio.Core.Disasm.X86.RegisterExtensions;

namespace DisasmStudio.Core.Disasm.X86;

public abstract class CodeReader
{
    internal protected abstract int Peek(int offset);
    internal protected abstract void Advance(int length);
}

public sealed class ByteArrayCodeReader : CodeReader
{
    private readonly byte[] _bytes;
    private int _position;
    private readonly int _end;

    public ByteArrayCodeReader(byte[] bytes) : this(bytes, 0, bytes?.Length ?? 0) { }

    public ByteArrayCodeReader(byte[] bytes, int start, int length)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        if ((uint)start > (uint)bytes.Length) throw new ArgumentOutOfRangeException(nameof(start));
        if ((uint)length > (uint)(bytes.Length - start)) throw new ArgumentOutOfRangeException(nameof(length));
        _bytes = bytes;
        _position = start;
        _end = start + length;
    }

    internal protected override int Peek(int offset) => (uint)offset < (uint)(_end - _position) ? _bytes[_position + offset] : -1;
    internal protected override void Advance(int length) => _position += length;
}

/// <summary>Decodes up to 15 bytes, using the same instruction data for stream and image readers.</summary>
public sealed class Decoder
{
    public const int MaxInstructionLength = 15;
    private readonly int _bitness;
    private readonly int _mode;
    private readonly CodeReader _reader;

    private Decoder(int bitness, CodeReader reader)
    {
        if (bitness is not (16 or 32 or 64)) throw new ArgumentOutOfRangeException(nameof(bitness));
        _bitness = bitness;
        _mode = bitness == 64 ? 2 : bitness == 32 ? 1 : 0;
        _reader = reader ?? throw new ArgumentNullException(nameof(reader));
    }

    public ulong IP { get; set; }

    public static Decoder Create(int bitness, CodeReader reader) => new(bitness, reader);

    public void Decode(out Instruction instruction)
    {
        var cursor = new InstructionCursor(_reader);
        instruction = Decode(ref cursor);
        // Flat images use the execution mode's stack width independently of 66/67.
        if (instruction.Mnemonic is Mnemonic.Call or Mnemonic.Ret or Mnemonic.Retf or Mnemonic.Push or Mnemonic.Pop
            or Mnemonic.Pushf or Mnemonic.Pushfd or Mnemonic.Pushfq or Mnemonic.Popf or Mnemonic.Popfd or Mnemonic.Popfq
            or Mnemonic.Pusha or Mnemonic.Pushad or Mnemonic.Popa or Mnemonic.Popad or Mnemonic.Enter or Mnemonic.Leave
            or Mnemonic.Iret or Mnemonic.Iretd or Mnemonic.Iretq or Mnemonic.Uiret)
            instruction.ImplicitReadWriteRegister = General(4, _bitness / 8, false);
        instruction.IP = IP;
        instruction.Length = cursor.Length;
        _reader.Advance(cursor.Length);
        IP = instruction.NextIP;
    }

    private int OperandWidth(in InstructionPrefix p) => p.W != 0 ? 8 : (p.OperandOverride == (_bitness != 16) ? 2 : 4);

    private int AddressWidth(in InstructionPrefix p) => p.AddressOverride ? (_bitness == 32 ? 2 : 4) : _bitness / 8;

    internal static int Width(int size, int operandWidth, int vectorWidth, int w) => size switch
    {
        OperandForm.Variable => operandWidth,
        OperandForm.WordOrDword => Math.Min(4, operandWidth),
        OperandForm.WSize => w != 0 ? 8 : 4,
        OperandForm.VectorSize => vectorWidth,
        OperandForm.HalfVector => Math.Max(16, vectorWidth / 2),
        OperandForm.QuarterVector => Math.Max(16, vectorWidth / 4),
        OperandForm.DoubleVector => Math.Min(64, vectorWidth * 2),
        OperandForm.HalfVectorMemory => vectorWidth / 2,
        OperandForm.QuarterVectorMemory => vectorWidth / 4,
        -7 => operandWidth == 2 ? 14 : 28,
        -8 => operandWidth == 2 ? 94 : 108,
        _ => Math.Max(0, size),
    };

    private Instruction Decode(ref InstructionCursor cursor)
    {
        int opcode = OpcodeReader.Read(ref cursor, _bitness, out var prefix);
        if (cursor.Failed) return default;

        int operandWidth = OperandWidth(prefix);
        int addressWidth = AddressWidth(prefix);
        bool trailingOpcode = prefix.Family == 0 && prefix.Map == 1 && opcode == 0x0F && !prefix.Rex2;
        if (trailingOpcode)
        {
            var probe = cursor;
            int modrm = probe.Read();
            if (modrm < 0xC0)
            {
                var memory = new Instruction { AddressSize = addressWidth };
                ReadAddress(ref probe, prefix, modrm, '\0', 8, ref memory, out _, out _);
            }
            opcode = probe.Read();
            if (probe.Failed) { cursor = probe; return default; }
            prefix.Map = 15; // The 3DNow! opcode is after the addressing bytes.
        }
        if (prefix.Rex2 && prefix.Map == 0 && opcode == 0xA1)
            return DecodeAbsoluteJump(ref cursor, prefix, addressWidth);
        if (prefix.Family == 0 && TryDecodeBranchOrNop(ref cursor, prefix, opcode, operandWidth, addressWidth, out var special))
            return cursor.Failed ? default : special;
        if (prefix.Family == 0 && prefix.Map == 0 && opcode == 0xD7)
            return prefix.Lock ? default : DecodeXlat(prefix, addressWidth);

        int next = cursor.Peek();
        bool systemRegisterMove = prefix.Family == 0 && prefix.Map == 1 && opcode is >= 0x20 and <= 0x23;
        if (systemRegisterMove && next >= 0) next |= 0xC0; // MOV CR/DR ignores ModR/M.mod.
        foreach (var form in EncodingTable.DecodeCandidates(prefix, opcode, _mode, next))
        {
            if ((form.OperandSize != 0 && form.OperandSize != operandWidth)
                || (form.AddressOverride != 0 && !prefix.AddressOverride)
                || (prefix.Lock && !form.Lock))
                continue;

            // Opcode 90 with an extended register selects the accumulator XCHG form.
            if (prefix.Map == 0 && opcode == 0x90 && form.Mnemonic == Mnemonic.Nop && prefix.Rm != 0)
                continue;
            if (form.Mnemonic is Mnemonic.Prefetchit0 or Mnemonic.Prefetchit1 &&
                (addressWidth != 8 || (next & 0xC7) != 5))
                continue;
            if (form.Apx is { } apx)
            {
                if (!MatchesApx(prefix, apx, next)) continue;
            }
            else if (prefix.Family == 2 && next >= 0xC0 && (prefix.Index & 16) != 0)
                continue;
            if (prefix.Rex2 && form.Mnemonic is Mnemonic.Xsave or Mnemonic.Xsave64 or Mnemonic.Xsavec or Mnemonic.Xsavec64
                or Mnemonic.Xsaveopt or Mnemonic.Xsaveopt64 or Mnemonic.Xsaves or Mnemonic.Xsaves64
                or Mnemonic.Xrstor or Mnemonic.Xrstor64 or Mnemonic.Xrstors or Mnemonic.Xrstors64)
                continue;

            int vectorLength = prefix.VectorLength;
            bool rounding = form.Apx is null && prefix.Family == 2 && next >= 0xC0 && prefix.BroadcastOrRounding
                && Array.Exists(form.Operands, static op => op.Rounding || op.Sae);
            if (rounding && (form.Lengths & 4) != 0) vectorLength = form.Lengths == 15 ? 0 : 2;
            if ((form.Lengths & (1 << vectorLength)) == 0 || vectorLength == 3 && !rounding) continue;
            if (!MatchesOperands(form, prefix, next, addressWidth)) continue;
            if (form.Constraints is { } constraints)
            {
                if (constraints.EffectiveVl >= 0) vectorLength = constraints.EffectiveVl;
                if (!MatchesConstraints(constraints, prefix, next, addressWidth)) continue;
            }

            var attempt = cursor;
            int formWidth = form.Prefix == -2 && prefix.W == 0 && prefix.EncodedPrefix == 1 ? 2 : operandWidth;
            var instruction = ReadForm(ref attempt, prefix, opcode, form, formWidth, addressWidth, 16 << vectorLength,
                trailingOpcode, systemRegisterMove);
            if (attempt.Failed)
            {
                // Do not reinterpret a truncated, more specific form as a shorter instruction.
                cursor = attempt;
                return default;
            }
            if (instruction.IsInvalid) continue;
            cursor = attempt;
            return instruction;
        }
        return default;
    }

    private static bool MatchesApx(in InstructionPrefix p, ApxForm form, int modrm)
    {
        if (modrm >= 0xC0 && (p.Index & 16) != 0) return false;
        int payload = p.EvexP2;
        if (p.Map == 4 && (payload & 0xE0) != 0 || p.Map != 4 && (payload & 0xD0) != 0)
            return false;
        if (((payload >> 4) & 1) != form.Nd) return false;
        if (form.Scc >= 0) return (payload & 15) == form.Scc;
        return (payload & 3) == 0 && (form.Nf == 2 || ((payload >> 2) & 1) == form.Nf);
    }

    private static bool MatchesConstraints(EncodingConstraints form, in InstructionPrefix p, int modrm, int addressWidth)
    {
        int addressMode = addressWidth == 2 ? 1 : addressWidth == 4 ? 2 : 4;
        if ((form.AddressModes & addressMode) == 0 || (modrm >= 0 && (form.ModMask & (1 << (modrm >> 6))) == 0)
            || form.B >= 0 && p.BroadcastOrRounding != (form.B != 0)) return false;
        var flags = form.Flags;
        return (!flags.HasFlag(DecodeConstraint.RequiresSib) || modrm is >= 0 and < 0xC0 && (modrm & 7) == 4 && addressWidth > 2)
            && (!flags.HasFlag(DecodeConstraint.ForbidsZeroing) || !p.Zeroing)
            && (!flags.HasFlag(DecodeConstraint.FixedRegExtension) || p.Reg == 0)
            && (!flags.HasFlag(DecodeConstraint.Forbids66) || !p.OperandOverride);
    }

    private static bool MatchesOperands(EncodingForm form, in InstructionPrefix p, int modrm, int addressWidth)
    {
        bool registers = modrm >= 0xC0;
        bool usesV = false;
        bool vsib = false;
        bool mask = false;
        bool zeroing = false;
        bool supportsB = form.Constraints is { B: 1 };
        foreach (var operand in form.Operands)
        {
            usesV |= operand.Source == 'v';
            vsib |= operand.IndexVector != '\0';
            mask |= operand.Mask;
            zeroing |= operand.Zeroing && (operand.Source != 'm' || registers);
            supportsB |= registers ? operand.Rounding || operand.Sae : operand.BroadcastSize != 0;
            if (operand.Source != 'm') continue;
            if (registers && operand.Bank == RegisterBank.None || !registers && operand.MemorySize == -9) return false;
        }
        if (p.Lock && registers || form.Apx is null && (p.Mask != 0 && !mask || p.Zeroing && (p.Mask == 0 || !zeroing)
            || p.BroadcastOrRounding && !supportsB)) return false;
        if (p.Family != 0 && !usesV && (form.Apx is not { Scc: >= 0 })
            && (vsib ? (p.V & 15) != 0 : p.V != 0)) return false;
        return !vsib || addressWidth != 2 && modrm >= 0 && (modrm & 7) == 4 && !registers
            && (p.Family != 2 || p.Mask != 0 && !p.Zeroing);
    }

    private Instruction Start(in InstructionPrefix p, Mnemonic mnemonic, int addressWidth, int mandatory = -1) => new()
    {
        Mnemonic = mnemonic,
        SegmentPrefix = p.Segment,
        MemorySegment = p.Segment == Register.None || _bitness == 64 && p.Segment is not (Register.FS or Register.GS)
            ? Register.DS : p.Segment,
        AddressSize = addressWidth,
        MemoryIndexScale = 1,
        HasRepPrefix = p.Rep == 2 && (mandatory != 2 || mnemonic is Mnemonic.Montmul or Mnemonic.Xstore
            or Mnemonic.Xsha1 or Mnemonic.Xsha256 or Mnemonic.Xcryptecb or Mnemonic.Xcryptcbc
            or Mnemonic.Xcryptctr or Mnemonic.Xcryptcfb or Mnemonic.Xcryptofb),
        HasRepnePrefix = p.Rep == 3 && mandatory != 3,
        HasLockPrefix = p.Lock,
        UsesRex2 = p.Rex2,
        Mask = p.Mask == 0 ? Register.None : At(Register.K0, p.Mask),
        Zeroing = p.Zeroing,
    };

    private Instruction DecodeAbsoluteJump(ref InstructionCursor cursor, in InstructionPrefix p, int addressWidth)
    {
        if (p.W != 0 || p.Lock || p.Rep != 0 || p.OperandOverride || p.AddressOverride) return default;
        int offset = cursor.Length;
        ulong target = cursor.Read(8);
        if (cursor.Failed) return default;
        var instruction = Start(p, Mnemonic.Jmpabs, addressWidth);
        instruction.FlowControl = FlowControl.UnconditionalBranch;
        instruction.NearBranchTarget = target;
        instruction.Constants = new(0, 0, offset, 8, 0, 0);
        instruction.Add(new(OpKind.NearBranch64, OpAccess.Read, Value: target));
        return instruction;
    }

    private static readonly Register[] XlatWrites = [Register.AL];

    private Instruction DecodeXlat(in InstructionPrefix p, int addressWidth)
    {
        var instruction = Start(p, Mnemonic.Xlatb, addressWidth, p.Rep);
        instruction.MemoryBase = General(3, addressWidth, false);
        instruction.MemoryIndex = Register.AL;
        instruction.MemorySize = new(1);
        instruction.ImplicitWrites = XlatWrites;
        instruction.Add(new(OpKind.Memory, OpAccess.Read));
        return instruction;
    }

    private Instruction ReadForm(ref InstructionCursor cursor, in InstructionPrefix p, int opcode, EncodingForm form, int operandWidth,
        int addressWidth, int vectorWidth, bool trailingOpcode, bool systemRegisterMove)
    {
        var instruction = Start(p, form.Mnemonic, addressWidth, form.Prefix);
        bool vectorEvex = p.Family == 2 && form.Apx is null;
        // Validate unused vvvv in its encoded width. Only an actual register operand
        // is limited to the eight visible vector registers outside 64-bit mode.
        int sourceRegister = _bitness == 64 ? p.V : p.V & 7;
        if (form.Apx is { } apx)
        {
            instruction.UsesApxEvex = true;
            instruction.Mask = Register.None;
            instruction.Zeroing = false;
            instruction.SuppressesFlags = apx.Nf == 2 && (p.EvexP2 & 4) != 0;
        }
        instruction.RflagsModified = instruction.SuppressesFlags ? RflagsBits.None : form.FlagWrites;
        int implicitWidth = _bitness == 64 ? operandWidth : Math.Min(operandWidth, 4);
        if (_bitness == 64 && operandWidth != 2 && form.Mnemonic is Mnemonic.Enter or Mnemonic.Leave)
            implicitWidth = 8;
        if (form.Mnemonic is Mnemonic.Sysenter or Mnemonic.Sysexit or Mnemonic.Sysexitq or Mnemonic.Pconfig)
            implicitWidth = Math.Max(4, _bitness / 8);
        instruction.ImplicitWrites = form.ImplicitWrites.Resolve(implicitWidth, addressWidth);
        instruction.ImplicitReads = form.ImplicitReads.Resolve(implicitWidth, addressWidth);
        if (p.Rep != 0 && form.Mnemonic is Mnemonic.Ins or Mnemonic.Outs or Mnemonic.Movs or Mnemonic.Cmps
            or Mnemonic.Lods or Mnemonic.Stos or Mnemonic.Scas)
            instruction.ImplicitReadWriteRegister = General(1, addressWidth, false);
        int modrm = form.ModRm ? cursor.Read() : 0;
        if (systemRegisterMove) modrm |= 0xC0;
        if (p.Family == 0 && p.Map == 0 && opcode == 0x8E && (modrm >> 3 & 7) == 1)
            return default; // CS can be a source, never the destination of MOV.
        bool registerMode = modrm >= 0xC0;
        int dispOffset = 0, dispSize = 0;
        foreach (var operand in form.Operands)
        {
            if (operand.Source != 'm') continue;
            int size = Width(operand.MemorySize, operandWidth, vectorWidth, p.W);
            if (!registerMode && vectorEvex && p.BroadcastOrRounding && operand.BroadcastSize != 0)
            {
                instruction.BroadcastCount = size / operand.BroadcastSize;
                size = operand.BroadcastSize;
            }
            if (!registerMode)
            {
                instruction.MemorySize = new(size);
                ReadAddress(ref cursor, p, modrm, operand.IndexVector, form.DisplacementScale(p.Family, size, instruction.BroadcastCount != 0),
                    ref instruction, out dispOffset, out dispSize);
                if (operand.IndexVector != '\0')
                {
                    // Gather updates its destination as lanes complete. The index and the VEX
                    // vector mask must be distinct even when the operands have different widths.
                    if (operand.Access == OpAccess.Read)
                    {
                        int index = instruction.MemoryIndex.GetFullRegister() - Register.ZMM0;
                        int destination = ((modrm >> 3) & 7) | p.Reg;
                        if (index == destination || p.Family == 1 && (sourceRegister == index || sourceRegister == destination))
                            return default;
                    }
                    instruction.UpdatesMask = vectorEvex && operand.Access is OpAccess.Read or OpAccess.Write;
                }
            }
            break;
        }

        Span<ulong> constants = stackalloc ulong[2];
        Span<int> sizes = stackalloc int[2];
        Span<int> offsets = stackalloc int[2];
        int count = 0;
        foreach (var field in form.Fields)
        {
            int size = field switch
            {
                Field.Byte or Field.RelByte or Field.RegisterNibble => 1,
                Field.Word or Field.RelWord => 2,
                Field.Dword or Field.RelDword => 4,
                Field.Qword => 8,
                Field.Address => addressWidth,
                Field.Operand => Math.Min(4, operandWidth),
                Field.Far => operandWidth + 2,
                _ => 0,
            };
            int offset = cursor.Length;
            ulong value = cursor.Read(size);
            if (field == Field.Address)
            {
                dispOffset = offset;
                dispSize = size;
                instruction.MemoryDisplacement64 = value;
            }
            else if (count < constants.Length)
            {
                constants[count] = value;
                sizes[count] = size;
                offsets[count++] = offset;
            }
        }
        if (trailingOpcode) cursor.Read();

        ulong nextIP = IP + (uint)cursor.Length;
        if (instruction.IsIPRelativeMemoryOperand)
            instruction.MemoryDisplacement64 = MaskAddress(nextIP + instruction.MemoryDisplacement64, addressWidth);

        int constant = 0;
        int destinationWidth = operandWidth;
        foreach (var operand in form.Operands)
        {
            int regWidth = operand.RegisterSize == OperandForm.AddressSize ? addressWidth
                : Width(operand.RegisterSize, operandWidth, vectorWidth, p.W);
            Operand decoded;
            switch (operand.Source)
            {
                case 'm' when !registerMode:
                case 'a':
                    if (operand.Source == 'a') instruction.MemorySize = new(Width(operand.MemorySize, operandWidth, vectorWidth, p.W));
                    decoded = new(OpKind.Memory, operand.Access);
                    if (instruction.OpCount == 0 && instruction.MemorySize.Bytes != 0) destinationWidth = instruction.MemorySize.Bytes;
                    break;
                case 'n':
                    instruction.MemorySize = new(Width(operand.MemorySize, operandWidth, vectorWidth, p.W));
                    decoded = new(OpKind.ImplicitMemory, operand.Access);
                    break;
                case '1':
                    decoded = new(OpKind.Immediate8, operand.Access, Value: 1,
                        OmitFromSyntax: form.Apx is { Nd: 0 });
                    break;
                case 'd':
                    decoded = new(OpKind.DefaultFlags, OpAccess.Read, Value: (uint)p.EvexDefaultFlags);
                    break;
                case 'i':
                    if (constant >= count) return default;
                    if (form.Fields[constant] is Field.RelByte or Field.RelWord or Field.RelDword)
                    {
                        // XBEGIN sign-extends rel16 to EIP/RIP without truncating the fallback address.
                        int targetWidth = _bitness == 64 ? 8 : form.Mnemonic == Mnemonic.Xbegin ? 4 : operandWidth;
                        instruction.NearBranchTarget = MaskAddress(nextIP + SignExtend(constants[constant], sizes[constant]), targetWidth);
                        decoded = new(NearKind(targetWidth), operand.Access);
                    }
                    else
                    {
                        bool sign = operand.SignExtend || form.Fields[constant] == Field.Operand && destinationWidth == 8;
                        if (form.Mnemonic == Mnemonic.Push)
                        {
                            destinationWidth = operandWidth == 2 ? 2 : _bitness == 64 ? 8 : 4;
                            sign |= sizes[constant] < destinationWidth;
                        }
                        ulong raw = constants[constant];
                        if (form.Fields[constant] == Field.RegisterNibble) raw &= 15;
                        ulong value = sign ? SignExtend(raw, sizes[constant]) : raw;
                        decoded = new(ImmediateKind(sizes[constant], sign ? destinationWidth : 0, constant), operand.Access, Value: value);
                    }
                    constant++;
                    break;
                default:
                    int number = operand.Source switch
                    {
                        'o' => (opcode & 7) | p.Rm,
                        'r' => ((modrm >> 3) & 7) | p.Reg,
                        'm' => (modrm & 7) | (p.Family == 2 && operand.Bank == RegisterBank.Vector
                            ? (p.Rm & 8) | ((p.Index & 8) << 1) : p.Rm),
                        't' => modrm & 7,
                        'v' => sourceRegister,
                        's' => (int)(constants[count - 1] >> 4) & (_bitness == 64 ? 15 : 7),
                        _ => 0,
                    };
                    if (p.Rex2 && operand.Bank == RegisterBank.Vector) number &= 15;
                    if ((p.Rex2 || form.Apx != null) && operand.Bank is RegisterBank.Segment or RegisterBank.Mask or RegisterBank.Tile)
                        number &= 7;
                    if (p.Rex2 && (operand.Bank == RegisterBank.Control && number is not (0 or 2 or 3 or 4 or 8)
                        || operand.Bank == RegisterBank.Debug && number >= 8))
                        return default;
                    var register = operand.ResolveRegister(number, regWidth, p.HasRex);
                    if (register == Register.None) return default;
                    decoded = new(OpKind.Register, operand.Access, register,
                        IsX87StackTop: operand.Source == 'f' && register == Register.ST0);
                    if (instruction.OpCount == 0 && register.IsGPR()) destinationWidth = register.GetSize();
                    break;
            }
            if (instruction.ImplicitReadWriteRegister != Register.None)
            {
                if (decoded.Access == OpAccess.Write) decoded = decoded with { Access = OpAccess.CondWrite };
                else if (decoded.Kind == OpKind.ImplicitMemory) decoded = decoded with { Access = OpAccess.CondRead };
            }
            if (vectorEvex && p.Mask != 0 && !p.Zeroing && instruction.OpCount == 0)
            {
                // A merging writemask preserves the inactive destination lanes. For blends the
                // mask selects a source instead, and compare-to-mask clears inactive bits.
                if (decoded.Kind == OpKind.Memory && decoded.Access == OpAccess.Write)
                    decoded = decoded with { Access = OpAccess.CondWrite };
                else if (decoded.Register is >= Register.XMM0 and <= Register.ZMM31
                    && decoded.Access is OpAccess.Write or OpAccess.ReadWrite
                    && form.Mnemonic is not (Mnemonic.Vblendmpd or Mnemonic.Vblendmps or Mnemonic.Vpblendmb
                        or Mnemonic.Vpblendmw or Mnemonic.Vpblendmd or Mnemonic.Vpblendmq))
                    decoded = decoded with { Access = OpAccess.ReadCondWrite };
            }
            instruction.Add(decoded);
        }

        instruction.Constants = new(dispOffset, dispSize, count > 0 ? offsets[0] : 0, count > 0 ? sizes[0] : 0,
            count > 1 ? offsets[1] : 0, count > 1 ? sizes[1] : 0);
        if (form.Constraints is { Flags: var flags } && flags.HasFlag(DecodeConstraint.MaskRegisterPair))
        {
            int mask = instruction.Op0Register - Register.K0;
            if (mask is >= 0 and < 8)
                instruction.ImplicitWrites = [.. instruction.ImplicitWrites!, At(Register.K0, mask ^ 1)];
        }
        if (p.Family == 0 && p.Map == 0 && opcode is >= 0xD8 and <= 0xDF && form.TailMask == 255
            && instruction.OpCount == 2)
            instruction.OmitOperands = true; // Default ST(1) aliases still carry both register operands.
        if (vectorEvex && p.BroadcastOrRounding && registerMode)
        {
            if (form.Operands.Any(op => op.Rounding))
                instruction.Rounding = p.VectorLength switch { 0 => "rn-sae", 1 => "rd-sae", 2 => "ru-sae", _ => "rz-sae" };
            else if (form.Operands.Any(op => op.Sae)) instruction.Rounding = "sae";
        }
        if (form.Apx is { } apxForm && !SetApxMetadata(ref instruction, form, apxForm, p, opcode))
            return default;
        if (p.Rex2 && p.Map == 0 && opcode is >= 0x50 and <= 0x5F)
            instruction.HasStackAccelerationHint = p.W != 0;
        Classify(ref instruction, form, p, opcode, operandWidth);
        return instruction;
    }

    private static bool SetApxMetadata(ref Instruction instruction, EncodingForm form, ApxForm apx, in InstructionPrefix p, int opcode)
    {
        if (apx.Scc >= 0)
        {
            instruction.ConditionCode = apx.Scc switch { 10 => ConditionCode.t, 11 => ConditionCode.f,
                _ => (ConditionCode)(apx.Scc + 1) };
            int flags = p.EvexDefaultFlags;
            instruction.DefaultFlags = (RflagsBits)(((flags & 8) << 8) | ((flags & 4) << 5)
                | ((flags & 2) << 5) | (flags & 1));
            return true;
        }
        if (instruction.Mnemonic is Mnemonic.Push2 or Mnemonic.Push2P or Mnemonic.Pop2 or Mnemonic.Pop2P)
        {
            instruction.HasStackAccelerationHint = p.W != 0;
            if (instruction.Op0Register == Register.RSP || instruction.Op1Register == Register.RSP)
                return false;
            return instruction.Mnemonic is not (Mnemonic.Pop2 or Mnemonic.Pop2P)
                || instruction.Op0Register != instruction.Op1Register;
        }
        if (p.Map == 4 && opcode is >= 0x40 and <= 0x4F)
            instruction.ConditionCode = (ConditionCode)((opcode & 15) + 1);
        if (p.Map == 2 && opcode is >= 0xE0 and <= 0xEF)
            instruction.ConditionCode = (ConditionCode)((opcode & 15) + 1);
        instruction.HasNewDataDestination = apx.Nd != 0 && form.Operands.Length != 0 && form.Operands[0].Source == 'v';
        bool conditionalMove = p.Map == 4 && (opcode is >= 0x40 and <= 0x4F) && (p.EncodedPrefix is 0 or 1);
        instruction.ZeroExtendsDestination = instruction.Op0Register.IsGPR() && instruction.Op0Register.GetSize() < 8
            && (apx.Nd != 0 || conditionalMove);
        return true;
    }

    private static OpKind NearKind(int size) => size == 8 ? OpKind.NearBranch64 : size == 4 ? OpKind.NearBranch32 : OpKind.NearBranch16;

    private static OpKind ImmediateKind(int size, int signWidth, int index) => (size, signWidth) switch
    {
        (1, 2) => OpKind.Immediate8to16,
        (1, 4) => OpKind.Immediate8to32,
        (1, 8) => OpKind.Immediate8to64,
        (1, _) => index == 0 ? OpKind.Immediate8 : OpKind.Immediate8_2nd,
        (2, _) => OpKind.Immediate16,
        (4, 8) => OpKind.Immediate32to64,
        (4, _) => OpKind.Immediate32,
        _ => OpKind.Immediate64,
    };

    private static ulong MaskAddress(ulong address, int size) => size switch { 2 => (ushort)address, 4 => (uint)address, _ => address };
    internal static ulong SignExtend(ulong value, int size) => size switch
    {
        1 => unchecked((ulong)(sbyte)value),
        2 => unchecked((ulong)(short)value),
        4 => unchecked((ulong)(int)value),
        _ => value,
    };

    private void ReadAddress(ref InstructionCursor cursor, in InstructionPrefix p, int modrm, char vsib, int memoryWidth,
        ref Instruction instruction, out int offset, out int size)
    {
        int addressWidth = instruction.AddressSize;
        int mod = modrm >> 6, rm = modrm & 7;
        bool absolute = false;
        if (addressWidth == 2)
        {
            (instruction.MemoryBase, instruction.MemoryIndex) = rm switch
            {
                0 => (Register.BX, Register.SI), 1 => (Register.BX, Register.DI),
                2 => (Register.BP, Register.SI), 3 => (Register.BP, Register.DI),
                4 => (Register.SI, Register.None), 5 => (Register.DI, Register.None),
                6 when mod == 0 => (Register.None, Register.None),
                6 => (Register.BP, Register.None), _ => (Register.BX, Register.None),
            };
            absolute = rm == 6 && mod == 0;
        }
        else if (rm == 4)
        {
            int sib = cursor.Read(), index = (sib >> 3) & 7, bas = sib & 7;
            instruction.MemoryIndexScale = 1 << (sib >> 6);
            if (vsib != '\0')
            {
                int vectorWidth = vsib switch { 'z' => 64, 'y' => 32, _ => 16 };
                instruction.MemoryIndex = Vector(index | (p.Index & 8) | (p.Family == 2 ? p.V & 16 : 0), vectorWidth);
            }
            else if (index != 4 || p.Index != 0)
                instruction.MemoryIndex = General(index | p.Index, addressWidth, true);
            absolute = mod == 0 && bas == 5;
            if (!absolute) instruction.MemoryBase = General(bas | p.Rm, addressWidth, true);
        }
        else if (mod == 0 && rm == 5)
        {
            absolute = true;
            if (_bitness == 64) instruction.MemoryBase = addressWidth == 8 ? Register.RIP : Register.EIP;
        }
        else instruction.MemoryBase = General(rm | p.Rm, addressWidth, true);

        if (p.Segment == Register.None || _bitness == 64 && p.Segment is not (Register.FS or Register.GS))
            instruction.MemorySegment = instruction.MemoryBase.GetFullRegister() is Register.RBP or Register.RSP
                ? Register.SS : Register.DS;

        size = mod == 1 ? 1 : mod == 2 || absolute ? Math.Min(4, addressWidth) : 0;
        offset = size == 0 ? 0 : cursor.Length;
        ulong displacement = cursor.Read(size);
        if (!absolute || addressWidth == 8 || instruction.IsIPRelativeMemoryOperand)
            displacement = SignExtend(displacement, size);
        if (p.Family == 2 && mod == 1) displacement *= (uint)Math.Max(1, memoryWidth);
        instruction.MemoryDisplacement64 = MaskAddress(displacement, addressWidth);
    }

    private static readonly Register[] Count16 = [Register.CX];
    private static readonly Register[] Count32 = [Register.ECX];
    private static readonly Register[] Count64 = [Register.RCX];

    private static readonly Mnemonic[] Jumps =
    [
        Mnemonic.Jo, Mnemonic.Jno, Mnemonic.Jb, Mnemonic.Jae, Mnemonic.Je, Mnemonic.Jne, Mnemonic.Jbe, Mnemonic.Ja,
        Mnemonic.Js, Mnemonic.Jns, Mnemonic.Jp, Mnemonic.Jnp, Mnemonic.Jl, Mnemonic.Jge, Mnemonic.Jle, Mnemonic.Jg,
    ];

    private bool TryDecodeBranchOrNop(ref InstructionCursor cursor, in InstructionPrefix p, int opcode, int operandWidth, int addressWidth,
        out Instruction instruction)
    {
        instruction = default;
        if (p.Lock) return false;
        int targetWidth = _bitness == 64 ? 8 : operandWidth;
        int near = Math.Min(4, targetWidth);
        int displacement;
        Mnemonic mnemonic;
        FlowControl flow;
        ConditionCode condition = ConditionCode.None;
        if (p.Map == 0 && opcode is >= 0x70 and <= 0x7F || p.Map == 1 && opcode is >= 0x80 and <= 0x8F)
        {
            mnemonic = Jumps[opcode & 15];
            condition = (ConditionCode)((opcode & 15) + 1);
            flow = FlowControl.ConditionalBranch;
            displacement = p.Map == 0 ? 1 : near;
        }
        else if (p.Map == 0)
        {
            switch (opcode)
            {
                case 0xE8: (mnemonic, flow, displacement) = (Mnemonic.Call, FlowControl.Call, near); break;
                case 0xE9: (mnemonic, flow, displacement) = (Mnemonic.Jmp, FlowControl.UnconditionalBranch, near); break;
                case 0xEB: (mnemonic, flow, displacement) = (Mnemonic.Jmp, FlowControl.UnconditionalBranch, 1); break;
                case 0xE0: (mnemonic, flow, displacement) = (Mnemonic.Loopne, FlowControl.ConditionalBranch, 1); break;
                case 0xE1: (mnemonic, flow, displacement) = (Mnemonic.Loope, FlowControl.ConditionalBranch, 1); break;
                case 0xE2: (mnemonic, flow, displacement) = (Mnemonic.Loop, FlowControl.ConditionalBranch, 1); break;
                case 0xE3:
                    mnemonic = addressWidth == 8 ? Mnemonic.Jrcxz : addressWidth == 4 ? Mnemonic.Jecxz : Mnemonic.Jcxz;
                    (flow, displacement) = (FlowControl.ConditionalBranch, 1);
                    break;
                case 0xEA or 0x9A when _bitness != 64:
                    instruction = Start(p, opcode == 0xEA ? Mnemonic.Jmp : Mnemonic.Call, addressWidth, p.Rep);
                    instruction.FlowControl = opcode == 0xEA ? FlowControl.UnconditionalBranch : FlowControl.Call;
                    int offset = cursor.Length;
                    instruction.IsFarBranch = true;
                    instruction.FarBranchOffset = cursor.Read(operandWidth);
                    instruction.FarBranchSelector = (ushort)cursor.Read(2);
                    instruction.Constants = new(0, 0, offset, operandWidth, offset + operandWidth, 2);
                    instruction.Add(new(operandWidth == 2 ? OpKind.FarBranch16 : OpKind.FarBranch32, OpAccess.Read));
                    return true;
                case 0x90 when p.Rm == 0 || p.Rep == 2:
                    instruction = Start(p, p.Rep == 2 ? Mnemonic.Pause : Mnemonic.Nop, addressWidth, p.Rep);
                    return true;
                default: return false;
            }
        }
        else return false;

        instruction = Start(p, mnemonic, addressWidth, p.Rep);
        instruction.FlowControl = flow;
        instruction.ConditionCode = condition;
        if (p.Map == 0 && opcode is >= 0xE0 and <= 0xE3)
        {
            var counter = addressWidth switch { 2 => Count16, 4 => Count32, _ => Count64 };
            instruction.ImplicitReads = counter;
            if (opcode != 0xE3) instruction.ImplicitWrites = counter;
        }
        int position = cursor.Length;
        ulong delta = SignExtend(cursor.Read(displacement), displacement);
        instruction.NearBranchTarget = MaskAddress(IP + (uint)cursor.Length + delta, targetWidth);
        instruction.Constants = new(0, 0, position, displacement, 0, 0);
        instruction.Add(new(NearKind(targetWidth), OpAccess.Read));
        return true;
    }

    private static void Classify(ref Instruction instruction, EncodingForm form, in InstructionPrefix p, int opcode, int operandWidth)
    {
        var mnemonic = instruction.Mnemonic;
        if (p.Family == 0 && p.Map == 0)
        {
            if (opcode is 0x6C or 0x6D or 0x6E or 0x6F or >= 0xA4 and <= 0xA7 or >= 0xAA and <= 0xAF)
            {
                instruction.Mnemonic = (opcode, operandWidth) switch
                {
                    (0x6C, _) => Mnemonic.Insb, (0x6D, 2) => Mnemonic.Insw, (0x6D, _) => Mnemonic.Insd,
                    (0x6E, _) => Mnemonic.Outsb, (0x6F, 2) => Mnemonic.Outsw, (0x6F, _) => Mnemonic.Outsd,
                    (0xA4, _) => Mnemonic.Movsb, (0xA5, 2) => Mnemonic.Movsw, (0xA5, 8) => Mnemonic.Movsq, (0xA5, _) => Mnemonic.Movsd,
                    (0xA6, _) => Mnemonic.Cmpsb, (0xA7, 2) => Mnemonic.Cmpsw, (0xA7, 8) => Mnemonic.Cmpsq, (0xA7, _) => Mnemonic.Cmpsd,
                    (0xAA, _) => Mnemonic.Stosb, (0xAB, 2) => Mnemonic.Stosw, (0xAB, 8) => Mnemonic.Stosq, (0xAB, _) => Mnemonic.Stosd,
                    (0xAC, _) => Mnemonic.Lodsb, (0xAD, 2) => Mnemonic.Lodsw, (0xAD, 8) => Mnemonic.Lodsq, (0xAD, _) => Mnemonic.Lodsd,
                    (0xAE, _) => Mnemonic.Scasb, (0xAF, 2) => Mnemonic.Scasw, (0xAF, 8) => Mnemonic.Scasq, _ => Mnemonic.Scasd,
                };
            }
            if (opcode == 0x8B && instruction.Op0Register.GetSize() == 4) instruction.Code = Code.Mov_r32_rm32;
            if (mnemonic == Mnemonic.Jmp && opcode == 0xFF)
            {
                int size = instruction.Op0Kind == OpKind.Memory ? instruction.MemorySize.Bytes : instruction.Op0Register.GetSize();
                instruction.Code = size == 8 ? Code.Jmp_rm64 : size == 4 ? Code.Jmp_rm32 : Code.Other;
            }
        }
        if (p.Family == 0 && p.Map == 1 && opcode is >= 0x40 and <= 0x4F or >= 0x90 and <= 0x9F)
            instruction.ConditionCode = (ConditionCode)((opcode & 15) + 1);
        int countOperand = instruction.OpCount - 1;
        if (instruction.GetOpKind(countOperand) == OpKind.Immediate8
            && mnemonic is Mnemonic.Sal or Mnemonic.Shl or Mnemonic.Shr or Mnemonic.Sar or Mnemonic.Rol or Mnemonic.Ror
                or Mnemonic.Rcl or Mnemonic.Rcr or Mnemonic.Shld or Mnemonic.Shrd)
        {
            int size = instruction.Op0Kind == OpKind.Memory ? instruction.MemorySize.Bytes : instruction.Op0Register.GetSize();
            int count = (int)instruction.GetImmediate(countOperand) & (size == 8 ? 63 : 31);
            if (size is 1 or 2 && mnemonic is Mnemonic.Rcl or Mnemonic.Rcr) count %= size * 8 + 1;
            if (count == 0) instruction.RflagsModified = RflagsBits.None;
        }

        if (p.Family == 0 && p.Rep != 0 && instruction.Op0Kind == OpKind.Memory)
        {
            bool exchange = mnemonic == Mnemonic.Xchg || p.Lock;
            instruction.HasXacquirePrefix = p.Rep == 3 && exchange;
            instruction.HasXreleasePrefix = p.Rep == 2 && (exchange
                || p.Map == 0 && opcode is 0x88 or 0x89 or 0xC6 or 0xC7 && mnemonic == Mnemonic.Mov);
            if (instruction.HasXacquirePrefix) instruction.HasRepnePrefix = false;
            if (instruction.HasXreleasePrefix) instruction.HasRepPrefix = false;
        }

        if (mnemonic is Mnemonic.Lcall or Mnemonic.Ljmp)
        {
            instruction.IsFarBranch = true;
            instruction.Mnemonic = mnemonic == Mnemonic.Lcall ? Mnemonic.Call : Mnemonic.Jmp;
        }
        instruction.FlowControl = form.Flow switch
        {
            "call" => instruction.Op0Kind is OpKind.Memory or OpKind.Register ? FlowControl.IndirectCall : FlowControl.Call,
            "jump" => instruction.Op0Kind is OpKind.Memory or OpKind.Register ? FlowControl.IndirectBranch : FlowControl.UnconditionalBranch,
            "branch" => FlowControl.ConditionalBranch,
            "return" => FlowControl.Return,
            _ => mnemonic switch
            {
                Mnemonic.Int or Mnemonic.Int1 or Mnemonic.Int3 or Mnemonic.Into => FlowControl.Interrupt,
                Mnemonic.Ud0 or Mnemonic.Ud1 or Mnemonic.Ud2 or Mnemonic.Udb => FlowControl.Exception,
                Mnemonic.Syscall or Mnemonic.Sysenter or Mnemonic.Tdcall or Mnemonic.Seamcall => FlowControl.Call,
                Mnemonic.Sysret or Mnemonic.Sysretq or Mnemonic.Sysexit or Mnemonic.Sysexitq or Mnemonic.Uiret => FlowControl.Return,
                Mnemonic.Xbegin => FlowControl.ConditionalBranch,
                _ => FlowControl.Next,
            }
        };
    }
}
