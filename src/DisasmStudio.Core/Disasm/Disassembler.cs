using DisasmStudio.Core.Formats;
using DisasmStudio.Core.Disasm.X86;

namespace DisasmStudio.Core.Disasm;

/// <summary>Decodes one instruction at a VA — implemented by the static (file-backed) disassembler and
/// by the debugger's live (process-memory) disassembler, so the linear view can use either.</summary>
public interface IInstructionDecoder
{
    bool TryDecodeAt(ulong va, out Instruction instr);

    bool TryDecodeFlowAt(ulong va, out NeutralInsn instruction)
    {
        bool found = TryDecodeAt(va, out var native);
        instruction = found ? FlowAnalysis.Neutral(native) : default;
        return found;
    }
}

/// <summary>
/// A reusable x86 <see cref="CodeReader"/> over an image, repositioned per instruction via
/// <see cref="SetWindow"/>. Look up bytes in VA order so file padding and disjoint mappings
/// cannot supply an instruction tail. The decoder caps each instruction at 15 bytes.
/// Single-threaded use — create one per <see cref="Disassembler"/>.
/// </summary>
internal sealed class ImageWindowReader(IBinaryImage image) : CodeReader
{
    private ulong _start;
    private int _firstOffset;
    private int _lastIndex;
    private int _lastByte;

    public void SetWindow(ulong va, int offset)
    {
        _start = va;
        _firstOffset = offset;
        _lastIndex = -1;
    }

    internal protected override int Peek(int offset)
    {
        if (_lastIndex == offset) return _lastByte;
        int fileOffset = offset == 0 ? _firstOffset
            : (ulong)offset <= ulong.MaxValue - _start ? image.VaToOffset(_start + (uint)offset) : -1;
        _lastByte = fileOffset >= 0 ? image.ReadByteAtOffset(fileOffset) : -1;
        _lastIndex = offset;
        return _lastByte;
    }

    // Each TryDecodeAt opens a new window; the reader never streams between instructions.
    internal protected override void Advance(int length) { }
}

/// <summary>
/// Decodes a single instruction at any VA on demand, with one decoder + repositionable reader
/// (no per-instruction allocation). This is what lets the linear view decode only the rows on
/// screen over an arbitrarily large image. Not thread-safe.
/// </summary>
public sealed class Disassembler : IInstructionDecoder
{
    private readonly IBinaryImage _image;
    private readonly ImageWindowReader _reader;
    private readonly Decoder _decoder;

    public Disassembler(IBinaryImage image)
    {
        _image = image;
        _reader = new ImageWindowReader(image);
        _decoder = Decoder.Create(image.Bitness, _reader);
    }

    /// <summary>Decode the instruction at <paramref name="va"/>; false if unmapped or undecodable.</summary>
    public bool TryDecodeAt(ulong va, out Instruction instr)
    {
        int off = _image.VaToOffset(va);
        if (off < 0) { instr = default; return false; }
        return TryReadInstruction(off, va, out instr);
    }

    private bool TryReadInstruction(int offset, ulong va, out Instruction instruction)
    {
        _reader.SetWindow(va, offset);
        _decoder.IP = va;
        _decoder.Decode(out instruction);
        return !instruction.IsInvalid && instruction.Length > 0;
    }
}

/// <summary>Static helpers shared by the analysis passes and the views.</summary>
public static class FlowAnalysis
{
    internal static NeutralInsn Neutral(in Instruction instruction) => new(instruction.Length, instruction.FlowControl switch
    {
        FlowControl.ConditionalBranch => FlowKind.CondJump,
        FlowControl.UnconditionalBranch => FlowKind.Jump,
        FlowControl.IndirectBranch => FlowKind.IndirectJump,
        FlowControl.Call => FlowKind.Call,
        FlowControl.IndirectCall => FlowKind.IndirectCall,
        FlowControl.Return => FlowKind.Ret,
        FlowControl.Interrupt or FlowControl.Exception => FlowKind.Interrupt,
        _ => FlowKind.Seq,
    }, DirectBranchTarget(instruction));

    /// <summary>The target VA of a direct jmp/jcc/call, or null for indirect/non-branch flow.</summary>
    public static ulong? DirectBranchTarget(in Instruction instr) =>
        instr.FlowControl is FlowControl.Call or FlowControl.ConditionalBranch or FlowControl.UnconditionalBranch
            && instr.Op0Kind is OpKind.NearBranch16 or OpKind.NearBranch32 or OpKind.NearBranch64
            ? instr.NearBranchTarget
            : null;

    public static bool IsDirectCall(in Instruction instr) =>
        instr.FlowControl == FlowControl.Call &&
        instr.Op0Kind is OpKind.NearBranch16 or OpKind.NearBranch32 or OpKind.NearBranch64;

    public static bool IsBlockTerminator(in Instruction instr) => instr.FlowControl is
        FlowControl.UnconditionalBranch or FlowControl.ConditionalBranch or FlowControl.IndirectBranch
        or FlowControl.Return or FlowControl.Interrupt or FlowControl.Exception;

    internal static string? ImportedBranchName(IBinaryImage image, in Instruction ins)
    {
        if (ins.Mnemonic is not (Mnemonic.Call or Mnemonic.Jmp) || ins.Op0Kind != OpKind.Memory)
            return null;

        ulong slot = ins.IsIPRelativeMemoryOperand ? ins.IPRelativeMemoryAddress
            : ins.MemoryBase == Register.None && ins.MemoryIndex == Register.None ? ins.MemoryDisplacement64 : 0;
        return slot != 0 && image.ImportsByIatVa.TryGetValue(slot, out var import) ? import.Name : null;
    }

    private static bool IsImmediate(OpKind kind) => kind is
        OpKind.Immediate8 or OpKind.Immediate8_2nd or OpKind.Immediate16 or
        OpKind.Immediate32 or OpKind.Immediate64 or OpKind.Immediate8to16 or
        OpKind.Immediate8to32 or OpKind.Immediate8to64 or OpKind.Immediate32to64;

    /// <summary>Resolvable addresses an instruction references as data (memory operands / pushed offsets).</summary>
    public static void CollectDataRefs(in Instruction instr, IBinaryImage img, List<ulong> sink)
    {
        for (int i = 0; i < instr.OpCount; i++)
        {
            var kind = instr.GetOpKind(i);
            if (kind == OpKind.Memory)
            {
                if (instr.IsNop) continue;
                ulong addr;
                if (instr.IsIPRelativeMemoryOperand) addr = instr.IPRelativeMemoryAddress;
                else if (instr.MemoryBase == Register.None && instr.MemoryIndex == Register.None) addr = instr.MemoryDisplacement64;
                else
                {
                    // [base + index*scale + disp]: the displacement itself can be a table base —
                    // e.g. an indexed lookup `movzx eax,[ecx + table]`. Treat it as a data ref when it
                    // lands in mapped, non-code memory (a small struct offset won't be a mapped VA).
                    ulong disp = instr.MemoryDisplacement64;
                    if (disp != 0 && img.IsMappedVa(disp) && !img.IsExecutableVa(disp)) sink.Add(disp);
                    continue;
                }
                if (img.IsMappedVa(addr) || img.ImportsByIatVa.ContainsKey(addr)) sink.Add(addr);
            }
            else if (IsImmediate(kind))
            {
                // A mapped immediate is an address reference (e.g. `push offset str`). Keep executable
                // targets too: some builds put read-only string literals in .text, so excluding them
                // would drop the very references that let a string jump to its code.
                ulong val = instr.GetImmediate(i);
                if (img.IsMappedVa(val)) sink.Add(val);
            }
        }
    }
}
