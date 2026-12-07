using System.Numerics;
using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Formats;
using DisasmStudio.Core.Disasm.X86;

namespace DisasmStudio.Core.Analysis;

/// <summary>
/// Marks which bytes of the executable sections are covered by a decoded instruction, as a packed
/// word bitmap (one bit per byte) so coverage is proportional to code size and gaps can be skipped 64
/// bits at a time. Drives the code/data classifier and the gap function-start scan.
/// </summary>
public sealed class CodeBitmap
{
    private readonly ulong[] _start;
    private readonly ulong[] _end;
    private readonly ulong[][] _words;
    private readonly ulong[][]? _instructionStarts;
    private readonly HashSet<ulong> _noReturnFalls = [];
    private readonly HashSet<ulong> _discardedReturnCalls = [];
    private readonly HashSet<ulong> _infeasibleFalls = [];
    private readonly Dictionary<ulong, uint> _conditionedStarts = [];
    private readonly Dictionary<ulong, int> _unreachableInstructions = [];
    private readonly Dictionary<ulong, ulong>? _transferSources;

    internal XrefDatabase? Xrefs { get; init; }

    public CodeBitmap(IBinaryImage image) : this(image, trackInstructionStarts: false)
    {
    }

    internal CodeBitmap(IBinaryImage image, bool trackInstructionStarts, bool trackTransfers = false)
    {
        if (trackTransfers) _transferSources = [];
        // Coverage belongs to a virtual address, even when two sections describe it.
        // Keep touching sections separate so an instruction is still bounded by its section.
        var regions = new List<(ulong Start, ulong End)>();
        foreach (var section in image.Sections.Where(s => s.IsExecutable && s.FileSize > 0).OrderBy(s => s.StartVa))
        {
            ulong size = (ulong)section.FileSize;
            if (section.VirtualSize > 0) size = Math.Min(size, section.VirtualSize);
            ulong end = checked(section.StartVa + size);
            if (regions.Count > 0 && section.StartVa < regions[^1].End)
                regions[^1] = (regions[^1].Start, Math.Max(regions[^1].End, end));
            else
                regions.Add((section.StartVa, end));
        }
        _start = regions.Select(r => r.Start).ToArray();
        _end = regions.Select(r => r.End).ToArray();
        _words = regions.Select(r => new ulong[((r.End - r.Start - 1) >> 6) + 1]).ToArray();
        if (trackInstructionStarts) _instructionStarts = _words.Select(words => new ulong[words.Length]).ToArray();
    }

    private int RegionOf(ulong va)
    {
        int index = Array.BinarySearch(_start, va);
        if (index < 0) index = ~index - 1;
        return index >= 0 && va < _end[index] ? index : -1;
    }

    /// <summary>Mark <paramref name="len"/> bytes from <paramref name="va"/> as code.</summary>
    public void Mark(ulong va, int len)
    {
        int r = RegionOf(va);
        if (r < 0) return;
        long span = (long)(_end[r] - _start[r]);
        long i = (long)(va - _start[r]);
        long e = Math.Min(i + len, span);
        var w = _words[r];
        if (i < e && _instructionStarts is not null)
            _instructionStarts[r][i >> 6] |= 1UL << (int)(i & 63);
        for (long k = i; k < e; k++) w[k >> 6] |= 1UL << (int)(k & 63);
    }

    public bool IsCode(ulong va) => Contains(va, _words);

    internal bool IsInstructionStart(ulong va) => Contains(va, _instructionStarts ?? _words);

    internal void RecordTransfer(ulong source, ulong destination)
    {
        if (_transferSources is not null && RegionOf(destination) >= 0)
            _transferSources.TryAdd(destination, source);
    }

    internal ulong? TransferSource(ulong destination) =>
        _transferSources is not null && _transferSources.TryGetValue(destination, out ulong source) ? source : null;

    internal ulong ExecutableByteLimit(ulong va)
    {
        int region = RegionOf(va);
        return region >= 0 ? _end[region] : va;
    }

    private bool Contains(ulong va, ulong[][] words)
    {
        int r = RegionOf(va);
        if (r < 0) return false;
        long i = (long)(va - _start[r]);
        long wi = i >> 6;
        if (wi >= words[r].LongLength) return false;   // beyond the bitmap (the word array is clamped for a >2 GB section)
        return (words[r][wi] & (1UL << (int)(i & 63))) != 0;
    }

    internal void MarkNoReturnFall(ulong va) => _noReturnFalls.Add(va);

    internal IReadOnlyCollection<ulong> DiscardedReturnCalls => _discardedReturnCalls;

    internal void MarkDiscardedReturnCall(ulong site, ulong fall)
    {
        _discardedReturnCalls.Add(site);
        MarkNoReturnFall(fall);
    }

    internal bool SuppressSpeculativeFallthrough(ulong va) =>
        _noReturnFalls.Contains(va) || _infeasibleFalls.Contains(va);

    internal void MarkInfeasibleFall(ulong va) => _infeasibleFalls.Add(va);

    internal void MarkFeasibleFall(ulong va) => _infeasibleFalls.Remove(va);

    internal uint WidenFlagStates(ulong va, uint incoming)
    {
        if (!_conditionedStarts.TryGetValue(va, out uint prior)) return 0;
        uint merged = prior | incoming;
        return merged != prior ? merged : 0;
    }

    internal void MarkConditionedStart(ulong va, uint states) => _conditionedStarts[va] = states;

    internal void ClearConditionedStart(ulong va) => _conditionedStarts.Remove(va);

    internal bool TryGetUnreachableInstruction(ulong va, out int length) =>
        _unreachableInstructions.TryGetValue(va, out length);

    internal void MarkUnreachableInstruction(ulong va, int length) =>
        _unreachableInstructions.TryAdd(va, length);

    /// <summary>Next code byte at/after <paramref name="va"/>, else <paramref name="limit"/>.</summary>
    public ulong NextCode(ulong va, ulong limit) => Scan(va, limit, _words, set: true);

    internal ulong NextInstructionStart(ulong va, ulong limit) =>
        Scan(va, limit, _instructionStarts ?? _words, set: true);

    /// <summary>Next non-code (gap) byte at/after <paramref name="va"/>, else <paramref name="limit"/>.</summary>
    public ulong NextGap(ulong va, ulong limit) => Scan(va, limit, _words, set: false);

    private ulong Scan(ulong va, ulong limit, ulong[][] words, bool set)
    {
        int r = RegionOf(va);
        if (r < 0) return limit;
        long span = (long)(_end[r] - _start[r]);
        long i = Math.Max(0, (long)(va - _start[r]));
        var w = words[r];
        if (limit <= va) return limit;
        long stop = (long)Math.Min((ulong)span, limit - _start[r]);
        while (i < stop)
        {
            int wi = (int)(i >> 6);
            ulong word = (set ? w[wi] : ~w[wi]) & (~0UL << (int)(i & 63));
            if (word != 0)
            {
                long idx = ((long)wi << 6) + BitOperations.TrailingZeroCount(word);
                return idx < stop ? _start[r] + (ulong)idx : limit;
            }
            i = ((long)wi + 1) << 6;
        }
        return limit;
    }
}

/// <summary>
/// Recursive-descent code discovery. From legitimate roots (entry, exports, symbols, .pdata functions,
/// jump tables, and code pointers in data) it follows real control flow, marking reachable instructions.
/// A follow-up gap scan finds functions the roots miss — chiefly indirectly-called functions, which on a
/// CET build begin with <c>endbr64</c> — by recognising prologues in the unmarked gaps and descending
/// from them. Unmarked bytes remain in the data view until the analysis has enough evidence to classify them as code.
/// </summary>
public static class CodeMap
{
    private static readonly uint LogicalFlagStates = JccEval.TakenMask(ConditionCode.ae) & JccEval.TakenMask(ConditionCode.no);
    private static readonly uint ZeroResultFlagStates = LogicalFlagStates & JccEval.TakenMask(ConditionCode.ns)
        & JccEval.TakenMask(ConditionCode.e) & JccEval.TakenMask(ConditionCode.p);

    public static CodeBitmap Compute(IBinaryImage image, IEnumerable<ulong> seeds,
        IReadOnlyDictionary<ulong, ulong[]> jumpTables, CancellationToken token = default) =>
        Compute(image, seeds, jumpTables, null, token);

    public static CodeBitmap Compute(IBinaryImage image, IEnumerable<ulong> seeds,
        IReadOnlyDictionary<ulong, ulong[]> jumpTables, NoReturnInfo? noReturn,
        CancellationToken token = default) => Compute(image, seeds, jumpTables, noReturn, token, null);

    internal static CodeBitmap Compute(IBinaryImage image, IEnumerable<ulong> seeds,
        IReadOnlyDictionary<ulong, ulong[]> jumpTables, NoReturnInfo? noReturn,
        CancellationToken token, Action<ulong, ulong[]>? recordSwitch, HashSet<ulong>? fixups = null,
        XrefDatabase? xrefs = null, bool trackTransfers = false)
    {
        var code = new CodeBitmap(image, trackInstructionStarts: true, trackTransfers: trackTransfers) { Xrefs = xrefs };
        new X86DisassemblyEngine(image, code, jumpTables, noReturn, recordSwitch, pointerFixups: fixups)
            .Discover(seeds, token);
        return code;
    }

    internal static void RecoverPointerRoots(IBinaryImage image, CodeBitmap code, IReadOnlyCollection<ulong> seeds,
        IReadOnlyDictionary<ulong, ulong[]> jumpTables, NoReturnInfo? noReturn, CancellationToken token,
        Action<ulong, ulong[]>? recordSwitch, HashSet<ulong>? fixups)
    {
        if (seeds.Count != 0)
            new X86DisassemblyEngine(image, code, jumpTables, noReturn, recordSwitch, pointerFixups: fixups)
                .Discover(seeds, token);
    }

    internal static bool RecoverTableBranches(IBinaryImage image, CodeBitmap code, Disassembler dis,
        IReadOnlyDictionary<ulong, ulong[]> jumpTables, NoReturnInfo noReturn, CancellationToken token,
        Action<ulong, ulong[]> recordSwitch, EmbeddedPointerTables tables, HashSet<ulong>? fixups)
    {
        if (fixups is null || tables.IsEmpty) return false;

        // Gap recovery can accept a thunk without following its jump past the
        // original candidate. Independent relocated tables can establish that
        // this already decoded jump is an entry, without guessing fallthroughs.
        var firstTableByThunk = new Dictionary<ulong, ulong>();
        var targets = new HashSet<ulong>();
        foreach (ulong slot in fixups.Order())
        {
            if (token.IsCancellationRequested) return false;
            if (tables.AtOrAfter(slot) is not { } table || table.Start > slot
                || table.End - table.Start < 3UL * EmbeddedPointerTables.EntrySize
                || (slot - table.Start) % EmbeddedPointerTables.EntrySize != 0
                || image.ReadBytesAtVa(slot, EmbeddedPointerTables.EntrySize) is not { Length: 4 } bytes)
                continue;
            ulong thunk = BitConverter.ToUInt32(bytes);
            if (!code.IsInstructionStart(thunk) || !dis.TryDecodeAt(thunk, out var jump)
                || jump.FlowControl != FlowControl.UnconditionalBranch
                || FlowAnalysis.DirectBranchTarget(jump) is not ulong target || !image.IsExecutableVa(target)
                || code.IsInstructionStart(target)
                || tables.Contains(target) || !dis.TryDecodeAt(target, out var destination)
                || SplitsRelocatedField(destination, fixups)) continue;

            if (!firstTableByThunk.TryGetValue(thunk, out ulong firstTable))
                firstTableByThunk.Add(thunk, table.Start);
            else if (firstTable != table.Start && targets.Add(target))
                code.RecordTransfer(thunk, target);
        }

        if (targets.Count == 0) return false;
        new X86DisassemblyEngine(image, code, jumpTables, noReturn, recordSwitch, tables, fixups, fixups)
            .Discover(targets, token);
        return targets.Any(code.IsInstructionStart);
    }

    /// <summary>Scan the unmarked .text gaps for function prologues, descend from them, and return the
    /// new function starts found (so they can be listed and named).</summary>
    public static List<ulong> GapScan(IBinaryImage image, CodeBitmap code,
        IReadOnlyDictionary<ulong, ulong[]> jumpTables, CancellationToken token = default) =>
        GapScan(image, code, jumpTables, null, token);

    public static List<ulong> GapScan(IBinaryImage image, CodeBitmap code,
        IReadOnlyDictionary<ulong, ulong[]> jumpTables, NoReturnInfo? noReturn,
        CancellationToken token = default) => GapScan(image, code, jumpTables, noReturn, token, null);

    internal static List<ulong> GapScan(IBinaryImage image, CodeBitmap code,
        IReadOnlyDictionary<ulong, ulong[]> jumpTables, NoReturnInfo? noReturn,
        CancellationToken token, Action<ulong, ulong[]>? recordSwitch, EmbeddedPointerTables? pointerTables = null,
        HashSet<ulong>? fixups = null)
    {
        var dis = new Disassembler(image);
        var seeds = new List<ulong>();
        var one = new ulong[1];
        foreach (var sec in image.Sections.Where(s => s.IsExecutable && s.FileSize > 0).OrderBy(s => s.StartVa))
        {
            ulong end = sec.StartVa + (sec.VirtualSize > 0 ? Math.Min(sec.VirtualSize, (ulong)sec.FileSize) : (ulong)sec.FileSize);
            ulong va = sec.StartVa;
            bool suppressLinearRecovery = false;
            while (va < end)
            {
                if (token.IsCancellationRequested) break;
                if (code.IsCode(va))
                {
                    va = code.NextGap(va, end);
                    suppressLinearRecovery = code.SuppressSpeculativeFallthrough(va);
                    continue;
                }
                if (code.SuppressSpeculativeFallthrough(va)) suppressLinearRecovery = true;

                var nextTable = pointerTables?.AtOrAfter(va);
                if (nextTable is { } table && table.Start <= va)
                {
                    va = table.End;
                    continue;
                }
                ulong gapLimit = Math.Min(end, nextTable?.Start ?? end);

                byte b = ByteAt(image, va);
                if (b is 0xCC or 0x00 or 0x90)
                {
                    va++;
                    continue;
                }

                // Skip a complete NOP in an unclaimed gap without adding a code entry.
                if (dis.TryDecodeAt(va, out var nop) && nop.IsNop && nop.NextIP <= gapLimit)
                {
                    va = nop.NextIP;
                    continue;
                }

                if ((b == 0x8D || b is 0x05 or 0x8B && X86AlignmentPadding.FollowsNearReturn(image, code, va))
                    && X86AlignmentPadding.LegacyRunEnd(image, code, va, gapLimit, fixups, b != 0x8D) is ulong padEnd)
                {
                    va = padEnd;
                    continue;
                }

                // Aligned pointer into mapped memory — a table entry; leave as data.
                int ps = PointerSize(image, va, fixups);
                bool possiblePointer = ps > 0 && va + (ulong)ps <= gapLimit
                    && code.NextCode(va, va + (ulong)ps) == va + (ulong)ps;
                // A stack allocation can resemble an absolute pointer. Require both
                // the aligned frame setup and the absence of a relocation to override it.
                bool frameless = !suppressLinearRecovery && b is 0x81 or 0x83
                    && (!possiblePointer || fixups?.Contains(va) != true)
                    && IsX86FramelessPrologue(image, code, dis, va, fixups, possiblePointer);
                if (possiblePointer && !frameless) { va += (ulong)ps; continue; }

                // A function start — only a recognisable prologue (endbr64 / frame setup / push-run+alloc).
                // Descend immediately so consecutive blocks in the same run (no padding between them) are each
                // found; NextGap then jumps past the marked code.
                //
                // We deliberately do NOT accept "decodes to a ret/jmp/call within N instructions" as code:
                // those opcodes are common byte values, so almost any data passes — which flooded the function
                // list with hundreds of thousands of phantom sub_* and mis-marked jump tables / literals as
                // code (the latter is also what let function-capture write 0xCC into those tables). Real code
                // in a gap that no seed reaches and that has no prologue is left as data rather than guessed;
                // genuinely indirect-only functions are still found via their prologue (endbr64), the
                // code-pointer scan, or jump-table case edges.
                if (IsPrologue(image, va) || frameless
                    || IsThunk(image, code, dis, va, gapLimit, pointerTables, fixups, suppressLinearRecovery))
                {
                    one[0] = va;
                    new X86DisassemblyEngine(image, code, jumpTables, noReturn, recordSwitch,
                        pointerTables, fixups, fixups, speculative: true).Discover(one, token);
                    if (code.IsCode(va)) seeds.Add(va);
                    va = Math.Max(code.NextGap(va, end), va + 1);   // always make progress
                    suppressLinearRecovery = code.SuppressSpeculativeFallthrough(va);
                    continue;
                }

                // Linear-sweep recovery: an indirect-only leaf function with no prologue/.pdata and no direct
                // caller (a getter `mov rax,[rcx]; ret`, a range-check helper, …) ends in `ret`, not a jmp, so
                // neither descent nor the prologue/thunk scans reach it — it would render as meaningless db.
                // A relocation after a transfer can be a data slot that the linear scan interpreted
                // as an operand. In that case only mark instructions reached within the candidate.
                if (!suppressLinearRecovery)
                {
                    if (TryRecoverCodeRun(image, code, dis, va, gapLimit, fixups,
                        out ulong runEnd, out bool followFlow, out ulong resumeAt))
                    {
                        if (followFlow)
                        {
                            if (!IsOrphanedFarReturnBeforeImportSlot(image, code, dis, va, fixups))
                            {
                                one[0] = va;
                                new X86DisassemblyEngine(image, code, jumpTables, noReturn, null,
                                    pointerTables, fixups, fixups, (va, runEnd), speculative: true).Discover(one, token);
                            }
                        }
                        else
                        {
                            MarkRun(image, code, dis, va, runEnd, fixups);
                        }
                        resumeAt = Math.Max(runEnd, va + 1);
                    }
                    va = resumeAt;
                    continue;
                }
                va++;   // unknown byte — keep scanning
            }
        }
        return seeds;
    }

    /// <summary>Recognise aligned pointers and unaligned PE32 fields identified by a relocation.</summary>
    private static int PointerSize(IBinaryImage image, ulong va, HashSet<ulong>? fixups)
    {
        if (fixups?.Contains(va) == true && image.ReadBytesAtVa(va, 4) is { Length: 4 } relocated
            && image.IsMappedVa(BitConverter.ToUInt32(relocated))) return 4;
        if (va % 8 == 0 && image.ReadBytesAtVa(va, 8) is { Length: 8 } wide &&
            image.IsMappedVa(BitConverter.ToUInt64(wide))) return 8;
        return va % 4 == 0 && image.ReadBytesAtVa(va, 4) is { Length: 4 } word
            && image.IsMappedVa(BitConverter.ToUInt32(word)) ? 4 : 0;
    }

    internal static bool SplitsRelocatedField(in Instruction ins, HashSet<ulong>? fixups)
    {
        if (fixups is null) return false;
        ulong first = ins.IP >= 3 ? ins.IP - 3 : 0;
        for (ulong slot = first; slot < ins.NextIP; slot++)
        {
            if (fixups.Contains(slot) && !IsRelocationOperand(ins, slot)) return true;
        }
        return false;
    }

    private static bool IsRelocationOperand(in Instruction ins, ulong slot)
    {
        var c = ins.Constants;
        // PE32 HIGHLOW relocates an absolute address. A near branch's encoded
        // displacement is relative to the next instruction and does not rebase.
        if (ins.Op0Kind is OpKind.NearBranch16 or OpKind.NearBranch32 or OpKind.NearBranch64)
            return false;
        return c.DisplacementSize == 4 && slot == ins.IP + (ulong)c.DisplacementOffset
            || c.ImmediateSize == 4 && slot == ins.IP + (ulong)c.ImmediateOffset
            || c.ImmediateSize2 == 4 && slot == ins.IP + (ulong)c.ImmediateOffset2;
    }

    internal static bool DiscardsCallReturn(IBinaryImage image, CodeBitmap code, Disassembler dis, in Instruction call,
        HashSet<ulong>? fixups, out ulong? redirect)
    {
        redirect = null;
        if (fixups is null || call.Op0Kind != OpKind.NearBranch32 || !image.IsExecutableVa(call.NearBranchTarget))
            return false;

        // Both POP [esp-4] and LEA ESP,[esp+4] advance past the saved return IP.
        var entry = image.ReadBytesAtVa(call.NearBranchTarget, 4);
        bool discardsWithPop = entry is [0x8F, 0x44, 0x24, 0xFC];
        if (!discardsWithPop && entry is not [0x8D, 0x64, 0x24, 0x04]) return false;

        ulong cursor = call.NearBranchTarget + 4;
        if (dis.TryDecodeAt(cursor, out var push) && IsRelocatedPush(push, fixups)
            && image.IsExecutableVa(push.Immediate32) && dis.TryDecodeAt(push.NextIP, out var ret)
            && ret.Mnemonic == Mnemonic.Ret && ret.Length == 1)
        {
            if (push.Immediate32 == call.NextIP) return false;
            redirect = push.Immediate32;
            return true;
        }

        if (!discardsWithPop)
            return DiscardsReturnBeforePointerTable(image, dis, call.NextIP, cursor, fixups);

        // Adapt Ghidra's data-at-fallthrough check to an individual call site.
        // Require both a referenced inline word and proof that RET uses an older stack slot.
        if (HasRelocatedWordRead(code, dis, call.NextIP, fixups)
            && ReturnsThroughOlderStackSlot(dis, cursor, code.ExecutableByteLimit(call.NearBranchTarget)))
            return true;

        // A dispatcher can consume the saved return address, update the emulated
        // state, then jump through its dispatch cursor. A rebased pointer split by
        // the apparent continuation corroborates that this is inline data.
        if (HasStackDiscardingDispatch(dis, cursor)
            && dis.TryDecodeAt(call.NextIP, out var fall) && SplitsRelocatedField(fall, fixups))
        {
            for (ulong slot = fall.IP; slot < fall.NextIP; slot++)
                if (fixups.Contains(slot) && PointerSize(image, slot, fixups) == 4) return true;
        }

        // In a short detour, the nested call overwrites the discarded return address.
        // Its own entry then advances ESP past the new address. Stop the proof if
        // another instruction could copy the old stack value or modify ESP.
        for (int count = 0; count < 6 && dis.TryDecodeAt(cursor, out var instruction); count++)
        {
            if (instruction.Op0Kind == OpKind.NearBranch32 && instruction.Mnemonic == Mnemonic.Call)
                return instruction.NextIP != call.NextIP && image.IsExecutableVa(instruction.NearBranchTarget)
                    && image.ReadBytesAtVa(instruction.NearBranchTarget, 4) is [0x8D, 0x64, 0x24, 0x04];
            if (instruction.Mnemonic == Mnemonic.Jmp && instruction.Op0Kind == OpKind.NearBranch32
                && image.IsExecutableVa(instruction.NearBranchTarget))
            {
                cursor = instruction.NearBranchTarget;
                continue;
            }
            if (!instruction.IsNop && !(instruction.Mnemonic is Mnemonic.Shl or Mnemonic.Sal or Mnemonic.Shr or Mnemonic.Sar
                && instruction.Op0Kind == OpKind.Register && instruction.Op0Register is not (Register.SP or Register.ESP)))
                return false;
            cursor = instruction.NextIP;
        }
        return false;
    }

    private static bool ReturnsThroughOlderStackSlot(Disassembler dis, ulong cursor, ulong limit)
    {
        // POP [ESP-4] at entry has already advanced past the return address.
        // Track only straight-line instructions that cannot write memory or ESP.
        for (int count = 0; count < 32 && cursor < limit && dis.TryDecodeAt(cursor, out var ins) && ins.NextIP <= limit; count++)
        {
            if (ins.Mnemonic == Mnemonic.Pop && ins.Op0Kind == OpKind.Register && ins.Op0Register == Register.EBP)
                return ins.NextIP < limit && dis.TryDecodeAt(ins.NextIP, out var ret)
                    && ret.Mnemonic == Mnemonic.Ret && ret.Length == 1;
            if (ins.IsNop)
            {
                cursor = ins.NextIP;
                continue;
            }
            if (ins.FlowControl != FlowControl.Next || ins.Op0Kind != OpKind.Register
                || !ins.Op0Register.IsGPR() || ins.Op0Register.GetFullRegister() is Register.RSP or Register.RBP
                || ins.Mnemonic is not (Mnemonic.Mov or Mnemonic.Lea or Mnemonic.Add or Mnemonic.Sub
                    or Mnemonic.Xor or Mnemonic.And or Mnemonic.Or or Mnemonic.Test or Mnemonic.Cmp
                    or Mnemonic.Shl or Mnemonic.Sal or Mnemonic.Shr or Mnemonic.Sar or Mnemonic.Inc or Mnemonic.Dec))
                return false;
            cursor = ins.NextIP;
        }
        return false;
    }

    private static bool HasStackDiscardingDispatch(Disassembler dis, ulong cursor)
    {
        if (!dis.TryDecodeAt(cursor, out var update) || update.Mnemonic != Mnemonic.Adc
            || update.Op0Kind != OpKind.Memory || update.Op1Kind != OpKind.Register
            || update.MemoryBase is Register.None or Register.SP or Register.ESP or Register.BP or Register.EBP
            || update.MemoryIndex != Register.None) return false;

        return dis.TryDecodeAt(update.NextIP, out var exchange) && exchange.Mnemonic == Mnemonic.Xchg
            && exchange.Op0Kind == OpKind.Register && exchange.Op1Kind == OpKind.Register
            && dis.TryDecodeAt(exchange.NextIP, out var restore) && restore.Mnemonic == Mnemonic.Xchg
            && restore.Op0Kind == OpKind.Register && restore.Op1Kind == OpKind.Register
            && exchange.Op0Register == restore.Op0Register && exchange.Op1Register == restore.Op1Register
            && dis.TryDecodeAt(restore.NextIP, out var tail) && IsMemoryTailJump(tail);
    }

    private static bool IsMemoryTailJump(in Instruction tail) =>
        tail.FlowControl == FlowControl.IndirectBranch && tail.Mnemonic == Mnemonic.Jmp && !tail.IsFarBranch
        && tail.Op0Kind == OpKind.Memory && tail.MemorySize.Bytes == 4 && tail.MemoryIndex == Register.None
        && tail.MemoryBase is not (Register.None or Register.SP or Register.ESP or Register.EBP);

    private static bool DiscardsReturnBeforePointerTable(IBinaryImage image, Disassembler dis, ulong fall,
        ulong cursor, HashSet<ulong> fixups)
    {
        // TEST clears carry. The stub reaches a tail jump with its saved return IP
        // below ESP. The jump's independently recovered destinations remain valid.
        if (!dis.TryDecodeAt(cursor, out var test) || test.Mnemonic != Mnemonic.Test
            || !dis.TryDecodeAt(test.NextIP, out var guard) || !guard.IsJccShortOrNear || guard.ConditionCode != ConditionCode.b
            || !dis.TryDecodeAt(guard.NextIP, out var tail) || !IsMemoryTailJump(tail))
            return false;

        // The apparent continuation would split a pair of mapped PE32 pointer fields.
        if (!dis.TryDecodeAt(fall, out var next) || !SplitsRelocatedField(next, fixups)) return false;
        for (ulong slot = fall; slot < next.NextIP; slot++)
        {
            if (fixups.Contains(slot) && fixups.Contains(slot + 4)
                && PointerSize(image, slot, fixups) == 4 && PointerSize(image, slot + 4, fixups) == 4)
                return true;
        }
        return false;
    }

    internal static ulong? ReadOnlyTransferTarget(IBinaryImage image, in Instruction ins, HashSet<ulong>? fixups)
    {
        if (fixups is null || ins.FlowControl is not (FlowControl.IndirectBranch or FlowControl.IndirectCall)
            || ins.Op0Kind != OpKind.Memory || ins.MemorySize.Bytes != 4
            || ins.MemoryBase != Register.None || ins.MemoryIndex != Register.None
            || ins.SegmentPrefix is not (Register.None or Register.DS)) return null;

        ulong slot = ins.MemoryDisplacement64;
        if (!fixups.Contains(slot) || image.SectionAt(slot) is not { IsReadable: true, IsWritable: false }
            || image.ImportsByIatVa.ContainsKey(slot) || image.ReadBytesAtVa(slot, 4) is not { Length: 4 } bytes)
            return null;

        ulong target = BitConverter.ToUInt32(bytes);
        return image.IsExecutableVa(target) && image.IsMappedVa(target) ? target : null;
    }

    internal static bool PreservesBranchCondition(in Instruction ins) =>
        ins.IsJccShortOrNear || ins.Mnemonic is Mnemonic.Jmp or Mnemonic.Jmpabs
            or Mnemonic.Lea or Mnemonic.Mov or Mnemonic.Movzx or Mnemonic.Movsx or Mnemonic.Movsxd
            or Mnemonic.Nop or Mnemonic.Reservednop or Mnemonic.Push or Mnemonic.Pop or Mnemonic.Xchg
        || ins.RflagsModified == RflagsBits.None
            && ins.Mnemonic is Mnemonic.Shl or Mnemonic.Sal or Mnemonic.Shr or Mnemonic.Sar;

    internal static uint FlagFactsAtPointerBoundary(IBinaryImage image, CodeBitmap code, Disassembler dis,
        in Instruction ins, HashSet<ulong>? fixups)
    {
        if (ins.SuppressesFlags || ins.UsesApxEvex) return 0;
        bool clearsRegister = ins.Mnemonic == Mnemonic.Xor && HasEqualRegisterOperands(ins);
        if (fixups is null && !clearsRegister) return 0;
        uint states = ins.Mnemonic switch
        {
            Mnemonic.Clc => JccEval.TakenMask(ConditionCode.ae),
            Mnemonic.Stc => JccEval.TakenMask(ConditionCode.b),
            Mnemonic.Xor or Mnemonic.Sub or Mnemonic.Cmp
                when HasEqualRegisterOperands(ins) => ZeroResultFlagStates,
            Mnemonic.And or Mnemonic.Test when HasZeroImmediate(ins) => ZeroResultFlagStates,
            Mnemonic.Add or Mnemonic.Sub or Mnemonic.Cmp when HasZeroImmediate(ins) => LogicalFlagStates,
            Mnemonic.And or Mnemonic.Or or Mnemonic.Xor or Mnemonic.Test => LogicalFlagStates,
            _ => 0,
        };
        if (states == 0 || !dis.TryDecodeAt(ins.NextIP, out var branch) || !branch.IsJccShortOrNear
            || FlowAnalysis.DirectBranchTarget(branch) is not ulong target) return 0;

        // Require an impossible branch outcome and evidence of inline data on
        // that edge. Other incoming paths contribute their own flag states.
        uint mask = JccEval.TakenMask(branch.ConditionCode);
        // A dead carry edge can introduce an x87 decode across another entry.
        // Direct references can corroborate that entry while it is still queued.
        if (branch.ConditionCode == ConditionCode.b && clearsRegister
            && dis.TryDecodeAt(target, out var alternate) && alternate.Mnemonic == Mnemonic.Fadd
            && alternate.Op0Kind == OpKind.Memory && CrossesCodeEntry(code, dis, alternate)) return states;
        if (fixups is null) return 0;

        // CMP reg,reg followed by XOR clears carry twice. An independent
        // entry into JB can still take the branch with carry set.
        if (branch.ConditionCode == ConditionCode.b && ins.Mnemonic == Mnemonic.Xor && ins.IP >= 2
            && code.IsInstructionStart(ins.IP - 2) && dis.TryDecodeAt(ins.IP - 2, out var cmp)
            && cmp.NextIP == ins.IP && cmp.Mnemonic == Mnemonic.Cmp && HasEqualRegisterOperands(cmp)) return states;

        // A conditional entry can forward to bytes in a relocation-backed table.
        // Use the XOR result on this edge and keep any independent entry into JB.
        if (branch.ConditionCode == ConditionCode.b && ins.Mnemonic == Mnemonic.Xor
            && HasEqualRegisterOperands(ins) && dis.TryDecodeAt(target, out var redirect)
            && redirect.IsJccShortOrNear && FlowAnalysis.DirectBranchTarget(redirect) is ulong destination
            && ConflictsWithData(image, code, dis, destination, fixups)) return states;

        // A carry setter can skip a short inline byte sequence before a second
        // branch on the same condition. Record the carry only on this path.
        if (ins.Mnemonic is Mnemonic.Stc or Mnemonic.Clc && mask != 0 && (states & ~mask) == 0
            && target > branch.NextIP && target - branch.NextIP <= 4
            && dis.TryDecodeAt(target, out var nextBranch) && nextBranch.IsJccShortOrNear
            && nextBranch.ConditionCode == branch.ConditionCode
            && HasInlineDataEvidence(image, dis, branch.NextIP, target)) return states;

        // A save of the x87 environment or a load of SS past a terminator is weak
        // entry evidence. XOR of a register with itself rules out this JB even if
        // the queue has not visited the immediately preceding indirect jump.
        if (branch.ConditionCode == ConditionCode.b && ins.Mnemonic == Mnemonic.Xor
            && HasEqualRegisterOperands(ins)
            && (FollowsKnownTerminal(image, code, dis, target)
                || target >= 2 && dis.TryDecodeAt(target - 2, out var jmp) && jmp.NextIP == target
                    && jmp.FlowControl == FlowControl.IndirectBranch)
            && dis.TryDecodeAt(target, out var atTarget)
            && (atTarget.Mnemonic == Mnemonic.Fnstenv
                || atTarget.Mnemonic == Mnemonic.Mov && atTarget.Op0Register == Register.SS)) return states;

        // TEST clears carry. Check for inline data near the impossible destination.
        if (branch.ConditionCode == ConditionCode.b && (states & mask) == 0
            && ins.Mnemonic == Mnemonic.Test && HasEqualRegisterOperands(ins)
            && (HasRelocatedPushReturn(image, target, fixups)
                && dis.TryDecodeAt(target, out var x87) && x87.Mnemonic == Mnemonic.Fiadd
                || LeadsToDataPastUnmappedCall(image, dis, target, fixups)
                || LeadsToRelocatedData(image, dis, target, fixups))) return states;

        // Use OR's cleared carry when the apparent destination is an inline
        // decimal-adjust/memory-update sequence after an indirect dispatch.
        if (branch.ConditionCode == ConditionCode.b && ins.Mnemonic == Mnemonic.Or
            && target >= 2 && dis.TryDecodeAt(target - 2, out var dispatch) && dispatch.NextIP == target
            && IsMemoryTailJump(dispatch) && dis.TryDecodeAt(target, out var decimalAdjust)
            && IsDecimalAdjust(decimalAdjust) && dis.TryDecodeAt(decimalAdjust.NextIP, out var update)
            && update.Mnemonic == Mnemonic.Dec && update.Op0Kind == OpKind.Memory) return states;

        // OR with all ones clears carry. The candidate destination begins
        // immediately after an indirect jump, with no ordinary fallthrough.
        if (branch.ConditionCode == ConditionCode.b && ins.Mnemonic == Mnemonic.Or && HasAllOnesImmediate(ins)
            && target >= 2 && dis.TryDecodeAt(target - 2, out var terminator)
            && terminator.NextIP == target && terminator.FlowControl == FlowControl.IndirectBranch
            && dis.TryDecodeAt(target, out var next) && next.Mnemonic == Mnemonic.And && next.Op0Register == Register.AL)
            return states;

        if (mask != 0 && ((states & mask) == 0 && ConflictsWithData(image, code, dis, target, fixups)
            || (states & ~mask) == 0 && ConflictsWithData(image, code, dis, branch.NextIP, fixups))) return states;
        return 0;
    }

    private static bool CrossesCodeEntry(CodeBitmap code, Disassembler dis, in Instruction alternate)
    {
        if (code.NextInstructionStart(alternate.IP + 1, alternate.NextIP) < alternate.NextIP) return true;
        if (code.Xrefs is not { } xrefs) return false;
        for (ulong va = alternate.IP + 1; va < alternate.NextIP; va++)
        {
            foreach (var xref in xrefs.To(va))
                if (xref.Kind is XrefKind.Call or XrefKind.Jump or XrefKind.CondJump
                    && dis.TryDecodeAt(xref.From, out var source) && FlowAnalysis.DirectBranchTarget(source) == va)
                    return true;
        }
        return false;
    }

    // Adapt Ghidra's SymbolicPropogator CBRANCH handling to the x86 flag-state
    // map. Use the proven condition here when the destination leads through an
    // unmapped near call into a relocated data unit. Other entries can still take JB.
    private static bool LeadsToDataPastUnmappedCall(IBinaryImage image, Disassembler dis, ulong va,
        HashSet<ulong> fixups)
    {
        if (!dis.TryDecodeAt(va, out var call)) return false;
        if (call.FlowControl == FlowControl.Next && !dis.TryDecodeAt(call.NextIP, out call)) return false;
        if (!FlowAnalysis.IsDirectCall(call) || image.IsMappedVa(call.NearBranchTarget)) return false;

        ulong slot = call.NextIP;
        for (int i = 0; i < 3 && !fixups.Contains(slot); i++)
        {
            if (!dis.TryDecodeAt(slot, out var next) || next.FlowControl != FlowControl.Next
                && !(FlowAnalysis.IsDirectCall(next) && image.IsExecutableVa(next.NearBranchTarget))) return false;
            slot = next.NextIP;
        }
        return fixups.Contains(slot) && PointerSize(image, slot, fixups) == 4;
    }

    private static bool LeadsToRelocatedData(IBinaryImage image, Disassembler dis, ulong va,
        HashSet<ulong> fixups)
    {
        if (!dis.TryDecodeAt(va, out var first)) return false;
        // A far-call interpretation followed immediately by a split relocation
        // cannot justify an otherwise impossible carry edge.
        if (first.FlowControl == FlowControl.Call && first.Op0Kind is OpKind.FarBranch16 or OpKind.FarBranch32)
            return dis.TryDecodeAt(first.NextIP, out var fall) && SplitsRelocatedField(fall, fixups);

        // An isolated x87 decode may precede an inline descriptor containing
        // relocated addresses and scalar fields.
        if (first.Mnemonic is not (Mnemonic.Fisub or Mnemonic.Fisubr)) return false;
        for (ulong slot = first.NextIP; slot < va + 64; slot++)
            if (fixups.Contains(slot) && fixups.Contains(slot + 4)
                && PointerSize(image, slot, fixups) == 4 && PointerSize(image, slot + 4, fixups) == 4)
                return true;
        return false;
    }

    private static bool HasInlineDataEvidence(IBinaryImage image, Disassembler dis, ulong start, ulong end)
    {
        for (ulong at = start; at < end && dis.TryDecodeAt(at, out var ins); at = ins.NextIP)
            if (IsDecimalAdjust(ins)) return true;

        // The last three bytes can look like a CPUID/RET stub even though the
        // unconditional-in-context branch skips the entire sequence.
        return end - start == 4 && image.ReadBytesAtVa(start + 1, 3) is [0x0F, 0xA2, 0xC3];
    }

    private static bool IsDecimalAdjust(in Instruction ins) =>
        ins.Mnemonic is Mnemonic.Aaa or Mnemonic.Aas or Mnemonic.Aad or Mnemonic.Aam or Mnemonic.Daa or Mnemonic.Das;

    private static bool HasAllOnesImmediate(in Instruction ins)
    {
        if (ins.OpCount != 2 || ins.Op0Kind != OpKind.Register || ins.Op1Kind is < OpKind.Immediate8 or > OpKind.Immediate32to64)
            return false;
        int size = ins.Op0Register.GetSize();
        if (size is not (1 or 2 or 4 or 8)) return false;
        ulong mask = ulong.MaxValue >> (64 - size * 8);
        return (ins.GetImmediate(1) & mask) == mask;
    }

    private static bool HasEqualRegisterOperands(in Instruction ins) =>
        ins.Op0Kind == OpKind.Register && ins.Op1Kind == OpKind.Register && ins.Op0Register == ins.Op1Register;

    private static bool HasZeroImmediate(in Instruction ins) =>
        ins.OpCount == 2 && ins.Op1Kind is >= OpKind.Immediate8 and <= OpKind.Immediate32to64
        && ins.GetImmediate(1) == 0;

    private static bool ConflictsWithData(IBinaryImage image, CodeBitmap code, Disassembler dis, ulong va,
        HashSet<ulong> fixups)
    {
        if (HasRelocatedWordRead(code, dis, va, fixups)) return true;

        // Stop the lookahead at a control transfer. Farther into the candidate,
        // require an instruction that would split an actual PE relocation.
        for (int i = 0; i < 4; i++)
        {
            if (i < 2 && PointerSize(image, va, fixups) == 4) return true;
            if (!dis.TryDecodeAt(va, out var target)) return false;
            if (SplitsRelocatedField(target, fixups)) return true;
            if (target.FlowControl != FlowControl.Next) return false;
            va = target.NextIP;
        }
        return false;
    }

    private static bool HasRelocatedWordRead(CodeBitmap code, Disassembler dis, ulong va, HashSet<ulong> fixups) =>
        code.Xrefs?.To(va).Any(x => x.Kind == XrefKind.Data && code.IsInstructionStart(x.From)
            && dis.TryDecodeAt(x.From, out var load) && load.Mnemonic is Mnemonic.Movsx or Mnemonic.Movzx
            && load.Op1Kind == OpKind.Memory && load.MemorySize.Bytes == 2
            && load.MemoryBase == Register.None && load.MemoryIndex == Register.None
            && load.SegmentPrefix is Register.None or Register.DS && load.MemoryDisplacement64 == va
            && load.Constants.DisplacementSize == 4 && fixups.Contains(load.IP + (ulong)load.Constants.DisplacementOffset)) == true;

    // In CMC; XOR reg,reg; JB, XOR clears the carry that CMC just complemented.
    // A separate entry at JB still contributes its own possible flag states.
    internal static bool ClearsComplementedCarry(CodeBitmap code, Disassembler dis, in Instruction ins) =>
        ins.Mnemonic == Mnemonic.Xor && !ins.UsesApxEvex && !ins.SuppressesFlags && HasEqualRegisterOperands(ins) && ins.IP > 0
        && code.IsInstructionStart(ins.IP - 1) && dis.TryDecodeAt(ins.IP - 1, out var cmc)
        && cmc.Mnemonic == Mnemonic.Cmc && cmc.NextIP == ins.IP
        && dis.TryDecodeAt(ins.NextIP, out var branch) && branch.IsJccShortOrNear && branch.ConditionCode == ConditionCode.b;

    /// <summary>Recognise a function prologue at <paramref name="va"/> (x64 / x86 common, low false-positive forms).</summary>
    private static bool IsPrologue(IBinaryImage image, ulong va)
    {
        var b = image.ReadBytesAtVa(va, 4);
        if (b.Length < 4) return false;
        if ((b[0] == 0xF3 && b[1] == 0x0F && b[2] == 0x1E && b[3] == 0xFA) ||       // endbr64 (CET)
            (b[0] == 0x55 && b[1] == 0x48 && b[2] == 0x89 && b[3] == 0xE5) ||       // push rbp; mov rbp,rsp
            (b[0] == 0x55 && b[1] == 0x8B && b[2] == 0xEC) ||                       // push ebp; mov ebp,esp (x86)
            FrameAlloc(b))                                                          // sub rsp,imm / mov [rsp+x],reg
            return true;

        // A run of register pushes immediately followed by a frame allocation — reliable, unlike a
        // lone push (whose byte can appear at the start of a pointer/data run).
        ulong cur = va;
        int pushes = 0;
        while (pushes < 8 && PushLen(image, cur) is int pl) { cur += (ulong)pl; pushes++; }
        return pushes >= 1 && FrameAlloc(image.ReadBytesAtVa(cur, 4));
    }

    /// <summary>Recognize a 32-bit frame-pointer-omitted prologue that allocates locals before saving registers.</summary>
    private static bool IsX86FramelessPrologue(IBinaryImage image, CodeBitmap code, Disassembler dis,
        ulong va, HashSet<ulong>? fixups, bool resemblesPointer)
    {
        if (image.Bitness != 32) return false;
        var bytes = image.ReadBytesAtVa(va, 10);
        if (bytes.Length < 5 || bytes[1] != 0xEC) return false;
        int length;
        int allocation;
        switch (bytes[0])
        {
            case 0x83: length = 3; allocation = (sbyte)bytes[2]; break; // sub esp, imm8
            case 0x81 when bytes.Length >= 8: length = 6; allocation = BitConverter.ToInt32(bytes, 2); break;
            default: return false;
        }
        if (allocation <= 0 || (allocation & 3) != 0) return false;

        // At a proven function alignment boundary, compilers can take the address
        // of a local between frame allocation and saving a nonvolatile register.
        if ((va & 0xF) == 0 && dis.TryDecodeAt(va + (ulong)length, out var lea) && lea.Mnemonic == Mnemonic.Lea
            && lea.Op0Register != Register.ESP && lea.MemoryBase == Register.ESP && lea.MemoryIndex == Register.None
            && lea.MemoryDisplacement64 < (ulong)allocation
            && ByteAt(image, lea.NextIP) is 0x53 or 0x55 or 0x56 or 0x57
            && X86AlignmentPadding.FollowsLegacyReturnPadding(image, code, va, fixups))
            return true;
        if (resemblesPointer) return false;

        // A single sub or push can occur in data. Require saves of two distinct nonvolatile registers.
        int saved = 0;
        for (int i = length; i < bytes.Length && bytes[i] is 0x53 or 0x55 or 0x56 or 0x57; i++)
        {
            int bit = 1 << (bytes[i] & 7);
            if ((saved & bit) != 0) break;
            if (saved != 0) return true;
            saved |= bit;
        }
        return false;
    }

    /// <summary>Recognise a tail-call thunk: a few straight-line register-setup instructions ending in a
    /// direct <c>jmp</c> to real (executable) code — e.g. MSVC's <c>mov rcx,[rdx+disp]; jmp func</c>
    /// virtual/adjustor thunks, or `lea rcx,[rdx+disp]; jmp`. These are leaf, indirect-only stubs that the
    /// recursive descent never reaches and that have no .pdata entry, so without this they'd be left as
    /// meaningless db rows. Requiring the jmp target to be a real exec VA is the discriminator the old
    /// "decodes to a jmp within N instructions" heuristic lacked — random data almost never forms a rel32
    /// that lands inside .text — so false positives stay near zero. A lone <c>jmp</c> is only accepted when
    /// 16-byte aligned (a stub-table slot), since a bare E9 byte is otherwise common in data.</summary>
    private static bool IsThunk(IBinaryImage image, CodeBitmap code, Disassembler dis, ulong va, ulong limit,
        EmbeddedPointerTables? pointerTables, HashSet<ulong>? fixups, bool suppressLinearRecovery)
    {
        ulong cur = va;
        bool leadingSelfMove = false;
        for (int i = 0; i < 4; i++)
        {
            // An existing block's exit is not evidence for an entry before that block.
            if (cur >= limit || code.IsInstructionStart(cur) || !dis.TryDecodeAt(cur, out var ins)
                || ins.NextIP > limit || SplitsRelocatedField(ins, fixups)
                || code.NextInstructionStart(cur + 1, ins.NextIP) != ins.NextIP && FollowsKnownTerminal(image, code, dis, va))
                return false;
            if (ins.Mnemonic == Mnemonic.Jmp)
                return FlowAnalysis.DirectBranchTarget(ins) is ulong t
                    && image.IsExecutableVa(t)
                    && pointerTables?.Contains(t) != true
                    // A jump into its own encoding cannot establish a guessed entry in a skipped region.
                    && !(EntersOwnBytes(ins, t) && (i == 0 || suppressLinearRecovery
                        || leadingSelfMove && !HasThunkDestinationPrologue(image, t)
                        || FollowsUnclaimedPointer(image, code, va, fixups)))
                    && (i > 0 || (va & 0xF) == 0)
                    && (i > 0 || CanInferLoneJumpTo(code, t))
                    && dis.TryDecodeAt(t, out var target) && !SplitsRelocatedField(target, fixups)
                    // A straight-line instruction followed immediately by undecodable bytes
                    // gives a speculative gap thunk no viable destination.
                    && (target.FlowControl != FlowControl.Next || dis.TryDecodeAt(target.NextIP, out _));
            if (ins.FlowControl != FlowControl.Next) return false;   // only straight-line lead-in before the jmp
            if (ins.Mnemonic is not (Mnemonic.Mov or Mnemonic.Lea or Mnemonic.Add or Mnemonic.Sub or Mnemonic.Xor or Mnemonic.Or))
                return false;
            if (i == 0 && fixups is not null && ins.Mnemonic == Mnemonic.Mov)
            {
                // A store through a pre-existing frame is weak evidence for an unreferenced thunk.
                if (ins.Op0Kind == OpKind.Memory
                    && ins.MemoryBase is Register.BP or Register.EBP or Register.RBP or Register.ESP or Register.RSP)
                    return false;
                leadingSelfMove = HasEqualRegisterOperands(ins);
            }
            // Avoid inferring a thunk inside the immediate of a possible PUSH imm32.
            // Its zero high bytes can look like the final register-setup instruction.
            if (i == 1 && cur == va + 2 && va > 0 && ByteAt(image, va - 1) == 0x68
                && ins.Mnemonic == Mnemonic.Add && ins.Length == 2 && image.ReadBytesAtVa(cur, 2) is [0, 0])
                return false;
            cur += (ulong)ins.Length;
        }
        return false;
    }

    private static bool HasThunkDestinationPrologue(IBinaryImage image, ulong target) =>
        IsPrologue(image, target)
        || image.ReadBytesAtVa(target, 4) is [0xFF, 0xF5, 0x89, 0xE5] or [0xFF, 0xF5, 0x8B, 0xEC];

    // A lone jump has no body to establish its entry. A byte already covered by another
    // instruction needs an independently discovered start before it can support this guess.
    private static bool CanInferLoneJumpTo(CodeBitmap code, ulong target) =>
        !code.IsCode(target) || code.IsInstructionStart(target);

    private static bool EntersOwnBytes(in Instruction ins, ulong target) => target > ins.IP && target < ins.NextIP;

    private static bool FollowsUnclaimedPointer(IBinaryImage image, CodeBitmap code, ulong va, HashSet<ulong>? fixups) =>
        va >= 4 && fixups?.Contains(va - 4) == true && code.NextCode(va - 4, va) == va
        && PointerSize(image, va - 4, fixups) == 4;

    private static bool IsRelocatedPush(in Instruction ins, HashSet<ulong>? fixups) =>
        ins.Mnemonic == Mnemonic.Push && ins.Op0Kind == OpKind.Immediate32 && ins.Constants.ImmediateSize == 4
        && fixups?.Contains(ins.IP + (ulong)ins.Constants.ImmediateOffset) == true;

    private static bool LooksLikeRelocatedReturnJump(IBinaryImage image, Disassembler dis, in Instruction ins,
        ulong limit, HashSet<ulong>? fixups)
    {
        return IsRelocatedPush(ins, fixups) && image.IsExecutableVa(ins.Immediate32) && ins.NextIP < limit
            && dis.TryDecodeAt(ins.NextIP, out var ret) && ret.Mnemonic == Mnemonic.Ret && ret.OpCount == 0
            && ret.NextIP <= limit;
    }

    /// <summary>Linear-sweep recovery of an unmarked gap: from <paramref name="va"/> (just past padding),
    /// decode straight-line and return the end of a clean run that looks like real code — every byte decoded
    /// into a valid instruction and the run reached a return or jump before hitting padding or known code.
    /// A software interrupt alone does not establish the boundary of a guessed leaf. An int3 following a
    /// return or jump is padding, while a trap inside a run (`ja $+1; int3`) can still be part of its body.</summary>
    private static bool TryRecoverCodeRun(IBinaryImage image, CodeBitmap code, Disassembler dis,
        ulong va, ulong end, HashSet<ulong>? fixups, out ulong runEnd, out bool followFlow, out ulong resumeAt)
    {
        runEnd = va;
        followFlow = false;
        resumeAt = va + 1;
        ulong cur = va;
        ulong firstEnd = resumeAt;
        bool sawTerminator = false, lastWasTerminator = false, lastWasIndirectBranch = false;
        bool lastWasRelocatedPush = false;
        bool startsWithIncrement = false, lastWasNearReturn = false;
        bool lastWasCpuid = false, lastWasCpuidReturn = false;
        bool onlyNoOps = true;
        const int maxInstrs = 4096;
        for (int n = 0; n < maxInstrs && cur < end; n++)
        {
            if (code.IsCode(cur)) { runEnd = cur; return sawTerminator; }                // merged into known code
            byte b = ByteAt(image, cur);
            if (lastWasTerminator && (b is 0xCC or 0x00
                || b == 0x8D && X86AlignmentPadding.LegacyRunEnd(image, code, cur, end, fixups, false).HasValue))
            {
                runEnd = cur;
                return true;
            }
            if (!dis.TryDecodeAt(cur, out var ins) || ins.Length == 0) return false;
            if (onlyNoOps && SkipFalseReturnInBranchGap(code, dis, ins, end) is ulong resume)
            {
                resumeAt = resume;
                return false;
            }
            onlyNoOps = onlyNoOps && IsNoEffectInstruction(ins, image.Bitness);
            if (n == 0)
            {
                firstEnd = Math.Min(end, ins.NextIP);
                startsWithIncrement = ins.Mnemonic is Mnemonic.Inc or Mnemonic.Dec && ins.Op0Kind == OpKind.Register;
            }
            // Follow the candidate's actual edges when a RET would otherwise
            // lend a guessed entry to the conditional block after it.
            if (ins.IsJccShortOrNear && (lastWasCpuidReturn
                || lastWasNearReturn && (n == 1 || n == 2 && startsWithIncrement))) followFlow = true;
            if (n == 0 && ins.Mnemonic == Mnemonic.Fiadd && FollowsRelocatedPushReturn(image, code, va, fixups))
            {
                resumeAt = code.NextCode(va, firstEnd);
                return false;
            }
            // A leading interrupt or exception alone is weak evidence of a function.
            // Traversal still decodes either instruction when it has an incoming edge.
            if (n == 0 && ins.FlowControl is FlowControl.Interrupt or FlowControl.Exception) return false;
            // An orphan FNOP followed by a call after a known terminator cannot establish
            // an entry. Keep the call's displacement together unless descent already reached it.
            if (n == 0 && fixups is not null && ins.Mnemonic == Mnemonic.Fnop
                && FollowsKnownTerminal(image, code, dis, va) && dis.TryDecodeAt(ins.NextIP, out var nextOp)
                && nextOp.FlowControl == FlowControl.Call)
            {
                resumeAt = code.NextCode(va, Math.Min(end, nextOp.NextIP));
                return false;
            }
            // A far transfer immediately after a known terminator needs its own entry.
            // In a PE32 gap, an immediate far call or a far return after IRET is weak
            // evidence for starting another code run. Descent still follows explicit edges.
            if (n == 0 && fixups is not null
                && (ins.FlowControl == FlowControl.Call && ins.Op0Kind is OpKind.FarBranch16 or OpKind.FarBranch32
                    && FollowsKnownTerminal(image, code, dis, va)
                    || ins.Mnemonic == Mnemonic.Retf && ins.OpCount != 0 && va > 0
                    && code.IsInstructionStart(va - 1) && ByteAt(image, va - 1) == 0xCF))
            {
                resumeAt = code.NextCode(va, firstEnd);
                return false;
            }
            // An unaligned stack cleanup immediately after a known near jump,
            // or OUTSB between a near and far return, needs independent entry evidence.
            if (n == 0 && fixups is not null
                && (ins.Mnemonic == Mnemonic.Ret && ins.OpCount == 1 && (ins.GetImmediate(0) & 1) != 0
                    && va >= 5 && code.IsInstructionStart(va - 5)
                    && dis.TryDecodeAt(va - 5, out var precedingJump) && precedingJump.NextIP == va
                    && precedingJump.FlowControl == FlowControl.UnconditionalBranch && precedingJump.Op0Kind == OpKind.NearBranch32
                    || ins.Mnemonic == Mnemonic.Outsb && va > 0 && code.IsInstructionStart(va - 1)
                    && ByteAt(image, va - 1) == 0xC3 && ins.NextIP < end && ByteAt(image, ins.NextIP) == 0xCB))
            {
                resumeAt = code.NextCode(va, firstEnd);
                return false;
            }
            // A RET next to an unclaimed relocated PUSH operand cannot establish
            // an independent entry or validate the bytes that follow the RET.
            if (n == 0 && ins.Mnemonic == Mnemonic.Ret && ins.Length == 1 && va >= 5
                && ByteAt(image, va - 5) == 0x68 && FollowsUnclaimedPointer(image, code, va, fixups)) return false;
            // A floating-point arithmetic opcode next to a pair of unclaimed
            // relocated fields needs an independent entry to start a code run.
            if (n == 0 && ins.Mnemonic is Mnemonic.Fimul or Mnemonic.Fidiv or Mnemonic.Fidivr && va >= 8
                && FollowsUnclaimedPointer(image, code, va, fixups)
                && FollowsUnclaimedPointer(image, code, va - 4, fixups)) return false;
            // A lone interrupt return alongside a pointer table needs an incoming edge.
            // Its opcode can also be the immediate byte of a two-byte filler.
            if (n == 0 && ins.Mnemonic is Mnemonic.Iret or Mnemonic.Iretd or Mnemonic.Iretq
                && (FollowsUnclaimedPointer(image, code, va, fixups)
                    || va >= 5 && FollowsUnclaimedPointer(image, code, va - 1, fixups)
                    && FollowsUnclaimedPointer(image, code, va - 5, fixups)
                    && dis.TryDecodeAt(va - 1, out var containing) && containing.NextIP == ins.NextIP
                    && containing.Constants.ImmediateSize == 1 && containing.Constants.ImmediateOffset == 1)) return false;
            if (ins.FlowControl == FlowControl.UnconditionalBranch && FlowAnalysis.DirectBranchTarget(ins) is ulong jump)
            {
                // A jump into its own bytes cannot establish a lone entry or validate
                // the interpretation of a nearby relocation as an instruction operand.
                if (EntersOwnBytes(ins, jump) && (n == 0
                    || !sawTerminator && (FollowsUnclaimedPointer(image, code, va, fixups)
                        || lastWasRelocatedPush && va > 0 && code.IsInstructionStart(va - 1) && ByteAt(image, va - 1) == 0xC3)))
                {
                    resumeAt = Math.Max(resumeAt, code.NextCode(va, firstEnd));
                    return false;
                }
                // A lone relative jump can establish a guessed entry only when the
                // destination is in executable memory. Descent still follows known entries.
                if (n == 0 && (!image.IsExecutableVa(jump) || !CanInferLoneJumpTo(code, jump))) return false;
            }
            if (lastWasTerminator && (ins.IsNop || SplitsRelocatedField(ins, fixups)))
            {
                runEnd = cur;
                return true;
            }
            if (SplitsRelocatedField(ins, fixups)) return false;
            // A relocation proves an address is stored here. It does not distinguish a PUSH/RET
            // transfer from a pointer surrounded by opcode-shaped bytes. Require a discovered path.
            if (LooksLikeRelocatedReturnJump(image, dis, ins, end, fixups)) return false;
            if ((lastWasTerminator || lastWasIndirectBranch) && fixups is not null)
            {
                var offsets = ins.Constants;
                followFlow |= offsets.DisplacementSize == 4 && fixups.Contains(cur + (ulong)offsets.DisplacementOffset)
                    || offsets.ImmediateSize == 4 && fixups.Contains(cur + (ulong)offsets.ImmediateOffset)
                    || offsets.ImmediateSize2 == 4 && fixups.Contains(cur + (ulong)offsets.ImmediateOffset2);
            }
            // Decimal-adjust opcodes easily occur in pointer bytes and branch displacements.
            // Decode them normally on a discovered path, but require stronger evidence than a gap sweep.
            if (IsDecimalAdjust(ins)) return false;
            ulong next = cur + (ulong)ins.Length;
            if (next > end)
            {
                runEnd = cur;
                return lastWasTerminator;
            }
            if (code.NextCode(cur, next) != next) return false;
            cur = next;
            // A terminator later in the candidate cannot establish a fallthrough from
            // an indirect jump or a far return. Follow the edges before marking those bytes.
            lastWasIndirectBranch = ins.FlowControl == FlowControl.IndirectBranch;
            followFlow |= !sawTerminator && (lastWasIndirectBranch || ins.Mnemonic == Mnemonic.Retf);
            bool term = ins.FlowControl is FlowControl.Return or FlowControl.UnconditionalBranch;
            sawTerminator |= term;
            lastWasTerminator = term;
            lastWasNearReturn = ins.Mnemonic == Mnemonic.Ret;
            lastWasCpuidReturn = lastWasNearReturn && lastWasCpuid;
            lastWasCpuid = ins.Mnemonic == Mnemonic.Cpuid;
            lastWasRelocatedPush = IsRelocatedPush(ins, fixups);
        }
        runEnd = cur;
        return cur == end && lastWasTerminator;
    }

    private static ulong? SkipFalseReturnInBranchGap(CodeBitmap code, Disassembler dis, in Instruction branch, ulong end)
    {
        // A run of no-ops plus complementary branches can skip an apparent
        // RET on both paths. That RET cannot establish a guessed leaf entry.
        if (!branch.IsJccShortOrNear || FlowAnalysis.DirectBranchTarget(branch) is not ulong target
            || !code.IsInstructionStart(target)
            || !dis.TryDecodeAt(branch.NextIP, out var other) || !other.IsJccShortOrNear
            || JccEval.TakenMask(branch.ConditionCode) != ~JccEval.TakenMask(other.ConditionCode)
            || FlowAnalysis.DirectBranchTarget(other) is not ulong repeatAt || repeatAt <= other.NextIP
            || repeatAt - other.NextIP > 15)
            return null;

        if (!dis.TryDecodeAt(repeatAt, out var repeat) || !repeat.IsJccShortOrNear || repeat.NextIP > end
            || repeat.ConditionCode != other.ConditionCode || FlowAnalysis.DirectBranchTarget(repeat) != target
            || !dis.TryDecodeAt(repeatAt - 1, out var skipped) || skipped.Mnemonic != Mnemonic.Ret
            || skipped.NextIP <= repeatAt)
            return null;

        return repeat.NextIP;
    }

    private static bool IsNoEffectInstruction(in Instruction ins, int bitness) =>
        ins.IsNop || ins.Mnemonic == Mnemonic.Mov && HasEqualRegisterOperands(ins)
            && !ins.ZeroExtendsDestination && (bitness != 64 || ins.Op0Register.GetSize() != 4)
        || ins.Mnemonic is Mnemonic.Shl or Mnemonic.Sal or Mnemonic.Shr or Mnemonic.Sar
            && ins.Op0Kind == OpKind.Register && ins.Op1Kind == OpKind.Immediate8
            && (ins.GetImmediate(1) & (ins.Op0Register.GetSize() == 8 ? 63UL : 31UL)) == 0;

    private static bool FollowsRelocatedPushReturn(IBinaryImage image, CodeBitmap code, ulong va, HashSet<ulong>? fixups) =>
        va >= 6 && code.IsInstructionStart(va - 6) && code.IsInstructionStart(va - 1)
        && HasRelocatedPushReturn(image, va, fixups);

    private static bool HasRelocatedPushReturn(IBinaryImage image, ulong va, HashSet<ulong>? fixups) =>
        va >= 6 && fixups?.Contains(va - 5) == true && ByteAt(image, va - 6) == 0x68 && ByteAt(image, va - 1) == 0xC3;

    // A guessed far return abuts a known near return and overlaps the opcode-shaped
    // bytes before a rebased IAT reference. Keep the whole candidate unclaimed.
    private static bool IsOrphanedFarReturnBeforeImportSlot(IBinaryImage image, CodeBitmap code,
        Disassembler dis, ulong va, HashSet<ulong>? fixups) =>
        va > 0 && fixups?.Contains(va + 4) == true && code.IsInstructionStart(va - 1)
        && ByteAt(image, va - 1) == 0xC3 && dis.TryDecodeAt(va, out var ret)
        && ret.Mnemonic == Mnemonic.Retf && ret.Length == 3 && ret.OpCount == 1
        && image.ReadBytesAtVa(va + 2, 6) is { Length: 6 } stub && stub[0] == 0xFF && stub[1] == 0x25
        && image.ImportsByIatVa.ContainsKey(BitConverter.ToUInt32(stub.AsSpan(2)));

    private static bool FollowsKnownTerminal(IBinaryImage image, CodeBitmap code, Disassembler dis, ulong va)
    {
        ulong first = Math.Max(va >= 15 ? va - 15 : 0, image.SectionAt(va)?.StartVa ?? 0);
        for (ulong at = code.NextInstructionStart(first, va); at < va;
            at = code.NextInstructionStart(at + 1, va))
        {
            if (dis.TryDecodeAt(at, out var previous) && previous.NextIP == va
                && previous.FlowControl is FlowControl.Return or FlowControl.UnconditionalBranch or FlowControl.IndirectBranch)
                return true;
        }
        return false;
    }

    private static void MarkRun(IBinaryImage image, CodeBitmap code, Disassembler dis, ulong va, ulong runEnd,
        HashSet<ulong>? fixups)
    {
        while (va < runEnd && dis.TryDecodeAt(va, out var ins) && ins.Length > 0)
        {
            // Retain the validated instructions past the padding as well as before it.
            if (ins.Mnemonic is Mnemonic.Add or Mnemonic.Mov && X86AlignmentPadding.FollowsNearReturn(image, code, va)
                && X86AlignmentPadding.LegacyRunEnd(image, code, va, runEnd, fixups, true) is ulong padEnd)
            {
                va = padEnd;
                continue;
            }
            code.Mark(va, ins.Length);
            va = ins.NextIP;
        }
    }

    private static bool FrameAlloc(byte[] b) =>
        b.Length >= 3 && (
            (b[0] == 0x48 && b[1] == 0x83 && b[2] == 0xEC) ||                       // sub rsp, imm8
            (b[0] == 0x48 && b[1] == 0x81 && b[2] == 0xEC) ||                       // sub rsp, imm32
            ((b[0] == 0x48 || b[0] == 0x4C) && b[1] == 0x89 && b.Length >= 4 && (b[2] & 0x07) == 0x04 && b[3] == 0x24)); // mov [rsp+x],reg

    /// <summary>Length of a register-push at <paramref name="va"/> (1 or 2 bytes), or null.</summary>
    private static int? PushLen(IBinaryImage image, ulong va)
    {
        var b = image.ReadBytesAtVa(va, 2);
        if (b.Length >= 1 && b[0] is >= 0x50 and <= 0x57) return 1;                 // push rax..rdi
        if (b.Length >= 2 && b[0] is 0x40 or 0x41 && b[1] is >= 0x50 and <= 0x57) return 2; // push reg (REX/r8-15)
        return null;
    }

    private static byte ByteAt(IBinaryImage image, ulong va)
    {
        int off = image.VaToOffset(va);
        return off < 0 ? (byte)0 : image.ReadByteAtOffset(off);
    }
}
