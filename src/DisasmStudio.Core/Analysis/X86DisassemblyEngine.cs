using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Disasm.X86;
using DisasmStudio.Core.Formats;

namespace DisasmStudio.Core.Analysis;

/// <summary>
/// Discovers x86/x64 instructions from supplied entries. Admission, control flow,
/// and the caller's code/data recovery policy are separate from the listing.
/// </summary>
internal sealed class X86DisassemblyEngine(
    IBinaryImage image,
    CodeBitmap code,
    IReadOnlyDictionary<ulong, ulong[]> jumpTables,
    NoReturnInfo? noReturn,
    Action<ulong, ulong[]>? recordSwitch,
    EmbeddedPointerTables? pointerTables = null,
    HashSet<ulong>? relocationBounds = null,
    HashSet<ulong>? pointerFixups = null,
    (ulong Start, ulong End)? candidate = null,
    bool speculative = false)
{
    private const long InstructionBudget = 120_000_000;
    private const uint UnknownFlags = uint.MaxValue;

    private readonly Disassembler _decoder = new(image);
    private readonly GhidraDisassemblyQueue _pending = new();
    private readonly ulong _start = candidate?.Start ?? 0;
    private readonly ulong _end = candidate?.End ?? ulong.MaxValue;

    internal void Discover(IEnumerable<ulong> seeds, CancellationToken token)
    {
        foreach (ulong seed in seeds)
            if (image.IsExecutableVa(seed)) _pending.AddSeed(seed);

        long admitted = 0;
        while (admitted < InstructionBudget && _pending.TryTake(out ulong address, out uint incomingFlags))
        {
            if ((admitted & 0xFFFFF) == 0 && token.IsCancellationRequested) break;
            if (!TryAdmit(address, incomingFlags, out var instruction, out uint outgoingFlags)) continue;
            admitted++;
            Follow(instruction, outgoingFlags);
        }
    }

    private bool TryAdmit(ulong address, uint incomingFlags, out Instruction instruction, out uint outgoingFlags)
    {
        instruction = default;
        outgoingFlags = UnknownFlags;
        if (address < _start || address >= _end || !image.IsExecutableVa(address)) return false;

        ulong limit = Math.Min(_end, code.ExecutableByteLimit(address));
        if (pointerTables?.AtOrAfter(address) is { } data) limit = Math.Min(limit, data.Start);
        if (address >= limit) return false;

        // Coverage and entry addresses are independent. Another instruction
        // can cover these bytes while a real transfer reaches a new start here.
        bool seen = code.IsInstructionStart(address);
        if (seen && (incomingFlags = code.WidenFlagStates(address, incomingFlags)) == 0) return false;
        if (!_decoder.TryDecodeAt(address, out instruction) || instruction.NextIP > limit
            || CodeMap.SplitsRelocatedField(instruction, relocationBounds)) return false;

        if (CodeMap.PreservesBranchCondition(instruction)) outgoingFlags = incomingFlags;
        if (!seen) code.Mark(address, instruction.Length);
        if (outgoingFlags != UnknownFlags)
            code.MarkConditionedStart(address, outgoingFlags);
        else if (seen)
            code.ClearConditionedStart(address);
        return true;
    }

    private void Follow(in Instruction instruction, uint outgoingFlags)
    {
        ulong address = instruction.IP;
        ulong next = instruction.NextIP;

        if (recordSwitch is not null && instruction.Mnemonic == Mnemonic.Cmp
            && JumpTableRecovery.TryGuardedDispatch(image, _decoder, instruction, jumpTables, out ulong site, out var recovered))
        {
            recordSwitch(site, recovered);
            // The compare identifies candidate cases. The dispatch itself
            // records incoming edges when an instruction actually reaches it.
            foreach (ulong target in recovered) _pending.AddBranch(target);
        }

        switch (instruction.FlowControl)
        {
            case FlowControl.ConditionalBranch:
                FollowConditional(instruction, outgoingFlags);
                return;
            case FlowControl.UnconditionalBranch:
                if (FlowAnalysis.DirectBranchTarget(instruction) is ulong direct)
                {
                    QueueBranch(address, direct, outgoingFlags);
                    // Keep a skipped decode available to the linear view without
                    // admitting it into the instruction map.
                    if (direct > next && direct - next <= 15 && image.IsExecutableVa(direct)
                        && _decoder.TryDecodeAt(next, out var skipped) && skipped.NextIP == direct)
                        code.MarkUnreachableInstruction(next, skipped.Length);
                }
                return;
            case FlowControl.IndirectBranch:
                if (CodeMap.ReadOnlyTransferTarget(image, instruction, pointerFixups) is ulong target)
                {
                    QueueBranch(address, target, outgoingFlags);
                    if (!jumpTables.ContainsKey(address)) recordSwitch?.Invoke(address, [target]);
                }
                else if (jumpTables.TryGetValue(address, out var cases))
                {
                    foreach (ulong destination in cases) QueueBranch(address, destination);
                }
                return;
            case FlowControl.Call:
            case FlowControl.IndirectCall:
                FollowCall(instruction);
                return;
            case FlowControl.Return:
            case FlowControl.Interrupt:
            case FlowControl.Exception:
                return;
            default:
                uint knownFlags = CodeMap.FlagFactsAtPointerBoundary(image, code, _decoder, instruction, pointerFixups);
                if (knownFlags != 0)
                    outgoingFlags = knownFlags;
                else if (relocationBounds is not null && CodeMap.ClearsComplementedCarry(code, _decoder, instruction))
                    outgoingFlags = JccEval.TakenMask(ConditionCode.ae);
                _pending.SetFallthrough(next, outgoingFlags);
                return;
        }
    }

    private void FollowConditional(in Instruction instruction, uint flags)
    {
        uint condition = instruction.IsJccShortOrNear ? JccEval.TakenMask(instruction.ConditionCode) : 0;
        uint taken = condition == 0 ? flags : flags & condition;
        uint fallthrough = flags & ~condition;

        if (taken != 0 && FlowAnalysis.DirectBranchTarget(instruction) is ulong target)
            QueueBranch(instruction.IP, target, taken);
        if (fallthrough == 0)
            code.MarkInfeasibleFall(instruction.NextIP);
        else
        {
            code.MarkFeasibleFall(instruction.NextIP);
            _pending.SetFallthrough(instruction.NextIP, fallthrough);
        }
    }

    private void FollowCall(in Instruction instruction)
    {
        bool indirect = instruction.FlowControl == FlowControl.IndirectCall;
        ulong? target = indirect
            ? CodeMap.ReadOnlyTransferTarget(image, instruction, pointerFixups)
            : FlowAnalysis.IsDirectCall(instruction) ? instruction.NearBranchTarget : null;
        if (target is ulong destination)
        {
            _pending.AddCall(destination);
            if (!speculative) code.RecordTransfer(instruction.IP, destination);
            if (indirect) recordSwitch?.Invoke(instruction.IP, [destination]);
        }

        if (!indirect && CodeMap.DiscardsCallReturn(image, code, _decoder, instruction, pointerFixups, out ulong? redirect))
        {
            code.MarkDiscardedReturnCall(instruction.IP, instruction.NextIP);
            if (redirect is ulong redirected) QueueBranch(instruction.IP, redirected);
        }
        else if (noReturn?.IsNoReturnCall(instruction.IP, target) == true)
        {
            code.MarkNoReturnFall(instruction.NextIP);
        }
        else
        {
            _pending.SetFallthrough(instruction.NextIP);
        }
    }

    private void QueueBranch(ulong source, ulong destination, uint flags = UnknownFlags)
    {
        _pending.AddBranch(destination, flags);
        if (!speculative) code.RecordTransfer(source, destination);
    }
}
