using DisasmStudio.Core.Analysis;
using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Disasm.X86;

namespace DisasmStudio.Core.IL;

/// <summary>Reduce oversized CFGs and eliminate infeasible jumps to missing blocks by proving Jcc
/// edges infeasible. Each bit in a state represents one possible combination of the
/// five status flags read by Jcc. Incoming paths join by union, including back edges.</summary>
internal static class X86FlagReachability
{
    private const uint Unknown = uint.MaxValue;
    private const uint CarrySet = 0xAAAAAAAA; // CF is the low bit of the combination index.
    private const uint LogicalResult = 0x00005555; // CF = OF = 0.
    private const uint EqualResult = 1u << 6; // CF=SF=OF=0, PF=ZF=1.

    public static Function? TryReduce(Function fn, IInstructionDecoder decoder, int maxBlocks)
    {
        var blocks = fn.Blocks.ToDictionary(b => b.Start);
        var incoming = new Dictionary<ulong, uint> { [fn.EntryVa] = Unknown };
        var pending = new Queue<ulong>();
        pending.Enqueue(fn.EntryVa);
        var proven = new Dictionary<ulong, ulong>();
        int visits = 0;
        while (pending.TryDequeue(out ulong start))
        {
            var block = blocks[start];
            uint state = incoming[start];
            Instruction last = default;
            foreach (ulong va in block.InstrVas)
            {
                if (++visits > 200_000 || !decoder.TryDecodeAt(va, out last)) return null;
                state = Transfer(last, state);
            }

            // A reachable jump with an unknown destination can re-enter the function
            // with different flags, even in the middle of a block. Its incoming edges
            // are absent from this graph, so proofs based on this traversal are unsafe.
            if (last.FlowControl == FlowControl.IndirectBranch && block.Out.Count == 0) return fn;

            uint taken = JccEval.TakenMask(last.ConditionCode);
            bool conditional = last.IsJccShortOrNear && taken != 0
                && block.Out.All(e => e == new CfgEdge(last.NearBranchTarget, EdgeKind.Taken)
                    || e == new CfgEdge(last.NextIP, EdgeKind.FallThrough));
            // A later incoming path may make a formerly impossible edge possible.
            if (conditional && (state & taken) == 0) proven[start] = last.NextIP;
            else if (conditional && (state & ~taken) == 0) proven[start] = last.NearBranchTarget;
            else proven.Remove(start);
            foreach (var edge in block.Out)
            {
                uint outgoing = conditional ? state & (edge.Kind == EdgeKind.Taken ? taken : ~taken) : state;
                if (outgoing == 0) continue;
                incoming.TryGetValue(edge.ToBlockStart, out uint previous);
                if ((previous | outgoing) == previous) continue;
                incoming[edge.ToBlockStart] = previous | outgoing;
                if (incoming.Count > maxBlocks) return null;
                pending.Enqueue(edge.ToBlockStart);
            }
        }

        if (proven.Count == 0 && incoming.Count == blocks.Count) return fn;
        var reduced = new List<BasicBlock>(incoming.Count);
        foreach (var block in fn.Blocks)
        {
            if (!incoming.ContainsKey(block.Start)) continue;
            if (!proven.TryGetValue(block.Start, out ulong target)) { reduced.Add(block); continue; }
            var copy = new BasicBlock { Start = block.Start, End = block.End, ProvenBranchTarget = target };
            copy.InstrVas.AddRange(block.InstrVas);
            if (incoming.ContainsKey(target)) copy.Out.Add(new CfgEdge(target, EdgeKind.Jump));
            reduced.Add(copy);
        }
        var result = new Function { Va = fn.Va, Name = fn.Name, IsNoReturn = fn.IsNoReturn };
        result.SetBlocks(reduced, fn.EntryVa);
        return result;
    }

    private static uint Transfer(in Instruction ins, uint state)
    {
        if (ins.IsJccShortOrNear) return state;
        if (ins.UsesApxEvex) return ins.RflagsModified == RflagsBits.None ? state : Unknown;
        switch (ins.Mnemonic)
        {
            case Mnemonic.Shl or Mnemonic.Sal or Mnemonic.Shr or Mnemonic.Sar
                when ins.RflagsModified == RflagsBits.None:
                return state;
            case Mnemonic.Add or Mnemonic.Sub or Mnemonic.Cmp when (ins.Op1Kind is OpKind.Immediate8
                or OpKind.Immediate16 or OpKind.Immediate32 or OpKind.Immediate8to16
                or OpKind.Immediate8to32 or OpKind.Immediate8to64 or OpKind.Immediate32to64)
                && ins.GetImmediate(1) == 0:
                return LogicalResult; // adding or subtracting zero clears CF and OF
            case Mnemonic.Cmp or Mnemonic.Sub or Mnemonic.Xor
                when ins.Op0Kind == OpKind.Register && ins.Op1Kind == OpKind.Register && ins.Op0Register == ins.Op1Register:
                return EqualResult;
            case Mnemonic.Test or Mnemonic.And or Mnemonic.Or or Mnemonic.Xor:
                return LogicalResult;
            case Mnemonic.Clc: return (state & ~CarrySet) | ((state & CarrySet) >> 1);
            case Mnemonic.Stc: return (state & CarrySet) | ((state & ~CarrySet) << 1);
            case Mnemonic.Jmp or Mnemonic.Jmpabs or Mnemonic.Lea or Mnemonic.Mov or Mnemonic.Movzx or Mnemonic.Movsx
                or Mnemonic.Movsxd or Mnemonic.Nop or Mnemonic.Reservednop or Mnemonic.Push or Mnemonic.Pop or Mnemonic.Xchg:
                return state;
            default: return Unknown;
        }
    }
}
