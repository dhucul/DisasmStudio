using DisasmStudio.Core.Analysis;
using DisasmStudio.Core.Formats;

namespace DisasmStudio.Core.IL;

/// <summary>Why an emulation run stopped.</summary>
public enum EmuStatus { Returned, UnknownBranch, Budget, HaltedAsm, NoCode }

/// <summary>A concrete value an instruction computed under emulation (an obfuscated constant resolved).</summary>
public readonly record struct ResolvedValue(ulong Va, string Reg, long Value, int Width);

/// <summary>The outcome of a single visit to a conditional branch.</summary>
public readonly record struct BranchFold(ulong Va, bool Taken);

public readonly record struct BranchObservation(ulong Va, bool Taken, bool FellThrough)
{
    public string Description => Taken && FellThrough ? "observed both outcomes" : Taken ? "observed taken" : "observed fallthrough";
}

/// <summary>Everything an <see cref="IlEmulator"/> run observed.</summary>
public sealed class EmulationResult
{
    /// <summary>Instruction VA → the concrete value it computed into a register (only non-trivial computations).</summary>
    public Dictionary<ulong, ResolvedValue> Values { get; } = [];
    /// <summary>Writes to mapped (image) addresses — decrypted/patched bytes, address → byte.</summary>
    public SortedDictionary<ulong, byte> MemoryWrites { get; } = [];
    /// <summary>Branches whose condition folded to a constant along the emulated path.</summary>
    public List<BranchFold> Branches { get; } = [];
    public IEnumerable<BranchObservation> ObservedBranches => Branches.GroupBy(b => b.Va).OrderBy(g => g.Key)
        .Select(g => new BranchObservation(g.Key, g.Any(b => b.Taken), g.Any(b => !b.Taken)));
    public EmuStatus Status { get; set; }
    public ulong StoppedAt { get; set; }
    public int Steps { get; set; }
}

/// <summary>Knobs for one emulation run.</summary>
public sealed class EmulationOptions
{
    /// <summary>Hard cap on executed statements — stops runaway loops (a constant-bounded decrypt loop runs to
    /// completion well under this).</summary>
    public int StepBudget { get; init; } = 2_000_000;
    /// <summary>Where the synthetic stack pointer starts (unmapped, so stack spills aren't reported as image writes).</summary>
    public ulong StackBase { get; init; } = 0x0000_7FFC_0000_0000;
}

/// <summary>
/// A tree-walking interpreter over the decompiler's Low IL. It runs a lifted function from its entry with
/// unknown inputs, propagating <b>concrete</b> values through registers and memory: reads of the image's own
/// bytes are known, arithmetic on known values stays known, and anything derived from an uninitialised input
/// is <i>unknown</i> and simply doesn't produce a result. That is exactly what resolves obfuscated constants
/// (a chain of xor/add/rol on literals), decrypts constant-keyed buffers (a constant-bounded loop over image
/// bytes → the plaintext lands in <see cref="EmulationResult.MemoryWrites"/>), and folds constant ("opaque")
/// predicates (a branch whose condition is known). Nothing in the target executes — this is pure interpretation
/// of our IR against a copy of the bytes, bounded by a step budget.
/// </summary>
public sealed partial class IlEmulator
{
    private readonly IBinaryImage _image;
    private readonly ArchModel _model;
    private readonly EmulationOptions _opts;

    private readonly Dictionary<RegId, long> _regKnown = [];   // canonical reg → value (present ⇒ known)
    private readonly Dictionary<ulong, byte?> _mem = [];
    private readonly Dictionary<Variable, long> _variables = [];
    private bool _memoryUnknown;        // written bytes (overlay over the image)
    private readonly EmulationResult _result = new();

    // x86-64 volatile (caller-saved) registers a call clobbers, by canonical name — conservative for other arches.
    private IlEmulator(IBinaryImage image, ArchModel model, EmulationOptions opts)
    {
        _image = image; _model = model; _opts = opts;
    }

    public static EmulationResult Run(LiftedFunction lf, IBinaryImage image, EmulationOptions? opts = null)
    {
        var em = new IlEmulator(image, ArchModel.For(image), opts ?? new EmulationOptions());
        em.Execute(lf);
        return em._result;
    }

    private void Execute(LiftedFunction lf)
    {
        if (lf.Blocks.Count == 0) { _result.Status = EmuStatus.NoCode; return; }
        // Seed the stack pointer so push/pop/[rsp+…] spills work (into the unmapped scratch overlay).
        _regKnown[_model.Canon(SpReg())] = (long)_opts.StackBase;

        var block = lf.ByStart.TryGetValue(lf.Va, out var entry) ? entry : lf.Blocks[0];
        int steps = 0;
        while (true)
        {
            if (++steps > _opts.StepBudget) { Finish(EmuStatus.Budget, block.Start, steps); return; }
            ulong? next = null;
            foreach (var st in block.Stmts)
            {
                if (++steps > _opts.StepBudget) { Finish(EmuStatus.Budget, st.Va, steps); return; }
                switch (st)
                {
                    case AssignStmt a: ExecAssign(a); break;
                    case GuardedAssignStmt a:
                    {
                        var condition = Eval(a.Cond);
                        if (!condition.Known) WriteDest(a.Dest, Val.Unknown);
                        else if (condition.V != 0) ExecAssign(new AssignStmt { Va = a.Va, Dest = a.Dest, Src = a.Src });
                        break;
                    }
                    case X86IntrinsicStmt intrinsic: ExecuteX86Intrinsic(intrinsic); break;
                    case CallStmt: ClobberVolatiles(); break;
                    case NopStmt: break;
                    case ReturnStmt { Value: CallExpr }: Finish(EmuStatus.HaltedAsm, st.Va, steps); return; // opaque external tail transfer
                    case ReturnStmt: Finish(EmuStatus.Returned, st.Va, steps); return;
                    case AsmStmt: Finish(EmuStatus.HaltedAsm, st.Va, steps); return;   // unmodelled op — state is now unreliable
                    case GotoStmt g: next = g.Target; break;
                    case IndirectGotoStmt g:
                    {
                        var target = Eval(g.Target);
                        if (!target.Known || !lf.ByStart.ContainsKey((ulong)target.V))
                        { Finish(EmuStatus.UnknownBranch, st.Va, steps); return; }
                        next = (ulong)target.V;
                        break;
                    }
                    case BranchStmt b:
                    {
                        var c = Eval(b.Cond);
                        if (!c.Known) { Finish(EmuStatus.UnknownBranch, st.Va, steps); return; }
                        bool taken = c.V != 0;
                        _result.Branches.Add(new BranchFold(st.Va, taken));
                        next = taken ? b.IfTrue : b.IfFalse;
                        break;
                    }
                    case SwitchTermStmt sw:
                    {
                        var v = Eval(sw.Value);
                        if (!v.Known) { Finish(EmuStatus.UnknownBranch, st.Va, steps); return; }
                        int caseIndex = sw.Selectors is null
                            ? v.V is >= 0 and < int.MaxValue ? (int)v.V : -1
                            : IndexOf(sw.Selectors, v.V);
                        if ((uint)caseIndex >= (uint)sw.Cases.Count) { Finish(EmuStatus.UnknownBranch, st.Va, steps); return; }
                        next = sw.Cases[caseIndex];
                        break;
                    }
                }
                if (next is not null) break;   // a terminator set the next block
            }

            // No terminator statement set a target → this block falls through to its CFG successor.
            if (next is null)
            {
                if (FallThrough(block) is ulong ft) next = ft;
                else { Finish(EmuStatus.Returned, block.Stmts.Count > 0 ? block.Stmts[^1].Va : lf.Va, steps); return; }
            }
            if (!lf.ByStart.TryGetValue(next.Value, out block!)) { Finish(EmuStatus.Returned, next.Value, steps); return; }   // edge leaves the function
        }
    }

    private static int IndexOf(IReadOnlyList<long> values, long value)
    {
        for (int i = 0; i < values.Count; i++) if (values[i] == value) return i;
        return -1;
    }

    /// <summary>The fall-through successor of a block with no terminator statement (the FallThrough edge, or the
    /// sole out-edge), or null when the block has no successor.</summary>
    private static ulong? FallThrough(LiftedBlock block)
    {
        foreach (var e in block.Out) if (e.Kind == EdgeKind.FallThrough) return e.ToBlockStart;
        return block.Out.Count == 1 ? block.Out[0].ToBlockStart : null;
    }

    private void Finish(EmuStatus status, ulong at, int steps)
    {
        _result.Status = status;
        _result.StoppedAt = at;
        _result.Steps = steps;
        foreach (var (addr, b) in _mem)
            if (b is byte known && _image.IsMappedVa(addr)) _result.MemoryWrites[addr] = known;   // only report writes to real image addresses
    }

    private void ExecAssign(AssignStmt a)
    {
        // A call result (and its clobber of volatile registers) — the Lifter models `call` as rax = call(...).
        if (a.Src is CallExpr) { ClobberVolatiles(); WriteDest(a.Dest, Val.Unknown); return; }

        var v = Eval(a.Src);
        WriteDest(a.Dest, v);

        // Record a genuinely-computed constant (skip trivial moves of a literal/symbol/register, and skip
        // stack-pointer bookkeeping like `sub rsp, N` which is just prologue noise, not a resolved value).
        if (v.Known && a.Dest is RegExpr re && a.Src is BinExpr or UnaryExpr or LoadExpr or TernaryExpr or IntegerIntrinsicExpr
            && !_model.IsStackPtr(_model.Canon(re.Reg)))
            _result.Values[a.Va] = new ResolvedValue(a.Va, re.Reg.Name, Mask(v.V, re.Reg.Width), re.Reg.Width);
    }

    private void WriteDest(Expr dest, Val v)
    {
        switch (dest)
        {
            case VarExpr variable:
                if (v.Known) _variables[variable.Var] = IntegerSemantics.Mask(v.V, variable.Size);
                else _variables.Remove(variable.Var);
                break;
            case RegExpr re:
            {
                ForgetX86Vector(re);
                var canon = _model.Canon(re.Reg);
                if (!v.Known) { _regKnown.Remove(canon); break; }
                if (re.Reg.Width >= 4) _regKnown[canon] = Mask(v.V, re.Reg.Width);       // 32-bit write zero-extends
                else if (_regKnown.TryGetValue(canon, out var old))                       // sub-register merge into a known parent
                    _regKnown[canon] = MergeSlice(old, v.V, re.Reg.Width, RegisterOffset(re.Reg));
                else _regKnown.Remove(canon);                                             // partial write over an unknown parent
                break;
            }
            case LoadExpr store:   // *(addr) = value  → a memory store
            {
                var addr = Eval(store.Addr);
                if (addr.Known) WriteMem((ulong)addr.V, store.Width, v);
                else InvalidateMemory();
                break;
            }
        }
    }

    // ---- expression evaluation ----

    private readonly record struct Val(long V, bool Known)
    {
        public static readonly Val Unknown = new(0, false);
        public static Val K(long v) => new(v, true);
    }

    private Val Eval(Expr e)
    {
        switch (e)
        {
            case Const c: return Val.K(Mask(c.Value, c.Width));
            case VarExpr v: return _variables.TryGetValue(v.Var, out var known) ? Val.K(known) : Val.Unknown;
            case SymExpr s: return Val.K((long)s.Va);
            case RegExpr r:
            {
                if (_regKnown.TryGetValue(_model.Canon(r.Reg), out var pv)) return Val.K(Mask((long)((ulong)pv >> RegisterOffset(r.Reg)), r.Reg.Width));
                return Val.Unknown;
            }
            case LoadExpr ld:
            {
                var a = Eval(ld.Addr);
                return a.Known ? ReadMem((ulong)a.V, ld.Width) : Val.Unknown;
            }
            case UnaryExpr u:
            {
                var x = Eval(u.E);
                if (!x.Known) return Val.Unknown;
                long r = u.Op switch
                {
                    UnOp.Neg => unchecked(-x.V),
                    UnOp.Not => ~x.V,
                    UnOp.SignExtend => IntegerSemantics.SignExtend(x.V, u.E.Size),
                    UnOp.ZeroExtend => IntegerSemantics.Mask(x.V, u.E.Size),
                    _ => x.V,
                };
                return Val.K(Mask(r, u.Width));
            }
            case BinExpr b: return EvalBin(b);
            case CmpExpr c: return EvalCmp(c);
            case AtomicUpdateExpr atomic: return EvalAtomicUpdate(atomic);
            case TernaryExpr t:
            {
                var cond = Eval(t.Cond);
                if (!cond.Known) return Val.Unknown;
                return Eval(cond.V != 0 ? t.T : t.F);
            }
            case IntegerIntrinsicExpr intrinsic:
            {
                Span<long> args = stackalloc long[intrinsic.Args.Length];
                for (int i = 0; i < args.Length; i++)
                {
                    var arg = Eval(intrinsic.Args[i]);
                    if (!arg.Known) return Val.Unknown;
                    args[i] = arg.V;
                }
                return IntegerSemantics.TryIntrinsic(intrinsic.Op, intrinsic.Width, args, out long value)
                    ? Val.K(value) : Val.Unknown;
            }
            default: return Val.Unknown;   // RawExpr / CallExpr / VarExpr (not present in Low IL) → unknown
        }
    }

    private Val EvalAtomicUpdate(AtomicUpdateExpr atomic)
    {
        var address = Eval(atomic.Memory.Addr);
        var old = address.Known ? ReadMem((ulong)address.V, atomic.Size) : Val.Unknown;
        var operand = Eval(atomic.Operand);
        var applyUpdate = Val.K(1);
        if (atomic.Compare is { } compare)
        {
            var reference = Eval(compare);
            applyUpdate = old.Known && reference.Known
                ? Eval(Lifter.ApxComparePredicate(atomic.Condition, new Const(old.V, atomic.Size), new Const(reference.V, atomic.Size)))
                : Val.Unknown;
        }
        if (applyUpdate.Known && applyUpdate.V == 0)
            WriteDest(atomic.Memory, old);  // CMPccXADD unlocks with a store on both paths.
        else
        {
            var value = applyUpdate.Known && old.Known && operand.Known
                && IntegerSemantics.TryBinary(atomic.Op, old.V, operand.V, atomic.Size, out long updated)
                ? Val.K(updated) : Val.Unknown;
            WriteDest(atomic.Memory, value);
        }
        return old;
    }

    private Val EvalBin(BinExpr b)
    {
        var l = Eval(b.L); var r = Eval(b.R);
        if (!l.Known || !r.Known) return Val.Unknown;
        return IntegerSemantics.TryBinary(b.Op, l.V, r.V, b.Width, out long value)
            ? Val.K(value) : Val.Unknown;
    }

    private Val EvalCmp(CmpExpr c)
    {
        var l = Eval(c.L); var r = Eval(c.R);
        if (!l.Known || !r.Known) return Val.Unknown;
        int w = Math.Max(1, Math.Max(c.L.Size, c.R.Size));
        bool res = c.Op switch
        {
            CmpOp.Eq => Zext(l.V, w) == Zext(r.V, w),
            CmpOp.Ne => Zext(l.V, w) != Zext(r.V, w),
            CmpOp.ULt => Zext(l.V, w) < Zext(r.V, w),
            CmpOp.ULe => Zext(l.V, w) <= Zext(r.V, w),
            CmpOp.UGt => Zext(l.V, w) > Zext(r.V, w),
            CmpOp.UGe => Zext(l.V, w) >= Zext(r.V, w),
            CmpOp.SLt => Sext(l.V, w) < Sext(r.V, w),
            CmpOp.SLe => Sext(l.V, w) <= Sext(r.V, w),
            CmpOp.SGt => Sext(l.V, w) > Sext(r.V, w),
            CmpOp.SGe => Sext(l.V, w) >= Sext(r.V, w),
            _ => false,
        };
        return Val.K(res ? 1 : 0);
    }

    // ---- memory ----

    private Val ReadMem(ulong addr, int width)
    {
        if (width is <= 0 or > 8) return Val.Unknown;
        long v = 0;
        for (int i = 0; i < width; i++)
        {
            if (!TryReadByte(addr + (ulong)i, out byte b)) return Val.Unknown;
            v |= (long)b << (i * 8);
        }
        return Val.K(v);
    }

    private bool TryReadByte(ulong va, out byte b)
    {
        if (_mem.TryGetValue(va, out var stored)) { b = stored ?? 0; return stored.HasValue; }
        if (_memoryUnknown) { b = 0; return false; }
        if (_image.IsMappedVa(va))
        {
            var got = _image.ReadBytesAtVa(va, 1);
            if (got.Length == 1) { b = got[0]; return true; }
        }
        b = 0;
        return false;
    }

    private void WriteMem(ulong addr, int width, Val v)
    {
        if (width is <= 0 or > 8) return;
        if (!v.Known) { for (int i = 0; i < width; i++) _mem[addr + (ulong)i] = null; return; }
        for (int i = 0; i < width; i++) _mem[addr + (ulong)i] = (byte)(v.V >> (i * 8));
    }

    // ---- helpers ----

    private void InvalidateMemory() { _mem.Clear(); _memoryUnknown = true; }

    private void ClobberVolatiles()
    {
        InvalidateMemory();
        _x86Vectors.Clear();
        var drop = _regKnown.Keys.Where(k => _model.CallerSaved.Contains(_model.Canon(k))).ToList();
        foreach (var k in drop) _regKnown.Remove(k);
    }

    private RegId SpReg()
    {
        // The stack pointer's canonical RegId: probe the model's frame/stack predicate over the arg-independent set.
        // x86: rsp; ARM64: sp; ARM32: sp. Build it from the return-reg family is wrong, so name it directly.
        return _image.IsArm
            ? new RegId("sp", _image.Bitness == 64 ? 8 : 4)
            : X86Model.FromRegister(_image.Bitness == 64 ? DisasmStudio.Core.Disasm.X86.Register.RSP : DisasmStudio.Core.Disasm.X86.Register.ESP);
    }

    /// <summary>Mask a value to the low <paramref name="w"/> bytes (result carries only those bits, zero-extended).</summary>
    private static long Mask(long v, int w) => w is <= 0 or >= 8 ? v : v & ((1L << (w * 8)) - 1);

    private static long MinSigned(int w) => w is <= 0 or >= 8 ? long.MinValue : -(1L << (w * 8 - 1));

    /// <summary>Zero-extend the low <paramref name="w"/> bytes of <paramref name="v"/> to a 64-bit unsigned value.</summary>
    private static ulong Zext(long v, int w) => w is <= 0 or >= 8 ? (ulong)v : (ulong)v & ((1UL << (w * 8)) - 1);

    /// <summary>Sign-extend the low <paramref name="w"/> bytes of <paramref name="v"/> to 64 bits.</summary>
    private static long Sext(long v, int w)
    {
        if (w is <= 0 or >= 8) return v;
        int bits = w * 8;
        long m = 1L << (bits - 1);
        long masked = v & ((1L << bits) - 1);
        return (masked ^ m) - m;
    }

    /// <summary>Merge the low <paramref name="w"/> bytes of <paramref name="lo"/> into the known parent <paramref name="parent"/>.</summary>
    private static int RegisterOffset(RegId r) => r.Name is "ah" or "bh" or "ch" or "dh" ? 8 : 0;

    private static long MergeSlice(long parent, long value, int width, int offset)
    {
        long mask = ((1L << (width * 8)) - 1) << offset;
        return (parent & ~mask) | ((value << offset) & mask);
    }
}
