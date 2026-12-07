using DisasmStudio.Core.Analysis;
using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Formats;

namespace DisasmStudio.Core.IL;

/// <summary>
/// Low IL for ARM, Thumb and AArch64. Instructions outside the modeled integer and control-flow
/// subset retain their assembly text. Comparison and flag-setting instructions feed conditional
/// branches and assignments through the shared IL expression types.
/// </summary>
public sealed class ArmLifter : ILifter, IDisposable
{
    private enum FlagSource { None, Compare, Test, Result }
    private readonly record struct FlagDef(FlagSource Source, Expr Left, Expr Right);

    private readonly IBinaryImage _image;
    private readonly IReadOnlyDictionary<ulong, string> _names;
    private readonly IReadOnlyDictionary<ulong, ulong[]> _jumpTables;
    private readonly bool _is64;
    private FlagDef _flag;
    private VarExpr? _itPredicate;
    private ArmCondition _itFirst;

    public ArmLifter(IBinaryImage image, IReadOnlyDictionary<ulong, string> names,
        IReadOnlyDictionary<ulong, ulong[]> jumpTables)
    {
        _image = image;
        _names = names;
        _jumpTables = jumpTables;
        _is64 = image.Arch == Architecture.Arm64;
    }

    public void Dispose() { }

    private static readonly RegExpr X0 = new(new RegId("x0", 8));
    private static readonly RegExpr R0 = new(new RegId("r0", 4));

    public LiftedFunction Lift(Function fn)
    {
        var blocks = new List<LiftedBlock>();
        foreach (var bb in fn.Blocks)
        {
            var lb = new LiftedBlock { Start = bb.Start, End = bb.End, Out = bb.Out };
            _flag = default;   // flags don't carry meaningfully across block boundaries
            _itPredicate = null;

            int len = bb.End > bb.Start ? (int)Math.Min(bb.End - bb.Start, 1u << 20) : 4;
            byte[] bytes = _image.ReadBytesAtVa(bb.Start, len);
            byte itState = 0;
            for (int offset = 0; offset < bytes.Length;)
            {
                var remaining = bytes.AsSpan(offset);
                int size = ArmInstructionDecoder.InstructionSize(_image.Arch, remaining);
                if (size == 0 || size > remaining.Length) break;
                ulong address = bb.Start + (ulong)offset;
                var instruction = ArmInstructionDecoder.Decode(_image.Arch, remaining, address);
                if (instruction is { } decoded)
                {
                    if (_is64) LiftA64(address, decoded, lb.Stmts);
                    else
                    {
                        if (itState != 0 && decoded.ItState == 0)
                        {
                            decoded = decoded with
                            {
                                Condition = (ArmCondition)(itState >> 4),
                                UpdateFlags = decoded.UpdateFlags && !decoded.SuppressFlagsInIt,
                            };
                            itState = ArmInstructionDecoder.AdvanceIt(itState);
                        }
                        if (decoded.ItState != 0) itState = decoded.ItState;
                        LiftA32(address, decoded, lb.Stmts);
                        if (itState == 0) _itPredicate = null;
                    }
                }
                else
                {
                    // Preserve the decoder's width so an unmodeled instruction cannot shift later IL addresses.
                    lb.Stmts.Add(new AsmStmt { Va = address, Text = ArmInstructionDecoder.Raw(_image.Arch, remaining[..size]) });
                    _flag = default;
                    if (itState != 0) itState = ArmInstructionDecoder.AdvanceIt(itState);
                    if (itState == 0) _itPredicate = null;
                }
                offset += size;
            }

            blocks.Add(lb);
        }

        var lf = new LiftedFunction { Va = fn.EntryVa, Name = fn.Name, Blocks = blocks };
        foreach (var b in blocks) lf.ByStart[b.Start] = b;
        return lf;
    }

    private void LiftA64(ulong va, ArmDecodedInstruction ins, List<Stmt> outp)
    {
        void Emit(Stmt s) { s.Va = va; outp.Add(s); }
        ArmOperand[] ops = ins.Operands;
        string m = ins.Mnemonic;
        if (ops.Any(op => op.Type == ArmOperandKind.Register && !IsA64Integer(op.Register)))
        {
            Emit(new AsmStmt { Text = ins.Text });
            _flag = default;
            return;
        }

        // ---- control flow ----
        switch (m)
        {
            case "ret" or "retaa" or "retab": Emit(new ReturnStmt { Value = X0 }); return;
            case "nop": Emit(new NopStmt()); return;
            case "b" when ops.Length >= 1 && ops[0].Type == ArmOperandKind.Immediate:
                Emit(new GotoStmt { Target = (ulong)ops[0].Immediate }); return;
            case "bl" when ops.Length >= 1 && ops[0].Type == ArmOperandKind.Immediate:
            {
                ulong t = (ulong)ops[0].Immediate;
                string name = _names.TryGetValue(t, out var n) ? n : $"sub_{t:X}";
                Emit(new AssignStmt { Dest = X0, Src = new CallExpr(new SymExpr(t, name), [], name) });
                _flag = default;
                return;
            }
            case "blr" when ops.Length >= 1:
                Emit(new AssignStmt { Dest = X0, Src = new CallExpr(Val(ops[0], 8), [], null) });
                _flag = default;
                return;
            case "br":
                if (_jumpTables.TryGetValue(va, out var cases))
                    Emit(new SwitchTermStmt
                    {
                        Value = ops.Length > 0 ? Val(ops[0], 8) : new RawExpr("branch_target"),
                        Cases = cases,
                        Selectors = cases.Select(c => unchecked((long)c)).ToArray(),
                    });
                else Emit(new AsmStmt { Text = ins.Text });
                _flag = default;
                return;
            case "cbz" or "cbnz" when ops.Length >= 2:
            {
                int w = W(ops[0]);
                var cond = new CmpExpr(m == "cbz" ? CmpOp.Eq : CmpOp.Ne, Val(ops[0], w), new Const(0, w));
                Emit(new BranchStmt { Cond = cond, IfTrue = (ulong)ops[1].Immediate, IfFalse = va + 4 });
                return;
            }
            case "tbz" or "tbnz" when ops.Length >= 3:
            {
                int bit = (int)ops[1].Immediate;
                var masked = new BinExpr(BinOp.And, Val(ops[0], 8), new Const(1L << bit, 8), 8);
                var cond = new CmpExpr(m == "tbz" ? CmpOp.Eq : CmpOp.Ne, masked, new Const(0, 8));
                Emit(new BranchStmt { Cond = cond, IfTrue = (ulong)ops[2].Immediate, IfFalse = va + 4 });
                return;
            }
        }
        if (m.StartsWith("b.", StringComparison.Ordinal) && ops.Length >= 1)
        {
            Emit(new BranchStmt { Cond = Condition(ins.Condition), IfTrue = (ulong)ops[0].Immediate, IfFalse = va + 4 });
            return;
        }

        // ---- compares (deferred flag, no value written) ----
        switch (m)
        {
            case "cmp" when ops.Length >= 2:
                _flag = new FlagDef(FlagSource.Compare, Val(ops[0], W(ops[0])), Val(ops[1], W(ops[0]))); return;
            case "cmn" when ops.Length >= 2:
                _flag = new FlagDef(FlagSource.Compare, Val(ops[0], W(ops[0])), new UnaryExpr(UnOp.Neg, Val(ops[1], W(ops[0])), W(ops[0]))); return;
            case "tst" when ops.Length >= 2:
                _flag = new FlagDef(FlagSource.Test, Val(ops[0], W(ops[0])), Val(ops[1], W(ops[0]))); return;
        }

        // ---- moves ----
        switch (m)
        {
            case "mov" or "movz" when ops.Length >= 2 && ops[0].Type == ArmOperandKind.Register:
                Emit(Assign(RegE(ops[0].Register), Val(ops[1], W(ops[0])))); return;
            case "movn" or "mvn" when ops.Length >= 2 && ops[0].Type == ArmOperandKind.Register:
            {
                int w = W(ops[0]);
                Emit(Assign(RegE(ops[0].Register), new UnaryExpr(UnOp.Not, Val(ops[1], w), w))); return;
            }
            case "movk" when ops.Length >= 2 && ops[0].Type == ArmOperandKind.Register:
            {
                int w = W(ops[0]);
                var d = RegE(ops[0].Register);
                int shift = ops[1].Shift == ArmShift.None ? 0 : ops[1].ShiftValue;
                ulong field = 0xFFFFUL << shift;
                if (w < 8) field &= (1UL << (w * 8)) - 1;
                var cleared = new BinExpr(BinOp.And, d, new Const(unchecked((long)~field), w), w);
                var inserted = new BinExpr(BinOp.And, Val(ops[1], w), new Const(unchecked((long)field), w), w);
                Emit(Assign(d, new BinExpr(BinOp.Or, cleared, inserted, w))); return;
            }
            case "adr" or "adrp" when ops.Length >= 2 && ops[0].Type == ArmOperandKind.Register:
            {
                long addr = ops[1].Immediate;
                Expr src = _names.TryGetValue((ulong)addr, out var nm) ? new SymExpr((ulong)addr, nm) : new Const(addr, 8);
                Emit(Assign(RegE(ops[0].Register), src)); return;
            }
        }

        // ---- conditional select ----
        if ((m == "csel") && ops.Length >= 3 && ops[0].Type == ArmOperandKind.Register)
        {
            int w = W(ops[0]);
            Emit(Assign(RegE(ops[0].Register), new TernaryExpr(Condition(ins.Condition), Val(ops[1], w), Val(ops[2], w))));
            return;
        }
        if (m is "cset" or "csetm" && ops.Length >= 1 && ops[0].Type == ArmOperandKind.Register)
        {
            int w = W(ops[0]);
            Expr t = m == "cset" ? new Const(1, w) : new Const(-1, w);
            Emit(Assign(RegE(ops[0].Register), new TernaryExpr(Condition(ins.Condition), t, new Const(0, w))));
            return;
        }

        // ---- loads / stores ----
        if (IsLoad(m) && ops.Length >= 2 && ops[0].Type == ArmOperandKind.Register && ops[1].Type == ArmOperandKind.Memory)
        { EmitLoad(m, ins, ops, Emit); return; }
        if (IsLoad(m) && ops.Length >= 2 && ops[0].Type == ArmOperandKind.Register && ops[1].Type == ArmOperandKind.Immediate)
        {
            var destination = RegE(ops[0].Register);
            Emit(Assign(destination, ReadMemory(new Const(ops[1].Immediate, 8), MemWidth(m, ops[0]), destination.Size, SignedLoad(m))));
            return;
        }
        if (IsStore(m) && ops.Length >= 2 && ops[0].Type == ArmOperandKind.Register && ops[1].Type == ArmOperandKind.Memory)
        { EmitStore(m, ins, ops, Emit); return; }
        if ((m == "ldp" || m == "stp") && ops.Length >= 3 && ops[2].Type == ArmOperandKind.Memory)
        { EmitPair(m, ins, ops, Emit); return; }

        // ---- two-source arithmetic / logical ----
        if (ArithOp(m) is BinOp bop && ops.Length >= 3 && ops[0].Type == ArmOperandKind.Register)
        {
            var d = RegE(ops[0].Register); int w = W(ops[0]);
            Emit(Assign(d, new BinExpr(bop, Val(ops[1], w), Val(ops[2], w), w)));
            SetFlags(ins, d, w);
            return;
        }
        // bic/orn: op1 <op> ~op2
        if ((m is "bic" or "bics" or "orn" or "eon") && ops.Length >= 3 && ops[0].Type == ArmOperandKind.Register)
        {
            var d = RegE(ops[0].Register); int w = W(ops[0]);
            var notR = new UnaryExpr(UnOp.Not, Val(ops[2], w), w);
            Emit(Assign(d, new BinExpr(m switch { "orn" => BinOp.Or, "eon" => BinOp.Xor, _ => BinOp.And }, Val(ops[1], w), notR, w)));
            SetFlags(ins, d, w);
            return;
        }
        if ((m is "neg" or "negs") && ops.Length >= 2 && ops[0].Type == ArmOperandKind.Register)
        {
            var d = RegE(ops[0].Register); int w = W(ops[0]);
            Emit(Assign(d, new UnaryExpr(UnOp.Neg, Val(ops[1], w), w)));
            SetFlags(ins, d, w);
            return;
        }
        // madd/msub: op0 = op3 +/- op1*op2
        if ((m is "madd" or "msub" or "mul" or "mneg") && ops.Length >= 3 && ops[0].Type == ArmOperandKind.Register)
        {
            var d = RegE(ops[0].Register); int w = W(ops[0]);
            var prod = new BinExpr(BinOp.Mul, Val(ops[1], w), Val(ops[2], w), w);
            Expr src = m switch
            {
                "madd" when ops.Length >= 4 => new BinExpr(BinOp.Add, Val(ops[3], w), prod, w),
                "msub" when ops.Length >= 4 => new BinExpr(BinOp.Sub, Val(ops[3], w), prod, w),
                "mneg" => new UnaryExpr(UnOp.Neg, prod, w),
                _ => prod,
            };
            Emit(Assign(d, src));
            return;
        }

        // Outside the lifted subset — carry verbatim and assume flags touched.
        Emit(new AsmStmt { Text = ins.Text });
        _flag = default;
    }

    // ---- load / store helpers ----

    private static bool IsLoad(string m) => m is "ldr" or "ldrb" or "ldrh" or "ldrsb" or "ldrsh" or "ldrsw"
        or "ldur" or "ldurb" or "ldurh" or "ldursb" or "ldursh" or "ldursw" or "ldar" or "ldxr";
    private static bool IsStore(string m) => m is "str" or "strb" or "strh"
        or "stur" or "sturb" or "sturh" or "stlr" or "stxr";

    private void EmitLoad(string m, ArmDecodedInstruction ins, ArmOperand[] ops, Action<Stmt> emit)
    {
        var d = RegE(ops[0].Register);
        int w = MemWidth(m, ops[0]);
        bool signed = SignedLoad(m);
        var mem = ops[1];
        bool post = ins.WriteBack && ops.Length >= 3 && ops[2].Type == ArmOperandKind.Immediate;
        if (ins.WriteBack && !post)   // pre-index: base += disp, then load from base
        {
            emit(Assign(RegE(mem.Memory.Base), AddDisp(RegE(mem.Memory.Base), mem.Memory.Displacement)));
            emit(Assign(d, ReadMemory(RegE(mem.Memory.Base), w, d.Size, signed)));
        }
        else if (post)                        // post-index: load from base, then base += imm
        {
            emit(Assign(d, ReadMemory(RegE(mem.Memory.Base), w, d.Size, signed)));
            emit(Assign(RegE(mem.Memory.Base), AddDisp(RegE(mem.Memory.Base), ops[2].Immediate)));
        }
        else emit(Assign(d, ReadMemory(Addr(mem), w, d.Size, signed)));
    }

    private void EmitStore(string m, ArmDecodedInstruction ins, ArmOperand[] ops, Action<Stmt> emit)
    {
        var src = Val(ops[0], W(ops[0]));
        int w = MemWidth(m, ops[0]);
        var mem = ops[1];
        bool post = ins.WriteBack && ops.Length >= 3 && ops[2].Type == ArmOperandKind.Immediate;
        if (ins.WriteBack && !post)
        {
            emit(Assign(RegE(mem.Memory.Base), AddDisp(RegE(mem.Memory.Base), mem.Memory.Displacement)));
            emit(Assign(new LoadExpr(RegE(mem.Memory.Base), w), src));
        }
        else if (post)
        {
            emit(Assign(new LoadExpr(RegE(mem.Memory.Base), w), src));
            emit(Assign(RegE(mem.Memory.Base), AddDisp(RegE(mem.Memory.Base), ops[2].Immediate)));
        }
        else emit(Assign(new LoadExpr(Addr(mem), w), src));
    }

    private void EmitPair(string m, ArmDecodedInstruction ins, ArmOperand[] ops, Action<Stmt> emit)
    {
        bool load = m == "ldp";
        var mem = ops[2];
        int w = W(ops[0]);                       // element width (x = 8, w = 4)
        long disp = mem.Memory.Displacement;
        bool post = ins.WriteBack && ops.Length >= 4 && ops[3].Type == ArmOperandKind.Immediate;

        if (ins.WriteBack && !post)      // pre-index: fold disp into the base up front
        {
            emit(Assign(RegE(mem.Memory.Base), AddDisp(RegE(mem.Memory.Base), disp)));
            disp = 0;
        }

        Expr a0 = AddrOf(mem.Memory.Base, disp);
        Expr a1 = AddrOf(mem.Memory.Base, disp + w);
        if (load)
        {
            emit(Assign(RegE(ops[0].Register), new LoadExpr(a0, w)));
            emit(Assign(RegE(ops[1].Register), new LoadExpr(a1, w)));
        }
        else
        {
            emit(Assign(new LoadExpr(a0, w), RegE(ops[0].Register)));
            emit(Assign(new LoadExpr(a1, w), RegE(ops[1].Register)));
        }

        if (post) emit(Assign(RegE(mem.Memory.Base), AddDisp(RegE(mem.Memory.Base), ops[3].Immediate)));
    }

    // ---- operand lowering ----

    private Expr Val(ArmOperand op, int width)
    {
        int w = width == 0 ? 8 : width;
        switch (op.Type)
        {
            case ArmOperandKind.Register:
                return Shifted(RegisterValue(op.Register, w), op, w);
            case ArmOperandKind.Immediate:
                return Shifted(new Const(op.Immediate, w), op, w);   // e.g. `#1, lsl #12` → 0x1000 (folded downstream)
            case ArmOperandKind.Memory:
                return new LoadExpr(Addr(op), w);                    // the index shift is handled inside Addr
            default:
                return new RawExpr(op.Type.ToString());
        }
    }

    // Apply the shift recorded on an operand before it is used in an expression.
    private static Expr Shifted(Expr expression, ArmOperand op, int width)
    {
        if (op.Extend != ArmExtend.None)
        {
            int bytes = op.Extend switch { ArmExtend.Uxtb or ArmExtend.Sxtb => 1, ArmExtend.Uxth or ArmExtend.Sxth => 2,
                ArmExtend.Uxtw or ArmExtend.Sxtw => 4, _ => 8 };
            bool sign = op.Extend is ArmExtend.Sxtb or ArmExtend.Sxth or ArmExtend.Sxtw or ArmExtend.Sxtx;
            Expr narrowed = expression.Size <= bytes || bytes == 8 ? expression
                : new BinExpr(BinOp.And, expression, new Const((1L << (8 * bytes)) - 1, bytes), bytes);
            expression = new UnaryExpr(sign ? UnOp.SignExtend : UnOp.ZeroExtend, narrowed, width);
        }
        if (op.Shift == ArmShift.Rrx) return new RawExpr(op.Format());
        if (op.Shift == ArmShift.None && op.ShiftValue == 0) return expression;
        Expr amount = op.ShiftRegister.IsValid ? RegE(op.ShiftRegister) : new Const(op.ShiftValue, width);
        return new BinExpr(ShiftOp(op.Shift), expression, amount, width);
    }

    /// <summary>Address expression of a memory operand: <c>base + (index &lt;&lt; shift) + disp</c>.</summary>
    private Expr Addr(ArmOperand op)
    {
        var mem = op.Memory;
        Expr? acc = Has(mem.Base) ? RegE(mem.Base) : null;
        if (Has(mem.Index))
        {
            Expr ix = Shifted(RegisterValue(mem.Index, WidthOf(mem.Index.Name)), op, 8);
            acc = acc is null ? ix : new BinExpr(op.SubtractIndex ? BinOp.Sub : BinOp.Add, acc, ix, 8);
        }
        if (mem.Displacement != 0)
        {
            var d = new Const(mem.Displacement, 8);   // negative disp renders as `base - N` in the emitter
            acc = acc is null ? d : new BinExpr(BinOp.Add, acc, d, 8);
        }
        return acc ?? new Const(0, 8);
    }

    private static Expr AddrOf(ArmRegister baseReg, long disp) =>
        disp == 0 ? RegE(baseReg) : new BinExpr(BinOp.Add, RegE(baseReg), new Const(disp, 8), 8);

    private static AssignStmt Assign(Expr dest, Expr src) => new() { Dest = dest, Src = src };
    private static Expr AddDisp(Expr baseExpr, long disp) => new BinExpr(BinOp.Add, baseExpr, new Const(disp, 8), 8);

    private static RegExpr RegE(ArmRegister r) => new(new RegId(r.Name, WidthOf(r.Name)));
    private static Expr RegisterValue(ArmRegister register, int width) => register.Name is "wzr" or "xzr" ? new Const(0, width) : RegE(register);
    private static bool IsA64Integer(ArmRegister r) => r.IsValid && (r.Name[0] is 'x' or 'w' || r.Name is "sp" or "lr" or "fp");

    private static bool SignedLoad(string operation) => operation.EndsWith("sb", StringComparison.Ordinal)
        || operation.EndsWith("sh", StringComparison.Ordinal) || operation.EndsWith("sw", StringComparison.Ordinal);

    private static Expr ReadMemory(Expr address, int width, int resultWidth, bool signed)
    {
        var load = new LoadExpr(address, width);
        return width == resultWidth ? load : new UnaryExpr(signed ? UnOp.SignExtend : UnOp.ZeroExtend, load, resultWidth);
    }

    private static int W(ArmOperand op) => op.Type == ArmOperandKind.Register ? WidthOf(op.Register.Name) : 8;

    private static bool Has(ArmRegister r) => r.IsValid;

    private static int WidthOf(string name)
    {
        if (string.IsNullOrEmpty(name)) return 8;
        char c = name[0];
        if (c == 'w') return 4;    // w0..w30, wsp, wzr
        if (c == 'x') return 8;    // x0..x30, xzr
        return 8;                  // sp, lr, xzr, and anything else default to 64-bit
    }

    private static int MemWidth(string m, ArmOperand reg)
    {
        if (m.EndsWith("sw", StringComparison.Ordinal)) return 4;
        if (m.EndsWith("b", StringComparison.Ordinal)) return 1;
        if (m.EndsWith("h", StringComparison.Ordinal)) return 2;
        return W(reg);
    }

    private void SetFlags(ArmDecodedInstruction ins, Expr dest, int w)
    {
        if (ins.UpdateFlags) _flag = new FlagDef(FlagSource.Result, dest, new Const(0, w));
    }

    private static BinOp? ArithOp(string m) => m switch
    {
        "add" or "adds" => BinOp.Add,
        "sub" or "subs" => BinOp.Sub,
        "and" or "ands" => BinOp.And,
        "orr" => BinOp.Or,
        "eor" => BinOp.Xor,
        "lsl" or "lsls" => BinOp.Shl,
        "lsr" or "lsrs" => BinOp.Shr,
        "asr" or "asrs" => BinOp.Sar,
        "ror" => BinOp.Ror,
        "udiv" => BinOp.UDiv,
        "sdiv" => BinOp.SDiv,
        _ => null,
    };

    private static BinOp ShiftOp(ArmShift s) => s switch
    {
        ArmShift.Lsl => BinOp.Shl,
        ArmShift.Lsr => BinOp.Shr,
        ArmShift.Asr => BinOp.Sar,
        ArmShift.Ror => BinOp.Ror,
        _ => BinOp.Shl,
    };

    // ---- flag → condition lowering ----

    private Expr Condition(ArmCondition cc)
    {
        var f = _flag;
        if (f.Source == FlagSource.None) return new RawExpr(CcName(cc));

        if (f.Source == FlagSource.Compare)
            return CompareCond(cc, f.Left, f.Right);

        // Test / Result → compare against zero.
        Expr lhs = f.Source == FlagSource.Test
            ? (f.Left.Equals(f.Right) ? f.Left : new BinExpr(BinOp.And, f.Left, f.Right, Math.Max(1, f.Left.Size)))
            : f.Left;
        return ZeroCond(cc, lhs);
    }

    private static Expr CompareCond(ArmCondition cc, Expr a, Expr b) => cc switch
    {
        ArmCondition.Eq => new CmpExpr(CmpOp.Eq, a, b),
        ArmCondition.Ne => new CmpExpr(CmpOp.Ne, a, b),
        ArmCondition.Hs => new CmpExpr(CmpOp.UGe, a, b),
        ArmCondition.Lo => new CmpExpr(CmpOp.ULt, a, b),
        ArmCondition.Hi => new CmpExpr(CmpOp.UGt, a, b),
        ArmCondition.Ls => new CmpExpr(CmpOp.ULe, a, b),
        ArmCondition.Ge => new CmpExpr(CmpOp.SGe, a, b),
        ArmCondition.Lt => new CmpExpr(CmpOp.SLt, a, b),
        ArmCondition.Gt => new CmpExpr(CmpOp.SGt, a, b),
        ArmCondition.Le => new CmpExpr(CmpOp.SLe, a, b),
        ArmCondition.Mi => new CmpExpr(CmpOp.SLt, a, b),
        ArmCondition.Pl => new CmpExpr(CmpOp.SGe, a, b),
        ArmCondition.Al => new Const(1, 1),
        _ => new RawExpr(CcName(cc)),
    };

    private static Expr ZeroCond(ArmCondition cc, Expr lhs)
    {
        var zero = new Const(0, lhs.Size == 0 ? 8 : lhs.Size);
        return cc switch
        {
            ArmCondition.Eq => new CmpExpr(CmpOp.Eq, lhs, zero),
            ArmCondition.Ne => new CmpExpr(CmpOp.Ne, lhs, zero),
            ArmCondition.Mi => new CmpExpr(CmpOp.SLt, lhs, zero),
            ArmCondition.Pl => new CmpExpr(CmpOp.SGe, lhs, zero),
            ArmCondition.Gt => new CmpExpr(CmpOp.SGt, lhs, zero),
            ArmCondition.Ge => new CmpExpr(CmpOp.SGe, lhs, zero),
            ArmCondition.Lt => new CmpExpr(CmpOp.SLt, lhs, zero),
            ArmCondition.Le => new CmpExpr(CmpOp.SLe, lhs, zero),
            ArmCondition.Al => new Const(1, 1),
            _ => new RawExpr(CcName(cc)),
        };
    }

    private static string CcName(ArmCondition cc) => "cc_" + cc.ToString().ToLowerInvariant();

    // ================================================================================================
    //  32-bit ARM (A32) + Thumb. Dispatched on the condition-independent operation; the condition
    //  suffix rides on the mnemonic in A32, and a predicated non-branch becomes a conditional assignment.
    // ================================================================================================

    private void LiftA32(ulong va, ArmDecodedInstruction ins, List<Stmt> outp)
    {
        void Emit(Stmt s) { s.Va = va; outp.Add(s); }
        ArmOperand[] ops = ins.Operands;
        var cc = ins.Condition;
        ulong fall = va + (ulong)ins.Insn.Length;

        // A predicated value-producing instruction is a conditional move: dest = cc ? src : dest.
        Expr Predicate(ArmCondition condition) => _itPredicate is { } predicate
            ? condition == _itFirst ? predicate : new CmpExpr(CmpOp.Eq, predicate, new Const(0, 1))
            : Condition(condition);
        void Assn(Expr dest, Expr src) =>
            Emit(Assign(dest, IsUncond(cc) ? src : new TernaryExpr(Predicate(cc), src, dest)));

        switch (ins.Operation)
        {
            case "push" when ops.Length > 0 && IsUncond(cc):
            {
                int n = ops.Length;
                Emit(Assign(SpA, new BinExpr(BinOp.Sub, SpA, new Const(4L * n, 4), 4)));
                for (int k = 0; k < n; k++)
                    Emit(Assign(new LoadExpr(SpPlus(4 * k), 4), RegEA(ops[k])));
                return;
            }
            case "pop" when ops.Length > 0 && IsUncond(cc):
            {
                int n = ops.Length;
                bool hasPc = false;
                for (int k = 0; k < n; k++)
                {
                    if (ops[k].Type == ArmOperandKind.Register && ops[k].Register.Name == "pc") { hasPc = true; continue; }
                    Emit(Assign(RegEA(ops[k]), new LoadExpr(SpPlus(4 * k), 4)));
                }
                Emit(Assign(SpA, new BinExpr(BinOp.Add, SpA, new Const(4L * n, 4), 4)));
                if (hasPc) Emit(new ReturnStmt { Value = R0 });
                return;
            }

            case "nop": Emit(new NopStmt()); return;
            case "it":
                _itFirst = (ArmCondition)(ins.ItState >> 4);
                _itPredicate = new VarExpr(new Variable { Name = $"it_{va:X}", Size = 1, Class = VarClass.Temp });
                Emit(Assign(_itPredicate, Condition(_itFirst)));
                return;

            case "b" when ops.Length >= 1:
                if (IsUncond(cc)) Emit(new GotoStmt { Target = (ulong)ops[0].Immediate });
                else Emit(new BranchStmt { Cond = Predicate(cc), IfTrue = (ulong)ops[0].Immediate, IfFalse = fall });
                return;
            case "cbz" or "cbnz" when ops.Length >= 2:
                Emit(new BranchStmt
                {
                    Cond = new CmpExpr(ins.Operation == "cbz" ? CmpOp.Eq : CmpOp.Ne, ValA(ops[0]), new Const(0, 4)),
                    IfTrue = (ulong)ops[1].Immediate, IfFalse = fall,
                });
                return;

            case "bl" or "blx" when ops.Length >= 1 && IsUncond(cc):
            {
                if (ops[0].Type == ArmOperandKind.Immediate)
                {
                    ulong t = (ulong)ops[0].Immediate;
                    string name = _names.TryGetValue(t, out var n) ? n : $"sub_{t:X}";
                    Emit(Assign(R0, new CallExpr(new SymExpr(t, name), [], name)));
                }
                else Emit(Assign(R0, new CallExpr(ValA(ops[0]), [], null)));
                _flag = default;
                return;
            }

            case "bx" when ops.Length >= 1:
                if (ops[0].Type == ArmOperandKind.Register && ops[0].Register.Name == "lr" && IsUncond(cc)) Emit(new ReturnStmt { Value = R0 });
                else Emit(new AsmStmt { Text = ins.Text });
                return;

            case "cmp" when ops.Length >= 2:
                _flag = new FlagDef(FlagSource.Compare, ValA(ops[0]), ValA(ops[1])); return;
            case "cmn" when ops.Length >= 2:
                _flag = new FlagDef(FlagSource.Compare, ValA(ops[0]), new UnaryExpr(UnOp.Neg, ValA(ops[1]), 4)); return;
            case "tst" or "teq" when ops.Length >= 2:
                _flag = new FlagDef(FlagSource.Test, ValA(ops[0]), ValA(ops[1])); return;

            case "mov" or "movw" when ops.Length >= 2 && ops[0].Type == ArmOperandKind.Register:
                if (ins.Insn.Flow == FlowKind.Ret && IsUncond(cc)) { Emit(new ReturnStmt { Value = R0 }); return; }
                if (ops[0].Register.Name == "pc") { Emit(new AsmStmt { Text = ins.Text }); return; }
                Assn(RegEA(ops[0]), ValA(ops[1])); SetFlagsA(ins, RegEA(ops[0])); return;
            case "movt" when ops.Length >= 2:
                var dest = RegEA(ops[0]);
                var old = new BinExpr(BinOp.And, dest, new Const(0xffff, 4), 4);
                Assn(dest, new BinExpr(BinOp.Or, old, new Const(ops[1].Immediate << 16, 4), 4));
                return;
            case "adr" when ops.Length >= 2:
                Assn(RegEA(ops[0]), _names.TryGetValue((ulong)ops[1].Immediate, out var symbol)
                    ? new SymExpr((ulong)ops[1].Immediate, symbol) : ValA(ops[1]));
                return;
            case "mvn" when ops.Length >= 2 && ops[0].Type == ArmOperandKind.Register:
                Assn(RegEA(ops[0]), new UnaryExpr(UnOp.Not, ValA(ops[1]), 4)); SetFlagsA(ins, RegEA(ops[0])); return;
        }

        // load / store
        if (IsLoadA(ins.Operation) && ops.Length >= 2 && ops[0].Type == ArmOperandKind.Register && ops[0].Register.Name != "pc"
            && ops[1].Type == ArmOperandKind.Immediate)
        {
            Assn(RegEA(ops[0]), ReadMemory(new Const(ops[1].Immediate, 4), MemWidthA(ins.Operation), 4, SignedLoad(ins.Operation)));
            return;
        }
        // Only an unconditional store maps to a plain assignment; a predicated store has no clean IL form,
        // so it falls through to a verbatim AsmStmt rather than emitting a wrong unconditional write.
        bool load = IsLoadA(ins.Operation), store = IsStoreA(ins.Operation);
        if ((load || (store && IsUncond(cc))) && ops.Length >= 2 && ops[0].Type == ArmOperandKind.Register
            && ops[0].Register.Name != "pc" && ops[1].Type == ArmOperandKind.Memory
            && (!ins.WriteBack || (IsUncond(cc) && ops[1].Memory.Base != ops[0].Register)))
        {
            var memory = ops[1];
            var basis = new RegExpr(new RegId(memory.Memory.Base.Name, 4));
            bool post = ins.WriteBack && ops.Length >= 3;
            Expr address = AddrA(memory);
            if (ins.WriteBack && !post)
            {
                Emit(Assign(basis, address));
                address = basis;
            }
            int w = MemWidthA(ins.Operation);
            if (load) Assn(RegEA(ops[0]), ReadMemory(address, w, 4, SignedLoad(ins.Operation)));
            else Emit(Assign(new LoadExpr(address, w), ValA(ops[0])));
            if (post)
            {
                var postOffset = ops[2];
                Emit(Assign(basis, new BinExpr(postOffset.SubtractIndex ? BinOp.Sub : BinOp.Add, basis, ValA(postOffset), 4)));
            }
            return;
        }

        // two-source arithmetic / logical (3-operand; fall back to 2-operand accumulate form)
        if (ArithOpA(ins.Operation) is BinOp bop && ops.Length >= 2 && ops[0].Type == ArmOperandKind.Register && ops[0].Register.Name != "pc")
        {
            var d = RegEA(ops[0]);
            // RSB is reverse-subtract (Op2 - Rn). Everything else is Rn <op> Op2. Both have a 3-operand
            // form (Rd, Rn, Op2) and a 2-operand shorthand (Rd, Op2) where Rn == Rd.
            Expr src = ins.Operation == "rsb"
                ? (ops.Length >= 3 ? new BinExpr(BinOp.Sub, ValA(ops[2]), ValA(ops[1]), 4)
                                   : new BinExpr(BinOp.Sub, ValA(ops[1]), d, 4))
                : (ops.Length >= 3 ? new BinExpr(bop, ValA(ops[1]), ValA(ops[2]), 4)
                                   : new BinExpr(bop, d, ValA(ops[1]), 4));
            Assn(d, src);
            SetFlagsA(ins, d);
            return;
        }
        if (ins.Operation == "bic" && ops.Length >= 3 && ops[0].Type == ArmOperandKind.Register)
        {
            var d = RegEA(ops[0]);
            Assn(d, new BinExpr(BinOp.And, ValA(ops[1]), new UnaryExpr(UnOp.Not, ValA(ops[2]), 4), 4));
            SetFlagsA(ins, d);
            return;
        }

        Emit(new AsmStmt { Text = ins.Text });
        _flag = default;
    }

    // ---- A32 helpers ----

    private static readonly RegExpr SpA = new(new RegId("sp", 4));
    private static Expr SpPlus(int off) => off == 0 ? SpA : new BinExpr(BinOp.Add, SpA, new Const(off, 4), 4);

    private static bool IsUncond(ArmCondition cc) => cc is ArmCondition.Al or ArmCondition.Nv;

    private static bool IsLoadA(string id) => id is "ldr" or "ldrb"
        or "ldrh" or "ldrsb" or "ldrsh";
    private static bool IsStoreA(string id) => id is "str" or "strb"
        or "strh";

    private static int MemWidthA(string id) => id switch
    {
        "ldrb" or "ldrsb" or "strb" => 1,
        "ldrh" or "ldrsh" or "strh" => 2,
        _ => 4,
    };

    private static BinOp? ArithOpA(string id) => id switch
    {
        "add" => BinOp.Add,
        "sub" or "rsb" => BinOp.Sub,
        "and" => BinOp.And,
        "orr" => BinOp.Or,
        "eor" => BinOp.Xor,
        "mul" => BinOp.Mul,
        "lsl" => BinOp.Shl,
        "lsr" => BinOp.Shr,
        "asr" => BinOp.Sar,
        "ror" => BinOp.Ror,
        "udiv" => BinOp.UDiv,
        "sdiv" => BinOp.SDiv,
        _ => null,
    };

    private void SetFlagsA(ArmDecodedInstruction ins, Expr dest)
    {
        if (ins.UpdateFlags) _flag = new FlagDef(FlagSource.Result, dest, new Const(0, 4));
    }

    private static RegExpr RegEA(ArmOperand op) => new(new RegId(op.Register.Name, 4));

    private Expr ValA(ArmOperand op)
    {
        switch (op.Type)
        {
            case ArmOperandKind.Register:
            {
                return Shifted(RegEA(op), op, 4);
            }
            case ArmOperandKind.Immediate:
                return new Const(op.Immediate, 4);
            case ArmOperandKind.Memory:
                return new LoadExpr(AddrA(op), 4);
            default:
                return new RawExpr(op.Type.ToString());
        }
    }

    private Expr AddrA(ArmOperand op)
    {
        var mem = op.Memory;
        Expr? acc = HasA(mem.Base) ? new RegExpr(new RegId(mem.Base.Name, 4)) : null;
        if (HasA(mem.Index))
        {
            Expr ix = new RegExpr(new RegId(mem.Index.Name, 4));
            ix = Shifted(ix, op, 4);
            acc = acc is null ? ix : new BinExpr(op.SubtractIndex ? BinOp.Sub : BinOp.Add, acc, ix, 4);
        }
        if (mem.Displacement != 0)
        {
            var d = new Const(mem.Displacement, 4);
            acc = acc is null ? d : new BinExpr(BinOp.Add, acc, d, 4);
        }
        return acc ?? new Const(0, 4);
    }

    private static bool HasA(ArmRegister r) => r.IsValid;

}
