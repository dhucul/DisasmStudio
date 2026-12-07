using DisasmStudio.Core.Disasm.X86;

namespace DisasmStudio.Core.IL;

public sealed partial class Lifter
{
    private readonly record struct ApxFlags(Expr Carry, Expr Parity, Expr Zero, Expr Sign, Expr Overflow);

    private bool LiftApx(in Instruction ins, Action<Stmt> emit)
    {
        if (ins.DefaultFlags is { } fallback)
        {
            LiftApxCompare(ins, fallback, emit);
            return true;
        }
        if (ins.Mnemonic is >= Mnemonic.Cfcmova and <= Mnemonic.Cfcmovs or >= Mnemonic.Cmova and <= Mnemonic.Cmovs)
        {
            LiftApxConditionalMove(ins, emit);
            return true;
        }
        if (ins.Mnemonic is >= Mnemonic.Seta and <= Mnemonic.Sets or >= Mnemonic.Setzua and <= Mnemonic.Setzus)
        {
            AssignApx(ins, ApxCondition(ins.ConditionCode, CurrentApxFlags()), emit);
            return true;
        }
        if (ins.Op0Kind == OpKind.Memory && ins.OpCount == 3 && ins.ConditionCode != ConditionCode.None)
        {
            LiftApxAtomicCompareAdd(ins, emit);
            return true;
        }

        switch (ins.Mnemonic)
        {
            case Mnemonic.Aadd or Mnemonic.Aand or Mnemonic.Aor or Mnemonic.Axor:
                LiftApxAtomicUpdate(ins, emit);
                return true;
            case Mnemonic.Push2 or Mnemonic.Push2P or Mnemonic.Pop2 or Mnemonic.Pop2P:
                LiftApxStackPair(ins, emit);
                return true;
            case Mnemonic.Add or Mnemonic.Sub or Mnemonic.Adc or Mnemonic.Sbb or Mnemonic.Adcx or Mnemonic.Adox
                or Mnemonic.And or Mnemonic.Or or Mnemonic.Xor or Mnemonic.Andn
                or Mnemonic.Inc or Mnemonic.Dec or Mnemonic.Neg or Mnemonic.Not:
                LiftApxAlu(ins, emit);
                return true;
            case Mnemonic.Sal or Mnemonic.Shl or Mnemonic.Shr or Mnemonic.Sar or Mnemonic.Shlx or Mnemonic.Shrx or Mnemonic.Sarx
                or Mnemonic.Shrd or Mnemonic.Shld or Mnemonic.Rol or Mnemonic.Ror or Mnemonic.Rorx or Mnemonic.Rcl or Mnemonic.Rcr:
                LiftApxShift(ins, emit);
                return true;
            case Mnemonic.Imul or Mnemonic.Imulzu or Mnemonic.Mul or Mnemonic.Mulx or Mnemonic.Div or Mnemonic.Idiv:
                LiftApxMultiplyDivide(ins, emit);
                return true;
            case Mnemonic.Bextr or Mnemonic.Bzhi or Mnemonic.Blsi or Mnemonic.Blsmsk or Mnemonic.Blsr or Mnemonic.Pdep
                or Mnemonic.Pext or Mnemonic.Lzcnt or Mnemonic.Tzcnt or Mnemonic.Popcnt or Mnemonic.Movbe or Mnemonic.Crc32:
                LiftApxBitOperation(ins, emit);
                return true;
            case Mnemonic.Kmovb or Mnemonic.Kmovw or Mnemonic.Kmovd or Mnemonic.Kmovq:
            {
                int width = ins.Mnemonic switch { Mnemonic.Kmovb => 1, Mnemonic.Kmovw => 2, Mnemonic.Kmovd => 4, _ => 8 };
                AssignApx(ins, new UnaryExpr(UnOp.ZeroExtend, ApxWidth(ApxOperand(ins, 1, width), width), DestWidth(ins)), emit);
                return true;
            }
            default:
                return LiftX86Hardware(ins, emit);
        }
    }

    private static Const ApxBool(bool value) => new(value ? 1 : 0, 1);
    private static Expr ApxNot(Expr e) => e is Const c ? ApxBool(c.Value == 0) : new CmpExpr(CmpOp.Eq, e, ApxBool(false));
    private static Expr Equal(Expr left, Expr right) => left.Equals(right) ? ApxBool(true)
        : left is Const && right is Const ? ApxBool(false) : new CmpExpr(CmpOp.Eq, left, right);
    private static Expr Less(Expr left, Expr right) => new CmpExpr(CmpOp.ULt, left, right);
    private static Expr Negative(Expr value) => new CmpExpr(CmpOp.SLt, value, new Const(0, value.Size));
    private static Expr ApxWidth(Expr value, int width) => value.Size == width ? value : new UnaryExpr(UnOp.ZeroExtend, value, width);
    private static Expr BitExpr(BinOp op, Expr left, Expr right) => new BinExpr(op, left, right, left.Size);
    private static Expr Select(Expr condition, Expr yes, Expr no) => condition is Const c ? (c.Value != 0 ? yes : no)
        : yes.Equals(no) ? yes : new TernaryExpr(condition, yes, no);

    private void SetApxFlags(ApxFlags flags) => _flag = new FlagDef { Detailed = flags };

    private static ApxFlags RawApxFlags() => new(new RawExpr("cc_b"), new RawExpr("parity"),
        new RawExpr("cc_e"), new RawExpr("cc_s"), new RawExpr("overflow"));

    private static ApxFlags ResultFlags(Expr value, Expr cf, Expr of) =>
        new(cf, new IntegerIntrinsicExpr(IntegerIntrinsic.ParityEven, 1, value),
            Equal(value, new Const(0, value.Size)), Negative(value), of);

    private static ApxFlags SubtractFlags(Expr left, Expr right) => ResultFlags(BitExpr(BinOp.Sub, left, right), Less(left, right),
        Negative(BitExpr(BinOp.And, BitExpr(BinOp.Xor, left, right),
            BitExpr(BinOp.Xor, left, BitExpr(BinOp.Sub, left, right)))));

    internal static Expr ApxComparePredicate(ConditionCode condition, Expr left, Expr right) =>
        ApxCondition(condition, SubtractFlags(left, right));

    private ApxFlags CurrentApxFlags()
    {
        var f = _flag;
        if (f.Detailed is { } flags) return flags;
        var unknown = RawApxFlags();
        return f.Source switch
        {
            FlagSource.Compare => SubtractFlags(f.Left, f.Right),
            FlagSource.Test => ResultFlags(BitExpr(BinOp.And, f.Left, f.Right), ApxBool(false), ApxBool(false)),
            FlagSource.Result => ResultFlags(f.Left, unknown.Carry, unknown.Overflow),
            _ => unknown,
        };
    }

    private static Expr ApxCondition(ConditionCode code, ApxFlags flags)
    {
        Expr SignedLess() => BitExpr(BinOp.Xor, flags.Sign, flags.Overflow);
        return code switch
        {
            ConditionCode.t => ApxBool(true), ConditionCode.f => ApxBool(false),
            ConditionCode.o => flags.Overflow, ConditionCode.no => ApxNot(flags.Overflow),
            ConditionCode.b => flags.Carry, ConditionCode.ae => ApxNot(flags.Carry),
            ConditionCode.e => flags.Zero, ConditionCode.ne => ApxNot(flags.Zero),
            ConditionCode.be => BitExpr(BinOp.Or, flags.Carry, flags.Zero),
            ConditionCode.a => ApxNot(BitExpr(BinOp.Or, flags.Carry, flags.Zero)),
            ConditionCode.s => flags.Sign, ConditionCode.ns => ApxNot(flags.Sign),
            ConditionCode.p => flags.Parity, ConditionCode.np => ApxNot(flags.Parity),
            ConditionCode.l => SignedLess(), ConditionCode.ge => ApxNot(SignedLess()),
            ConditionCode.le => BitExpr(BinOp.Or, SignedLess(), flags.Zero),
            ConditionCode.g => ApxNot(BitExpr(BinOp.Or, SignedLess(), flags.Zero)),
            _ => new RawExpr(CcName(code)),
        };
    }

    private Expr CaptureApx(Expr expr, Action<Stmt> emit)
    {
        if (expr is Const or VarExpr) return expr;
        var value = NewApxTemporary("apx_value", Math.Max(1, expr.Size));
        emit(new AssignStmt { Dest = value, Src = expr, MustExecute = expr is LoadExpr or AtomicUpdateExpr });
        return value;
    }

    private VarExpr NewApxTemporary(string name, int width, VarClass kind = VarClass.Temp)
    {
        var variable = new Variable { Name = $"{name}_{_temporaries.Count}", Size = width, Class = kind };
        _temporaries.Add(variable);
        return new VarExpr(variable);
    }

    private Expr ApxOperand(in Instruction ins, int i, int width)
    {
        var operand = Operand(ins, i, width);
        return operand is LoadExpr load ? new LoadExpr(SegmentedApxAddress(ins, load.Addr), load.Width) : operand;
    }

    private Expr SegmentedApxAddress(in Instruction ins, Expr address)
    {
        if (ins.SegmentPrefix is Register.FS or Register.GS)
        {
            string name = ins.SegmentPrefix == Register.FS ? "fs_base" : "gs_base";
            return new BinExpr(BinOp.Add, new RawExpr(name), address, Ptr);
        }
        return address;
    }

    private void LiftApxAtomicUpdate(in Instruction ins, Action<Stmt> emit)
    {
        int width = DestWidth(ins);
        var op = ins.Mnemonic switch
        {
            Mnemonic.Aand => BinOp.And, Mnemonic.Aor => BinOp.Or, Mnemonic.Axor => BinOp.Xor, _ => BinOp.Add,
        };
        CaptureApx(new AtomicUpdateExpr(op, (LoadExpr)ApxOperand(ins, 0, width), ApxOperand(ins, 1, width)), emit);
    }

    private void LiftApxAtomicCompareAdd(in Instruction ins, Action<Stmt> emit)
    {
        int width = DestWidth(ins);
        var reg = ApxOperand(ins, 1, width);
        var compare = CaptureApx(reg, emit);
        var previous = CaptureApx(new AtomicUpdateExpr(BinOp.Add, (LoadExpr)ApxOperand(ins, 0, width),
            ApxOperand(ins, 2, width), compare, ins.ConditionCode), emit);
        emit(new AssignStmt { Dest = reg, Src = previous });
        SetApxFlags(SubtractFlags(previous, compare));
    }

    private void AssignApx(in Instruction ins, Expr value, Action<Stmt> emit, Expr? condition = null, bool mustExecute = false)
    {
        var dest = ApxOperand(ins, 0, DestWidth(ins));
        if (ins.ZeroExtendsDestination)
        {
            value = new UnaryExpr(UnOp.ZeroExtend, ApxWidth(value, DestWidth(ins)), Ptr);
            dest = R(ins.Op0Register.GetFullRegister());
        }
        if (condition is null or Const { Value: 1 })
            emit(new AssignStmt { Dest = dest, Src = value, MustExecute = mustExecute });
        else if (condition is not Const { Value: 0 })
            emit(new GuardedAssignStmt { Cond = condition, Dest = dest, Src = value });
    }

    private void LiftApxConditionalMove(in Instruction ins, Action<Stmt> emit)
    {
        int width = DestWidth(ins);
        bool conditionalFaults = ins.Mnemonic is >= Mnemonic.Cfcmova and <= Mnemonic.Cfcmovs;
        var predicate = ApxCondition(ins.ConditionCode, CurrentApxFlags());
        var source = ApxOperand(ins, ins.OpCount - 1, width);
        if (!conditionalFaults && source is LoadExpr) source = CaptureApx(source, emit);
        if (ins.Op0Kind == OpKind.Memory)
        {
            AssignApx(ins, source, emit, predicate);
            return;
        }

        var onFalse = ins.HasNewDataDestination ? ApxOperand(ins, 1, width)
            : ins.UsesRex2 ? ApxOperand(ins, 0, width) : new Const(0, width);
        var value = Select(predicate, source, onFalse);
        AssignApx(ins, value, emit, mustExecute: conditionalFaults && source is LoadExpr && value != onFalse);
    }

    private void LiftApxCompare(in Instruction ins, RflagsBits fallback, Action<Stmt> emit)
    {
        var condition = CaptureApx(ApxCondition(ins.ConditionCode, CurrentApxFlags()), emit);
        int width = ApxOperand(ins, 1, 0).Size;
        var left = CaptureApx(ApxOperand(ins, 1, width), emit);
        var right = CaptureApx(ApxWidth(ApxOperand(ins, 2, width), width), emit);
        var flags = ins.Mnemonic is >= Mnemonic.Ctesta and <= Mnemonic.Ctestt
            ? ResultFlags(BitExpr(BinOp.And, left, right), ApxBool(false), ApxBool(false))
            : SubtractFlags(left, right);
        Expr Fallback(Expr actual, RflagsBits bit) => Select(condition, actual, ApxBool((fallback & bit) != 0));
        SetApxFlags(new(Fallback(flags.Carry, RflagsBits.CF), Fallback(flags.Parity, RflagsBits.CF),
            Fallback(flags.Zero, RflagsBits.ZF), Fallback(flags.Sign, RflagsBits.SF), Fallback(flags.Overflow, RflagsBits.OF)));
    }

    private void LiftApxStackPair(in Instruction ins, Action<Stmt> emit)
    {
        var sp = R(Sp);
        Expr Offset(int bytes) => bytes == 0 ? sp : new BinExpr(BinOp.Add, sp, new Const(bytes, 8), 8);
        void Transfer(Expr dest, Expr src) => emit(new AssignStmt { Dest = dest, Src = src, MustExecute = true });
        if (ins.Mnemonic is Mnemonic.Push2 or Mnemonic.Push2P)
        {
            Transfer(new LoadExpr(Offset(-8), 8), ApxOperand(ins, 0, 8));
            Transfer(new LoadExpr(Offset(-16), 8), ApxOperand(ins, 1, 8));
            Transfer(sp, Offset(-16));
        }
        else
        {
            Transfer(ApxOperand(ins, 0, 8), new LoadExpr(Offset(0), 8));
            Transfer(ApxOperand(ins, 1, 8), new LoadExpr(Offset(8), 8));
            Transfer(sp, Offset(16));
        }
    }
}
