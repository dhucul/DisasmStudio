using DisasmStudio.Core.Disasm.X86;

namespace DisasmStudio.Core.IL;

public sealed partial class Lifter
{
    private void LiftApxAlu(in Instruction ins, Action<Stmt> emit)
    {
        var mnemonic = ins.Mnemonic;
        int width = DestWidth(ins);
        bool updatesFlags = ins.RflagsModified != RflagsBits.None;
        int first = ins.HasNewDataDestination || mnemonic == Mnemonic.Andn ? 1 : 0;
        Expr left = ApxWidth(ApxOperand(ins, first, width), width);
        if (mnemonic == Mnemonic.Not)
        {
            AssignApx(ins, new UnaryExpr(UnOp.Not, left, width), emit);
            return;
        }
        Expr right = mnemonic switch
        {
            Mnemonic.Inc or Mnemonic.Dec => new Const(1, width),
            Mnemonic.Neg => left,
            _ => ApxWidth(ApxOperand(ins, first + 1, width), width),
        };
        if (mnemonic == Mnemonic.Neg) left = new Const(0, width);
        if (mnemonic == Mnemonic.Andn) left = new UnaryExpr(UnOp.Not, left, width);
        BinOp op = mnemonic switch
        {
            Mnemonic.Sub or Mnemonic.Sbb or Mnemonic.Dec or Mnemonic.Neg => BinOp.Sub,
            Mnemonic.And or Mnemonic.Andn => BinOp.And,
            Mnemonic.Or => BinOp.Or,
            Mnemonic.Xor => BinOp.Xor,
            _ => BinOp.Add,
        };
        var prior = CurrentApxFlags();
        bool carryIn = mnemonic is Mnemonic.Adc or Mnemonic.Adcx or Mnemonic.Adox or Mnemonic.Sbb;
        Expr carry = carryIn
            ? CaptureApx(mnemonic == Mnemonic.Adox ? prior.Overflow : prior.Carry, emit)
            : ApxBool(false);
        if (updatesFlags)
        {
            bool same = left.Equals(right);
            left = CaptureApx(left, emit);
            right = same ? left : CaptureApx(right, emit);
        }
        Expr result = op == BinOp.Xor && left.Equals(right) ? new Const(0, width) : BitExpr(op, left, right);
        if (carryIn) result = BitExpr(op, result, ApxWidth(carry, width));
        if (updatesFlags) result = CaptureApx(result, emit);
        AssignApx(ins, result, emit);
        if (!updatesFlags) return;

        var clear = ApxBool(false);
        if (op is BinOp.And or BinOp.Or or BinOp.Xor)
        {
            var logical = ResultFlags(result, clear, clear);
            SetApxFlags(mnemonic == Mnemonic.Andn ? logical with { Parity = RawApxFlags().Parity } : logical);
            return;
        }

        bool subtract = op == BinOp.Sub;
        Expr carryOut = subtract ? Less(left, right) : Less(result, left);
        if (carryIn) carryOut = BitExpr(BinOp.Or, carryOut, BitExpr(BinOp.And, carry, Equal(left, subtract ? right : result)));
        if (mnemonic is Mnemonic.Inc or Mnemonic.Dec) carryOut = prior.Carry;
        if (mnemonic == Mnemonic.Adcx) { SetApxFlags(prior with { Carry = carryOut }); return; }
        if (mnemonic == Mnemonic.Adox) { SetApxFlags(prior with { Overflow = carryOut }); return; }

        Expr signs = BitExpr(BinOp.Xor, left, right);
        if (!subtract) signs = new UnaryExpr(UnOp.Not, signs, width);
        Expr overflow = Negative(BitExpr(BinOp.And, signs, BitExpr(BinOp.Xor, left, result)));
        SetApxFlags(ResultFlags(result, carryOut, overflow));
    }

    private void LiftApxShift(in Instruction ins, Action<Stmt> emit)
    {
        var mnemonic = ins.Mnemonic;
        int width = DestWidth(ins), bits = width * 8;
        bool doubleShift = mnemonic is Mnemonic.Shld or Mnemonic.Shrd;
        bool throughCarry = mnemonic is Mnemonic.Rcl or Mnemonic.Rcr;
        bool rotate = throughCarry || mnemonic is Mnemonic.Rol or Mnemonic.Ror or Mnemonic.Rorx;
        bool independentDestination = ins.HasNewDataDestination
            || mnemonic is Mnemonic.Shlx or Mnemonic.Shrx or Mnemonic.Sarx or Mnemonic.Rorx;
        bool left = mnemonic is Mnemonic.Sal or Mnemonic.Shl or Mnemonic.Shlx or Mnemonic.Shld or Mnemonic.Rol or Mnemonic.Rcl;
        bool arithmetic = mnemonic is Mnemonic.Sar or Mnemonic.Sarx;
        var op = rotate ? (left ? BinOp.Rol : BinOp.Ror) : left ? BinOp.Shl : arithmetic ? BinOp.Sar : BinOp.Shr;
        int first = independentDestination ? 1 : 0;
        var prior = CurrentApxFlags();
        var original = CaptureApx(ApxOperand(ins, first, width), emit);
        var countOperand = ApxWidth(ApxOperand(ins, ins.OpCount - 1, 1), 1);
        int mask = width == 8 ? 63 : 31;
        var count = countOperand is Const c ? new Const(c.Value & mask, 1)
            : CaptureApx(BitExpr(BinOp.And, countOperand, new Const(mask, 1)), emit);
        var effectiveCount = throughCarry && width < 4
            ? count is Const effective ? new Const(effective.Value % (bits + 1), 1)
                : CaptureApx(BitExpr(BinOp.UMod, count, new Const(bits + 1, 1)), emit)
            : count;
        var active = ApxNot(Equal(effectiveCount, ApxBool(false)));
        if (active is Const { Value: 0 } && !independentDestination) return;

        Expr result;
        if (doubleShift)
            result = new IntegerIntrinsicExpr(left ? IntegerIntrinsic.ShiftLeftDouble : IntegerIntrinsic.ShiftRightDouble,
                width, original, ApxOperand(ins, first + 1, width), count);
        else if (throughCarry)
            result = new IntegerIntrinsicExpr(left ? IntegerIntrinsic.RotateLeftCarry : IntegerIntrinsic.RotateRightCarry,
                width, original, count, prior.Carry);
        else
            result = BitExpr(op, original, count);

        bool changesFlags = ins.RflagsModified != RflagsBits.None;
        if (changesFlags) result = CaptureApx(result, emit);
        AssignApx(ins, result, emit, independentDestination ? null : active);
        if (!changesFlags) return;

        var unknown = RawApxFlags();
        Expr Bit(Expr value, Expr index) => ApxWidth(BitExpr(BinOp.And,
            BitExpr(BinOp.Shr, value, index), new Const(1, width)), 1);
        Expr Carry()
        {
            if (throughCarry)
                return ApxWidth(new IntegerIntrinsicExpr(left ? IntegerIntrinsic.CarryAfterRotateLeft
                    : IntegerIntrinsic.CarryAfterRotateRight, width, original, count, prior.Carry), 1);
            if (rotate)
                return left ? Bit(result, new Const(0, 1)) : Bit(result, new Const(bits - 1, 1));
            var position = left ? BitExpr(BinOp.Sub, new Const(bits, 1), count)
                : BitExpr(BinOp.Sub, count, ApxBool(true));
            var shiftedOut = Bit(original, position);
            if (arithmetic)
                return Select(Less(new Const(bits, 1), count), Negative(original), shiftedOut);
            var outOfRange = doubleShift ? Less(new Const(bits, 1), count) : ApxNot(Less(count, new Const(bits, 1)));
            return Select(outOfRange, unknown.Carry, shiftedOut);
        }

        var carry = Carry();
        Expr OverflowOnce() => rotate && !left
            ? BitExpr(BinOp.Xor, Negative(result), Bit(result, new Const(bits - 2, 1)))
            : doubleShift ? BitExpr(BinOp.Xor, Negative(original), Negative(result))
            : left ? BitExpr(BinOp.Xor, Negative(result), carry)
            : arithmetic ? ApxBool(false) : Negative(original);
        var overflow = Select(Equal(count, ApxBool(true)), OverflowOnce(), unknown.Overflow);
        if (rotate)
        {
            SetApxFlags(prior with { Carry = Select(active, carry, prior.Carry), Overflow = Select(active, overflow, prior.Overflow) });
            return;
        }
        var flags = ResultFlags(result, carry, overflow);
        SetApxFlags(new(Select(active, flags.Carry, prior.Carry), Select(active, flags.Parity, prior.Parity),
            Select(active, flags.Zero, prior.Zero), Select(active, flags.Sign, prior.Sign), Select(active, flags.Overflow, prior.Overflow)));
    }

    private void LiftApxMultiplyDivide(in Instruction ins, Action<Stmt> emit)
    {
        var mnemonic = ins.Mnemonic;
        int width = DestWidth(ins);
        bool flags = ins.RflagsModified != RflagsBits.None;
        bool signed = mnemonic is Mnemonic.Imul or Mnemonic.Imulzu or Mnemonic.Idiv;
        Expr Product(Expr left, Expr right) => new BinExpr(signed ? BinOp.Mul : BinOp.UMul, left, right, width);
        Expr High(Expr left, Expr right) => new IntegerIntrinsicExpr(signed ? IntegerIntrinsic.SignedProductHigh
            : IntegerIntrinsic.UnsignedProductHigh, width, left, right);
        void ProductFlags(Expr low, Expr high)
        {
            Expr limit = signed ? BitExpr(BinOp.Sar, low, new Const(width * 8 - 1, 1)) : new Const(0, width);
            Expr overflow = ApxNot(Equal(high, limit));
            SetApxFlags(RawApxFlags() with { Carry = overflow, Overflow = overflow });
        }
        void Pair(Expr low, Expr high)
        {
            if (width == 1)
            {
                var packed = BitExpr(BinOp.Or, ApxWidth(low, 2),
                    new BinExpr(BinOp.Shl, ApxWidth(high, 2), new Const(8, 1), 2));
                emit(new AssignStmt { Dest = R(Register.AX), Src = packed });
                return;
            }
            emit(new AssignStmt { Dest = R(AxW(width)), Src = low });
            emit(new AssignStmt { Dest = R(DxW(width)), Src = high });
        }

        if (mnemonic is Mnemonic.Div or Mnemonic.Idiv)
        {
            var low = CaptureApx(R(AxW(width)), emit);
            var high = CaptureApx(R(DxW(width)), emit);
            var divisor = CaptureApx(ApxOperand(ins, 0, width), emit);
            var quotient = new IntegerIntrinsicExpr(signed ? IntegerIntrinsic.SignedWideQuotient : IntegerIntrinsic.UnsignedWideQuotient,
                width, high, low, divisor);
            var remainder = new IntegerIntrinsicExpr(signed ? IntegerIntrinsic.SignedWideRemainder : IntegerIntrinsic.UnsignedWideRemainder,
                width, high, low, divisor);
            Pair(quotient, remainder);
            if (flags) SetApxFlags(RawApxFlags());
            return;
        }
        if (mnemonic == Mnemonic.Mulx)
        {
            var multiplier = CaptureApx(R(DxW(width)), emit);
            var source = CaptureApx(ApxOperand(ins, 2, width), emit);
            // If both destinations alias, the high half is the value that survives.
            emit(new AssignStmt { Dest = ApxOperand(ins, 1, width), Src = Product(multiplier, source) });
            AssignApx(ins, High(multiplier, source), emit);
            return;
        }
        if (ins.OpCount == 1)
        {
            var accumulator = CaptureApx(R(AxW(width)), emit);
            var source = CaptureApx(ApxOperand(ins, 0, width), emit);
            var low = CaptureApx(Product(accumulator, source), emit);
            var high = CaptureApx(High(accumulator, source), emit);
            Pair(low, high);
            if (flags) ProductFlags(low, high);
            return;
        }

        var left = ApxOperand(ins, ins.OpCount - 2, width);
        var right = ApxOperand(ins, ins.OpCount - 1, width);
        if (flags)
        {
            left = CaptureApx(left, emit);
            right = CaptureApx(right, emit);
        }
        Expr result = Product(left, right);
        if (flags) result = CaptureApx(result, emit);
        AssignApx(ins, result, emit);
        if (flags) ProductFlags(result, High(left, right));
    }

    private void LiftApxBitOperation(in Instruction ins, Action<Stmt> emit)
    {
        int width = DestWidth(ins);
        var mnemonic = ins.Mnemonic;
        if (mnemonic == Mnemonic.Crc32)
        {
            var src = ApxOperand(ins, 1, width);
            AssignApx(ins, new IntegerIntrinsicExpr(IntegerIntrinsic.Crc32C, width,
                ApxOperand(ins, 0, width), src, new Const(src.Size, 1)), emit);
            return;
        }
        bool flags = ins.RflagsModified != RflagsBits.None;
        Expr source = ApxOperand(ins, 1, width);
        Expr? argument = ins.OpCount > 2 ? ApxOperand(ins, 2, width) : null;
        if (flags)
        {
            source = CaptureApx(source, emit);
            if (argument is not null) argument = CaptureApx(argument, emit);
        }
        var one = new Const(1, width);
        Expr Intrinsic(IntegerIntrinsic op) => argument is null ? new IntegerIntrinsicExpr(op, width, source)
            : new IntegerIntrinsicExpr(op, width, source, argument);
        Expr result = mnemonic switch
        {
            Mnemonic.Blsi => BitExpr(BinOp.And, source, new UnaryExpr(UnOp.Neg, source, width)),
            Mnemonic.Blsmsk => BitExpr(BinOp.Xor, source, BitExpr(BinOp.Sub, source, one)),
            Mnemonic.Blsr => BitExpr(BinOp.And, source, BitExpr(BinOp.Sub, source, one)),
            Mnemonic.Bextr => Intrinsic(IntegerIntrinsic.ExtractBits),
            Mnemonic.Bzhi => Intrinsic(IntegerIntrinsic.ZeroHighBits),
            Mnemonic.Pdep => Intrinsic(IntegerIntrinsic.DepositBits),
            Mnemonic.Pext => Intrinsic(IntegerIntrinsic.ExtractMaskedBits),
            Mnemonic.Lzcnt => Intrinsic(IntegerIntrinsic.CountLeadingZeros),
            Mnemonic.Tzcnt => Intrinsic(IntegerIntrinsic.CountTrailingZeros),
            Mnemonic.Popcnt => Intrinsic(IntegerIntrinsic.PopCount),
            _ => Intrinsic(IntegerIntrinsic.ByteSwap),
        };
        if (flags) result = CaptureApx(result, emit);
        AssignApx(ins, result, emit);
        if (!flags) return;

        var clear = ApxBool(false);
        var unknown = RawApxFlags();
        var inputZero = Equal(source, new Const(0, width));
        var status = ResultFlags(result, clear, clear) with { Parity = unknown.Parity };
        SetApxFlags(mnemonic switch
        {
            Mnemonic.Blsi => status with { Carry = ApxNot(inputZero) },
            Mnemonic.Blsmsk or Mnemonic.Blsr => status with { Carry = inputZero },
            Mnemonic.Bzhi => status with { Carry = ApxNot(Less(ApxWidth(argument!, 1), new Const(width * 8, 1))) },
            Mnemonic.Bextr => status with { Sign = unknown.Sign },
            Mnemonic.Lzcnt or Mnemonic.Tzcnt => status with { Carry = inputZero, Sign = unknown.Sign, Overflow = unknown.Overflow },
            _ => new(clear, clear, inputZero, clear, clear), // POPCNT clears the other status flags.
        });
    }
}
