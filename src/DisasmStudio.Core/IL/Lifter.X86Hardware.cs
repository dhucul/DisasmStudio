using DisasmStudio.Core.Disasm.X86;

namespace DisasmStudio.Core.IL;

public sealed partial class Lifter
{
    private bool LiftX86Hardware(in Instruction ins, Action<Stmt> emit)
    {
        switch (ins.Mnemonic)
        {
            case Mnemonic.Ldtilecfg:
                emit(new X86IntrinsicStmt
                {
                    Op = X86Intrinsic.LoadTileConfig, Inputs = [HardwareMemory(ins, 64)],
                    Clobbers = Enumerable.Range(0, 8).Select(i => R(RegisterExtensions.At(Register.TMM0, i))).ToArray(),
                });
                return true;
            case Mnemonic.Sttilecfg:
                emit(new X86IntrinsicStmt { Op = X86Intrinsic.StoreTileConfig, Inputs = [], MemoryWrite = HardwareMemory(ins, 64) });
                return true;
            case Mnemonic.Tileloadd or Mnemonic.Tileloaddt1 or Mnemonic.Tilestored:
                LiftX86TileTransfer(ins, emit);
                return true;
            case Mnemonic.Wrssd or Mnemonic.Wrssq or Mnemonic.Wrussd or Mnemonic.Wrussq or Mnemonic.Movdiri:
                emit(new X86IntrinsicStmt
                {
                    Op = ins.Mnemonic switch
                    {
                        Mnemonic.Wrssd or Mnemonic.Wrssq => X86Intrinsic.ShadowStackWrite,
                        Mnemonic.Wrussd or Mnemonic.Wrussq => X86Intrinsic.UserShadowStackWrite,
                        _ => X86Intrinsic.DirectStore,
                    },
                    MemoryWrite = HardwareMemory(ins, DestWidth(ins)),
                    Inputs = [ApxOperand(ins, 1, DestWidth(ins))],
                });
                return true;
            case Mnemonic.Movdir64B or Mnemonic.Enqcmd or Mnemonic.Enqcmds:
                LiftX86DirectTransfer(ins, emit);
                return true;
            case Mnemonic.Urdmsr or Mnemonic.Rdmsr when ins.OpCount == 2:
                emit(new X86IntrinsicStmt
                {
                    Op = ins.Mnemonic == Mnemonic.Urdmsr ? X86Intrinsic.ReadUserMsr : X86Intrinsic.ReadMsr,
                    Result = R(ins.Op0Register), Inputs = [HardwareSelector(ins, 1, 4)],
                });
                return true;
            case Mnemonic.Uwrmsr or Mnemonic.Wrmsrns when ins.OpCount == 2:
                emit(new X86IntrinsicStmt
                {
                    Op = ins.Mnemonic == Mnemonic.Uwrmsr ? X86Intrinsic.WriteUserMsr : X86Intrinsic.WriteMsrNonSerializing,
                    Inputs = [HardwareSelector(ins, 0, 4), ApxOperand(ins, 1, 8)],
                });
                return true;
            case Mnemonic.Invpcid or Mnemonic.Invept or Mnemonic.Invvpid:
                LiftX86Invalidate(ins, emit);
                return true;
            case Mnemonic.Vscatterpf0Dps:
                emit(new X86IntrinsicStmt
                {
                    Op = X86Intrinsic.PrefetchScatterDwordsT0,
                    Inputs = [SibBase(ins), R(ins.MemoryIndex), new Const(ins.MemoryIndexScale, 1), new Const(ins.AddressSize * 8, 1)],
                    Mask = new X86VectorMask(R(ins.Mask), false),
                });
                return true;
            default:
                return LiftX86Vector(ins, emit);
        }
    }

    // The scalar lifter caps ordinary loads at 32 bytes. Hardware operands carry their actual footprint.
    private LoadExpr HardwareMemory(in Instruction ins, int width) =>
        new(SegmentedApxAddress(ins, MemAddr(ins)), width);

    private Expr HardwareSelector(in Instruction ins, int operand, int immediateWidth) =>
        ins.GetOpKind(operand) == OpKind.Register ? R(ins.GetOpRegister(operand))
            : new Const(unchecked((long)ins.GetImmediate(operand)), immediateWidth);

    private Expr SibBase(in Instruction ins)
    {
        var address = ins;
        address.MemoryIndex = Register.None;
        return HardwareMemory(address, 0).Addr;
    }

    private void LiftX86TileTransfer(in Instruction ins, Action<Stmt> emit)
    {
        var tile = R(ins.Op0Kind == OpKind.Register ? ins.Op0Register : ins.Op1Register);
        var number = new Const((Register)tile.Reg.Tag - Register.TMM0, 1);
        var stride = ins.MemoryIndex == Register.None ? new Const(0, ins.AddressSize)
            : ins.MemoryIndexScale == 1 ? (Expr)R(ins.MemoryIndex)
            : new BinExpr(BinOp.Mul, R(ins.MemoryIndex), new Const(ins.MemoryIndexScale, ins.AddressSize), ins.AddressSize);
        var baseAddress = SibBase(ins);
        var addressBits = new Const(ins.AddressSize * 8, 1);
        // The index contributes a row stride. It does not offset the first row.
        if (ins.Mnemonic == Mnemonic.Tilestored)
            emit(new X86IntrinsicStmt
            {
                Op = X86Intrinsic.StoreTile, MemoryWrite = new LoadExpr(baseAddress, 0),
                Inputs = [stride, number, tile, addressBits],
            });
        else
            emit(new X86IntrinsicStmt
            {
                Op = ins.Mnemonic == Mnemonic.Tileloadd ? X86Intrinsic.LoadTile : X86Intrinsic.LoadTileT1,
                Result = tile, Inputs = [baseAddress, stride, number, tile, addressBits],
            });
    }

    private void LiftX86DirectTransfer(in Instruction ins, Action<Stmt> emit)
    {
        bool enqueue = ins.Mnemonic != Mnemonic.Movdir64B;
        var retry = enqueue ? NewApxTemporary("enqueue_retry", 1, VarClass.Local) : null;
        var destination = ApxWidth(R(ins.Op0Register), Ptr);
        emit(new X86IntrinsicStmt
        {
            Op = ins.Mnemonic switch
            {
                Mnemonic.Enqcmd => X86Intrinsic.EnqueueUser,
                Mnemonic.Enqcmds => X86Intrinsic.EnqueueSupervisor,
                _ => X86Intrinsic.DirectCopy64,
            },
            Result = retry, MemoryWrite = new LoadExpr(destination, 64), Inputs = [HardwareMemory(ins, 64)],
        });
        if (retry is not null)
        {
            var clear = ApxBool(false);
            SetApxFlags(new(clear, clear, retry, clear, clear));
        }
    }

    private void LiftX86Invalidate(in Instruction ins, Action<Stmt> emit)
    {
        var status = ins.Mnemonic != Mnemonic.Invpcid ? NewApxTemporary("vmx_status", 1, VarClass.Local) : null;
        emit(new X86IntrinsicStmt
        {
            Op = ins.Mnemonic switch
            {
                Mnemonic.Invept => X86Intrinsic.InvalidateEpt, Mnemonic.Invvpid => X86Intrinsic.InvalidateVpid,
                _ => X86Intrinsic.InvalidatePcid,
            },
            Result = status, Inputs = [R(ins.Op0Register), HardwareMemory(ins, 16)],
        });
        if (status is not null)
        {
            // VMX status intrinsic returns 0 for success, 1 for VMfailInvalid and 2 for VMfailValid.
            var clear = ApxBool(false);
            SetApxFlags(new(Equal(status, new Const(1, 1)), clear, Equal(status, new Const(2, 1)), clear, clear));
        }
    }

    private bool LiftX86Vector(in Instruction ins, Action<Stmt> emit)
    {
        X86Intrinsic? operation = ins.Mnemonic switch
        {
            Mnemonic.Vextractps => X86Intrinsic.ExtractDword,
            Mnemonic.Vextractf32X4 => X86Intrinsic.Extract128,
            Mnemonic.Vbroadcasti32X4 => X86Intrinsic.Broadcast128,
            Mnemonic.Vprolq => X86Intrinsic.RotateQwordsLeft,
            Mnemonic.Vprorq => X86Intrinsic.RotateQwordsRight,
            Mnemonic.Vpsllq => X86Intrinsic.ShiftQwordsLeft,
            Mnemonic.Vpsrlq => X86Intrinsic.ShiftQwordsRight,
            Mnemonic.Vpsraq => X86Intrinsic.ShiftQwordsArithmeticRight,
            Mnemonic.Vpslldq => X86Intrinsic.ShiftLanesLeftBytes,
            Mnemonic.Vpsrldq => X86Intrinsic.ShiftLanesRightBytes,
            _ => null,
        };
        if (operation is not { } op) return false;

        bool extract = op is X86Intrinsic.ExtractDword or X86Intrinsic.Extract128;
        int width = (extract ? ins.Op1Register : ins.Op0Register).GetSize();
        int broadcastWidth = ins.BroadcastCount > 0 ? 8 : 0;
        int sourceWidth = op == X86Intrinsic.Broadcast128 ? 16 : broadcastWidth != 0 ? broadcastWidth : width;
        Expr source = ins.GetOpKind(1) == OpKind.Memory ? HardwareMemory(ins, sourceWidth) : R(ins.Op1Register);
        Expr[] operands = ins.OpCount == 2 ? [source] :
            [source, ins.GetOpKind(2) == OpKind.Memory ? HardwareMemory(ins, 16) : HardwareSelector(ins, 2, 1)];
        var result = ins.Op0Kind == OpKind.Register ? R(ins.Op0Register) : null;
        var memory = ins.Op0Kind == OpKind.Memory ? HardwareMemory(ins, op == X86Intrinsic.ExtractDword ? 4 : 16) : null;
        emit(new X86IntrinsicStmt
        {
            Op = op, Result = result, MemoryWrite = memory, Inputs = operands, VectorBytes = width, BroadcastBytes = broadcastWidth,
            Mask = ins.Mask == Register.None ? null : new X86VectorMask(R(ins.Mask), ins.Zeroing),
            Clobbers = result is not null && (Register)result.Reg.Tag is >= Register.XMM0 and <= Register.ZMM31
                ? VectorAliases((Register)result.Reg.Tag) : [],
        });
        return true;
    }

    private static RegExpr[] VectorAliases(Register register)
    {
        int number = register.GetFullRegister() - Register.ZMM0;
        return new[] { RegisterExtensions.At(Register.XMM0, number), RegisterExtensions.At(Register.YMM0, number),
            RegisterExtensions.At(Register.ZMM0, number) }.Where(alias => alias != register).Select(R).ToArray();
    }
}
