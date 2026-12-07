namespace DisasmStudio.Core.IL;

/// <summary>Operations with architectural effects that don't fit scalar assignments or ordinary calls.</summary>
public enum X86Intrinsic
{
    LoadTileConfig, StoreTileConfig, LoadTile, LoadTileT1, StoreTile,
    ShadowStackWrite, UserShadowStackWrite, DirectStore, DirectCopy64,
    EnqueueUser, EnqueueSupervisor,
    ReadMsr, ReadUserMsr, WriteMsrNonSerializing, WriteUserMsr,
    InvalidatePcid, InvalidateEpt, InvalidateVpid,
    ExtractDword, Extract128, Broadcast128,
    RotateQwordsLeft, RotateQwordsRight, ShiftQwordsLeft, ShiftQwordsRight, ShiftQwordsArithmeticRight,
    ShiftLanesLeftBytes, ShiftLanesRightBytes, PrefetchScatterDwordsT0,
}

/// <summary>EVEX lane predication. A merging register destination supplies the old value of disabled lanes.</summary>
public sealed record X86VectorMask(RegExpr Register, bool Zeroing);

/// <summary>An architectural operation with explicit inputs, result, and memory footprint.
/// Memory operands belong to the operation, so predicated accesses cannot become eager scalar loads.</summary>
public sealed class X86IntrinsicStmt : Stmt
{
    public required X86Intrinsic Op { get; init; }
    public required Expr[] Inputs { get; init; }
    public Expr? Result { get; init; }
    public LoadExpr? MemoryWrite { get; init; }
    public RegExpr[] Clobbers { get; init; } = [];
    public int VectorBytes { get; init; }
    public int BroadcastBytes { get; init; }
    public X86VectorMask? Mask { get; init; }

    internal IEnumerable<Expr> ReadOperands()
    {
        foreach (var input in Inputs) yield return input;
        if (MemoryWrite is { } memory) yield return memory.Addr;
        if (Mask is { } mask) yield return mask.Register;
        if (Mask is { Zeroing: false } && Result is RegExpr vector) yield return vector;
    }

    internal IEnumerable<Expr> WrittenLocations()
    {
        if (Result is { } result) yield return result;
        foreach (var reg in Clobbers) yield return reg;
    }

    internal string HelperName()
    {
        string operation = Op switch
        {
            X86Intrinsic.LoadTileConfig => "load_tile_config",
            X86Intrinsic.StoreTileConfig => "store_tile_config",
            X86Intrinsic.LoadTile => "load_tile",
            X86Intrinsic.LoadTileT1 => "load_tile_t1",
            X86Intrinsic.StoreTile => "store_tile",
            X86Intrinsic.ShadowStackWrite => $"shadow_stack_store{MemoryWrite!.Width * 8}",
            X86Intrinsic.UserShadowStackWrite => $"user_shadow_stack_store{MemoryWrite!.Width * 8}",
            X86Intrinsic.DirectStore => $"direct_store{MemoryWrite!.Width * 8}",
            X86Intrinsic.DirectCopy64 => "direct_copy_64_bytes",
            X86Intrinsic.EnqueueUser => "enqueue_user_retry",
            X86Intrinsic.EnqueueSupervisor => "enqueue_supervisor_retry",
            X86Intrinsic.ReadMsr => "read_msr",
            X86Intrinsic.ReadUserMsr => "read_user_msr",
            X86Intrinsic.WriteMsrNonSerializing => "write_msr_nonserializing",
            X86Intrinsic.WriteUserMsr => "write_user_msr",
            X86Intrinsic.InvalidatePcid => "invalidate_pcid",
            X86Intrinsic.InvalidateEpt => "invalidate_ept",
            X86Intrinsic.InvalidateVpid => "invalidate_vpid",
            X86Intrinsic.ExtractDword => "extract_dword",
            X86Intrinsic.Extract128 => "extract_128",
            X86Intrinsic.Broadcast128 => "broadcast_128",
            X86Intrinsic.RotateQwordsLeft => "rotate_qwords_left",
            X86Intrinsic.RotateQwordsRight => "rotate_qwords_right",
            X86Intrinsic.ShiftQwordsLeft => "shift_qwords_left",
            X86Intrinsic.ShiftQwordsRight => "shift_qwords_right",
            X86Intrinsic.ShiftQwordsArithmeticRight => "shift_qwords_arithmetic_right",
            X86Intrinsic.ShiftLanesLeftBytes => "shift_128bit_lanes_left_bytes",
            X86Intrinsic.ShiftLanesRightBytes => "shift_128bit_lanes_right_bytes",
            X86Intrinsic.PrefetchScatterDwordsT0 => "prefetch_scatter_i32_t0",
            _ => throw new InvalidOperationException($"Unhandled x86 intrinsic {Op}."),
        };
        string size = VectorBytes == 0 ? "" : $"_{VectorBytes * 8}";
        string broadcast = BroadcastBytes == 0 ? "" : $"_broadcast{BroadcastBytes * 8}";
        string source = VectorBytes != 0 && Inputs[0] is LoadExpr ? "_mem" : "";
        string mask = Mask is null ? "" : MemoryWrite is not null ? "_masked_store"
            : Result is null ? "_masked" : Mask.Zeroing ? "_zero" : "_merge";
        return "__x86_" + operation + size + broadcast + source + mask;
    }
}
