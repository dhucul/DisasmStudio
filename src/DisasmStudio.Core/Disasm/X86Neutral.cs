namespace DisasmStudio.Core.Disasm;

/// <summary>
/// Shared x86 control flow and formatted assembly for the x86/x64 listing and CFG.
/// </summary>
public sealed class X86Neutral(IInstructionDecoder inner, AsmFormatter fmt) : INeutralDisassembler
{
    private static readonly AsmToken[] Empty = [];

    public void Dispose()
    {
    }

    public bool TryDecode(ulong va, out NeutralInsn insn) => inner.TryDecodeFlowAt(va, out insn);

    public IReadOnlyList<AsmToken> Format(ulong va) =>
        inner.TryDecodeAt(va, out var i) ? fmt.Format(i) : Empty;

}
