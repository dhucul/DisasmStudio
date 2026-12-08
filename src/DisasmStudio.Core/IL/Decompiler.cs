using DisasmStudio.Core.Analysis;
using DisasmStudio.Core.Disasm;

namespace DisasmStudio.Core.IL;

/// <summary>Lifts a function's instructions to Low IL. Implemented by the x86/x64 <see cref="Lifter"/>
/// and the ARM-family <see cref="ArmLifter"/>. Both produce the same neutral IL.</summary>
public interface ILifter
{
    LiftedFunction Lift(Function fn);
}

/// <summary>
/// The decompiler entry point: turns one function into its four rendered levels (Low IL, Medium IL,
/// High IL, Pseudo-C). It wires the stages together — build the CFG, lift to Low IL, raise to Medium
/// IL, structure into the High IL tree, and emit — and guarantees a result: every stage is wrapped so
/// an unexpected case degrades to a note rather than throwing into the UI.
/// </summary>
public static class Decompiler
{
    private const int MaxBlocks = 6000;

    private static Function PrepareForDecompilation(Function fn, AnalysisResult result, IInstructionDecoder? decoder)
    {
        if (!fn.BlocksBuilt) BuildCfg(fn, result, decoder);
        if (result.AnalysisImage.IsNonX86 || fn.Blocks.Count <= MaxBlocks && !fn.Blocks.Any(b => b.HasUnresolvedBranch))
            return fn;
        return X86FlagReachability.TryReduce(fn, decoder ?? new Disassembler(result.AnalysisImage), MaxBlocks) ?? fn;
    }

    /// <summary>Lift to Low IL with the right front-end for the image's architecture. <paramref name="decoder"/>,
    /// when supplied, reads live process memory (ARM already reads via the image, so only the x86 path needs it).</summary>
    private static LiftedFunction LiftLow(Function fn, AnalysisResult result, IInstructionDecoder? decoder = null)
    {
        var image = result.AnalysisImage;
        if (image.Is8051)
            throw new NotSupportedException("8051 IL lifting is unavailable.");
        if (image.IsArm)
        {
            using var arm = new ArmLifter(image, result.Names, result.JumpTables);
            return arm.Lift(fn);
        }
        return new Lifter(image, result.Names, result.JumpTables, decoder).Lift(fn);
    }

    /// <summary><paramref name="decoder"/> lets the caller decompile over a running process: the default
    /// file-backed decoder can't read process memory, so during a debug session the host must pass the live
    /// decoder (the same one the linear/graph views use) or every function comes back "no code recovered".</summary>
    public static DecompiledFunction Decompile(Function fn, AnalysisResult result, IInstructionDecoder? decoder = null)
    {
        try
        {
            // An IAT slot misfiled as a function — some images keep the import table inside .text, so a
            // call-through target looks like code. It's a pointer, not an instruction stream; say so
            // plainly instead of disassembling the pointer bytes into noise.
            if (result.AnalysisImage.ImportsByIatVa.TryGetValue(fn.Va, out var imp))
                return Note(fn.Va, $"// import slot -> {imp.Module}!{imp.Name} (data, not code)");

            fn = PrepareForDecompilation(fn, result, decoder);
            if (fn.Blocks.Count == 0) return Note(fn.Va, "// no code recovered for this function");
            if (fn.Blocks.Count > MaxBlocks) return Note(fn.Va, $"// function too large to decompile ({fn.Blocks.Count} blocks)");

            var low = LiftLow(fn, result, decoder);
            var model = ArchModel.For(result.AnalysisImage);
            var mid = MediumLifter.Transform(low, result.AnalysisImage, model);
            var (root, labels) = Structurer.Structure(mid);
            var comments = result.Comments;

            return new DecompiledFunction
            {
                Va = fn.Va,
                LowIl = BlockEmitter.Emit(low, comments, model),
                MediumIl = BlockEmitter.Emit(mid, comments, model),
                HighIl = StructEmitter.Emit(mid, root, labels, pseudoC: false, comments, model),
                PseudoC = StructEmitter.Emit(mid, root, labels, pseudoC: true, comments, model),
            };
        }
        catch (Exception ex)
        {
            return Note(fn.Va, "// decompilation error: " + ex.Message);
        }
    }

    /// <summary>Emulate <paramref name="fn"/> over its Low IL from the entry with unknown inputs — resolving
    /// obfuscated constants, decrypting constant-keyed buffers, and folding constant predicates. Builds the CFG
    /// and lifts with the same front-end the decompiler uses. <paramref name="decoder"/> lets this run over a
    /// live debuggee (the default file decoder can't read process memory).</summary>
    public static EmulationResult Emulate(Function fn, AnalysisResult result, EmulationOptions? opts = null,
        IInstructionDecoder? decoder = null)
    {
        if (!fn.BlocksBuilt) BuildCfg(fn, result, decoder);
        if (fn.Blocks.Count == 0) return new EmulationResult { Status = EmuStatus.NoCode };
        if (fn.Blocks.Count > MaxBlocks) return new EmulationResult { Status = EmuStatus.NoCode };
        var low = LiftLow(fn, result, decoder);
        return IlEmulator.Run(low, result.AnalysisImage, opts);
    }

    private static DecompiledFunction Note(ulong va, string msg)
    {
        var lines = NoteLines(va, msg);
        return new DecompiledFunction { Va = va, LowIl = lines, MediumIl = lines, HighIl = lines, PseudoC = lines };
    }

    private static IReadOnlyList<DecompLine> NoteLines(ulong va, string msg)
    {
        var w = new IlWriter();
        w.T(msg, AsmTokenKind.Comment);
        w.Flush(va, 0, isSynthetic: true);
        return w.Lines;
    }

    /// <summary>Decompile a function to <em>compilable</em> C lines (typed pointer casts, indirect-call
    /// helper, numeric data addresses, sanitized names). Used by the compilable export; not cached.
    /// <paramref name="decoder"/> lets the export run over a live debuggee's process memory.</summary>
    public static IReadOnlyList<DecompLine> DecompileToCompilableC(Function fn, AnalysisResult result,
        IInstructionDecoder? decoder = null)
    {
        try
        {
            if (result.AnalysisImage.ImportsByIatVa.TryGetValue(fn.Va, out var imp))
                return NoteLines(fn.Va, $"/* import slot -> {imp.Module}!{imp.Name} (data, not code) */");

            fn = PrepareForDecompilation(fn, result, decoder);
            if (fn.Blocks.Count == 0) return NoteLines(fn.Va, "/* no code recovered */");
            if (fn.Blocks.Count > MaxBlocks) return NoteLines(fn.Va, $"/* function too large to decompile ({fn.Blocks.Count} blocks) */");

            var low = LiftLow(fn, result, decoder);
            var model = ArchModel.For(result.AnalysisImage);
            var mid = MediumLifter.Transform(low, result.AnalysisImage, model);
            var (root, labels) = Structurer.Structure(mid);
            return StructEmitter.Emit(mid, root, labels, pseudoC: true, result.Comments, model, compilable: true);
        }
        catch (Exception ex)
        {
            return NoteLines(fn.Va, "/* decompilation error: " + ex.Message.Replace("*/", "* /") + " */");
        }
    }

    private static void BuildCfg(Function fn, AnalysisResult result, IInstructionDecoder? decoder)
    {
        if (decoder is null)
        {
            CfgBuilder.Build(result.AnalysisImage, fn, result.JumpTables, noReturn: result.NoReturn);
            return;
        }

        using var dis = NeutralDisasm.For(result.AnalysisImage, result.Names, decoder);
        CfgBuilder.Build(result.AnalysisImage, fn, result.JumpTables, dis, result.NoReturn);
    }
}
