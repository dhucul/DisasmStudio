using System.Text;
using DisasmStudio.Core.Analysis.Signatures;
using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Formats;
using DisasmStudio.Core.Unpacking;
using DisasmStudio.Core.Disasm.X86;

namespace DisasmStudio.Core.Analysis;

/// <summary>
/// Runs the static analysis passes over a loaded image and returns an immutable
/// <see cref="AnalysisResult"/>. Designed to run on a background thread (it only reads the image):
///   1. scan strings,
///   2. one linear sweep of the executable sections → instruction index, xrefs, call/branch targets,
///   3. build the name map and the (lazily-expanded) function list.
/// Per-function CFGs are built on demand by the graph view, so this stays fast even on huge files.
/// </summary>
public static class AnalysisEngine
{
    /// <summary>Cap the linear index so a pathological image can't exhaust memory (~8 bytes each).</summary>
    private const long MaxInstructions = 60_000_000;

    /// <summary>Analyse with default options (code only) — preserves the original (image, progress, token)
    /// call shape for callers that don't fold in extra sections.</summary>
    public static AnalysisResult Analyze(IBinaryImage image, IProgress<string>? progress,
        CancellationToken token = default) => Analyze(image, null, progress, token);

    public static AnalysisResult Analyze(IBinaryImage image, AnalysisOptions? options = null,
        IProgress<string>? progress = null, CancellationToken token = default)
    {
        // 8051 is always a raw image, so PE packer detection cannot apply.
        if (image.Is8051) return I8051Analyzer.Analyze(image, progress, token);     // Intel 8051/MCS-51

        options ??= AnalysisOptions.None;
        var warnings = new List<string>();
        IBinaryImage resultImage = image;
        PackerVerdict? packerVerdict = null;
        bool packedAnalysisRestricted = false;

        // A packer's compressed bytes are data even when its PE section is marked executable. Decoding a
        // multi-megabyte UPX/ASPack/etc. payload as instructions makes opening appear to hang and produces a
        // useless listing. Keep the original image for the UI/hex view, but run static code discovery through
        // a narrow read-only view of the loader stub. This does not unpack or alter the file.
        try
        {
            if (image.Format == BinaryFormat.Pe)
            {
                packerVerdict = PackerDetector.Detect(image);
                if (options.AssumeUnpacked)
                {
                    // Captured from process memory at the OEP: the payload is already decompressed in these
                    // bytes, but the packer's section names and entropy survive the dump and would otherwise
                    // narrow analysis back onto the loader stub — exactly the code we ran past.
                    if (packerVerdict.IsPacked)
                        warnings.Add($"{packerVerdict.Name ?? "Packed"} signature is still present, but the image was analysed as unpacked — the loader-stub restriction was skipped.");
                }
                else if (packerVerdict.IsPacked && PackedAnalysisImage.TryCreate(image, out var packedView))
                {
                    image = packedView;
                    packedAnalysisRestricted = true;
                    warnings.Add($"{packerVerdict.Name ?? "Packed"} image opened as-is — static analysis is limited to the on-disk loader stub.");
                }
                else if (packerVerdict.IsPacked)
                {
                    warnings.Add($"{packerVerdict.Name ?? "Packed"} image opened as-is — no safe file-backed entry-stub window was available, so full static analysis was retained.");
                }
            }
        }
        catch { /* packer recognition is best-effort and must never prevent ordinary loading */ }

        // ARM-family images use their own analysis pipeline after the shared packed-PE preparation so
        // an ARM64 UPX payload does not bypass the loader-stub restriction.
        if (image.IsArm)
            return ArmAnalyzer.Analyze(image, progress, token, resultImage, packerVerdict,
                packedAnalysisRestricted, warnings);

        progress?.Report("Disassembling (linear sweep)…");
        var sweepIndex = new LinearIndex();   // full instruction stream — used for backtracking analyses
        var xrefs = new XrefDatabase();
        var callTargets = new HashSet<ulong>();
        var branchTargets = new HashSet<ulong>();
        var dataTargets = new HashSet<ulong>();   // every address referenced as data (gates exec-section strings)
        var comments = new Dictionary<ulong, string>();
        var dis = new Disassembler(image);
        var dataRefs = new List<ulong>();
        var apiCalls = new List<(ulong CallVa, string Import)>();   // call [iat] sites
        var thunks = new Dictionary<ulong, string>();               // jmp [iat] thunk VA → import name
        var indirectJmps = new List<ulong>();                       // candidate switch dispatchers
        bool capped = false;
        long sweepAttempts = 0;

        foreach (var sec in image.Sections)
        {
            if (!sec.IsExecutable || sec.FileSize <= 0) continue;
            ulong va = sec.StartVa;
            // Sweep the real code span, not the file-alignment padding past VirtualSize (which would
            // disassemble as junk). VirtualSize can be 0 on object-style sections — fall back to FileSize.
            ulong span = sec.VirtualSize > 0 ? Math.Min(sec.VirtualSize, (ulong)sec.FileSize) : (ulong)sec.FileSize;
            ulong end = sec.StartVa + span;

            while (va < end)
            {
                sweepAttempts++;
                if ((sweepAttempts & 0xFFFF) == 0 && token.IsCancellationRequested)
                {
                    warnings.Add("Analysis cancelled — partial result.");
                    goto done;
                }
                if (sweepAttempts > MaxInstructions) { capped = true; goto done; }

                if (!dis.TryDecodeAt(va, out var instr)) { va++; continue; }
                sweepIndex.Add(va);
                ulong ip = instr.IP;

                if (FlowAnalysis.IsDirectCall(instr))
                {
                    ulong t = instr.NearBranchTarget;
                    if (image.IsExecutableVa(t)) callTargets.Add(t);
                    xrefs.Add(ip, t, XrefKind.Call);
                }
                else if (FlowAnalysis.DirectBranchTarget(instr) is ulong bt)
                {
                    if (image.IsExecutableVa(bt)) branchTargets.Add(bt);
                    xrefs.Add(ip, bt, instr.FlowControl == FlowControl.ConditionalBranch ? XrefKind.CondJump : XrefKind.Jump);
                }

                dataRefs.Clear();
                FlowAnalysis.CollectDataRefs(instr, image, dataRefs);
                foreach (var d in dataRefs)
                {
                    xrefs.Add(ip, d, XrefKind.Data);
                    dataTargets.Add(d);
                }

                // Recognise Windows API references: call/jmp through an IAT slot.
                if ((instr.Mnemonic is Mnemonic.Call or Mnemonic.Jmp) && instr.Op0Kind == OpKind.Memory)
                {
                    ulong slot = instr.IsIPRelativeMemoryOperand ? instr.IPRelativeMemoryAddress
                        : instr.MemoryBase == Register.None && instr.MemoryIndex == Register.None ? instr.MemoryDisplacement64 : 0;
                    if (slot != 0 && image.ImportsByIatVa.TryGetValue(slot, out var imp))
                    {
                        if (instr.Mnemonic == Mnemonic.Call) apiCalls.Add((ip, imp.Name));
                        else thunks[ip] = imp.Name; // jmp [iat] is an import thunk — its callers are the call sites
                    }
                }

                // Collect indirect branches (both jmp reg and jmp [mem]) as switch-dispatch candidates —
                // a separate check, not chained off the IAT block above, so memory-form jmps are included.
                if (instr.FlowControl == FlowControl.IndirectBranch && indirectJmps.Count < 200_000)
                    indirectJmps.Add(ip);

                va += (ulong)instr.Length;
            }
        }
    done:
        if (capped) warnings.Add($"Instruction cap ({MaxInstructions:N0}) reached — linear view truncated.");

        // Recover jump tables (compiled switches) so their case targets become followed, labelled CFG
        // edges instead of dead-ending the control flow at the indirect jmp.
        progress?.Report("Recovering jump tables…");
        var jumpTables = new Dictionary<ulong, ulong[]>();
        foreach (var jva in indirectJmps)
        {
            if (token.IsCancellationRequested) break;
            if (!JumpTableRecovery.TryRecover(image, sweepIndex, dis, jva, out var tgts)) continue;
            jumpTables[jva] = tgts;
            comments[jva] = $"switch ({tgts.Length} cases)";
            foreach (var t in tgts.Distinct()) { xrefs.Add(jva, t, XrefKind.Jump); branchTargets.Add(t); }
        }

        // Scan strings now that data-reference targets are known, so executable sections (where some
        // builds keep read-only literals merged into .text) yield only the strings code points at.
        progress?.Report("Scanning strings…");
        var strings = StringScanner.Scan(image, dataTargets, token: token);

        // Attach a "; \"…\"" comment to each instruction that references a string.
        foreach (var s in strings)
            foreach (var x in xrefs.To(s.Va))
                comments.TryAdd(x.From, Preview(s));

        // Precompute string→pointer-slot map (background) so jumping a pointer-referenced string to
        // its code is an O(1) lookup at click time instead of a UI-thread disk scan.
        progress?.Report("Indexing pointer tables…");
        var stringStarts = new HashSet<ulong>(strings.Count);
        foreach (var s in strings) stringStarts.Add(s.Va);
        var stringPointerSlots = PointerScanner.BuildStringPointerMap(image, stringStarts, token: token);

        progress?.Report("Resolving symbols…");
        var names = BuildNames(image, callTargets, branchTargets);

        // Annotate Windows API call sites (IDA/BN-style) with parameters + recovered argument values.
        // Direct calls into jmp[iat] thunks resolve via the thunk's callers.
        progress?.Report("Annotating API calls…");
        foreach (var (thunkVa, name) in thunks)
            foreach (var x in xrefs.To(thunkVa))
                if (x.Kind == XrefKind.Call) apiCalls.Add((x.From, name));
        var stringByVa = new Dictionary<ulong, FoundString>(strings.Count);
        foreach (var s in strings) stringByVa.TryAdd(s.Va, s);
        ApiAnnotator.Annotate(image, sweepIndex, apiCalls, names, stringByVa, comments);

        // Recursive-descent code map from legitimate roots (entry, exports/symbols, and code pointers
        // referenced from data). Whatever it leaves unmarked inside .text is data.
        progress?.Report("Mapping reachable code…");
        var ptrTargets = new List<ulong>();
        var ptrSeen = new HashSet<ulong>();
        var pointerSlotTargets = new Dictionary<ulong, ulong>();
        var operandSources = new Dictionary<ulong, List<ulong>>();
        var dataPointers = PointerScanner.CollectCodePointers(image, out var fixups, token: token);
        foreach (var d in dataTargets)
        {
            if (!image.IsExecutableVa(d)) continue;
            // A data reference to a relocated code-pointer slot inside .text addresses
            // the table itself. Direct calls, exports and other code roots remain independent.
            if (fixups?.Contains(d) == true && image.ReadBytesAtVa(d, 4) is { Length: 4 } word)
            {
                ulong target = BitConverter.ToUInt32(word);
                if (image.IsExecutableVa(target))
                {
                    pointerSlotTargets.Add(d, target);
                    continue;
                }
            }
            // In a rebased PE32, reading bytes at a .text address or using a coincidentally
            // mapped integer does not take a code pointer. Keep the data xref for navigation.
            if (fixups is not null)
            {
                var sources = new List<ulong>();
                bool hasPush = false;
                foreach (var reference in xrefs.To(d))
                {
                    if (reference.Kind != XrefKind.Data || !dis.TryDecodeAt(reference.From, out var ins)
                        || !TakesCodeAddress(ins, d, fixups)) continue;
                    sources.Add(reference.From);
                    hasPush |= ins.Mnemonic == Mnemonic.Push;
                }
                if (sources.Count == 0) continue;
                if (!hasPush) operandSources.Add(d, sources);
            }
            if (ptrSeen.Add(d)) ptrTargets.Add(d);
        }
        // Code pointers living in data (vtables, callback/jump tables) — reach methods no instruction names.
        foreach (var d in dataPointers) if (ptrSeen.Add(d)) ptrTargets.Add(d);
        progress?.Report("Analyzing non-returning functions…");
        var noReturnSeeds = CodeSeeds(image, ptrTargets).Concat(pointerSlotTargets.Values).Concat(callTargets).Distinct().ToList();
        var noReturn = NoReturnAnalyzer.Analyze(image, noReturnSeeds, jumpTables, token);
        int initialTableCount = jumpTables.Count;
        void RecordIndirectTransfer(ulong site, ulong[] targets)
        {
            bool directSlot = false;
            if (targets.Length == 1 && dis.TryDecodeAt(site, out var transfer))
            {
                if (transfer.FlowControl == FlowControl.IndirectCall)
                {
                    ulong callee = targets[0];
                    xrefs.Add(site, callee, XrefKind.Call);
                    callTargets.Add(callee);
                    names.TryAdd(callee, $"sub_{callee:X}");
                    return;
                }
                directSlot = transfer.Op0Kind == OpKind.Memory && transfer.MemoryIndex == Register.None;
            }

            jumpTables.Add(site, targets);
            comments[site] = directSlot ? "Resolved indirect jump" : $"switch ({targets.Length} cases)";
            foreach (var target in targets.Distinct())
            {
                xrefs.Add(site, target, XrefKind.Jump);
                names.TryAdd(target, $"loc_{target:X}");
            }
        }
        // Ghidra's OperandReferenceAnalyzer processes references from defined code units.
        // Resolve conflicts with an independently decoded instruction before a sweep operand can seed code.
        // Existing PUSH-based dispatch sequences have their own recovery rules.
        var deferredEntries = new List<ulong>();
        if (operandSources.Count != 0)
        {
            var initial = CodeMap.Compute(image, CodeSeeds(image, dataPointers), jumpTables, noReturn, token, null, fixups, xrefs);
            var dataPointerTargets = dataPointers.ToHashSet();
            ptrTargets.RemoveAll(target =>
            {
                if (dataPointerTargets.Contains(target) || !operandSources.TryGetValue(target, out var sources)
                    || !sources.All(source => initial.IsCode(source) && !initial.IsInstructionStart(source))) return false;
                deferredEntries.Add(target);
                ptrSeen.Remove(target);
                return true;
            });
        }
        var code = CodeMap.Compute(image, CodeSeeds(image, ptrTargets), jumpTables, noReturn, token,
            RecordIndirectTransfer, fixups, xrefs, trackTransfers: true);

        // A sweep-only reference to an embedded pointer can suggest a missing entry.
        // If the target already has a path, only live uses of that pointer can widen it.
        // Descent already followed the uses that are resolved indirect calls or jumps.
        var inferredRoots = new HashSet<ulong>();
        foreach (var (slot, target) in pointerSlotTargets)
            if (!code.IsInstructionStart(target) || xrefs.To(slot).Any(x => x.Kind == XrefKind.Data
                && code.IsInstructionStart(x.From) && dis.TryDecodeAt(x.From, out var use)
                && CodeMap.ReadOnlyTransferTarget(image, use, fixups) != target))
                inferredRoots.Add(target);
        CodeMap.RecoverPointerRoots(image, code, inferredRoots, jumpTables, noReturn, token, RecordIndirectTransfer, fixups);
        foreach (ulong target in inferredRoots)
            if (ptrSeen.Add(target)) ptrTargets.Add(target);

        // A later branch can verify an overlapping operand source. Apply the newly
        // supported entries until the verified reference set stops growing.
        if (deferredEntries.Count != 0)
        {
            var confirmedEntries = new List<ulong>();
            do
            {
                confirmedEntries.Clear();
                foreach (ulong target in deferredEntries)
                {
                    if (ptrSeen.Contains(target) || !operandSources[target].Any(code.IsInstructionStart)) continue;
                    ptrSeen.Add(target);
                    ptrTargets.Add(target);
                    confirmedEntries.Add(target);
                }
                CodeMap.RecoverPointerRoots(image, code, confirmedEntries, jumpTables, noReturn, token, RecordIndirectTransfer, fixups);
            } while (confirmedEntries.Count != 0 && !token.IsCancellationRequested);
        }

        var pointerTables = EmbeddedPointerTables.Discover(image, code, fixups, token);
        bool removedDispatchers = false;
        if (!pointerTables.IsEmpty)
            foreach (ulong site in jumpTables.Keys.Where(pointerTables.Contains).ToArray())
                removedDispatchers |= jumpTables.Remove(site);

        // Gap scan: find function prologues in the unmarked .text gaps (chiefly indirectly-called
        // functions — on a CET build these begin with endbr64) and descend from them. Name + list them.
        progress?.Report("Scanning gaps for functions…");
        var gapFunctions = CodeMap.GapScan(image, code, jumpTables, noReturn, token, RecordIndirectTransfer, pointerTables, fixups);
        foreach (var f in gapFunctions)
        {
            names.TryAdd(f, $"sub_{f:X}");
            ptrTargets.Add(f);
        }
        var relocatedData = EmbeddedPointerTables.Discover(image, code, fixups, token, includeIsolated: true);
        bool recoveredTableBranches = CodeMap.RecoverTableBranches(image, code, dis, jumpTables, noReturn, token,
            RecordIndirectTransfer, relocatedData, fixups);
        var observations = RuntimeCodeEvidence.ReadValidated(image, dis, code, fixups, options.RuntimeCodeEvidencePath, warnings, token,
            out var observedAccesses);
        if (observations.Count > 0)
        {
            progress?.Report($"Applying {observations.Count:N0} runtime instruction observations…");
            foreach (var (address, observation) in observations) code.Mark(address, observation.Length);
            foreach (var (address, observation) in observations)
                if (observation.Source is ulong source && code.IsInstructionStart(source))
                    code.RecordTransfer(source, address);
            relocatedData = EmbeddedPointerTables.Discover(image, code, fixups, token, includeIsolated: true);
        }
        if (!relocatedData.IsEmpty)
        {
            // A speculative relative branch can start just before a confirmed pointer
            // and use the absolute address as its displacement.
            bool UsesPointerBytes(ulong site)
            {
                if (code.IsInstructionStart(site) || relocatedData.AtOrAfter(site) is not { } table) return false;
                return table.Start <= site || table.Start - site < 15
                    && dis.TryDecodeAt(site, out var ins) && FlowAnalysis.DirectBranchTarget(ins).HasValue
                    && ins.Constants.ImmediateSize == 4 && site + (ulong)ins.Constants.ImmediateOffset == table.Start;
            }

            xrefs.RemoveFrom(UsesPointerBytes);
            callTargets.RemoveWhere(va => relocatedData.Contains(va) || !xrefs.To(va).Any(x => x.Kind == XrefKind.Call));
            foreach (ulong site in jumpTables.Keys.Where(UsesPointerBytes).ToArray())
                removedDispatchers |= jumpTables.Remove(site);
            foreach (ulong site in comments.Keys.Where(UsesPointerBytes).ToArray()) comments.Remove(site);
            var symbols = image.Symbols.Select(s => s.Va).ToHashSet();
            foreach (var (va, name) in names.Where(n => relocatedData.Contains(n.Key)).ToArray())
                if (!symbols.Contains(va) && (name == $"loc_{va:X}" || name == $"sub_{va:X}")) names.Remove(va);
        }
        if (removedDispatchers || gapFunctions.Count > 0 || recoveredTableBranches || initialTableCount != jumpTables.Count)
            noReturn = NoReturnAnalyzer.Analyze(image, CodeSeeds(image, ptrTargets).Concat(callTargets).Distinct(), jumpTables, token);
        noReturn = noReturn.WithCallSites(code.DiscardedReturnCalls);

        // Classified linear index: real instructions, with padding / jump tables / literals collapsed
        // into data lines instead of disassembled junk.
        // Structured data: parse the PE header, .pdata (RUNTIME_FUNCTIONs) and .reloc (fixup blocks) into
        // labelled fields so — when loaded into the listing — they render as structure (dd/dw + field-name
        // comments, begin RVAs resolved to function names) instead of a wall of db bytes.
        var fieldList = new List<(ulong Va, int Size)>();
        bool InLoaded(ulong va)
        {
            var s = image.SectionAt(va);
            if (s is not null) return s.IsExecutable || options.IncludedDataSections.Contains(s.Name);
            return options.IncludeHeader && image.HeaderRegion is { } hh && va >= hh.StartVa && va < hh.StartVa + (ulong)hh.FileSize;
        }
        void AddFields(IReadOnlyList<HeaderField> flds)
        {
            foreach (var fld in flds)
            {
                if (!InLoaded(fld.Va)) continue;   // only the fields that land in a loaded region show
                if (fld.Label.Length > 0)
                    comments[fld.Va] = fld.RefVa != 0 && names.TryGetValue(fld.RefVa, out var nm)
                        ? $"{fld.Label} ({nm})" : fld.Label;
                fieldList.Add((fld.Va, fld.Size));
            }
        }
        if (options.IncludeHeader && image.Format == BinaryFormat.Pe && image.HeaderRegion is { } hr)
        {
            AddFields(PeHeaderLayout.Describe(image));
            names.TryAdd(hr.StartVa, "HEADER");
        }
        // Name each in-listing section start (code always; data when loaded) as a collapsible landmark, and
        // structure-parse the loaded .pdata / .reloc. TryAdd keeps a real function name if one starts there.
        foreach (var sec in image.Sections)
        {
            if (sec.FileSize <= 0 || !(sec.IsExecutable || options.IncludedDataSections.Contains(sec.Name))) continue;
            names.TryAdd(sec.StartVa, sec.Name);
            if (options.IncludedDataSections.Contains(sec.Name))
            {
                if (sec.Name == ".pdata") AddFields(PeHeaderLayout.DescribePdata(image, sec));
                else if (sec.Name == ".reloc") AddFields(PeHeaderLayout.DescribeReloc(image, sec));
            }
        }
        // Import / export / TLS / debug tables (typically in .rdata/.idata/.edata/.tls) — parsed wherever they
        // live and kept only where their section is loaded. Skipped entirely when no data section is loaded.
        if (image is PeImage pe && options.IncludedDataSections.Count > 0)
        {
            try { AddFields(PeHeaderLayout.DescribeImports(pe)); } catch { }
            try { AddFields(PeHeaderLayout.DescribeExports(pe)); } catch { }
            try { AddFields(PeHeaderLayout.DescribeTls(pe)); } catch { }
            try { AddFields(PeHeaderLayout.DescribeDebug(pe)); } catch { }
        }
        var dispatchOperands = new HashSet<ulong>();
        foreach (var operand in X86DispatchRecords.Recover(image, dis, code, observedAccesses, fixups, token))
        {
            if (!dispatchOperands.Add(operand.Address)) continue;
            comments.TryAdd(operand.Address, $"Dispatch record operand (+0x{operand.Offset:X}, reader 0x{operand.Reader:X})");
            xrefs.Add(operand.Reader, operand.Address, XrefKind.Data);
        }
        fieldList.Sort((a, b) => a.Va.CompareTo(b.Va));
        var fields = fieldList.ToArray();

        progress?.Report("Classifying code vs data…");
        var selectors = JumpTableRecovery.FindByteSelectors(image, dis, code, jumpTables, token)
            .Where(selector => relocatedData.AtOrAfter(selector.Start) is not { } pointer || pointer.Start >= selector.End)
            .OrderBy(selector => selector.Start).ToArray();
        foreach (var selector in selectors)
        {
            comments.TryAdd(selector.Start, $"Switch selector table ({selector.End - selector.Start} entries)");
            xrefs.Add(selector.Load, selector.Start, XrefKind.Data);
        }
        var observedData = ObservedDataRanges(code, observedAccesses, xrefs, token);
        var linear = BuildClassifiedIndex(image, code, stringByVa, options, fields, dispatchOperands.Order().ToArray(), relocatedData, selectors,
            fixups, comments, names, xrefs, observations, observedData, token);
        foreach (ulong address in observations.Keys)
            comments[address] = comments.TryGetValue(address, out string? comment)
                ? $"{comment} · Observed in execution trace" : "Observed in execution trace";

        progress?.Report("Identifying functions…");
        var jumpTargets = new HashSet<ulong>();
        foreach (var ts in jumpTables.Values) foreach (var t in ts) jumpTargets.Add(t);
        var (functions, byVa) = BuildFunctions(image, names, callTargets, ptrTargets, code, jumpTargets, noReturn);

        // Library-function identification (FLIRT/FID-lite): name still-unnamed functions whose prologue matches
        // a known signature. No-op unless the user has generated/imported signatures into signatures/*.sig.
        int libNamed = 0;
        if (SignatureLibrary.Shared.Count > 0)
        {
            progress?.Report("Matching library signatures…");
            libNamed = SignatureMatcher.Apply(image, functions, names, comments, SignatureLibrary.Shared, linear);
        }

        progress?.Report($"Done — {functions.Count:N0} functions, {strings.Count:N0} strings, {jumpTables.Count:N0} switches" +
            (libNamed > 0 ? $", {libNamed:N0} library-named." : "."));

        return new AnalysisResult
        {
            Image = resultImage,
            AnalysisImage = image,
            PackerVerdict = packerVerdict,
            PackedAnalysisRestricted = packedAnalysisRestricted,
            Linear = linear,
            Functions = functions,
            FunctionByVa = byVa,
            Xrefs = xrefs,
            NoReturn = noReturn,
            Strings = strings,
            JumpTables = jumpTables,
            StringPointerSlots = stringPointerSlots,
            Names = names,
            Comments = comments,
            Warnings = warnings,
        };
    }

    private static bool TakesCodeAddress(in Instruction ins, ulong target, HashSet<ulong> fixups)
    {
        var c = ins.Constants;
        if (ins.Mnemonic == Mnemonic.Lea)
            return ins.MemoryBase == Register.None && ins.MemoryIndex == Register.None &&
                ins.MemoryDisplacement64 == target && c.DisplacementSize == 4 &&
                fixups.Contains(ins.IP + (ulong)c.DisplacementOffset);

        if (c.ImmediateSize != 4 || !fixups.Contains(ins.IP + (ulong)c.ImmediateOffset)) return false;
        for (int i = 0; i < ins.OpCount; i++)
            if (ins.GetOpKind(i) == OpKind.Immediate32 && ins.GetImmediate(i) == target) return true;
        return false;
    }

    private static Dictionary<ulong, string> BuildNames(IBinaryImage image,
        HashSet<ulong> callTargets, HashSet<ulong> branchTargets)
    {
        var names = new Dictionary<ulong, string>();
        foreach (var sym in image.Symbols) names[sym.Va] = Demangler.Demangle(sym.Name);   // imports, exports, ELF funcs (C++ demangled)
        if (image.HasEntryPoint && image.IsExecutableVa(image.EntryVa)) names.TryAdd(image.EntryVa, "start");
        foreach (var f in image.FunctionStarts) names.TryAdd(f, $"sub_{f:X}");   // .pdata functions
        foreach (var t in callTargets) names.TryAdd(t, $"sub_{t:X}");
        foreach (var t in branchTargets) names.TryAdd(t, $"loc_{t:X}");
        return names;
    }

    /// <summary>Legitimate roots for the recursive-descent code map.</summary>
    private static IEnumerable<ulong> CodeSeeds(IBinaryImage image, List<ulong> ptrTargets)
    {
        if (image.HasEntryPoint) yield return image.EntryVa;
        foreach (var f in image.FunctionStarts) yield return f;   // PE x64 .pdata — authoritative function list
        foreach (var sym in image.Symbols)
            if (sym.Kind is NamedSymbolKind.Function or NamedSymbolKind.Export) yield return sym.Va;
        foreach (var d in ptrTargets) yield return d;   // code pointers stored in data (gap functions)
    }

    private static (List<Function>, Dictionary<ulong, Function>) BuildFunctions(IBinaryImage image,
        IReadOnlyDictionary<ulong, string> names, HashSet<ulong> callTargets,
        List<ulong> ptrTargets, CodeBitmap code, HashSet<ulong> jumpTargets, NoReturnInfo noReturn)
    {
        var seeds = new SortedSet<ulong>();
        if (image.HasEntryPoint && image.IsExecutableVa(image.EntryVa)) seeds.Add(image.EntryVa);
        foreach (var sym in image.Symbols)
            if (sym.Kind is NamedSymbolKind.Function or NamedSymbolKind.Export && image.IsExecutableVa(sym.Va))
                seeds.Add(sym.Va);
        foreach (var f in image.FunctionStarts) if (image.IsExecutableVa(f)) seeds.Add(f);
        foreach (var t in callTargets) seeds.Add(t);
        // Gap pass: a code pointer stored in data (callback / vtable entry) that the code map confirmed
        // is real code, and isn't merely a jump-table case, is an indirect-only function.
        foreach (var d in ptrTargets)
            if (code.IsCode(d) && !jumpTargets.Contains(d)) seeds.Add(d);

        var functions = new List<Function>(seeds.Count);
        var byVa = new Dictionary<ulong, Function>(seeds.Count);
        foreach (var va in seeds)
        {
            var fn = new Function
            {
                Va = va,
                Name = names.TryGetValue(va, out var n) ? n : $"sub_{va:X}",
                IsNoReturn = noReturn.IsNoReturnFunction(va),
            };
            functions.Add(fn);
            byVa[va] = fn;
        }
        return (functions, byVa);
    }

    /// <summary>
    /// Produce the display index over an address-ordered set of regions: a code line per real instruction
    /// (in executable sections, classified via the code map) and data runs (referenced strings as one
    /// line; aligned pointers as dd/dq; otherwise db rows ≤16 B) for everything else. Non-executable
    /// sections (and the PE header) the user folded in via <paramref name="options"/> are emitted purely
    /// as data. Rows are strictly address-ordered, including code with overlapping instruction bytes.
    /// </summary>
    private static LinearIndex BuildClassifiedIndex(IBinaryImage image, CodeBitmap code,
        IReadOnlyDictionary<ulong, FoundString> stringByVa, AnalysisOptions options,
        (ulong Va, int Size)[] fields, ulong[] dispatchOperands, EmbeddedPointerTables pointerTables,
        JumpTableRecovery.SelectorTable[] selectors, HashSet<ulong>? fixups,
        Dictionary<ulong, string> comments, Dictionary<ulong, string> names, XrefDatabase xrefs,
        IReadOnlyDictionary<ulong, (int Length, ulong? Source)> observations,
        IReadOnlyList<(ulong Start, ulong End)> observedData, CancellationToken token)
    {
        var index = new LinearIndex();
        var dis = new Disassembler(image);

        var regions = new List<(ulong Start, ulong End, bool IsCode)>();
        foreach (var sec in image.Sections)
        {
            if (sec.FileSize <= 0) continue;
            ulong end = sec.StartVa + (sec.VirtualSize > 0 ? Math.Min(sec.VirtualSize, (ulong)sec.FileSize) : (ulong)sec.FileSize);
            if (sec.IsExecutable) regions.Add((sec.StartVa, end, true));
            else if (options.IncludedDataSections.Contains(sec.Name)) regions.Add((sec.StartVa, end, false));
        }
        if (options.IncludeHeader && image.HeaderRegion is { FileSize: > 0 } h)
            regions.Add((h.StartVa, h.StartVa + (ulong)h.FileSize, false));

        regions.Sort((a, b) => a.Start.CompareTo(b.Start));
        // Clamp each region's end to the next region's start so emitted VAs never overlap or go backwards.
        for (int i = 0; i < regions.Count - 1; i++)
            if (regions[i].End > regions[i + 1].Start)
                regions[i] = (regions[i].Start, regions[i + 1].Start, regions[i].IsCode);

        Predicate<Xref> interiorSweepBranch = x => x.Kind is XrefKind.Jump or XrefKind.CondJump
            && code.IsCode(x.From) && !code.IsInstructionStart(x.From);
        int selectorIndex = 0, observedDataIndex = 0, dispatchOperandIndex = 0;
        foreach (var (start, end, isCode) in regions)
        {
            ulong va = start;
            ulong coveredUntil = start;
            while (va < end)
            {
                if ((index.Count & 0x3FFFF) == 0 && token.IsCancellationRequested) return index;
                while (selectorIndex < selectors.Length && selectors[selectorIndex].End <= va) selectorIndex++;
                var nextSelector = selectorIndex < selectors.Length ? selectors[selectorIndex] : (JumpTableRecovery.SelectorTable?)null;
                if (nextSelector is { } selector && selector.Start <= va)
                {
                    int size = (int)Math.Min(16UL, Math.Min(end, selector.End) - va);
                    index.AddSwitchSelectorData(va, size);
                    va += (ulong)size;
                    continue;
                }

                if (isCode && code.IsInstructionStart(va))
                {
                    if (dis.TryDecodeAt(va, out var ins) && ins.Length > 0)
                    {
                        if (image.Bitness == 32 && ins.Mnemonic == Mnemonic.Nop && ins.Length == 1
                            && va >= coveredUntil && end - va > 2 && code.IsInstructionStart(va + 2)
                            && !observations.ContainsKey(va) && !observations.ContainsKey(va + 1)
                            && code.TransferSource(va) is null
                            && !xrefs.To(va).Any(x => x.Kind != XrefKind.Data && code.IsInstructionStart(x.From))
                            && !xrefs.To(va + 1).Any(x => x.Kind != XrefKind.Data)
                            && X86AlignmentPadding.IsExceptionHandlerEntry(image, dis, va))
                        {
                            index.AddPadding(va, 2, LinearLineKind.HandlerEntryPadding);
                            va += 2;
                            continue;
                        }

                        index.Add(va);
                        if (va < coveredUntil)
                        {
                            string comment = code.TransferSource(va) is ulong source
                                ? $"Overlapping control-flow entry from 0x{source:X}"
                                : "Overlapping instruction";
                            comments.TryAdd(va, comment);
                        }
                        coveredUntil = Math.Min(end, Math.Max(coveredUntil, ins.NextIP));
                        va = code.NextInstructionStart(va + 1, coveredUntil);
                    }
                    else { index.Add(va, isData: true); va++; }
                    continue;
                }

                var nextTable = pointerTables.AtOrAfter(va);
                if (nextTable is { } table && table.Start <= va)
                {
                    ulong entries = (table.End - table.Start) / EmbeddedPointerTables.EntrySize;
                    comments.TryAdd(table.Start, entries switch
                    {
                        1 => "Relocated pointer",
                        2 => "Relocated pointers (2 entries)",
                        _ => $"Pointer table ({entries} entries)",
                    });
                    ulong tableEnd = Math.Min(table.End, end);
                    while (tableEnd - va >= EmbeddedPointerTables.EntrySize)
                    {
                        if (token.IsCancellationRequested) return index;
                        index.Add(va, LinearLineKind.PointerData);
                        var entry = image.ReadBytesAtVa(va, EmbeddedPointerTables.EntrySize);
                        if (entry.Length == EmbeddedPointerTables.EntrySize)
                            xrefs.Add(va, BitConverter.ToUInt32(entry), XrefKind.Data);
                        va += EmbeddedPointerTables.EntrySize;
                    }
                    if (va < tableEnd) { index.Add(va, isData: true); va = tableEnd; }
                    continue;
                }

                ulong dataEnd = Math.Min(Math.Min(end, nextTable?.Start ?? end), nextSelector?.Start ?? end);
                while (observedDataIndex < observedData.Count && observedData[observedDataIndex].End <= va)
                    observedDataIndex++;
                if (observedDataIndex < observedData.Count)
                {
                    var observed = observedData[observedDataIndex];
                    if (observed.Start <= va)
                    {
                        int length = (int)Math.Min(4UL, Math.Min(dataEnd, observed.End) - va);
                        index.AddObservedData(va, length);
                        va += (ulong)length;
                        continue;
                    }
                    dataEnd = Math.Min(dataEnd, observed.Start);
                }

                while (dispatchOperandIndex < dispatchOperands.Length && dispatchOperands[dispatchOperandIndex] < va)
                    dispatchOperandIndex++;
                if (dispatchOperandIndex < dispatchOperands.Length)
                {
                    ulong operandStart = dispatchOperands[dispatchOperandIndex];
                    if (operandStart > va) dataEnd = Math.Min(dataEnd, operandStart);
                    else if (dataEnd - va >= sizeof(uint))
                    {
                        index.Add(va, LinearLineKind.DispatchOperandData);
                        va += sizeof(uint);
                        continue;
                    }
                }
                ulong gapEnd = isCode ? code.NextInstructionStart(va, dataEnd) : dataEnd;
                ulong alignmentStart = isCode && (gapEnd == end || code.IsInstructionStart(gapEnd))
                    ? X86AlignmentPadding.FindStart(image, code, va, gapEnd, fixups) : gapEnd;
                if (isCode && selectorIndex > 0 && selectors[selectorIndex - 1].End == va && nextTable?.Start == gapEnd
                    && X86AlignmentPadding.IsSelectorTablePadding(image, code, va, gapEnd, fixups)
                    && !Enumerable.Range(0, (int)(gapEnd - va)).Any(offset => xrefs.To(va + (ulong)offset).Any()))
                    alignmentStart = va;

                if (isCode && va < alignmentStart && code.TryGetUnreachableInstruction(va, out int unreachableLength)
                    && dis.TryDecodeAt(va, out var unreachable)
                    && unreachable.Length == unreachableLength
                    && va <= ulong.MaxValue - (ulong)unreachableLength)
                {
                    ulong unreachableEnd = va + (ulong)unreachableLength;
                    bool interiorHasCode = code.NextCode(va, unreachableEnd) != unreachableEnd;
                    if (!interiorHasCode && unreachableEnd <= alignmentStart
                        && code.IsCode(unreachableEnd))
                    {
                        index.AddUnreachable(va);
                        va = unreachableEnd;
                        continue;
                    }
                }

                // Data run: a code section's gap stops at the next code byte; a data region runs to its end.
                // Parsed structure fields (header / .pdata / .reloc) inside the run are emitted at their own
                // boundaries; everything else falls to strings / dd-dq pointers / db rows.
                EmitData(index, image, stringByVa, fields, ref va, alignmentStart, token);
                while (va < gapEnd && !token.IsCancellationRequested)
                {
                    int length = (int)Math.Min(16UL, gapEnd - va);
                    index.AddPadding(va, length);
                    // A linear sweep can read an operand byte as a branch opcode and create a label inside padding.
                    // A separately reached overlapping instruction has its own start and retains its references.
                    for (ulong target = va; target < va + (ulong)length; target++)
                        if (xrefs.RemoveTo(target, interiorSweepBranch) && xrefs.To(target).Count == 0
                            && names.TryGetValue(target, out var label) && label == $"loc_{target:X}"
                            && !image.Symbols.Any(symbol => symbol.Va == target))
                            names.Remove(target);
                    va += (ulong)length;
                }
                if (token.IsCancellationRequested) return index;
            }
        }
        return index;
    }

    private static List<(ulong Start, ulong End)> ObservedDataRanges(CodeBitmap code,
        List<RuntimeCodeEvidence.DataAccess> accesses, XrefDatabase xrefs, CancellationToken token)
    {
        var bytes = new HashSet<ulong>();
        var boundaries = new HashSet<ulong>();
        foreach (var access in accesses)
        {
            token.ThrowIfCancellationRequested();
            xrefs.Add(access.Source, access.Start, XrefKind.Data);
            boundaries.Add(access.Start);
            boundaries.Add(access.End);
            for (ulong address = access.Start; address < access.End; address++)
                if (!code.IsCode(address)) bytes.Add(address);
        }
        var ranges = new List<(ulong Start, ulong End)>();
        foreach (ulong address in bytes.Order())
        {
            if (ranges.Count > 0 && ranges[^1].End == address && !boundaries.Contains(address))
                ranges[^1] = (ranges[^1].Start, address + 1);
            else ranges.Add((address, address + 1));
        }
        return ranges;
    }

    /// <summary>Emit one data run [va, end) as lines. A parsed structure field (from <paramref name="fields"/>,
    /// sorted by VA) is emitted at its exact size; otherwise a referenced string is one line, an aligned
    /// pointer is dd/dq, and the rest are db rows of ≤16 bytes — but never crossing the next field boundary.</summary>
    private static void EmitData(LinearIndex index, IBinaryImage image,
        IReadOnlyDictionary<ulong, FoundString> stringByVa, (ulong Va, int Size)[] fields,
        ref ulong va, ulong end, CancellationToken token)
    {
        int fi = LowerBound(fields, va);   // first field at/after va
        while (va < end)
        {
            if ((index.Count & 0x3FFFF) == 0 && token.IsCancellationRequested) return;
            while (fi < fields.Length && fields[fi].Va < va) fi++;   // keep the cursor at/after va

            if (fi < fields.Length && fields[fi].Va == va)           // a parsed structure field
            {
                index.Add(va, isData: true);
                va += (ulong)Math.Min(Math.Max(1, fields[fi].Size), (int)Math.Min(end - va, int.MaxValue));
                fi++;
                continue;
            }

            ulong stop = fi < fields.Length && fields[fi].Va < end ? fields[fi].Va : end;   // don't cross a field
            if (stringByVa.TryGetValue(va, out var fs))
            {
                ulong slen = (ulong)Math.Max(1, fs.Wide ? fs.Length * 2 : fs.Length);
                index.Add(va, isData: true);
                va += Math.Min(slen, stop - va);
            }
            else
            {
                ulong rem = stop - va;
                ulong chunk =
                    va % 8 == 0 && rem >= 8 && IsPointer(image, va, 8) ? 8 :
                    va % 4 == 0 && rem >= 4 && IsPointer(image, va, 4) ? 4 :
                    Math.Min(16, rem);
                index.Add(va, isData: true);
                va += Math.Max(1, chunk);
            }
        }
    }

    /// <summary>Index of the first field with VA ≥ <paramref name="va"/> (binary search over the sorted array).</summary>
    private static int LowerBound((ulong Va, int Size)[] fields, ulong va)
    {
        int lo = 0, hi = fields.Length;
        while (lo < hi) { int m = (lo + hi) >> 1; if (fields[m].Va < va) lo = m + 1; else hi = m; }
        return lo;
    }

    private static bool IsPointer(IBinaryImage image, ulong va, int size)
    {
        var b = image.ReadBytesAtVa(va, size);
        if (b.Length < size) return false;
        ulong v = size == 8 ? BitConverter.ToUInt64(b, 0) : BitConverter.ToUInt32(b, 0);
        return image.IsMappedVa(v);
    }

    private static string Preview(FoundString fs)
    {
        const int max = 48;
        string t = fs.Text.Length > max ? fs.Text[..max] + "…" : fs.Text;
        var sb = new StringBuilder(t.Length + 4);
        if (fs.Wide) sb.Append('L');
        sb.Append('"');
        foreach (char c in t) sb.Append(c is '\t' ? ' ' : c < 0x20 ? '.' : c);
        sb.Append('"');
        return sb.ToString();
    }
}
