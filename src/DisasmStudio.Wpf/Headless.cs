using System.IO;
using System.Text;
using System.Text.Json;
using DisasmStudio.Core.Analysis;
using DisasmStudio.Core.Analysis.Signatures;
using DisasmStudio.Core.Export;
using DisasmStudio.Core.Formats;
using DisasmStudio.Core.IL;

namespace DisasmStudio.Wpf;

/// <summary>
/// Headless (no-GUI) command-line mode — a Ghidra <c>analyzeHeadless</c>-style front end over the Core
/// analysis engine, so DisasmStudio can be scripted or dropped into a pipeline. Reached from
/// <see cref="App.OnStartup"/> when the first argument is a headless verb; it runs entirely on Core (never
/// touches WPF), writes to stdout or <c>--out</c>, and the app exits without creating a window.
///
/// Verbs: analyze · disasm · decompile · callgraph · siggen · emulate · help.
/// </summary>
public static class Headless
{
    private static readonly HashSet<string> Verbs = new(StringComparer.OrdinalIgnoreCase)
        { "analyze", "disasm", "decompile", "callgraph", "siggen", "emulate", "help", "--help", "-h" };

    /// <summary>True when <paramref name="arg"/> selects headless mode (the App routes here instead of the GUI).</summary>
    public static bool IsHeadlessVerb(string arg) => Verbs.Contains(arg);

    public static int Run(string[] args, bool hasConsole)
    {
        using var attached = hasConsole ? OpenAttachedOutput() : null;
        var stdout = (TextWriter?)attached ?? Console.Out;

        string verb = args.Length > 0 ? args[0].ToLowerInvariant() : "help";
        if (verb is "help" or "--help" or "-h") { Usage(stdout); return 0; }

        Opts opt;
        try { opt = Opts.Parse(args[1..]); }
        catch (ArgumentException ex) { Console.Error.WriteLine("error: " + ex.Message); return 1; }
        if (opt.Input is null) { Console.Error.WriteLine("error: no input file given."); Usage(Console.Error); return 1; }
        if (!File.Exists(opt.Input)) { Console.Error.WriteLine($"error: file not found: {opt.Input}"); return 2; }

        IBinaryImage image;
        try { image = LoadImage(opt); }
        catch (Exception ex) { Console.Error.WriteLine($"error loading '{opt.Input}': {ex.Message}\n(hint: for a flat blob pass --raw --base <hex> --arch <x86|x64|arm|thumb|arm64|8051>)"); return 2; }

        try
        {
            if (image.Is8051 && verb is ("decompile" or "emulate"))
            {
                Console.Error.WriteLine($"{verb} requires an IL lifter. The 8051 supports disassembly only for this operation.");
                return 2;
            }
            AnalysisResult result;
            try { result = AnalysisEngine.Analyze(image, BuildOptions(opt, image), opt.Verbose ? new SyncProgress(s => Console.Error.WriteLine(s)) : null); }
            catch (Exception ex) { Console.Error.WriteLine($"analysis failed: {ex.Message}"); return 2; }

            int Execute(TextWriter w) => verb switch
            {
                "analyze" => Analyze(w, result, opt),
                "disasm" => Disasm(w, result, opt),
                "decompile" => Decompile(w, result, opt),
                "callgraph" => CallGraphCmd(w, result, opt),
                "siggen" => SigGen(w, result, opt),
                "emulate" => Emulate(w, result, opt),
                _ => Unknown(verb),
            };

            if (opt.Out is null)
            {
                try { return Execute(stdout); }
                catch (Exception ex) { Console.Error.WriteLine($"'{verb}' failed: {ex.Message}"); return 2; }
            }

            string output;
            try { output = Path.GetFullPath(opt.Out); }
            catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException)
            {
                Console.Error.WriteLine("invalid output path: " + ex.Message);
                return 2;
            }
            if (string.Equals(output, Path.GetFullPath(opt.Input), StringComparison.OrdinalIgnoreCase))
            {
                Console.Error.WriteLine("output path must not overwrite the input binary.");
                return 2;
            }
            string directory = Path.GetDirectoryName(output) ?? Environment.CurrentDirectory;
            string temp = Path.Combine(directory, $".{Path.GetFileName(output)}.{Guid.NewGuid():N}.tmp");
            try
            {
                int exit;
                using (var writer = new StreamWriter(temp, false, new UTF8Encoding(false)))
                {
                    exit = Execute(writer);
                    writer.Flush();
                }
                if (exit != 0) return exit;
                File.Move(temp, output, overwrite: true);
                Console.Error.WriteLine($"wrote {output}");
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"'{verb}' failed: {ex.Message}");
                return 2;
            }
            finally
            {
                try { if (File.Exists(temp)) File.Delete(temp); } catch { }
            }
        }
        finally { (image as IDisposable)?.Dispose(); }
    }

    private static StreamWriter? OpenAttachedOutput()
    {
        try { return new StreamWriter(Console.OpenStandardOutput()) { AutoFlush = true }; }
        catch (IOException) { return null; }
    }

    // ---- verbs ----

    private static int Analyze(TextWriter w, AnalysisResult r, Opts opt)
    {
        var img = r.Image;
        int cap = opt.Limit;
        int exportCount = img.Symbols.Count(s => s.Kind == NamedSymbolKind.Export);
        var funcs = r.Functions.OrderBy(f => f.Va).Take(cap)
            .Select(f => new
            {
                va = Hex(f.Va),
                name = f.Name,
                section = img.SectionAt(f.Va)?.Name ?? "",
                noreturn = f.IsNoReturn,
            });
        var strings = r.Strings.Take(cap).Select(s => new { va = Hex(s.Va), text = s.Text, wide = s.Wide });
        var imports = img.Imports.Take(cap).Select(i => new { va = Hex(i.IatVa), module = i.Module, name = i.Name });
        var exports = img.Symbols.Where(s => s.Kind == NamedSymbolKind.Export).Take(cap)
            .Select(s => new { va = Hex(s.Va), name = s.Name });

        if (opt.Json)
        {
            var obj = new
            {
                file = img.FilePath,
                format = img.FormatName,
                arch = img.ArchName,
                bits = img.Bitness,
                imageBase = Hex(img.ImageBase),
                entry = Hex(img.EntryVa),
                counts = new { functions = r.Functions.Count, strings = r.Strings.Count, imports = img.Imports.Count, exports = exportCount, warnings = r.Warnings.Count },
                warnings = r.Warnings,
                functions = funcs,
                strings,
                imports,
                exports,
            };
            w.WriteLine(JsonSerializer.Serialize(obj, new JsonSerializerOptions { WriteIndented = true }));
            return 0;
        }

        w.WriteLine($"{Path.GetFileName(img.FilePath)}   {img.FormatName}   {img.ArchName}   base {Hex(img.ImageBase)}   entry {Hex(img.EntryVa)}");
        w.WriteLine($"functions {r.Functions.Count:N0}   strings {r.Strings.Count:N0}   imports {img.Imports.Count:N0}   exports {exportCount:N0}");
        foreach (var warn in r.Warnings) w.WriteLine($"  ! {warn}");
        if (opt.Has("functions")) { w.WriteLine("\n[functions]"); foreach (var f in funcs) w.WriteLine($"  {f.va}  {f.name}  ({f.section}){(f.noreturn ? "  [noreturn]" : "")}"); }
        if (opt.Has("strings")) { w.WriteLine("\n[strings]"); foreach (var s in strings) w.WriteLine($"  {s.va}  {(s.wide ? "L" : "")}\"{s.text}\""); }
        if (opt.Has("imports")) { w.WriteLine("\n[imports]"); foreach (var i in imports) w.WriteLine($"  {i.va}  {i.module}!{i.name}"); }
        if (opt.Has("exports")) { w.WriteLine("\n[exports]"); foreach (var e in exports) w.WriteLine($"  {e.va}  {e.name}"); }
        return 0;
    }

    private static int Disasm(TextWriter w, AnalysisResult r, Opts opt)
    {
        if (opt.Func is ulong fv) { if (FindFunc(r, fv) is { } fn) SourceExporter.WriteAsmFunction(w, r, fn); else { Console.Error.WriteLine($"no function at {Hex(fv)}"); return 2; } }
        else SourceExporter.WriteAsm(w, r);
        return 0;
    }

    private static int Decompile(TextWriter w, AnalysisResult r, Opts opt)
    {
        if (opt.Func is ulong fv)
        {
            if (FindFunc(r, fv) is not { } fn) { Console.Error.WriteLine($"no function at {Hex(fv)}"); return 2; }
            if (opt.Has("compilable")) SourceExporter.WriteCompilableCFunction(w, r, fn); else SourceExporter.WriteCFunction(w, r, fn);
        }
        else if (opt.Has("compilable")) SourceExporter.WriteCompilableC(w, r);
        else SourceExporter.WriteC(w, r);
        return 0;
    }

    private static int CallGraphCmd(TextWriter w, AnalysisResult r, Opts opt)
    {
        var g = CallGraph.Build(r);
        bool callers = opt.Has("callers");
        if (opt.Json)
        {
            var edges = r.Functions.OrderBy(f => f.Va)
                .Select(f => new { va = Hex(f.Va), name = f.Name, callees = g.Callees(f.Va).Select(Hex).ToList(), callers = g.Callers(f.Va).Select(Hex).ToList() })
                .Where(e => e.callees.Count > 0 || e.callers.Count > 0).ToList();
            w.WriteLine(JsonSerializer.Serialize(new { edgeCount = g.EdgeCount, functions = edges }, new JsonSerializerOptions { WriteIndented = true }));
            return 0;
        }
        ulong? requestedRoot = opt.Func
            ?? (r.Image.IsExecutableVa(r.Image.EntryVa)
                ? r.Image.EntryVa
                : r.Functions.Count > 0 ? r.Functions[0].Va : null);
        if (requestedRoot is not ulong requested)
        {
            Console.Error.WriteLine("callgraph: no functions were discovered.");
            return 2;
        }
        ulong? containing = g.ContainingFunction(requested);
        if (containing is null && !r.FunctionByVa.ContainsKey(requested) && g.Callers(requested).Count == 0)
        {
            Console.Error.WriteLine($"callgraph: no function or call target at {Hex(requested)}.");
            return 2;
        }
        ulong root = containing ?? requested;
        w.WriteLine($"{(callers ? "callers" : "callees")} of {NameFor(r, root)} ({g.EdgeCount:N0} edges)");
        PrintTree(w, r, g, root, callers, opt.Depth);
        return 0;
    }

    private static void PrintTree(TextWriter w, AnalysisResult r, CallGraph graph, ulong root, bool callers, int maxDepth)
    {
        var path = new HashSet<ulong>();
        var pending = new Stack<(ulong Va, int Depth, bool Leaving)>();
        pending.Push((root, 0, false));
        while (pending.TryPop(out var node))
        {
            if (node.Leaving) { path.Remove(node.Va); continue; }
            bool cycle = path.Contains(node.Va);
            w.WriteLine(new string(' ', node.Depth * 2) + (node.Depth == 0 ? "" : "→ ") + NameFor(r, node.Va) + (cycle ? "  ↺" : ""));
            if (cycle || node.Depth == maxDepth) continue;
            path.Add(node.Va);
            pending.Push((node.Va, node.Depth, true));
            var children = callers ? graph.Callers(node.Va) : graph.Callees(node.Va);
            foreach (var child in children.Reverse()) pending.Push((child, node.Depth + 1, false));
        }
    }

    private static int SigGen(TextWriter w, AnalysisResult r, Opts opt)
    {
        var sigs = SignatureMatcher.Generate(r);
        w.WriteLine($"# {sigs.Count} signatures generated from {Path.GetFileName(r.Image.FilePath)} ({r.Image.ArchName})");
        foreach (var s in sigs) w.WriteLine(s.Serialize());
        Console.Error.WriteLine($"generated {sigs.Count} signature(s)" + (opt.Out is null ? " (use --out file.sig to save)" : ""));
        return sigs.Count > 0 ? 0 : 2;
    }

    private static int Emulate(TextWriter w, AnalysisResult r, Opts opt)
    {
        if (opt.Func is not ulong fv) { Console.Error.WriteLine("emulate: --func <hex> is required."); return 1; }
        if (FindFunc(r, fv) is not { } fn) { Console.Error.WriteLine($"no function at {Hex(fv)}"); return 2; }
        var er = DisasmStudio.Core.IL.Decompiler.Emulate(fn, r);

        var runs = ContiguousRuns(er.MemoryWrites);
        if (opt.Json)
        {
            var obj = new
            {
                function = new { va = Hex(fn.Va), name = fn.Name },
                status = er.Status.ToString(),
                steps = er.Steps,
                values = er.Values.Values.OrderBy(v => v.Va).Select(v => new { va = Hex(v.Va), reg = v.Reg, value = Hex((ulong)v.Value), width = v.Width }),
                branches = er.ObservedBranches.Select(b => new { va = Hex(b.Va), observedTaken = b.Taken, observedFallthrough = b.FellThrough, alwaysTaken = b.Taken && b.FellThrough ? (bool?)null : b.Taken }),
                decrypted = runs.Select(run => new { start = Hex(run.Start), bytes = Convert.ToHexString(run.Bytes), ascii = Ascii(run.Bytes) }),
            };
            w.WriteLine(JsonSerializer.Serialize(obj, new JsonSerializerOptions { WriteIndented = true }));
            return 0;
        }
        w.WriteLine($"emulate {fn.Name} @ {Hex(fn.Va)} — {er.Status}, {er.Steps:N0} steps");
        w.WriteLine($"\n[resolved values] ({er.Values.Count})");
        foreach (var v in er.Values.Values.OrderBy(v => v.Va)) w.WriteLine($"  {Hex(v.Va)}  {v.Reg} = 0x{(ulong)v.Value:X}");
        w.WriteLine($"\n[observed branches] ({er.ObservedBranches.Count()})");
        foreach (var b in er.ObservedBranches) w.WriteLine($"  {Hex(b.Va)}  {b.Description}");
        w.WriteLine($"\n[decrypted bytes] ({er.MemoryWrites.Count})");
        foreach (var run in runs) w.WriteLine($"  {Hex(run.Start)}  [{run.Bytes.Length} B]  \"{Ascii(run.Bytes)}\"\n    {Convert.ToHexString(run.Bytes)}");
        return 0;
    }

    // ---- helpers ----

    private static IBinaryImage LoadImage(Opts opt)
    {
        if (opt.Has("raw") || opt.Base is not null)
        {
            var arch = ParseArch(opt.Arch);
            int bits = arch is Architecture.X64 or Architecture.Arm64 ? 64 : arch is Architecture.I8051 ? 16 : 32;
            ulong baseVa = opt.Base ?? (arch == Architecture.I8051 ? 0UL : bits == 64 ? 0x140000000UL : 0x400000UL);
            ulong entry = opt.Entry ?? baseVa;
            return RawImage.Load(opt.Input!, baseVa, bits, entry, arch, null);
        }
        return BinaryLoader.Load(opt.Input!);
    }

    private static AnalysisOptions BuildOptions(Opts opt, IBinaryImage image)
    {
        if (opt.Sections is null && !opt.Has("header") && !opt.Has("all-sections")) return AnalysisOptions.None;
        var set = new HashSet<string>();
        if (opt.Has("all-sections")) foreach (var s in image.Sections) if (!s.IsExecutable && s.FileSize > 0) set.Add(s.Name);
        if (opt.Sections is { } names) foreach (var n in names.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)) set.Add(n);
        return new AnalysisOptions { IncludedDataSections = set, IncludeHeader = opt.Has("header") };
    }

    private static Architecture ParseArch(string? a) => (a ?? "x64").ToLowerInvariant() switch
    {
        "x86" or "x32" or "i386" => Architecture.X86,
        "arm" => Architecture.Arm,
        "thumb" => Architecture.Thumb,
        "arm64" or "aarch64" => Architecture.Arm64,
        "8051" or "mcs51" => Architecture.I8051,
        "x64" or "amd64" or "x86-64" => Architecture.X64,
        _ => throw new ArgumentException($"Unsupported architecture: {a}"),
    };

    /// <summary>The function starting at <paramref name="va"/>, else the one that contains it.</summary>
    private static Function? FindFunc(AnalysisResult r, ulong va)
        => r.FunctionContaining(va);

    private static string NameFor(AnalysisResult r, ulong va) => r.NameFor(va) is { Length: > 0 } n ? n : $"sub_{va:X}";
    private static string Hex(ulong v) => v.ToString("X");
    private static string Ascii(byte[] b) { var sb = new StringBuilder(b.Length); foreach (var x in b) sb.Append(x is >= 0x20 and < 0x7F ? (char)x : '.'); return sb.ToString(); }

    private static List<(ulong Start, byte[] Bytes)> ContiguousRuns(SortedDictionary<ulong, byte> writes)
    {
        var runs = new List<(ulong, byte[])>();
        List<byte>? cur = null; ulong start = 0, prev = 0;
        foreach (var (addr, b) in writes)
        {
            if (cur is null || addr != prev + 1) { if (cur is not null) runs.Add((start, cur.ToArray())); cur = []; start = addr; }
            cur.Add(b); prev = addr;
        }
        if (cur is not null) runs.Add((start, cur.ToArray()));
        return runs;
    }

    private static int Unknown(string verb) { Console.Error.WriteLine($"unknown verb: {verb}"); Usage(Console.Error); return 1; }

    private static void Usage(TextWriter w)
    {
        w.WriteLine("""
            DisasmStudio — headless mode

            Usage:  DisasmStudio <verb> <binary> [options]

            Verbs:
              analyze     Analyse and summarise (add --functions/--strings/--imports/--exports, or --json)
              disasm      Emit the full disassembly listing (or one --func)
              decompile   Emit decompiled Pseudo-C (--compilable for compilable C, or one --func)
              callgraph   Emit the static call graph (tree from --func / entry; --callers; --json)
              siggen      Generate FLIRT/FID-lite signatures (use --out file.sig)
              emulate     Emulate a function (--func <hex>): resolve constants, decrypt data, fold predicates

            Options:
              --out <file>        Write output to a file instead of stdout
              --json              Structured JSON output (analyze / callgraph / emulate)
              --func <hex>        Target function VA (disasm/decompile/callgraph/emulate)
              --limit <n>         Cap list sizes (analyze)
              --depth <n>         Call-graph tree depth (default 8)
              --sections a,b      Fold these data sections into analysis; --all-sections for all; --header
              --raw --base <hex>  Load a flat blob;  --arch x86|x64|arm|thumb|arm64|8051  --entry <hex>
              --verbose           Progress to stderr

            Examples:
              DisasmStudio analyze app.exe --json --out app.json
              DisasmStudio decompile app.exe --func 401000
              DisasmStudio callgraph app.exe --func 401000 --depth 4
              DisasmStudio emulate app.exe --func 401500 --json
              DisasmStudio siggen mylib.dll --out mylib.sig
            """);
    }

    // ---- tiny arg parser + synchronous progress ----

    private sealed class Opts
    {
        public string? Input;
        public string? Out;
        public string? Sections;
        public string? Arch;
        public ulong? Base, Entry, Func;
        public int Limit = int.MaxValue, Depth = 8;
        public bool Json, Verbose;
        private readonly HashSet<string> _flags = new(StringComparer.OrdinalIgnoreCase);

        public bool Has(string flag) => _flags.Contains(flag);

        public static Opts Parse(string[] args)
        {
            var o = new Opts();
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];
                if (!a.StartsWith('-'))
                {
                    if (o.Input is not null) throw new ArgumentException($"Unexpected extra input: {a}");
                    o.Input = a;
                    continue;
                }
                string key = a.TrimStart('-').ToLowerInvariant();
                string Next() => i + 1 < args.Length && !args[i + 1].StartsWith('-')
                    ? args[++i]
                    : throw new ArgumentException($"--{key} requires a value.");
                switch (key)
                {
                    case "out": o.Out = Next(); break;
                    case "sections": o.Sections = Next(); break;
                    case "arch": o.Arch = Next(); break;
                    case "base": o.Base = ParseHex(Next(), key); break;
                    case "entry": o.Entry = ParseHex(Next(), key); break;
                    case "func" or "function": o.Func = ParseHex(Next(), key); break;
                    case "limit": o.Limit = int.TryParse(Next(), out var l) && l >= 0 ? l : throw new ArgumentException("--limit requires a non-negative integer."); break;
                    case "depth": o.Depth = int.TryParse(Next(), out var d) && d >= 0 ? d : throw new ArgumentException("--depth requires a non-negative integer."); break;
                    case "json": o.Json = true; o._flags.Add("json"); break;
                    case "verbose": o.Verbose = true; break;
                    case "raw" or "header" or "all-sections" or "functions" or "strings" or "imports" or "exports" or "compilable" or "callers":
                        o._flags.Add(key); break;
                    default: throw new ArgumentException($"Unknown option: {a}");
                }
            }
            return o;
        }

        private static ulong ParseHex(string s, string option)
        {
            s = s.Trim();
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) s = s[2..];
            return ulong.TryParse(s, System.Globalization.NumberStyles.HexNumber,
                System.Globalization.CultureInfo.InvariantCulture, out var v)
                ? v
                : throw new ArgumentException($"--{option} requires a hexadecimal value.");
        }
    }

    private sealed class SyncProgress(Action<string> f) : IProgress<string> { public void Report(string value) => f(value); }
}
