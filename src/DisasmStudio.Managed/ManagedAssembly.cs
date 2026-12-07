using System.Reflection.Metadata;
using System.Runtime.InteropServices;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using DisasmStudio.Core.Formats;
using DisasmStudio.Core.IL;

namespace DisasmStudio.Managed;

/// <summary>Managed assembly metadata, resources, IL listings and recovered C# over a prefetched PE image.</summary>
public sealed class ManagedAssembly : IDisposable
{
    private readonly PEReader _pe;
    private readonly ManagedMetadata _csharp;
    private readonly ManagedMetadata _il;
    private readonly object _gate = new();
    private readonly Dictionary<int, ManagedTypeNode> _methods = [];
    private readonly Dictionary<int, TypeDefinitionHandle> _memberOwners = [];
    private ManagedTypeNode? _root;

    public AssemblyMetadata Metadata { get; }
    public IReadOnlyList<ManagedResourceEntry> Resources { get; }

    private ManagedAssembly(PEReader pe, ManagedMetadata metadata, AssemblyMetadata assembly, IReadOnlyList<ManagedResourceEntry> resources)
    {
        _pe = pe;
        _csharp = metadata;
        _il = new ManagedMetadata(metadata.Reader, il: true);
        Metadata = assembly;
        Resources = resources;
    }

    public static bool TryLoad(IBinaryImage img, out ManagedAssembly? asm)
    {
        asm = null;
        if (img is not PeImage image || ManagedPeInfo.TryRead(image) is null) return false;
        PEReader? pe = null;
        try
        {
            var snapshot = ImmutableCollectionsMarshal.AsImmutableArray(image.ReadFileSnapshot());
            pe = new PEReader(snapshot);
            if (pe.PEHeaders.CorHeader is not { } header || !pe.HasMetadata) return false;
            var metadata = new ManagedMetadata(pe.GetMetadataReader(), il: false);
            var assembly = BuildMetadata(metadata, header.Flags.HasFlag(CorFlags.ILOnly), image.FilePath);
            asm = new ManagedAssembly(pe, metadata, assembly, ManagedResourceExtractor.Enumerate(pe, snapshot));
            pe = null;
            return true;
        }
        catch (Exception ex) when (ManagedIl.IsBadMetadata(ex) || ex is IOException or UnauthorizedAccessException) { return false; }
        finally { pe?.Dispose(); }
    }

    public ManagedTypeNode Root
    {
        get { lock (_gate) return _root ??= BuildTree(); }
    }

    public string MethodName(int token) => FindNode(token)?.Display ?? $"0x{token:X8}";

    public ManagedTypeNode? FindNode(int token)
    {
        lock (_gate)
        {
            _ = Root;
            return _methods.GetValueOrDefault(token);
        }
    }

    public IReadOnlyList<DecompLine> DecompileCSharp(ManagedTypeNode node) => DecompileCSharpForDebug(node).Lines;

    public (IReadOnlyList<DecompLine> Lines, ManagedLineMap Map) DecompileCSharpForDebug(ManagedTypeNode node)
    {
        var output = RenderCSharp(node);
        return (CodeTokenizer.Tokenize(output.ToString(), il: false), new ManagedLineMap(output.Points));
    }

    public string CSharpText(ManagedTypeNode node) => RenderCSharp(node).ToString();

    public string WholeModuleCSharp() => RenderCSharp(node: null).ToString();

    private ManagedText RenderCSharp(ManagedTypeNode? node)
    {
        lock (_gate)
        {
            var output = new ManagedText();
            var writer = new ManagedCSharpWriter(_pe, _csharp, _il, output);
            try
            {
                if (node is null) writer.Module(Metadata, Root);
                else if (node.Kind == ManagedNodeKind.Assembly) writer.Assembly(Metadata);
                else if (node.Kind == ManagedNodeKind.Namespace) output.Line($"// namespace {node.Display}\n// Select a type or member to decompile.");
                else
                {
                    var handle = MetadataTokens.EntityHandle(node.Token);
                    switch (handle.Kind)
                    {
                        case HandleKind.TypeDefinition: writer.Type((TypeDefinitionHandle)handle); break;
                        case HandleKind.MethodDefinition: writer.Method((MethodDefinitionHandle)handle); break;
                        case HandleKind.FieldDefinition: writer.Field((FieldDefinitionHandle)handle); break;
                        case HandleKind.PropertyDefinition: writer.Property((PropertyDefinitionHandle)handle, OwnerOf(node.Token)); break;
                        case HandleKind.EventDefinition: writer.Event((EventDefinitionHandle)handle, OwnerOf(node.Token)); break;
                        default: output.Line("// No C# representation for this node."); break;
                    }
                }
            }
            catch (Exception ex) when (ManagedIl.IsBadMetadata(ex)) { output.Line("// Could not read the remaining managed metadata. " + ex.Message); }
            return output;
        }
    }

    public IReadOnlyList<DecompLine> DecompileIl(ManagedTypeNode node)
    {
        lock (_gate)
        {
            var output = new ManagedText();
            var writer = new ManagedIlWriter(_pe, _il, output);
            try
            {
                if (node.Kind == ManagedNodeKind.Assembly) writer.Assembly(Metadata);
                else if (node.Kind == ManagedNodeKind.Namespace) output.Line($"// namespace {node.Display}");
                else
                {
                    var handle = MetadataTokens.EntityHandle(node.Token);
                    switch (handle.Kind)
                    {
                        case HandleKind.TypeDefinition: writer.Type((TypeDefinitionHandle)handle); break;
                        case HandleKind.MethodDefinition: writer.Method((MethodDefinitionHandle)handle); break;
                        case HandleKind.FieldDefinition: writer.Field((FieldDefinitionHandle)handle); break;
                        case HandleKind.PropertyDefinition: writer.Property((PropertyDefinitionHandle)handle, OwnerOf(node.Token)); break;
                        case HandleKind.EventDefinition: writer.Event((EventDefinitionHandle)handle, OwnerOf(node.Token)); break;
                        default: output.Line("// No IL representation for this node."); break;
                    }
                }
            }
            catch (Exception ex) when (ManagedIl.IsBadMetadata(ex)) { output.Line("// Could not read the remaining managed metadata. " + ex.Message); }
            return CodeTokenizer.Tokenize(output.ToString(), il: true);
        }
    }

    private TypeDefinitionHandle OwnerOf(int token)
    {
        _ = Root;
        return _memberOwners.GetValueOrDefault(token);
    }

    private ManagedTypeNode BuildTree()
    {
        var md = _csharp.Reader;
        var byNamespace = new SortedDictionary<string, List<ManagedTypeNode>>(StringComparer.Ordinal);
        foreach (var handle in md.TypeDefinitions)
        {
            var td = md.GetTypeDefinition(handle);
            if (!td.GetDeclaringType().IsNil) continue;
            if (md.StringComparer.Equals(td.Name, "<Module>") && td.GetMethods().Count == 0 && td.GetFields().Count == 0) continue;
            string ns = td.Namespace.IsNil ? "<global>" : md.GetString(td.Namespace);
            if (ns.Length == 0) ns = "<global>";
            if (!byNamespace.TryGetValue(ns, out var list)) byNamespace[ns] = list = [];
            list.Add(TypeNode(handle, 0));
        }
        var namespaces = new List<ManagedTypeNode>();
        foreach (var (name, types) in byNamespace)
        {
            types.Sort((a, b) => string.CompareOrdinal(a.Display, b.Display));
            namespaces.Add(new ManagedTypeNode(name, ManagedNodeKind.Namespace, 0, types));
        }
        return new ManagedTypeNode(Metadata.Name, ManagedNodeKind.Assembly, 0, namespaces);
    }

    private ManagedTypeNode TypeNode(TypeDefinitionHandle handle, int depth)
    {
        var md = _csharp.Reader;
        var type = md.GetTypeDefinition(handle);
        var children = new List<ManagedTypeNode>();
        var propertyNodes = new List<ManagedTypeNode>();
        var eventNodes = new List<ManagedTypeNode>();
        var accessors = new HashSet<MethodDefinitionHandle>();
        foreach (var propertyHandle in type.GetProperties())
        {
            var property = md.GetPropertyDefinition(propertyHandle);
            var methods = property.GetAccessors();
            accessors.Add(methods.Getter);
            accessors.Add(methods.Setter);
            accessors.UnionWith(methods.Others);
            int token = MetadataTokens.GetToken(propertyHandle);
            propertyNodes.Add(new(md.GetString(property.Name), ManagedNodeKind.Property, token, []));
            _memberOwners[token] = handle;
        }
        foreach (var eventHandle in type.GetEvents())
        {
            var @event = md.GetEventDefinition(eventHandle);
            var methods = @event.GetAccessors();
            accessors.Add(methods.Adder);
            accessors.Add(methods.Remover);
            accessors.Add(methods.Raiser);
            accessors.UnionWith(methods.Others);
            int token = MetadataTokens.GetToken(eventHandle);
            eventNodes.Add(new(md.GetString(@event.Name), ManagedNodeKind.Event, token, []));
            _memberOwners[token] = handle;
        }
        if (depth < 64)
            foreach (var nested in type.GetNestedTypes()) children.Add(TypeNode(nested, depth + 1));
        foreach (var methodHandle in type.GetMethods())
        {
            var method = md.GetMethodDefinition(methodHandle);
            int token = MetadataTokens.GetToken(methodHandle);
            var node = new ManagedTypeNode(md.GetString(method.Name) + "()", ManagedNodeKind.Method, token, []);
            _methods[token] = node;
            if (!accessors.Contains(methodHandle)) children.Add(node);
        }
        children.AddRange(propertyNodes);
        children.AddRange(eventNodes);
        foreach (var field in type.GetFields())
            children.Add(new(md.GetString(md.GetFieldDefinition(field).Name), ManagedNodeKind.Field, MetadataTokens.GetToken(field), []));
        return new(ManagedMetadata.TypeDisplay(md.GetString(type.Name)), depth == 0 ? ManagedNodeKind.Type : ManagedNodeKind.NestedType,
            MetadataTokens.GetToken(handle), children);
    }

    private static AssemblyMetadata BuildMetadata(ManagedMetadata metadata, bool ilOnly, string path)
    {
        var md = metadata.Reader;
        string name = Path.GetFileNameWithoutExtension(path);
        string? version = md.MetadataVersion;
        string? framework = md.MetadataVersion;
        if (md.IsAssembly)
        {
            var assembly = md.GetAssemblyDefinition();
            name = md.GetString(assembly.Name);
            version = assembly.Version.ToString();
            foreach (var handle in assembly.GetCustomAttributes())
            {
                var attribute = md.GetCustomAttribute(handle);
                try
                {
                    if (metadata.Method(attribute.Constructor).Owner != "System.Runtime.Versioning.TargetFrameworkAttribute") continue;
                    var blob = md.GetBlobReader(attribute.Value);
                    if (blob.ReadUInt16() == 1) framework = blob.ReadSerializedString() ?? framework;
                    break;
                }
                catch (Exception ex) when (ManagedIl.IsBadMetadata(ex)) { }
            }
        }
        var refs = md.AssemblyReferences.Select(handle => md.GetAssemblyReference(handle))
            .Select(reference => $"{md.GetString(reference.Name)} {reference.Version}").Order(StringComparer.OrdinalIgnoreCase).ToArray();
        return new(name, version, framework, ilOnly, refs);
    }

    public void Dispose()
    {
        lock (_gate) _pe.Dispose();
    }
}

/// <summary>One statement's mapping: an IL range [<see cref="IlOffset"/>, <see cref="IlEndOffset"/>) inside a
/// method (metadata <see cref="MethodToken"/>) ↔ a 1-based line range in the rendered C# text.</summary>
public readonly record struct ManagedSeqPoint(int MethodToken, int IlOffset, int IlEndOffset, int StartLine, int EndLine);

/// <summary>Maps the rendered C# text of one decompiled node to IL: a clicked line becomes a
/// (methodToken, ilOffset) breakpoint target, and a stopped (methodToken, ilOffset) becomes a line to
/// highlight. Lines are 1-based (a <see cref="DecompLine"/> at index i is line i+1).</summary>
public sealed class ManagedLineMap
{
    private readonly List<ManagedSeqPoint> _points;   // non-hidden, sorted by StartLine
    private readonly HashSet<int> _bpLines;

    public ManagedLineMap(List<ManagedSeqPoint> points)
    {
        points.Sort((a, b) => a.StartLine != b.StartLine ? a.StartLine.CompareTo(b.StartLine) : a.IlOffset.CompareTo(b.IlOffset));
        _points = points;
        _bpLines = points.Select(p => p.StartLine).ToHashSet();
    }

    public static ManagedLineMap Empty { get; } = new([]);

    public bool HasMappings => _points.Count > 0;

    /// <summary>Does a statement start on this 1-based line (i.e. is it a valid breakpoint target)?</summary>
    public bool IsBreakpointLine(int line) => _bpLines.Contains(line);

    /// <summary>Resolve a clicked line to a breakpoint target: the statement on that line, else the next one below
    /// (so clicking a blank/brace line binds to the following statement, like Visual Studio).</summary>
    public (int Token, int IlOffset)? Resolve(int line)
    {
        ManagedSeqPoint? after = null;
        foreach (var p in _points)   // sorted by StartLine
        {
            if (p.StartLine == line) return (p.MethodToken, p.IlOffset);
            if (p.StartLine > line) { after = p; break; }
        }
        return after is { } a ? (a.MethodToken, a.IlOffset) : null;
    }

    /// <summary>The 1-based line to highlight for a stop at (token, ilOffset): the statement whose IL range
    /// contains it, else the nearest statement at/before it (so a Pause or exception landing in the trailing
    /// compiler IL of a line still highlights that line rather than clearing the marker).</summary>
    public int? LineFor(int token, int ilOffset)
    {
        foreach (var p in _points)
            if (p.MethodToken == token && ilOffset >= p.IlOffset && ilOffset < p.IlEndOffset)
                return p.StartLine;
        ManagedSeqPoint? best = null;
        foreach (var p in _points)
            if (p.MethodToken == token && p.IlOffset <= ilOffset && (best is null || p.IlOffset > best.Value.IlOffset))
                best = p;
        return best?.StartLine;
    }

    /// <summary>The IL range to step over the whole C# statement at (token, ilOffset): from the statement's
    /// start to the NEXT statement's start — absorbing any trailing compiler-generated IL of the same source
    /// line (e.g. a string-interpolation build), so one Step Over advances exactly one C# line.</summary>
    public (int Start, int End)? StatementStepRange(int token, int ilOffset)
    {
        if (ilOffset < 0) return null;   // unknown IP → let the host fall back to a single-IL step
        var pts = _points.Where(p => p.MethodToken == token).OrderBy(p => p.IlOffset).ToList();
        if (pts.Count == 0) return null;

        int start, end;
        int idx = -1;
        for (int i = 0; i < pts.Count; i++)
            if (ilOffset >= pts[i].IlOffset && (i + 1 == pts.Count || ilOffset < pts[i + 1].IlOffset)) { idx = i; break; }
        if (idx >= 0)
        {
            start = pts[idx].IlOffset;
            end = idx + 1 < pts.Count ? pts[idx + 1].IlOffset : Math.Max(pts[idx].IlEndOffset, ilOffset + 1);
        }
        else
        {
            // IP is before the first mapped statement (e.g. a Pause in the prologue): step from HERE (so the
            // range contains the current IP) to the first statement — else StepRange sees the IP already outside.
            start = ilOffset;
            end = pts[0].IlOffset;
        }
        return end > start ? (start, end) : null;   // guard a zero-width/inverted range
    }
}
