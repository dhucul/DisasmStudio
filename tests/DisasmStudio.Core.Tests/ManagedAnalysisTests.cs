using System.Reflection;
using System.Text;
using DisasmStudio.Core.Formats;
using DisasmStudio.Managed;
using Xunit;

namespace DisasmStudio.Core.Tests;

public sealed class ManagedAnalysisTests
{
    [Fact]
    public void PendingResourceExportCanFinishAfterTheAssemblyIsClosed()
    {
        using var image = PeImage.Load(typeof(PeImage).Assembly.Location);
        Assert.True(ManagedAssembly.TryLoad(image, out var model));
        ManagedResourceEntry entry;
        using (model) entry = model!.Resources.First(r => r.IsEmbedded);
        using var expected = typeof(PeImage).Assembly.GetManifestResourceStream(entry.Name)!;
        using var actual = new MemoryStream(entry.GetBytes());
        Assert.Equal(expected.Length, actual.Length);
        Assert.Equal(System.Security.Cryptography.SHA256.HashData(expected), System.Security.Cryptography.SHA256.HashData(actual));
    }

    [Fact]
    public void ManagedViewsUseTheOpenImageAndItsPatchOverlay()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            string path = Path.Combine(dir.FullName, "fixture.dll");
            File.Copy(typeof(Fixture).Assembly.Location, path);
            using var image = PeImage.Load(path);
            byte[] original = Encoding.Unicode.GetBytes("snapshot marker Z");
            int offset = image.ReadFileSnapshot().AsSpan().IndexOf(original);
            Assert.True(offset >= 0);
            image.Patch(offset + original.Length - 2, [(byte)'A']);
            File.Move(path, path + ".old");
            File.WriteAllBytes(path, [1, 2, 3]);
            Assert.True(ManagedAssembly.TryLoad(image, out var model));
            using var managed = model!;
            var method = Method(managed, nameof(Fixture.SnapshotText));
            Assert.Contains("snapshot marker A", Il(managed, method));
            Assert.Contains("snapshot marker A", managed.CSharpText(method));
            Assert.True(image.Undo());
            Assert.Contains("snapshot marker A", managed.CSharpText(method));
            Assert.True(ManagedAssembly.TryLoad(image, out var next));
            using var restored = next!;
            Assert.Contains("snapshot marker Z", Il(restored, Method(restored, nameof(Fixture.SnapshotText))));
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void RecoversControlFlowCallsAndDebuggerMappings()
    {
        using var managed = Load();
        var node = Method(managed, nameof(Fixture.Choose));
        string csharp = managed.CSharpText(node);
        Assert.Contains("int Choose(int number)", csharp);
        Assert.Contains("if (", csharp);
        Assert.Contains("goto IL_", csharp);
        Assert.Contains(".Add(", csharp);
        Assert.Contains("return ", csharp);
        Assert.DoesNotContain("C# recovery is unavailable", csharp);
        string compound = managed.CSharpText(Method(managed, nameof(Fixture.Compound)));
        Assert.Contains("\"one\"", compound);
        // Keep a call argument live across the conditional in both Debug and Release IL.
        string merged = managed.CSharpText(Method(managed, nameof(Fixture.ChooseArgument)));
        Assert.Contains("__stack", merged);
        Assert.Contains(".Add(", merged);
        Assert.DoesNotContain("C# recovery is unavailable", compound);

        var (lines, map) = managed.DecompileCSharpForDebug(node);
        Assert.Equal(csharp.TrimEnd('\n'), string.Join('\n', lines.Select(line => string.Concat(line.Tokens.Select(token => token.Text)))).TrimEnd('\n'));
        int callLine = Enumerable.Range(0, lines.Count).First(i => string.Concat(lines[i].Tokens.Select(t => t.Text)).Contains(".Add(", StringComparison.Ordinal)) + 1;
        Assert.True(map.IsBreakpointLine(callLine));
        var location = map.Resolve(callLine);
        Assert.NotNull(location);
        Assert.Equal(node.Token, location.Value.Token);
        Assert.Equal(callLine, map.LineFor(node.Token, location.Value.IlOffset));
        var range = map.StatementStepRange(node.Token, location.Value.IlOffset);
        Assert.NotNull(range);
        Assert.Equal(location.Value.IlOffset, range.Value.Start);
        Assert.True(range.Value.End > range.Value.Start);
    }

    [Fact]
    public void ViewsShowSwitchTargetsAndExceptionHandlers()
    {
        using var managed = Load();
        var select = Method(managed, nameof(Fixture.Select));
        string selectIl = Il(managed, select);
        Assert.Contains("switch (IL_", selectIl);
        Assert.Contains(".maxstack", selectIl);
        Assert.Contains("switch (", managed.CSharpText(select));
        Assert.DoesNotContain("C# recovery is unavailable", managed.CSharpText(select));

        var guarded = Method(managed, nameof(Fixture.Guarded));
        string exceptionIl = Il(managed, guarded);
        Assert.Contains(".try IL_", exceptionIl);
        Assert.Contains("catch ", exceptionIl);
        Assert.Contains("handler IL_", exceptionIl);
        Assert.Contains("catch (System.InvalidOperationException", managed.CSharpText(guarded));
        Assert.DoesNotContain("C# recovery is unavailable", managed.CSharpText(guarded));
    }

    [Fact]
    public void ShowsTypeMembersGenericSignaturesAndStrings()
    {
        using var managed = Load();
        Assert.Contains(".NETCoreApp", managed.Metadata.TargetFramework);
        var type = managed.Root.Children.Single(ns => ns.Display == typeof(ManagedAnalysisTests).Namespace)
            .Children.Single(t => t.Display == nameof(ManagedAnalysisTests)).Children.Single(t => t.Display == nameof(Fixture));
        Assert.Contains(type.Children, member => member is { Kind: ManagedNodeKind.Property, Display: nameof(Fixture.Value) });
        string csharp = managed.CSharpText(type);
        Assert.Contains("T Echo<T>(T item)", csharp);
        Assert.Contains("int Value", csharp);
        Assert.Contains("return \"quote\\\"\\n\";", csharp);
        Assert.Contains("namespace DisasmStudio.Core.Tests", managed.WholeModuleCSharp());

        var getter = typeof(Fixture).GetProperty(nameof(Fixture.Value))!.GetMethod!;
        var getterNode = managed.FindNode(getter.MetadataToken);
        Assert.NotNull(getterNode);
        Assert.True(managed.DecompileCSharpForDebug(getterNode).Map.HasMappings);

        Assert.Contains("ldstr \"quote\\\"\\n\"", Il(managed, Method(managed, nameof(Fixture.Message))));
    }

    [Fact]
    public void UnsupportedBodiesRetainTheirIlAndDebuggerOffsets()
    {
        using var managed = Load();
        var node = Method(managed, nameof(Fixture.Filtered));
        var (lines, map) = managed.DecompileCSharpForDebug(node);
        var text = lines.Select(line => string.Concat(line.Tokens.Select(token => token.Text))).ToArray();
        Assert.Contains(text, line => line.Contains("C# recovery is unavailable", StringComparison.Ordinal));
        int entryLine = Array.FindIndex(text, line => line.Contains("// IL_0000:", StringComparison.Ordinal)) + 1;
        Assert.True(entryLine > 0);
        Assert.Equal((node.Token, 0), map.Resolve(entryLine));
        Assert.Contains("filter IL_", Il(managed, node));
    }

    [Fact]
    public void ShowsByReferenceArgumentsAndTypeOperands()
    {
        using var managed = Load();
        var increment = Method(managed, nameof(Fixture.Increment));
        Assert.Contains("ref int number", managed.CSharpText(increment));
        Assert.Contains("number = (number + 1);", managed.CSharpText(increment));
        Assert.Contains("stind.i4", Il(managed, increment));
        Assert.Contains("typeof(string).TypeHandle", managed.CSharpText(Method(managed, nameof(Fixture.StringType))));
        Assert.Contains("(left == right)", managed.CSharpText(Method(managed, nameof(Fixture.CompareStrings))));
    }

    private static ManagedAssembly Load()
    {
        var image = BinaryLoader.Load(typeof(Fixture).Assembly.Location);
        Assert.True(ManagedAssembly.TryLoad(image, out var assembly));
        return Assert.IsType<ManagedAssembly>(assembly);
    }

    private static ManagedTypeNode Method(ManagedAssembly assembly, string name) => Assert.IsType<ManagedTypeNode>(
        assembly.FindNode(typeof(Fixture).GetMethod(name, BindingFlags.Public | BindingFlags.Static)!.MetadataToken));

    private static string Il(ManagedAssembly assembly, ManagedTypeNode node) =>
        string.Join('\n', assembly.DecompileIl(node).Select(line => string.Concat(line.Tokens.Select(token => token.Text))));

    private sealed class Fixture
    {
        public static string SnapshotText() => "snapshot marker Z";
        public int Value { get; set; }

        public static int Add(int left, int right) => left + right;

        public static int Choose(int number)
        {
            if (number >= 0) return Add(number, 2);
            return -number;
        }

        public static int Compound(string[] words)
        {
            if (words.Length != 0 && words[0] == "one") return 1;
            return 0;
        }

        public static int ChooseArgument(string[] words) =>
            Add(words.Length, words.Length == 0 ? 0 : words[0].Length);

        public static int Select(int number)
        {
            switch (number)
            {
                case 0: return 11;
                case 1: return 2;
                case 2: return 37;
                case 3: return 48;
                default: return -1;
            }
        }

        public static int Guarded()
        {
            try { return Add(3, 4); }
            catch (InvalidOperationException) { return -1; }
        }

        public static int Filtered(int number)
        {
            try { return 42 / number; }
            catch (Exception) when (number < 0) { return -1; }
        }

        public static T Echo<T>(T item) => item;
        public static string Message() => "quote\"\n";
        public static int Increment(ref int number) { number = number + 1; return number; }
        public static Type StringType() => typeof(string);
        public static bool CompareStrings(string left, string right) => left == right;
    }
}
