using System.Collections.Immutable;
using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Text;

namespace DisasmStudio.Managed;

internal readonly record struct CilInstruction(int Offset, int End, string Name, OperandType OperandType, object? Operand)
{
    public int Integer => (int)Operand!;
    public EntityHandle Entity => MetadataTokens.EntityHandle(Integer);
}

internal sealed record CilBody(int MaxStack, bool InitLocals, ImmutableArray<string> Locals,
    ImmutableArray<ExceptionRegion> Regions, List<CilInstruction> Instructions);

internal static class ManagedIl
{
    private static readonly Dictionary<ushort, OpCode> OpCodesByValue = typeof(OpCodes)
        .GetFields(BindingFlags.Public | BindingFlags.Static)
        .Where(field => field.FieldType == typeof(OpCode))
        .Select(field => (OpCode)field.GetValue(null)!)
        .Where(op => op.OpCodeType != OpCodeType.Nternal && op.Name is not null)
        .ToDictionary(op => unchecked((ushort)op.Value));

    public static CilBody? Read(PEReader pe, ManagedMetadata metadata, MethodDefinitionHandle handle, GenericNames context)
    {
        var method = metadata.Reader.GetMethodDefinition(handle);
        if (method.RelativeVirtualAddress == 0 || (method.ImplAttributes & MethodImplAttributes.CodeTypeMask) != MethodImplAttributes.IL)
            return null;

        var body = pe.GetMethodBody(method.RelativeVirtualAddress);
        var locals = body.LocalSignature.IsNil ? [] : metadata.Reader.GetStandaloneSignature(body.LocalSignature).DecodeLocalSignature(metadata, context);
        var reader = body.GetILReader();
        var instructions = new List<CilInstruction>();
        while (reader.RemainingBytes > 0)
        {
            int offset = reader.Offset;
            ushort value = reader.ReadByte();
            if (value == 0xfe) value = (ushort)(0xfe00 | reader.ReadByte());
            if (value == 0xfe19) // ECMA no. prefix has a single flag byte, even where Reflection.Emit omits it.
            {
                int flags = reader.ReadByte();
                instructions.Add(new CilInstruction(offset, reader.Offset, "no.", OperandType.ShortInlineI, flags));
                continue;
            }
            if (!OpCodesByValue.TryGetValue(value, out var opcode))
                throw new BadImageFormatException($"Unknown IL opcode 0x{value:X} at {Label(offset)}.");

            object? operand = opcode.OperandType switch
            {
                OperandType.InlineNone => null,
                OperandType.ShortInlineI when opcode == OpCodes.Ldc_I4_S => (int)reader.ReadSByte(),
                OperandType.ShortInlineI or OperandType.ShortInlineVar => (int)reader.ReadByte(),
                OperandType.InlineVar => (int)reader.ReadUInt16(),
                OperandType.InlineI or OperandType.InlineField or OperandType.InlineMethod or OperandType.InlineSig
                    or OperandType.InlineString or OperandType.InlineTok or OperandType.InlineType => reader.ReadInt32(),
                OperandType.InlineI8 => reader.ReadInt64(),
                OperandType.ShortInlineR => reader.ReadSingle(),
                OperandType.InlineR => reader.ReadDouble(),
                OperandType.ShortInlineBrTarget => BranchTarget(ref reader, shortOffset: true),
                OperandType.InlineBrTarget => BranchTarget(ref reader, shortOffset: false),
                OperandType.InlineSwitch => SwitchTargets(ref reader),
                _ => throw new BadImageFormatException($"Unsupported operand at {Label(offset)}."),
            };
            instructions.Add(new CilInstruction(offset, reader.Offset, opcode.Name!, opcode.OperandType, operand));
        }
        return new CilBody(body.MaxStack, body.LocalVariablesInitialized, locals, body.ExceptionRegions, instructions);
    }

    private static int BranchTarget(ref BlobReader reader, bool shortOffset)
    {
        int relative = shortOffset ? reader.ReadSByte() : reader.ReadInt32();
        return checked(reader.Offset + relative);
    }

    private static int[] SwitchTargets(ref BlobReader reader)
    {
        uint count = reader.ReadUInt32();
        if (count > reader.RemainingBytes / sizeof(int)) throw new BadImageFormatException("Truncated IL switch table.");
        int end = reader.Offset + (int)count * sizeof(int);
        var targets = new int[count];
        for (int i = 0; i < targets.Length; i++) targets[i] = checked(end + reader.ReadInt32());
        return targets;
    }

    public static string Label(int offset) => $"IL_{offset:X4}";

    public static string InstructionText(CilInstruction instruction, ManagedMetadata metadata, GenericNames context)
    {
        string? operand;
        try
        {
            operand = instruction.OperandType switch
            {
                OperandType.InlineNone => null,
                OperandType.ShortInlineBrTarget or OperandType.InlineBrTarget => Label(instruction.Integer),
                OperandType.InlineSwitch => $"({string.Join(", ", ((int[])instruction.Operand!).Select(Label))})",
                OperandType.InlineString => ManagedMetadata.Quoted(UserString(metadata.Reader, instruction.Integer)),
                OperandType.InlineField or OperandType.InlineMethod or OperandType.InlineSig or OperandType.InlineTok or OperandType.InlineType
                    => metadata.DescribeOperand(instruction.Entity, context),
                OperandType.ShortInlineR => ManagedMetadata.Float((float)instruction.Operand!, il: true),
                OperandType.InlineR => ManagedMetadata.Float((double)instruction.Operand!, il: true),
                OperandType.InlineI8 => ManagedMetadata.Number((long)instruction.Operand!),
                _ => ManagedMetadata.Number(instruction.Integer),
            };
        }
        catch (Exception ex) when (IsBadMetadata(ex)) { operand = $"0x{instruction.Integer:X8}"; }
        return $"{Label(instruction.Offset)}:  {instruction.Name}{(operand is null ? "" : " " + operand)}";
    }

    public static string UserString(MetadataReader metadata, int token)
    {
        if ((token & unchecked((int)0xff000000)) != 0x70000000)
            throw new BadImageFormatException("The token is not a user string.");
        return metadata.GetUserString(MetadataTokens.UserStringHandle(token & 0xffffff));
    }

    public static bool IsBadMetadata(Exception ex) => ex is BadImageFormatException or ArgumentException
        or OverflowException or InvalidOperationException or IndexOutOfRangeException;

    public static string ExceptionText(ExceptionRegion region, ManagedMetadata metadata, GenericNames context)
    {
        string kind = region.Kind switch
        {
            ExceptionRegionKind.Catch => "catch " + metadata.TypeName(region.CatchType, context),
            ExceptionRegionKind.Filter => "filter " + Label(region.FilterOffset),
            ExceptionRegionKind.Finally => "finally",
            ExceptionRegionKind.Fault => "fault",
            _ => throw new BadImageFormatException("Unknown exception region."),
        };
        return $".try {Label(region.TryOffset)} to {Label(region.TryOffset + region.TryLength)} {kind} "
            + $"handler {Label(region.HandlerOffset)} to {Label(region.HandlerOffset + region.HandlerLength)}";
    }
}

internal sealed class ManagedText
{
    private readonly StringBuilder _text = new();
    private int _currentLine = 1;

    public int Indent { get; private set; }
    public List<ManagedSeqPoint> Points { get; } = [];

    public void Line(string text = "", int methodToken = 0, int start = 0, int end = 0)
    {
        if (text.Length > 0) _text.Append(' ', Indent * 4).Append(text);
        _text.Append('\n');
        if (methodToken != 0 && end > start) Points.Add(new(methodToken, start, end, _currentLine, _currentLine));
        _currentLine++;
    }

    public void Open() { Line("{"); Indent++; }
    public void Close() { Indent--; Line("}"); }
    public override string ToString() => _text.ToString();
}

internal sealed class ManagedIlWriter(PEReader pe, ManagedMetadata metadata, ManagedText output)
{
    private MetadataReader Reader => metadata.Reader;

    public void Assembly(AssemblyMetadata assembly)
    {
        foreach (var handle in Reader.AssemblyReferences)
        {
            var reference = Reader.GetAssemblyReference(handle);
            output.Line($".assembly extern {ManagedMetadata.QuoteIlName(Reader.GetString(reference.Name))}");
            output.Open();
            output.Line(".ver " + reference.Version.ToString().Replace('.', ':'));
            output.Close();
        }
        if (Reader.IsAssembly)
        {
            output.Line(".assembly " + ManagedMetadata.QuoteIlName(assembly.Name));
            output.Open();
            output.Line(".ver " + Reader.GetAssemblyDefinition().Version.ToString().Replace('.', ':'));
            output.Close();
        }
        output.Line(".module " + ManagedMetadata.QuoteIlName(Reader.GetString(Reader.GetModuleDefinition().Name)));
    }

    public void Type(TypeDefinitionHandle handle, int depth = 0)
    {
        if (depth > 64) { output.Line("// Nested type depth exceeds the display limit."); return; }
        var type = Reader.GetTypeDefinition(handle);
        string name = depth == 0 ? metadata.TypeName(handle) : ManagedMetadata.QuoteIlName(Reader.GetString(type.Name));
        string kind = (type.Attributes & TypeAttributes.Interface) != 0 ? "interface " : "";
        string flags = ((type.Attributes & TypeAttributes.Abstract) != 0 ? " abstract" : "")
            + ((type.Attributes & TypeAttributes.Sealed) != 0 ? " sealed" : "");
        string bases = type.BaseType.IsNil ? "" : " extends " + metadata.TypeName(type.BaseType, metadata.TypeContext(handle));
        var implements = type.GetInterfaceImplementations().Select(h => metadata.TypeName(Reader.GetInterfaceImplementation(h).Interface, metadata.TypeContext(handle))).ToArray();
        if (implements.Length != 0) bases += " implements " + string.Join(", ", implements);
        output.Line($".class {kind}{TypeVisibility(type.Attributes)}{flags} {name}{ManagedMetadata.FormatGeneric(metadata.TypeContext(handle).Type)}{bases}");
        output.Open();
        foreach (var field in type.GetFields()) Field(field);
        foreach (var method in type.GetMethods()) Method(method);
        foreach (var property in type.GetProperties()) Property(property, handle);
        foreach (var @event in type.GetEvents()) Event(@event, handle);
        foreach (var nested in type.GetNestedTypes()) Type(nested, depth + 1);
        output.Close();
    }

    public void Method(MethodDefinitionHandle handle)
    {
        var definition = Reader.GetMethodDefinition(handle);
        var method = metadata.Method(handle);
        string modifiers = Flags(definition.Attributes);
        string impl = (definition.ImplAttributes & MethodImplAttributes.CodeTypeMask) switch
        {
            MethodImplAttributes.Native => "native",
            MethodImplAttributes.Runtime => "runtime",
            MethodImplAttributes.OPTIL => "optil",
            _ => "cil",
        };
        output.Line($".method {modifiers}{ManagedMetadata.Signature(method.Signature, ManagedMetadata.QuoteIlName(method.Name) + ManagedMetadata.FormatGeneric(method.GenericParameters))} {impl}"
            + ((definition.ImplAttributes & MethodImplAttributes.Unmanaged) != 0 ? " unmanaged" : " managed"));
        output.Open();
        try
        {
            if (pe.PEHeaders.CorHeader is { } cor && (cor.Flags & CorFlags.NativeEntryPoint) == 0
                && cor.EntryPointTokenOrRelativeVirtualAddress == MetadataTokens.GetToken(handle)) output.Line(".entrypoint");
            if (ManagedIl.Read(pe, metadata, handle, method.Context) is { } body)
            {
                output.Line($".maxstack {body.MaxStack}");
                if (!body.Locals.IsEmpty)
                    output.Line($".locals {(body.InitLocals ? "init " : "")}({string.Join(", ", body.Locals.Select((type, index) => $"[{index}] {type} V_{index}"))})");
                foreach (var instruction in body.Instructions) output.Line(ManagedIl.InstructionText(instruction, metadata, method.Context));
                foreach (var region in body.Regions) output.Line(ManagedIl.ExceptionText(region, metadata, method.Context));
            }
        }
        catch (Exception ex) when (ManagedIl.IsBadMetadata(ex)) { output.Line("// Could not decode method body. " + ex.Message); }
        output.Close();
    }

    public void Field(FieldDefinitionHandle handle)
    {
        var field = Reader.GetFieldDefinition(handle);
        var (_, name, type) = metadata.Field(handle);
        string modifiers = Access((int)(field.Attributes & FieldAttributes.FieldAccessMask));
        if ((field.Attributes & FieldAttributes.Static) != 0) modifiers += " static";
        if ((field.Attributes & FieldAttributes.InitOnly) != 0) modifiers += " initonly";
        if ((field.Attributes & FieldAttributes.Literal) != 0) modifiers += " literal";
        string? value = metadata.Constant(field.GetDefaultValue());
        output.Line($".field {modifiers} {type} {ManagedMetadata.QuoteIlName(name)}{(value is null ? "" : " = " + value)}");
    }

    public void Property(PropertyDefinitionHandle handle, TypeDefinitionHandle owner)
    {
        var property = Reader.GetPropertyDefinition(handle);
        var sig = property.DecodeSignature(metadata, owner.IsNil ? default : metadata.TypeContext(owner));
        output.Line(".property " + ManagedMetadata.Signature(sig, ManagedMetadata.QuoteIlName(Reader.GetString(property.Name))));
        output.Open();
        var accessors = property.GetAccessors();
        Accessor(".get", accessors.Getter);
        Accessor(".set", accessors.Setter);
        foreach (var method in accessors.Others) Accessor(".other", method);
        output.Close();
    }

    public void Event(EventDefinitionHandle handle, TypeDefinitionHandle owner)
    {
        var @event = Reader.GetEventDefinition(handle);
        output.Line($".event {metadata.TypeName(@event.Type, owner.IsNil ? default : metadata.TypeContext(owner))} {ManagedMetadata.QuoteIlName(Reader.GetString(@event.Name))}");
        output.Open();
        var accessors = @event.GetAccessors();
        Accessor(".addon", accessors.Adder);
        Accessor(".removeon", accessors.Remover);
        Accessor(".fire", accessors.Raiser);
        foreach (var method in accessors.Others) Accessor(".other", method);
        output.Close();
    }

    private void Accessor(string directive, MethodDefinitionHandle handle)
    {
        if (!handle.IsNil) output.Line(directive + " " + metadata.DescribeOperand(handle, default));
    }

    private static string Flags(MethodAttributes attributes)
    {
        string text = Access((int)(attributes & MethodAttributes.MemberAccessMask)) + " ";
        if ((attributes & MethodAttributes.Static) != 0) text += "static ";
        if ((attributes & MethodAttributes.Final) != 0) text += "final ";
        if ((attributes & MethodAttributes.Virtual) != 0) text += "virtual ";
        if ((attributes & MethodAttributes.HideBySig) != 0) text += "hidebysig ";
        if ((attributes & MethodAttributes.NewSlot) != 0) text += "newslot ";
        if ((attributes & MethodAttributes.Abstract) != 0) text += "abstract ";
        if ((attributes & MethodAttributes.SpecialName) != 0) text += "specialname ";
        if ((attributes & MethodAttributes.RTSpecialName) != 0) text += "rtspecialname ";
        return text;
    }

    internal static string Access(int access) => access switch
    {
        1 => "private", 2 => "famandassem", 3 => "assembly", 4 => "family", 5 => "famorassem", 6 => "public", _ => "privatescope",
    };

    private static string TypeVisibility(TypeAttributes attrs) => (attrs & TypeAttributes.VisibilityMask) switch
    {
        TypeAttributes.Public => "public", TypeAttributes.NestedPublic => "nested public", TypeAttributes.NestedPrivate => "nested private",
        TypeAttributes.NestedFamily => "nested family", TypeAttributes.NestedAssembly => "nested assembly",
        TypeAttributes.NestedFamANDAssem => "nested famandassem", TypeAttributes.NestedFamORAssem => "nested famorassem", _ => "private",
    };
}
