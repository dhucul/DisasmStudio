using System.Collections.Immutable;
using System.Globalization;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Text;

namespace DisasmStudio.Managed;

internal readonly record struct GenericNames(ImmutableArray<string> Type, ImmutableArray<string> Method, int TypeSpecDepth = 0);

internal sealed record ManagedMethod(string Owner, string Name, MethodSignature<string> Signature,
    string[] ParameterNames, ImmutableArray<string> GenericParameters, GenericNames Context);

internal sealed class ManagedMetadata(MetadataReader reader, bool il) : ISignatureTypeProvider<string, GenericNames>
{
    public MetadataReader Reader { get; } = reader;
    public bool IsIl { get; } = il;

    public string TypeName(EntityHandle handle, GenericNames context = default) => handle.Kind switch
    {
        HandleKind.TypeDefinition => GetTypeFromDefinition(Reader, (TypeDefinitionHandle)handle, 0),
        HandleKind.TypeReference => GetTypeFromReference(Reader, (TypeReferenceHandle)handle, 0),
        HandleKind.TypeSpecification => GetTypeFromSpecification(Reader, context, (TypeSpecificationHandle)handle, 0),
        _ when handle.IsNil => "",
        _ => throw new BadImageFormatException("The metadata operand is not a type."),
    };

    public ManagedMethod Method(EntityHandle handle, GenericNames context = default, ImmutableArray<string> methodArgs = default)
    {
        switch (handle.Kind)
        {
            case HandleKind.MethodDefinition:
            {
                var method = Reader.GetMethodDefinition((MethodDefinitionHandle)handle);
                var owner = method.GetDeclaringType();
                var typeArgs = GenericParameters(Reader.GetTypeDefinition(owner).GetGenericParameters());
                var generics = methodArgs.IsDefault ? GenericParameters(method.GetGenericParameters()) : methodArgs;
                var signatureContext = new GenericNames(typeArgs, generics);
                var signature = method.DecodeSignature(this, signatureContext);
                var names = Enumerable.Range(0, signature.ParameterTypes.Length).Select(i => $"arg{i}").ToArray();
                var used = new HashSet<string>(StringComparer.Ordinal);
                foreach (var parameter in method.GetParameters())
                {
                    var p = Reader.GetParameter(parameter);
                    int index = p.SequenceNumber - 1;
                    if ((uint)index >= names.Length || p.Name.IsNil) continue;
                    string name = Identifier(Reader.GetString(p.Name));
                    if (name.StartsWith("__", StringComparison.Ordinal) || names.Contains(name) || !used.Add(name)) continue;
                    names[index] = name;
                }
                return new ManagedMethod(DeclaringType(owner), Reader.GetString(method.Name), signature, names, generics, signatureContext);
            }
            case HandleKind.MemberReference:
            {
                var reference = Reader.GetMemberReference((MemberReferenceHandle)handle);
                string owner = MemberOwner(reference.Parent, context);
                var signatureContext = new GenericNames(GenericArguments(owner, context.Type), methodArgs);
                var signature = reference.DecodeMethodSignature(this, signatureContext);
                return new ManagedMethod(owner, Reader.GetString(reference.Name), signature, [], methodArgs, signatureContext);
            }
            case HandleKind.MethodSpecification:
            {
                var spec = Reader.GetMethodSpecification((MethodSpecificationHandle)handle);
                return Method(spec.Method, context, spec.DecodeSignature(this, context));
            }
            default: throw new BadImageFormatException("The metadata operand is not a method.");
        }
    }

    public (string Owner, string Name, string Type) Field(EntityHandle handle, GenericNames context = default)
    {
        if (handle.Kind == HandleKind.FieldDefinition)
        {
            var field = Reader.GetFieldDefinition((FieldDefinitionHandle)handle);
            var owner = field.GetDeclaringType();
            var typeArgs = GenericParameters(Reader.GetTypeDefinition(owner).GetGenericParameters());
            return (DeclaringType(owner), Reader.GetString(field.Name), field.DecodeSignature(this, new(typeArgs, default)));
        }
        if (handle.Kind == HandleKind.MemberReference)
        {
            var reference = Reader.GetMemberReference((MemberReferenceHandle)handle);
            string owner = MemberOwner(reference.Parent, context);
            var args = GenericArguments(owner, context.Type);
            return (owner, Reader.GetString(reference.Name), reference.DecodeFieldSignature(this, new(args, default)));
        }
        throw new BadImageFormatException("The metadata operand is not a field.");
    }

    public GenericNames TypeContext(TypeDefinitionHandle type) =>
        new(GenericParameters(Reader.GetTypeDefinition(type).GetGenericParameters()), default);

    public ImmutableArray<string> GenericParameters(GenericParameterHandleCollection handles) =>
        handles.Select(h => Identifier(Reader.GetString(Reader.GetGenericParameter(h).Name))).ToImmutableArray();

    private string MemberOwner(EntityHandle handle, GenericNames context) => handle.Kind switch
    {
        HandleKind.ModuleReference => Reader.GetString(Reader.GetModuleReference((ModuleReferenceHandle)handle).Name),
        HandleKind.MethodDefinition => TypeName(Reader.GetMethodDefinition((MethodDefinitionHandle)handle).GetDeclaringType()),
        _ => TypeName(handle, context),
    };

    private static ImmutableArray<string> GenericArguments(string owner, ImmutableArray<string> fallback)
    {
        int opening = owner.IndexOf('<');
        if (opening < 0 || !owner.EndsWith('>')) return fallback;
        var args = ImmutableArray.CreateBuilder<string>();
        int depth = 0, start = opening + 1;
        for (int i = start; i < owner.Length - 1; i++)
        {
            if (owner[i] == '<') depth++;
            if (owner[i] == '>') depth--;
            if (owner[i] is '[' or '(') depth++;
            if (owner[i] is ']' or ')') depth--;
            if (owner[i] != ',' || depth != 0) continue;
            args.Add(owner[start..i].Trim());
            start = i + 1;
        }
        args.Add(owner[start..^1].Trim());
        return args.ToImmutable();
    }

    public string DescribeOperand(EntityHandle handle, GenericNames context)
    {
        switch (handle.Kind)
        {
            case HandleKind.MethodDefinition:
            case HandleKind.MethodSpecification:
            case HandleKind.MemberReference when Reader.GetMemberReference((MemberReferenceHandle)handle).GetKind() == MemberReferenceKind.Method:
                var method = Method(handle, context);
                return Signature(method.Signature, method.Owner + "::" + QuoteIlName(method.Name) + FormatGeneric(method.GenericParameters));
            case HandleKind.FieldDefinition:
            case HandleKind.MemberReference:
                var field = Field(handle, context);
                return $"{field.Type} {field.Owner}::{QuoteIlName(field.Name)}";
            case HandleKind.StandaloneSignature:
                var sig = Reader.GetStandaloneSignature((StandaloneSignatureHandle)handle).DecodeMethodSignature(this, context);
                return Signature(sig, "");
            case HandleKind.TypeReference:
            case HandleKind.TypeDefinition:
            case HandleKind.TypeSpecification:
                return TypeName(handle, context);
            default:
                return $"0x{MetadataTokens.GetToken(handle):X8}";
        }
    }

    public static string Signature(MethodSignature<string> sig, string name)
    {
        var parameters = sig.ParameterTypes.AsEnumerable();
        if (sig.RequiredParameterCount < sig.ParameterTypes.Length)
            parameters = parameters.Take(sig.RequiredParameterCount).Append("...").Concat(parameters.Skip(sig.RequiredParameterCount));
        return $"{(sig.Header.IsInstance ? "instance " : "")}{sig.ReturnType} {name}({string.Join(", ", parameters)})";
    }

    public string? Constant(ConstantHandle handle)
    {
        if (handle.IsNil) return null;
        var constant = Reader.GetConstant(handle);
        var data = Reader.GetBlobReader(constant.Value);
        return constant.TypeCode switch
        {
            ConstantTypeCode.Boolean => data.ReadBoolean() ? "true" : "false",
            ConstantTypeCode.Char => Quoted(data.ReadChar().ToString(), '\''),
            ConstantTypeCode.SByte => Number(data.ReadSByte()),
            ConstantTypeCode.Byte => Number(data.ReadByte()),
            ConstantTypeCode.Int16 => Number(data.ReadInt16()),
            ConstantTypeCode.UInt16 => Number(data.ReadUInt16()),
            ConstantTypeCode.Int32 => Number(data.ReadInt32()),
            ConstantTypeCode.UInt32 => Number(data.ReadUInt32()) + (IsIl ? "" : "u"),
            ConstantTypeCode.Int64 => Number(data.ReadInt64()) + (IsIl ? "" : "L"),
            ConstantTypeCode.UInt64 => Number(data.ReadUInt64()) + (IsIl ? "" : "UL"),
            ConstantTypeCode.Single => Float(data.ReadSingle(), IsIl),
            ConstantTypeCode.Double => Float(data.ReadDouble(), IsIl),
            ConstantTypeCode.String => Quoted(data.ReadUTF16(data.Length)),
            ConstantTypeCode.NullReference => "null",
            _ => null,
        };
    }

    public static string Number<T>(T value) where T : IFormattable => value.ToString(null, CultureInfo.InvariantCulture);

    public static string Float(float value, bool il)
    {
        if (il && !float.IsFinite(value)) return $"float32(0x{BitConverter.SingleToUInt32Bits(value):X8})";
        if (float.IsNaN(value)) return "float.NaN";
        if (float.IsInfinity(value)) return value < 0 ? "float.NegativeInfinity" : "float.PositiveInfinity";
        return value.ToString("R", CultureInfo.InvariantCulture) + (il ? "" : "f");
    }

    public static string Float(double value, bool il)
    {
        if (il && !double.IsFinite(value)) return $"float64(0x{BitConverter.DoubleToUInt64Bits(value):X16})";
        if (double.IsNaN(value)) return "double.NaN";
        if (double.IsInfinity(value)) return value < 0 ? "double.NegativeInfinity" : "double.PositiveInfinity";
        return value.ToString("R", CultureInfo.InvariantCulture) + (il ? "" : "d");
    }

    public static string Quoted(string text, char quote = '"')
    {
        var output = new StringBuilder(text.Length + 2).Append(quote);
        foreach (char character in text)
        {
            if (character == quote || character == '\\') output.Append('\\').Append(character);
            else if (character == '\r') output.Append("\\r");
            else if (character == '\n') output.Append("\\n");
            else if (character == '\t') output.Append("\\t");
            else if (char.IsControl(character) || char.IsSurrogate(character) || character is '\u2028' or '\u2029')
                output.Append("\\u").Append(((int)character).ToString("X4", CultureInfo.InvariantCulture));
            else output.Append(character);
        }
        return output.Append(quote).ToString();
    }

    public static string TypeDisplay(string name)
    {
        int index = name.LastIndexOf('`');
        return index > 0 && int.TryParse(name.AsSpan(index + 1), out _) ? name[..index] : name;
    }

    public static string Identifier(string name)
    {
        if (name.Length == 0) return "_";
        var result = new StringBuilder(name.Length);
        foreach (char c in name)
        {
            if (c == '_' || char.IsLetter(c) || (result.Length != 0 && char.IsDigit(c))) result.Append(c);
            else result.Append('_').Append(((int)c).ToString("X4", CultureInfo.InvariantCulture)).Append('_');
        }
        string text = result.ToString();
        return CodeTokenizer.IsCSharpKeyword(text) ? "@" + text : text;
    }

    public static string Namespace(string name) => string.Join('.', name.Split('.').Select(Identifier));
    public static string FormatGeneric(ImmutableArray<string> names) => names.IsDefaultOrEmpty ? "" : $"<{string.Join(", ", names)}>";

    public static string QuoteIlName(string name) => name.Length != 0 && name.All(c => char.IsLetterOrDigit(c) || c is '_' or '.' or '`')
        ? name : Quoted(name, '\'');

    private string DeclaringType(TypeDefinitionHandle handle)
    {
        if (IsIl) return TypeName(handle);
        var segments = new List<string>();
        for (int depth = 0; depth <= 128; depth++)
        {
            var type = Reader.GetTypeDefinition(handle);
            TypeDefinitionHandle parent = type.GetDeclaringType();
            int inherited = parent.IsNil ? 0 : Reader.GetTypeDefinition(parent).GetGenericParameters().Count;
            string suffix = FormatGeneric(GenericParameters(type.GetGenericParameters()).Skip(inherited).ToImmutableArray());
            segments.Add(Identifier(TypeDisplay(Reader.GetString(type.Name))) + suffix);
            if (parent.IsNil)
            {
                segments.Reverse();
                string ns = Reader.GetString(type.Namespace);
                return (ns.Length == 0 ? "" : Namespace(ns) + ".") + string.Join('.', segments);
            }
            handle = parent;
        }
        throw new BadImageFormatException("Invalid declaring type chain.");
    }

    public string GetPrimitiveType(PrimitiveTypeCode typeCode) => typeCode switch
    {
        PrimitiveTypeCode.Void => "void", PrimitiveTypeCode.Boolean => "bool", PrimitiveTypeCode.Char => "char",
        PrimitiveTypeCode.SByte => IsIl ? "int8" : "sbyte", PrimitiveTypeCode.Byte => IsIl ? "uint8" : "byte",
        PrimitiveTypeCode.Int16 => IsIl ? "int16" : "short", PrimitiveTypeCode.UInt16 => IsIl ? "uint16" : "ushort",
        PrimitiveTypeCode.Int32 => IsIl ? "int32" : "int", PrimitiveTypeCode.UInt32 => IsIl ? "uint32" : "uint",
        PrimitiveTypeCode.Int64 => IsIl ? "int64" : "long", PrimitiveTypeCode.UInt64 => IsIl ? "uint64" : "ulong",
        PrimitiveTypeCode.Single => IsIl ? "float32" : "float", PrimitiveTypeCode.Double => IsIl ? "float64" : "double",
        PrimitiveTypeCode.IntPtr => IsIl ? "native int" : "nint", PrimitiveTypeCode.UIntPtr => IsIl ? "native unsigned int" : "nuint",
        PrimitiveTypeCode.Object => "object", PrimitiveTypeCode.String => "string", PrimitiveTypeCode.TypedReference => IsIl ? "typedref" : "System.TypedReference",
        _ => throw new BadImageFormatException("Unknown primitive signature type."),
    };

    public string GetTypeFromDefinition(MetadataReader metadata, TypeDefinitionHandle handle, byte rawTypeKind)
    {
        var segments = new List<string>();
        string ns;
        for (int depth = 0; ; depth++)
        {
            if (depth > 128) throw new BadImageFormatException("Invalid declaring type chain.");
            var type = metadata.GetTypeDefinition(handle);
            segments.Add(FormatTypeSegment(metadata.GetString(type.Name)));
            handle = type.GetDeclaringType();
            if (!handle.IsNil) continue;
            ns = metadata.GetString(type.Namespace);
            break;
        }
        segments.Reverse();
        return JoinTypeName(ns, segments, rawTypeKind);
    }

    public string GetTypeFromReference(MetadataReader metadata, TypeReferenceHandle handle, byte rawTypeKind)
    {
        var segments = new List<string>();
        string ns;
        EntityHandle scope;
        for (int depth = 0; ; depth++)
        {
            if (depth > 128) throw new BadImageFormatException("Invalid type reference chain.");
            var type = metadata.GetTypeReference(handle);
            segments.Add(FormatTypeSegment(metadata.GetString(type.Name)));
            scope = type.ResolutionScope;
            if (scope.Kind == HandleKind.TypeReference && !scope.IsNil)
            {
                handle = (TypeReferenceHandle)scope;
                continue;
            }
            ns = metadata.GetString(type.Namespace);
            break;
        }
        segments.Reverse();
        string name = JoinTypeName(ns, segments, 0);
        if (!IsIl && segments.Count == 1 && ns == "System")
            return segments[0] switch
            {
                "Void" => "void", "Boolean" => "bool", "Char" => "char", "SByte" => "sbyte", "Byte" => "byte",
                "Int16" => "short", "UInt16" => "ushort", "Int32" => "int", "UInt32" => "uint", "Int64" => "long",
                "UInt64" => "ulong", "Single" => "float", "Double" => "double", "String" => "string", "Object" => "object",
                "IntPtr" => "nint", "UIntPtr" => "nuint", "Decimal" => "decimal", _ => name,
            };
        if (IsIl && scope.Kind == HandleKind.AssemblyReference && !scope.IsNil)
            name = $"[{metadata.GetString(metadata.GetAssemblyReference((AssemblyReferenceHandle)scope).Name)}]{name}";
        return IlTypePrefix(rawTypeKind) + name;
    }

    private string FormatTypeSegment(string name) => IsIl ? QuoteIlName(name) : Identifier(TypeDisplay(name));

    private string JoinTypeName(string ns, List<string> segments, byte rawTypeKind) => IlTypePrefix(rawTypeKind)
        + (ns.Length == 0 ? "" : (IsIl ? ns : Namespace(ns)) + ".") + string.Join(IsIl ? '/' : '.', segments);

    private string IlTypePrefix(byte rawTypeKind) => !IsIl ? "" : rawTypeKind switch { 0x11 => "valuetype ", 0x12 => "class ", _ => "" };

    public string GetTypeFromSpecification(MetadataReader metadata, GenericNames context, TypeSpecificationHandle handle, byte rawTypeKind)
    {
        if (context.TypeSpecDepth >= 64) throw new BadImageFormatException("Invalid type specification chain.");
        return metadata.GetTypeSpecification(handle).DecodeSignature(this, context with { TypeSpecDepth = context.TypeSpecDepth + 1 });
    }

    public string GetSZArrayType(string elementType) => elementType + "[]";
    public string GetArrayType(string elementType, ArrayShape shape) => shape.Rank is > 0 and <= 32
        ? elementType + "[" + (IsIl && shape.Rank == 1 ? "*" : new string(',', shape.Rank - 1)) + "]"
        : throw new BadImageFormatException("Invalid array rank.");
    public string GetByReferenceType(string elementType) => elementType + "&";
    public string GetPointerType(string elementType) => elementType + "*";
    public string GetPinnedType(string elementType) => IsIl ? elementType + " pinned" : elementType;
    public string GetModifiedType(string modifier, string unmodifiedType, bool isRequired) =>
        IsIl ? $"{unmodifiedType} {(isRequired ? "modreq" : "modopt")}({modifier})" : unmodifiedType;
    public string GetFunctionPointerType(MethodSignature<string> signature) => IsIl ? "method " + Signature(signature, "*")
        : $"delegate*<{string.Join(", ", signature.ParameterTypes.Append(signature.ReturnType))}>";
    public string GetGenericInstantiation(string genericType, ImmutableArray<string> typeArguments) => genericType + FormatGeneric(typeArguments);
    public string GetGenericMethodParameter(GenericNames context, int index) => IsIl ? $"!!{index}" : GenericParameter(context.Method, index, "TM");
    public string GetGenericTypeParameter(GenericNames context, int index) => IsIl ? $"!{index}" : GenericParameter(context.Type, index, "T");

    private static string GenericParameter(ImmutableArray<string> names, int index, string prefix) =>
        !names.IsDefault && (uint)index < names.Length ? names[index] : prefix + index;
}
