using System.Collections.Immutable;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;

namespace DisasmStudio.Managed;

internal sealed class ManagedCSharpWriter(PEReader pe, ManagedMetadata metadata, ManagedMetadata il, ManagedText output)
{
    private MetadataReader Reader => metadata.Reader;

    public void Assembly(AssemblyMetadata assembly)
    {
        output.Line($"// Assembly {ManagedMetadata.Quoted(assembly.Name)}");
        if (assembly.Version is { } version) output.Line($"// Version {version}");
        if (assembly.TargetFramework is { } framework) output.Line($"// Target framework {ManagedMetadata.Quoted(framework)}");
        foreach (string reference in assembly.ReferencedAssemblies) output.Line("// Reference " + ManagedMetadata.Quoted(reference));
    }

    public void Module(AssemblyMetadata assembly, ManagedTypeNode tree)
    {
        Assembly(assembly);
        foreach (var ns in tree.Children)
        {
            output.Line();
            bool named = ns.Display != "<global>";
            if (named)
            {
                output.Line("namespace " + ManagedMetadata.Namespace(ns.Display));
                output.Open();
            }
            foreach (var type in ns.Children)
            {
                Type((TypeDefinitionHandle)MetadataTokens.EntityHandle(type.Token));
                output.Line();
            }
            if (named) output.Close();
        }
    }

    public void Type(TypeDefinitionHandle handle, int depth = 0)
    {
        if (depth > 64) { output.Line("// Nested type depth exceeds the display limit."); return; }
        var type = Reader.GetTypeDefinition(handle);
        string rawName = Reader.GetString(type.Name);
        string name = ManagedMetadata.Identifier(ManagedMetadata.TypeDisplay(rawName));
        var context = metadata.TypeContext(handle);
        var genericParameters = type.GetGenericParameters().ToArray();
        if (!type.GetDeclaringType().IsNil)
            genericParameters = genericParameters.Skip(Reader.GetTypeDefinition(type.GetDeclaringType()).GetGenericParameters().Count).ToArray();
        string genericSuffix = ManagedMetadata.FormatGeneric(metadata.GenericParameters(type.GetGenericParameters()).Skip(context.Type.Length - genericParameters.Length).ToImmutableArray());
        string baseType = type.BaseType.IsNil ? "" : metadata.TypeName(type.BaseType, context);
        string access = TypeAccess(type.Attributes);
        bool @interface = (type.Attributes & TypeAttributes.Interface) != 0;
        string kind = @interface ? "interface" : baseType switch { "System.ValueType" => "struct", "System.Enum" => "enum", _ => "class" };
        if (baseType == "System.MulticastDelegate")
        {
            var invoke = type.GetMethods().FirstOrDefault(m => Reader.StringComparer.Equals(Reader.GetMethodDefinition(m).Name, "Invoke"));
            if (!invoke.IsNil)
            {
                var signature = metadata.Method(invoke);
                output.Line($"{access} delegate {RefType(signature.Signature.ReturnType)} {name}{genericSuffix}({Parameters(invoke, signature)}){Constraints(genericParameters, context)};");
                return;
            }
        }
        var bases = type.GetInterfaceImplementations().Select(h => metadata.TypeName(Reader.GetInterfaceImplementation(h).Interface, context)).ToList();
        if (kind == "class" && baseType is not ("" or "object")) bases.Insert(0, baseType);
        if (kind == "enum")
        {
            var backing = type.GetFields().FirstOrDefault(f => Reader.StringComparer.Equals(Reader.GetFieldDefinition(f).Name, "value__"));
            if (!backing.IsNil)
            {
                string underlying = metadata.Field(backing).Type;
                if (underlying != "int") bases.Add(underlying);
            }
        }
        string ancestry = bases.Count == 0 ? "" : " : " + string.Join(", ", bases);
        string modifiers = kind == "class" ? ClassModifier(type.Attributes) : "";
        output.Line($"{access} {modifiers}{kind} {name}{genericSuffix}{ancestry}{Constraints(genericParameters, context)}");
        output.Open();
        foreach (var field in type.GetFields())
        {
            if (kind == "enum")
            {
                var definition = Reader.GetFieldDefinition(field);
                if (metadata.Constant(definition.GetDefaultValue()) is { } value)
                    output.Line($"{ManagedMetadata.Identifier(Reader.GetString(definition.Name))} = {value},");
            }
            else Field(field);
        }

        if (kind != "enum")
        {
            var accessors = new HashSet<MethodDefinitionHandle>();
            foreach (var property in type.GetProperties())
            {
                var methods = Reader.GetPropertyDefinition(property).GetAccessors();
                accessors.Add(methods.Getter);
                accessors.Add(methods.Setter);
                accessors.UnionWith(methods.Others);
                Property(property, handle);
            }
            foreach (var @event in type.GetEvents())
            {
                var methods = Reader.GetEventDefinition(@event).GetAccessors();
                accessors.Add(methods.Adder);
                accessors.Add(methods.Remover);
                accessors.Add(methods.Raiser);
                accessors.UnionWith(methods.Others);
                Event(@event, handle);
            }
            foreach (var method in type.GetMethods())
                if (!accessors.Contains(method)) Method(method);
            foreach (var nested in type.GetNestedTypes()) Type(nested, depth + 1);
        }
        output.Close();
    }

    public void Method(MethodDefinitionHandle handle)
    {
        var definition = Reader.GetMethodDefinition(handle);
        var method = metadata.Method(handle);
        string modifiers = MethodModifiers(handle);
        string name = method.Name;
        string signature;
        if (name is ".ctor" or ".cctor")
        {
            name = ManagedMetadata.Identifier(ManagedMetadata.TypeDisplay(Reader.GetString(Reader.GetTypeDefinition(definition.GetDeclaringType()).Name)));
            signature = $"{(method.Name == ".cctor" ? "static " : modifiers)}{name}({Parameters(handle, method)})";
        }
        else
        {
            name = ManagedMetadata.Identifier(name);
            string generic = ManagedMetadata.FormatGeneric(method.GenericParameters);
            signature = $"{modifiers}{RefType(method.Signature.ReturnType)} {name}{generic}({Parameters(handle, method)})"
                + Constraints(definition.GetGenericParameters(), method.Context);
        }
        WriteMethod(handle, method, signature);
    }

    private void WriteMethod(MethodDefinitionHandle handle, ManagedMethod method, string declaration)
    {
        CilBody? body;
        try { body = ManagedIl.Read(pe, metadata, handle, method.Context); }
        catch (Exception ex) when (ManagedIl.IsBadMetadata(ex))
        {
            output.Line(declaration);
            output.Open();
            output.Line("// Could not decode the CIL body. " + ex.Message);
            output.Line("throw new System.BadImageFormatException();");
            output.Close();
            return;
        }

        if (body is null)
        {
            var def = Reader.GetMethodDefinition(handle);
            var owner = Reader.GetTypeDefinition(def.GetDeclaringType());
            bool declarationOnly = (def.Attributes & MethodAttributes.Abstract) != 0 || (owner.Attributes & TypeAttributes.Interface) != 0;
            if (!declarationOnly && !declaration.StartsWith("set", StringComparison.Ordinal) && !declaration.StartsWith("get", StringComparison.Ordinal))
                output.Line("// The method has no managed body.");
            output.Line(declaration + ";");
            return;
        }

        RecoveredBody? recovered = null;
        string reason = "";
        try { recovered = new ManagedCSharpBody(metadata, method, body).Recover(); }
        catch (NotSupportedException ex) { reason = ex.Message; }
        catch (Exception ex) when (ManagedIl.IsBadMetadata(ex)) { reason = ex.Message; }

        int token = MetadataTokens.GetToken(handle);
        output.Line(declaration + (recovered?.Initializer is { } initializer ? " : " + initializer : ""));
        output.Open();
        if (recovered is not null)
        {
            foreach (var statement in recovered.Statements) output.Line(statement.Text, token, statement.Start, statement.End);
        }
        else
        {
            output.Line("// C# recovery is unavailable for this method: " + SingleLine(reason));
            output.Line("// Original IL:");
            foreach (var instruction in body.Instructions)
                output.Line("// " + ManagedIl.InstructionText(instruction, il, default), token, instruction.Offset, instruction.End);
            foreach (var region in body.Regions) output.Line("// " + ManagedIl.ExceptionText(region, il, default));
            output.Line("throw new System.NotSupportedException(\"See the original IL above.\");");
        }
        output.Close();
    }

    public void Field(FieldDefinitionHandle handle)
    {
        var def = Reader.GetFieldDefinition(handle);
        var (_, name, type) = metadata.Field(handle);
        string modifiers = CSharpAccess((int)(def.Attributes & FieldAttributes.FieldAccessMask));
        if ((def.Attributes & FieldAttributes.Literal) != 0) modifiers += "const ";
        else
        {
            if ((def.Attributes & FieldAttributes.Static) != 0) modifiers += "static ";
            if ((def.Attributes & FieldAttributes.InitOnly) != 0) modifiers += "readonly ";
        }
        string? value = metadata.Constant(def.GetDefaultValue());
        output.Line($"{modifiers}{RefType(type)} {ManagedMetadata.Identifier(name)}{(value is null ? "" : " = " + value)};");
    }

    public void Property(PropertyDefinitionHandle handle, TypeDefinitionHandle owner)
    {
        var property = Reader.GetPropertyDefinition(handle);
        var sig = property.DecodeSignature(metadata, owner.IsNil ? default : metadata.TypeContext(owner));
        var accessors = property.GetAccessors();
        var first = PreferredAccessor(accessors.Getter, accessors.Setter);
        string declaration = $"{(first.IsNil ? "" : MethodModifiers(first))}{RefType(sig.ReturnType)} ";
        string[] names = first.IsNil ? [] : metadata.Method(first).ParameterNames;
        if (sig.ParameterTypes.IsEmpty) declaration += ManagedMetadata.Identifier(Reader.GetString(property.Name));
        else
        {
            string parameters = string.Join(", ", sig.ParameterTypes.Select((type, index) =>
                $"{RefType(type)} {(index < names.Length ? names[index] : $"arg{index}")}"));
            declaration += $"this[{parameters}]";
        }
        output.Line(declaration);
        output.Open();
        WriteAccessor(accessors.Getter, first, "get", names, lastIsValue: false);
        WriteAccessor(accessors.Setter, first, "set", names, lastIsValue: true);
        output.Close();
    }

    public void Event(EventDefinitionHandle handle, TypeDefinitionHandle owner)
    {
        var @event = Reader.GetEventDefinition(handle);
        var accessors = @event.GetAccessors();
        var primary = PreferredAccessor(accessors.Adder, accessors.Remover);
        string modifiers = primary.IsNil ? "" : MethodModifiers(primary);
        string type = metadata.TypeName(@event.Type, owner.IsNil ? default : metadata.TypeContext(owner));
        string declaration = $"{modifiers}event {type} {ManagedMetadata.Identifier(Reader.GetString(@event.Name))}";
        if (primary.IsNil || Reader.GetMethodDefinition(primary).RelativeVirtualAddress == 0)
        {
            output.Line(declaration + ";");
            return;
        }
        output.Line(declaration);
        output.Open();
        WriteAccessor(accessors.Adder, primary, "add", [], lastIsValue: true);
        WriteAccessor(accessors.Remover, primary, "remove", [], lastIsValue: true);
        output.Close();
    }

    private void WriteAccessor(MethodDefinitionHandle handle, MethodDefinitionHandle primary, string name, string[] parameterNames, bool lastIsValue)
    {
        if (handle.IsNil) return;
        var method = metadata.Method(handle);
        for (int i = 0; i < Math.Min(parameterNames.Length, method.ParameterNames.Length); i++) method.ParameterNames[i] = parameterNames[i];
        if (lastIsValue && method.ParameterNames.Length > 0) method.ParameterNames[^1] = "value";
        string modifier = Accessibility(handle) != Accessibility(primary) ? CSharpAccess(Accessibility(handle)) : "";
        WriteMethod(handle, method, modifier + name);
    }

    private MethodDefinitionHandle PreferredAccessor(MethodDefinitionHandle first, MethodDefinitionHandle second) =>
        first.IsNil || (!second.IsNil && Accessibility(second) > Accessibility(first)) ? second : first;

    private int Accessibility(MethodDefinitionHandle handle) => handle.IsNil ? 0
        : (int)(Reader.GetMethodDefinition(handle).Attributes & MethodAttributes.MemberAccessMask);

    private string MethodModifiers(MethodDefinitionHandle handle)
    {
        var def = Reader.GetMethodDefinition(handle);
        bool isInterface = (Reader.GetTypeDefinition(def.GetDeclaringType()).Attributes & TypeAttributes.Interface) != 0;
        var attrs = def.Attributes;
        string access = !isInterface || (attrs & MethodAttributes.MemberAccessMask) != MethodAttributes.Public
            ? CSharpAccess(Accessibility(handle)) : "";
        if ((attrs & MethodAttributes.Static) != 0) access += "static ";
        if ((attrs & MethodAttributes.PinvokeImpl) != 0) access += "extern ";
        if ((attrs & MethodAttributes.Abstract) != 0 && (!isInterface || (attrs & MethodAttributes.Static) != 0)) access += "abstract ";
        else if (!isInterface && (attrs & MethodAttributes.Virtual) != 0 && (attrs & MethodAttributes.Static) == 0)
        {
            if ((attrs & MethodAttributes.NewSlot) == 0) access += (attrs & MethodAttributes.Final) != 0 ? "sealed override " : "override ";
            else if ((attrs & MethodAttributes.Final) == 0) access += "virtual ";
        }
        return access;
    }

    private string Parameters(MethodDefinitionHandle handle, ManagedMethod method)
    {
        var def = Reader.GetMethodDefinition(handle);
        var parameters = def.GetParameters().Select(h => Reader.GetParameter(h)).ToDictionary(p => (int)p.SequenceNumber);
        return string.Join(", ", method.Signature.ParameterTypes.Select((type, index) =>
        {
            bool hasParameter = parameters.TryGetValue(index + 1, out var parameter);
            var attrs = hasParameter ? parameter.Attributes : 0;
            string modifier = (attrs & ParameterAttributes.Out) != 0 ? "out " : (attrs & ParameterAttributes.In) != 0 ? "in " : "ref ";
            string? value = hasParameter ? metadata.Constant(parameter.GetDefaultValue()) : null;
            return $"{(type.EndsWith('&') ? modifier + type[..^1] : type)} {method.ParameterNames[index]}{(value is null ? "" : " = " + value)}";
        }));
    }

    private string Constraints(IEnumerable<GenericParameterHandle> parameters, GenericNames context)
    {
        var result = new List<string>();
        foreach (var handle in parameters)
        {
            var parameter = Reader.GetGenericParameter(handle);
            var flags = parameter.Attributes;
            bool valueType = (flags & GenericParameterAttributes.NotNullableValueTypeConstraint) != 0;
            var constraints = new List<string>();
            if (valueType) constraints.Add("struct");
            else if ((flags & GenericParameterAttributes.ReferenceTypeConstraint) != 0) constraints.Add("class");
            foreach (var constraint in parameter.GetConstraints())
            {
                string type = metadata.TypeName(Reader.GetGenericParameterConstraint(constraint).Type, context);
                if (!valueType || type != "System.ValueType") constraints.Add(type);
            }
            if (!valueType && (flags & GenericParameterAttributes.DefaultConstructorConstraint) != 0) constraints.Add("new()");
            if (constraints.Count > 0) result.Add($" where {ManagedMetadata.Identifier(Reader.GetString(parameter.Name))} : {string.Join(", ", constraints)}");
        }
        return string.Concat(result);
    }

    private static string TypeAccess(TypeAttributes attributes) => (attributes & TypeAttributes.VisibilityMask) switch
    {
        TypeAttributes.Public or TypeAttributes.NestedPublic => "public", TypeAttributes.NestedPrivate => "private",
        TypeAttributes.NestedFamily => "protected", TypeAttributes.NestedFamANDAssem => "private protected",
        TypeAttributes.NestedFamORAssem => "protected internal", _ => "internal",
    };

    private static string CSharpAccess(int access) => access switch
    {
        1 => "private ", 2 => "private protected ", 3 => "internal ", 4 => "protected ", 5 => "protected internal ", 6 => "public ", _ => "",
    };

    private static string ClassModifier(TypeAttributes attributes) => (attributes & (TypeAttributes.Abstract | TypeAttributes.Sealed)) switch
    {
        TypeAttributes.Abstract | TypeAttributes.Sealed => "static ", TypeAttributes.Abstract => "abstract ", TypeAttributes.Sealed => "sealed ", _ => "",
    };

    private static string RefType(string type) => type.EndsWith('&') ? "ref " + type[..^1] : type;
    private static string SingleLine(string text) => text.Replace('\r', ' ').Replace('\n', ' ');
}
