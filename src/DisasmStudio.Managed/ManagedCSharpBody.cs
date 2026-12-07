using System.Reflection.Emit;
using System.Reflection.Metadata;

namespace DisasmStudio.Managed;

internal readonly record struct CSharpStatement(string Text, int Start = 0, int End = 0);

internal sealed record RecoveredBody(string? Initializer, IReadOnlyList<CSharpStatement> Statements);

/// <summary>Recovers expressions from the CIL evaluation stack and emits explicit C# control flow.</summary>
internal sealed class ManagedCSharpBody(ManagedMetadata metadata, ManagedMethod method, CilBody body)
{
    private record struct Value(string Code, string Type, bool Saved = false, int? Constant = null);

    private static readonly Dictionary<string, string> BinaryOperators = new(StringComparer.Ordinal)
    {
        ["add"] = "+", ["sub"] = "-", ["mul"] = "*", ["div"] = "/", ["rem"] = "%",
        ["div.un"] = "/", ["rem.un"] = "%", ["and"] = "&", ["or"] = "|", ["xor"] = "^",
        ["shl"] = "<<", ["shr"] = ">>", ["shr.un"] = ">>",
        ["add.ovf"] = "+", ["add.ovf.un"] = "+", ["sub.ovf"] = "-", ["sub.ovf.un"] = "-",
        ["mul.ovf"] = "*", ["mul.ovf.un"] = "*",
    };

    private static readonly Dictionary<string, string> OperatorMethods = new(StringComparer.Ordinal)
    {
        ["op_Equality"] = "==", ["op_Inequality"] = "!=", ["op_LessThan"] = "<", ["op_GreaterThan"] = ">",
        ["op_LessThanOrEqual"] = "<=", ["op_GreaterThanOrEqual"] = ">=", ["op_Addition"] = "+",
        ["op_Subtraction"] = "-", ["op_Multiply"] = "*", ["op_Division"] = "/", ["op_Modulus"] = "%",
        ["op_BitwiseAnd"] = "&", ["op_BitwiseOr"] = "|", ["op_ExclusiveOr"] = "^", ["op_LeftShift"] = "<<",
        ["op_RightShift"] = ">>", ["op_UnsignedRightShift"] = ">>>", ["op_UnaryPlus"] = "+", ["op_UnaryNegation"] = "-",
        ["op_LogicalNot"] = "!", ["op_OnesComplement"] = "~",
    };

    private readonly Dictionary<int, Block> _blocks = [];
    private readonly List<Value> _stack = [];
    private readonly Queue<Block> _pending = new();
    private readonly List<ExceptionScope> _scopes = [];
    private Block _block = null!;
    private CilInstruction _instruction;
    private int _cursor;
    private int _temporary;
    private string? _initializer;

    private sealed record ExceptionScope(int Start, int End, string Header, string? CatchType = null, string? CatchName = null);

    private sealed class Block(int offset, int first, int end, ExceptionScope? scope)
    {
        public int Offset { get; } = offset;
        public int First { get; } = first;
        public int End { get; } = end;
        public ExceptionScope? Scope { get; } = scope;
        public string[]? Incoming { get; set; }
        public List<CSharpStatement> Statements { get; } = [];
    }

    public RecoveredBody Recover()
    {
        if (body.Instructions.Count == 0) throw Unsupported("empty method body");
        if (!body.InitLocals && !body.Locals.IsEmpty) throw Unsupported("uninitialized locals");
        if (body.Locals.Any(type => type.EndsWith('&') || type.Contains('*'))) throw Unsupported("managed-pointer or unsafe locals");

        ReadExceptionScopes();
        BuildBlocks();
        Connect(0, []);
        foreach (var scope in _scopes.Skip(1)) Connect(scope.Start, scope.CatchType is { } type ? [type] : []);
        while (_pending.TryDequeue(out var block)) Translate(block);

        var statements = new List<CSharpStatement>();
        for (int i = 0; i < body.Locals.Length; i++) statements.Add(new($"{body.Locals[i]} {LocalName(i)} = default!;"));
        foreach (var block in _blocks.Values.Where(block => block.Incoming is not null).OrderBy(block => block.Offset))
            for (int i = 0; i < block.Incoming!.Length; i++)
                if (CatchEntry(block) is null) statements.Add(new($"{block.Incoming[i]} {SlotName(block.Offset, i)} = default!;"));
        ExceptionScope? current = null;
        foreach (var block in _blocks.Values.Where(block => block.Incoming is not null).OrderBy(block => block.Offset))
        {
            if (block.Scope != current)
            {
                if (current is not null) statements.Add(new("}"));
                current = block.Scope;
                if (current is not null)
                {
                    statements.Add(new(current.Header));
                    statements.Add(new("{"));
                }
            }
            string prefix = current is null ? "" : "    ";
            if (_blocks.Count > 1) statements.Add(new(prefix + ManagedIl.Label(block.Offset) + ":"));
            statements.AddRange(block.Statements.Select(statement => statement with { Text = prefix + statement.Text }));
        }
        if (current is not null) statements.Add(new("}"));
        return new(_initializer, statements);
    }

    private void ReadExceptionScopes()
    {
        if (body.Regions.IsEmpty) return;
        var regions = body.Regions.OrderBy(region => region.HandlerOffset).ToArray();
        var first = regions[0];
        int end = checked(first.TryOffset + first.TryLength);
        _scopes.Add(new(first.TryOffset, end, "try"));
        for (int i = 0; i < regions.Length; i++)
        {
            var region = regions[i];
            if (region.TryOffset != first.TryOffset || region.TryLength != first.TryLength || region.HandlerOffset != end)
                throw Unsupported("nested or noncontiguous exception regions");
            end = checked(end + region.HandlerLength);
            if (region.Kind == ExceptionRegionKind.Catch)
            {
                string type = metadata.TypeName(region.CatchType, method.Context);
                string name = $"__exception{i}";
                _scopes.Add(new(region.HandlerOffset, end, $"catch ({type} {name})", type, name));
            }
            else if (region.Kind == ExceptionRegionKind.Finally && i == regions.Length - 1)
                _scopes.Add(new(region.HandlerOffset, end, "finally"));
            else throw Unsupported("exception filter or fault handler");
        }
    }

    private void BuildBlocks()
    {
        var instructions = body.Instructions;
        var starts = new HashSet<int> { 0 };
        var valid = instructions.Select(i => i.Offset).ToHashSet();
        foreach (var scope in _scopes)
        {
            if (!valid.Contains(scope.Start) || scope.End <= scope.Start
                || (!valid.Contains(scope.End) && scope.End != instructions[^1].End))
                throw new BadImageFormatException("An exception region does not align with the IL instructions.");
            starts.Add(scope.Start);
            if (valid.Contains(scope.End)) starts.Add(scope.End);
        }
        for (int n = 0; n < instructions.Count; n++)
        {
            var instruction = instructions[n];
            var targets = instruction.OperandType switch
            {
                OperandType.ShortInlineBrTarget or OperandType.InlineBrTarget => [instruction.Integer],
                OperandType.InlineSwitch => (int[])instruction.Operand!,
                _ => null,
            };
            if (targets is not null)
            {
                foreach (int target in targets)
                {
                    if (!valid.Contains(target)) throw new BadImageFormatException("IL branch does not target an instruction.");
                    starts.Add(target);
                }
            }
            if (n + 1 < instructions.Count && (targets is not null || instruction.Name is "ret" or "throw" or "rethrow" or "jmp" or "endfinally"))
                starts.Add(instruction.End);
        }
        int first = 0;
        for (int i = 1; i <= instructions.Count; i++)
        {
            if (i < instructions.Count && !starts.Contains(instructions[i].Offset)) continue;
            int offset = instructions[first].Offset;
            _blocks.Add(offset, new Block(offset, first, i, _scopes.FirstOrDefault(scope => offset >= scope.Start && offset < scope.End)));
            first = i;
        }
    }

    private void Translate(Block block)
    {
        _block = block;
        _cursor = block.Offset;
        _stack.Clear();
        for (int i = 0; i < block.Incoming!.Length; i++) Push(new(CatchEntry(block) ?? SlotName(block.Offset, i), block.Incoming[i]));
        for (int i = block.First; i < block.End; i++)
        {
            _instruction = body.Instructions[i];
            if (TranslateInstruction()) return;
        }
        if (block.End == body.Instructions.Count) throw new BadImageFormatException("The last IL instruction falls through.");
        FlushStack();
        WriteTransfer(_instruction.End, "", jump: false);
    }

    private bool TranslateInstruction()
    {
        string op = _instruction.Name;
        if (TryVariable(op) || TryConstant(op) || TryArithmetic(op) || TryMember(op) || TryArray(op)) return false;
        switch (op)
        {
            case "nop": return false;
            case "dup":
                var duplicate = Pop();
                FlushStack();
                duplicate = Save(duplicate);
                Push(duplicate);
                Push(duplicate);
                return false;
            case "pop":
                var unused = Pop();
                if (!unused.Saved) Emit("_ = " + unused.Code + ";");
                return false;
            case "ldstr": Push(new(ManagedMetadata.Quoted(ManagedIl.UserString(metadata.Reader, _instruction.Integer)), "string", Saved: true)); return false;
            case "ldnull": Push(new("null", "null", Saved: true)); return false;
            case "ldtoken" when _instruction.Entity.Kind is HandleKind.TypeDefinition or HandleKind.TypeReference or HandleKind.TypeSpecification:
                Push(new($"typeof({metadata.TypeName(_instruction.Entity, method.Context)}).TypeHandle", "System.RuntimeTypeHandle"));
                return false;
            case "ret":
                string returned = method.Signature.ReturnType;
                string line = returned == "void" ? "return;" : "return " + (returned.EndsWith('&') ? "ref " : "") + Convert(Pop(), returned) + ";";
                RequireEmptyStack();
                Emit(line);
                return true;
            case "throw":
                string thrown = Convert(Pop(), "System.Exception");
                RequireEmptyStack();
                Emit($"throw {thrown};");
                return true;
            case "rethrow":
                if (_block.Scope?.CatchType is null) throw Unsupported("rethrow outside a catch handler");
                RequireEmptyStack();
                Emit("throw;");
                return true;
            case "endfinally":
                if (_block.Scope?.Header != "finally") throw Unsupported("endfinally outside a finally handler");
                RequireEmptyStack();
                Emit("; // End of finally.");
                return true;
            case "leave": case "leave.s":
                RequireEmptyStack();
                WriteTransfer(_instruction.Integer, "", jump: true);
                return true;
            case "br": case "br.s":
                FlushStack();
                WriteTransfer(_instruction.Integer, "", jump: true);
                return true;
            case "switch":
                WriteSwitch();
                return true;
            case "castclass": case "unbox.any": case "isinst": case "box":
                string type = metadata.TypeName(_instruction.Entity, method.Context);
                var value = Pop();
                if (op == "isinst" && IsNumeric(type)) throw Unsupported("isinst of a value type");
                if (op == "box") Push(new($"(object)({Convert(value, type)})", "object"));
                else if (op == "isinst") Push(new($"({value.Code} as {type})", type));
                else Push(new($"(({type})({value.Code}))", type));
                return false;
            case "initobj":
                var address = Pop();
                if (!address.Type.EndsWith('&')) throw Unsupported("initobj without a managed address");
                Emit($"{address.Code} = default({metadata.TypeName(_instruction.Entity, method.Context)});");
                return false;
            case "ldobj": case "ldind.i": case "ldind.i1": case "ldind.u1": case "ldind.i2": case "ldind.u2":
            case "ldind.i4": case "ldind.u4": case "ldind.i8": case "ldind.r4": case "ldind.r8": case "ldind.ref":
                var input = Pop();
                if (!input.Type.EndsWith('&') || !IndirectMatches(op, input.Type[..^1])) throw Unsupported(op + " with a different storage type");
                Push(new(input.Code, input.Type[..^1]));
                return false;
            case "stobj": case "stind.i": case "stind.i1": case "stind.i2": case "stind.i4": case "stind.i8":
            case "stind.r4": case "stind.r8": case "stind.ref":
                var stored = Pop();
                var destination = Pop();
                if (!destination.Type.EndsWith('&') || !IndirectMatches(op, destination.Type[..^1])) throw Unsupported(op + " with a different storage type");
                Emit($"{destination.Code} = {Convert(stored, destination.Type[..^1])};");
                return false;
            default:
                if (_instruction.OperandType is OperandType.InlineBrTarget or OperandType.ShortInlineBrTarget && op is not ("leave" or "leave.s"))
                {
                    WriteBranch(op);
                    return true;
                }
                throw Unsupported(op);
        }
    }

    private bool TryVariable(string op)
    {
        int dot = op.IndexOf('.');
        string kind = dot < 0 ? op : op[..dot];
        if (kind is not ("ldarg" or "ldarga" or "starg" or "ldloc" or "ldloca" or "stloc")) return false;
        int index = dot >= 0 && op[dot + 1] is >= '0' and <= '3' ? op[dot + 1] - '0' : _instruction.Integer;
        (string Type, string Name) slot;
        if (kind is "ldloc" or "ldloca" or "stloc")
            slot = (body.Locals[index], LocalName(index));
        else if (index == 0 && method.Signature.Header.IsInstance)
            slot = (method.Owner, "this");
        else
        {
            int arg = index - (method.Signature.Header.IsInstance ? 1 : 0);
            slot = (method.Signature.ParameterTypes[arg], method.ParameterNames[arg]);
        }
        if (kind is "stloc" or "starg")
        {
            if (slot.Name == "this" || slot.Type.EndsWith('&')) throw Unsupported(op);
            Emit($"{slot.Name} = {Convert(Pop(), slot.Type)};");
        }
        else
        {
            if (kind is "ldloca" or "ldarga") slot.Type += "&";
            Push(new(slot.Name, slot.Type, Saved: slot.Name == "this" || slot.Type.EndsWith('&')));
        }
        return true;
    }

    private bool TryConstant(string op)
    {
        if (op.StartsWith("ldc.i4", StringComparison.Ordinal))
        {
            int value = op switch { "ldc.i4.m1" => -1, "ldc.i4" or "ldc.i4.s" => _instruction.Integer, _ => op[^1] - '0' };
            Push(new(ManagedMetadata.Number(value), "int", Saved: true, value));
        }
        else if (op == "ldc.i8") Push(new(ManagedMetadata.Number((long)_instruction.Operand!) + "L", "long", Saved: true));
        else if (op == "ldc.r4") Push(new(ManagedMetadata.Float((float)_instruction.Operand!, il: false), "float", Saved: true));
        else if (op == "ldc.r8") Push(new(ManagedMetadata.Float((double)_instruction.Operand!, il: false), "double", Saved: true));
        else return false;
        return true;
    }

    private bool TryArithmetic(string op)
    {
        if (op is "ceq" or "cgt" or "cgt.un" or "clt" or "clt.un")
        {
            var right = Pop();
            var left = Pop();
            string compare = op switch { "ceq" => "==", "cgt" or "cgt.un" => ">", _ => "<" };
            string expression = left.Type != "null" && right.Type == "null" && op == "cgt.un"
                ? $"({left.Code} is not null)" : Compare(left, right, compare, op.EndsWith(".un", StringComparison.Ordinal));
            Push(new(expression, "bool"));
        }
        else if (op is "neg" or "not")
        {
            var value = Numeric(Pop());
            if (!IsNumeric(value.Type)) throw Unsupported(op);
            if (op == "neg" && value.Type is "uint" or "ulong" or "nuint") value = Signed(value);
            Push(new($"({(op == "neg" ? "-" : "~")}{value.Code})", value.Type));
        }
        else if (BinaryOperators.TryGetValue(op, out var symbol))
        {
            var right = Numeric(Pop());
            var left = Numeric(Pop());
            if (!IsNumeric(left.Type) || !IsNumeric(right.Type)) throw Unsupported(op);
            string resultType = op is "shl" or "shr" or "shr.un" ? left.Type : CommonNumeric(left.Type, right.Type);
            if (op.EndsWith(".un", StringComparison.Ordinal)) resultType = Unsigned(resultType);
            else if (op is "div" or "rem" or "shr" || op.EndsWith(".ovf", StringComparison.Ordinal)) resultType = SignedType(resultType);
            string rightType = op is "shl" or "shr" or "shr.un" ? "int" : resultType;
            string expression = $"({Convert(left, resultType)} {symbol} {Convert(right, rightType)})";
            if (op.Contains(".ovf", StringComparison.Ordinal)) expression = $"checked({expression})";
            Push(new(expression, resultType));
        }
        else if (op.StartsWith("conv.", StringComparison.Ordinal))
        {
            var value = Numeric(Pop());
            bool sourceUnsigned = op.EndsWith(".un", StringComparison.Ordinal);
            if (sourceUnsigned) value = value with { Code = Convert(value, Unsigned(value.Type)), Type = Unsigned(value.Type) };
            string name = op[5..].Replace("ovf.", "", StringComparison.Ordinal);
            string type = name switch
            {
                "i1" or "i1.un" => "sbyte", "u1" or "u1.un" => "byte", "i2" or "i2.un" => "short", "u2" or "u2.un" => "ushort",
                "i4" or "i4.un" => "int", "u4" or "u4.un" => "uint", "i8" or "i8.un" => "long", "u8" or "u8.un" => "ulong",
                "i" or "i.un" => "nint", "u" or "u.un" => "nuint", "r4" => "float", "r8" or "r.un" => "double",
                _ => throw Unsupported(op),
            };
            string cast = $"({type})({value.Code})";
            Push(new(op.Contains(".ovf", StringComparison.Ordinal) ? $"checked({cast})" : $"unchecked({cast})", type));
        }
        else return false;
        return true;
    }

    private bool TryMember(string op)
    {
        if (op is "call" or "callvirt" or "newobj")
        {
            var target = metadata.Method(_instruction.Entity, method.Context);
            var signature = target.Signature;
            if (signature.Header.CallingConvention == SignatureCallingConvention.VarArgs) throw Unsupported("varargs call");
            var args = new string[signature.ParameterTypes.Length];
            for (int p = args.Length - 1; p >= 0; p--)
            {
                var argument = Pop();
                string expected = signature.ParameterTypes[p];
                args[p] = (expected.EndsWith('&') ? "ref " : "") + Convert(argument, expected);
            }
            string arguments = string.Join(", ", args);
            if (op == "newobj") { Push(new($"new {target.Owner}({arguments})", target.Owner)); return true; }

            if (!signature.Header.IsInstance && target.Name.StartsWith("op_", StringComparison.Ordinal))
            {
                string expression = target.Name switch
                {
                    "op_Implicit" or "op_Explicit" when args.Length == 1 => $"(({signature.ReturnType})({args[0]}))",
                    _ when OperatorMethods.TryGetValue(target.Name, out string? symbol) && args.Length == 2 => $"({args[0]} {symbol} {args[1]})",
                    _ when OperatorMethods.TryGetValue(target.Name, out string? symbol) && args.Length == 1 => $"({symbol}{args[0]})",
                    _ => throw Unsupported(target.Name),
                };
                Push(new(expression, signature.ReturnType));
                return true;
            }

            var receiver = signature.Header.IsInstance ? Pop() : new Value(target.Owner, "", Saved: true);
            string owner = receiver.Code;
            if (signature.Header.IsInstance && owner != "this") owner = $"({owner})";
            if (target.Name == ".ctor")
            {
                if (receiver.Type == target.Owner + "&")
                {
                    Emit($"{receiver.Code} = new {target.Owner}({arguments});");
                    return true;
                }
                if (method.Name != ".ctor" || owner != "this" || _block.Offset != 0 || _initializer is not null || _stack.Count != 0
                    || _block.Statements.Count != 0) throw Unsupported("direct constructor call");
                _initializer = $"{(target.Owner == method.Owner ? "this" : "base")}({arguments})";
                Emit("// Constructor initializer.");
                return true;
            }
            if (owner == "this" && op == "call" && target.Owner != method.Owner) owner = "base";
            string member = ManagedMetadata.Identifier(target.Name);
            if (target.Name.StartsWith("get_", StringComparison.Ordinal) && args.Length == 0)
                Push(new($"{owner}.{ManagedMetadata.Identifier(target.Name[4..])}", signature.ReturnType));
            else if (target.Name.StartsWith("set_", StringComparison.Ordinal) && args.Length == 1)
                Emit($"{owner}.{ManagedMetadata.Identifier(target.Name[4..])} = {args[0]};");
            else
            {
                string expression = $"{owner}.{member}{ManagedMetadata.FormatGeneric(target.GenericParameters)}({arguments})";
                if (signature.ReturnType == "void") Emit(expression + ";");
                else Push(new(expression, signature.ReturnType));
            }
            return true;
        }
        if (op is "ldfld" or "ldflda" or "ldsfld" or "ldsflda" or "stfld" or "stsfld")
        {
            var field = metadata.Field(_instruction.Entity, method.Context);
            bool store = op.StartsWith("st", StringComparison.Ordinal);
            var value = store ? Pop() : default;
            bool instance = op is "ldfld" or "ldflda" or "stfld";
            string owner = instance ? Pop().Code : field.Owner;
            if (instance && owner != "this") owner = $"({owner})";
            string lhs = $"{owner}.{ManagedMetadata.Identifier(field.Name)}";
            if (store) Emit($"{lhs} = {Convert(value, field.Type)};");
            else Push(new(lhs, op.EndsWith('a') ? field.Type + "&" : field.Type));
            return true;
        }
        return false;
    }

    private bool TryArray(string op)
    {
        if (op == "newarr")
        {
            var length = Pop();
            string type = metadata.TypeName(_instruction.Entity, method.Context);
            int rank = type.IndexOf('[');
            string item = rank < 0 ? type : type[..rank];
            string suffix = rank < 0 ? "" : type[rank..];
            Push(new($"new {item}[{Convert(length, "int")}]{suffix}", type + "[]"));
            return true;
        }
        if (op == "ldlen")
        {
            Push(new($"((nuint)({Pop().Code}).LongLength)", "nuint"));
            return true;
        }
        if (!op.StartsWith("ldelem", StringComparison.Ordinal) && !op.StartsWith("stelem", StringComparison.Ordinal)) return false;
        bool store = op.StartsWith("stelem", StringComparison.Ordinal);
        var value = store ? Pop() : default;
        var index = Pop();
        var array = Pop();
        if (!array.Type.EndsWith("[]", StringComparison.Ordinal)) throw Unsupported("unknown array type");
        string element = array.Type[..^2];
        string expression = $"({array.Code})[{Convert(index, "int")}]";
        if (store) Emit($"{expression} = {Convert(value, element)};");
        else Push(new(expression, op == "ldelema" ? element + "&" : element));
        return true;
    }

    private void WriteBranch(string op)
    {
        string branch = op.EndsWith(".s", StringComparison.Ordinal) ? op[..^2] : op;
        string condition;
        if (branch is "brtrue" or "brfalse")
        {
            condition = Condition(Pop());
            if (branch == "brfalse") condition = $"!({condition})";
        }
        else
        {
            var right = Pop();
            var left = Pop();
            string symbol = branch switch
            {
                "beq" => "==", "bne.un" => "!=", "bge" or "bge.un" => ">=", "bgt" or "bgt.un" => ">",
                "ble" or "ble.un" => "<=", "blt" or "blt.un" => "<", _ => throw Unsupported(op),
            };
            condition = Compare(left, right, symbol, branch.EndsWith(".un", StringComparison.Ordinal));
        }
        Emit($"if ({condition})");
        Add("{");
        WriteTransfer(_instruction.Integer, "    ", jump: true);
        Add("}");
        WriteTransfer(_instruction.End, "", jump: false);
    }

    private void WriteSwitch()
    {
        var index = Pop();
        Emit($"switch ({Convert(index, "int")})");
        Add("{");
        int[] targets = (int[])_instruction.Operand!;
        for (int i = 0; i < targets.Length; i++)
        {
            Add($"    case {i}:");
            WriteTransfer(targets[i], "        ", jump: true);
        }
        Add("}");
        WriteTransfer(_instruction.End, "", jump: false);
    }

    private void WriteTransfer(int target, string indent, bool jump)
    {
        if (_blocks.TryGetValue(target, out var destination) && (CatchEntry(destination) is not null
            || (destination.Scope != _block.Scope && destination.Scope is not null
                && (jump || destination.Scope.Header != "try" || destination.Scope.Start != target || _stack.Count != 0))))
            throw Unsupported("control flow into a protected region");
        var types = _stack.Select(value => StackSlotType(value.Type)).ToArray();
        if (types.Any(type => type.EndsWith('&'))) throw Unsupported("managed address across a branch");
        Connect(target, types);
        // Capture all incoming values before assigning any of the target's slots, including on a back edge.
        for (int i = 0; i < _stack.Count; i++) Add($"{indent}{SlotName(target, i)} = {Convert(_stack[i], types[i])};");
        if (!jump) return;
        string line = $"{indent}goto {ManagedIl.Label(target)};";
        if (indent.Length == 0) Emit(line);
        else Add(line);
    }

    private void Connect(int target, string[] types)
    {
        if (!_blocks.TryGetValue(target, out var block)) throw new BadImageFormatException("IL falls through the end of the method.");
        if (block.Incoming is null)
        {
            block.Incoming = types;
            _pending.Enqueue(block);
        }
        else if (!block.Incoming.SequenceEqual(types)) throw Unsupported("merging different evaluation stack types");
    }

    private void Push(Value value)
    {
        if (_stack.Count >= body.MaxStack) throw new BadImageFormatException("IL exceeds the declared maximum stack size.");
        _stack.Add(value);
    }

    private Value Pop()
    {
        if (_stack.Count == 0) throw new BadImageFormatException("IL evaluation stack underflow.");
        var value = _stack[^1];
        _stack.RemoveAt(_stack.Count - 1);
        return value;
    }

    private void RequireEmptyStack()
    {
        if (_stack.Count != 0) throw new BadImageFormatException("IL ends with values still on the evaluation stack.");
    }

    private void Emit(string text)
    {
        FlushStack();
        _block.Statements.Add(new(text, _cursor, _instruction.End));
        _cursor = _instruction.End;
    }

    private void Add(string text) => _block.Statements.Add(new(text));

    private void FlushStack()
    {
        for (int i = 0; i < _stack.Count; i++) _stack[i] = Save(_stack[i]);
    }

    private Value Save(Value value)
    {
        if (value.Saved) return value;
        string name = "__temp" + _temporary++;
        if (value.Type.EndsWith('&')) Add($"ref var {name} = ref {value.Code};");
        else Add($"var {name} = {value.Code};");
        return value with { Code = name, Saved = true };
    }

    private static string Compare(Value left, Value right, string op, bool unsigned)
    {
        if (left.Type == "bool" && right.Constant is 0 or 1 && op is "==" or "!=")
            return (right.Constant == 1) == (op == "==") ? left.Code : $"!({left.Code})";
        left = Numeric(left);
        right = Numeric(right);
        if (left.Type == "null" || right.Type == "null" || !IsNumeric(left.Type) || !IsNumeric(right.Type))
        {
            if (IsNumeric(left.Type) || IsNumeric(right.Type)) throw Unsupported("comparison with an unknown stack type");
            if (op is not ("==" or "!=")) throw Unsupported("ordered comparison of references");
            return $"{(op == "!=" ? "!" : "")}object.ReferenceEquals({left.Code}, {right.Code})";
        }
        string type = CommonNumeric(left.Type, right.Type);
        if (unsigned && type is "float" or "double" && op is ">" or ">=" or "<" or "<=")
        {
            string opposite = op switch { ">" => "<=", ">=" => "<", "<" => ">=", _ => ">" };
            return $"!({left.Code} {opposite} {right.Code})";
        }
        type = unsigned ? Unsigned(type) : SignedType(type);
        return $"({Convert(left, type)} {op} {Convert(right, type)})";
    }

    private static string Condition(Value value) => value.Type switch
    {
        "bool" => value.Code,
        "null" => "false",
        _ when IsNumeric(value.Type) => $"({value.Code} != 0)",
        _ => $"({value.Code} is not null)",
    };

    private static string Convert(Value source, string target)
    {
        if (source.Type == target || source.Type == "null") return source.Code;
        if (target == "bool") return source.Constant is int n ? (n != 0 ? "true" : "false") : Condition(source);
        if (target.EndsWith('&') || source.Type.EndsWith('&')) throw Unsupported("managed address conversion");
        source = target != "object" && IsNumeric(target) ? Numeric(source) : source;
        if (source.Type == target || target == "object") return source.Code;
        if (IsNumeric(source.Type) && IsNumeric(target)) return $"unchecked(({target})({source.Code}))";
        return $"(({target})({source.Code}))";
    }

    private static Value Numeric(Value value) => value.Type switch
    {
        "bool" => new Value($"({value.Code} ? 1 : 0)", "int", value.Saved),
        "byte" or "sbyte" or "short" or "ushort" or "char" => value with { Code = $"((int)({value.Code}))", Type = "int" },
        _ => value,
    };

    private static bool IsNumeric(string type) => type is "bool" or "byte" or "sbyte" or "short" or "ushort" or "char"
        or "int" or "uint" or "long" or "ulong" or "nint" or "nuint" or "float" or "double";

    private static bool IndirectMatches(string op, string storage) => op switch
    {
        "ldind.i" or "stind.i" => storage is "nint" or "nuint",
        "ldind.i1" => storage == "sbyte", "ldind.u1" => storage is "byte" or "bool", "stind.i1" => storage is "sbyte" or "byte" or "bool",
        "ldind.i2" => storage == "short", "ldind.u2" => storage is "ushort" or "char", "stind.i2" => storage is "short" or "ushort" or "char",
        "ldind.i4" => storage is "int" or "uint", "ldind.u4" => storage == "uint", "stind.i4" => storage is "int" or "uint",
        "ldind.i8" or "stind.i8" => storage is "long" or "ulong",
        "ldind.r4" or "stind.r4" => storage == "float",
        "ldind.r8" or "stind.r8" => storage == "double",
        "ldind.ref" or "stind.ref" => !IsNumeric(storage),
        _ => true,
    };

    private static string Unsigned(string type) => type switch { "int" => "uint", "long" => "ulong", "nint" => "nuint", _ => type };

    private static Value Signed(Value value)
    {
        string signed = SignedType(value.Type);
        return new(Convert(value, signed), signed);
    }

    private static string SignedType(string type) => type switch { "uint" => "int", "ulong" => "long", "nuint" => "nint", _ => type };

    // The CLI stacks narrow integers and booleans as I4. Signed and unsigned values of a width share a slot.
    private static string StackSlotType(string type) => type switch
    {
        "bool" or "byte" or "sbyte" or "short" or "ushort" or "char" or "uint" => "int",
        "null" => "object",
        _ => SignedType(type),
    };

    private static string CommonNumeric(string a, string b)
    {
        if (a == b) return a;
        if (a == "double" || b == "double") return "double";
        if (a == "float" || b == "float") return "float";
        if (a == "ulong" || b == "ulong") return "ulong";
        if (a == "long" || b == "long") return "long";
        if (a == "nuint" || b == "nuint") return "nuint";
        if (a == "nint" || b == "nint") return "nint";
        if (a == "uint" || b == "uint") return "uint";
        return "int";
    }

    private static string LocalName(int index) => "__local" + index;
    private static string SlotName(int offset, int index) => $"__stack{offset:X4}_{index}";
    private static string? CatchEntry(Block block) => block.Scope is { } scope && block.Offset == scope.Start ? scope.CatchName : null;
    private static NotSupportedException Unsupported(string detail) => new(detail);
}
