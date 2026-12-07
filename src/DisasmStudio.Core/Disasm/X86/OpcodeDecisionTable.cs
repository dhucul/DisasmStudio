using System.Numerics;

namespace DisasmStudio.Core.Disasm.X86;

/// <summary>
/// Compiles encoding forms into opcode, context, and ModR/M decisions. A leaf
/// retains the catalog's candidate order for checks that need operand decoding.
/// </summary>
internal sealed class OpcodeDecisionTable(EncodingForm[]?[] encodings)
{
    private readonly Decision?[] _opcodes = Build(encodings);

    internal ReadOnlySpan<EncodingForm> Match(in InstructionPrefix prefix, int opcode, int mode, int modrm)
    {
        var decision = _opcodes[(prefix.Family * 16 + prefix.Map) * 256 + opcode];
        return decision is null ? default : decision.Match(mode, prefix.Mandatory, prefix.W, modrm);
    }

    private static Decision?[] Build(EncodingForm[]?[] encodings)
    {
        var opcodes = new Decision?[encodings.Length];
        for (int index = 0; index < encodings.Length; index++)
            if (encodings[index] is { } forms) opcodes[index] = new Decision(forms, vector: index >= 4096);
        return opcodes;
    }

    private sealed class Decision
    {
        private readonly ModRmDecision?[] _contexts = new ModRmDecision?[24];

        internal Decision(EncodingForm[] forms, bool vector)
        {
            var compiled = new List<ModRmDecision>();
            for (int mode = 0; mode < 3; mode++)
            for (int mandatory = 0; mandatory < 4; mandatory++)
            for (int w = 0; w < 2; w++)
            {
                var candidates = forms.Where(form => (form.Modes & (1 << mode)) != 0
                    && (form.W < 0 || form.W == w) && MatchesPrefix(form.Prefix, mandatory, vector)).ToArray();
                if (candidates.Length == 0) continue;
                var decision = compiled.Find(entry => entry.Forms.AsSpan().SequenceEqual(candidates));
                if (decision is null)
                {
                    decision = new ModRmDecision(candidates);
                    compiled.Add(decision);
                }
                _contexts[ContextIndex(mode, mandatory, w)] = decision;
            }
        }

        internal ReadOnlySpan<EncodingForm> Match(int mode, int mandatory, int w, int modrm)
        {
            var decision = _contexts[ContextIndex(mode, mandatory, w)];
            return decision is null ? default : decision.Match(modrm);
        }

        private static int ContextIndex(int mode, int mandatory, int w) => mode * 8 + mandatory * 2 + w;

        private static bool MatchesPrefix(int required, int mandatory, bool vector)
        {
            if (vector) return required == -2 ? mandatory <= 1 : required == mandatory;
            return required > 0 ? required == mandatory : required != 0 || mandatory <= 1;
        }
    }

    private sealed class ModRmDecision
    {
        internal EncodingForm[] Forms { get; }
        private readonly EncodingForm[] _withoutModRm;
        private readonly EncodingForm[]?[]? _selectors;
        private readonly int _mask;
        private readonly int _shift;

        internal ModRmDecision(EncodingForm[] forms)
        {
            Forms = forms;
            _withoutModRm = forms.All(form => !form.ModRm) ? forms : forms.Where(form => !form.ModRm).ToArray();
            foreach (var form in forms)
                if (form.ModRm) _mask |= form.TailMask | (form.Mod == 0 ? 0 : 0xC0);
            if (_mask == 0) return;

            _shift = BitOperations.TrailingZeroCount((uint)_mask);
            int last = _mask >> _shift;
            _selectors = new EncodingForm[]?[last + 1];
            var compiled = new List<EncodingForm[]> { Forms, _withoutModRm };
            for (int key = 0; key <= last; key++)
            {
                int modrm = key << _shift;
                if ((modrm & _mask) != modrm) continue;
                var candidates = forms.Where(form => MatchesModRm(form, modrm)).ToArray();
                var shared = compiled.Find(entry => entry.AsSpan().SequenceEqual(candidates));
                if (shared is null) compiled.Add(candidates);
                _selectors[key] = shared ?? candidates;
            }
        }

        internal ReadOnlySpan<EncodingForm> Match(int modrm)
        {
            if (modrm < 0) return _withoutModRm;
            return _selectors is null ? Forms : _selectors[(modrm & _mask) >> _shift];
        }

        private static bool MatchesModRm(EncodingForm form, int modrm) =>
            !form.ModRm || ((modrm & form.TailMask) == form.Tail
                && (form.Mod != 1 || modrm >= 0xC0) && (form.Mod != 2 || modrm < 0xC0));
    }
}
