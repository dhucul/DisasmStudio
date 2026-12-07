// SPDX-License-Identifier: Apache-2.0
// IP: GHIDRA
// Ported and modified from Ghidra 12.2 DisassemblerQueue.java (8ca9077040cc43cd790babcfccf19475622a3e9a).
// CodeBitmap commits instructions individually, so admitted branches share one pending queue.
// Incoming x86 flag states are merged when several branch edges share a pending destination.

namespace DisasmStudio.Core.Analysis;

internal sealed class GhidraDisassemblyQueue
{
    private readonly SortedSet<ulong> _seeds = [];
    private readonly SortedSet<ulong> _calls = [];
    private readonly SortedDictionary<ulong, uint> _branches = [];
    private (ulong Va, uint Flags)? _fallthrough;

    internal void AddSeed(ulong va) => _seeds.Add(va);

    internal void AddCall(ulong va) => _calls.Add(va);

    internal void AddBranch(ulong va, uint flags = uint.MaxValue) =>
        _branches[va] = _branches.GetValueOrDefault(va) | flags;

    internal void SetFallthrough(ulong va, uint flags = uint.MaxValue) => _fallthrough = (va, flags);

    internal bool TryTake(out ulong va, out uint flags)
    {
        if (_fallthrough is { } fallthrough)
        {
            _fallthrough = null;
            (va, flags) = fallthrough;
            return true;
        }

        if (_branches.Count != 0)
        {
            var branch = _branches.First();
            _branches.Remove(branch.Key);
            (va, flags) = (branch.Key, branch.Value);
            return true;
        }

        // Initial starts take priority over the call destinations discovered from them.
        var seeds = _seeds.Count != 0 ? _seeds : _calls;
        if (seeds.Count != 0)
        {
            va = seeds.Min;
            flags = uint.MaxValue;
            seeds.Remove(va);
            return true;
        }

        va = 0;
        flags = 0;
        return false;
    }
}
