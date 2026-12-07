using DisasmStudio.Core.Analysis;
using DisasmStudio.Core.Disasm;

namespace DisasmStudio.Wpf.Controls;

internal readonly record struct ListingEvidenceLink(ulong Address, string Label);

internal sealed record ListingRangeEvidence(ListingEvidenceLink? Previous, IReadOnlyList<ListingEvidenceLink> References)
{
    internal static ListingRangeEvidence Read(AnalysisResult result, INeutralDisassembler decoder, ListingDataRange range)
    {
        var index = result.Linear;
        ListingEvidenceLink? previous = null;
        for (long line = range.StartLine - 1; line >= 0; line--)
        {
            ulong address = index.VaAt(line);
            if (range.StartVa - address > 15) break;
            if (!index.IsReachableCodeAt(line) || !decoder.TryDecode(address, out var instruction)
                || address + (ulong)instruction.Length != range.StartVa) continue;
            string flow = instruction.Flow switch
            {
                FlowKind.IndirectJump => "Indirect jump",
                FlowKind.Jump => "Unconditional jump",
                FlowKind.CondJump => "Conditional jump",
                FlowKind.Ret => "Return",
                _ => "Preceding instruction",
            };
            previous = new(address, flow);
            break;
        }

        var references = new List<ListingEvidenceLink>();
        var sources = new HashSet<ulong>();
        foreach (var xref in result.Xrefs.EnumerateToRange(range.StartVa, range.EndVa))
        {
            if (xref.From >= range.StartVa && xref.From < range.EndVa || sources.Contains(xref.From)) continue;
            long line = index.IndexOf(xref.From);
            if (index.VaAt(line) != xref.From) continue;
            string? label = null;
            if (xref.Kind == XrefKind.Data && index.IsPointerDataAt(line))
            {
                label = "Relocated pointer";
            }
            else if (index.IsReachableCodeAt(line))
            {
                if (xref.Kind == XrefKind.Data) label = "Data reference";
                else if (result.JumpTables.TryGetValue(xref.From, out var cases) && cases.Contains(xref.To))
                    label = "Resolved jump-table reference";
                else if (decoder.TryDecode(xref.From, out var instruction) && instruction.DirectTarget == xref.To)
                    label = "Encoded branch";
            }
            if (label is null) continue;
            sources.Add(xref.From);
            references.Add(new(xref.From, label));
            if (references.Count == 5) break;
        }
        return new(previous, references);
    }
}
