using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using DisasmStudio.Core.Disasm;
using DisasmStudio.Core.Disasm.X86;
using DisasmStudio.Core.Formats;

namespace DisasmStudio.Core.Analysis;

/// <summary>Validated instruction starts and data accesses observed in the same file-backed PE image.</summary>
public sealed record RuntimeCodeEvidence(string BinarySha256, ulong LiveImageBase, RuntimeCodeEvidence.Observation[] Instructions,
    RuntimeCodeEvidence.DataObservation[]? Data = null)
{
    public sealed record Observation(uint Rva, string FileBytes, string LiveBytes, uint? FromRva = null);

    public sealed record DataObservation(uint Rva, string FileBytes, string LiveBytes, uint FromRva);

    internal readonly record struct DataAccess(ulong Start, ulong End, ulong Source);

    public static string DefaultDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DisasmStudio", "trace-code");

    internal static Dictionary<ulong, (int Length, ulong? Source)> ReadValidated(IBinaryImage image, Disassembler decoder,
        CodeBitmap code, HashSet<ulong>? fixups, string? explicitPath, List<string> warnings, CancellationToken token,
        out List<DataAccess> data)
    {
        var entries = new Dictionary<ulong, (int Length, ulong? Source)>();
        data = [];
        if (image is not PeImage || image.Bitness is not (32 or 64) || string.IsNullOrWhiteSpace(image.FilePath)) return entries;
        string directory = Path.Combine(DefaultDirectory, Path.GetFileName(image.FilePath));
        if (explicitPath is null && !Directory.Exists(directory)) return entries;

        RuntimeCodeEvidence? trace;
        try
        {
            using var binary = File.OpenRead(image.FilePath);
            if (binary.Length != image.BackingLength) return entries;
            string identity = Convert.ToHexString(SHA256.HashData(binary));
            token.ThrowIfCancellationRequested();
            string path = explicitPath ?? Path.Combine(directory, identity + ".json");
            if (explicitPath is null && !File.Exists(path)) return entries;
            using var file = File.OpenRead(path);
            if (file.Length > 16 * 1024 * 1024) throw new InvalidDataException("The trace evidence file is too large.");
            trace = JsonSerializer.Deserialize<RuntimeCodeEvidence>(file);
            if (trace?.Instructions is null || !identity.Equals(trace.BinarySha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("The trace evidence does not match this binary's SHA-256.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            warnings.Add($"Runtime code evidence could not be loaded. {ex.Message}");
            return entries;
        }

        foreach (var observed in trace.Instructions)
        {
            token.ThrowIfCancellationRequested();
            if (observed is null || observed.FileBytes is null || observed.LiveBytes is null
                || observed.FileBytes.Length is < 2 or > 30 || observed.FileBytes.Length != observed.LiveBytes.Length) continue;
            ulong va = image.ImageBase + observed.Rva;
            if (!decoder.TryDecodeAt(va, out var instruction) || instruction.NextIP > code.ExecutableByteLimit(va)
                || instruction.Length * 2 != observed.FileBytes.Length) continue;

            if (!MatchesBytes(image, fixups, trace.LiveImageBase, va, observed.FileBytes, observed.LiveBytes, instruction.Length)) continue;
            ulong? source = observed.FromRva is uint from ? image.ImageBase + from : null;
            if (!entries.TryAdd(va, (instruction.Length, source)) && entries[va].Source is null && source.HasValue)
                entries[va] = (instruction.Length, source);
        }
        if (entries.Count < trace.Instructions.Length)
            warnings.Add($"Accepted {entries.Count:N0} of {trace.Instructions.Length:N0} runtime instruction observations.");
        foreach (var read in trace.Data ?? [])
        {
            token.ThrowIfCancellationRequested();
            if (read is null || read.FileBytes is null || read.LiveBytes is null
                || read.FileBytes.Length is < 2 or > 32 || (read.FileBytes.Length & 1) != 0) continue;
            int length = read.FileBytes.Length / 2;
            ulong address = image.ImageBase + read.Rva;
            ulong source = image.ImageBase + read.FromRva;
            if (address + (ulong)length > code.ExecutableByteLimit(address)
                || (!code.IsInstructionStart(source) && !entries.ContainsKey(source))
                || !decoder.TryDecodeAt(source, out var instruction) || instruction.MemorySize.Bytes != length
                || !Enumerable.Range(0, instruction.OpCount).Any(op => instruction.GetOpKind(op) == OpKind.Memory
                    && instruction.GetOpAccess(op) is OpAccess.Read or OpAccess.ReadWrite)
                || !MatchesBytes(image, fixups, trace.LiveImageBase, address, read.FileBytes, read.LiveBytes, length)) continue;
            data.Add(new(address, address + (ulong)length, source));
        }
        return entries;
    }

    private static bool MatchesBytes(IBinaryImage image, HashSet<ulong>? fixups, ulong liveBase, ulong address,
        string fileBytes, string liveBytes, int length)
    {
        byte[] bytes = image.ReadBytesAtVa(address, length);
        if (bytes.Length != length) return false;
        string contents = Convert.ToHexString(bytes);
        if (!contents.Equals(fileBytes, StringComparison.OrdinalIgnoreCase)) return false;
        if (contents.Equals(liveBytes, StringComparison.OrdinalIgnoreCase)) return true;
        if (image.Bitness != 32 || fixups is null || liveBase > uint.MaxValue) return false;

        uint delta = unchecked((uint)(liveBase - image.ImageBase));
        for (int offset = 0; offset + 4 <= bytes.Length; offset++)
        {
            if (!fixups.Contains(address + (ulong)offset)) continue;
            var word = bytes.AsSpan(offset, 4);
            BinaryPrimitives.WriteUInt32LittleEndian(word, unchecked(BinaryPrimitives.ReadUInt32LittleEndian(word) + delta));
            offset += 3;
        }
        return Convert.ToHexString(bytes).Equals(liveBytes, StringComparison.OrdinalIgnoreCase);
    }
}
