using System.IO.Compression;
using System.Collections.Immutable;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Resources;

namespace DisasmStudio.Managed;

/// <summary>
/// Enumerates a managed assembly's embedded manifest resources and makes them extractable. It recognises the
/// two ways .NET apps hide sub-files: Costura/Fody-style compressed assemblies (deflate blobs named
/// <c>*.compressed</c> / <c>*.exe.single</c>) which it inflates, and classic ResX/<c>.g.resources</c> blobs
/// whose inner entries (byte[]/Stream — e.g. native plugin DLLs, a nested EXE) it walks out via
/// <see cref="ResourceReader"/> without invoking BinaryFormatter.
/// </summary>
public static class ManagedResourceExtractor
{
    private const int MaxResourceBytes = 256 * 1024 * 1024;

    public static List<ManagedResourceEntry> Enumerate(PEReader pe) => Enumerate(pe, default);

    internal static List<ManagedResourceEntry> Enumerate(PEReader pe, ImmutableArray<byte> snapshot)
    {
        var metadata = pe.GetMetadataReader();
        var list = new List<ManagedResourceEntry>();
        foreach (var handle in metadata.ManifestResources)
        {
            var resource = metadata.GetManifestResource(handle);
            string name = metadata.GetString(resource.Name);
            if (!resource.Implementation.IsNil)
            {
                list.Add(new ManagedResourceEntry(name, ManagedResourceKind.Raw, 0, () => []) { IsEmbedded = false });
                continue;
            }

            long offset = resource.Offset;
            byte[] raw;
            try { raw = ReadEmbedded(pe, offset); }
            catch (BadImageFormatException) { continue; }
            catch (InvalidDataException) { continue; }

            var kind = Classify(name, raw, out byte[] payload);
            list.Add(new ManagedResourceEntry(name, kind, payload.Length, () =>
            {
                // A selected export can outlive the model after the user switches documents.
                using var reader = snapshot.IsDefault ? null : new PEReader(snapshot);
                byte[] bytes = ReadEmbedded(reader ?? pe, offset);
                Classify(name, bytes, out byte[] ready);
                return ready;
            }));

            if (kind == ManagedResourceKind.ResourcesBlob)
                AddInnerResources(list, name, raw);
        }
        return list;
    }

    private static byte[] ReadEmbedded(PEReader pe, long offset)
    {
        var directory = pe.PEHeaders.CorHeader?.ResourcesDirectory ?? default;
        if (directory.RelativeVirtualAddress <= 0 || directory.Size < sizeof(int))
            throw new InvalidDataException("The CLI resources directory is unavailable.");

        var block = pe.GetSectionData(directory.RelativeVirtualAddress);
        int directoryLength = Math.Min(directory.Size, block.Length);
        if (offset < 0 || offset > directoryLength - sizeof(int))
            throw new InvalidDataException("The resource offset lies outside the CLI resources directory.");

        // Each embedded resource starts with a little-endian 32-bit byte count.
        var reader = block.GetReader((int)offset, directoryLength - (int)offset);
        uint length = reader.ReadUInt32();
        if (length > MaxResourceBytes || length > reader.RemainingBytes)
            throw new InvalidDataException("The resource length exceeds its available data or the 256 MiB limit.");
        return reader.ReadBytes((int)length);
    }

    // Decide the kind and produce the ready-to-write bytes (inflating a compressed blob).
    private static ManagedResourceKind Classify(string name, byte[] raw, out byte[] payload)
    {
        payload = raw;
        string lower = name.ToLowerInvariant();

        bool compressedName = lower.EndsWith(".compressed") || lower.EndsWith(".exe.single")
            || lower.EndsWith(".dll.compressed") || lower.Contains("costura") || lower.EndsWith(".gz");
        if (compressedName && TryInflate(raw) is { } inflated) { payload = inflated; return ManagedResourceKind.CompressedAssembly; }

        if (StartsWithMz(raw)) return IsManagedImage(raw) ? ManagedResourceKind.EmbeddedAssembly : ManagedResourceKind.NativeImage;

        if (lower.EndsWith(".resources")) return ManagedResourceKind.ResourcesBlob;

        // Last resort: a blob that inflates to an MZ image was compressed even without a tell-tale name.
        if (TryInflate(raw) is { } inf && StartsWithMz(inf)) { payload = inf; return ManagedResourceKind.CompressedAssembly; }

        return ManagedResourceKind.Raw;
    }

    // Walk a .resources container's inner byte[]/Stream entries (native DLLs, nested EXEs, etc.) without
    // deserializing objects — GetResourceData returns the raw serialized bytes and a type code.
    private static void AddInnerResources(List<ManagedResourceEntry> list, string blobName, byte[] raw)
    {
        try
        {
            using var ms = new MemoryStream(raw, writable: false);
            using var reader = new ResourceReader(ms);
            var it = reader.GetEnumerator();          // reading .Key alone does not load/deserialize .Value
            while (it.MoveNext())
            {
                if (it.Key is not string key) continue;
                byte[]? bytes;
                try
                {
                    reader.GetResourceData(key, out string type, out byte[] data);
                    bytes = ExtractPayload(type, data);
                }
                catch { continue; }
                if (bytes is null || bytes.Length == 0) continue;

                byte[]? inflated = StartsWithMz(bytes) ? null : TryInflate(bytes);
                var kind = StartsWithMz(bytes)
                    ? (IsManagedImage(bytes) ? ManagedResourceKind.EmbeddedAssembly : ManagedResourceKind.NativeImage)
                    : (inflated is not null && StartsWithMz(inflated))
                        ? ManagedResourceKind.CompressedAssembly
                        : ManagedResourceKind.Raw;
                byte[] outBytes = kind == ManagedResourceKind.CompressedAssembly ? inflated! : bytes;
                byte[] captured = outBytes;
                list.Add(new ManagedResourceEntry($"{blobName} :: {key}", kind, captured.Length, () => captured));
            }
        }
        catch { /* not a readable .resources container — the top-level blob entry is still extractable */ }
    }

    // ResourceReader.GetResourceData returns the value bytes after the type code. For ByteArray/Stream the
    // payload is a 4-byte little-endian length followed by the bytes; other types we pass through unchanged
    // (so an MZ blob stored under an odd type is still recoverable) or skip if clearly textual.
    private static byte[]? ExtractPayload(string type, byte[] data)
    {
        bool lengthPrefixed = type is "ResourceTypeCode.ByteArray" or "ResourceTypeCode.Stream";
        if (lengthPrefixed && data.Length >= 4)
        {
            int len = BitConverter.ToInt32(data, 0);
            if (len >= 0 && len <= data.Length - 4) return data[4..(4 + len)];
            return data;
        }
        // Other type codes (bool/int/string/serialized design-time objects) are noise unless the raw bytes are
        // themselves a recognizable file — an image, archive, or PE. This drops the 1-byte ResX scalars.
        return HasFileMagic(data) ? data : null;
    }

    private static bool HasFileMagic(byte[] b)
        => StartsWithMz(b)
        || (b.Length >= 4 && b[0] == (byte)'P' && b[1] == (byte)'K' && b[2] == 3 && b[3] == 4)   // zip
        || (b.Length >= 2 && b[0] == 0x1F && b[1] == 0x8B);                                       // gzip

    private static byte[]? TryInflate(byte[] raw)
    {
        const int maxInflatedBytes = 256 * 1024 * 1024;
        // Costura writes raw DEFLATE; some tools use GZIP. Try both, reject implausible results.
        foreach (bool gzip in new[] { false, true })
        {
            try
            {
                using var input = new MemoryStream(raw, writable: false);
                Stream ds = gzip ? new GZipStream(input, CompressionMode.Decompress)
                                 : new DeflateStream(input, CompressionMode.Decompress);
                using (ds)
                using (var outMs = new MemoryStream())
                {
                    byte[] buffer = new byte[81920];
                    int total = 0, read;
                    while ((read = ds.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        if (read > maxInflatedBytes - total)
                            throw new InvalidDataException("Inflated resource exceeds the 256 MiB safety limit.");
                        outMs.Write(buffer, 0, read);
                        total += read;
                    }
                    if (outMs.Length > 0) return outMs.ToArray();
                }
            }
            catch { /* try next codec */ }
        }
        return null;
    }

    private static bool StartsWithMz(byte[] b) => b.Length >= 2 && b[0] == (byte)'M' && b[1] == (byte)'Z';

    // Cheap check: does this MZ image carry a CLR header (data directory 14)? Tells a managed sub-assembly
    // from a native DLL for labelling only.
    private static bool IsManagedImage(byte[] b)
    {
        try
        {
            if (!StartsWithMz(b) || b.Length < 0x40) return false;
            int e = BitConverter.ToInt32(b, 0x3C);
            if (e <= 0 || e + 0x108 > b.Length) return false;
            if (BitConverter.ToUInt32(b, e) != 0x00004550) return false;   // 'PE\0\0'
            int opt = e + 24;
            ushort magic = BitConverter.ToUInt16(b, opt);
            bool is64 = magic == 0x20B;
            int ddBase = opt + (is64 ? 112 : 96);
            int comOff = ddBase + 14 * 8;
            if (comOff + 8 > b.Length) return false;
            uint comRva = BitConverter.ToUInt32(b, comOff);
            return comRva != 0;
        }
        catch { return false; }
    }
}
