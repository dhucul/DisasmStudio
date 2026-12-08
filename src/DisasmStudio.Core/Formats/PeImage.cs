using System.Globalization;
using System.Text;

namespace DisasmStudio.Core.Formats;

/// <summary>
/// A parsed Portable Executable (PE32 / PE32+). The RVA↔VA↔offset math, section model and
/// import parsing follow RipperStudio's read-only loader; export parsing is added so the
/// disassembler can name exported functions. All reads go through a memory-mapped backing.
/// </summary>
public sealed class PeImage : IBinaryImage, IDisposable
{
    private readonly MappedFile _f;

    public void Dispose() => _f.Dispose();   // release the memory-mapped file
    private readonly List<Section> _sections;
    private readonly List<NamedSymbol> _symbols = [];
    private readonly List<ImportEntry> _imports = [];
    private readonly Dictionary<ulong, ImportEntry> _importsByIat = [];
    private readonly List<ulong> _runtimeFunctions = [];
    private ResourceTree? _resources;

    private readonly int _peHeader;

    private PeImage(MappedFile f, string path)
    {
        _f = f;
        FilePath = path;
        _peHeader = _f.ReadI32(0x3C);
        OptMagic = _f.ReadU16(OptHeader);
        Machine = _f.ReadU16(FileHeader);
        SizeOfOptionalHeader = _f.ReadU16(FileHeader + 16);
        Validate();
        Arch = Machine switch { 0x014C => Architecture.X86, 0x8664 => Architecture.X64, _ => Architecture.Arm64 };
        // Keep the loaded layout consistent with the cached section addresses through header edits.
        ImageBase = Is64Bit ? _f.ReadU64(OptHeader + 24) : _f.ReadU32(OptHeader + 28);
        SizeOfHeaders = Math.Min(_f.ReadU32(OptHeader + 60), (uint)_f.Length);
        if (ImageBase > ulong.MaxValue - SizeOfHeaders)
            throw new BinaryFormatException("PE header virtual range overflows.");

        _sections = ReadSections();
        ParseImports();
        ParseExports();
        ParseExceptions();
        try { ParseResources(); } catch { _resources = null; }   // a corrupt .rsrc must not block loading
        ImportsByIatVa = _importsByIat;
    }

    public static PeImage Load(string path)
    {
        var file = MappedFile.Open(path);
        try { return new PeImage(file, path); }
        catch { file.Dispose(); throw; }
    }

    // ---- IBinaryImage ----
    public string FilePath { get; }
    public BinaryFormat Format => BinaryFormat.Pe;
    public string FormatName => "PE";
    public int Bitness => Is64Bit ? 64 : 32;
    public Architecture Arch { get; }
    public string ArchName => Machine switch { 0x014C => "x86", 0x8664 => "x64", 0xAA64 => "arm64", _ => $"0x{Machine:X}" };
    public ulong ImageBase { get; }
    public ulong EntryVa => ImageBase + _f.ReadU32(OptHeader + 16);
    public bool IsDll => (_f.ReadU16(FileHeader + 18) & 0x2000) != 0;   // COFF Characteristics: IMAGE_FILE_DLL
    public IReadOnlyList<Section> Sections => _sections;
    public IReadOnlyList<NamedSymbol> Symbols => _symbols;
    public IReadOnlyList<ImportEntry> Imports => _imports;
    public ResourceTree? Resources => _resources;
    public Section? HeaderRegion => new()
    {
        Name = "HEADER",
        StartVa = ImageBase,
        VirtualSize = SizeOfHeaders,
        FileOffset = 0,
        FileSize = (int)Math.Min(SizeOfHeaders, (uint)_f.Length),
        IsReadable = true,
    };
    public IReadOnlyList<ulong> FunctionStarts => _runtimeFunctions;
    public IReadOnlyDictionary<ulong, ImportEntry> ImportsByIatVa { get; }
    public int BackingLength => _f.Length;
    /// <summary>Snapshot the open PE in file order, including completed patch groups.</summary>
    public byte[] ReadFileSnapshot() => _f.ReadSnapshot();

    public ulong MinVa => ImageBase;
    public ulong MaxVa
    {
        get
        {
            ulong max = ImageBase + SizeOfHeaders;
            foreach (var s in _sections) max = Math.Max(max, s.EndVa);
            return max;
        }
    }

    public byte ReadByteAtOffset(int offset) => _f.ReadByte(offset);

    public void Patch(int offset, ReadOnlySpan<byte> bytes) => _f.Patch(offset, bytes);
    public bool PatchVa(ulong va, ReadOnlySpan<byte> bytes)
    {
        if (!TryFileSpan(va, bytes.Length, out int offset, out _)) return false;
        _f.Patch(offset, bytes);
        return true;
    }
    public void RevertPatch(int offset, int count) => _f.RevertPatch(offset, count);
    public bool IsPatchedAt(int offset) => _f.IsPatched(offset);
    public bool IsDirty => _f.IsDirty;
    public int PatchCount => _f.PatchCount;
    public IReadOnlyDictionary<int, byte> Patches => _f.Patches;
    public bool Undo() => _f.Undo();
    public bool CanUndo => _f.CanUndo;
    public void SavePatchedAs(string path) => _f.SaveAs(path);

    public Section? SectionAt(ulong va)
    {
        foreach (var s in _sections) if (s.ContainsVa(va)) return s;
        return null;
    }

    /// <summary>The section whose file-backed bytes contain <paramref name="va"/>. A PE section's virtual
    /// tail is mapped as zero-filled memory by the loader, but it has no file offset and must never alias the
    /// following section's raw bytes.</summary>
    private Section? FileSectionAt(ulong va)
    {
        foreach (var s in _sections)
            if (s.FileSize > 0 && va >= s.StartVa && va - s.StartVa < (ulong)s.FileSize)
                return s;
        return null;
    }

    private bool TryFileSpan(ulong va, int requested, out int offset, out int available)
    {
        offset = -1;
        available = 0;
        if (requested < 0 || va < ImageBase || va - ImageBase > uint.MaxValue) return false;
        uint rva = (uint)(va - ImageBase);

        if (rva < SizeOfHeaders)
        {
            if (rva >= (uint)_f.Length) return false;
            offset = (int)rva;
            available = Math.Min(_f.Length - offset,
                (int)Math.Min(SizeOfHeaders - rva, int.MaxValue));
            return requested <= available;
        }

        var s = FileSectionAt(va);
        if (s is null) return false;
        int delta = (int)(va - s.StartVa);
        long fileOffset = (long)s.FileOffset + delta;
        if (fileOffset < 0 || fileOffset >= _f.Length) return false;
        offset = (int)fileOffset;
        available = Math.Min(s.FileSize - delta, _f.Length - offset);
        return requested <= available;
    }

    public int VaToOffset(ulong va)
    {
        return TryFileSpan(va, 1, out int offset, out _) ? offset : -1;
    }

    public bool IsMappedVa(ulong va)
    {
        if (va < ImageBase || va - ImageBase > uint.MaxValue) return false;
        int off = VaToOffset(va);
        return off >= 0 && off < _f.Length;
    }

    public bool IsExecutableVa(ulong va) => SectionAt(va) is { IsExecutable: true };

    public byte[] ReadBytesAtVa(ulong va, int count)
    {
        if (count <= 0 || !TryFileSpan(va, 1, out int offset, out int available)) return [];
        return _f.ReadBytes(offset, Math.Min(count, available));
    }

    public int ReadVa(ulong va, Span<byte> dest) => _f.ReadVa(this, va, dest);

    // ---- PE header fields ----
    private int OptHeader => _peHeader + 24;
    private int FileHeader => _peHeader + 4;
    private ushort OptMagic { get; }
    private bool Is64Bit => OptMagic == 0x20B;
    private ushort Machine { get; }
    private ushort NumberOfSections => _f.ReadU16(FileHeader + 2);
    private ushort SizeOfOptionalHeader { get; }
    private uint SizeOfHeaders { get; }
    private uint NumberOfRvaAndSizes => _f.ReadU32(OptHeader + (Is64Bit ? 108 : 92));
    private int DataDirBase => OptHeader + (Is64Bit ? 112 : 96);
    private int SectionTableOffset => OptHeader + SizeOfOptionalHeader;
    private int PointerSize => Is64Bit ? 8 : 4;

    private (uint Rva, uint Size) DataDir(int index)
    {
        int slots = (SectionTableOffset - DataDirBase) / 8;
        if (index < 0 || index >= slots || (uint)index >= NumberOfRvaAndSizes) return (0, 0);
        int off = DataDirBase + index * 8;
        return (_f.ReadU32(off), _f.ReadU32(off + 4));
    }

    /// <summary>A data-directory entry (RVA, Size), or (0,0) if absent — used to structure-parse the
    /// import/export/TLS/debug tables for the listing.</summary>
    public (uint Rva, uint Size) DataDirectory(int index) => DataDir(index);

    /// <summary>File-backed base relocation blocks contain page RVAs and packed fixups.
    /// Only exclude the validated prefix, since writable data may follow a malformed block.</summary>
    internal (ulong Start, ulong End) BaseRelocationBlocks()
    {
        const int relocIndex = 5;
        if (DataDirBase + (relocIndex + 1) * 8 > SectionTableOffset) return default;
        var (rva, size) = DataDir(relocIndex);
        ulong start = ImageBase + rva;
        if (rva == 0 || size < 8 || !TryFileSpan(start, 8, out int offset, out int available))
            return default;
        int limit = (int)Math.Min(size, (uint)available);
        int pos = 0;
        while (limit - pos >= 8)
        {
            uint page = _f.ReadU32(offset + pos), length = _f.ReadU32(offset + pos + 4);
            if ((page & 0xFFF) != 0 || length < 8 || (length & 1) != 0 || length > limit - pos) break;
            pos += (int)length;
        }
        return pos == 0 ? default : (start, start + (uint)pos);
    }

    /// <summary>In a dynamically rebased x86 image, an absolute in-image pointer needs a
    /// HIGHLOW fixup at its storage address. A partial or unfamiliar table cannot establish
    /// absence of a fixup, so leave heuristic pointer discovery enabled in that case.</summary>
    internal HashSet<ulong>? AbsolutePointerFixups((ulong Start, ulong End) blocks, CancellationToken token)
    {
        if (blocks.Start == 0 || Machine != 0x14C || Is64Bit || (_f.ReadU16(OptHeader + 70) & 0x40) == 0
            || (_f.ReadU16(FileHeader + 18) & 1) != 0) return null;
        var (_, size) = DataDir(5);
        if (blocks.End - blocks.Start != size || size > 4 * 1024 * 1024) return null;
        uint imageSize = _f.ReadU32(OptHeader + 56);
        var bytes = ReadBytesAtVa(blocks.Start, (int)size);
        if (bytes.Length != size || imageSize < 4) return null;
        var slots = new HashSet<ulong>();
        for (int block = 0; block < bytes.Length;)
        {
            if (token.IsCancellationRequested || bytes.Length - block < 8) return null;
            uint page = BitConverter.ToUInt32(bytes, block);
            int length = BitConverter.ToInt32(bytes, block + 4);
            if ((page & 0xFFF) != 0 || page >= imageSize || length < 8 || (length & 3) != 0
                || length > bytes.Length - block) return null;
            for (int i = block + 8; i < block + length; i += 2)
            {
                ushort entry = BitConverter.ToUInt16(bytes, i);
                int type = entry >> 12;
                if (type == 0) continue;
                uint rva = page + (uint)(entry & 0xFFF);
                if (type != 3 || rva > imageSize - 4) return null;
                slots.Add(ImageBase + rva);
            }
            block += length;
        }
        return slots.Count == 0 ? null : slots;
    }

    /// <summary>The volatile access table holds 32-bit instruction RVAs. Its slots can look
    /// like absolute code pointers when a large PE is loaded at a low base address.</summary>
    internal (ulong Start, ulong End) VolatileAccessTable()
    {
        const int loadConfigIndex = 10;
        if (DataDirBase + (loadConfigIndex + 1) * 8 > SectionTableOffset) return default;
        var (rva, size) = DataDir(loadConfigIndex);
        int field = Is64Bit ? 0x100 : 0xA0; // IMAGE_LOAD_CONFIG_DIRECTORY.VolatileMetadataPointer
        int required = field + PointerSize;
        if (rva == 0 || size < 4 || !TryFileSpan(ImageBase + rva, required, out int config, out int available))
            return default;
        // Some PE32 files advertise a legacy 64-byte directory. The structure carries its own size.
        uint configSize = _f.ReadU32(config);
        if (configSize < required || configSize > available) return default;
        ulong metadata = Is64Bit ? _f.ReadU64(config + field) : _f.ReadU32(config + field);
        if (!TryFileSpan(metadata, 24, out int header, out available)) return default;
        uint headerSize = _f.ReadU32(header);
        if (headerSize < 24 || headerSize > available) return default;
        uint tableRva = _f.ReadU32(header + 8), bytes = _f.ReadU32(header + 12);
        ulong start = ImageBase + tableRva;
        if (tableRva == 0 || bytes == 0 || bytes % 4 != 0 || bytes > int.MaxValue
            || !TryFileSpan(start, (int)bytes, out _, out _)) return default;
        return (start, start + bytes);
    }

    private int RvaToOffset(uint rva)
    {
        if (rva < SizeOfHeaders) return (int)rva;
        foreach (var s in _sections)
        {
            long secRva = (long)(s.StartVa - ImageBase);
            // Translate within the section's RAW data only (FileSize = SizeOfRawData). An RVA in a section's
            // virtual-only tail (VirtualSize > raw size) has no file bytes; mapping it via EndVa would fold
            // it into the next section's raw data. Bound the result like VaToOffset does.
            if (rva >= secRva && rva < secRva + s.FileSize)
            {
                long off = (rva - secRva) + s.FileOffset;
                return off >= 0 && off < _f.Length ? (int)off : -1;
            }
        }
        return -1;
    }

    private List<Section> ReadSections()
    {
        var list = new List<Section>(NumberOfSections);
        for (int i = 0; i < NumberOfSections; i++)
        {
            int h = SectionTableOffset + i * 40;
            var raw = _f.ReadBytes(h, 8);
            int len = Array.IndexOf(raw, (byte)0);
            string name = Encoding.ASCII.GetString(raw, 0, len < 0 ? 8 : len);
            uint vsize = _f.ReadU32(h + 8);
            uint vaddr = _f.ReadU32(h + 12);
            uint rawSize = _f.ReadU32(h + 16);
            uint rawPtr = _f.ReadU32(h + 20);
            uint chars = _f.ReadU32(h + 36);
            // Clamp the raw pointer/size into the file: a corrupt header can declare values >= 2 GB, which the
            // (int) cast would turn negative — a negative FileSize makes (ulong)FileSize huge, so EndVa
            // balloons and SectionAt/ContainsVa then matches almost any VA.
            long fileOff = Math.Min(rawPtr, (uint)_f.Length);
            long fileSz = Math.Clamp((long)rawSize, 0, _f.Length - fileOff);
            if (ImageBase > ulong.MaxValue - vaddr)
                throw new BinaryFormatException($"PE section '{name}' start address overflows.");
            ulong startVa = ImageBase + vaddr;
            ulong span = Math.Max((ulong)vsize, (ulong)fileSz);
            if (startVa > ulong.MaxValue - span)
                throw new BinaryFormatException($"PE section '{name}' virtual range overflows.");
            list.Add(new Section
            {
                Name = name,
                StartVa = startVa,
                VirtualSize = vsize,
                FileOffset = (int)fileOff,
                FileSize = (int)fileSz,
                IsExecutable = (chars & 0x20000000) != 0 || (chars & 0x00000020) != 0,
                IsReadable = (chars & 0x40000000) != 0,
                IsWritable = (chars & 0x80000000) != 0,
            });
        }
        return list;
    }

    // ---- imports (standard + delay) ----
    private void ParseImports()
    {
        var (dirRva, dirSize) = DataDir(1); // Import
        ParseImportDescriptors(dirRva, dirSize, descSize: 20, delay: false);
        var (delayRva, delaySize) = DataDir(13); // DelayImport
        ParseImportDescriptors(delayRva, delaySize, descSize: 32, delay: true);
    }

    private void ParseImportDescriptors(uint dirRva, uint dirSize, int descSize, bool delay)
    {
        if (dirRva == 0 || dirSize < descSize) return;
        int descOff = RvaToOffset(dirRva);
        if (descOff < 0) return;

        int maxDescriptors = (int)Math.Min(dirSize / (uint)descSize, 65_536u);
        for (int d = 0; d < maxDescriptors; d++)
        {
            int b = descOff + d * descSize;
            if (b + descSize > _f.Length) break;

            uint intRva, iatRva, nameRva;
            if (!delay)
            {
                uint oft = _f.ReadU32(b + 0);
                nameRva = _f.ReadU32(b + 12);
                iatRva = _f.ReadU32(b + 16);
                if (oft == 0 && iatRva == 0 && nameRva == 0) break;
                intRva = oft != 0 ? oft : iatRva;
            }
            else
            {
                uint attrs = _f.ReadU32(b + 0);
                uint nameField = _f.ReadU32(b + 4);
                uint iatField = _f.ReadU32(b + 12);
                uint intField = _f.ReadU32(b + 16);
                if (nameField == 0 && iatField == 0 && intField == 0) break;
                bool rvaBased = (attrs & 1) != 0;
                // Legacy (non-RVA) descriptors store absolute VAs; subtract ImageBase in 64-bit and only when
                // the field is actually ≥ ImageBase, so x86 converts correctly and x64 (where these 32-bit
                // fields can't hold a real VA) yields 0 rather than an underflowed garbage RVA.
                uint VaToRva(uint v) => v >= ImageBase ? (uint)(v - ImageBase) : 0;
                nameRva = rvaBased ? nameField : VaToRva(nameField);
                iatRva = rvaBased ? iatField : VaToRva(iatField);
                intRva = rvaBased ? intField : VaToRva(intField);
            }

            string dll = nameRva != 0 ? _f.ReadAsciiZ(RvaToOffset(nameRva)) : "?";
            ReadThunks(dll, intRva, iatRva);
        }
    }

    private void ReadThunks(string dll, uint nameThunkRva, uint iatRva)
    {
        int intOff = RvaToOffset(nameThunkRva);
        if (intOff < 0) return;
        int ptr = PointerSize;
        ulong ordinalFlag = Is64Bit ? 0x8000_0000_0000_0000UL : 0x8000_0000UL;

        for (int i = 0; i < 65_536 && _imports.Count < 500_000; i++)
        {
            int thunkOff = intOff + i * ptr;
            if (thunkOff + ptr > _f.Length) break;
            ulong entry = Is64Bit ? _f.ReadU64(thunkOff) : _f.ReadU32(thunkOff);
            if (entry == 0) break;

            ulong iatVa = ImageBase + iatRva + (ulong)(i * ptr);
            string fn;
            if ((entry & ordinalFlag) != 0)
                fn = $"Ordinal_{entry & 0xFFFF}";
            else
            {
                int byNameOff = RvaToOffset((uint)entry);
                fn = byNameOff >= 0 ? _f.ReadAsciiZ(byNameOff + 2) : $"imp_{entry:X}";
                if (string.IsNullOrEmpty(fn)) fn = $"imp_{entry:X}";
            }

            var imp = new ImportEntry(dll, fn, iatVa);
            _imports.Add(imp);
            _importsByIat[iatVa] = imp;
            _symbols.Add(new NamedSymbol(iatVa, fn, NamedSymbolKind.Import));
        }
    }

    // ---- exports ----
    private void ParseExports()
    {
        var (dirRva, dirSize) = DataDir(0); // Export
        bool Table(uint rva, int width, out int offset, out int available)
        {
            offset = -1;
            available = 0;
            return rva != 0 && ImageBase <= ulong.MaxValue - rva &&
                TryFileSpan(ImageBase + rva, width, out offset, out available);
        }

        if (dirSize < 40 || !Table(dirRva, 40, out int dir, out _)) return;
        uint ordinalBase = _f.ReadU32(dir + 0x10);
        uint numFuncs = _f.ReadU32(dir + 0x14);
        uint numNames = _f.ReadU32(dir + 0x18);
        if (!Table(_f.ReadU32(dir + 0x1C), 4, out int eat, out int eatBytes)) return;
        int slots = (int)Math.Min(numFuncs, (uint)Math.Min(65536, eatBytes / 4));
        var named = new HashSet<int>();

        void AddExport(int slot, string name)
        {
            uint rva = _f.ReadU32(eat + slot * 4);
            if (rva == 0 || (rva >= dirRva && rva - dirRva < dirSize) || ImageBase > ulong.MaxValue - rva)
                return;
            _symbols.Add(new NamedSymbol(ImageBase + rva, name, NamedSymbolKind.Export));
        }

        if (Table(_f.ReadU32(dir + 0x20), 4, out int names, out int nameBytes) &&
            Table(_f.ReadU32(dir + 0x24), 2, out int ordinals, out int ordinalBytes))
        {
            int count = (int)Math.Min(numNames, (uint)Math.Min(65536, Math.Min(nameBytes / 4, ordinalBytes / 2)));
            for (int i = 0; i < count; i++)
            {
                int slot = _f.ReadU16(ordinals + i * 2);
                if (slot >= slots || !Table(_f.ReadU32(names + i * 4), 1, out int offset, out int available)) continue;
                string name = _f.ReadAsciiZ(offset, Math.Min(available, 1024));
                if (name.Length == 0) continue;
                named.Add(slot);
                AddExport(slot, name);
            }
        }
        for (int slot = 0; slot < slots; slot++)
            if (!named.Contains(slot)) AddExport(slot, $"export_{(ulong)ordinalBase + (uint)slot}");
    }

    // ---- exception directory (.pdata RUNTIME_FUNCTION table, x64) ----
    private void ParseExceptions()
    {
        var (rva, size) = DataDir(3); // Exception
        if (rva == 0 || size == 0) return;
        int off = RvaToOffset(rva);
        if (off < 0) return;
        int count = (int)(size / 12); // sizeof(RUNTIME_FUNCTION) = 12 (BeginAddress, EndAddress, UnwindInfo)
        for (int i = 0; i < count && i < 4_000_000; i++)
        {
            uint begin = _f.ReadU32(off + i * 12);
            if (begin != 0) _runtimeFunctions.Add(ImageBase + begin);
        }
    }

    // ---- resource directory (.rsrc), the standard 3-level type→name/id→language tree ----
    private void ParseResources()
    {
        var (dirRva, _) = DataDir(2); // Resource
        if (dirRva == 0 || RvaToOffset(dirRva) < 0) return;
        int budget = 200_000;   // node cap — a corrupt directory can claim absurd entry counts
        var roots = ReadResDir(dirRva, dirOffset: 0, depth: 0, ref budget);
        if (roots.Count > 0) _resources = new ResourceTree { Roots = roots };
    }

    /// <summary>Read an IMAGE_RESOURCE_DIRECTORY at <paramref name="dirOffset"/> bytes from the resource base
    /// (<paramref name="resBaseRva"/>). depth 0 = type, 1 = name/id, 2 = language(leaf).</summary>
    private List<ResourceNode> ReadResDir(uint resBaseRva, uint dirOffset, int depth, ref int budget)
    {
        var nodes = new List<ResourceNode>();
        if (depth > 3) return nodes;
        int dirOff = RvaToOffset(resBaseRva + dirOffset);
        if (dirOff < 0 || dirOff + 16 > _f.Length) return nodes;

        int named = _f.ReadU16(dirOff + 12);
        int ids = _f.ReadU16(dirOff + 14);
        int total = named + ids;
        for (int i = 0; i < total; i++)
        {
            if (budget-- <= 0) break;
            int e = dirOff + 16 + i * 8;
            if (e + 8 > _f.Length) break;
            uint nameField = _f.ReadU32(e + 0);
            uint offField = _f.ReadU32(e + 4);

            string label;
            uint? id = null;
            if ((nameField & 0x80000000) != 0)
                label = ReadResString(resBaseRva, nameField & 0x7FFFFFFF) ?? $"#{i}";
            else
            {
                id = nameField;
                label = depth == 0 ? ResourceTree.TypeName(nameField)
                      : depth == 2 ? LangName(nameField)
                      : $"#{nameField}";
            }

            if ((offField & 0x80000000) != 0)   // subdirectory
            {
                var children = ReadResDir(resBaseRva, offField & 0x7FFFFFFF, depth + 1, ref budget);
                nodes.Add(new ResourceNode { Name = label, Id = id, Children = children });
            }
            else                                 // IMAGE_RESOURCE_DATA_ENTRY leaf
            {
                int leaf = RvaToOffset(resBaseRva + offField);
                if (leaf < 0 || leaf + 16 > _f.Length) continue;
                uint dataRva = _f.ReadU32(leaf + 0);
                uint size = _f.ReadU32(leaf + 4);
                uint codePage = _f.ReadU32(leaf + 8);
                // Clamp the declared size to what's actually readable at the data RVA (a truncated/corrupt
                // entry can claim more bytes than exist), so the reported size never exceeds the backing.
                int dataOff = RvaToOffset(dataRva);
                int avail = dataOff >= 0 ? Math.Max(0, _f.Length - dataOff) : 0;
                var data = new ResourceDataEntry(dataRva, ImageBase + dataRva, (int)Math.Min(size, (uint)avail), codePage);
                nodes.Add(new ResourceNode { Name = label, Id = id, Data = data });
            }
        }
        return nodes;
    }

    /// <summary>Read an IMAGE_RESOURCE_DIR_STRING_U (WORD length + UTF-16 chars) at a resource-relative offset.</summary>
    private string? ReadResString(uint resBaseRva, uint offset)
    {
        int off = RvaToOffset(resBaseRva + offset);
        if (off < 0 || off + 2 > _f.Length) return null;
        int len = _f.ReadU16(off);
        var sb = new StringBuilder(len);
        for (int i = 0; i < len && off + 2 + i * 2 + 2 <= _f.Length; i++)
            sb.Append((char)_f.ReadU16(off + 2 + i * 2));
        return sb.ToString();
    }

    private static string LangName(uint id)
    {
        if (id == 0) return "Neutral";
        try { return $"{id} ({CultureInfo.GetCultureInfo((int)id).Name})"; }
        catch { return $"#{id}"; }
    }

    private void Validate()
    {
        if (_f.Length < 0x40 || _f.ReadByte(0) != (byte)'M' || _f.ReadByte(1) != (byte)'Z')
            throw new BinaryFormatException("Not a valid MZ/DOS image.");
        if (_peHeader <= 0 || _f.Length < 0x100 || _peHeader > _f.Length - 0x100)
            throw new BinaryFormatException("Invalid PE header offset.");
        if (_f.ReadU32(_peHeader) != 0x00004550)
            throw new BinaryFormatException("Missing 'PE\\0\\0' signature.");
        ushort magic = OptMagic;
        if (magic != 0x10B && magic != 0x20B)
            throw new BinaryFormatException($"Unsupported optional header magic 0x{magic:X}.");
        if (Machine is not (0x014C or 0x8664 or 0xAA64))
            throw new BinaryFormatException($"Unsupported PE machine 0x{Machine:X}.");
        if ((Machine == 0x014C) != (magic == 0x10B))
            throw new BinaryFormatException("PE machine and optional header bitness disagree.");
        if (SizeOfOptionalHeader < (Is64Bit ? 112 : 96) || !_f.InBounds(OptHeader, SizeOfOptionalHeader))
            throw new BinaryFormatException("Truncated PE optional header.");
        if (!_f.InBounds(SectionTableOffset, NumberOfSections * 40))
            throw new BinaryFormatException("Truncated PE section table.");
    }
}
