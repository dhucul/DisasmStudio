using DisasmStudio.Core.Analysis;
using System.Collections.Generic;
using System.IO;

namespace DisasmStudio.Core.Devirt.Synthetic;

/// <summary>
/// A tiny but realistic x86 stack VM, used to prove the devirtualization pipeline end-to-end without a real
/// (encrypted, anti-debug-protected) VMProtect sample. It assembles — with the built-in patch encoder — a real entry
/// stub, a dispatcher (<c>movzx eax,[esi]; inc esi; jmp [eax*4+TABLE]</c>) and 8 handler routines whose
/// native bodies use exactly the canonical stack/VIP patterns <see cref="HandlerClassifier"/> recognises,
/// then lays them out in a PE32 alongside the handler table (<c>.vmtab</c>) and a bytecode program
/// (<c>.vmcode</c>). The image is "decrypted" simply because nothing is encrypted — that is the Phase-1
/// precondition the engine requires. NB: a green test proves the *pipeline + IR reuse*, not real-VMProtect
/// coverage (the synthetic VM and its recogniser share an author).
///
/// VM model (x86): esi = VIP (bytecode pointer), edi = VSP (virtual stack, grows down), ebx = context base
/// (4 vregs). Opcodes index an 8-entry handler table; PUSH_IMM and JZ carry a 4-byte little-endian operand.
/// </summary>
public static class SyntheticVm
{
    public const ulong ImageBase = 0x00400000;
    public const ulong TextVa = ImageBase + 0x1000;   // entry stub + dispatcher + handlers
    public const ulong TableVa = ImageBase + 0x2000;  // 8 handler VAs (dword each)
    public const ulong VmCodeVa = ImageBase + 0x3000; // bytecode program
    public const ulong VStackTop = ImageBase + 0x8000;// runtime-only (never executed)
    public const ulong ContextVa = ImageBase + 0x9000;// runtime-only
    public const int HandlerCount = 8;

    // Opcode byte -> handler index (also the handler-table slot).
    public const byte OP_PUSH_IMM = 0;   // + imm32
    public const byte OP_PUSH_V0 = 1;
    public const byte OP_POP_V0 = 2;
    public const byte OP_ADD = 3;
    public const byte OP_MUL = 4;
    public const byte OP_CMP_LT = 5;
    public const byte OP_JZ = 6;         // + targetVipVa32
    public const byte OP_VM_EXIT = 7;

    /// <summary>Assemble a program into bytecode. Labels let JZ target a later instruction by its VIP VA.</summary>
    public sealed class VmAsm
    {
        private readonly List<byte> _b = [];
        private readonly List<(int Offset, int Label)> _fixups = [];
        private readonly Dictionary<int, int> _labelOffset = [];
        private int _nextLabel;

        public ulong BaseVa { get; }
        public VmAsm(ulong baseVa = VmCodeVa) => BaseVa = baseVa;

        private void Imm32(uint v) { _b.Add((byte)v); _b.Add((byte)(v >> 8)); _b.Add((byte)(v >> 16)); _b.Add((byte)(v >> 24)); }

        public VmAsm PushImm(int v) { _b.Add(OP_PUSH_IMM); Imm32((uint)v); return this; }
        public VmAsm PushV0() { _b.Add(OP_PUSH_V0); return this; }
        public VmAsm PopV0() { _b.Add(OP_POP_V0); return this; }
        public VmAsm Add() { _b.Add(OP_ADD); return this; }
        public VmAsm Mul() { _b.Add(OP_MUL); return this; }
        public VmAsm CmpLt() { _b.Add(OP_CMP_LT); return this; }
        public VmAsm VmExit() { _b.Add(OP_VM_EXIT); return this; }

        public int NewLabel() => _nextLabel++;
        public void Mark(int label) => _labelOffset[label] = _b.Count;
        public VmAsm Jz(int label) { _b.Add(OP_JZ); _fixups.Add((_b.Count, label)); Imm32(0); return this; }

        public byte[] ToBytes()
        {
            foreach (var (off, label) in _fixups)
            {
                uint targetVa = (uint)(BaseVa + (ulong)_labelOffset[label]);
                _b[off + 0] = (byte)targetVa; _b[off + 1] = (byte)(targetVa >> 8);
                _b[off + 2] = (byte)(targetVa >> 16); _b[off + 3] = (byte)(targetVa >> 24);
            }
            return [.. _b];
        }
    }

    /// <summary>Build a runnable-looking PE32 hosting the VM with the given bytecode in <c>.vmcode</c>.</summary>
    public static byte[] BuildVmImage(byte[] bytecode)
    {
        var (text, handlerVas) = AssembleVm();
        var table = new byte[HandlerCount * 4];
        for (int i = 0; i < HandlerCount; i++)
        {
            uint va = (uint)handlerVas[i];
            table[i * 4 + 0] = (byte)va; table[i * 4 + 1] = (byte)(va >> 8);
            table[i * 4 + 2] = (byte)(va >> 16); table[i * 4 + 3] = (byte)(va >> 24);
        }
        return BuildPe(0xA000, 0x1000,
        [
            (".text\0\0\0", 0x1000, text, 0x60000020u),      // CODE | EXECUTE | READ
            (".vmtab\0\0", 0x2000, table, 0x40000040u),      // INITIALIZED_DATA | READ
            (".vmcode\0", 0x3000, bytecode, 0x40000040u),
        ]);
    }

    /// <summary>A plain, un-virtualized EXE (push ebp; mov ebp,esp; pop ebp; ret) — for the NoVmFound test.</summary>
    public static byte[] BuildPlainImage()
    {
        byte[] text = [0x55, 0x89, 0xE5, 0x5D, 0xC3];
        return BuildPe(0x3000, 0x1000, [(".text\0\0\0", 0x1000, text, 0x60000020u)]);
    }

    /// <summary>A PE that the packer detector flags as a virtualizer but whose VM body is opaque/encrypted
    /// on disk (high-entropy, no readable dispatcher) — for the ImageEncrypted test.</summary>
    public static byte[] BuildEncryptedLookalikeImage()
    {
        var body = new byte[0x1000];
        for (int i = 0; i < body.Length; i++) body[i] = (byte)((i * 7 + 13) & 0xFF);  // ~8.0 entropy
        var stub = new byte[0x200];
        for (int i = 0; i < stub.Length; i++) stub[i] = (byte)((i * 11 + 5) & 0xFF);
        return BuildPe(0x4000, 0x1000,
        [
            (".tamCORE", 0x1000, stub, 0x60000020u),         // entry stub (X R), opaque
            (".tamCORE", 0x2000, body, 0xE0000020u),         // RWX high-entropy packed body -> Virtualizer verdict
        ]);
    }

    // ---- x86 assembly of the VM (stub + dispatcher + 8 handlers) ----

    private static (byte[] Text, ulong[] HandlerVas) AssembleVm()
    {
        var code = new List<byte>();
        var handlers = new List<ulong>(HandlerCount);
        ulong dispatch = 0;

        void Bytes(string hex) => code.AddRange(Convert.FromHexString(hex));
        void Address(ulong address)
        {
            for (int i = 0; i < 4; i++) code.Add(unchecked((byte)(address >> (8 * i))));
        }

        void Handler() => handlers.Add(TextVa + (ulong)code.Count);
        void JumpToDispatch()
        {
            var jump = Patcher.Assemble(32, TextVa + (ulong)code.Count, $"jmp 0x{dispatch:X}");
            if (jump.Bytes is null) throw new InvalidOperationException(jump.Error);
            code.AddRange(jump.Bytes);
        }

        // Entry: pushad and initialize the virtual instruction, stack, and context pointers.
        Bytes("60BE"); Address(VmCodeVa);
        Bytes("BF"); Address(VStackTop);
        Bytes("BB"); Address(ContextVa);
        Bytes("EB00");
        dispatch = TextVa + (ulong)code.Count;

        // movzx eax, byte [esi]; inc esi; jmp dword [eax*4 + table]
        Bytes("0FB60646FF2485"); Address(TableVa);

        // PUSH_IMM: mov eax,[esi]; add esi,4; sub edi,4; mov [edi],eax
        Handler();
        Bytes("8B0683C60483EF048907"); JumpToDispatch();

        // PUSH_V0: mov eax,[ebx]; sub edi,4; mov [edi],eax
        Handler();
        Bytes("8B0383EF048907"); JumpToDispatch();

        // POP_V0: mov eax,[edi]; add edi,4; mov [ebx],eax
        Handler();
        Bytes("8B0783C7048903"); JumpToDispatch();

        void BinaryHandler(bool multiply)
        {
            Handler();
            Bytes("8B0783C7048B0F"); // mov eax,[edi]; add edi,4; mov ecx,[edi]
            Bytes(multiply ? "0FAFC8" : "01C1");
            Bytes("890F");           // mov [edi],ecx
            JumpToDispatch();
        }

        BinaryHandler(multiply: false);
        BinaryHandler(multiply: true);

        // CMP_LT: pop right into EAX, read left into ECX, then set and store EDX.
        Handler();
        Bytes("8B0783C7048B0F31D239C10F9CC28917"); JumpToDispatch();

        // JZ: pop the condition, read the bytecode target, and copy it into ESI if the condition is zero.
        Handler();
        Bytes("8B0783C7048B0E83C60485C00F44F1"); JumpToDispatch();

        // EXIT: popad; ret
        Handler();
        Bytes("61C3");
        return (code.ToArray(), handlers.ToArray());
    }

    // ---- minimal PE32 writer (offset == RVA layout, like the .smoke_unpack synthetic builder) ----

    private static byte[] BuildPe(int sizeOfImage, uint headersSize,
        (string Name, uint Rva, byte[] Data, uint Chars)[] sections)
    {
        var b = new byte[sizeOfImage];
        void U16(int o, ushort v) { b[o] = (byte)v; b[o + 1] = (byte)(v >> 8); }
        void U32(int o, uint v) { b[o] = (byte)v; b[o + 1] = (byte)(v >> 8); b[o + 2] = (byte)(v >> 16); b[o + 3] = (byte)(v >> 24); }
        void Ascii(int o, string s) { for (int i = 0; i < s.Length && i < 8; i++) b[o + i] = (byte)s[i]; }

        b[0] = (byte)'M'; b[1] = (byte)'Z';
        int pe = 0x80; U32(0x3C, (uint)pe);
        U32(pe, 0x00004550);                       // "PE\0\0"
        int coff = pe + 4, opt = pe + 24;
        U16(coff + 0, 0x014C);                      // Machine x86
        U16(coff + 2, (ushort)sections.Length);     // NumberOfSections
        U16(coff + 16, 0xE0);                       // SizeOfOptionalHeader
        U16(coff + 18, 0x0102);                     // EXECUTABLE | 32BIT
        U16(opt + 0, 0x010B);                       // PE32 magic
        U32(opt + 16, 0x1000);                      // AddressOfEntryPoint (RVA of .text)
        U32(opt + 28, (uint)ImageBase);             // ImageBase
        U32(opt + 32, 0x1000);                      // SectionAlignment
        U32(opt + 36, 0x1000);                      // FileAlignment
        U32(opt + 56, (uint)sizeOfImage);           // SizeOfImage
        U32(opt + 60, headersSize);                 // SizeOfHeaders
        U16(opt + 68, 3);                           // Subsystem CONSOLE
        U32(opt + 92, 16);                          // NumberOfRvaAndSizes

        int st = opt + 0xE0;
        for (int i = 0; i < sections.Length; i++)
        {
            int s = st + i * 40;
            var (name, rva, data, chars) = sections[i];
            Ascii(s + 0, name);
            U32(s + 8, (uint)data.Length);          // VirtualSize
            U32(s + 12, rva);                       // VirtualAddress
            U32(s + 16, (uint)data.Length);         // SizeOfRawData
            U32(s + 20, rva);                       // PointerToRawData (offset == rva)
            U32(s + 36, chars);
            System.Array.Copy(data, 0, b, (int)rva, System.Math.Min(data.Length, sizeOfImage - (int)rva));
        }
        return b;
    }
}
