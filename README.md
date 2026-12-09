# DisasmStudio

A Binary Ninja–style disassembler and user-mode debugger for Windows — soft, dark, high-DPI WPF.
Loads PE / ELF / Mach-O / raw binaries, disassembles x86/x64, ARM / Thumb / AArch64, and Intel 8051 firmware, and decompiles managed .NET
assemblies to C#. It presents linear, control-flow graph, call-graph, decompiler, and hex views with
the usual reverse-engineering side panels and fluid navigation. Built to stay crisp on 4K/5K monitors
and responsive on large files.

## Release 2.38.20

The Windows x64 installer is `DisasmStudio-Setup-2.38.20.exe`. It bundles the .NET runtime and both
the x86 and x64 managed-debug hosts. Local builds place it in `installer/Output/`.

- **Disassembly.** Raw x86 and x64 images retain their entry function at address zero. ELF Thumb entry points and function symbols resolve to the instruction address. 8051 branches use the CPU address of the first byte when loading at a nonzero base.
- **File loading.** The loader rejects inconsistent ELF table headers, unsupported ELF machine and class combinations, and conflicting Mach-O CPU and header widths.
- **Hex view and search.** Sparse rows show readable bytes after gaps. Selection and navigation handle unaligned bases and high addresses. Exact byte searches reuse matching prefixes across read windows.
- **Image lifetime.** Replacing a document waits for outstanding analysis and managed metadata readers before releasing the old image.

### Previous release 2.38.19

- **Binary analysis.** PE exports include ordinal-only entries, and ELF symbols defined at address zero are preserved.
- **Headless CLI.** Raw 8051 input defaults to base zero. Unsupported 8051 decompilation and emulation return an error.
- **Patching and snapshots.** Range reads stay consistent during edits, and invalid snapshot layouts are rejected before writing.

### Previous release 2.38.18

- **Native debugger.** Stack walking now recognizes calls at the start of a readable page. Ending a function
  capture restores the previous exception setting. The capture panel reports a log path only while the file is open.
- **Desktop UI.** Single-stepping emits one running notification per step. Resource previews honor text
  byte-order marks and show the raw bytes of truncated string-table entries. The string editor checks that
  the encoded replacement fits the existing allocation.

## Features

- **Formats:** PE (`.exe`/`.dll`), ELF (32/64-bit, x86/x64 **and ARM/AArch64**, with PLT/GOT dynamic
  imports and a program-header fallback for stripped binaries), **Mach-O** (`.dylib`/executables, thin
  and fat/universal, including x86_64 and arm64), and raw/flat blobs
  (shellcode, dumps) at a chosen base address — all behind one `IBinaryImage` abstraction.
- **Objective-C:** a Mach-O's `__objc_*` metadata is parsed into an **Obj-C** side tab (classes → instance
  and class methods, double-click to jump to the IMP), and every method's `-[Class sel]` / `+[Class sel]`
  name is attached at its IMP so it labels the disassembly. Handles classic, relative/"small" method lists
  and modern arm64(e) `LC_DYLD_CHAINED_FIXUPS` pointer rebasing.
- **Firmware images:** opening a headerless blob sniffs it for x86 firmware layouts and, crucially,
  finds the **entry point** (which is almost never offset 0). A BIOS / UEFI SPI-flash image is
  recognised by its **reset vector** — execution begins 16 bytes below the top of the image
  (`0xFFFFFFF0`, or `0xFFFF0` for a small legacy BIOS shadowed into the F-segment) — and the image is
  mapped so that lands at its architectural address; a PCI **option ROM** (`55 AA`) enters its INIT
  routine at offset 3. The reset/init jump is decoded in 16-bit real mode to resolve the boot entry,
  corroborated by Intel Flash Descriptor and UEFI firmware-volume (`_FVH`) signatures, and the open
  dialog pre-fills the base, bitness (now incl. 16-bit real mode) and entry — all editable. Detected
  landmarks (`reset_vector`, `boot_entry`, firmware-volume bases) seed analysis and name the listing.
- **ARM / Thumb / AArch64:** a raw blob can be opened as **ARM (A32)**, **Thumb/Thumb-2**, or
  **ARM64 (A64)** — the route for embedded-controller firmware (e.g. an optical-drive MediaTek/Renesas
  dump), which is ARM, not x86. A byte-frequency sniff (`push {…,lr}`/`bl` density) pre-selects the
  instruction set in the open dialog. Recursive-descent analysis
  (from the entry, symbols, and discovered prologues) that separates code from the literal pools ARM
  interleaves with it; the same linear listing, CFG graph, hex view, cross-references and string scan
  work as for x86. The ARM lifter produces IL and pseudo-C for common integer instructions, loads, stores,
  and branches, including Thumb IT predication. Instructions with unmodeled semantics carry through as
  assembly. Some recognized encodings are displayed as `.inst` with a mnemonic hint when operand formatting
  is unavailable. An image uses one instruction set throughout. Table branches (`tbb`/`tbh`/`ldr pc,[…]`) can
  remain unresolved.
- **Intel 8051 / MCS-51:** raw microcontroller firmware can be opened as 8051 code and analyzed with a
  built-in decoder and architecture-specific recursive descent. Direct calls/jumps, functions, labels,
  cross-references, strings, and SFR/register operands feed the same listing, call graph, search, and
  headless-analysis paths. CFG recovery, the x86-only decompiler, patch assembler, debugger, and
  devirtualizer remain unavailable for 8051 images.
- **Linear view:** a custom, virtualized listing that decodes and formats only the rows on screen,
  so it scrolls smoothly over multi-million-instruction images. Soft syntax colouring, named branch
  targets (`sub_`/`loc_`/imports/exports), inline string comments, and a branch-arrow gutter.
- **Code and data in the listing.** Analysis follows control flow from known entry points and uses
  jump tables, code pointers, and function prologues to discover additional code. The listing labels
  recognized pointer tables and alignment padding, and preserves overlapping instruction starts reached
  by real branches. An *unreached decode candidate* marks bytes that decode as an instruction but have
  no recovered control-flow path. Those bytes may be inline data.
- **Optional sections (resources, header, data) — IDA-style:** by default only code lands in the
  listing. When you open a file (or later, from the **Sections** panel) you can fold any non-executable
  section — `.rsrc`, `.data`, `.rdata`, `.reloc`, `.pdata` — and the **PE header** into the linear view,
  where they render as data (`db`/`dd`/`dq` and recognised strings) in address order, just like IDA.
  The choice is per-section, remembered in the `.dsproj`, and toggling a section re-analyses in place.
- **Resource browser:** a **Resources** side tab parses the PE resource directory (`.rsrc`) into the
  familiar type → name/id → language tree. Selecting a leaf previews it by type — manifests/HTML as
  text, **version info** as parsed file/product versions + string fields, **string tables** decoded,
  and **bitmaps/icons** rendered as images (the packed DIB is wrapped into a BMP/ICO for display);
  anything else falls back to a hex dump. *Save resource…* writes the raw bytes, and double-clicking a
  leaf navigates the other views to its address.
- **Graph view:** per-function control-flow graph — basic-block cards of coloured instructions with
  colour-coded edges (taken / fall-through / jump / switch-case). Pan (drag), zoom (Ctrl+wheel),
  fit-to-view. The graph and linear listing stay **two-way synced on the highlighted instruction** —
  selecting a line in either view highlights and scrolls to the same instruction in the other, in both
  static browsing and during a debug run (the same way both views follow the IP on a breakpoint).
- **Call graph:** a lazy whole-program callers/callees tree built from static call cross-references.
  Re-root it at the current function, follow navigation automatically, or switch it to live edges
  collected by function capture.
- **Decompiler (multi-level IL + Pseudo-C):** a per-function decompiler in the Binary Ninja mold,
  shown in a *Decompiler* tab with a Low IL / Medium IL / High IL / Pseudo-C selector. **Low IL**
  lifts each instruction to register/memory/flag semantics (flags handled as deferred conditions so a
  `cmp`/`jcc` pair becomes `a < b`); **Medium IL** promotes constant stack slots to named locals/args,
  elides prologue/epilogue and stack-pointer bookkeeping, forward-substitutes and constant-folds
  expressions, drops dead stores (CFG liveness), and recovers call arguments (x64 register convention,
  reusing the API annotations); **High IL** recovers structured control flow — `if`/`else`,
  `while`, `switch`, `break`/`continue` — using dominators for loops and post-dominators for
  conditional merges, falling back to `goto`/labels on irreducible code so it is never wrong; and
  **Pseudo-C** renders that as C with a best-effort signature, local declarations and call sites.
  Built lazily on a background thread and cached per function; instructions outside the lifted x86/x64
  subset degrade to a faithful `__asm(...)` line. Click any line to sync the other panes; double-click
  a call to follow the callee. Every tab also draws **branch-connector arrows** (each jump linked to the
  line carrying its target; a toggled `if`/`while` linked to its merge point) and supports **Toggle jump**
  (Space / right-click) to flip a conditional branch — green = taken, red = not-taken — sharing one mark
  set with the linear and graph views. Best-effort by design — the IL tiers are the most reliable,
  structured C the most ambitious.
- **Jump-table (switch) recovery:** indirect `jmp`s that dispatch through a jump table are resolved
  statically — recovering the table base (`lea`/displacement), the case count (`cmp` bound), and the
  entries from the binary's data. Handles absolute-pointer tables (`jmp [base+idx*8]`, x64/x86) and
  MSVC/GCC RVA-offset tables (`mov [tab+idx*4]; add; jmp reg`). Case targets become real CFG edges +
  `loc_` labels, and the `jmp` is annotated `; switch (N cases)`. True dynamic dispatch (vtables,
  function pointers) is left indirect, as it should be.
- **Hex view:** on-demand, virtualized over the whole address space; **editable** — type hex over the
  caret byte (edited bytes highlighted). String/Search results are rescanned from the patched bytes after
  an edit, so those panels do not retain the original text.
- **Editable strings:** select an ASCII or UTF-16LE row in **Strings** and press **F2** (or right-click →
  *Edit string…*) to replace it in place. Equal-length or shorter text is supported; shorter replacements
  are NUL-padded, participate in Ctrl+Z and *Save Patched As…*, and live-debug rows can be edited in the
  stopped process as an explicitly memory-only change.
- **Patching (x86/x64):** right-click an instruction → *Patch…* to assemble a replacement (`nop`,
  `jmp 0x…`, `mov eax, 1`, branches, simple ALU/mov ops) with the built-in patch assembler, or NOP it out; raw hex
  bytes are also accepted. Patches cover whole instructions and NOP-pad the remainder to stay aligned.
  Edits are an in-memory overlay seen everywhere; a patch re-decodes only the changed region and
  splices it into the linear index (no full re-sweep — milliseconds, not seconds), with Ctrl+Z undo.
  *Save Patched As…* writes a new binary.
- **Windows API awareness (IDA/BN-style):** a bundled database of ~100 common Win32 prototypes
  annotates each API call site with the function's parameters and, where it can prove them, the
  argument *values* — recovered by a short backward scan of the registers (x64 rcx/rdx/r8/r9, plus
  x64 stack args at `[rsp+0x20+…]`) or stack pushes (x86) feeding the call. Integer arguments are
  decoded into symbolic constants: access masks (`FILE_ACCESS`, `PROCESS_ACCESS`, `REGSAM`,
  `TOKEN_ACCESS`, `FILE_MAP`), share modes, page protections (`PAGE_*`), allocation types (`MEM_*`),
  creation dispositions, and file flags/attributes (`FILE_FLAG_*`/`FILE_ATTRIBUTE_*`). e.g.
  `RegOpenKeyExW(hKey, lpSubKey=L"Software\\…", samDesired=KEY_READ)`,
  `VirtualAlloc(…, flAllocationType=MEM_COMMIT, flProtect=PAGE_EXECUTE_READWRITE)`. Shown inline in
  both linear and graph views.
- **No-return analysis:** a conservative interprocedural fixpoint recognises known termination APIs
  and runtime routines, traps, infinite loops, tail calls, and wrappers around functions that cannot
  return. Proven no-return calls terminate CFG blocks, so unreachable fallthrough is excluded from
  graphs, decompilation, and code discovery.
- **Library signatures (FLIRT/FID-lite):** generate relocation-masked prologue signatures from named
  functions. Put DisasmStudio `.sig` files in `signatures` beside the app. Put Hex-Rays FLAIR `.pat`
  files in `signatures/x86` or `signatures/x64` for the matching architecture. Opening a binary applies
  matching names to unnamed functions. FLIRT imports use the text `.pat` format.
- **IL emulation:** emulate one function over the shared Low IL with unknown inputs to resolve constant
  register values, fold always/never-taken predicates, and surface contiguous memory writes such as
  decrypted strings or data. Available from the UI and the headless `emulate` command.
- **Side panels:** Functions, Strings, Imports, Exports, Sections (with per-section "load into listing"
  toggles), Resources (the `.rsrc` tree + preview), and live Cross-references.
- **C++ demangling:** mangled symbol names are demangled to readable signatures throughout (Functions
  list, Exports/Imports, labels) — MSVC names (`?…`) via the OS `UnDecorateSymbolName`, and Itanium
  names (`_Z…`, GCC/Clang/MinGW/ELF) via a built-in demangler. Anything unrecognised is left as-is.
- **Markup and projects:** rename symbols, add comments, define functions, and bookmark addresses from
  the listing, graph, decompiler, or hex view. Save the session as a `.dsproj` (binary reference and
  hash, load options, patches, markup, breakpoints, and view/debug state) and reopen it with *Open
  Project…*; it re-analyzes the binary and reapplies the saved overlay.
- **Export:** *Save ASM…* / *Save C…* on the toolbar write the whole-program disassembly listing
  (`.asm`) or the decompiled C of every function (`.c`); both stream to disk on a background thread
  with a progress bar. Right-click a function in the linear view (*Save function as ASM…*) or the
  decompiler (*Save function as C…*) to export just that one. The C save offers two flavours via the
  dialog's file-type box: **readable** Pseudo-C, or **compilable** C — a self-contained translation
  unit (generated preamble declaring the registers as integer globals, typed pointer casts, an
  indirect-call helper, forward prototypes) that compiles under MSVC (`cl /c`). It's an approximation
  for inspection/tweaking, not a faithful rebuild.
- **Debugger (x86/x64, live):** launch the loaded PE under the debugger, or *Attach…* to a running
  process picked from a **filterable list** (pid, name, arch, window title, image path). Attaching
  **does not require a file to be open** — with no binary loaded the debugger analyzes the process's own
  image (dumped from memory) so the disassembly, functions, strings and xrefs appear; with a binary open
  its static analysis is rebased onto the process instead. The disassembly shows **live process memory**
  (so packed/self-modifying code is shown as it executes), with the current instruction highlighted and
  followed. Run/Continue (F5), Step Into (F7), Step Over (F8), Step Out (Shift+F11),
  **Continue-to-return** (Ctrl+F9 — run on, letting calls run full-speed, and stop *on* the current
  function's `ret`), Pause, Stop,
  **Detach** (stop debugging but leave the program running — all breakpoints and hide-layer patches are
  removed and the debug registers cleared first), and Run-to-cursor; software breakpoints (F2 / gutter)
  and **hardware breakpoints + watchpoints (Dr0–3)** set from the listing's right-click menu (pick
  execute / write / read-write and a 1/2/4/8-byte length). Any breakpoint — software or hardware — can be
  given a **condition**, a **hit count**, and an **enable/disable** toggle via *Edit breakpoint…*: the
  condition is a C-like expression over registers and sub-registers (`rax`, `eax`, `al`, `r8d`), CPU flags
  (`ZF`, `CF`, …), memory dereferences (`[rsp+8]`, `dword [rax]`) and the usual arithmetic/comparison/logical
  operators (e.g. `rcx == 3`, `eax < 0x10 && ZF == 1`), evaluated in-engine when the breakpoint is hit so a
  false condition continues at full speed without surfacing a stop; the hit count breaks on the *N*-th hit,
  at-or-after *N*, or every *N*-th. A bottom panel shows **registers** (editable, with
  x64dbg-style **dereferencing** — `r9 → start`, `rcx → "C:\\…"`), the **stack** and a **memory dump**
  (both dereferenced), the **call stack**, and breakpoints, threads and modules. 32-bit targets are
  debugged from the 64-bit host via WOW64.
- **Managed .NET analysis and debugging:** opening a managed PE shows a namespace/type/member tree,
  recovered **C#**, an IL listing, assembly metadata, and extractable embedded resources/assemblies.
  Run source-level .NET 5+/Core and .NET Framework executables through a
  bitness-matched out-of-process ICorDebug host; set C# line breakpoints, continue/step/restart/detach,
  inspect managed call stacks and locals, and navigate stops back to the decompiled statement. Targets
  requiring administrator rights are handed off to an elevated DisasmStudio instance while preserving
  the project, breakpoints, relevant launch configuration, and working directory.
  C# recovery handles common expressions, calls, branches, switches, and simple exception regions. Complex
  compiler-generated code may appear as explicit control flow, and unsupported method bodies show their original
  IL alongside the C# declaration. The C# view maps both recovered statements and displayed IL to debugger offsets.
- **Function capture (FunCap):** while native debugging, capture one function or all discovered
  functions and log arguments plus optional return values. Capture each function once for broad,
  low-overhead coverage or every call for detail; dereferenced values annotate the listing and observed
  caller/callee edges can replace the static call graph.
- **Execution trace / coverage (◴ Trace):** highlights the code that actually runs. Toggle it on while
  stopped and it plants one-shot breakpoints at every basic-block start of the loaded image; as the
  program runs — and as you step (Into/Over/Out) — executed instructions are tinted green in the linear
  listing. Each block records once, so it self-removes and settles to near-native speed, and the planting
  runs on a background thread so the UI never blocks. Click **◴ Trace** again to stop tracing *without
  pausing* (the breakpoints are lifted as the program runs on); **Clear trace** wipes the highlights,
  which otherwise persist on the static listing for post-run inspection. (For normal debugging, not
  packed/anti-debug targets.)
- **Debug a DLL:** a DLL can't be launched on its own, so pressing Run on a loaded DLL opens a small
  *Debug DLL* dialog that hosts it in an EXE (the way x64dbg uses a loaddll stub). The default host is
  the bitness-matched OS `rundll32.exe`; you can browse to a custom host EXE (e.g. the real consumer
  app) and pass command-line arguments, and optionally pick an exported function to break at. When the DLL
  maps into the host the debugger retargets to it — `ImageBase`/disassembly rebased to the DLL's real
  load address — and breaks at the chosen export (or, by default, the DLL's DllMain), from where everything above (stepping,
  breakpoints, registers, stack) works on the DLL itself.
- **Run to OEP (interactive, no dump):** opening a packed file lands the listing — and the debugger's first
  break — on the *packer stub's* entry point, because that is what the PE header names; the real program isn't
  in memory yet. **▶◎ To OEP** (toolbar, or **Ctrl+F10**) continues past the stub and stops at the **Original Entry Point** with the
  process still live: registers, stack, stepping and breakpoints all work there, nothing is written to disk and
  the target is not terminated (the full **Unpack…** pipeline below is still the tool when you want a *file*).
  It reuses the unpacker's OEP strategies — *Auto* (the x86 ESP-trick, else the section guard), *Section guard*,
  *Section execute breakpoint*, *ESP-trick*, or an address you type — picked from a dropdown beside the button.
  Run (F5) deliberately still stops at the stub first, so it stays inspectable. While the hunt runs your own
  breakpoints are skipped (the count is reported when it lands) so a stub looping through instrumented code
  can still reach the OEP; **Pause** remains the escape hatch and exceptions are never hidden. On arrival it
  offers to **re-analyze from the unpacked process memory** — dumping the live image and running the full
  analyzer over it *seeded at the OEP*, so the listing, functions, strings and cross-references become the real
  program instead of the stub. Opening a file the packer detector flags prompts once for this, together with
  *Hide debugger*, which has to be chosen before Run because the anti-anti-debug layer installs at the loader
  breakpoint. Two honest caveats: a target that isn't really packed has no OEP, so the guard just catches the
  first cross-section jump (the prologue check says so); and while the section guard is armed, a breakpoint
  inside a not-yet-executed section surfaces as the OEP, because the NX fetch fault beats the `int3`.
- **Generic unpacker (run-to-OEP → dump → rebuild imports):** for packed/compressed executables, the
  **Unpack…** toolbar button runs the target under the debugger, automatically stops at the **Original
  Entry Point** (an *Auto* strategy: the x86 ESP-trick, then NX/execute section breakpoints — the original
  sections are made non-executable so only the OEP code fetch faults, never the stub's decompression writes;
  or a manual OEP), then **dumps the unpacked image from memory**, **reconstructs the Import Address Table**
  (ImpRec/Scylla-style — resolving each IAT slot against the live modules' export tables and following
  simple redirection stubs), fixes the entry point, and writes a clean, re-analyzable PE you can reopen in
  place. The **section layout is tidied** so the result reads like an ordinary executable rather than
  `UPX0`/`UPX1`/…: the section holding the OEP becomes `.text`, the resource section `.rsrc`, the rebuilt
  imports `.idata`, and the now-dead unpack stub section is **dropped** (its bytes zeroed and the preceding
  section grown over the gap so the layout stays contiguous). A UPX stub usually keeps the **Load Config** the
  loader needs (security cookie / CFG tables) inside itself; that one directory is **relocated** into the
  rebuilt `.idata` and its data-directory repointed, so the stub can still be removed. The rebuilt executable
  also **runs** — the writer resets the `/GS` security cookie, neutralizes the
  Control-Flow-Guard indirect-call pointers, and chooses the right base/relocation strategy (keep ASLR when a
  full relocation table is present, otherwise pin the original base) so a dumped image launches as a fresh
  process (verified end-to-end on UPX-packed and live x86/x64 targets). A packer detector (entropy + section signatures for UPX, ASPack, FSG, PECompact, MPRESS, …) flags
  packed files on open and warns when a code-virtualizing protector (VMProtect/Themida) is detected, since
  those can't be recovered by dumping. Virtualizers are caught structurally too — an RWX high-entropy entry
  stub, a stripped import directory, and odd/duplicated section names — so a build whose `.vmpN` section
  names have been renamed or stripped is still classified as an un-dumpable virtualizer rather than a
  generic "unknown packer." An optional **job-object sandbox** blocks the untrusted target from
  spawning child processes and kills it on close (process-level containment only — use a VM for truly
  untrusted samples). Handles both x86 and x64 targets. For aggressively protected targets there is also a
  **Run-free** strategy (no OEP trace — no single-step, hardware watchpoint or section guard) that just runs
  the target and dumps when it settles or faults, plus per-run toggles for the code-modifying parts of the
  hide layer (the ntdll/user32 API hooks, and the rdtsc patch of the target's own code) so you can tell
  whether the *debugger* is what a self-CRC / anti-hook protector is detecting. When a run dies, the failure
  is **localized**: the fault site is reported with its module + offset, the faulting instruction
  disassembled from live memory, the registers, and — for an access violation — exactly what address it
  tried to read/write/execute and that page's state, and the (partially) decrypted image is **dumped at the
  fault** for offline inspection. Run-free also takes an entry snapshot and a few short timed memory snapshots
  before the final settle dump so you can compare section entropy over time and see whether a VM body ever becomes less opaque
  before an anti-debug self-crash; when probes exist the unpack dialog surfaces the lowest-entropy one through
  **Devirt best probe**.
  If no snapshot exposes a static dispatcher, the **Trace VM loop/handlers** strategy single-steps a bounded
  execution window and writes a `.vmtrace.txt` report with hot indirect dispatch sites, concrete runtime
  handler targets, and short handler-body samples. This is trace-based recovery evidence, not a restored
  native-code unpack.
- **Static VMProtect output-unpack (no run, no debugger):** VMProtect's optional *Pack the Output File* compresses
  the original sections with LZMA and leaves a `PACKER_INFO` table of `{SrcRVA, DstRVA}` block descriptors (entry [0]
  points at the shared 5-byte LZMA props); a tiny runtime stub replays those blocks at load. The **Static** strategy in
  the Unpack dialog reconstructs the same image *statically* — it lays the raw sections into a virtual-address buffer,
  locates `PACKER_INFO` by matching the RVAs of the virtual-only decompression-target sections, and LZMA-decompresses
  each block into place — so it **sidesteps the anti-debug wall entirely** (nothing is executed). The dialog auto-detects
  the packed-output layout on open and pre-selects this strategy. It undoes *compression only*: virtualized functions
  stay as VM bytecode, the IAT is left as the packer wrote it, and the entry point remains the stub — but it recovers all
  the non-virtualized native code and hands the `Devirt…` engine a decompressed image without needing a runtime dump.
  The LZMA decoder is a self-contained port of the public-domain 7-Zip SDK (no new dependency). Handles x86 and x64.
- **Non-invasive dump (no debugger — for anti-debug protectors):** when a protector's anti-debug defeats even a
  clean user-mode debugger (the case the unpacker's Run-free/hide-layer tools can only *diagnose*), the
  **Dump Process…** toolbar action snapshots a process's main image to a clean PE **without attaching a debugger
  at all** — so every `IsDebuggerPresent` / debug-port / debug-object check passes and the program self-decrypts —
  then opens it read-only (`OpenProcess` with `PROCESS_VM_READ`), enumerates its modules, optionally freezes its
  threads (`NtSuspendProcess`) for a consistent snapshot, and runs the **same dump → IAT-rebuild → clean-PE
  pipeline** as the unpacker (shared `MemoryImageDump`). A passive cross-process reader is not "being debugged",
  so the protector can't detect it; there is no OEP trace, so the PE header's entry is used as a best-effort OEP,
  and the dump reports the largest code section's entropy as a decryption indicator. Two ways to drive it:
  **Attach** to a target you launched separately and pick it by PID, or **Launch and watch**, where the tool
  starts the target itself (still no debugger — created `CREATE_SUSPENDED`, optionally in a kill-on-close job
  sandbox, then resumed) and watches from the very first instruction. Either way the built-in **auto-timing**
  watch picks the moment: it polls the target's largest code section and dumps once that region has stopped
  changing (the unpack/decrypt stub has finished writing it) and either looks decrypted or the app has gone
  input-idle — falling back to the current state on a timeout (and dumping a fully-quiescent-but-still-high-entropy
  image too, so a virtualizer doesn't just wait out the clock). Merely packed/encrypted code is recovered as real
  bytes; *virtualized* code stays virtualized — feed such a dump to the **Devirt…** engine.
- **Anti-anti-debug ("Hide debugger"):** a ScyllaHide-style layer (toolbar checkbox; always on during
  *Unpack*) that hides the debugger from a target's detection checks. Applied at the loader breakpoint —
  before the program's own code runs — it normalizes the PEB (`BeingDebugged`, the `NtGlobalFlag` heap-debug
  bits, and the process heap's `Flags`/`ForceFlags`) and installs silent hooks on the ntdll routines
  protectors query — `NtQueryInformationProcess` (`ProcessDebugPort`/`DebugObjectHandle`/`DebugFlags`),
  `NtSetInformationThread` (`ThreadHideFromDebugger`), and `NtQuerySystemInformation`
  (`SystemKernelDebuggerInformation`) — emulating a clean "not debugged" result, and defeats the
  close-invalid-handle trick. It also masks the debug registers from `NtGetContextThread` (so hardware
  breakpoints are invisible to self-inspection) and preserves them across `NtSetContextThread` (so the target
  can't clear them), and feeds a slow synthetic clock to the timing functions
  (`GetTickCount`/`GetTickCount64`/`QueryPerformanceCounter`/`GetSystemTimeAsFileTime` and the `Nt*`
  equivalents) so single-step/breakpoint slowdowns don't show up as a time delta. It even intercepts the
  `rdtsc`/`rdtscp` instructions themselves — found by disassembling the target's code (skipping packed/
  high-entropy sections so it never corrupts compressed data) and emulated from the same synthetic clock.
  Works for x86 and x64 targets.
- **Navigation:** double-click to follow a call/branch, Back/Forward history, Ctrl+G go-to-address,
  and an address box. Open a file from the command line (`DisasmStudio <path>`) or via *Open…*.
- **Headless CLI:** use the same loader and analysis engine without WPF through `analyze`, `disasm`,
  `decompile`, `callgraph`, `siggen`, and `emulate` verbs. Commands support raw-image architecture/base/
  entry options, per-function output, JSON where appropriate, and atomic `--out` file writes; run
  `DisasmStudio help` for the complete option list.
- **Help:** a *Help ▾* toolbar menu with a grouped keyboard-shortcut reference (also opened with **F1**) —
  covering the debugger, navigation, and the linear / hex / graph / decompiler views — and an *About* box
  (name, version, feature overview, runtime).
- **High-DPI:** per-monitor-v2 aware; DPI-correct text and pixel-snapped lines that re-render sharply
  when moved between displays of different scale.

## Layout

```
src/
  DisasmStudio.Core/     engine (no WPF): Formats/, Disasm/, Analysis/, IL/, Export/
  DisasmStudio.Debug/    live debugger: Win32 debug-loop interop, breakpoints, live image/disasm, dereference
  DisasmStudio.Managed/  .NET metadata, C#/IL decompilation, managed resources
  DisasmStudio.ManagedDebug/ shared app ↔ managed-debug-host IPC contracts
  DisasmStudio.ManagedDbgHost/ bitness-matched out-of-process ICorDebug host
  DisasmStudio.Wpf/      UI: custom controls, Catppuccin Frappé theme, view-models
tests/
  DisasmStudio.Core.Tests/ analysis, decoding, and native debugger regression tests
  DisasmStudio.Wpf.Tests/  desktop UI and debugger session integration tests
installer/               self-contained win-x64 publish + Inno Setup packaging
```

Analysis runs on a background thread: format/architecture-specific code discovery builds the instruction
index, cross-references, and call/branch targets; no-return propagation, name/signature resolution, and
function recovery follow. Per-function CFGs, the whole-program call graph, and decompiler output are
built lazily when requested, keeping huge files fast.

## APIs & libraries

DisasmStudio uses architecture decoders, the Windows debugging and symbol APIs, and the .NET base class library.

**x86/x64 decoding and encoding** — the decoder, Intel-syntax formatter, operand model and patch assembler
live in `DisasmStudio.Core`. The checked-in x86 encoding table is generated by `tools/import-x86-encodings.py`
from [pinned AsmJit and Intel XED instruction data](src/DisasmStudio.Core/Disasm/X86Encodings.LICENSE.txt).
The 64-bit decoder recognizes Intel APX REX2 and extended EVEX encodings, including R16–R31,
new data destinations, conditional compare/test, stack-pair instructions, and JMPABS.

To regenerate the table, run `mfile.py just-prep` in the pinned XED checkout, then export the decoder database
with `python pysrc/xed_to_db.py --xed-dgen=obj/dgen --out=xed-db.json`. Pass the AsmJit JSON, the
`X86Encodings.tsv` and `X86/Mnemonic.cs` paths, and `--xed xed-db.json` to the repository generator.

**ARM-family decoding** — `DisasmStudio.Core` contains the decoder, operand model, and lifter for ARM, Thumb,
and AArch64. The checked-in encoding index is generated by `tools/generate-arm-encodings.py` from the
BSD-licensed [Arm AARCHMRS 2025-06 instruction data](https://kernel.googlesource.com/pub/scm/linux/kernel/git/maz/AARCHMRS/+/a4c920e0d9c10b6a1adc6202b59ea4be4e45dfe4).
The Intel 8051 decoder is also built into `DisasmStudio.Core`.

**Managed analysis** — reads ECMA-335 metadata and CIL with the .NET PE reader and a decoder maintained in this repo.
The C# and IL views inspect the target as data without loading or executing its code.

**Managed debugging** — `DisasmStudio.ManagedDbgHost` calls ICorDebug through interop maintained in this repository.
It uses Microsoft DbgShim for .NET Core runtime startup and the Windows CLR hosting API for .NET Framework.
The installer ships self-contained x86 and x64 hosts so the debugger host always matches the target's
bitness and does not require a separately installed .NET runtime.

**Win32 debugging API (`kernel32.dll`, P/Invoke in `DisasmStudio.Debug/Native.cs`)** — the native live
debugger. Called only on Windows; 32-bit (WOW64) targets use the `Wow64*` context entry points.

| Function | Used for |
| --- | --- |
| `CreateProcessW` (`DEBUG_ONLY_THIS_PROCESS`) | Launch the target under the debugger |
| `DebugActiveProcess` / `DebugActiveProcessStop` | Attach to / detach from a running process by PID |
| `DebugSetProcessKillOnExit` | Keep an attached process alive after we detach |
| `WaitForDebugEvent` / `ContinueDebugEvent` | The debug-event loop — stops, exceptions, thread/module load |
| `DebugBreakProcess` | Inject a break for *Pause* |
| `ReadProcessMemory` / `WriteProcessMemory` | Read live memory (disasm, dump, stack) and write breakpoint / patch bytes |
| `VirtualProtectEx` | Make a code page writable to plant / restore an `int3` (`0xCC`) |
| `VirtualQueryEx` | Page state and protection (is an address committed / executable) |
| `FlushInstructionCache` | Flush the i-cache after writing breakpoint or patch bytes |
| `GetThreadContext` / `SetThreadContext` | Read / write x64 registers, the trap flag, and Dr0–7 |
| `Wow64GetThreadContext` / `Wow64SetThreadContext` | The same for a 32-bit (WOW64) target |
| `IsWow64Process` | Detect a 32-bit target so the right context is used |
| `TerminateProcess` | Stop a launched debuggee |
| `K32GetModuleFileNameEx` | Resolve a loaded module's path (modules panel, names) |
| `CloseHandle` | Release process / thread / file handles |

**`dbghelp.dll` — `UnDecorateSymbolName`** — demangles MSVC C++ names (`?…`) to readable signatures. Itanium
names (`_Z…`, GCC/Clang/MinGW/ELF) are demangled by a built-in demangler instead
(`DisasmStudio.Core/Analysis/Demangler.cs`).

**.NET base class library:**
- **`System.IO.MemoryMappedFiles`** — the on-disk binary is read through a read-only memory-mapped view
  (`MappedFile`), so only the pages actually touched fault into RAM and a multi-hundred-MB target never sits
  on the managed heap.
- **`NativeMemory.AlignedAlloc` + `Marshal`** — the x64 `CONTEXT` must be 16-byte aligned for
  `GetThreadContext`; registers are read/written through `Marshal` at fixed offsets (`ThreadContextAccess`).
- **`System.Text.Json`** — `.dsproj` projects and the exception-filter policy
  (`%AppData%\DisasmStudio\exceptions.json`) are serialized with it.
- **WPF (`PresentationFramework` / `WindowsBase`)** — the UI: the custom virtualized controls, the dark
  theme, and per-monitor-v2 high-DPI handling.

## Build & run

From the repository root on Windows x64, use the .NET 10 SDK to build and launch the desktop app.

```powershell
dotnet build DisasmStudio.slnx -c Debug
dotnet run --project src/DisasmStudio.Wpf
```

To open a file on startup, pass its path after `--`.

```powershell
dotnet run --project src/DisasmStudio.Wpf -- C:\Windows\System32\notepad.exe
```

### Run the tests

Run the solution to exercise both the core and WPF suites, including native and managed debugger
sessions that launch the project's own test executable.

```powershell
dotnet test DisasmStudio.slnx -c Release -m:1
```

For 2.38.18, all 1,544 Release tests passed (1,469 core and 75 WPF). Measured branch coverage was
46.48% across the six production assemblies, 20.46% in the native debugger, and 17.82% in the WPF app.

### Build the installer

The 2.38.20 installer uses Inno Setup 7. Pass its compiler path to the build script.

```powershell
.\installer\build-installer.ps1 -Iscc "$env:ProgramFiles\Inno Setup 7\ISCC.exe"
```

With Inno Setup 6 in a standard install location, run `.\installer\build-installer.ps1` without arguments.
The script publishes the app and both managed-debug hosts, checks the payload for the removed Iced,
ClrDebug, Capstone, and ILSpy libraries, then compiles the setup executable in `installer/Output/`.

## Scope

The native live debugger and patch assembler target Windows PE x86/x64; ARM/AArch64 and 8051 support is
currently static analysis only. Managed debugging is source-level and limited to runnable .NET 5+/Core
and .NET Framework executables. Out of scope (for now): kernel/remote debugging, time-travel,
scripting/plugins, mixed-mode debugging, automatic ARM↔Thumb switching, and PDB symbol servers. Native
call stacks use a best-effort frame/return-address heuristic (no full `.pdata` unwind yet), and native
symbols come from the app's analysis, signature matching, and demanglers rather than a symbol server.

### Devirtualization (experimental foundation)

`DisasmStudio.Core/Devirt/` is the start of a VM-protector devirtualizer (VMProtect/Themida-class). Given a
**decrypted** image it discovers the VM entry/dispatcher/handler table, classifies each handler's stack-VM
semantics, decodes the bytecode the VIP walks, and lifts it back into the shared IR so the existing
`Structurer` + Pseudo-C emitter render readable C — no separate renderer. It is honest about its limits,
returning `NoVmFound` / `ImageEncrypted` / `UnsupportedVm` / `PartialRecovery` rather than guessing. This is a *foundation*,
proven end-to-end on a synthetic stack VM (the engine and a built-in `Synthetic/SyntheticVm` are exercised
by the `.smoke_devirt` harness); it is **not** a complete devirtualizer. The toolbar's **Devirt...** action
runs the experimental engine on the current image, and unpacker failures with a fault snapshot enable
**Devirt snapshot** so the RVA-indexed memory dump is analysed at the runtime image base. Deferred: real VMProtect/Themida
version-specific handler signatures and deobfuscation, VIP decryption schedules, multi-entry whole-program
recovery, and — the gating prerequisite for real samples — obtaining a decrypted dump past a
protector's anti-debug (virtualized code is only present, decrypted, at runtime).

The decrypt-dump prerequisite is the hard part: a well-hardened VMProtect build can detect even a *clean*
user-mode debugger (one with no breakpoints, single-stepping, hardware watchpoints, code patches or
detectable hooks) and quietly sabotage itself before it ever decrypts — defeating that is its own
research effort (deep per-check tracing, or kernel-level hiding) and is out of scope here. The unpacker's
Run-free mode, hide-layer toggles and fault localization (above) are the tools for *diagnosing* how far a
given sample gets; they do not promise to beat a top-tier protector's anti-debug.
