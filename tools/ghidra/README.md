# Ghidra code and data cross-check

DisasmStudio's x86/x64 code discovery uses a C# port of the control-flow scheduling in Ghidra 12.2. Fallthrough continues immediately, pending branches run before new seeds, and call targets wait until branch work is drained. The port also adapts Ghidra's memory and defined code-unit checks. Confirmed overlapping entries are represented as separate instruction starts in DisasmStudio's code map. [DisassemblerQueue.java](https://github.com/NationalSecurityAgency/ghidra/blob/8ca9077040cc43cd790babcfccf19475622a3e9a/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/disassemble/DisassemblerQueue.java) · [Disassembler.java](https://github.com/NationalSecurityAgency/ghidra/blob/8ca9077040cc43cd790babcfccf19475622a3e9a/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/disassemble/Disassembler.java) · [Ghidra license](../../src/DisasmStudio.Core/Analysis/GhidraDisassembly.LICENSE.txt)

Use an installed Ghidra and a compatible JDK to compare its code units with a DisasmStudio address review. These tools run outside DisasmStudio and leave undefined bytes distinct from defined data. Ghidra can store a single instruction covering a given byte, so an instruction interior in its listing can still be a legitimate overlapping entry in DisasmStudio.

Run from the repository in PowerShell. Adjust the paths to the installed Ghidra and sample. The project directory must exist and the project name must be available.

```powershell
$scripts = (Resolve-Path tools/ghidra).Path
$project = 'C:\tmp\ghidra-reference'
$export = Join-Path $project 'code-data.tsv'
New-Item -ItemType Directory -Path $project -Force | Out-Null
& 'C:\ghidra_12.2_PUBLIC\support\analyzeHeadless.bat' $project 'DisasmStudioReference' `
    -import 'C:\tmp\i1Profiler.exe' -scriptPath $scripts `
    -preScript ConfigureCodeDataAnalysis.java -postScript ExportCodeData.java $export
python tools/ghidra/CompareCodeData.py $export 'address-review.tsv' 'ghidra-crosscheck.tsv'
```

The pre-script leaves out decompiler, Windows exception and RTTI recovery, and Function ID so the benchmark focuses on the structural listing. The review input requires a hexadecimal `Address` column. The comparison uses `Outcome`, `IDA listing`, and `Original decode` when they are present. Check the headless log for an analysis timeout before treating the export as complete.

The operand-source check in DisasmStudio is an independent C# implementation inspired by Ghidra's instruction-driven reference analysis. [Ghidra 12.2 OperandReferenceAnalyzer](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/Ghidra/Features/Base/src/main/java/ghidra/app/plugin/core/analysis/OperandReferenceAnalyzer.java#L211-L275) · [Ghidra license](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/LICENSE)
