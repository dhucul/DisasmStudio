// Configure a structural code/data comparison without decompiler-based analysis.
// @category DisasmStudio

import ghidra.app.script.GhidraScript;

import java.util.List;

public class ConfigureCodeDataAnalysis extends GhidraScript {
    @Override
    protected void run() {
        var options = getCurrentAnalysisOptionsAndValues(currentProgram);
        for (String option : List.of("Decompiler Switch Analysis", "Decompiler Parameter ID",
                "Windows x86 PE Exception Handling", "Windows x86 PE RTTI Analyzer", "Function ID")) {
            if (options.containsKey(option)) {
                setAnalysisOption(currentProgram, option, "false");
                println("Disabled " + option);
            }
        }
    }
}
