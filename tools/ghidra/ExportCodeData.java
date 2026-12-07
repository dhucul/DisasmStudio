// Export Ghidra's instructions and defined data in executable memory.
// @category DisasmStudio

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.InstructionIterator;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

public class ExportCodeData extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("Supply an output TSV path");
        }

        AddressSet executable = new AddressSet();
        for (var block : currentProgram.getMemory().getBlocks()) {
            if (block.isExecute() && block.isInitialized() && !block.isOverlay()) {
                executable.addRange(block.getStart(), block.getEnd());
            }
        }

        var listing = currentProgram.getListing();
        try (BufferedWriter output = Files.newBufferedWriter(Path.of(args[0]), StandardCharsets.UTF_8)) {
            output.write("Kind\tVA\tLength\n");
            InstructionIterator instructions = listing.getInstructions(executable, true);
            while (instructions.hasNext()) {
                monitor.checkCancelled();
                var instruction = instructions.next();
                writeRow(output, "Code", instruction.getMinAddress().getOffset(), instruction.getLength());
            }
            DataIterator data = listing.getDefinedData(executable, true);
            while (data.hasNext()) {
                monitor.checkCancelled();
                var item = data.next();
                writeRow(output, "Data", item.getMinAddress().getOffset(), item.getLength());
            }
        }
    }

    private static void writeRow(BufferedWriter output, String type, long address, int length)
            throws IOException {
        output.write(type);
        output.write('\t');
        output.write(Long.toUnsignedString(address, 16));
        output.write('\t');
        output.write(Integer.toString(length));
        output.write('\n');
    }
}
