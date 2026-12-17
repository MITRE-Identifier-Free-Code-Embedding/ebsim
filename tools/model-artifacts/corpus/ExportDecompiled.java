// Writes every function of the current program as one JSON line: the pseudo-C text EBSim
// embeds, produced with the same decompiler settings as FunctionPayloadExtractor.
// Headless use: -postScript ExportDecompiled.java <output.jsonl>
//@category EBSim

import java.io.BufferedWriter;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;

import com.google.gson.Gson;
import com.google.gson.JsonObject;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class ExportDecompiled extends GhidraScript {

	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length != 1) {
			throw new IllegalArgumentException("usage: ExportDecompiled.java <output.jsonl>");
		}
		DecompileOptions options = new DecompileOptions();
		options.grabFromProgram(currentProgram);
		DecompInterface decompiler = new DecompInterface();
		decompiler.setOptions(options);
		decompiler.toggleCCode(true);
		decompiler.toggleSyntaxTree(true);
		decompiler.setSimplificationStyle("decompile");
		if (!decompiler.openProgram(currentProgram)) {
			throw new IllegalStateException("decompiler: " + decompiler.getLastMessage());
		}
		Gson gson = new Gson();
		int written = 0;
		int failed = 0;
		try (BufferedWriter out = new BufferedWriter(new OutputStreamWriter(
			new FileOutputStream(args[0], true), StandardCharsets.UTF_8))) {
			for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
				monitor.checkCancelled();
				if (f.isThunk() || f.isExternal()) {
					continue;
				}
				DecompileResults r = decompiler.decompileFunction(f,
					options.getDefaultTimeout(), monitor);
				DecompiledFunction d = r == null || !r.decompileCompleted() ? null
						: r.getDecompiledFunction();
				String c = d == null ? null : d.getC();
				if (c == null || c.isBlank()) {
					failed++;
					continue;
				}
				JsonObject o = new JsonObject();
				o.addProperty("program", currentProgram.getName());
				o.addProperty("name", f.getName(true));
				o.addProperty("entry", f.getEntryPoint().toString());
				o.addProperty("body_bytes", f.getBody().getNumAddresses());
				o.addProperty("c", c);
				out.write(gson.toJson(o));
				out.write('\n');
				written++;
			}
		}
		finally {
			decompiler.dispose();
		}
		println("ExportDecompiled: wrote " + written + " functions, " + failed +
			" did not decompile");
	}
}
