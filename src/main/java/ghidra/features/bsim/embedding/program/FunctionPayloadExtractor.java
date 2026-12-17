package ghidra.features.bsim.embedding.program;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;

import java.util.function.Supplier;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Builds the pseudo-C payload that embedding providers consume.
 */
public final class FunctionPayloadExtractor implements AutoCloseable {

	/** Supplies the search services' decompiler in tests that cannot open the native process. */
	static volatile Supplier<DecompInterface> decompilerForTests;

	private final Program program;
	private final DecompInterface decompiler;

	public FunctionPayloadExtractor(Program program) {
		this(program, createDecompiler(program));
	}

	private FunctionPayloadExtractor(Program program, DecompInterface decompiler) {
		this.program = program;
		this.decompiler = decompiler;
	}

	/**
	 * The extractor the program search and name planning services use.
	 *
	 * @param program the program to decompile
	 * @return a new extractor; close it when done
	 */
	public static FunctionPayloadExtractor open(Program program) {
		var factory = decompilerForTests;
		return factory == null ? new FunctionPayloadExtractor(program) :
			new FunctionPayloadExtractor(program, factory.get());
	}

	public BsimLikeFunction extract(Function function, TaskMonitor monitor)
			throws CancelledException {
		return new BsimLikeFunction(executableMd5(), program.getName(), architecture(), compiler(),
			function.getName(true), function.getEntryPoint().getOffset(), pseudoC(function, monitor),
			defaultStableId(function), FunctionOrigin.GHIDRA_PSEUDO_C, "pseudo-c", null, "", "", "",
			"", 0, 0, 0, 0, hasAuthoritativeName(function));
	}

	@Override
	public void close() {
		decompiler.dispose();
	}

	private String executableMd5() {
		return executableMd5(program);
	}

	public static String executableMd5(Program program) {
		String md5 = program.getExecutableMD5();
		if (md5 != null && md5.matches("(?i)[0-9a-f]{32}")) {
			return md5.toLowerCase();
		}
		return HashUtilities.md5Hex(program.getName());
	}

	private String architecture() {
		LanguageID languageId = program.getLanguageID();
		return languageId == null ? "unknown" : languageId.getIdAsString();
	}

	private String compiler() {
		CompilerSpecID compilerSpecId = program.getCompilerSpec().getCompilerSpecID();
		return compilerSpecId == null ? "" : compilerSpecId.getIdAsString();
	}

	private String defaultStableId(Function function) {
		return executableMd5() + ":" + Long.toUnsignedString(function.getEntryPoint().getOffset()) +
			":" + function.getName(true);
	}

	private static boolean hasAuthoritativeName(Function function) {
		Symbol symbol = function.getSymbol();
		SourceType sourceType = symbol == null ? SourceType.DEFAULT : symbol.getSource();
		return NameAuthority.forPseudoCName(function.getName(true),
			sourceType != SourceType.DEFAULT);
	}

	private static DecompInterface createDecompiler(Program program) {
		DecompileOptions options = new DecompileOptions();
		options.grabFromProgram(program);

		DecompInterface decompiler = new DecompInterface();
		decompiler.setOptions(options);
		decompiler.toggleCCode(true);
		decompiler.toggleSyntaxTree(true);
		decompiler.setSimplificationStyle("decompile");
		if (!decompiler.openProgram(program)) {
			throw new IllegalStateException(
				"Unable to open program in decompiler: " + decompiler.getLastMessage());
		}
		return decompiler;
	}

	private String pseudoC(Function function, TaskMonitor monitor) throws CancelledException {
		monitor.checkCancelled();
		DecompileResults results = decompiler.decompileFunction(function,
			decompiler.getOptions().getDefaultTimeout(), monitor);
		monitor.checkCancelled();

		if (results != null && results.decompileCompleted()) {
			DecompiledFunction decompiled = results.getDecompiledFunction();
			if (decompiled != null) {
				String c = decompiled.getC();
				if (c != null && !c.isBlank()) {
					return c;
				}
			}
		}
		return fallbackPseudoC(function, results);
	}

	private String fallbackPseudoC(Function function, DecompileResults results) {
		String reason = results == null ? "" : results.getErrorMessage();
		if (reason == null || reason.isBlank()) {
			reason = "decompiler did not produce C text";
		}
		reason = reason.replace("*/", "* /").replace('\n', ' ').replace('\r', ' ');
		return function.getPrototypeString(false, false) + " {\n" +
			"    /* " + reason + " */\n" +
			"}\n";
	}
}
