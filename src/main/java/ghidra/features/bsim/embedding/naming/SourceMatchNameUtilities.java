package ghidra.features.bsim.embedding.naming;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import java.util.Set;

import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolUtilities;
import ghidra.util.exception.InvalidInputException;

public final class SourceMatchNameUtilities {
	private SourceMatchNameUtilities() {
	}

	public static String sanitizedSourceFunctionName(String sourceName) {
		String text = sourceName == null ? "" : sourceName.trim();
		text = text.replace("::", "_")
				.replace("~", "destructor_")
				.replaceAll("<[^<>]*>", "")
				.replaceAll("[()\\[\\],]", "_")
				.replaceAll("\\s+", "_");
		text = SymbolUtilities.replaceInvalidChars(text, false)
				.replaceAll("_+", "_")
				.replaceAll("^_+", "")
				.replaceAll("_+$", "");
		if (text.isBlank()) {
			text = "matched_function";
		}
		if (!Character.isLetter(text.charAt(0)) && text.charAt(0) != '_') {
			text = "src_" + text;
		}
		if (text.length() > SymbolUtilities.MAX_SYMBOL_NAME_LENGTH) {
			String suffix = "_" + HashUtilities.md5Hex(text).substring(0, 8);
			text = text.substring(0, SymbolUtilities.MAX_SYMBOL_NAME_LENGTH - suffix.length()) +
				suffix;
		}
		try {
			SymbolUtilities.validateName(text);
			return text;
		}
		catch (InvalidInputException e) {
			return "matched_" + HashUtilities.md5Hex(text).substring(0, 12);
		}
	}

	public static String uniqueNameForFunction(Program program, Function function, String sourceName,
			Set<String> plannedNames) {
		String base = sanitizedSourceFunctionName(sourceName);
		String addressSuffix = Long.toUnsignedString(function.getEntryPoint().getOffset(), 16);
		String candidate = base;
		int attempt = 0;
		while (plannedNames.contains(candidate) ||
			existingNameBelongsToOtherFunction(program, function, candidate, program.getGlobalNamespace())) {
			attempt++;
			candidate = base + "_" + addressSuffix + (attempt == 1 ? "" : "_" + attempt);
		}
		plannedNames.add(candidate);
		return candidate;
	}

	static boolean existingNameBelongsToOtherFunction(Program program, Function function,
			String name, Namespace namespace) {
		for (Symbol symbol : program.getSymbolTable().getLabelOrFunctionSymbols(name, namespace)) {
			if (!symbol.getAddress().equals(function.getEntryPoint())) {
				return true;
			}
		}
		return false;
	}
}
