package ghidra.features.bsim.embedding.core;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

public final class NameAuthority {

	private static final List<Pattern> ANONYMOUS_NAME_PATTERNS = List.of(
		Pattern.compile("(?i)^(FUN|SUB|LAB|DAT|PTR|UNK)_?[0-9a-f]{3,}$"),
		Pattern.compile("(?i)^thunk_FUN_?[0-9a-f]{3,}$"),
		Pattern.compile("(?i)^nullsub_?\\d*$"),
		Pattern.compile("(?i)^(function|func)_?\\d+$"),
		Pattern.compile("(?i)^(unknown|unnamed)([_$].*)?$"),
		Pattern.compile("(?i)^sub_[0-9a-f]{3,}$"),
		Pattern.compile("(?i)^loc_[0-9a-f]{3,}$"));

	private NameAuthority() {
	}

	public static boolean forPseudoCName(String functionName, boolean nonDefaultSymbol) {
		return nonDefaultSymbol && isMeaningfulName(functionName);
	}

	public static boolean forSourceName(String functionName) {
		return isMeaningfulName(functionName);
	}

	public static boolean derivedForStoredRecord(FunctionOrigin origin, String functionName) {
		if (origin == FunctionOrigin.SOURCE_REPO) {
			return forSourceName(functionName);
		}
		return isMeaningfulName(functionName);
	}

	public static boolean sanitizeExplicit(FunctionOrigin origin, String functionName,
			boolean explicitAuthority) {
		return explicitAuthority && derivedForStoredRecord(origin, functionName);
	}

	public static boolean isMeaningfulName(String functionName) {
		String leaf = leafName(functionName);
		if (leaf.isBlank()) {
			return false;
		}
		for (Pattern pattern : ANONYMOUS_NAME_PATTERNS) {
			if (pattern.matcher(leaf).matches()) {
				return false;
			}
		}
		return leaf.chars().anyMatch(Character::isLetter);
	}

	public static String label(boolean nameAuthority) {
		return nameAuthority ? "Yes" : "Search only";
	}

	private static String leafName(String functionName) {
		String text = functionName == null ? "" : functionName.trim();
		if (text.isBlank()) {
			return "";
		}
		int paren = text.indexOf('(');
		if (paren > 0) {
			text = text.substring(0, paren).trim();
		}
		int namespace = text.lastIndexOf("::");
		if (namespace >= 0 && namespace + 2 < text.length()) {
			text = text.substring(namespace + 2);
		}
		int dot = text.lastIndexOf('.');
		if (dot >= 0 && dot + 1 < text.length()) {
			text = text.substring(dot + 1);
		}
		return text.toLowerCase(Locale.ROOT);
	}
}
