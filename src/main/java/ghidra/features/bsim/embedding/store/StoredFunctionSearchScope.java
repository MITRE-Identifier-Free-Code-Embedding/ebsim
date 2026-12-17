package ghidra.features.bsim.embedding.store;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


public record StoredFunctionSearchScope(
	FunctionOrigin origin,
	String currentProgramExecutableMd5,
	String excludedProgramExecutableMd5) {

	public StoredFunctionSearchScope(FunctionOrigin origin, String currentProgramExecutableMd5) {
		this(origin, currentProgramExecutableMd5, "");
	}

	public static StoredFunctionSearchScope all() {
		return new StoredFunctionSearchScope(null, "");
	}

	public static StoredFunctionSearchScope allExceptCurrentProgramPseudoC(String executableMd5) {
		return new StoredFunctionSearchScope(null, "", executableMd5);
	}

	public static StoredFunctionSearchScope currentProgramPseudoC(String executableMd5) {
		return new StoredFunctionSearchScope(FunctionOrigin.GHIDRA_PSEUDO_C, executableMd5);
	}

	public static StoredFunctionSearchScope pseudoC() {
		return new StoredFunctionSearchScope(FunctionOrigin.GHIDRA_PSEUDO_C, "");
	}

	public static StoredFunctionSearchScope pseudoCExceptProgram(String executableMd5) {
		return new StoredFunctionSearchScope(FunctionOrigin.GHIDRA_PSEUDO_C, "", executableMd5);
	}

	public static StoredFunctionSearchScope sourceRepo() {
		return new StoredFunctionSearchScope(FunctionOrigin.SOURCE_REPO, "");
	}

	public boolean isCurrentProgramPseudoCOnly() {
		return origin == FunctionOrigin.GHIDRA_PSEUDO_C && !currentProgramExecutableMd5.isBlank();
	}

	public boolean excludesCurrentProgramPseudoC() {
		return origin == null && currentProgramExecutableMd5.isBlank() &&
			!excludedProgramExecutableMd5.isBlank();
	}

	public boolean matches(BsimLikeFunction function) {
		if (origin != null && function.origin() != origin) {
			return false;
		}
		if (!currentProgramExecutableMd5.isBlank() &&
			!function.executableMd5().equals(currentProgramExecutableMd5)) {
			return false;
		}
		return excludedProgramExecutableMd5.isBlank() ||
			function.origin() != FunctionOrigin.GHIDRA_PSEUDO_C ||
			!function.executableMd5().equals(excludedProgramExecutableMd5);
	}

	public String cacheKey() {
		return (origin == null ? "ALL" : origin.name()) + ":" + currentProgramExecutableMd5 +
			":!" + excludedProgramExecutableMd5;
	}
}
