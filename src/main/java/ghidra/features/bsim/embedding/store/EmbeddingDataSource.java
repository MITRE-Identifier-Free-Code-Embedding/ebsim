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


public record EmbeddingDataSource(
	FunctionOrigin origin,
	String executableMd5,
	String executableName,
	String repository,
	String reference,
	String sourceUri,
	int functionCount,
	int nameAuthorityCount) {

	public boolean matches(BsimLikeFunction function) {
		if (function.origin() != origin) {
			return false;
		}
		if (origin == FunctionOrigin.GHIDRA_PSEUDO_C) {
			return function.executableMd5().equals(executableMd5);
		}
		return function.repository().equals(repository) &&
			function.reference().equals(reference) &&
			function.sourceUri().equals(sourceUri);
	}

	public String displayName() {
		if (origin == FunctionOrigin.GHIDRA_PSEUDO_C) {
			return executableName + " (" + shortMd5(executableMd5) + ") - " +
				functionCount + " functions, " + nameAuthorityCount + " name sources";
		}
		String ref = reference.isBlank() ? "" : " @ " + reference;
		return repository + ref + " - " + functionCount + " functions, " +
			nameAuthorityCount + " name sources";
	}

	public String detailText() {
		if (origin == FunctionOrigin.GHIDRA_PSEUDO_C) {
			return "Ghidra pseudo-C program\nExecutable: " + executableName +
				"\nMD5: " + executableMd5 + "\nFunctions: " + functionCount +
				"\nName sources: " + nameAuthorityCount;
		}
		return "Source repository\nRepository: " + repository +
			"\nReference: " + reference + "\nSource URI: " + sourceUri +
			"\nFunctions: " + functionCount + "\nName sources: " + nameAuthorityCount;
	}

	public String cacheKey() {
		return origin.name() + "|" + executableMd5 + "|" + repository + "|" + reference + "|" +
			sourceUri;
	}

	@Override
	public String toString() {
		return displayName();
	}

	private static String shortMd5(String md5) {
		return md5.length() <= 12 ? md5 : md5.substring(0, 12);
	}
}
