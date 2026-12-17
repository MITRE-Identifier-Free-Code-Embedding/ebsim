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


import java.util.Objects;

/**
 * Minimal function metadata required to reconstruct BSim-shaped search results.
 */
public record BsimLikeFunction(
	String executableMd5,
	String executableName,
	String architecture,
	String compiler,
	String functionName,
	long address,
	String body,
	String stableId,
	FunctionOrigin origin,
	String bodyKind,
	String displayBody,
	String sourceUri,
	String repository,
	String reference,
	String filePath,
	int startLine,
	int endLine,
	int startByte,
	int endByte,
	boolean nameAuthority) {

	public BsimLikeFunction(String executableMd5, String executableName, String architecture,
			String compiler, String functionName, long address, String body) {
		this(executableMd5, executableName, architecture, compiler, functionName, address, body,
			defaultStableId(executableMd5, address, functionName), FunctionOrigin.GHIDRA_PSEUDO_C,
			"pseudo-c", body, "", "", "", "", 0, 0, 0, 0,
			NameAuthority.derivedForStoredRecord(FunctionOrigin.GHIDRA_PSEUDO_C, functionName));
	}

	public BsimLikeFunction(
			String executableMd5,
			String executableName,
			String architecture,
			String compiler,
			String functionName,
			long address,
			String body,
			String stableId,
			FunctionOrigin origin,
			String bodyKind,
			String displayBody,
			String sourceUri,
			String repository,
			String reference,
			String filePath,
			int startLine,
			int endLine,
			int startByte,
			int endByte) {
		this(executableMd5, executableName, architecture, compiler, functionName, address, body,
			stableId, origin, bodyKind, displayBody, sourceUri, repository, reference, filePath,
			startLine, endLine, startByte, endByte,
			NameAuthority.derivedForStoredRecord(origin, functionName));
	}

	public BsimLikeFunction {
		executableMd5 = requireHexMd5(executableMd5);
		executableName = requireText(executableName, "executableName");
		architecture = requireText(architecture, "architecture");
		compiler = compiler == null ? "" : compiler;
		functionName = requireText(functionName, "functionName");
		body = requireText(body, "body");
		stableId = requireText(stableId, "stableId");
		origin = Objects.requireNonNull(origin, "origin");
		bodyKind = blankToDefault(bodyKind, origin == FunctionOrigin.SOURCE_REPO ? "source" : "pseudo-c");
		displayBody = displayBody == null || displayBody.isBlank() ? body : displayBody;
		sourceUri = blankToDefault(sourceUri, "");
		repository = blankToDefault(repository, "");
		reference = blankToDefault(reference, "");
		filePath = blankToDefault(filePath, "");
		nameAuthority = NameAuthority.sanitizeExplicit(origin, functionName, nameAuthority);
	}

	public boolean canProvideName() {
		return nameAuthority;
	}

	public boolean sameStoredFunctionIdentity(BsimLikeFunction other) {
		if (other == null) {
			return false;
		}
		if (stableId.equals(other.stableId())) {
			return true;
		}
		return origin == FunctionOrigin.GHIDRA_PSEUDO_C &&
			other.origin == FunctionOrigin.GHIDRA_PSEUDO_C &&
			executableMd5.equals(other.executableMd5) &&
			address == other.address;
	}

	private static String requireHexMd5(String value) {
		String text = requireText(value, "executableMd5").toLowerCase();
		if (!text.matches("[0-9a-f]{32}")) {
			throw new IllegalArgumentException("executableMd5 must be 32 lowercase hex characters");
		}
		return text;
	}

	private static String requireText(String value, String name) {
		String text = Objects.requireNonNull(value, name).trim();
		if (text.isEmpty()) {
			throw new IllegalArgumentException(name + " must not be blank");
		}
		return text;
	}

	private static String defaultStableId(String executableMd5, long address, String functionName) {
		return requireHexMd5(executableMd5) + ":" + Long.toUnsignedString(address) + ":" +
			requireText(functionName, "functionName");
	}

	private static String blankToDefault(String value, String defaultValue) {
		if (value == null || value.isBlank()) {
			return defaultValue;
		}
		return value.trim();
	}
}
