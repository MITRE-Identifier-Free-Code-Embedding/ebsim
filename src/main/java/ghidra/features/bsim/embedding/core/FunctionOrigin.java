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


public enum FunctionOrigin {
	GHIDRA_PSEUDO_C("Ghidra pseudo-C"),
	SOURCE_REPO("Source repo");

	private final String displayName;

	FunctionOrigin(String displayName) {
		this.displayName = displayName;
	}

	public String displayName() {
		return displayName;
	}
}
