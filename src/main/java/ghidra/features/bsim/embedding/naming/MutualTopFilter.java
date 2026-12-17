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


public enum MutualTopFilter {
	ALL("All"),
	MUTUAL_ONLY("Yes"),
	NOT_MUTUAL_ONLY("No");

	private final String label;

	MutualTopFilter(String label) {
		this.label = label;
	}

	public boolean matches(StoredFunctionReciprocity.Status status) {
		return switch (this) {
			case ALL -> true;
			case MUTUAL_ONLY -> status == StoredFunctionReciprocity.Status.MUTUAL;
			case NOT_MUTUAL_ONLY -> status == StoredFunctionReciprocity.Status.NOT_MUTUAL;
		};
	}

	@Override
	public String toString() {
		return label;
	}
}
