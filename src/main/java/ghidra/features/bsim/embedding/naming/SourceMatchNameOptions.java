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


public record SourceMatchNameOptions(
	int minBinaryTokens,
	int minSourceTokens,
	double minSimilarity,
	String sourceTextFilter,
	MutualTopFilter mutualFilter,
	SourceMatchSourceMode sourceMode,
	boolean overwriteExistingNames,
	Double minMargin) {

	public SourceMatchNameOptions(int minBinaryTokens, int minSourceTokens, double minSimilarity,
			String sourceTextFilter, MutualTopFilter mutualFilter, SourceMatchSourceMode sourceMode,
			boolean overwriteExistingNames) {
		this(minBinaryTokens, minSourceTokens, minSimilarity, sourceTextFilter, mutualFilter,
			sourceMode, overwriteExistingNames, null);
	}

	public SourceMatchNameOptions {
		if (minBinaryTokens < 0) {
			throw new IllegalArgumentException("minBinaryTokens must be non-negative");
		}
		if (minSourceTokens < 0) {
			throw new IllegalArgumentException("minSourceTokens must be non-negative");
		}
		if (minSimilarity < 0.0 || minSimilarity > 1.0) {
			throw new IllegalArgumentException("minSimilarity must be between 0 and 1");
		}
		if (minMargin != null && (!Double.isFinite(minMargin) || minMargin < 0 || minMargin > 1)) {
			throw new IllegalArgumentException("Minimum margin must be between 0 and 1");
		}
		sourceTextFilter = sourceTextFilter == null ? "" : sourceTextFilter.trim();
		mutualFilter = mutualFilter == null ? MutualTopFilter.ALL : mutualFilter;
		sourceMode = sourceMode == null ? SourceMatchSourceMode.ALL_NAME_SOURCES : sourceMode;
	}

	public static SourceMatchNameOptions defaults() {
		return new SourceMatchNameOptions(12, 12, 0.70, "", MutualTopFilter.ALL,
			SourceMatchSourceMode.ALL_NAME_SOURCES, false);
	}
}
