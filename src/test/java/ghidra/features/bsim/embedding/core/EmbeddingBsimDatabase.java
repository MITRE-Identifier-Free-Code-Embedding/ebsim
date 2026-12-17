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


import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Coordinates function embedding, vector storage, search, and BSim-like response adaptation.
 */
public final class EmbeddingBsimDatabase {

	private final EmbeddingProvider embeddingProvider;
	private final VectorIndex vectorIndex;

	public EmbeddingBsimDatabase(EmbeddingProvider embeddingProvider, VectorIndex vectorIndex) {
		this.embeddingProvider = embeddingProvider;
		this.vectorIndex = vectorIndex;
	}

	public void ingest(List<BsimLikeFunction> functions) {
		for (BsimLikeFunction function : functions) {
			EmbeddingVector vector = embeddingProvider.embed(function, EmbeddingPurpose.INGEST);
			vectorIndex.add(new IndexedFunction(function, vector));
		}
	}

	public BsimLikeResponse query(List<BsimLikeFunction> functions, int maxMatchesPerFunction) {
		if (maxMatchesPerFunction < 1) {
			throw new IllegalArgumentException("maxMatchesPerFunction must be positive");
		}
		List<BsimLikeSimilarityResult> results = new ArrayList<>();
		int totalMatches = 0;
		Set<String> uniqueMatches = new LinkedHashSet<>();
		for (BsimLikeFunction function : functions) {
			EmbeddingVector vector = embeddingProvider.embed(function, EmbeddingPurpose.QUERY);
			List<VectorSearchHit> hits = vectorIndex.search(vector, maxMatchesPerFunction);
			List<BsimLikeSimilarityNote> notes = new ArrayList<>();
			for (VectorSearchHit hit : hits) {
				BsimLikeFunction matchedFunction = hit.function();
				uniqueMatches.add(matchedFunction.stableId());
				notes.add(new BsimLikeSimilarityNote(matchedFunction, hit.similarity(),
					significanceFor(hit)));
			}
			totalMatches += notes.size();
			results.add(new BsimLikeSimilarityResult(function, notes.size(), notes));
		}
		return new BsimLikeResponse(functions.size(), totalMatches, uniqueMatches.size(), results);
	}

	private double significanceFor(VectorSearchHit hit) {
		return hit.similarity();
	}
}
