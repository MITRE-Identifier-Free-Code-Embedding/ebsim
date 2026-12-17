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


import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.PriorityQueue;

/**
 * Exact vector index for unit tests and small in-memory exercises.
 */
public final class InMemoryVectorIndex implements VectorIndex {

	private final List<IndexedFunction> functions = new ArrayList<>();
	private Integer dimension;

	@Override
	public void add(IndexedFunction function) {
		if (dimension == null) {
			dimension = function.vector().dimension();
		}
		if (function.vector().dimension() != dimension) {
			throw new IllegalArgumentException("all indexed vectors must share one dimension");
		}
		functions.add(function);
	}

	@Override
	public List<VectorSearchHit> search(EmbeddingVector queryVector, int maxMatches) {
		if (maxMatches < 1) {
			throw new IllegalArgumentException("maxMatches must be positive");
		}
		if (dimension != null && queryVector.dimension() != dimension) {
			throw new IllegalArgumentException("query vector dimension differs from index dimension");
		}
		PriorityQueue<VectorSearchHit> topHits = new PriorityQueue<>(Math.min(maxMatches, 1024),
			InMemoryVectorIndex::compareWorstFirst);
		for (IndexedFunction function : functions) {
			VectorSearchHit hit = new VectorSearchHit(function.function(),
				toUnitRange(queryVector.dot(function.vector())));
			if (topHits.size() < maxMatches) {
				topHits.add(hit);
			}
			else if (compareBestFirst(hit, topHits.peek()) < 0) {
				topHits.poll();
				topHits.add(hit);
			}
		}
		List<VectorSearchHit> hits = new ArrayList<>(topHits);
		hits.sort(InMemoryVectorIndex::compareBestFirst);
		return hits;
	}

	private static int compareBestFirst(VectorSearchHit left, VectorSearchHit right) {
		int similarity = Double.compare(right.similarity(), left.similarity());
		if (similarity != 0) {
			return similarity;
		}
		return left.function().stableId().compareTo(right.function().stableId());
	}

	private static int compareWorstFirst(VectorSearchHit left, VectorSearchHit right) {
		int similarity = Double.compare(left.similarity(), right.similarity());
		if (similarity != 0) {
			return similarity;
		}
		return right.function().stableId().compareTo(left.function().stableId());
	}

	private double toUnitRange(double cosine) {
		double value = (cosine + 1.0) / 2.0;
		if (value < 0.0) {
			return 0.0;
		}
		if (value > 1.0) {
			return 1.0;
		}
		return value;
	}
}
