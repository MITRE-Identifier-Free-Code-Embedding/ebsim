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
import java.util.List;

/**
 * Boundary for function embedding implementations.
 */
public interface EmbeddingProvider {
	EmbeddingVector embed(BsimLikeFunction function, EmbeddingPurpose purpose);

	default List<EmbeddingVector> embedAll(List<BsimLikeFunction> functions,
			EmbeddingPurpose purpose) {
		List<EmbeddingVector> vectors = new ArrayList<>();
		for (BsimLikeFunction function : functions) {
			vectors.add(embed(function, purpose));
		}
		return vectors;
	}
}
