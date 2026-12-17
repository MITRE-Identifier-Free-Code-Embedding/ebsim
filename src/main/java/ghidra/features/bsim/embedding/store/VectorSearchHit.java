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


public record VectorSearchHit(BsimLikeFunction function, double similarity) {

	public VectorSearchHit {
		if (similarity < 0.0 || similarity > 1.0 || !Double.isFinite(similarity)) {
			throw new IllegalArgumentException("similarity must be finite and in [0.0, 1.0]");
		}
	}
}
