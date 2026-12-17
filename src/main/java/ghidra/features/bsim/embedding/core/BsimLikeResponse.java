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


import java.util.List;

/**
 * Dependency-light stand-in for BSim's ResponseNearest result shape.
 */
public record BsimLikeResponse(
	int totalfunc,
	int totalmatch,
	int uniquematch,
	List<BsimLikeSimilarityResult> result) {

	public BsimLikeResponse {
		result = List.copyOf(result);
	}
}
