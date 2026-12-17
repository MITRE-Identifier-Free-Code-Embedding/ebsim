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


import ghidra.program.model.listing.Function;

public record SourceMatchRename(
	Function function,
	BsimLikeFunction queryFunction,
	BsimLikeFunction sourceMatch,
	double similarity,
	StoredFunctionReciprocity.Status mutualStatus,
	String newName) {
}
