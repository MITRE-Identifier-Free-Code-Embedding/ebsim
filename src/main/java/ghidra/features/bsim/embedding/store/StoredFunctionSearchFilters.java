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


import java.util.function.Predicate;

public final class StoredFunctionSearchFilters {
	private StoredFunctionSearchFilters() {
	}

	static Predicate<BsimLikeFunction> excludeSameFunctionIdentity(BsimLikeFunction function,
			StoredFunctionSearchScope scope) {
		if (function.origin() != FunctionOrigin.GHIDRA_PSEUDO_C || !scope.matches(function)) {
			return null;
		}
		return candidate -> !function.sameStoredFunctionIdentity(candidate);
	}

	static Predicate<BsimLikeFunction> and(Predicate<BsimLikeFunction> first,
			Predicate<BsimLikeFunction> second) {
		if (first == null) {
			return second;
		}
		if (second == null) {
			return first;
		}
		return candidate -> first.test(candidate) && second.test(candidate);
	}
}
