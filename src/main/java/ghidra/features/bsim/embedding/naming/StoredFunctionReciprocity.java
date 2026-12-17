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


import java.util.Map;

public final class StoredFunctionReciprocity {
	private StoredFunctionReciprocity() {
	}

	public static Status status(StoredFunctionPreview originalPreview,
			StoredFunctionPreview displayPreview, StoredFunctionSearchScope matchScope,
			StoredFunctionSearchScope currentProgramScope,
			Map<StoredFunctionPreviewKey, StoredFunctionPreview> topMatchCache) {
		if (displayPreview == null || !displayPreview.hasTopMatch()) {
			return Status.UNKNOWN;
		}
		BsimLikeFunction function = originalPreview.function();
		StoredFunctionPreviewKey forwardKey =
			new StoredFunctionPreviewKey(function.stableId(), matchScope.cacheKey());
		if (!topMatchCache.containsKey(forwardKey)) {
			return Status.UNKNOWN;
		}

		StoredFunctionSearchScope backScope =
			backScope(function, displayPreview.topMatch(), matchScope, currentProgramScope);
		if (backScope == null) {
			return Status.UNKNOWN;
		}
		StoredFunctionPreview reversePreview = topMatchCache.get(
			new StoredFunctionPreviewKey(displayPreview.topMatch().stableId(), backScope.cacheKey()));
		if (reversePreview == null) {
			return Status.UNKNOWN;
		}
		if (!reversePreview.hasTopMatch()) {
			return Status.NOT_MUTUAL;
		}
		return reversePreview.topMatch().sameStoredFunctionIdentity(function) ?
			Status.MUTUAL : Status.NOT_MUTUAL;
	}

	private static StoredFunctionSearchScope backScope(BsimLikeFunction function,
			BsimLikeFunction topMatch, StoredFunctionSearchScope matchScope,
			StoredFunctionSearchScope currentProgramScope) {
		if (!currentProgramScope.isCurrentProgramPseudoCOnly()) {
			return null;
		}
		StoredFunctionSearchScope nonCurrentScope =
			StoredFunctionSearchScope.allExceptCurrentProgramPseudoC(
				currentProgramScope.currentProgramExecutableMd5());
		boolean functionIsCurrent = currentProgramScope.matches(function);
		boolean topMatchIsCurrent = currentProgramScope.matches(topMatch);
		if (!functionIsCurrent && topMatchIsCurrent &&
			matchScope.cacheKey().equals(currentProgramScope.cacheKey())) {
			return nonCurrentScope;
		}
		if (functionIsCurrent && !topMatchIsCurrent &&
			matchScope.cacheKey().equals(nonCurrentScope.cacheKey())) {
			return currentProgramScope;
		}
		return null;
	}

	public enum Status {
		UNKNOWN(""),
		MUTUAL("Yes"),
		NOT_MUTUAL("No");

		private final String label;

		Status(String label) {
			this.label = label;
		}

		public String label() {
			return label;
		}
	}
}
