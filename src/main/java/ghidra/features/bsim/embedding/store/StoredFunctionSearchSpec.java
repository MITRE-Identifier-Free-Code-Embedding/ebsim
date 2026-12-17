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


import java.util.Objects;
import java.util.function.Predicate;

public record StoredFunctionSearchSpec(
	String label,
	StoredFunctionSearchScope scope,
	Predicate<BsimLikeFunction> postFilter,
	String filterKey) {

	public StoredFunctionSearchSpec {
		label = Objects.requireNonNull(label, "label");
		scope = Objects.requireNonNull(scope, "scope");
		filterKey = filterKey == null || filterKey.isBlank() ? "all" : filterKey;
	}

	public static StoredFunctionSearchSpec allRecords() {
		return new StoredFunctionSearchSpec("All records", StoredFunctionSearchScope.all(), null,
			"all-records");
	}

	public static StoredFunctionSearchSpec nameSources() {
		return new StoredFunctionSearchSpec("Name sources", StoredFunctionSearchScope.all(),
			BsimLikeFunction::canProvideName, "name-sources");
	}

	public static StoredFunctionSearchSpec sourceRepo() {
		return new StoredFunctionSearchSpec("Source repos", StoredFunctionSearchScope.sourceRepo(),
			null, "source-repo");
	}

	public static StoredFunctionSearchSpec pseudoC() {
		return new StoredFunctionSearchSpec("Ghidra pseudo-C", StoredFunctionSearchScope.pseudoC(),
			null, "pseudo-c");
	}

	public static StoredFunctionSearchSpec otherBinaryPseudoC(String executableMd5) {
		return new StoredFunctionSearchSpec("Other binary pseudo-C",
			StoredFunctionSearchScope.pseudoCExceptProgram(executableMd5), null,
			"other-pseudo-c:" + executableMd5);
	}

	public static StoredFunctionSearchSpec allExceptCurrentProgramPseudoC(String executableMd5) {
		return new StoredFunctionSearchSpec("All non-current records",
			StoredFunctionSearchScope.allExceptCurrentProgramPseudoC(executableMd5), null,
			"non-current:" + executableMd5);
	}

	public static StoredFunctionSearchSpec nameSourcesExceptCurrentProgramPseudoC(String executableMd5) {
		return new StoredFunctionSearchSpec("Name sources outside current program",
			StoredFunctionSearchScope.allExceptCurrentProgramPseudoC(executableMd5),
			BsimLikeFunction::canProvideName, "name-sources-non-current:" + executableMd5);
	}

	public static StoredFunctionSearchSpec sourceRepoNameSources() {
		return new StoredFunctionSearchSpec("Source repo name sources",
			StoredFunctionSearchScope.sourceRepo(), BsimLikeFunction::canProvideName,
			"source-repo-name-sources");
	}

	public static StoredFunctionSearchSpec otherBinaryNameSources(String executableMd5) {
		return new StoredFunctionSearchSpec("Other binary name sources",
			StoredFunctionSearchScope.pseudoCExceptProgram(executableMd5),
			BsimLikeFunction::canProvideName, "other-binary-name-sources:" + executableMd5);
	}

	public static StoredFunctionSearchSpec forDataSource(EmbeddingDataSource dataSource) {
		return new StoredFunctionSearchSpec(dataSource.displayName(), StoredFunctionSearchScope.all(),
			dataSource::matches, "data-source:" + dataSource.cacheKey());
	}

	public boolean matches(BsimLikeFunction function) {
		return scope.matches(function) && (postFilter == null || postFilter.test(function));
	}

	public String cacheKey() {
		if (postFilter == null) {
			return scope.cacheKey();
		}
		return scope.cacheKey() + ":" + filterKey;
	}
}
