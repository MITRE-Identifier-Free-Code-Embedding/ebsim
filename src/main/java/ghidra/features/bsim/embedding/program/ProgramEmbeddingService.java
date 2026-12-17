package ghidra.features.bsim.embedding.program;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.identity.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import java.io.IOException;
import java.util.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public final class ProgramEmbeddingService {
	private static final int DEFAULT_TOP_N = 50;

	public List<Function> selectFunctions(Program program, String scope, String selector,
			TaskMonitor monitor) throws CancelledException {
		String effectiveScope = scope == null || scope.isBlank() ? "all" : scope.trim();
		return switch (effectiveScope.toLowerCase(Locale.ROOT)) {
			case "all" -> allNonStubFunctions(program, monitor);
			case "address" -> List.of(requireFunctionAtAddress(program, selector));
			case "name" -> functionsNamed(program, selector, monitor);
			default -> throw new IllegalArgumentException("Unknown function scope: " + scope);
		};
	}

	public ProgramIngestResult ingestProgram(Program program, EmbeddingDatabaseConfig config,
			int minTokens, TaskMonitor monitor) throws Exception {
		return ingestProgram(program, config, minTokens, IdentityConsent.DENY, monitor);
	}

	/**
	 * Decompiles every non-stub function and adds those of at least {@code minTokens} tokens. The
	 * server's model is checked first ({@link IdentityGuard#beforeAdd}), so a refused add
	 * decompiles nothing; the result carries that decision, with what it recorded or updated.
	 *
	 * @param consent asked when the server would become the database's custom model
	 * @throws IdentityRefusedException if the server's model does not fit the database
	 */
	public ProgramIngestResult ingestProgram(Program program, EmbeddingDatabaseConfig config,
			int minTokens, IdentityConsent consent, TaskMonitor monitor) throws Exception {
		LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
		ModelServerEmbeddingProvider provider = ModelServerEmbeddingProvider.fromConfig(config);
		IdentityDecision identity = IdentityGuard.beforeAdd(config, provider, consent, monitor);
		List<Function> functions = allNonStubFunctions(program, monitor);
		List<BsimLikeFunction> payloads = extractFunctions(program, functions, minTokens, monitor);
		int written = store.addFunctions(payloads, provider, monitor, consent);
		return new ProgramIngestResult(functions.size(), functions.size() - payloads.size(),
			payloads.size(), written, provider.cutInputCount(), identity);
	}

	public BsimLikeResponse searchProgram(Program program, EmbeddingDatabaseConfig config,
			String scope, String selector, int topN, String matchScope, TaskMonitor monitor)
			throws Exception {
		return searchProgram(program, config, scope, selector, topN, matchScope, 0, "", monitor);
	}

	public BsimLikeResponse searchProgram(Program program, EmbeddingDatabaseConfig config,
			String scope, String selector, int topN, String matchScope, int minMatchTokens,
			String matchTextFilter, TaskMonitor monitor) throws Exception {
		return searchProgramChecked(program, config, scope, selector, topN, matchScope,
			minMatchTokens, matchTextFilter, monitor).result();
	}

	/**
	 * As {@link #searchProgram(Program, EmbeddingDatabaseConfig, String, String, int, String, int,
	 * String, TaskMonitor)}, with the identity check this search ran, for its report.
	 */
	public IdentityGuard.Searched<BsimLikeResponse> searchProgramChecked(Program program,
			EmbeddingDatabaseConfig config, String scope, String selector, int topN,
			String matchScope, int minMatchTokens, String matchTextFilter, TaskMonitor monitor)
			throws Exception {
		LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
		ModelServerEmbeddingProvider provider = ModelServerEmbeddingProvider.forSearch(config);
		// Checks the server (read-only: nothing is scanned or written); search runs whatever the
		// decision, and the report shows this check's decision.
		IdentityGuard.SearchCheck check =
			IdentityGuard.checkForSearchReadOnly(config, provider, monitor);
		BsimLikeResponse response = searchProgram(program, store, provider, scope, selector, topN,
			matchScope, minMatchTokens, matchTextFilter, monitor);
		return new IdentityGuard.Searched<>(response, Optional.of(check));
	}

	/** Searches with the store and provider the caller has already checked for identity. */
	public BsimLikeResponse searchProgram(Program program, LocalEmbeddingBsimStore store,
			EmbeddingProvider provider, String scope, String selector, int topN, String matchScope,
			int minMatchTokens, String matchTextFilter, TaskMonitor monitor) throws Exception {
		List<Function> functions = selectFunctions(program, scope, selector, monitor);
		List<BsimLikeFunction> payloads = extractFunctions(program, functions, 0, monitor);
		StoredFunctionSearchSpec spec = searchSpec(matchScope, program);
		int requestedTopN = normalizeTopN(topN);
		int queryTopN = expandedTopN(requestedTopN, minMatchTokens, matchTextFilter);
		BsimLikeResponse response = store.query(payloads, provider, queryTopN, spec, monitor);
		return filterResponse(response, requestedTopN, minMatchTokens, matchTextFilter);
	}

	public BsimLikeResponse reverseSearch(EmbeddingDatabaseConfig config, String stableId, int topN,
			String matchScope, Program currentProgram, TaskMonitor monitor)
			throws IOException, CancelledException {
		return reverseSearch(config, stableId, topN, matchScope, currentProgram, 0, "", monitor);
	}

	public BsimLikeResponse reverseSearch(EmbeddingDatabaseConfig config, String stableId, int topN,
			String matchScope, Program currentProgram, int minMatchTokens, String matchTextFilter,
			TaskMonitor monitor) throws IOException, CancelledException {
		int requestedTopN = normalizeTopN(topN);
		int queryTopN = expandedTopN(requestedTopN, minMatchTokens, matchTextFilter);
		LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
		StoredFunctionSearchSpec spec = searchSpec(matchScope, currentProgram);
		BsimLikeResponse response =
			store.queryStoredFunction(stableId, queryTopN, spec, monitor);
		return filterResponse(response, requestedTopN, minMatchTokens, matchTextFilter);
	}

	public BsimLikeResponse filterResponse(BsimLikeResponse response, int topN,
			int minMatchTokens, String matchTextFilter) {
		int normalizedTopN = normalizeTopN(topN);
		int minTokens = Math.max(0, minMatchTokens);
		String textFilter = matchTextFilter == null ? "" : matchTextFilter.trim();
		List<BsimLikeSimilarityResult> filteredResults = new ArrayList<>();
		Set<String> uniqueMatches = new LinkedHashSet<>();
		int totalMatches = 0;
		for (BsimLikeSimilarityResult result : response.result()) {
			List<BsimLikeSimilarityNote> notes = result.notes()
					.stream()
					.filter(note -> minTokens == 0 ||
						FunctionCodeMetrics.tokenCount(note.function()) >= minTokens)
					.filter(note -> StoredMatchNameService.storedMatchTextMatches(note.function(),
						textFilter))
					.limit(normalizedTopN)
					.toList();
			for (BsimLikeSimilarityNote note : notes) {
				uniqueMatches.add(note.function().stableId());
			}
			totalMatches += notes.size();
			filteredResults.add(new BsimLikeSimilarityResult(result.base(), notes.size(), notes));
		}
		return new BsimLikeResponse(response.totalfunc(), totalMatches, uniqueMatches.size(),
			filteredResults);
	}

	private int expandedTopN(int topN, int minMatchTokens, String matchTextFilter) {
		if (minMatchTokens <= 0 && (matchTextFilter == null || matchTextFilter.isBlank())) {
			return topN;
		}
		return Math.max(topN, Math.min(1000, topN * 8));
	}

	public List<BsimLikeFunction> extractFunctions(Program program, List<Function> functions,
			int minTokens, TaskMonitor monitor) throws CancelledException {
		List<BsimLikeFunction> payloads = new ArrayList<>();
		try (FunctionPayloadExtractor extractor = FunctionPayloadExtractor.open(program)) {
			monitor.initialize(functions.size());
			ProgressEstimate eta = ProgressEstimate.start(functions.size());
			for (Function function : functions) {
				monitor.checkCancelled();
				eta.setMessage(monitor, "Decompiling " + function.getName());
				BsimLikeFunction payload = extractor.extract(function, monitor);
				if (FunctionCodeMetrics.tokenCount(payload) >= Math.max(0, minTokens)) {
					payloads.add(payload);
				}
				eta.increment(monitor);
			}
		}
		return payloads;
	}

	public List<Function> allNonStubFunctions(Program program, TaskMonitor monitor)
			throws CancelledException {
		List<Function> functions = new ArrayList<>();
		FunctionIterator iterator = program.getFunctionManager().getFunctionsNoStubs(true);
		while (iterator.hasNext()) {
			monitor.checkCancelled();
			functions.add(iterator.next());
		}
		return functions;
	}

	public StoredFunctionSearchSpec searchSpec(String matchScope, Program currentProgram) {
		String normalized = matchScope == null || matchScope.isBlank() ? "all" :
			matchScope.trim().toLowerCase(Locale.ROOT).replace('-', '_');
		String md5 = currentProgram == null ? "" : FunctionPayloadExtractor.executableMd5(currentProgram);
		return switch (normalized) {
			case "all", "all_records" -> StoredFunctionSearchSpec.allRecords();
			case "name_sources", "names" -> StoredFunctionSearchSpec.nameSources();
			case "source", "source_repo", "source_repos", "source_repositories" ->
				StoredFunctionSearchSpec.sourceRepo();
			case "pseudo", "pseudo_c", "ghidra_pseudo_c" -> StoredFunctionSearchSpec.pseudoC();
			case "other_binary", "other_binaries", "other_pseudo_c" -> {
				if (md5.isBlank()) {
					throw new IllegalArgumentException("match-scope " + matchScope +
						" requires a current program");
				}
				yield StoredFunctionSearchSpec.otherBinaryPseudoC(md5);
			}
			case "non_current", "all_non_current", "all_except_current" -> {
				if (md5.isBlank()) {
					throw new IllegalArgumentException("match-scope " + matchScope +
						" requires a current program");
				}
				yield StoredFunctionSearchSpec.allExceptCurrentProgramPseudoC(md5);
			}
			case "name_sources_non_current", "non_current_name_sources" -> {
				if (md5.isBlank()) {
					throw new IllegalArgumentException("match-scope " + matchScope +
						" requires a current program");
				}
				yield StoredFunctionSearchSpec.nameSourcesExceptCurrentProgramPseudoC(md5);
			}
			default -> throw new IllegalArgumentException("Unknown match scope: " + matchScope);
		};
	}

	private List<Function> functionsNamed(Program program, String name, TaskMonitor monitor)
			throws CancelledException {
		if (name == null || name.isBlank()) {
			throw new IllegalArgumentException("--function is required for --scope name");
		}
		List<Function> matches = new ArrayList<>();
		for (Function function : allNonStubFunctions(program, monitor)) {
			if (function.getName().equals(name) || function.getName(true).equals(name)) {
				matches.add(function);
			}
		}
		if (matches.isEmpty()) {
			throw new IllegalArgumentException("No function named " + name);
		}
		return matches;
	}

	private Function requireFunctionAtAddress(Program program, String text) {
		if (text == null || text.isBlank()) {
			throw new IllegalArgumentException("--address is required for --scope address");
		}
		Address address = program.getAddressFactory().getAddress(text.trim());
		if (address == null) {
			throw new IllegalArgumentException("Invalid address: " + text);
		}
		Function function = program.getFunctionManager().getFunctionAt(address);
		if (function == null) {
			throw new IllegalArgumentException("No function at " + text);
		}
		return function;
	}

	private int normalizeTopN(int topN) {
		return topN < 1 ? DEFAULT_TOP_N : topN;
	}
}
