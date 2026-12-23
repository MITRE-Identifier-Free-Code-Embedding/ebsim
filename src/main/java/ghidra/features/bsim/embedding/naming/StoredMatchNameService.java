package ghidra.features.bsim.embedding.naming;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.identity.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.function.BooleanSupplier;

import com.google.gson.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

public final class StoredMatchNameService {
	private static final int DEFAULT_MAX_MATCHES = 50;
	private static final Gson GSON = new GsonBuilder().disableHtmlEscaping().create();

	public SourceMatchPlan planRenames(Program program, EmbeddingDatabaseConfig config,
			SourceMatchNameOptions options, TaskMonitor monitor) throws Exception {
		return planRenamesChecked(program, config, options, monitor).result();
	}

	/**
	 * As {@link #planRenames}, with the identity check its search ran, for its report; empty when
	 * there was nothing to search.
	 */
	public IdentityGuard.Searched<SourceMatchPlan> planRenamesChecked(Program program,
			EmbeddingDatabaseConfig config, SourceMatchNameOptions options, TaskMonitor monitor)
			throws Exception {
		Optional<IdentityGuard.SearchCheck> check = Optional.empty();
		List<Function> functions = allNonStubFunctions(program, monitor);
		List<Function> queryFunctions = new ArrayList<>();
		List<BsimLikeFunction> payloads = new ArrayList<>();
		int skippedExistingNames = 0;
		int skippedBinaryTokens = 0;
		try (FunctionPayloadExtractor extractor = FunctionPayloadExtractor.open(program)) {
			monitor.initialize(functions.size());
			ProgressEstimate eta = ProgressEstimate.start(functions.size());
			for (Function function : functions) {
				monitor.checkCancelled();
				if (!options.overwriteExistingNames() && !hasDefaultFunctionName(function)) {
					skippedExistingNames++;
					eta.increment(monitor);
					continue;
				}
				eta.setMessage(monitor, "Decompiling " + function.getName());
				BsimLikeFunction payload = extractor.extract(function, monitor);
				if (FunctionCodeMetrics.tokenCount(payload) < options.minBinaryTokens()) {
					skippedBinaryTokens++;
					eta.increment(monitor);
					continue;
				}
				queryFunctions.add(function);
				payloads.add(payload);
				eta.increment(monitor);
			}
		}

		List<SourceMatchRename> renames = List.of();
		if (!payloads.isEmpty()) {
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
			String executableMd5 = FunctionPayloadExtractor.executableMd5(program);
			StoredFunctionSearchScope currentProgramScope =
				StoredFunctionSearchScope.currentProgramPseudoC(executableMd5);
			StoredFunctionSearchSpec candidateSpec =
				options.sourceMode().toSearchSpec(executableMd5);
			// Only with something to search: an empty plan needs no server.
			ModelServerEmbeddingProvider provider = ModelServerEmbeddingProvider.forSearch(config);
			// Checks the server for this plan's report; read-only.
			check = Optional.of(IdentityGuard.checkForSearchReadOnly(config, provider, monitor));
			BsimLikeResponse response =
				queryRenameCandidates(store, payloads, provider, DEFAULT_MAX_MATCHES, candidateSpec,
					options, monitor);
			try (StoredFunctionTopMatchResolver resolver =
				options.mutualFilter() == MutualTopFilter.ALL ? null :
					store.createTopMatchResolver(monitor)) {
				renames = buildSourceMatchRenames(program, queryFunctions, response,
					currentProgramScope, resolver, options, monitor);
			}
		}
		int skippedNoAllowedMatch = queryFunctions.size() - renames.size();
		SourceMatchRenameSummary summary = new SourceMatchRenameSummary(functions.size(),
			skippedExistingNames, skippedBinaryTokens, skippedNoAllowedMatch);
		return new IdentityGuard.Searched<>(new SourceMatchPlan(renames, summary), check);
	}

	public BsimLikeResponse queryRenameCandidates(LocalEmbeddingBsimStore store,
			List<BsimLikeFunction> payloads, EmbeddingProvider provider, int legacyMaxMatches,
			StoredFunctionSearchSpec spec, SourceMatchNameOptions options, TaskMonitor monitor)
			throws IOException, CancelledException {
		return options.minMargin() == null
			? store.query(payloads, provider, legacyMaxMatches, spec, monitor)
			: store.queryExactNameSources(payloads, provider, spec, monitor);
	}

	public RenameApplyResult applyRenames(Program program, List<SourceMatchRename> renames,
			TaskMonitor monitor) throws CancelledException {
		return applyRenames(program, renames, monitor, () -> true);
	}

	public RenameApplyResult applyRenames(Program program, List<SourceMatchRename> renames,
			TaskMonitor monitor, BooleanSupplier reviewCurrent) throws CancelledException {
		checkReviewCurrent(reviewCurrent, monitor);
		return StoredMatchTransactions.headless(program, "Apply Embedding Stored Match Names", () ->
			applyInTransaction(program, renames, monitor, reviewCurrent));
	}

	public RenameApplyResult applyReviewedRenames(Program program, List<SourceMatchRename> renames,
			TaskMonitor monitor, BooleanSupplier reviewCurrent) throws CancelledException {
		checkReviewCurrent(reviewCurrent, monitor);
		return StoredMatchTransactions.interactive(program, "Apply Embedding Stored Match Names",
			monitor, active -> applyInTransaction(program, renames, active, reviewCurrent));
	}

	private RenameApplyResult applyInTransaction(Program program, List<SourceMatchRename> renames,
			TaskMonitor monitor, BooleanSupplier reviewCurrent) throws CancelledException {
		int renamed = 0;
		int unchanged = 0;
		int failed = 0;
		int stale = 0;
		List<SourceMatchUndo> undoRecords = new ArrayList<>();
		monitor.initialize(renames.size());
		ProgressEstimate eta = ProgressEstimate.start(renames.size());
		for (SourceMatchRename rename : renames) {
			checkReviewCurrent(reviewCurrent, monitor);
			SourceMatchRename.ReviewedTarget target = rename.reviewedTarget();
			Function function = target == null ? rename.function() : target.resolve(program);
			if (function == null || (target != null && SourceMatchNameUtilities
				.existingNameBelongsToOtherFunction(program, function, rename.newName(),
					function.getParentNamespace()))) {
				stale++;
				eta.increment(monitor);
				continue;
			}
			String oldName = function.getName();
			eta.setMessage(monitor, "Renaming " + oldName);
			if (oldName.equals(rename.newName())) {
				unchanged++;
				eta.increment(monitor);
				continue;
			}
			try {
				Symbol symbol = function.getSymbol();
				SourceType oldSourceType =
					symbol == null ? SourceType.DEFAULT : symbol.getSource();
				String oldPlateComment =
					program.getListing().getComment(CommentType.PLATE,
						function.getEntryPoint());
				function.setName(rename.newName(), SourceType.USER_DEFINED);
				String appliedPlateComment =
					sourceMatchRenamePlateComment(oldName, rename.newName(),
						rename.sourceMatch(), rename.similarity(), rename.mutualStatus(),
						oldPlateComment);
				program.getListing().setComment(function.getEntryPoint(), CommentType.PLATE,
					appliedPlateComment);
				undoRecords.add(new SourceMatchUndo(function, oldName, oldSourceType,
					oldPlateComment, rename.newName(), appliedPlateComment));
				renamed++;
			}
			catch (DuplicateNameException | InvalidInputException e) {
				failed++;
			}
			eta.increment(monitor);
		}
		checkReviewCurrent(reviewCurrent, monitor);
		return new RenameApplyResult(renamed, unchanged, failed, stale, undoRecords);
	}

	private static void checkReviewCurrent(BooleanSupplier reviewCurrent, TaskMonitor monitor)
			throws CancelledException {
		monitor.checkCancelled();
		if (!reviewCurrent.getAsBoolean()) {
			throw new CancelledException();
		}
	}

	public UndoApplyResult undoRenames(Program program, SourceMatchUndoBatch batch,
			TaskMonitor monitor) throws CancelledException {
		monitor.checkCancelled();
		return StoredMatchTransactions.headless(program, "Undo Embedding Stored Match Names", () ->
			undoInTransaction(program, batch, monitor));
	}

	public UndoApplyResult undoReviewedRenames(Program program, SourceMatchUndoBatch batch,
			TaskMonitor monitor) throws CancelledException {
		monitor.checkCancelled();
		return StoredMatchTransactions.interactive(program, "Undo Embedding Stored Match Names",
			monitor, active -> undoInTransaction(program, batch, active));
	}

	private UndoApplyResult undoInTransaction(Program program, SourceMatchUndoBatch batch,
			TaskMonitor monitor) throws CancelledException {
		int restored = 0;
		int skippedChanged = 0;
		int failed = 0;
		monitor.initialize(batch.undoRecords().size());
		ProgressEstimate eta = ProgressEstimate.start(batch.undoRecords().size());
		for (SourceMatchUndo undo : batch.undoRecords()) {
			monitor.checkCancelled();
			eta.setMessage(monitor, "Restoring " + undo.appliedName());
			Function function = undo.function();
			try {
				if (!function.getName().equals(undo.appliedName())) {
					skippedChanged++;
					eta.increment(monitor);
					continue;
				}
				SourceType sourceType =
					undo.oldSourceType() == null ? SourceType.DEFAULT : undo.oldSourceType();
				function.setName(sourceType == SourceType.DEFAULT ? null : undo.oldName(), sourceType);
				Address entry = function.getEntryPoint();
				String currentComment = program.getListing().getComment(CommentType.PLATE, entry);
				String restoredComment = commentWithoutProvenance(undo, currentComment);
				if (!Objects.equals(currentComment, restoredComment)) {
					program.getListing().setComment(entry, CommentType.PLATE, restoredComment);
				}
				restored++;
			}
			catch (DuplicateNameException | InvalidInputException e) {
				failed++;
			}
			eta.increment(monitor);
		}
		monitor.checkCancelled();
		return new UndoApplyResult(restored, skippedChanged, failed);
	}

	private static String commentWithoutProvenance(SourceMatchUndo undo, String current) {
		String applied = undo.appliedPlateComment();
		String original = undo.oldPlateComment();
		if (Objects.equals(applied, current)) {
			return original;
		}
		if (applied == null || current == null) {
			return current;
		}
		String suffix = original == null || original.isBlank() ? "" : "\n\n" + original;
		if (!applied.endsWith(suffix)) {
			return current;
		}
		String provenance = applied.substring(0, applied.length() - suffix.length());
		if (current.startsWith(provenance + "\n\n")) {
			return current.substring(provenance.length() + 2);
		}
		if (current.startsWith(provenance + "\n")) {
			return current.substring(provenance.length() + 1);
		}
		return current;
	}

	public void writeUndoLog(List<SourceMatchUndo> undoRecords, Path path) throws IOException {
		Files.createDirectories(path.toAbsolutePath().getParent());
		try (BufferedWriter writer = Files.newBufferedWriter(path, StandardCharsets.UTF_8)) {
			for (SourceMatchUndo undo : undoRecords) {
				JsonObject object = new JsonObject();
				object.addProperty("recordType", "undoRecord");
				object.addProperty("entryAddress", addressString(undo.function()));
				object.addProperty("oldName", undo.oldName());
				object.addProperty("oldSourceType",
					undo.oldSourceType() == null ? SourceType.DEFAULT.name() :
						undo.oldSourceType().name());
				object.addProperty("oldPlateComment", undo.oldPlateComment());
				object.addProperty("appliedName", undo.appliedName());
				object.addProperty("appliedPlateComment", undo.appliedPlateComment());
				writer.write(GSON.toJson(object));
				writer.newLine();
			}
		}
	}

	public SourceMatchUndoBatch readUndoLog(Program program, Path path) throws IOException {
		List<SourceMatchUndo> records = new ArrayList<>();
		try (BufferedReader reader = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
			String line;
			while ((line = reader.readLine()) != null) {
				if (line.isBlank()) {
					continue;
				}
				JsonObject object = JsonParser.parseString(line).getAsJsonObject();
				if (!"undoRecord".equals(jsonString(object, "recordType"))) {
					continue;
				}
				Address address = program.getAddressFactory().getAddress(
					jsonString(object, "entryAddress"));
				if (address == null) {
					continue;
				}
				Function function = program.getFunctionManager().getFunctionAt(address);
				if (function == null) {
					continue;
				}
				SourceType oldSourceType = SourceType.valueOf(
					jsonString(object, "oldSourceType", SourceType.DEFAULT.name()));
				records.add(new SourceMatchUndo(function, jsonString(object, "oldName"),
					oldSourceType, jsonNullableString(object, "oldPlateComment"),
					jsonString(object, "appliedName"),
					jsonNullableString(object, "appliedPlateComment")));
			}
		}
		return new SourceMatchUndoBatch(program, records);
	}

	public List<SourceMatchRename> buildSourceMatchRenames(Program program,
			List<Function> queryFunctions, BsimLikeResponse response,
			StoredFunctionSearchScope currentProgramScope, StoredFunctionTopMatchResolver resolver,
			SourceMatchNameOptions options, TaskMonitor monitor)
			throws IOException, CancelledException {
		Map<String, StoredFunctionPreview> reverseCache = new HashMap<>();
		Set<String> plannedNames = new HashSet<>();
		List<SourceMatchRename> renames = new ArrayList<>();
		List<BsimLikeSimilarityResult> results = response.result();
		monitor.initialize(results.size());
		ProgressEstimate eta = ProgressEstimate.start(results.size());
		for (int i = 0; i < results.size(); i++) {
			monitor.checkCancelled();
			Function function = queryFunctions.get(i);
			BsimLikeSimilarityResult result = results.get(i);
			eta.setMessage(monitor, "Selecting name for " + function.getName());
			SourceMatchRename rename = bestRenameForFunction(program, function, result,
				currentProgramScope, resolver, reverseCache, plannedNames, options);
			if (rename != null) {
				renames.add(rename);
			}
			eta.increment(monitor);
		}
		return renames;
	}

	record MarginMatch(BsimLikeSimilarityNote winner, BsimLikeSimilarityNote runnerUp) {}

	static MarginMatch marginMatch(List<BsimLikeSimilarityNote> notes, double minimumMargin,
			int minimumSourceTokens, String sourceTextFilter) {
		BsimLikeSimilarityNote winner = null;
		for (BsimLikeSimilarityNote note : notes) {
			if (!note.function().canProvideName()) {
				continue;
			}
			if (winner == null) {
				winner = note;
				continue;
			}
			if (winner.function().sameStoredFunctionIdentity(note.function())) {
				continue;
			}
			double gap = winner.similarity() - note.similarity();
			if (!Double.isFinite(gap) || gap <= 0 || gap < minimumMargin ||
				FunctionCodeMetrics.tokenCount(winner.function()) < minimumSourceTokens ||
				!storedMatchTextMatches(winner.function(), sourceTextFilter)) {
				return null;
			}
			return new MarginMatch(winner, note);
		}
		return null;
	}

	private SourceMatchRename bestRenameForFunction(Program program, Function function,
			BsimLikeSimilarityResult result, StoredFunctionSearchScope currentProgramScope,
			StoredFunctionTopMatchResolver resolver,
			Map<String, StoredFunctionPreview> reverseCache, Set<String> plannedNames,
			SourceMatchNameOptions options) throws IOException {
		if (options.minMargin() != null) {
			MarginMatch match = marginMatch(result.notes(), options.minMargin(),
				options.minSourceTokens(), options.sourceTextFilter());
			if (match == null) {
				return null;
			}
			BsimLikeSimilarityNote winner = match.winner();
			BsimLikeFunction source = winner.function();
			StoredFunctionReciprocity.Status mutualStatus = mutualStatusForBatchRename(result.base(),
				source, currentProgramScope, resolver, reverseCache);
			if (!options.mutualFilter().matches(mutualStatus)) {
				return null;
			}
			String newName = SourceMatchNameUtilities.uniqueNameForFunction(program, function,
				source.functionName(), plannedNames);
			return new SourceMatchRename(function, result.base(), source, winner.similarity(),
				mutualStatus, newName, match.runnerUp());
		}
		for (BsimLikeSimilarityNote note : result.notes()) {
			if (note.similarity() < options.minSimilarity()) {
				break;
			}
			BsimLikeFunction source = note.function();
			if (!source.canProvideName()) {
				continue;
			}
			if (FunctionCodeMetrics.tokenCount(source) < options.minSourceTokens()) {
				continue;
			}
			if (!storedMatchTextMatches(source, options.sourceTextFilter())) {
				continue;
			}
			StoredFunctionReciprocity.Status mutualStatus =
				mutualStatusForBatchRename(result.base(), source, currentProgramScope, resolver,
					reverseCache);
			if (!options.mutualFilter().matches(mutualStatus)) {
				continue;
			}
			String newName = SourceMatchNameUtilities.uniqueNameForFunction(program, function,
				source.functionName(), plannedNames);
			return new SourceMatchRename(function, result.base(), source, note.similarity(),
				mutualStatus, newName);
		}
		return null;
	}

	private StoredFunctionReciprocity.Status mutualStatusForBatchRename(BsimLikeFunction queryFunction,
			BsimLikeFunction source, StoredFunctionSearchScope currentProgramScope,
			StoredFunctionTopMatchResolver resolver, Map<String, StoredFunctionPreview> reverseCache)
			throws IOException {
		if (resolver == null) {
			return StoredFunctionReciprocity.Status.UNKNOWN;
		}
		StoredFunctionPreview reverse;
		try {
			reverse = reverseCache.computeIfAbsent(source.stableId(), key -> {
				try {
					return resolver.resolve(source, currentProgramScope);
				}
				catch (IOException e) {
					throw new UncheckedIOException(e);
				}
			});
		}
		catch (UncheckedIOException e) {
			throw e.getCause();
		}
		if (!reverse.hasTopMatch()) {
			return StoredFunctionReciprocity.Status.NOT_MUTUAL;
		}
		return sameCurrentFunction(queryFunction, reverse.topMatch()) ?
			StoredFunctionReciprocity.Status.MUTUAL :
			StoredFunctionReciprocity.Status.NOT_MUTUAL;
	}

	public static boolean hasDefaultFunctionName(Function function) {
		Symbol symbol = function.getSymbol();
		return symbol == null || symbol.getSource() == SourceType.DEFAULT;
	}

	public static boolean sameCurrentFunction(BsimLikeFunction queryFunction,
			BsimLikeFunction storedFunction) {
		return storedFunction != null &&
			storedFunction.origin() == FunctionOrigin.GHIDRA_PSEUDO_C &&
			queryFunction.executableMd5().equals(storedFunction.executableMd5()) &&
			queryFunction.address() == storedFunction.address();
	}

	public static boolean storedMatchTextMatches(BsimLikeFunction match, String filter) {
		if (filter == null || filter.isBlank()) {
			return true;
		}
		String text = (match.origin().displayName() + " " + match.functionName() + " " +
			match.executableName() + " " + match.executableMd5() + " " + match.repository() + " " +
			match.reference() + " " + match.filePath() + " " + match.sourceUri() + " " +
			match.architecture() + " " + match.compiler() + " " + storedMatchLocation(match))
					.toLowerCase(Locale.ROOT);
		return text.contains(filter.toLowerCase(Locale.ROOT));
	}

	public static String sourceMatchRenamePlateComment(String oldName, String newName,
			BsimLikeFunction sourceMatch, double similarity,
			StoredFunctionReciprocity.Status mutualStatus, String existingComment) {
		StringBuilder builder = new StringBuilder();
		builder.append("Embedding BSim renamed this function from ")
				.append(oldName)
				.append(" to ")
				.append(newName)
				.append(" using stored match ")
				.append(sourceMatch.functionName())
				.append(" (similarity ")
				.append(String.format(Locale.ROOT, "%.6f", similarity))
				.append(").");
		builder.append("\nMatch: ").append(sourceMatch.origin().displayName())
				.append(" ")
				.append(storedMatchContainer(sourceMatch));
		String location = storedMatchLocation(sourceMatch);
		if (!location.isBlank()) {
			builder.append(" ").append(location);
		}
		if (mutualStatus != StoredFunctionReciprocity.Status.UNKNOWN) {
			builder.append("\nMutual top: ").append(mutualStatus.label());
		}
		if (existingComment != null && !existingComment.isBlank()) {
			builder.append("\n\n").append(existingComment);
		}
		return builder.toString();
	}

	public static String storedMatchContainer(BsimLikeFunction match) {
		if (match.origin() != FunctionOrigin.SOURCE_REPO) {
			return match.executableName() + " " + match.executableMd5();
		}
		String repository = match.repository().isBlank() ? match.executableName() : match.repository();
		String reference = match.reference().isBlank() ? "" : " @ " + match.reference();
		return repository + reference;
	}

	public static String storedMatchLocation(BsimLikeFunction match) {
		if (match.origin() != FunctionOrigin.SOURCE_REPO) {
			return "0x" + Long.toUnsignedString(match.address(), 16);
		}
		String path = match.filePath().isBlank() ? match.sourceUri() : match.filePath();
		if (match.startLine() > 0 && match.endLine() >= match.startLine()) {
			return path + ":" + match.startLine() + "-" + match.endLine();
		}
		return path;
	}

	private List<Function> allNonStubFunctions(Program program, TaskMonitor monitor)
			throws CancelledException {
		List<Function> functions = new ArrayList<>();
		FunctionIterator iterator = program.getFunctionManager().getFunctionsNoStubs(true);
		while (iterator.hasNext()) {
			monitor.checkCancelled();
			functions.add(iterator.next());
		}
		return functions;
	}

	private String addressString(Function function) {
		return function.getEntryPoint().toString();
	}

	private static String jsonString(JsonObject object, String key) {
		return jsonString(object, key, "");
	}

	private static String jsonString(JsonObject object, String key, String defaultValue) {
		JsonElement element = object.get(key);
		return element == null || element.isJsonNull() ? defaultValue : element.getAsString();
	}

	private static String jsonNullableString(JsonObject object, String key) {
		JsonElement element = object.get(key);
		return element == null || element.isJsonNull() ? null : element.getAsString();
	}
}
