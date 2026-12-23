package ghidra.features.bsim.embedding.headless;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.engine.BuiltinAddress;
import ghidra.features.bsim.embedding.engine.BuiltinEngineResolver;
import ghidra.features.bsim.embedding.identity.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.List;
import java.util.Locale;

import com.google.gson.*;

import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;

public final class HeadlessResultWriter implements AutoCloseable {
	private static final Gson GSON = new GsonBuilder().disableHtmlEscaping().create();
	private static final Gson IDENTITY_GSON = GSON.newBuilder().serializeNulls().create();
	private static final String REEMBED_REMEDY = "--command rebuild-vectors --only-differing --apply";

	private final BufferedWriter writer;
	private final boolean includeBodies;

	private HeadlessResultWriter(Path output, boolean includeBodies) throws IOException {
		this.includeBodies = includeBodies;
		if (output == null) {
			this.writer = null;
		}
		else {
			Path parent = output.toAbsolutePath().getParent();
			if (parent != null) {
				Files.createDirectories(parent);
			}
			this.writer = Files.newBufferedWriter(output, StandardCharsets.UTF_8);
		}
	}

	public static HeadlessResultWriter open(Path output, boolean includeBodies) throws IOException {
		return new HeadlessResultWriter(output, includeBodies);
	}

	public void writeDataSources(List<EmbeddingDataSource> sources) throws IOException {
		for (EmbeddingDataSource source : sources) {
			JsonObject object = record("dataSource");
			addDataSource(object, source);
			writeRecord(object);
		}
	}

	public String writeStatus(EmbeddingDatabaseMetadata metadata,
			List<EmbeddingDataSource> sources, Program currentProgram, IdentityReport identity)
			throws IOException {
		writeDataSources(sources);
		JsonObject summary = summary("status");
		addDatabase(summary, metadata);
		addEngine(summary, metadata.serverAddress());
		summary.addProperty("dataSourceCount", sources.size());
		int functions = sources.stream().mapToInt(EmbeddingDataSource::functionCount).sum();
		int nameSources = sources.stream().mapToInt(EmbeddingDataSource::nameAuthorityCount).sum();
		summary.addProperty("functionCount", functions);
		summary.addProperty("nameAuthorityCount", nameSources);
		if (currentProgram != null) {
			addProgram(summary, currentProgram);
		}
		return writeIdentitySummary(summary, identity);
	}

	public String writeConfigured(EmbeddingDatabaseConfig config, IdentityReport identity)
			throws IOException {
		JsonObject summary = summary("configure-db");
		summary.addProperty("database", config.directory().toAbsolutePath().toString());
		summary.addProperty("serverAddress", config.serverAddress());
		summary.addProperty("modelId", config.modelId());
		summary.addProperty("dimension", config.dimension());
		addEngine(summary, config.serverAddress());
		return writeIdentitySummary(summary, identity);
	}

	private static void addEngine(JsonObject summary, String address) {
		if (!BuiltinAddress.isBuiltin(address)) {
			return;
		}
		BuiltinEngineResolver.EngineStatus status;
		try {
			status = BuiltinEngineResolver.status(BuiltinAddress.parse(address));
		}
		catch (IOException | IllegalArgumentException e) {
			status = new BuiltinEngineResolver.EngineStatus("unknown", null, null, null);
		}
		JsonObject engine = new JsonObject();
		engine.addProperty("address", address);
		engine.addProperty("state", status.state());
		engine.addProperty("device", status.device());
		engine.addProperty("build", status.build());
		engine.addProperty("modelFile", status.modelFile());
		summary.add("engine", engine);
	}

	public String writeProgramIngest(ProgramIngestResult result, Program program,
			IdentityReport identity)
			throws IOException {
		JsonObject summary = summary("ingest-program");
		addProgram(summary, program);
		summary.addProperty("scannedFunctions", result.scannedFunctions());
		summary.addProperty("skippedByTokenFilter", result.skippedByTokenFilter());
		summary.addProperty("candidateFunctions", result.candidateFunctions());
		summary.addProperty("ingestedFunctions", result.ingestedFunctions());
		summary.addProperty("cutInputs", result.cutInputs());
		summary.addProperty("identityMessage", result.identity().message());
		return writeIdentitySummary(summary, identity);
	}

	public String writeRepoIngest(RepoIngestResult result, IdentityReport identity) throws IOException {
		JsonObject summary = summary("ingest-source");
		summary.addProperty("repository", result.repository());
		summary.addProperty("reference", result.reference());
		summary.addProperty("primaryLanguage", result.primaryLanguage());
		summary.addProperty("scannedFiles", result.scannedFiles());
		summary.addProperty("skippedFiles", result.skippedFiles());
		summary.addProperty("extractedFunctions", result.extractedFunctions());
		summary.addProperty("ingestedFunctions", result.ingestedFunctions());
		summary.addProperty("cutInputs", result.cutInputs());
		summary.addProperty("identityMessage", result.identity().message());
		return writeIdentitySummary(summary, identity);
	}

	public String writeSearchResults(String command, BsimLikeResponse response, IdentityReport identity)
			throws IOException {
		int queryCount = 0;
		int resultCount = 0;
		for (BsimLikeSimilarityResult result : response.result()) {
			queryCount++;
			for (BsimLikeSimilarityNote note : result.notes()) {
				resultCount++;
				JsonObject object = record("searchResult");
				object.addProperty("command", command);
				addFunction(object, "", result.base());
				addFunction(object, "match", note.function());
				object.addProperty("similarity", note.similarity());
				writeRecord(object);
			}
		}
		JsonObject summary = summary(command);
		summary.addProperty("queryCount", queryCount);
		summary.addProperty("resultCount", resultCount);
		summary.addProperty("totalfunc", response.totalfunc());
		summary.addProperty("totalmatch", response.totalmatch());
		summary.addProperty("uniquematch", response.uniquematch());
		return writeIdentitySummary(summary, identity);
	}

	public String writeRenameCandidates(SourceMatchPlan plan, IdentityReport identity)
			throws IOException {
		for (SourceMatchRename rename : plan.renames()) {
			JsonObject object = record("renameCandidate");
			addRename(object, rename);
			writeRecord(object);
		}
		JsonObject summary = summary("suggest-names");
		summary.addProperty("candidateCount", plan.renames().size());
		summary.addProperty("scannedFunctions", plan.summary().scannedFunctions());
		summary.addProperty("skippedExistingNames", plan.summary().skippedExistingNames());
		summary.addProperty("skippedBinaryTokens", plan.summary().skippedBinaryTokens());
		summary.addProperty("skippedNoAllowedMatch", plan.summary().skippedNoAllowedMatch());
		return writeIdentitySummary(summary, identity);
	}

	public String writeRenameApplied(SourceMatchPlan plan, RenameApplyResult result)
			throws IOException {
		for (SourceMatchRename rename : plan.renames()) {
			JsonObject object = record("renameCandidate");
			addRename(object, rename);
			writeRecord(object);
		}
		for (SourceMatchUndo undo : result.undoRecords()) {
			JsonObject object = record("renameApplied");
			object.addProperty("functionName", undo.oldName());
			object.addProperty("entryAddress", undo.function().getEntryPoint().toString());
			object.addProperty("oldName", undo.oldName());
			object.addProperty("newName", undo.appliedName());
			object.addProperty("commentChanged",
				!stringEquals(undo.oldPlateComment(), undo.appliedPlateComment()));
			writeRecord(object);
		}
		JsonObject summary = summary("apply-names");
		summary.addProperty("candidateCount", plan.renames().size());
		summary.addProperty("renamed", result.renamed());
		summary.addProperty("unchanged", result.unchanged());
		summary.addProperty("failed", result.failed());
		writeRecord(summary);
		return GSON.toJson(summary);
	}

	public String writeUndoApplied(UndoApplyResult result) throws IOException {
		JsonObject summary = summary("undo-names");
		summary.addProperty("restored", result.restored());
		summary.addProperty("skippedChanged", result.skippedChanged());
		summary.addProperty("failed", result.failed());
		writeRecord(summary);
		return GSON.toJson(summary);
	}

	public String writeRemoveDataSource(EmbeddingDataSource source, int removed)
			throws IOException {
		JsonObject object = record("dataSourceRemoved");
		addDataSource(object, source);
		object.addProperty("removedFunctions", removed);
		writeRecord(object);
		JsonObject summary = summary("remove-data-source");
		summary.addProperty("removedFunctions", removed);
		summary.addProperty("dataSourceId", source.cacheKey());
		summary.addProperty("displayName", source.displayName());
		writeRecord(summary);
		return GSON.toJson(summary);
	}

	public String writeError(String command, Throwable throwable) throws IOException {
		return writeError(command, throwable, null);
	}

	public String writeError(String command, Throwable throwable, DatabaseIdentity.Kind databaseKind)
			throws IOException {
		JsonObject error = record("error");
		error.addProperty("command", command == null ? "" : command);
		error.addProperty("exceptionClass", rootCause(throwable).getClass().getName());
		SearchQueryException query = findCause(throwable, SearchQueryException.class);
		IdentityRefusedException refusal = findCause(throwable, IdentityRefusedException.class);
		ServerCheckException check = findCause(throwable, ServerCheckException.class);
		if (query != null) {
			boolean functionSearch = command != null &&
				"search-program".equalsIgnoreCase(command.trim().replace('_', '-'));
			error.addProperty("message", functionSearch ? query.functionSearchMessage() : query.getMessage());
		}
		else if (refusal != null) {
			error.addProperty("message", identityRefusalMessage(command, refusal));
			error.addProperty("stage", "IDENTITY");
			if (databaseKind == DatabaseIdentity.Kind.LEGACY_DIFFERING) {
				error.addProperty("remedy", REEMBED_REMEDY);
			}
		}
		else if (check != null) {
			error.addProperty("message", check.explanation());
		}
		else {
			error.addProperty("message", throwableMessage(throwable));
		}
		if (check != null && refusal == null) {
			error.addProperty("stage", check.stage().name());
			JsonArray verify = new JsonArray();
			(query == null ? check.verifyCommands() : query.verifyCommands()).forEach(verify::add);
			error.add("verify", verify);
		}
		writeRecord(error);
		return GSON.toJson(error);
	}

	public String writeRebuild(RebuildResult result, IdentityReport identity) throws IOException {
		JsonObject summary = summary("rebuild-vectors");
		summary.addProperty("scope", jsonName(result.scope()));
		summary.addProperty("rows", result.rows());
		summary.addProperty("reembedded", result.reembedded());
		summary.addProperty("unchanged", result.unchanged());
		summary.addProperty("keptVerbatim", result.keptVerbatim());
		summary.addProperty("cutInputs", result.cutInputs());
		summary.addProperty("backup", result.backup().toString());
		summary.addProperty("nameNote", result.nameNote());
		return writeIdentitySummary(summary, identity);
	}

	private String writeIdentitySummary(JsonObject summary, IdentityReport report) throws IOException {
		// Keep the existing omission of null summary fields. Identity fields have explicit nulls.
		summary.entrySet().removeIf(entry -> entry.getValue().isJsonNull());
		summary.add("identity", identityJson(report));
		String json = IDENTITY_GSON.toJson(summary);
		writeRecord(json);
		return json;
	}

	private static JsonObject identityJson(IdentityReport report) {
		DatabaseIdentity database = report.database();
		BodyScanResult scan = database.scan();
		JsonObject identity = new JsonObject();
		identity.addProperty("kind", jsonName(database.kind()));
		identity.addProperty("modelId", database.modelId());
		identity.addProperty("inputRule", database.inputRule() == null ? null : database.inputRule().label());
		identity.addProperty("verifiedOn", database.verifiedOn() == null ? null : database.verifiedOn().toString());
		identity.addProperty("verifiedBy", database.verifiedBy());
		identity.addProperty("storedRows", scan == null ? null : scan.rows());
		identity.addProperty("differingBodies", scan == null ? null : scan.differing());
		identity.addProperty("rebuildRunning", report.lockFile().isPresent());
		identity.addProperty("backupPresent", report.backupPresent());
		if (database.kind() == DatabaseIdentity.Kind.LEGACY_DIFFERING) {
			identity.addProperty("remedy", REEMBED_REMEDY);
		}
		JsonObject server = new JsonObject();
		server.addProperty("verdict", report.lastServerVerdict()
				.map(HeadlessResultWriter::jsonName).orElse("not-checked"));
		server.addProperty("severity", report.lastServerDecision()
				.map(decision -> jsonName(decision.severity())).orElse(null));
		server.addProperty("message", report.lastServerDecision().map(IdentityDecision::message)
				.orElse(null));
		identity.add("server", server);
		return identity;
	}

	private static String identityRefusalMessage(String command, IdentityRefusedException refusal) {
		if (refusal.customModelMismatch() == null) {
			return refusal.getMessage();
		}
		if (command != null && "configure-db".equalsIgnoreCase(command.trim().replace('_', '-'))) {
			return refusal.customModelMismatch() +
				" Pass --allow-custom-model to create a custom-model database.";
		}
		return refusal.getMessage() + " Pass --allow-custom-model to consent to this custom model.";
	}

	private static String jsonName(Enum<?> value) {
		return value.name().toLowerCase(Locale.ROOT).replace('_', '-');
	}

	private JsonObject record(String type) {
		JsonObject object = new JsonObject();
		object.addProperty("recordType", type);
		return object;
	}

	private JsonObject summary(String command) {
		JsonObject object = record("summary");
		object.addProperty("command", command);
		return object;
	}

	private void writeRecord(JsonObject object) throws IOException {
		if (writer != null) {
			writeRecord(GSON.toJson(object));
		}
	}

	private void writeRecord(String json) throws IOException {
		if (writer == null) {
			return;
		}
		writer.write(json);
		writer.newLine();
	}

	private void addDatabase(JsonObject object, EmbeddingDatabaseMetadata metadata) {
		object.addProperty("database", metadata.directory().toAbsolutePath().toString());
		object.addProperty("serverAddress", metadata.serverAddress());
		object.addProperty("modelId", metadata.modelId());
		object.addProperty("dimension", metadata.dimension());
	}

	private void addProgram(JsonObject object, Program program) {
		object.addProperty("programName", program.getName());
		object.addProperty("executableMd5", FunctionPayloadExtractor.executableMd5(program));
	}

	private void addFunction(JsonObject object, String prefix, BsimLikeFunction function) {
		String key = prefix == null || prefix.isBlank() ? "" : prefix;
		addProperty(object, key, "stableId", function.stableId());
		addProperty(object, key, "sourceOrigin", function.origin().name());
		addProperty(object, key, "programName", function.executableName());
		addProperty(object, key, "executableMd5", function.executableMd5());
		addProperty(object, key, "functionName", function.functionName());
		addProperty(object, key, "entryAddress", "0x" + Long.toUnsignedString(function.address(), 16));
		addProperty(object, key, "repository", function.repository());
		addProperty(object, key, "reference", function.reference());
		addProperty(object, key, "filePath", function.filePath());
		addProperty(object, key, "lineStart", function.startLine());
		addProperty(object, key, "lineEnd", function.endLine());
		addProperty(object, key, "tokenCount", FunctionCodeMetrics.tokenCount(function));
		addProperty(object, key, "nameAuthority", function.canProvideName());
		addProperty(object, key, "bodyKind", function.bodyKind());
		if (includeBodies) {
			addProperty(object, key, "embeddingPayload", function.body());
			addProperty(object, key, "displayBody", function.displayBody());
		}
	}

	private void addRename(JsonObject object, SourceMatchRename rename) {
		addFunction(object, "", rename.queryFunction());
		addFunction(object, "match", rename.sourceMatch());
		object.addProperty("oldName", rename.function().getName());
		object.addProperty("newName", rename.newName());
		object.addProperty("matchName", rename.sourceMatch().functionName());
		object.addProperty("matchStableId", rename.sourceMatch().stableId());
		object.addProperty("similarity", rename.similarity());
		if (rename.runnerUp() != null) {
			object.addProperty("runnerUpStableId", rename.runnerUp().function().stableId());
			object.addProperty("runnerUpSimilarity", rename.runnerUp().similarity());
			object.addProperty("margin", rename.similarity() - rename.runnerUp().similarity());
		}
		object.addProperty("mutualTop", rename.mutualStatus().name());
		object.addProperty("nameAuthority", rename.sourceMatch().canProvideName());
	}

	private void addDataSource(JsonObject object, EmbeddingDataSource source) {
		object.addProperty("dataSourceId", source.cacheKey());
		object.addProperty("displayName", source.displayName());
		object.addProperty("sourceOrigin", source.origin().name());
		object.addProperty("executableMd5", source.executableMd5());
		object.addProperty("programName", source.executableName());
		object.addProperty("repository", source.repository());
		object.addProperty("reference", source.reference());
		object.addProperty("sourceUri", source.sourceUri());
		object.addProperty("functionCount", source.functionCount());
		object.addProperty("nameAuthorityCount", source.nameAuthorityCount());
	}

	private static void addProperty(JsonObject object, String prefix, String key, String value) {
		object.addProperty(prefixed(prefix, key), value);
	}

	private static void addProperty(JsonObject object, String prefix, String key, Number value) {
		object.addProperty(prefixed(prefix, key), value);
	}

	private static void addProperty(JsonObject object, String prefix, String key, Boolean value) {
		object.addProperty(prefixed(prefix, key), value);
	}

	private static String prefixed(String prefix, String key) {
		return prefix == null || prefix.isBlank() ? key : prefix + capitalize(key);
	}

	private static String capitalize(String value) {
		return value.substring(0, 1).toUpperCase(Locale.ROOT) + value.substring(1);
	}

	private static boolean stringEquals(String first, String second) {
		return first == null ? second == null : first.equals(second);
	}

	private static String throwableMessage(Throwable throwable) {
		Throwable cause = rootCause(throwable);
		String message = cause.getMessage();
		return message == null || message.isBlank() ? cause.getClass().getSimpleName() : message;
	}

	private static <T extends Throwable> T findCause(Throwable throwable, Class<T> type) {
		for (Throwable t = throwable; t != null; t = t.getCause()) {
			if (type.isInstance(t)) {
				return type.cast(t);
			}
		}
		return null;
	}

	private static Throwable rootCause(Throwable throwable) {
		Throwable cause = throwable;
		while (cause.getCause() != null) {
			cause = cause.getCause();
		}
		return cause;
	}

	@Override
	public void close() throws IOException {
		if (writer != null) {
			writer.close();
		}
	}
}
