// Headless dispatcher for the BSimEmbedding extension.
// Program-workflow example:
//   analyzeHeadless <project-dir> <project-name> -process <program> \
//     -postScript EmbeddingBsimHeadless.java --command ingest-program --db /path/to/db
// Database-workflow example:
//   analyzeHeadless <project-dir> <project-name> \
//     -preScript EmbeddingBsimHeadless.java --command status --db /path/to/db

import java.io.IOException;
import java.nio.file.Path;
import java.util.*;

import ghidra.app.util.headless.HeadlessScript;
import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.engine.BuiltinEngineResolver;
import ghidra.features.bsim.embedding.engine.GhidraEngineLog;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.identity.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;

import ghidra.program.model.listing.Program;

public class EmbeddingBsimHeadless extends HeadlessScript {
	private final ProgramEmbeddingService programService = new ProgramEmbeddingService();
	private final StoredMatchNameService nameService = new StoredMatchNameService();

	@Override
	protected void run() throws Exception {
		GhidraEngineLog.install();
		HeadlessArguments args = HeadlessArguments.parse(getScriptArgs());
		String command = args.command();
		IllegalArgumentException refusal = rebuildRefusal(command, args);
		Path output = refusal == null ? args.optionalPath("output") : null;
		try (HeadlessResultWriter writer =
				HeadlessResultWriter.open(output, refusal == null && args.flag("include-bodies"))) {
			try {
				if (refusal != null) {
					throw refusal;
				}
				// Applies to this script's thread only, so a run inside the GUI JVM does not
				// change the keys the GUI or MCP resolve meanwhile.
				HeadlessEngineOptions engine = HeadlessEngineOptions.from(args, command);
				String summary = ServerAuth.callWithApiKeyEnv(
					args.has("api-key-env") ? args.require("api-key-env") : null,
					() -> BuiltinEngineResolver.callWithOptions(engine.runOptions(),
						() -> dispatch(command, args, engine, writer)));
				println(summary);
			}
			catch (SearchQueryException e) {
				printerr(writer.writeError(command, e));
				if (isRunningHeadless()) {
					setHeadlessContinuationOption(HeadlessContinuationOption.ABORT);
				}
				else {
					IOException failure = new IOException(e.getMessage());
					failure.setStackTrace(new StackTraceElement[0]);
					throw failure;
				}
			}
			catch (Exception e) {
				DatabaseIdentity.Kind databaseKind = e instanceof IdentityRefusedException
						? databaseKindAfterRefusal(args) : null;
				printerr(writer.writeError(command, e, databaseKind));
				throw e;
			}
		}
	}

	private static IllegalArgumentException rebuildRefusal(String command, HeadlessArguments args) {
		if (!"rebuild_vectors".equals(normalize(command))) {
			return null;
		}
		try {
			return args.flag("apply") ? null
					: new IllegalArgumentException("rebuild-vectors requires --apply");
		}
		catch (IllegalArgumentException e) {
			return e;
		}
	}

	private String dispatch(String command, HeadlessArguments args, HeadlessEngineOptions engine,
			HeadlessResultWriter writer)
			throws Exception {
		return switch (normalize(command)) {
			case "configure_db" -> configureDb(args, engine.builtin(), writer);
			case "status" -> status(args, writer);
			case "ingest_program" -> ingestProgram(args, writer);
			case "ingest_source" -> ingestSource(args, writer);
			case "search_program" -> searchProgram(args, writer);
			case "reverse_search" -> reverseSearch(args, writer);
			case "suggest_names" -> suggestNames(args, writer);
			case "apply_names" -> applyNames(args, writer);
			case "undo_names" -> undoNames(args, writer);
			case "remove_data_source" -> removeDataSource(args, writer);
			case "rebuild_vectors" -> rebuildVectors(args, writer);
			default -> throw new IllegalArgumentException("Unknown --command " + command);
		};
	}

	private String configureDb(HeadlessArguments args, boolean builtin, HeadlessResultWriter writer)
			throws Exception {
		EmbeddingDatabaseConfig config = builtin
			? EmbeddingDatabaseConfigService.configureBuiltin(args.dbPath(), IdentityConsent.DENY)
			: EmbeddingDatabaseConfigService.configure(args.dbPath(), args.require("server"),
				args.optional("model", ""), args.optionalInt("dimension"), identityConsent(args));
		return writer.writeConfigured(config, IdentityGuard.report(config, monitor));
	}

	private String status(HeadlessArguments args, HeadlessResultWriter writer) throws Exception {
		Path db = args.dbPath();
		EmbeddingDatabaseMetadata metadata = EmbeddingDatabaseConfigService.readMetadata(db);
		EmbeddingDatabaseConfig config =
			EmbeddingDatabaseConfigService.open(db, null, null, null);
		List<EmbeddingDataSource> sources =
			LocalEmbeddingBsimStore.open(config).listDataSources(monitor);
		return writer.writeStatus(metadata, sources, currentProgram, IdentityGuard.report(config, monitor));
	}

	private String ingestProgram(HeadlessArguments args, HeadlessResultWriter writer)
			throws Exception {
		Program program = requireProgram();
		EmbeddingDatabaseConfig config = openConfig(args);
		ProgramIngestResult result = programService.ingestProgram(program, config,
			args.intValue("min-tokens", 0), identityConsent(args), monitor);
		return writer.writeProgramIngest(result, program, IdentityGuard.report(config, monitor));
	}

	private String ingestSource(HeadlessArguments args, HeadlessResultWriter writer)
			throws Exception {
		EmbeddingDatabaseConfig config = openConfig(args);
		RepoIngestSource source = repoSource(args);
		RepoIngestRequest request =
			new RepoIngestRequest(config, source,
				args.longValue("max-file-bytes", RepoIngestRequest.DEFAULT_MAX_FILE_BYTES));
		RepoIngestResult result = new SourceRepoIngestService().ingest(request, identityConsent(args), monitor);
		return writer.writeRepoIngest(result, IdentityGuard.report(config, monitor));
	}

	private String searchProgram(HeadlessArguments args, HeadlessResultWriter writer)
			throws Exception {
		Program program = requireProgram();
		EmbeddingDatabaseConfig config = openConfig(args);
		String scope = args.optional("scope", "all");
		String selector = selectorForScope(args, scope);
		int topN = args.intValue("top-n", 50);
		int minimumTokens = minMatchTokens(args);
		LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
		ModelServerEmbeddingProvider provider = ModelServerEmbeddingProvider.forSearch(config);
		var snapshot = IdentityGuard.searchSnapshot(config);
		IdentityGuard.SearchCheck check = IdentityGuard.checkForSearch(config, provider, monitor);
		BsimLikeResponse response = programService.searchProgram(program, store, provider, scope, selector,
			topN, args.optional("match-scope", "all"), minimumTokens, matchFilter(args), monitor);
		return writer.writeSearchResults("search-program", response,
			IdentityGuard.reportAfterSearch(config, provider, check, snapshot));
	}

	private String reverseSearch(HeadlessArguments args, HeadlessResultWriter writer)
			throws Exception {
		EmbeddingDatabaseConfig config = openConfig(args);
		var snapshot = IdentityGuard.searchSnapshot(config);
		BsimLikeResponse response = programService.reverseSearch(config, args.require("stable-id"),
			args.intValue("top-n", 50), args.optional("match-scope", "all"), currentProgram,
			minMatchTokens(args), matchFilter(args), monitor);
		return writer.writeSearchResults("reverse-search", response,
			IdentityGuard.reportAfterSearch(config, snapshot, monitor));
	}

	private String suggestNames(HeadlessArguments args, HeadlessResultWriter writer)
			throws Exception {
		Program program = requireProgram();
		EmbeddingDatabaseConfig config = openConfig(args);
		var snapshot = IdentityGuard.searchSnapshot(config);
		var planned = nameService.planRenamesChecked(program, config, nameOptions(args), monitor);
		return writer.writeRenameCandidates(planned.result(),
			IdentityGuard.reportAfterSearch(config, planned.check(), snapshot, monitor));
	}

	private String applyNames(HeadlessArguments args, HeadlessResultWriter writer)
			throws Exception {
		if (!args.flag("apply")) {
			throw new IllegalArgumentException("apply-names requires --apply");
		}
		Path undoLog = args.path("undo-log");
		Program program = requireProgram();
		EmbeddingDatabaseConfig config = openConfig(args);
		IdentityGuard.report(config, monitor);
		// Release the script's implicit read-only transaction before starting the owning batch.
		end(true);
		SourceMatchPlan plan = nameService.planRenames(program, config, nameOptions(args), monitor);
		RenameApplyResult result = nameService.applyRenames(program, plan.renames(), monitor);
		nameService.writeUndoLog(result.undoRecords(), undoLog);
		return writer.writeRenameApplied(plan, result);
	}

	private String undoNames(HeadlessArguments args, HeadlessResultWriter writer)
			throws Exception {
		args.dbPath();
		Program program = requireProgram();
		SourceMatchUndoBatch batch = nameService.readUndoLog(program, args.path("undo-log"));
		end(true);
		UndoApplyResult result = nameService.undoRenames(program, batch, monitor);
		return writer.writeUndoApplied(result);
	}

	private String removeDataSource(HeadlessArguments args, HeadlessResultWriter writer)
			throws Exception {
		if (!args.flag("apply")) {
			throw new IllegalArgumentException("remove-data-source requires --apply");
		}
		EmbeddingDatabaseConfig config = openConfig(args);
		LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
		List<EmbeddingDataSource> sources = store.listDataSources(monitor);
		EmbeddingDataSource selected = selectDataSource(args, sources);
		IdentityGuard.report(config, monitor);
		int removed = store.removeDataSource(selected, monitor);
		return writer.writeRemoveDataSource(selected, removed);
	}

	private String rebuildVectors(HeadlessArguments args, HeadlessResultWriter writer)
			throws Exception {
		boolean onlyDiffering = args.flag("only-differing");
		IdentityConsent consent = identityConsent(args);
		EmbeddingDatabaseConfig config = openConfig(args);
		ModelServerEmbeddingProvider provider = ModelServerEmbeddingProvider.fromConfig(config);
		RebuildResult result = onlyDiffering
				? VectorRebuilder.reembedDiffering(config, provider, consent, monitor)
				: VectorRebuilder.rebuild(config, provider, consent, monitor);
		return writer.writeRebuild(result, IdentityGuard.report(openConfig(args), monitor));
	}

	private static IdentityConsent identityConsent(HeadlessArguments args) {
		return args.flag("allow-custom-model") ? IdentityConsent.ALLOW : IdentityConsent.DENY;
	}

	private static DatabaseIdentity.Kind databaseKindAfterRefusal(HeadlessArguments args) {
		try {
			return DatabaseIdentityFile.read(args.dbPath()).kind();
		}
		catch (IOException | RuntimeException e) {
			// The original refusal is still reported if the database cannot be read.
			return null;
		}
	}

	private EmbeddingDatabaseConfig openConfig(HeadlessArguments args) throws Exception {
		return EmbeddingDatabaseConfigService.open(args.dbPath(), null, null, null);
	}

	private Program requireProgram() {
		if (currentProgram == null) {
			throw new IllegalStateException("This command requires an open current program");
		}
		return currentProgram;
	}

	private RepoIngestSource repoSource(HeadlessArguments args) {
		String kind = normalize(args.require("source-kind"));
		String source = args.require("source");
		String ref = args.optional("ref", "");
		String label = args.optional("label", "");
		return switch (kind) {
			case "github" -> RepoIngestSource.github(githubSourceWithRef(source, ref));
			case "local_dir", "local_directory" -> RepoIngestSource.local(Path.of(source), label);
			case "local_git", "local_git_repository" -> RepoIngestSource.localGit(Path.of(source),
				ref, label);
			default -> throw new IllegalArgumentException("Unknown --source-kind " +
				args.require("source-kind"));
		};
	}

	private String githubSourceWithRef(String source, String ref) {
		if (ref == null || ref.isBlank() || source.contains("#") || source.contains("/tree/")) {
			return source;
		}
		return source + "#" + ref.trim();
	}

	private String selectorForScope(HeadlessArguments args, String scope) {
		return switch (normalize(scope)) {
			case "all" -> "";
			case "address" -> args.require("address");
			case "name" -> args.require("function");
			default -> throw new IllegalArgumentException("Unknown --scope " + scope);
		};
	}

	private SourceMatchNameOptions nameOptions(HeadlessArguments args) {
		SourceMatchNameOptions defaults = SourceMatchNameOptions.defaults();
		if (args.has("min-margin") && args.has("min-similarity")) {
			throw new IllegalArgumentException("Choose either --min-margin or --min-similarity");
		}
		Double minMargin = args.has("min-margin") ? args.doubleValue("min-margin", 0) : null;
		return new SourceMatchNameOptions(
			args.intValue("min-binary-tokens", defaults.minBinaryTokens()),
			minSourceTokens(args, defaults.minSourceTokens()),
			args.doubleValue("min-similarity", defaults.minSimilarity()),
			matchFilter(args),
			mutualTopFilter(args.optional("mutual-top", defaults.mutualFilter().name())),
			SourceMatchSourceMode.parse(args.optional("source-mode",
				defaults.sourceMode().name())),
			args.flag("overwrite-existing-names"), minMargin);
	}

	private int minMatchTokens(HeadlessArguments args) {
		return minSourceTokens(args, 0);
	}

	private int minSourceTokens(HeadlessArguments args, int defaultValue) {
		if (args.has("min-match-tokens")) {
			return args.intValue("min-match-tokens", defaultValue);
		}
		if (args.has("min-source-tokens")) {
			return args.intValue("min-source-tokens", defaultValue);
		}
		return defaultValue;
	}

	private String matchFilter(HeadlessArguments args) {
		return args.optionalAny("", "match-filter", "source-filter", "data-source-filter");
	}

	private MutualTopFilter mutualTopFilter(String text) {
		String normalized = normalize(text);
		return switch (normalized) {
			case "all" -> MutualTopFilter.ALL;
			case "yes", "mutual", "mutual_only" -> MutualTopFilter.MUTUAL_ONLY;
			case "no", "not_mutual", "not_mutual_only" -> MutualTopFilter.NOT_MUTUAL_ONLY;
			default -> throw new IllegalArgumentException("Unknown --mutual-top " + text);
		};
	}

	private EmbeddingDataSource selectDataSource(HeadlessArguments args,
			List<EmbeddingDataSource> sources) {
		if (args.has("data-source-id")) {
			String id = args.require("data-source-id");
			return sources.stream()
					.filter(source -> source.cacheKey().equals(id))
					.findFirst()
					.orElseThrow(() -> new IllegalArgumentException(
						"No data source has id " + id));
		}
		List<EmbeddingDataSource> matches = sources.stream()
				.filter(source -> metadataMatches(args, source))
				.toList();
		if (matches.isEmpty()) {
			throw new IllegalArgumentException("No data source matched the supplied metadata");
		}
		if (matches.size() > 1) {
			throw new IllegalArgumentException(
				"Multiple data sources matched; use --data-source-id from the status command");
		}
		return matches.get(0);
	}

	private boolean metadataMatches(HeadlessArguments args, EmbeddingDataSource source) {
		boolean constrained = false;
		if (args.has("origin")) {
			constrained = true;
			if (source.origin() != FunctionOrigin.valueOf(args.require("origin"))) {
				return false;
			}
		}
		if (args.has("executable-md5")) {
			constrained = true;
			if (!source.executableMd5().equals(args.require("executable-md5"))) {
				return false;
			}
		}
		if (args.has("repository")) {
			constrained = true;
			if (!source.repository().equals(args.require("repository"))) {
				return false;
			}
		}
		if (args.has("ref") || args.has("reference")) {
			constrained = true;
			String reference = args.optionalAny("", "reference", "ref");
			if (!source.reference().equals(reference)) {
				return false;
			}
		}
		if (args.has("source-uri")) {
			constrained = true;
			if (!source.sourceUri().equals(args.require("source-uri"))) {
				return false;
			}
		}
		return constrained;
	}

	private static String normalize(String text) {
		return text == null ? "" : text.trim().toLowerCase(Locale.ROOT).replace('-', '_');
	}
}
