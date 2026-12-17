package ghidra.features.bsim.embedding.mcp.tools;

import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfigService;
import ghidra.features.bsim.embedding.headless.HeadlessResultWriter;
import ghidra.features.bsim.embedding.identity.IdentityGuard;
import ghidra.features.bsim.embedding.mcp.EbsimMcpTool;
import ghidra.features.bsim.embedding.naming.MutualTopFilter;
import ghidra.features.bsim.embedding.naming.SourceMatchNameOptions;
import ghidra.features.bsim.embedding.naming.SourceMatchSourceMode;
import ghidra.features.bsim.embedding.naming.StoredMatchNameService;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import io.modelcontextprotocol.spec.McpSchema;

/**
 * Read-only MCP tool planning rename suggestions for the active program's
 * functions from stored name-authoritative EBSim matches, without applying
 * them, and reports identity without scanning legacy bodies.
 */
public final class PlanRenamesTool implements EbsimMcpTool {
	private final StoredMatchNameService nameService = new StoredMatchNameService();

	@Override
	public String name() {
		return "ebsim_plan_renames";
	}

	@Override
	public String description() {
		return "Plan rename suggestions for the active program's functions from stored " +
			"name-authoritative EBSim matches, without applying them.";
	}

	@Override
	public boolean requiresProgram() {
		return true;
	}

	@Override
	public McpSchema.JsonSchema inputSchema() {
		SourceMatchNameOptions defaults = SourceMatchNameOptions.defaults();
		Map<String, Object> properties = new LinkedHashMap<>();
		properties.put("db",
			ToolSchemas.property("string", "Path to the embedding database directory."));
		properties.put("min_binary_tokens", ToolSchemas.property("integer",
			"Minimum code token count a program function must have to be considered for renaming.",
			defaults.minBinaryTokens()));
		properties.put("min_source_tokens", ToolSchemas.property("integer",
			"Minimum code token count a candidate match must have to be considered.",
			defaults.minSourceTokens()));
		properties.put("min_similarity", ToolSchemas.property("number",
			"Minimum similarity score (0-1) a candidate match must have to be considered.",
			defaults.minSimilarity()));
		properties.put("match_filter", ToolSchemas.property("string",
			"Case-insensitive substring filter applied to candidate match names/paths."));
		properties.put("mutual_top", ToolSchemas.enumProperty(
			"Restrict candidates to mutual top matches only, non-mutual only, or all.",
			List.of("all", "yes", "no"), "all"));
		properties.put("source_mode", ToolSchemas.enumProperty(
			"Which stored records may provide names.",
			List.of("all", "source", "other_binary"), "all"));
		properties.put("overwrite_existing_names", ToolSchemas.property("boolean",
			"Whether to propose renames for functions that already have a non-default name.",
			defaults.overwriteExistingNames()));
		return ToolSchemas.objectSchema(properties, List.of("db"));
	}

	@Override
	public McpSchema.CallToolResult execute(Map<String, Object> args, Program program) {
		try {
			Path db = Path.of(ToolArgs.requireString(args, "db"));
			if (program == null) {
				throw new IllegalStateException("ebsim_plan_renames requires an open current program");
			}
			EmbeddingDatabaseConfig config = EmbeddingDatabaseConfigService.open(db, null, null, null);
			SourceMatchNameOptions options = nameOptions(args);
			var snapshot = IdentityGuard.searchSnapshot(config);
			var planned = nameService.planRenamesChecked(program, config, options, TaskMonitor.DUMMY);
			try (HeadlessResultWriter writer = HeadlessResultWriter.open(null, false)) {
				String json = writer.writeRenameCandidates(planned.result(),
					IdentityGuard.reportAfterSearch(config, planned.check(), snapshot, null));
				return McpSchema.CallToolResult.builder().addTextContent(json).build();
			}
		}
		catch (Exception e) {
			return ToolErrors.result("suggest-names", e);
		}
	}

	private SourceMatchNameOptions nameOptions(Map<String, Object> args) {
		SourceMatchNameOptions defaults = SourceMatchNameOptions.defaults();
		return new SourceMatchNameOptions(
			ToolArgs.optionalInt(args, "min_binary_tokens", defaults.minBinaryTokens()),
			ToolArgs.optionalInt(args, "min_source_tokens", defaults.minSourceTokens()),
			ToolArgs.optionalDouble(args, "min_similarity", defaults.minSimilarity()),
			ToolArgs.optionalString(args, "match_filter", defaults.sourceTextFilter()),
			mutualTopFilter(ToolArgs.optionalString(args, "mutual_top", defaults.mutualFilter().name())),
			SourceMatchSourceMode.parse(
				ToolArgs.optionalString(args, "source_mode", defaults.sourceMode().name())),
			ToolArgs.optionalBoolean(args, "overwrite_existing_names", defaults.overwriteExistingNames()));
	}

	private MutualTopFilter mutualTopFilter(String text) {
		String normalized = text == null ? "" : text.trim().toLowerCase(Locale.ROOT).replace('-', '_');
		return switch (normalized) {
			case "all" -> MutualTopFilter.ALL;
			case "yes", "mutual", "mutual_only" -> MutualTopFilter.MUTUAL_ONLY;
			case "no", "not_mutual", "not_mutual_only" -> MutualTopFilter.NOT_MUTUAL_ONLY;
			default -> throw new IllegalArgumentException("Unknown mutual_top: " + text);
		};
	}
}
