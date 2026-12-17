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
import ghidra.features.bsim.embedding.program.ProgramEmbeddingService;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import io.modelcontextprotocol.spec.McpSchema;

/**
 * Read-only MCP tool running an EBSim similarity search over one or more
 * functions in the active program, reporting identity without recording verification.
 */
public final class SearchTool implements EbsimMcpTool {
	private final ProgramEmbeddingService programService = new ProgramEmbeddingService();

	@Override
	public String name() {
		return "ebsim_search";
	}

	@Override
	public String description() {
		return "Search the EBSim embedding database for functions similar to one or more " +
			"functions in the active program.";
	}

	@Override
	public boolean requiresProgram() {
		return true;
	}

	@Override
	public McpSchema.JsonSchema inputSchema() {
		Map<String, Object> properties = new LinkedHashMap<>();
		properties.put("db",
			ToolSchemas.property("string", "Path to the embedding database directory."));
		properties.put("scope", ToolSchemas.enumProperty(
			"Which functions in the active program to search for: all functions, one " +
				"function by address, or one function by name.",
			List.of("all", "address", "name"), "all"));
		properties.put("address", ToolSchemas.property("string",
			"Entry point address of the function to search for; required when scope is 'address'."));
		properties.put("function", ToolSchemas.property("string",
			"Name of the function to search for; required when scope is 'name'."));
		properties.put("top_n", ToolSchemas.property("integer",
			"Maximum number of matches to return per query function.", 50));
		properties.put("match_scope", ToolSchemas.enumProperty(
			"Which stored records to match against.",
			List.of("all", "name_sources", "source", "pseudo", "other_binary", "non_current",
				"name_sources_non_current"),
			"all"));
		properties.put("min_match_tokens", ToolSchemas.property("integer",
			"Minimum code token count a match must have to be included.", 0));
		properties.put("match_filter", ToolSchemas.property("string",
			"Case-insensitive substring filter applied to matched function names/paths."));
		return ToolSchemas.objectSchema(properties, List.of("db"));
	}

	@Override
	public McpSchema.CallToolResult execute(Map<String, Object> args, Program program) {
		try {
			Path db = Path.of(ToolArgs.requireString(args, "db"));
			if (program == null) {
				throw new IllegalStateException("ebsim_search requires an open current program");
			}
			EmbeddingDatabaseConfig config = EmbeddingDatabaseConfigService.open(db, null, null, null);
			String scope = ToolArgs.optionalString(args, "scope", "all");
			String selector = selectorForScope(args, scope);
			int topN = ToolArgs.optionalInt(args, "top_n", 50);
			String matchScope = ToolArgs.optionalString(args, "match_scope", "all");
			int minMatchTokens = ToolArgs.optionalInt(args, "min_match_tokens", 0);
			String matchFilter = ToolArgs.optionalString(args, "match_filter", "");
			var snapshot = IdentityGuard.searchSnapshot(config);
			var searched = programService.searchProgramChecked(program, config, scope, selector,
				topN, matchScope, minMatchTokens, matchFilter, TaskMonitor.DUMMY);
			try (HeadlessResultWriter writer = HeadlessResultWriter.open(null, false)) {
				String json = writer.writeSearchResults("search-program", searched.result(),
					IdentityGuard.reportAfterSearch(config, searched.check(), snapshot, null));
				return McpSchema.CallToolResult.builder().addTextContent(json).build();
			}
		}
		catch (Exception e) {
			return ToolErrors.result("search-program", e);
		}
	}

	private String selectorForScope(Map<String, Object> args, String scope) {
		String normalized = scope == null || scope.isBlank() ? "all" : scope.trim().toLowerCase(Locale.ROOT);
		return switch (normalized) {
			case "all" -> "";
			case "address" -> ToolArgs.requireString(args, "address");
			case "name" -> ToolArgs.requireString(args, "function");
			default -> throw new IllegalArgumentException("Unknown scope: " + scope);
		};
	}
}
