package ghidra.features.bsim.embedding.mcp.tools;

import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfigService;
import ghidra.features.bsim.embedding.core.BsimLikeResponse;
import ghidra.features.bsim.embedding.headless.HeadlessResultWriter;
import ghidra.features.bsim.embedding.identity.IdentityGuard;
import ghidra.features.bsim.embedding.mcp.EbsimMcpTool;
import ghidra.features.bsim.embedding.program.ProgramEmbeddingService;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import io.modelcontextprotocol.spec.McpSchema;

/**
 * Read-only MCP tool running an EBSim similarity search starting from an
 * already-stored function identified by its stable id, rather than from a
 * function in the active program. Mirrors the exact call sequence
 * {@code EmbeddingBsimHeadless}'s {@code reverse_search} command uses. The
 * active program is optional: it is only needed to resolve match scopes that
 * are relative to the current program (for example {@code non_current}).
 */
public final class ReverseSearchTool implements EbsimMcpTool {
	private final ProgramEmbeddingService programService = new ProgramEmbeddingService();

	@Override
	public String name() {
		return "ebsim_reverse_search";
	}

	@Override
	public String description() {
		return "Search the EBSim embedding database for functions similar to an " +
			"already-stored function, identified by its stable id.";
	}

	@Override
	public McpSchema.JsonSchema inputSchema() {
		Map<String, Object> properties = new LinkedHashMap<>();
		properties.put("db",
			ToolSchemas.property("string", "Path to the embedding database directory."));
		properties.put("stable_id",
			ToolSchemas.property("string", "Stable id of the stored function to search from."));
		properties.put("top_n",
			ToolSchemas.property("integer", "Maximum number of matches to return.", 50));
		properties.put("match_scope", ToolSchemas.enumProperty(
			"Which stored records to match against.",
			List.of("all", "name_sources", "source", "pseudo", "other_binary", "non_current",
				"name_sources_non_current"),
			"all"));
		properties.put("min_match_tokens", ToolSchemas.property("integer",
			"Minimum code token count a match must have to be included.", 0));
		properties.put("match_filter", ToolSchemas.property("string",
			"Case-insensitive substring filter applied to matched function names/paths."));
		return ToolSchemas.objectSchema(properties, List.of("db", "stable_id"));
	}

	@Override
	public McpSchema.CallToolResult execute(Map<String, Object> args, Program program) {
		try {
			Path db = Path.of(ToolArgs.requireString(args, "db"));
			String stableId = ToolArgs.requireString(args, "stable_id");
			EmbeddingDatabaseConfig config = EmbeddingDatabaseConfigService.open(db, null, null, null);
			int topN = ToolArgs.optionalInt(args, "top_n", 50);
			String matchScope = ToolArgs.optionalString(args, "match_scope", "all");
			int minMatchTokens = ToolArgs.optionalInt(args, "min_match_tokens", 0);
			String matchFilter = ToolArgs.optionalString(args, "match_filter", "");
			var snapshot = IdentityGuard.searchSnapshot(config);
			BsimLikeResponse response = programService.reverseSearch(config, stableId, topN, matchScope,
				program, minMatchTokens, matchFilter, TaskMonitor.DUMMY);
			try (HeadlessResultWriter writer = HeadlessResultWriter.open(null, false)) {
				String json = writer.writeSearchResults("reverse-search", response,
					IdentityGuard.reportAfterSearch(config, snapshot, null));
				return McpSchema.CallToolResult.builder().addTextContent(json).build();
			}
		}
		catch (Exception e) {
			return ToolErrors.result("reverse-search", e);
		}
	}
}
