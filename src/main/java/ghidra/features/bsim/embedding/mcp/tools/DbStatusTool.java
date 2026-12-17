package ghidra.features.bsim.embedding.mcp.tools;

import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfigService;
import ghidra.features.bsim.embedding.config.EmbeddingDatabaseMetadata;
import ghidra.features.bsim.embedding.headless.HeadlessResultWriter;
import ghidra.features.bsim.embedding.identity.IdentityGuard;
import ghidra.features.bsim.embedding.mcp.EbsimMcpTool;
import ghidra.features.bsim.embedding.store.EmbeddingDataSource;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import io.modelcontextprotocol.spec.McpSchema;

/**
 * Read-only MCP tool reporting the configured EBSim embedding database's
 * metadata, identity and data source summary without scanning legacy bodies.
 */
public final class DbStatusTool implements EbsimMcpTool {
	@Override
	public String name() {
		return "ebsim_db_status";
	}

	@Override
	public String description() {
		return "Report the configured EBSim embedding database's metadata and data source summary.";
	}

	@Override
	public McpSchema.JsonSchema inputSchema() {
		Map<String, Object> properties = new LinkedHashMap<>();
		properties.put("db",
			ToolSchemas.property("string", "Path to the embedding database directory."));
		return ToolSchemas.objectSchema(properties, List.of("db"));
	}

	@Override
	public McpSchema.CallToolResult execute(Map<String, Object> args, Program program) {
		try {
			Path db = Path.of(ToolArgs.requireString(args, "db"));
			EmbeddingDatabaseMetadata metadata = EmbeddingDatabaseConfigService.readMetadata(db);
			EmbeddingDatabaseConfig config = EmbeddingDatabaseConfigService.open(db, null, null, null);
			List<EmbeddingDataSource> sources =
				LocalEmbeddingBsimStore.open(config).listDataSources(TaskMonitor.DUMMY);
			try (HeadlessResultWriter writer = HeadlessResultWriter.open(null, false)) {
				String json = writer.writeStatus(metadata, sources, program, IdentityGuard.report(config));
				return McpSchema.CallToolResult.builder().addTextContent(json).build();
			}
		}
		catch (Exception e) {
			return ToolErrors.result("status", e);
		}
	}
}
