package ghidra.features.bsim.embedding.mcp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.core.BsimLikeFunction;
import ghidra.features.bsim.embedding.mcp.tools.DbStatusTool;
import ghidra.features.bsim.embedding.mcp.tools.PlanRenamesTool;
import ghidra.features.bsim.embedding.mcp.tools.ReverseSearchTool;
import ghidra.features.bsim.embedding.mcp.tools.SearchTool;
import ghidra.features.bsim.embedding.model.FunctionHashEmbeddingProvider;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;
import io.modelcontextprotocol.spec.McpSchema;

/**
 * End-to-end integration test proving the full MCP path with the real server
 * and the four real read-only tools: an MCP client talks streamable HTTP to
 * {@link EbsimMcpServer}, which dispatches through {@link EbsimMcpBackend} to
 * a real EBSim embedding database on disk.
 *
 * <p>
 * {@code ebsim_search} and {@code ebsim_plan_renames} are exercised only for
 * schema/listing purposes here, never called: both require an active Ghidra
 * {@link ghidra.program.model.listing.Program}, which the embedded server
 * currently passes as {@code null} for every call, so calling either fails by
 * design today (a documented limitation of the read-only server, not a bug).
 * {@code ebsim_db_status} and {@code ebsim_reverse_search} need no program,
 * so they are used here to prove the client -> server -> backend -> real
 * EBSim service -> JSON result path end to end.
 */
class EndToEndReadOnlyIT {

	@Test
	void listsAndCallsRealToolsAgainstASeededDatabase(@TempDir Path dir) throws Exception {
		Path dbDir = dir.resolve("db");
		EmbeddingDatabaseConfig config = new EmbeddingDatabaseConfig(dbDir, "http://localhost:8000", 32);
		LocalEmbeddingBsimStore.create(config);
		BsimLikeFunction target = function("target", 0x1000, "return x ^ 0x55;");
		BsimLikeFunction other = function("other", 0x1100, "return x ^ 0x55;");
		LocalEmbeddingBsimStore.open(config)
				.addFunctions(List.of(target, other), new FunctionHashEmbeddingProvider(config.dimension()));

		EbsimMcpManager manager =
			EbsimMcpManager.forTest(new EbsimMcpConfig("127.0.0.1", 0, true, false), dir);
		manager.registerTool(new DbStatusTool());
		manager.registerTool(new SearchTool());
		manager.registerTool(new ReverseSearchTool());
		manager.registerTool(new PlanRenamesTool());

		manager.ensureStarted();
		try {
			assertTrue(manager.isRunning());
			EbsimMcpPortFile.Endpoint endpoint =
				EbsimMcpPortFile.read(dir.resolve("ebsim-mcp.json")).orElseThrow();
			assertEquals(manager.currentPort(), endpoint.port());

			List<String> names = McpTestClient.listToolNames(endpoint.url());
			assertEquals(
				List.of("ebsim_db_status", "ebsim_plan_renames", "ebsim_reverse_search", "ebsim_search"),
				names.stream().sorted().toList(),
				"exactly the four real ebsim_* tools must be listed");

			McpSchema.CallToolResult statusResult =
				McpTestClient.callTool(endpoint.url(), "ebsim_db_status", Map.of("db", dbDir.toString()));
			assertFalse(statusResult.isError());
			JsonObject statusJson = JsonParser.parseString(McpTestClient.firstText(statusResult)).getAsJsonObject();
			assertEquals("status", statusJson.get("command").getAsString());
			assertEquals(1, statusJson.get("dataSourceCount").getAsInt());

			McpSchema.CallToolResult reverseSearchResult = McpTestClient.callTool(endpoint.url(),
				"ebsim_reverse_search", Map.of("db", dbDir.toString(), "stable_id", target.stableId()));
			assertFalse(reverseSearchResult.isError());
			JsonObject reverseSearchJson =
				JsonParser.parseString(McpTestClient.firstText(reverseSearchResult)).getAsJsonObject();
			assertEquals("reverse-search", reverseSearchJson.get("command").getAsString());
			assertEquals(1, reverseSearchJson.get("resultCount").getAsInt(),
				"the seeded near-duplicate function must be returned as a match");
		}
		finally {
			manager.shutdown();
		}
		assertTrue(EbsimMcpPortFile.read(dir.resolve("ebsim-mcp.json")).isEmpty(),
			"port file removed on shutdown");
	}

	private BsimLikeFunction function(String name, long address, String body) {
		return new BsimLikeFunction("0123456789abcdef0123456789abcdef", "sample.exe", "x86:LE:64",
			"gcc", name, address, body);
	}
}
