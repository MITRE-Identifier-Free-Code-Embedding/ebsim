package ghidra.features.bsim.embedding.mcp.tools;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.core.BsimLikeFunction;
import ghidra.features.bsim.embedding.identity.LegacyDatabaseFixture;
import ghidra.features.bsim.embedding.model.FunctionHashEmbeddingProvider;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;
import io.modelcontextprotocol.spec.McpSchema;

class ReadOnlyToolsTest {

	@Test
	void dbStatusReturnsJsonSummary(@TempDir Path dir) throws Exception {
		Path dbDir = dir.resolve("db");
		EmbeddingDatabaseConfig config = seedStore(dbDir);

		DbStatusTool tool = new DbStatusTool();
		McpSchema.CallToolResult result =
			tool.execute(Map.of("db", config.directory().toString()), null);

		assertFalse(result.isError());
		JsonObject obj = JsonParser.parseString(McpText.first(result)).getAsJsonObject();
		assertEquals("status", obj.get("command").getAsString());
		assertEquals(1, obj.get("dataSourceCount").getAsInt());
	}

	@Test
	void dbStatusReportsIdentityWithoutScanningOrConnecting(@TempDir Path dir) throws Exception {
		Path db = LegacyDatabaseFixture.clean(dir.resolve("db"));
		Path properties = db.resolve("embedding-bsim.properties");
		String before = Files.readString(properties);
		McpSchema.CallToolResult result =
			new DbStatusTool().execute(Map.of("db", db.toString()), null);

		assertFalse(result.isError());
		JsonObject identity = JsonParser.parseString(McpText.first(result)).getAsJsonObject()
				.getAsJsonObject("identity");
		assertEquals("legacy-unscanned", identity.get("kind").getAsString());
		assertEquals("not-checked", identity.getAsJsonObject("server").get("verdict").getAsString());
		assertEquals(before, Files.readString(properties));
	}

	@Test
	void dbStatusInputSchemaDeclaresDbArgument() {
		DbStatusTool tool = new DbStatusTool();
		assertTrue(tool.isReadOnly());
		assertFalse(tool.requiresProgram());
		assertTrue(tool.inputSchema().properties().containsKey("db"));
		assertTrue(tool.inputSchema().required().contains("db"));
	}

	@Test
	void dbStatusMissingDbReturnsError() {
		McpSchema.CallToolResult result = new DbStatusTool().execute(Map.of(), null);
		assertTrue(result.isError());
		assertTrue(McpText.first(result).contains("db"));
	}

	@Test
	void searchToolFlagsAndSchema() {
		SearchTool tool = new SearchTool();
		assertTrue(tool.isReadOnly());
		assertTrue(tool.requiresProgram());
		Map<String, Object> properties = tool.inputSchema().properties();
		assertTrue(properties.containsKey("db"));
		assertTrue(properties.containsKey("scope"));
		assertTrue(properties.containsKey("function"));
		assertTrue(properties.containsKey("address"));
		assertTrue(properties.containsKey("top_n"));
		assertTrue(properties.containsKey("match_scope"));
		assertTrue(tool.inputSchema().required().contains("db"));
	}

	@Test
	void searchToolMissingDbReturnsErrorWithoutRequiringProgram() {
		McpSchema.CallToolResult result = new SearchTool().execute(Map.of(), null);
		assertTrue(result.isError());
		assertTrue(McpText.first(result).contains("db"));
	}

	@Test
	void reverseSearchToolFlagsAndSchema() {
		ReverseSearchTool tool = new ReverseSearchTool();
		assertTrue(tool.isReadOnly());
		assertFalse(tool.requiresProgram());
		Map<String, Object> properties = tool.inputSchema().properties();
		assertTrue(properties.containsKey("db"));
		assertTrue(properties.containsKey("stable_id"));
		assertTrue(properties.containsKey("top_n"));
		assertTrue(properties.containsKey("match_scope"));
		assertTrue(tool.inputSchema().required().containsAll(List.of("db", "stable_id")));
	}

	@Test
	void reverseSearchMissingDbReturnsError() {
		McpSchema.CallToolResult result =
			new ReverseSearchTool().execute(Map.of("stable_id", "does-not-matter"), null);
		assertTrue(result.isError());
		assertTrue(McpText.first(result).contains("db"));
	}

	@Test
	void reverseSearchSeededDbWithNullProgramReturnsJson(@TempDir Path dir) throws Exception {
		Path dbDir = dir.resolve("db");
		EmbeddingDatabaseConfig config =
			new EmbeddingDatabaseConfig(dbDir, "http://localhost:8000", 32);
		LocalEmbeddingBsimStore.create(config);
		BsimLikeFunction target = function("target", 0x1000, "return x ^ 0x55;");
		BsimLikeFunction other = function("other", 0x1100, "return x ^ 0x55;");
		LocalEmbeddingBsimStore.open(config)
				.addFunctions(List.of(target, other),
					new FunctionHashEmbeddingProvider(config.dimension()));

		ReverseSearchTool tool = new ReverseSearchTool();
		McpSchema.CallToolResult result = tool.execute(
			Map.of("db", dbDir.toString(), "stable_id", target.stableId()), null);

		assertFalse(result.isError());
		JsonObject obj = JsonParser.parseString(McpText.first(result)).getAsJsonObject();
		assertEquals("reverse-search", obj.get("command").getAsString());
		assertEquals("legacy-unscanned", obj.getAsJsonObject("identity").get("kind").getAsString());
		assertEquals(1, obj.get("resultCount").getAsInt(),
			"the seeded near-duplicate function must be returned as a match");
		assertEquals(1, obj.get("totalmatch").getAsInt(),
			"the seeded near-duplicate function must be counted as a match");
		assertEquals(1, obj.get("uniquematch").getAsInt(),
			"the seeded near-duplicate function must be counted as a unique match");
	}

	@Test
	void reverseSearchMalformedTopNReturnsErrorNotException(@TempDir Path dir) throws Exception {
		Path dbDir = dir.resolve("db");
		EmbeddingDatabaseConfig config =
			new EmbeddingDatabaseConfig(dbDir, "http://localhost:8000", 32);
		LocalEmbeddingBsimStore.create(config);
		BsimLikeFunction target = function("target", 0x1000, "return x ^ 0x55;");
		LocalEmbeddingBsimStore.open(config)
				.addFunctions(List.of(target), new FunctionHashEmbeddingProvider(config.dimension()));

		ReverseSearchTool tool = new ReverseSearchTool();
		McpSchema.CallToolResult result = tool.execute(
			Map.of("db", dbDir.toString(), "stable_id", target.stableId(), "top_n", "not-a-number"),
			null);

		assertTrue(result.isError());
		JsonObject obj = JsonParser.parseString(McpText.first(result)).getAsJsonObject();
		assertEquals("error", obj.get("recordType").getAsString());
		assertEquals("reverse-search", obj.get("command").getAsString());
	}

	@Test
	void planRenamesToolFlagsAndSchema() {
		PlanRenamesTool tool = new PlanRenamesTool();
		assertTrue(tool.isReadOnly());
		assertTrue(tool.requiresProgram());
		assertTrue(tool.inputSchema().properties().containsKey("db"));
		assertTrue(tool.inputSchema().required().contains("db"));
	}

	@Test
	void planRenamesMissingDbReturnsError() {
		McpSchema.CallToolResult result = new PlanRenamesTool().execute(Map.of(), null);
		assertTrue(result.isError());
		assertTrue(McpText.first(result).contains("db"));
	}

	private EmbeddingDatabaseConfig seedStore(Path dbDir) throws Exception {
		EmbeddingDatabaseConfig config =
			new EmbeddingDatabaseConfig(dbDir, "http://localhost:8000", 32);
		LocalEmbeddingBsimStore.create(config);
		BsimLikeFunction seeded = function("seeded", 0x2000, "return x + 1;");
		LocalEmbeddingBsimStore.open(config)
				.addFunctions(List.of(seeded), new FunctionHashEmbeddingProvider(config.dimension()));
		return config;
	}

	private BsimLikeFunction function(String name, long address, String body) {
		return new BsimLikeFunction("0123456789abcdef0123456789abcdef", "sample.exe", "x86:LE:64",
			"gcc", name, address, body);
	}
}
