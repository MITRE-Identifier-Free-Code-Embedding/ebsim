package ghidra.features.bsim.embedding.program;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfigService;
import ghidra.features.bsim.embedding.core.BsimLikeFunction;
import ghidra.features.bsim.embedding.core.EmbeddingVector;
import ghidra.features.bsim.embedding.identity.FakeEmbeddingServer;
import ghidra.features.bsim.embedding.identity.IdentityTestSupport;
import ghidra.features.bsim.embedding.mcp.tools.PlanRenamesTool;
import ghidra.features.bsim.embedding.mcp.tools.SearchTool;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.model.ServerAuth;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.DefaultErrorLogger;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;
import io.modelcontextprotocol.spec.McpSchema;

/**
 * The MCP search and plan-renames tools report the identity check their own search ran, here
 * with a missing shipped manifest, which leaves nothing in the session cache. The extractor
 * uses its fallback body without opening a native decompiler.
 */
class SearchToolIdentityReportTest {

	private static final String MODEL = "bsim-code-embed";
	private static final String NO_MANIFEST = "no usable fingerprint manifest";

	@TempDir
	Path tmp;
	private final List<String> debug = new ArrayList<>();

	@BeforeEach
	void setUp() {
		FunctionPayloadExtractor.decompilerForTests = UnavailableDecompiler::new;
		Msg.setErrorLogger(new DefaultErrorLogger() {
			@Override
			public void debug(Object originator, Object message) {
				debug.add(message.toString());
			}

			@Override
			public void debug(Object originator, Object message, Throwable throwable) {
				debug.add(message.toString());
			}
		});
	}

	@AfterEach
	void tearDown() {
		FunctionPayloadExtractor.decompilerForTests = null;
		ServerAuth.setLookup(null);
		Msg.setErrorLogger(new DefaultErrorLogger());
		IdentityTestSupport.reset();
	}

	@Test
	void mcpSearchReportsItsOwnCheckWhenTheShippedManifestIsMissing() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			Path db = database(server);
			IdentityTestSupport.missingManifest(tmp);
			McpSchema.CallToolResult result = new SearchTool().execute(Map.of("db", db.toString()),
				program());
			assertOwnMissingManifestCheck(result);
		}
	}

	@Test
	void mcpSearchNamesTheServerAndStatusWithoutExposingItsResponse() throws Exception {
		String key = "test-secret-server-key";
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			Path db = database(server);
			IdentityTestSupport.missingManifest(tmp);
			ServerAuth.setLookup(origin -> new ServerAuth.AuthSettings("EBSIM_TEST_SEARCH_KEY", key));
			server.embeddingsReply((auth, body) -> new FakeEmbeddingServer.Reply(
				("Bearer " + key).equals(auth) ? 401 : 403, "Echoed credential: " + auth));
			var result = new SearchTool().execute(Map.of("db", db.toString()), program());
			assertSearchError(result, server.address() + "/v1/embeddings", "HTTP 401");
			String message = errorRecord(result).get("message").getAsString();
			assertTrue(message.contains("Check the value of EBSIM_TEST_SEARCH_KEY"), message);
			assertFalse(message.contains("Echoed credential"), message);
		}
	}

	@Test
	void mcpSearchNamesTheServerAndConnectionFailure() throws Exception {
		Path db;
		String address;
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			db = database(server);
			address = server.address();
		}
		IdentityTestSupport.missingManifest(tmp);
		var result = new SearchTool().execute(Map.of("db", db.toString()), program());
		assertSearchError(result, address + "/v1/embeddings", "ConnectException");
	}

	@Test
	void mcpSearchReportsDiscoveryFailureWhenLegacyDatabaseHasNoModelName() throws Exception {
		Path db = tmp.resolve("db");
		String address;
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			address = server.address();
			LocalEmbeddingBsimStore.create(new EmbeddingDatabaseConfig(db, address, 4));
		}
		var result = new SearchTool().execute(Map.of("db", db.toString()), program());
		var error = errorRecord(result);
		String message = error.get("message").getAsString();
		assertTrue(message.contains(address + "/v1/models (ConnectException)"), message);
		assertTrue(message.contains("Check that it is running and the address is right."), message);
		assertTrue(message.endsWith("Reverse Search over stored functions still works."), message);
		assertEquals("MODELS", error.get("stage").getAsString());
		assertEquals(2, error.getAsJsonArray("verify").size());
	}

	@Test
	void legacyModelSelectionKeepsItsGuidanceAndVerificationCommands() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			server.modelsListed(List.of("one", "two"));
			Path db = tmp.resolve("db");
			LocalEmbeddingBsimStore.create(new EmbeddingDatabaseConfig(db, server.address(), 4));
			var error = errorRecord(new SearchTool().execute(Map.of("db", db.toString()), program()));
			assertTrue(error.get("message").getAsString().contains("Choose one: one, two."));
			assertEquals("MODELS", error.get("stage").getAsString());
			assertEquals(2, error.getAsJsonArray("verify").size());
		}
	}

	@Test
	void discoveryAndQueryErrorsExplainDimensionMismatches() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			IdentityTestSupport.missingManifest(tmp);
			for (String model : List.of("", MODEL)) {
				Path db = tmp.resolve(model.isEmpty() ? "legacy" : "configured");
				LocalEmbeddingBsimStore.create(new EmbeddingDatabaseConfig(db, server.address(), model, 3));
				var error = errorRecord(new SearchTool().execute(Map.of("db", db.toString()), program()));
				String message = error.get("message").getAsString();
				assertTrue(message.contains(model.isEmpty()
						? "Configured dimension 3 does not match server dimension 4"
						: "Embedding dimension 4 does not match configured dimension 3"), message);
			}
		}
	}

	@Test
	void urlUserInfoInEncodedAndDecodedFormsIsAbsentFromResultsAndTrace() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			String address = server.address().replace("://", "://test-user:private%2Fvalue@");
			Path db = tmp.resolve("db");
			LocalEmbeddingBsimStore.create(new EmbeddingDatabaseConfig(db, address, MODEL, 4));
			IdentityTestSupport.missingManifest(tmp);
			server.embeddingsReply((auth, body) -> new FakeEmbeddingServer.Reply(401,
				"private%2Fvalue private/value test-user:private/value test-user"));
			var result = new SearchTool().execute(Map.of("db", db.toString()), program());
			assertSearchError(result, server.address() + "/v1/embeddings", "HTTP 401");
			assertFalse(debug.isEmpty());
			String diagnostics = debug + errorRecord(result).toString();
			assertFalse(diagnostics.contains("private%2Fvalue"), diagnostics);
			assertFalse(diagnostics.contains("private/value"), diagnostics);
			assertFalse(diagnostics.contains("test-user"), diagnostics);
		}
	}

	@Test
	void redactScrubsExactUserinfoTokensWithoutDamagingOrdinaryText() {
		var usernameOnly = new ModelServerEmbeddingProvider("http://sample%2Duser@localhost",
			MODEL, 4, ServerAuth.none());
		assertEquals("*** ***. xsample-user7 http://localhost/v1 http://somewhere/path",
			usernameOnly.redact("sample%2Duser sample-user. xsample-user7 " +
				"http://sample%2Duser@localhost/v1 http://other:secret@somewhere/path"));
		var shortPassword = new ModelServerEmbeddingProvider("http://id:ab@localhost",
			MODEL, 4, ServerAuth.none());
		assertEquals("HTTP 401 for http://localhost/v1/models. *** *** *** stable tab9 Ab",
			shortPassword.redact("HTTP 401 for http://id:ab@localhost/v1/models. " +
				"id ab id:ab stable tab9 Ab"));
		for (String secret : List.of("x", "xy", "xyz")) {
			var provider = new ModelServerEmbeddingProvider("http://id:" + secret + "@localhost",
				MODEL, 4, ServerAuth.none());
			assertEquals("*** before" + secret + "9", provider.redact(secret + " before" + secret + "9"));
		}
		var empty = new ModelServerEmbeddingProvider("http://:@localhost", MODEL, 4, ServerAuth.none());
		assertEquals("Info : http://localhost", empty.redact("Info : http://:@localhost"));
		var colon = new ModelServerEmbeddingProvider("http://id:%3A@localhost", MODEL, 4, ServerAuth.none());
		assertEquals("*** ***", colon.redact(": %3A"));
	}

	@Test
	void legacySearchRetainsSafeGuidanceWhenEmbeddingsAreMissing() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			Path db = tmp.resolve("db");
			LocalEmbeddingBsimStore.create(new EmbeddingDatabaseConfig(db, server.address(), 4));
			server.embeddingsReply((auth, body) -> new FakeEmbeddingServer.Reply(404, "private fixture body"));
			var result = new SearchTool().execute(Map.of("db", db.toString()), program());
			String message = errorRecord(result).get("message").getAsString();
			assertTrue(message.contains("--runner pooling --convert embed"), message);
			assertFalse(message.contains("private fixture body"), message);
		}
	}

	@Test
	void addressWithoutAuthorityFailsWithASafeQueryError() throws Exception {
		Path db = tmp.resolve("db");
		LocalEmbeddingBsimStore.create(new EmbeddingDatabaseConfig(db, "http:///invalid", MODEL, 4));
		IdentityTestSupport.missingManifest(tmp);
		var error = errorRecord(new SearchTool().execute(Map.of("db", db.toString()), program()));
		String message = error.get("message").getAsString();
		assertTrue(message.contains("IllegalArgumentException"), message);
		assertTrue(message.contains("Reverse Search over stored functions still works."), message);
		assertFalse(message.contains("http:///invalid"), message);
	}

	@Test
	void renamePlanningUsesNeutralEmbeddingFailureCopy() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			Path db = database(server);
			IdentityTestSupport.missingManifest(tmp);
			server.embeddingsReply((auth, body) -> new FakeEmbeddingServer.Reply(401, "private body"));
			var result = new PlanRenamesTool().execute(Map.of("db", db.toString(),
				"min_binary_tokens", 0, "overwrite_existing_names", true), program());
			String message = errorRecord(result).get("message").getAsString();
			assertTrue(message.startsWith("Could not embed functions using the embedding server at " +
				server.address() + "/v1/embeddings (HTTP 401)."), message);
			assertFalse(message.contains("Reverse Search"), message);
		}
	}

	@Test
	void reverseSearchMatchesStoredFunctionsWithTheServerDown() throws Exception {
		Path db;
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			db = database(server);
		}
		var config = EmbeddingDatabaseConfigService.open(db, null, null, null);
		var function = new BsimLikeFunction("0".repeat(32), "program", "x86", "gcc",
			"stored", 1, "int stored(void) { return 1; }");
		var match = new BsimLikeFunction("1".repeat(32), "other", "x86", "gcc",
			"match", 2, "int match(void) { return 1; }");
		LocalEmbeddingBsimStore.open(config).addFunctions(List.of(function, match),
			(fn, purpose) -> new EmbeddingVector(new float[] { 1, 0, 0, 0 }));
		var response = new ProgramEmbeddingService().reverseSearch(config, function.stableId(),
			10, "all", null, TaskMonitor.DUMMY);
		assertEquals(1, response.totalmatch());
		assertEquals(match.stableId(), response.result().get(0).notes().get(0).function().stableId());
	}

	private static JsonObject errorRecord(McpSchema.CallToolResult result) {
		assertTrue(result.isError());
		assertEquals(1, result.content().size());
		return JsonParser.parseString(((McpSchema.TextContent) result.content().get(0)).text())
				.getAsJsonObject();
	}

	private static void assertSearchError(McpSchema.CallToolResult result, String endpoint,
			String reason) {
		assertTrue(result.isError());
		assertEquals(1, result.content().size());
		String text = ((McpSchema.TextContent) result.content().get(0)).text();
		String message = JsonParser.parseString(text).getAsJsonObject().get("message").getAsString();
		assertTrue(message.startsWith("Could not embed the search query using the embedding server at " +
			endpoint + " (" + reason + ")."), message);
		assertTrue(message.endsWith("Reverse Search over stored functions still works."), message);
		assertFalse(text.contains("test-secret-server-key"), text);
	}

	@Test
	void mcpPlanRenamesReportsItsOwnCheckWhenTheShippedManifestIsMissing() throws Exception {
		try (FakeEmbeddingServer server = FakeEmbeddingServer.start()) {
			Path db = database(server);
			IdentityTestSupport.missingManifest(tmp);
			McpSchema.CallToolResult result = new PlanRenamesTool().execute(Map.of("db",
				db.toString(), "min_binary_tokens", 0, "overwrite_existing_names", true), program());
			assertOwnMissingManifestCheck(result);
		}
	}

	private static void assertOwnMissingManifestCheck(McpSchema.CallToolResult result) {
		String text = ((McpSchema.TextContent) result.content().get(0)).text();
		assertFalse(result.isError(), text);
		JsonObject server = JsonParser.parseString(text).getAsJsonObject()
				.getAsJsonObject("identity").getAsJsonObject("server");
		assertEquals("check-failed", server.get("verdict").getAsString(), text);
		assertEquals("note", server.get("severity").getAsString(), text);
		assertTrue(server.get("message").getAsString().contains(NO_MANIFEST), text);
	}

	private Path database(FakeEmbeddingServer server) throws Exception {
		Path db = tmp.resolve("db");
		LocalEmbeddingBsimStore.create(new EmbeddingDatabaseConfig(db, server.address(), MODEL, 4));
		return db;
	}

	private static Program program() {
		return IdentityTestSupport.program(List.of(IdentityTestSupport.function("FUN_00001000")));
	}

	private static final class UnavailableDecompiler extends DecompInterface {
		@Override
		public DecompileOptions getOptions() {
			return new DecompileOptions();
		}

		@Override
		public DecompileResults decompileFunction(Function function, int timeout, TaskMonitor monitor) {
			return null;
		}
	}
}
