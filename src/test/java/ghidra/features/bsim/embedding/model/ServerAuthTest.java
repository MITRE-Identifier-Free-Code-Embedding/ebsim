package ghidra.features.bsim.embedding.model;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.engine.BuiltinAddress;
import ghidra.features.bsim.embedding.engine.EngineEndpoint;

class ServerAuthTest {

	private static final String KEY = "s3cret";
	/** Loopback, so the default variable may be sent to it. */
	private static final URI SERVER = URI.create("http://127.0.0.1:1/v1");
	/** Plain http to another host: the default variable is withheld. */
	private static final URI PLAIN_REMOTE = URI.create("http://gpu.example:8000/v1");
	/** A variable no environment sets, so a developer's EBSIM_API_KEY cannot change results. */
	private static final String UNSET_VAR = "EBSIM_TEST_UNSET_VAR";

	private HttpServer server;
	private final List<String> authHeaders = new CopyOnWriteArrayList<>();

	@Test
	void builtinDiagnosticNamesTheEngineAndHidesPreviousPorts() {
		var endpoint = new EngineEndpoint(SERVER, KEY, "CPU", null, null, null);
		var provider = ModelServerEmbeddingProvider.forBuiltin(new BuiltinAddress("F16", 8192),
			endpoint, 4);
		assertEquals("Could not embed functions using the built-in engine (ConnectException).",
			provider.redact("Could not embed functions using the embedding server at " +
				"http://127.0.0.1:1/v1/embeddings (ConnectException)."));
		assertEquals("The built-in engine/ reported a failure from the built-in engine- retry.",
			provider.redact("The server at http://127.0.0.1:9876/ reported a failure from " +
				"127.0.0.1:1/v1/models- retry."));
		assertEquals("The built-in engine did not answer.",
			provider.redact("The embedding server at 127.0.0.1:9876 did not answer."));
	}

	@Test
	void engineKeyIsSentAndRedactedButNeverNamed() throws Exception {
		String address = startServer(200, "model");
		ServerAuth auth = ServerAuth.engineKey(KEY);
		ModelServerEmbeddingProvider.discover(address, "model", auth);
		assertEquals(List.of("Bearer " + KEY, "Bearer " + KEY), authHeaders);
		assertEquals("the built-in engine key", auth.envVarName());
		assertEquals("Bearer ***", auth.redact("Bearer " + KEY));
		assertFalse(auth.toString().contains(KEY));
		String invalid = KEY + " then a space";
		assertFalse(assertThrows(IllegalArgumentException.class, () -> ServerAuth.engineKey(invalid))
			.getMessage().contains(invalid));
	}

	@AfterEach
	void cleanup() {
		if (server != null) {
			server.stop(0);
		}
		ServerAuth.setLookup(null);
	}

	private static Function<String, String> env(Map<String, String> vars) {
		return vars::get;
	}

	private String startServer(int status, String... models) throws IOException {
		StringBuilder list = new StringBuilder("{\"data\":[");
		for (int i = 0; i < models.length; i++) {
			list.append(i == 0 ? "" : ",").append("{\"id\":\"").append(models[i]).append("\"}");
		}
		list.append("]}");
		server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		server.createContext("/v1/models", ex -> reply(ex, status, list.toString()));
		server.createContext("/v1/embeddings", ex -> reply(ex, status,
			"{\"data\":[{\"index\":0,\"embedding\":[0.1,0.2,0.3]}]}"));
		server.start();
		return "http://127.0.0.1:" + server.getAddress().getPort();
	}

	private void reply(HttpExchange ex, int status, String body) throws IOException {
		ex.getRequestBody().readAllBytes();
		String header = ex.getRequestHeaders().getFirst("Authorization");
		authHeaders.add(header == null ? "none" : header);
		byte[] bytes = (status == 200 ? body : "denied").getBytes(StandardCharsets.UTF_8);
		ex.sendResponseHeaders(status, bytes.length);
		ex.getResponseBody().write(bytes);
		ex.close();
	}

	private static ServerAuth keyed() {
		return ServerAuth.resolve(SERVER, env(Map.of("EBSIM_API_KEY", KEY)),
			new ServerAuth.AuthSettings("", null));
	}

	@Test
	void headerSentWhenKeyPresent() throws Exception {
		String address = startServer(200, "m");
		ModelServerEmbeddingProvider.discover(address, "", keyed());
		assertEquals(List.of("Bearer " + KEY, "Bearer " + KEY), authHeaders);
	}

	@Test
	void noHeaderWhenNoKey() throws Exception {
		String address = startServer(200, "m");
		ModelServerEmbeddingProvider.discover(address, "", ServerAuth.none());
		assertEquals(List.of("none", "none"), authHeaders);
	}

	@Test
	void storedModelProviderSendsHeaderFromProcessLookup() throws Exception {
		String address = startServer(200, "m");
		ServerAuth.setLookup(origin -> new ServerAuth.AuthSettings(UNSET_VAR, KEY));
		ModelServerEmbeddingProvider provider = ModelServerEmbeddingProvider
				.fromConfig(new EmbeddingDatabaseConfig(java.nio.file.Path.of("/tmp/x"), address, "m", 3));
		assertNotNull(provider);
		provider.embedAll(List.of(new ghidra.features.bsim.embedding.core.BsimLikeFunction(
			"0".repeat(32), "exe", "x86", "gcc", "f", 0L, "int f(void){return 1;}")), null);
		assertEquals(List.of("Bearer " + KEY), authHeaders);
	}

	@Test
	void envVarWinsOverSavedKey() {
		ServerAuth auth = ServerAuth.resolve(SERVER, env(Map.of("MY_KEY", "fromenv")),
			new ServerAuth.AuthSettings("MY_KEY", "saved"));
		assertTrue(auth.present());
		assertEquals("MY_KEY", auth.envVarName());
		assertEquals("Bearer fromenv", header(auth));
	}

	@Test
	void savedKeyUsedWhenEnvUnset() {
		ServerAuth auth = ServerAuth.resolve(SERVER, env(Map.of()),
			new ServerAuth.AuthSettings("", "saved"));
		assertEquals("Bearer saved", header(auth));
	}

	@Test
	void keyIsTrimmed() {
		ServerAuth auth = ServerAuth.resolve(SERVER,
			env(Map.of("EBSIM_API_KEY", "  s3cret\n")), new ServerAuth.AuthSettings("", null));
		assertEquals("Bearer s3cret", header(auth));
	}

	@Test
	void unsetNamedVarMeansNoKey() {
		ServerAuth auth = ServerAuth.resolve(SERVER, env(Map.of()),
			new ServerAuth.AuthSettings("OTHER_VAR", null));
		assertFalse(auth.present());
		assertEquals("OTHER_VAR", auth.envVarName());
		assertNull(header(auth));
	}

	@Test
	void blankVarNameDefaultsToEbsimApiKey() {
		assertEquals("EBSIM_API_KEY", ServerAuth.none().envVarName());
		assertEquals("EBSIM_API_KEY", ServerAuth.resolve(SERVER, env(Map.of()),
			new ServerAuth.AuthSettings("  ", null)).envVarName());
	}

	@Test
	void originIgnoresPath() {
		assertEquals(ServerAuth.origin(URI.create("https://h/llm/v1")),
			ServerAuth.origin(URI.create("https://h:443/other")));
		assertNotEquals(ServerAuth.origin(URI.create("https://h/v1")),
			ServerAuth.origin(URI.create("http://h/v1")));
		assertNotEquals(ServerAuth.origin(URI.create("http://h:1/v1")),
			ServerAuth.origin(URI.create("http://h:2/v1")));
	}

	@Test
	void toStringNeverContainsKey() {
		assertFalse(keyed().toString().contains(KEY), keyed().toString());
	}

	@Test
	void keyIdentityIsAHashPrefixNeverTheKey() {
		assertEquals("none", ServerAuth.none().keyIdentity());
		String identity = keyed().keyIdentity();
		assertTrue(identity.matches("[0-9a-f]{16}"), identity);
		assertFalse(identity.contains(KEY), identity);
		// SHA-256 of "s3cret", first 16 hex characters.
		assertEquals("1ec1c26b50d5d3c5", identity);
		assertEquals(identity, keyed().keyIdentity());
		ServerAuth other = ServerAuth.resolve(SERVER, env(Map.of("EBSIM_API_KEY", KEY + "x")),
			new ServerAuth.AuthSettings("", null));
		assertNotEquals(identity, other.keyIdentity());
	}

	@Test
	void unauthorizedExplainsKey() throws Exception {
		String address = startServer(401, "m");
		ServerCheckException e = assertThrows(ServerCheckException.class,
			() -> ModelServerEmbeddingProvider.discover(address, "", keyed()));
		assertEquals(ServerCheckException.Stage.MODELS, e.stage());
		assertTrue(e.explanation().contains("EBSIM_API_KEY"), e.explanation());
		assertTrue(e.explanation().contains("rejected the API key"), e.explanation());
		assertNoKey(e);
	}

	@Test
	void unauthorizedWithoutKeyNamesVariable() throws Exception {
		String address = startServer(401, "m");
		ServerCheckException e = assertThrows(ServerCheckException.class,
			() -> ModelServerEmbeddingProvider.discover(address, "",
				ServerAuth.resolve(SERVER, env(Map.of()),
					new ServerAuth.AuthSettings("TEAM_KEY", null))));
		assertTrue(e.explanation().contains("TEAM_KEY"), e.explanation());
		assertTrue(e.explanation().contains("requires an API key"), e.explanation());
		assertTrue(e.explanation().contains("--api-key-env"), e.explanation());
	}

	@Test
	void configureSendsKeyFromProcessLookup() throws Exception {
		String address = startGatedServer(401);
		java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("ebsim-auth-cfg");
		try {
			assertThrows(ServerCheckException.class, () -> ghidra.features.bsim.embedding.config.
					EmbeddingDatabaseConfigService.configure(dir.resolve("a"), address, "", null));
			ServerAuth.setLookup(origin -> new ServerAuth.AuthSettings(UNSET_VAR, KEY));
			EmbeddingDatabaseConfig config = ghidra.features.bsim.embedding.config.
					EmbeddingDatabaseConfigService.configure(dir.resolve("b"), address, "", null);
			assertEquals("m", config.modelId());
			assertEquals(3, config.dimension());
		}
		finally {
			try (var walk = java.nio.file.Files.walk(dir)) {
				walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
			}
		}
	}

	/** Answers 200 only when the Bearer key is right; otherwise the given status. */
	private String startGatedServer(int deniedStatus) throws IOException {
		server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		server.createContext("/v1/models", ex -> gated(ex, deniedStatus,
			"{\"data\":[{\"id\":\"m\"}]}"));
		server.createContext("/v1/embeddings", ex -> gated(ex, deniedStatus,
			"{\"data\":[{\"index\":0,\"embedding\":[0.1,0.2,0.3]}]}"));
		server.start();
		return "http://127.0.0.1:" + server.getAddress().getPort();
	}

	private void gated(HttpExchange ex, int deniedStatus, String body) throws IOException {
		ex.getRequestBody().readAllBytes();
		boolean ok = ("Bearer " + KEY).equals(ex.getRequestHeaders().getFirst("Authorization"));
		byte[] bytes = (ok ? body : "denied").getBytes(StandardCharsets.UTF_8);
		ex.sendResponseHeaders(ok ? 200 : deniedStatus, bytes.length);
		ex.getResponseBody().write(bytes);
		ex.close();
	}

	/** Answers every request with the status, echoing the Authorization header in the body. */
	private String startEchoServer(int status) throws IOException {
		server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		com.sun.net.httpserver.HttpHandler echo = ex -> {
			ex.getRequestBody().readAllBytes();
			String auth = ex.getRequestHeaders().getFirst("Authorization");
			byte[] bytes = ("bad request, got " + auth).getBytes(StandardCharsets.UTF_8);
			ex.sendResponseHeaders(status, bytes.length);
			ex.getResponseBody().write(bytes);
			ex.close();
		};
		server.createContext("/v1/models", echo);
		server.createContext("/v1/embeddings", echo);
		server.start();
		return "http://127.0.0.1:" + server.getAddress().getPort();
	}

	@Test
	void echoedKeyIsRedactedFromDiscoveryErrors() throws Exception {
		for (int status : new int[] { 400, 500 }) {
			String address = startEchoServer(status);
			try {
				ServerCheckException e = assertThrows(ServerCheckException.class,
					() -> ModelServerEmbeddingProvider.discover(address, "", keyed()));
				assertNoKey(e);
				assertFalse(throwableText(e).contains(KEY), throwableText(e));
			}
			finally {
				server.stop(0);
				server = null;
			}
		}
	}

	@Test
	void echoedKeyIsRedactedOnStoredModelEmbedPath() throws Exception {
		String address = startEchoServer(400);
		ServerAuth.setLookup(origin -> new ServerAuth.AuthSettings(UNSET_VAR, KEY));
		ModelServerEmbeddingProvider provider = ModelServerEmbeddingProvider.fromConfig(
			new EmbeddingDatabaseConfig(java.nio.file.Path.of("/tmp/x"), address, "m", 3));
		IllegalStateException e = assertThrows(IllegalStateException.class,
			() -> provider.embedAll(List.of(new ghidra.features.bsim.embedding.core.
					BsimLikeFunction("0".repeat(32), "exe", "x86", "gcc", "f", 0L,
						"int f(void){return 1;}")),
				null));
		assertFalse(throwableText(e).contains(KEY), throwableText(e));
		String json;
		try (var writer =
				ghidra.features.bsim.embedding.headless.HeadlessResultWriter.open(null, false)) {
			json = writer.writeError("ingest_program", e);
		}
		assertFalse(json.contains(KEY), json);
	}

	/** fromConfig with a stored model, then one embedAll call that must fail. */
	private IllegalStateException storedModelFailure(String address) throws Exception {
		ModelServerEmbeddingProvider provider = ModelServerEmbeddingProvider.fromConfig(
			new EmbeddingDatabaseConfig(java.nio.file.Path.of("/tmp/x"), address, "m", 3));
		return assertThrows(IllegalStateException.class,
			() -> provider.embedAll(List.of(new ghidra.features.bsim.embedding.core.
					BsimLikeFunction("0".repeat(32), "exe", "x86", "gcc", "f", 0L,
						"int f(void){return 1;}")),
				null));
	}

	private static void assertNoKeyInChainOrJson(Throwable e) throws Exception {
		assertFalse(throwableText(e).contains(KEY), throwableText(e));
		String json;
		try (var writer =
				ghidra.features.bsim.embedding.headless.HeadlessResultWriter.open(null, false)) {
			json = writer.writeError("search", e);
		}
		assertFalse(json.contains(KEY), json);
	}

	@Test
	void storedModelPathExplainsRejectedKeyOn401() throws Exception {
		String address = startEchoServer(401);
		ServerAuth.setLookup(origin -> new ServerAuth.AuthSettings(UNSET_VAR, KEY));
		IllegalStateException e = storedModelFailure(address);
		String text = throwableText(e);
		assertTrue(text.contains("HTTP 401"), text);
		assertTrue(text.contains("rejected the API key that was sent"), text);
		assertTrue(text.contains(UNSET_VAR), text);
		assertNoKeyInChainOrJson(e);
	}

	@Test
	void storedModelPathExplainsMissingKeyOn401() throws Exception {
		String address = startEchoServer(401);
		ServerAuth.setLookup(origin -> new ServerAuth.AuthSettings(UNSET_VAR, null));
		IllegalStateException e = storedModelFailure(address);
		String text = throwableText(e);
		assertTrue(text.contains("requires an API key"), text);
		assertTrue(text.contains("Set the environment variable " + UNSET_VAR), text);
		assertTrue(text.contains("headless runs use --api-key-env"), text);
	}

	@Test
	void storedModelPathExplainsRejectedKeyOn403() throws Exception {
		String address = startEchoServer(403);
		ServerAuth.setLookup(origin -> new ServerAuth.AuthSettings(UNSET_VAR, KEY));
		IllegalStateException e = storedModelFailure(address);
		String text = throwableText(e);
		assertTrue(text.contains("HTTP 403"), text);
		assertTrue(text.contains("rejected the API key"), text);
		assertTrue(text.contains(UNSET_VAR), text);
		assertNoKeyInChainOrJson(e);
	}

	@Test
	void storedModelPathExplainsRefusedRequestOn403WithoutKey() throws Exception {
		String address = startEchoServer(403);
		ServerAuth.setLookup(origin -> new ServerAuth.AuthSettings(UNSET_VAR, null));
		IllegalStateException e = storedModelFailure(address);
		String text = throwableText(e);
		assertTrue(text.contains("refused the request"), text);
		assertTrue(text.contains("may require an API key"), text);
		assertTrue(text.contains(UNSET_VAR), text);
	}

	@Test
	void unauthorizedTextSuitsGuiAndHeadless() throws Exception {
		String address = startServer(401, "m");
		ServerCheckException e = assertThrows(ServerCheckException.class,
			() -> ModelServerEmbeddingProvider.discover(address, "", ServerAuth.resolve(SERVER,
				env(Map.of()), new ServerAuth.AuthSettings("TEAM_KEY", null))));
		assertTrue(e.explanation().contains(
			"save a key for this server in Configure Database; headless runs use --api-key-env"),
			e.explanation());
		assertFalse(e.explanation().contains("dialog"), e.explanation());
	}

	private static String throwableText(Throwable t) {
		StringBuilder sb = new StringBuilder();
		for (; t != null; t = t.getCause()) {
			sb.append(t.getMessage()).append('\n');
		}
		return sb.toString();
	}

	@Test
	void forbiddenSaysRejected() throws Exception {
		String address = startServer(403, "m");
		ServerCheckException e = assertThrows(ServerCheckException.class,
			() -> ModelServerEmbeddingProvider.discover(address, "", keyed()));
		assertTrue(e.explanation().contains("rejected"), e.explanation());
		assertNoKey(e);
	}

	@Test
	void curlShowsPlaceholderOnlyWithAuth() throws Exception {
		String address = startServer(403, "m");
		ServerCheckException with = assertThrows(ServerCheckException.class,
			() -> ModelServerEmbeddingProvider.discover(address, "", keyed()));
		for (String command : with.verifyCommands()) {
			assertTrue(command.contains(" -H \"Authorization: Bearer $EBSIM_API_KEY\""), command);
		}
		ServerCheckException without = assertThrows(ServerCheckException.class,
			() -> ModelServerEmbeddingProvider.discover(address, "", ServerAuth.none()));
		for (String command : without.verifyCommands()) {
			assertFalse(command.contains("Authorization"), command);
		}
	}

	@Test
	void curlUsesConfiguredVariableName() {
		ServerAuth auth = ServerAuth.resolve(SERVER, env(Map.of("TEAM_KEY", KEY)),
			new ServerAuth.AuthSettings("TEAM_KEY", null));
		ServerCheckException e = ServerCheckMessages.classify(ServerCheckException.Stage.MODELS,
			new IOException("x"), URI.create("http://h:1/v1/models"),
			URI.create("http://h:1/v1/embeddings"), "m", auth);
		assertTrue(e.verifyCommands().get(0).contains("$TEAM_KEY"), e.verifyCommands().get(0));
		assertTrue(e.verifyCommands().get(1).contains("$TEAM_KEY"), e.verifyCommands().get(1));
	}

	@Test
	void fromConfigWithBlankModelOnMultiModelServerRaisesSelectionError() throws Exception {
		String address = startServer(200, "a", "b");
		ServerCheckException e = assertThrows(ServerCheckException.class,
			() -> ModelServerEmbeddingProvider
					.fromConfig(new EmbeddingDatabaseConfig(java.nio.file.Path.of("/tmp/x"), address, "", 3)));
		assertEquals(ServerCheckException.Stage.MODELS, e.stage());
		assertEquals(List.of("a", "b"), e.offeredModels());
	}

	@Test
	void headlessErrorJsonForUnauthorizedHasNoKey() throws Exception {
		String address = startServer(401, "m");
		ServerCheckException e = assertThrows(ServerCheckException.class,
			() -> ModelServerEmbeddingProvider.discover(address, "", keyed()));
		String json;
		try (var writer =
				ghidra.features.bsim.embedding.headless.HeadlessResultWriter.open(null, false)) {
			json = writer.writeError("configure_db", e);
		}
		assertFalse(json.contains(KEY), json);
		assertTrue(json.contains("EBSIM_API_KEY"), json);
	}

	@Test
	void redactCoversUrlEncodedAndJsonEscapedForms() {
		String key = "k+y/z=1";
		ServerAuth auth = ServerAuth.resolve(SERVER, env(Map.of("EBSIM_API_KEY", key)),
			new ServerAuth.AuthSettings("", null));
		String url = java.net.URLEncoder.encode(key, StandardCharsets.UTF_8);
		String json = new com.google.gson.Gson().toJson(key);
		json = json.substring(1, json.length() - 1);
		assertNotEquals(key, url);
		assertNotEquals(key, json);
		String text = "raw " + key + " url " + url + " json " + json;
		String redacted = auth.redact(text);
		assertFalse(redacted.contains(key), redacted);
		assertFalse(redacted.contains(url), redacted);
		assertFalse(redacted.contains(json), redacted);
		assertEquals("raw *** url *** json ***", redacted);
	}

	@Test
	void redactLeavesTextAloneWithoutKey() {
		assertEquals("k+y/z=1", ServerAuth.none().redact("k+y/z=1"));
		assertNull(keyed().redact(null));
	}

	@Test
	void apiKeyEnvAppliesDuringTheBodyOnly() throws Exception {
		ServerAuth.setLookup(origin -> new ServerAuth.AuthSettings("GUI_VAR", null));
		URI server = URI.create("http://x:9/v1");
		String during = ServerAuth.callWithApiKeyEnv("TEAM_KEY",
			() -> ServerAuth.forServer(server).envVarName());
		assertEquals("TEAM_KEY", during);
		assertEquals("GUI_VAR", ServerAuth.forServer(server).envVarName());
	}

	@Test
	void apiKeyEnvEndsWhenTheBodyFails() {
		ServerAuth.setLookup(origin -> new ServerAuth.AuthSettings("GUI_VAR", null));
		URI server = URI.create("http://x:9/v1");
		assertThrows(IllegalStateException.class, () -> ServerAuth.callWithApiKeyEnv(
			"TEAM_KEY", () -> {
				throw new IllegalStateException("boom");
			}));
		assertEquals("GUI_VAR", ServerAuth.forServer(server).envVarName());
	}

	@Test
	void noApiKeyEnvKeepsTheInstalledLookup() throws Exception {
		ServerAuth.setLookup(origin -> new ServerAuth.AuthSettings("GUI_VAR", null));
		URI server = URI.create("http://x:9/v1");
		assertEquals("GUI_VAR", ServerAuth.callWithApiKeyEnv(null,
			() -> ServerAuth.forServer(server).envVarName()));
		assertEquals("GUI_VAR", ServerAuth.forServer(server).envVarName());
	}

	@Test
	void badApiKeyEnvNameIsRejectedWithoutEchoAndChangesNothing() {
		ServerAuth.setLookup(origin -> new ServerAuth.AuthSettings("GUI_VAR", null));
		AtomicBoolean ran = new AtomicBoolean();
		IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
			() -> ServerAuth.callWithApiKeyEnv("bad name;rm", () -> ran.getAndSet(true)));
		assertFalse(e.getMessage().contains("bad name"), e.getMessage());
		assertFalse(ran.get());
		assertEquals("GUI_VAR", ServerAuth.forServer(URI.create("http://x:9/v1")).envVarName());
	}

	@Test
	void nestedApiKeyEnvRestoresTheOuterName() throws Exception {
		URI server = URI.create("http://x:9/v1");
		String after = ServerAuth.callWithApiKeyEnv("OUTER", () -> {
			assertEquals("INNER", ServerAuth.callWithApiKeyEnv("INNER",
				() -> ServerAuth.forServer(server).envVarName()));
			return ServerAuth.forServer(server).envVarName();
		});
		assertEquals("OUTER", after);
	}

	@Test
	void guiThreadKeepsItsLookupWhileAHeadlessRunIsInProgress() throws Exception {
		ServerAuth.setLookup(origin -> new ServerAuth.AuthSettings("GUI_VAR", "gui-key"));
		URI server = URI.create("http://x:9/v1");
		CountDownLatch inRun = new CountDownLatch(1);
		CountDownLatch release = new CountDownLatch(1);
		ExecutorService script = Executors.newSingleThreadExecutor();
		try {
			Future<String> run = script.submit(() -> ServerAuth.callWithApiKeyEnv("TEAM_KEY",
				() -> {
					inRun.countDown();
					assertTrue(release.await(10, TimeUnit.SECONDS));
					return ServerAuth.forServer(server).envVarName();
				}));
			assertTrue(inRun.await(10, TimeUnit.SECONDS));
			// The GUI (or MCP) resolves keys while the script runs: its own settings apply.
			ServerAuth gui = ServerAuth.forServer(server);
			assertEquals("GUI_VAR", gui.envVarName());
			assertEquals("Bearer gui-key", header(gui));
			// A lookup installed now takes effect for the GUI at once, not after the run.
			ServerAuth.setLookup(origin -> new ServerAuth.AuthSettings("NEW_GUI_VAR", null));
			assertEquals("NEW_GUI_VAR", ServerAuth.forServer(server).envVarName());
			release.countDown();
			assertEquals("TEAM_KEY", run.get(10, TimeUnit.SECONDS));
			assertEquals("NEW_GUI_VAR", ServerAuth.forServer(server).envVarName());
		}
		finally {
			release.countDown();
			script.shutdownNow();
		}
	}

	@Test
	void overlappingHeadlessRunsEachUseTheirOwnVariable() throws Exception {
		ServerAuth.setLookup(origin -> new ServerAuth.AuthSettings("GUI_VAR", null));
		URI server = URI.create("http://x:9/v1");
		CountDownLatch bothIn = new CountDownLatch(2);
		CountDownLatch release = new CountDownLatch(1);
		ExecutorService pool = Executors.newFixedThreadPool(2);
		try {
			List<Future<String>> runs = new ArrayList<>();
			for (String name : List.of("TEAM_A", "TEAM_B")) {
				runs.add(pool.submit(() -> ServerAuth.callWithApiKeyEnv(name, () -> {
					bothIn.countDown();
					assertTrue(release.await(10, TimeUnit.SECONDS));
					return ServerAuth.forServer(server).envVarName();
				})));
			}
			assertTrue(bothIn.await(10, TimeUnit.SECONDS));
			assertEquals("GUI_VAR", ServerAuth.forServer(server).envVarName());
			release.countDown();
			assertEquals("TEAM_A", runs.get(0).get(10, TimeUnit.SECONDS));
			assertEquals("TEAM_B", runs.get(1).get(10, TimeUnit.SECONDS));
			assertEquals("GUI_VAR", ServerAuth.forServer(server).envVarName());
		}
		finally {
			release.countDown();
			pool.shutdownNow();
		}
	}

	@Test
	void envVarNameValidation() {
		assertTrue(ServerAuth.isValidEnvVarName("EBSIM_API_KEY"));
		assertTrue(ServerAuth.isValidEnvVarName("_x1"));
		assertFalse(ServerAuth.isValidEnvVarName("1X"));
		assertFalse(ServerAuth.isValidEnvVarName("A B"));
		assertFalse(ServerAuth.isValidEnvVarName(""));
		assertFalse(ServerAuth.isValidEnvVarName(null));
	}

	private static final List<String> BAD_KEYS =
		List.of("k\u201Cy", "line1\nline2", "x".repeat(9000), "a\u0000b");

	@Test
	void unusableEnvKeyIsRejectedNamingTheVariableNotTheValue() {
		for (String bad : BAD_KEYS) {
			IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
				() -> ServerAuth.resolve(SERVER, env(Map.of("TEAM_KEY", bad)),
					new ServerAuth.AuthSettings("TEAM_KEY", null)));
			assertFalse(throwableText(e).contains(bad), "leaked " + bad.length());
			assertTrue(e.getMessage().contains("TEAM_KEY"), e.getMessage());
			assertFalse(ghidra.features.bsim.embedding.ui.ServerCheckStatus.unexpectedFailure(e)
					.contains(bad));
		}
	}

	@Test
	void unusableSavedKeyIsRejectedWithoutEchoingIt() {
		for (String bad : BAD_KEYS) {
			ServerAuth.setLookup(origin -> new ServerAuth.AuthSettings(UNSET_VAR, bad));
			IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
				() -> ServerAuth.forServer(SERVER));
			assertFalse(throwableText(e).contains(bad), "leaked " + bad.length());
			assertTrue(e.getMessage().contains("saved"), e.getMessage());
		}
	}

	@Test
	void unusableSavedKeyNeverReachesHeadlessJson() throws Exception {
		String bad = "k\u201Cy";
		ServerAuth.setLookup(origin -> new ServerAuth.AuthSettings(UNSET_VAR, bad));
		java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("ebsim-auth-bad");
		try {
			IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
				() -> ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfigService
						.configure(dir.resolve("a"), "http://127.0.0.1:1", "", null));
			String json;
			try (var writer =
					ghidra.features.bsim.embedding.headless.HeadlessResultWriter.open(null, false)) {
				json = writer.writeError("configure_db", e);
			}
			assertFalse(json.contains(bad), json);
			assertFalse(json.contains("k\\u201cy"), json);
		}
		finally {
			try (var walk = java.nio.file.Files.walk(dir)) {
				walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
			}
		}
	}

	@Test
	void headerRejectionNeverEchoesTheKey() throws Exception {
		var ctor = ServerAuth.class.getDeclaredConstructor(String.class, String.class,
			boolean.class);
		ctor.setAccessible(true);
		for (String bad : List.of("k\u201Cy", "line1\nline2")) {
			ServerAuth auth = ctor.newInstance("TEAM_KEY", bad, false);
			IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
				() -> auth.apply(java.net.http.HttpRequest.newBuilder(URI.create("http://h/"))));
			assertFalse(throwableText(e).contains(bad), throwableText(e));
			assertTrue(e.getMessage().contains("TEAM_KEY"), e.getMessage());
		}
	}

	@Test
	void goodKeysStillWork() {
		String longKey = "k".repeat(ServerAuth.MAX_KEY_LENGTH);
		assertEquals("Bearer " + longKey, header(ServerAuth.resolve(SERVER,
			env(Map.of("EBSIM_API_KEY", longKey)), new ServerAuth.AuthSettings("", null))));
		assertEquals("Bearer a.b-c_d~e+f/g=", header(ServerAuth.resolve(SERVER,
			env(Map.of("EBSIM_API_KEY", "a.b-c_d~e+f/g=")), new ServerAuth.AuthSettings("", null))));
	}

	@Test
	void keyLimitFitsLargeEnterpriseTokensAndTheSavedKeyLimit() {
		assertEquals(8000, ServerAuth.MAX_KEY_LENGTH);
		assertTrue(ServerAuth.MAX_KEY_LENGTH <= java.util.prefs.Preferences.MAX_VALUE_LENGTH);
		assertTrue(ServerAuth.isUsableKey("k".repeat(8000)));
		assertFalse(ServerAuth.isUsableKey("k".repeat(8001)));
	}

	@Test
	void bearerPrefixedKeyGetsAHintWithoutEchoingTheKey() {
		for (String typed : List.of("Bearer secret123", "bearer secret123", "BEARER secret123")) {
			IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
				() -> ServerAuth.checkKey(typed, "The typed key"));
			assertTrue(e.getMessage().contains("without the \"Bearer \" prefix"), e.getMessage());
			assertFalse(e.getMessage().contains("secret123"), e.getMessage());
		}
		IllegalArgumentException plain = assertThrows(IllegalArgumentException.class,
			() -> ServerAuth.checkKey("two words", "The typed key"));
		assertFalse(plain.getMessage().contains("Bearer"), plain.getMessage());
	}

	@Test
	void redactCoversLowercaseHexUrlEncoding() {
		ServerAuth auth = ServerAuth.resolve(SERVER, env(Map.of("EBSIM_API_KEY", "k+y/z=1")),
			new ServerAuth.AuthSettings("", null));
		assertEquals("got ***", auth.redact("got k%2by%2fz%3d1"));
	}

	@Test
	void defaultVariableIsNotSentToAPlainHttpRemoteServer() {
		ServerAuth auth = ServerAuth.resolve(PLAIN_REMOTE, env(Map.of("EBSIM_API_KEY", KEY)),
			new ServerAuth.AuthSettings("", null));
		assertFalse(auth.present());
		assertTrue(auth.defaultVariableWithheld());
		assertNull(header(auth));
		assertFalse(ServerAuth.resolve(PLAIN_REMOTE, env(Map.of("EBSIM_API_KEY", KEY)), null)
				.present());
	}

	@Test
	void defaultVariableIsSentToHttpsAndLoopbackServers() {
		for (String address : List.of("https://gpu.example/v1", "https://gpu.example:8443/v1",
			"http://127.0.0.1:8011/v1", "http://localhost:8011/v1", "http://LOCALHOST/v1",
			"http://[::1]:8011/v1")) {
			ServerAuth auth = ServerAuth.resolve(URI.create(address),
				env(Map.of("EBSIM_API_KEY", KEY)), new ServerAuth.AuthSettings("", null));
			assertEquals("Bearer " + KEY, header(auth), address);
			assertFalse(auth.defaultVariableWithheld(), address);
		}
	}

	@Test
	void otherLoopbackLookalikesAreStillRemote() {
		for (String address : List.of("http://127.0.0.2/v1", "http://localhost.example/v1",
			"http://0.0.0.0:8011/v1", "http://10.1.2.3:8011/v1")) {
			assertFalse(ServerAuth.resolve(URI.create(address),
				env(Map.of("EBSIM_API_KEY", KEY)), new ServerAuth.AuthSettings("", null))
					.present(), address);
		}
	}

	@Test
	void explicitVariableNameIsSentToAPlainHttpRemoteServer() {
		ServerAuth custom = ServerAuth.resolve(PLAIN_REMOTE, env(Map.of("TEAM_KEY", KEY)),
			new ServerAuth.AuthSettings("TEAM_KEY", null));
		assertEquals("Bearer " + KEY, header(custom));
		// Headless --api-key-env EBSIM_API_KEY names the default variable explicitly.
		ServerAuth named = ServerAuth.resolve(PLAIN_REMOTE, env(Map.of("EBSIM_API_KEY", KEY)),
			new ServerAuth.AuthSettings("EBSIM_API_KEY", null));
		assertEquals("Bearer " + KEY, header(named));
		assertFalse(named.defaultVariableWithheld());
	}

	@Test
	void savedKeyIsSentToAPlainHttpRemoteServerWhileTheDefaultIsWithheld() {
		ServerAuth auth = ServerAuth.resolve(PLAIN_REMOTE,
			env(Map.of("EBSIM_API_KEY", "fromenv")), new ServerAuth.AuthSettings("", "saved"));
		assertEquals("Bearer saved", header(auth));
		assertFalse(auth.defaultVariableWithheld());
	}

	@Test
	void unauthorizedFromAPlainHttpRemoteServerExplainsTheWithheldDefault() {
		ServerAuth auth = ServerAuth.resolve(PLAIN_REMOTE, env(Map.of("EBSIM_API_KEY", KEY)),
			new ServerAuth.AuthSettings("", null));
		String hint = ServerCheckMessages.authHint(401, auth, PLAIN_REMOTE);
		assertTrue(hint.contains("requires an API key"), hint);
		assertTrue(hint.contains("EBSIM_API_KEY"), hint);
		assertTrue(hint.contains("https"), hint);
		assertTrue(hint.contains("127.0.0.1, ::1 or localhost"), hint);
		assertTrue(hint.contains("plain http"), hint);
		assertTrue(hint.contains("Configure Database"), hint);
		assertTrue(hint.contains("--api-key-env"), hint);
		assertFalse(hint.contains(KEY), hint);
		String forbidden = ServerCheckMessages.authHint(403, auth, PLAIN_REMOTE);
		assertTrue(forbidden.contains("plain http"), forbidden);
		String loopback = ServerCheckMessages.authHint(401, ServerAuth.resolve(SERVER,
			env(Map.of()), new ServerAuth.AuthSettings("", null)), SERVER);
		assertFalse(loopback.contains("plain http"), loopback);
	}

	@Test
	void forServerWithholdsTheDefaultFromAPlainHttpRemoteServer() {
		ServerAuth.setLookup(origin -> new ServerAuth.AuthSettings("", null));
		assertTrue(ServerAuth.forServer(PLAIN_REMOTE).defaultVariableWithheld());
		assertFalse(ServerAuth.forServer(URI.create("https://gpu.example/v1"))
				.defaultVariableWithheld());
	}

	@Test
	void overlongVariableNameIsInvalid() {
		assertFalse(ServerAuth.isValidEnvVarName("A".repeat(300)));
	}

	private static void assertNoKey(ServerCheckException e) {
		assertFalse(e.explanation().contains(KEY));
		assertFalse(e.getMessage().contains(KEY));
		assertFalse(String.join("\n", e.verifyCommands()).contains(KEY));
	}

	private static String header(ServerAuth auth) {
		java.net.http.HttpRequest.Builder b =
			java.net.http.HttpRequest.newBuilder(URI.create("http://h/"));
		auth.apply(b);
		return b.build().headers().firstValue("Authorization").orElse(null);
	}
}
