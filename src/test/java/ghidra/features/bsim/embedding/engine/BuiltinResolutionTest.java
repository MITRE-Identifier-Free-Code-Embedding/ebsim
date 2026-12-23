package ghidra.features.bsim.embedding.engine;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpServer;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfigService;
import ghidra.features.bsim.embedding.config.ProjectDefaultDatabaseSpec;
import ghidra.features.bsim.embedding.core.BsimLikeFunction;
import ghidra.features.bsim.embedding.core.EmbeddingPurpose;
import ghidra.features.bsim.embedding.engine.BuiltinEngineResolver.EngineRunOptions;
import ghidra.features.bsim.embedding.engine.launcher.LaunchSpec;
import ghidra.features.bsim.embedding.headless.HeadlessResultWriter;
import ghidra.features.bsim.embedding.identity.DatabaseIdentity;
import ghidra.features.bsim.embedding.identity.FingerprintChecker;
import ghidra.features.bsim.embedding.identity.FingerprintManifest;
import ghidra.features.bsim.embedding.identity.FingerprintResult.Verdict;
import ghidra.features.bsim.embedding.identity.IdentityConsent;
import ghidra.features.bsim.embedding.identity.IdentityGuard;
import ghidra.features.bsim.embedding.identity.IdentityReport;
import ghidra.features.bsim.embedding.identity.IdentityTestSupport;
import ghidra.features.bsim.embedding.identity.InputRule;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.model.SearchQueryException;
import ghidra.features.bsim.embedding.model.ServerAuth;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;
import ghidra.features.bsim.embedding.ui.ApiKeyStore;
import ghidra.features.bsim.embedding.ui.EmbeddingDatabaseStatusDialog;
import ghidra.features.bsim.embedding.ui.MemoryPreferences;
import ghidra.util.DefaultErrorLogger;
import ghidra.util.Msg;

class BuiltinResolutionTest {
	private static final String PROBE_TIMEOUT = ModelServerEmbeddingProvider.PROBE_TIMEOUT_SECONDS_PROPERTY;
	private static final String PROBE_ATTEMPTS = ModelServerEmbeddingProvider.PROBE_ATTEMPTS_PROPERTY;
	private static final BuiltinAddress ADDRESS = new BuiltinAddress("Q8_0", 32768);
	private static final String ALIAS = EngineDefaults.MODEL_ALIAS;
	private static final int DIMENSION = 4;
	private static final BsimLikeFunction FUNCTION = new BsimLikeFunction(
		"0123456789abcdef0123456789abcdef", "fixture", "x86:LE:64", "gcc", "example", 16, "return 1;");

	@TempDir Path tmp;
	private final StubProcessCleanup processes = new StubProcessCleanup();
	private final AtomicInteger launches = new AtomicInteger();
	private final HttpClient http = HttpClient.newBuilder().proxy(ProxySelector.of(null)).build();
	private Path local;
	private EngineCache cache;
	private BuiltinEngine engine;
	private String previousManifest;
	private Process launcher;

	@BeforeEach
	void setup() throws Exception {
		previousManifest = System.getProperty(FingerprintManifest.MANIFEST_PROPERTY);
		var probes = new ArrayList<String>();
		for (int i = 0; i < 16; i++) {
			probes.add("\"probe_" + i + "\"");
		}
		String vectors = "[1,0,0,0],".repeat(15) + "[1,0,0,0]";
		Path fingerprint = Files.writeString(tmp.resolve("fingerprint.json"), """
			{"schema_version":1,"model":{"id":"%s","dimension":%d},
			 "fingerprint":{"probes":[%s],"vectors":[%s],"threshold":0.999}}
			""".formatted(ALIAS, DIMENSION, String.join(",", probes), vectors));
		IdentityTestSupport.useManifest(fingerprint);
		local = Files.createDirectory(tmp.resolve("local"));
		cache = new EngineCache(tmp.resolve("cache"));
		Path server = local.resolve("cpu.zip");
		try (var zip = new ZipOutputStream(Files.newOutputStream(server))) {
			zip.putNextEntry(new ZipEntry("bin/llama-server"));
			zip.write("stub executable".getBytes(UTF_8));
		}
		Path model = Files.writeString(local.resolve("q8.gguf"), "stub model");
		Path f16 = Files.writeString(local.resolve("f16.gguf"), "stub F16 model");
		var manifest = new EngineManifest(2, ALIAS, "b-test", "q8.gguf", List.of(
			pin(server, ManifestFile.Kind.SERVER, "zip", "", "cpu"),
			pin(model, ManifestFile.Kind.MODEL, "gguf", "Q8_0", ""),
			pin(f16, ManifestFile.Kind.MODEL, "gguf", "F16", "")));
		// A per-call override must supply the files on the first use.
		var settings = new EngineSettings("https://mirror.invalid", null, cache.root(), null,
			true, 15, ADDRESS.contextTokens());
		var nvidia = new NvidiaDriver.Probe(path -> false, args -> Optional.empty(), "Linux", Map.of());
		engine = new BuiltinEngine(settings, cache, manifest, new Platform("linux", "x64"),
			nvidia, Clock.systemUTC(), this::spawn, http);
		BuiltinEngineResolver.install(() -> engine);
	}

	@AfterEach
	void cleanUp() {
		try {
			processes.stopAndAssertExited();
		}
		finally {
			BuiltinEngineResolver.install(null);
			ServerAuth.setLookup(null);
			IdentityTestSupport.reset();
			if (previousManifest != null) {
				System.setProperty(FingerprintManifest.MANIFEST_PROPERTY, previousManifest);
			}
		}
	}

	@Test
	void fromConfigResolvesTheBuiltinAddressToTheEngineAndItsKey() throws Exception {
		var provider = provider();
		EngineEndpoint endpoint = endpoint();
		assertEquals(endpoint.baseUri().resolve("/v1/models").toString(), provider.serverAddress());
		assertEquals(ServerAuth.engineKey(endpoint.key()).keyIdentity(), provider.keyIdentity());
		assertEquals(ALIAS, provider.modelId());
		assertTrue(provider.matchesEndpoint(ADDRESS.format()));
		assertEquals(DIMENSION, provider.embed(FUNCTION, EmbeddingPurpose.QUERY).dimension());
		assertEquals(1, probeCount(endpoint));
	}

	@Test
	void configureBuiltinStoresTheSymbolicAddressInPropertiesAndSpec() throws Exception {
		var config = configure(ADDRESS);
		assertEquals(ADDRESS.format(), LocalEmbeddingBsimStore.readConfig(config.directory())
			.getProperty("serverAddress"));
		Path spec = saveSpec(config);
		assertEquals(ADDRESS.format(), ProjectDefaultDatabaseSpec.load(spec).serverAddress());
		assertEquals(ALIAS, config.modelId());
		assertEquals(DIMENSION, config.dimension());
	}

	@Test
	void headlessDefaultsAndSummariesDescribeTheLivePinnedCpuEngine() throws Exception {
		var config = BuiltinEngineResolver.callWithOptions(new EngineRunOptions(local, DownloadConsent.NEVER),
			() -> EmbeddingDatabaseConfigService.configureBuiltin(tmp.resolve("default-db"), IdentityConsent.DENY));
		var address = new BuiltinAddress("F16", 32768);
		assertEquals(address.format(), config.serverAddress());
		EngineEndpoint endpoint = BuiltinEngineResolver.published(address).orElseThrow();
		IdentityReport identity = IdentityGuard.report(config);
		try (var writer = HeadlessResultWriter.open(null, false)) {
			String configured = writer.writeConfigured(config, identity);
			String status = writer.writeStatus(EmbeddingDatabaseConfigService.readMetadata(config.directory()),
				List.of(), null, identity);
			for (String summary : List.of(configured, status)) {
				var json = JsonParser.parseString(summary).getAsJsonObject();
				String message = json.getAsJsonObject("identity").getAsJsonObject("server")
					.get("message").getAsString();
				assertTrue(message.startsWith("The built-in engine runs "), message);
				assertFalse(summary.contains(endpoint.baseUri().getRawAuthority()));
				var engineInfo = json.getAsJsonObject("engine");
				assertEquals(address.format(), engineInfo.get("address").getAsString());
				assertEquals("running", engineInfo.get("state").getAsString());
				assertEquals("CPU", engineInfo.get("device").getAsString());
				assertEquals("linux-x64-cpu", engineInfo.get("build").getAsString());
				assertEquals("f16.gguf", engineInfo.get("modelFile").getAsString());
				assertFalse(engineInfo.has("key"));
				assertFalse(engineInfo.has("port"));
				assertFalse(summary.contains(endpoint.key()));
			}
		}
		exit(endpoint);
		try (var writer = HeadlessResultWriter.open(null, false)) {
			var metadata = EmbeddingDatabaseConfigService.readMetadata(config.directory());
			var stopped = JsonParser.parseString(writer.writeStatus(metadata, List.of(), null, identity))
				.getAsJsonObject().getAsJsonObject("engine");
			assertEquals("stopped", stopped.get("state").getAsString());
			assertEquals("f16.gguf", stopped.get("modelFile").getAsString());
			assertEquals(1, launches.get());
		}
	}

	@Test
	void builtinKeyNeverReachesDatabaseSpecPreferencesOrLogs() throws Exception {
		var preferences = new MemoryPreferences();
		var keyStore = new ApiKeyStore(preferences);
		var lookups = new AtomicInteger();
		ServerAuth.setLookup(origin -> {
			lookups.incrementAndGet();
			return keyStore.settingsForOrigin(origin);
		});
		var logs = new ArrayList<String>();
		Msg.setErrorLogger(new DefaultErrorLogger() {
			@Override
			public void debug(Object source, Object message) {
				logs.add(message.toString());
			}

			@Override
			public void info(Object source, Object message) {
				logs.add(message.toString());
			}

			@Override
			public void warn(Object source, Object message) {
				logs.add(message.toString());
			}

			@Override
			public void error(Object source, Object message) {
				logs.add(message.toString());
			}

			@Override
			public void error(Object source, Object message, Throwable failure) {
				var trace = new java.io.StringWriter();
				failure.printStackTrace(new java.io.PrintWriter(trace));
				logs.add(message + "\n" + trace);
			}
		});
		try {
			var config = configure(ADDRESS);
			var provider = ModelServerEmbeddingProvider.fromConfig(config);
			assertEquals(1, LocalEmbeddingBsimStore.open(config).addFunctions(List.of(FUNCTION), provider));
			String key = endpoint().key();
			try (var files = Files.walk(config.directory())) {
				for (Path file : files.filter(Files::isRegularFile).toList()) {
					assertFalse(new String(Files.readAllBytes(file), UTF_8).contains(key), file::toString);
				}
			}
			assertFalse(Files.readString(saveSpec(config)).contains(key));
			assertArrayEquals(new String[0], preferences.keys());
			assertArrayEquals(new String[0], preferences.childrenNames());
			assertEquals(0, lookups.get());
			Files.createFile(runDir(endpoint()).resolve("stub-reject-embeddings"));
			var failure = assertThrows(SearchQueryException.class,
				() -> provider.embedAll(List.of(FUNCTION), EmbeddingPurpose.QUERY));
			Msg.error(this, "Built-in search error", failure);
			Path output = tmp.resolve("results.jsonl");
			try (var writer = HeadlessResultWriter.open(output, false)) {
				writer.writeConfigured(config, IdentityGuard.report(config));
				writer.writeError("search-program", failure);
			}
			String jsonl = Files.readString(output);
			assertTrue(jsonl.contains(ADDRESS.format()));
			assertTrue(jsonl.contains("HTTP 401"));
			assertFalse(jsonl.contains(key));
			assertTrue(logs.stream().anyMatch(line -> line.contains("HTTP 401")));
			assertTrue(logs.stream().anyMatch(line -> line.contains("Built-in search error")));
			assertFalse(String.join("\n", logs).contains(key));
			assertFalse(Files.readString(runDir(endpoint()).resolve("launcher.log")).contains(key));
		}
		finally {
			Msg.setErrorLogger(new DefaultErrorLogger());
		}
	}

	@Test
	void searchStartupFailureExplainsDownloadApprovalWithoutALauncherLog() {
		var error = assertThrows(SearchQueryException.class,
			() -> ModelServerEmbeddingProvider.forSearch(config(ADDRESS)));
		String message = error.functionSearchMessage();
		assertTrue(message.contains("built-in engine could not start"), message);
		assertTrue(message.contains("Download approval needed"), message);
		assertFalse(message.contains("launcher.log"), message);
		assertTrue(message.contains("Reverse Search over stored functions still works"), message);
		assertEquals(0, launches.get());
	}

	@Test
	void declinedConsentDoesNotNameALauncherLog() throws Exception {
		var asked = new AtomicInteger();
		var options = new EngineRunOptions(null, (missing, bytes) -> {
			asked.incrementAndGet();
			return false;
		});
		var failure = BuiltinEngineResolver.callWithOptions(options, () ->
			assertThrows(IOException.class, () -> BuiltinEngineResolver.resolve(ADDRESS, false)));
		assertTrue(failure.getMessage().contains("Download approval needed"));
		assertTrue(failure.getMessage().contains("cpu.zip"));
		assertTrue(failure.getMessage().contains("q8.gguf"));
		assertTrue(failure.getMessage().contains("bytes total"));
		assertTrue(failure.getMessage().contains("--allow-download"));
		assertTrue(failure.getMessage().contains("--engine-folder"));
		assertFalse(failure.getMessage().contains("launcher.log"));
		assertEquals(1, asked.get());
		assertEquals(0, launches.get());
	}

	@Test
	void searchReconnectFailureNamesTheServerAndKeepsTheReason() throws Exception {
		var provider = provider();
		EngineEndpoint first = endpoint();
		exit(first);
		Files.delete(local.resolve("q8.gguf"));
		var error = assertThrows(SearchQueryException.class,
			() -> provider.embedAll(List.of(FUNCTION), EmbeddingPurpose.QUERY));
		String message = error.functionSearchMessage();
		assertTrue(message.contains(ALIAS), message);
		assertTrue(message.contains("using the built-in engine"), message);
		assertFalse(message.contains(first.baseUri().getAuthority()), message);
		assertTrue(message.contains("Download approval needed"), message);
		assertFalse(message.contains("launcher.log"), message);
		assertTrue(message.contains("Reverse Search over stored functions still works"), message);
	}

	@ParameterizedTest
	@ValueSource(booleans = {false, true})
	void tokenizeEofAfterReconnectStillAddsTheInput(boolean rejectsLongInput) throws Exception {
		var config = configure(ADDRESS);
		var provider = ModelServerEmbeddingProvider.fromConfig(config);
		EngineEndpoint endpoint = endpoint();
		Path runDir = runDir(endpoint);
		Files.createFile(runDir.resolve("stub-tokenize-eof"));
		if (rejectsLongInput) {
			Files.createFile(runDir.resolve("stub-reject-long"));
		}
		var reconnects = countReconnects(provider, endpoint);
		var longInput = new BsimLikeFunction(FUNCTION.executableMd5(), "fixture", "x86:LE:64",
			"gcc", "long_input", 48, "a".repeat(32770));
		assertEquals(1, LocalEmbeddingBsimStore.open(config).addFunctions(List.of(longInput), provider));
		assertEquals(1, reconnects.get());
		assertTrue(Files.readAllLines(runDir.resolve("stub-tokenizations")).size() >= 2);
		assertEquals(rejectsLongInput ? List.of("raw", "cut") : List.of("raw"),
			Files.readAllLines(runDir.resolve("stub-long-inputs")));
		assertEquals(rejectsLongInput ? 1 : 0, provider.cutInputCount());
	}

	@Test
	void batchEofOnTheReplacementDoesNotTriggerSmallerRequests() throws Exception {
		var config = configure(ADDRESS);
		var provider = ModelServerEmbeddingProvider.fromConfig(config);
		EngineEndpoint endpoint = endpoint();
		Path runDir = runDir(endpoint);
		Files.createFile(runDir.resolve("stub-batch-eof"));
		var reconnects = countReconnects(provider, endpoint);
		var second = new BsimLikeFunction(FUNCTION.executableMd5(), "fixture", "x86:LE:64",
			"gcc", "second", 48, "return 2;");
		assertThrows(IllegalStateException.class,
			() -> provider.embedAll(List.of(FUNCTION, second), EmbeddingPurpose.INGEST));
		assertEquals(1, reconnects.get());
		var attempts = Files.readAllLines(runDir.resolve("stub-batches"));
		assertTrue(attempts.size() >= 2);
		assertTrue(attempts.stream().allMatch("batch"::equals), attempts.toString());
	}

	private static AtomicInteger countReconnects(ModelServerEmbeddingProvider provider, EngineEndpoint endpoint) {
		var count = new AtomicInteger();
		provider.withReconnect(() -> {
			count.incrementAndGet();
			return new ModelServerEmbeddingProvider.Reconnect.Target(endpoint.baseUri().toString(),
				BuiltinEngineResolver.authFor(endpoint));
		});
		return count;
	}

	@Test
	void remoteConnectionResetDoesNotLowerFutureBatchSizes() throws Exception {
		provider();
		EngineEndpoint endpoint = endpoint();
		Path runDir = runDir(endpoint);
		Files.createFile(runDir.resolve("stub-batch-eof"));
		var remote = new ModelServerEmbeddingProvider(endpoint.baseUri().toString(), ALIAS,
			DIMENSION, BuiltinEngineResolver.authFor(endpoint));
		var second = new BsimLikeFunction(FUNCTION.executableMd5(), "fixture", "x86:LE:64",
			"gcc", "second", 48, "return 2;");
		var inputs = List.of(FUNCTION, second);
		assertEquals(2, remote.embedAll(inputs, EmbeddingPurpose.INGEST).size());
		Path requests = runDir.resolve("stub-batches");
		int firstRequests = Files.readAllLines(requests).size();
		assertEquals(2, remote.embedAll(inputs, EmbeddingPurpose.INGEST).size());
		assertEquals("batch", Files.readAllLines(requests).get(firstRequests));
	}

	@Test
	void reconnectsBeforeProbeAndContextRequests() throws Exception {
		var provider = provider();
		exit(endpoint());
		assertEquals(16, provider.embedProbeVectors(FingerprintManifest.shipped().probes()).length);
		assertEquals(2, launches.get());
		exit(endpoint());
		assertEquals(32768, provider.askContext().tokens().orElseThrow());
		assertEquals(3, launches.get());
	}

	@Test
	void reconnectsWhenTheServerDropsAnEmbeddingRequest() throws Exception {
		var provider = provider();
		Files.createFile(runDir(endpoint()).resolve("stub-drop-embedding"));
		assertEquals(DIMENSION, provider.embed(FUNCTION, EmbeddingPurpose.QUERY).dimension());
		assertEquals(2, launches.get());
	}

	@Test
	void unavailableLivenessChecksAreBrieflyCachedButLiveResultsAreRechecked() {
		var now = new AtomicLong();
		var probes = new AtomicInteger();
		var live = EngineEndpoint.cacheUnavailable(() -> probes.incrementAndGet() > 1, now::get);
		assertFalse(live.getAsBoolean());
		assertFalse(live.getAsBoolean());
		assertEquals(1, probes.get());
		now.addAndGet(EngineEndpoint.UNAVAILABLE_RECHECK_DELAY.toNanos());
		assertTrue(live.getAsBoolean());
		assertTrue(live.getAsBoolean());
		assertEquals(3, probes.get());
	}

	@Test
	void reconnectsBeforeTokenizingALongInput() throws Exception {
		var provider = provider();
		exit(endpoint());
		var longInput = new BsimLikeFunction(FUNCTION.executableMd5(), "fixture", "x86:LE:64",
			"gcc", "long_input", 48, "a".repeat(32770));
		assertEquals(DIMENSION, provider.embed(longInput, EmbeddingPurpose.QUERY).dimension());
		assertEquals(2, launches.get());
		assertEquals(2, Files.readAllLines(runDir(endpoint()).resolve("stub-tokenizations")).size());
		assertEquals(1, provider.cutInputCount());
	}

	@Test
	void statusReadsTheCachedBuiltinVerdictAndReportsInvalidAddresses() throws Exception {
		var config = configure(ADDRESS);
		assertEquals(Verdict.PUBLISHED, IdentityGuard.report(config).lastServerVerdict().orElseThrow());
		var invalid = new EmbeddingDatabaseConfig(config.directory(), "ebsim-builtin:bogus", ALIAS, DIMENSION);
		assertTrue(IdentityGuard.report(invalid).lastServerDecision().orElseThrow().message()
			.contains("Invalid built-in engine address"));
		assertTrue(IdentityGuard.report(invalid).lastServerVerdict().isEmpty());
		BuiltinEngineResolver.install(() -> { throw new java.io.UncheckedIOException(new IOException()); });
		assertTrue(IdentityGuard.report(config).lastServerVerdict().isEmpty());
		assertTrue(IdentityGuard.report(config).lastServerDecision().isEmpty());
		assertEquals(1, launches.get());
	}

	@Test
	void hoverReportsAStoppedEngineWithoutStartingItAndCanUseARunningOne() throws Exception {
		var config = config(ADDRESS);
		BuiltinEngineResolver.callWithOptions(new EngineRunOptions(local, DownloadConsent.ALLOW), () -> {
			var error = assertThrows(SearchQueryException.class,
				() -> ModelServerEmbeddingProvider.forHover(config, ModelServerEmbeddingProvider::fromConfig));
			assertTrue(error.getMessage().contains("built-in engine is not running"));
			assertTrue(error.getMessage().contains("Configure Database"));
			assertEquals(0, launches.get());
			return null;
		});
		provider();
		assertEquals(DIMENSION,
			ModelServerEmbeddingProvider.forHover(config, ModelServerEmbeddingProvider::fromConfig)
				.embed(FUNCTION, EmbeddingPurpose.QUERY).dimension());
		assertEquals(1, launches.get());
	}

	@Test
	void hoverUsesTheSuppliedFactoryForAnExternalServer() {
		var config = new EmbeddingDatabaseConfig(tmp.resolve("other"),
			"https://example.invalid/v1/models", ALIAS, DIMENSION);
		var expected = new ModelServerEmbeddingProvider(config.serverAddress(), ALIAS, DIMENSION, ServerAuth.none());
		assertSame(expected, ModelServerEmbeddingProvider.forHover(config, requested -> {
			assertSame(config, requested);
			return expected;
		}));
	}

	@Test
	void f16OnCpuRecordsTheSamePublishedIdentityAsQ8() throws Exception {
		var q8 = configure(ADDRESS);
		assertEquals(1, LocalEmbeddingBsimStore.open(q8).addFunctions(List.of(FUNCTION), provider()));
		var f16 = new BuiltinAddress("F16", ADDRESS.contextTokens());
		var config = BuiltinEngineResolver.callWithOptions(new EngineRunOptions(local, DownloadConsent.NEVER), () ->
			EmbeddingDatabaseConfigService.configureBuiltin(tmp.resolve("db-f16"), f16, IdentityConsent.DENY));
		var provider = ModelServerEmbeddingProvider.fromConfig(config);
		assertEquals(1, LocalEmbeddingBsimStore.open(config).addFunctions(List.of(FUNCTION), provider));
		assertEquals(DatabaseIdentity.Kind.PUBLISHED, IdentityGuard.report(config).database().kind());
		assertEquals(IdentityGuard.report(q8).database(), IdentityGuard.report(config).database());
	}

	@Test
	void databaseFromAnotherOsResolvesToTheLocalBuild() throws Exception {
		var localConfig = engine.configFor(ADDRESS.quant(), ADDRESS.contextTokens());
		var windows = new EngineConfig(localConfig.tag(),
			new EngineBuild("windows", "x64", "cpu", EngineBuild.Accelerator.CPU),
			localConfig.model(), localConfig.contextTokens(), localConfig.flagsVersion());
		var source = config(new BuiltinAddress(windows.model().quant(), windows.contextTokens()));
		assertNotEquals(windows.key(), localConfig.key());
		LocalEmbeddingBsimStore.create(source);
		Path spec = saveSpec(source);
		var moved = ProjectDefaultDatabaseSpec.load(spec).toConfig();
		BuiltinEngineResolver.callWithOptions(new EngineRunOptions(local, DownloadConsent.NEVER), () -> {
			var resolved = ModelServerEmbeddingProvider.fromConfig(moved);
			assertEquals(localConfig.key(), endpoint().configKey());
			assertTrue(resolved.matchesEndpoint(ADDRESS.format()));
			return null;
		});
		assertEquals(ADDRESS.format(), LocalEmbeddingBsimStore.readConfig(source.directory()).getProperty("serverAddress"));
	}

	@Test
	void restartsEngineOnceWhenItVanishedBetweenRequests() throws Exception {
		var provider = provider();
		EngineEndpoint first = endpoint();
		assertEquals(DIMENSION, provider.embed(FUNCTION, EmbeddingPurpose.QUERY).dimension());
		exit(first);
		assertEquals(DIMENSION, provider.embed(FUNCTION, EmbeddingPurpose.QUERY).dimension());
		var replacement = endpoint();
		assertFalse(first.key().equals(replacement.key()));
		assertEquals(ServerAuth.engineKey(replacement.key()).keyIdentity(), provider.keyIdentity());
		assertEquals(2, launches.get());
		assertEquals(2, probeCount(replacement));
	}

	@Test
	void staleProviderNeverSendsTheEngineKeyToAReusedPort() throws Exception {
		var provider = provider();
		EngineEndpoint first = endpoint();
		exit(first);
		var requests = new AtomicInteger();
		HttpServer other = HttpServer.create(new InetSocketAddress("127.0.0.1", first.baseUri().getPort()), 0);
		other.createContext("/", exchange -> {
			try (exchange) {
				requests.incrementAndGet();
				exchange.sendResponseHeaders(401, -1);
			}
		});
		other.start();
		try {
			assertEquals(DIMENSION, provider.embed(FUNCTION, EmbeddingPurpose.QUERY).dimension());
			assertEquals(0, requests.get());
		}
		finally {
			other.stop(0);
		}
	}

	@Test
	void secondConnectionFailureIsReported() throws Exception {
		var provider = provider();
		EngineEndpoint first = endpoint();
		exit(first);
		var reconnects = new AtomicInteger();
		provider.withReconnect(() -> {
			reconnects.incrementAndGet();
			return new ModelServerEmbeddingProvider.Reconnect.Target(first.baseUri().toString(),
				BuiltinEngineResolver.authFor(first));
		});
		var failure = assertThrows(IllegalStateException.class,
			() -> provider.embed(FUNCTION, EmbeddingPurpose.QUERY));
		assertInstanceOf(ConnectException.class, failure.getCause());
		assertEquals(1, reconnects.get());
		assertEquals(1, launches.get());
	}

	@Test
	void httpErrorsNeverTriggerReconnect() throws Exception {
		var provider = provider();
		EngineEndpoint endpoint = endpoint();
		Files.createFile(runDir(endpoint).resolve("stub-reject-embeddings"));
		var reconnects = new AtomicInteger();
		provider.withReconnect(() -> {
			reconnects.incrementAndGet();
			throw new IOException("Unexpected reconnect");
		});
		var failure = assertThrows(IllegalStateException.class,
			() -> provider.embed(FUNCTION, EmbeddingPurpose.QUERY));
		assertTrue(failure.getCause().getMessage().contains("HTTP 401"));
		assertFalse(failure.getCause().getMessage().contains(endpoint.key()));
		assertEquals(0, reconnects.get());
	}

	@Test
	void fromConfigReturnsAModelServerProviderSoTheIdentityGuardRuns() throws Exception {
		var address = new BuiltinAddress("Q8_0", 8192);
		var config = configure(address);
		var provider = ModelServerEmbeddingProvider.fromConfig(config);
		assertEquals(1, LocalEmbeddingBsimStore.open(config).addFunctions(List.of(FUNCTION), provider));
		assertEquals(InputRule.DEFAULT.withMaxTokens(address.maxTokens()).label(),
			LocalEmbeddingBsimStore.readConfig(config.directory()).getProperty("identity.inputRule"));
	}

	@Test
	void resolutionNeverDownloadsWithoutConsent() throws Exception {
		assertTrue(assertThrows(IOException.class, () -> BuiltinEngineResolver.resolve(ADDRESS, false))
			.getMessage().contains("Download approval needed"));
		assertEquals(DIMENSION, provider().embed(FUNCTION, EmbeddingPurpose.QUERY).dimension());
		assertTrue(assertThrows(IOException.class,
			() -> BuiltinEngineResolver.resolve(new BuiltinAddress("Q8_0", 8192), false))
			.getMessage().contains("Download approval needed"));
		assertEquals(1, launches.get());
	}

	@Test
	void firstFingerprintTimeoutRetriesWithMoreTime() throws Exception {
		withProbeLimits("1", () -> {
			EngineEndpoint endpoint = startBeforeFingerprint(2);
			assertEquals(ADDRESS.format(), configure(ADDRESS).serverAddress());
			assertEquals(2, probeCount(endpoint));
		});
	}

	@Test
	void repeatedFingerprintTimeoutTellsTheUserToTryAgain() throws Exception {
		withProbeLimits("4", () -> {
			EngineEndpoint endpoint = startBeforeFingerprint(10);
			String message = BuiltinEngineResolver.callWithOptions(new EngineRunOptions(local, DownloadConsent.NEVER),
				() -> assertThrows(SearchQueryException.class,
					() -> ModelServerEmbeddingProvider.forSearch(config(ADDRESS))).getMessage());
			assertTrue(message.contains("The built-in engine was too slow to answer"), message);
			assertTrue(message.contains("Try again."), message);
			assertFalse(message.contains("did not pass"), message);
			assertFalse(message.contains("could not start"), message);
			assertEquals(2, probeCount(endpoint));
			assertFalse(Files.exists(config(ADDRESS).directory()));

			FingerprintChecker.forget(ModelServerEmbeddingProvider.forBuiltin(ADDRESS, endpoint, DIMENSION));
			System.setProperty(PROBE_ATTEMPTS, "1");
			assertThrows(IOException.class, () -> configure(ADDRESS));
			assertEquals(3, probeCount(endpoint));

			Files.delete(runDir(endpoint).resolve("stub-fingerprint-delay"));
			assertEquals(ADDRESS.format(), configure(ADDRESS).serverAddress());
			assertEquals(4, probeCount(endpoint));
		});
	}

	private EngineEndpoint startBeforeFingerprint(int delaySeconds) throws IOException {
		EngineEndpoint endpoint = engine.ensureRunning(
			engine.configFor(ADDRESS.quant(), ADDRESS.contextTokens()), local, DownloadConsent.NEVER,
			(file, done, total) -> {}, () -> false);
		Files.writeString(runDir(endpoint).resolve("stub-fingerprint-delay"),
			Integer.toString(delaySeconds));
		return endpoint;
	}

	private void withProbeLimits(String attempts, Executable test) {
		String oldTimeout = System.setProperty(PROBE_TIMEOUT, "1");
		String oldAttempts = System.setProperty(PROBE_ATTEMPTS, attempts);
		try {
			assertDoesNotThrow(test);
		}
		finally {
			restoreProperty(PROBE_TIMEOUT, oldTimeout);
			restoreProperty(PROBE_ATTEMPTS, oldAttempts);
		}
	}

	private static void restoreProperty(String key, String oldValue) {
		if (oldValue == null) {
			System.clearProperty(key);
		}
		else {
			System.setProperty(key, oldValue);
		}
	}

	@Test
	void refusesToConfigureAnEndpointThatFailsTheFingerprint() throws Exception {
		Path manifest = Path.of(System.getProperty(FingerprintManifest.MANIFEST_PROPERTY));
		Files.writeString(manifest, Files.readString(manifest).replace("[1,0,0,0]", "[0,1,0,0]"));
		String message = assertThrows(IOException.class, () -> configure(ADDRESS)).getMessage();
		assertTrue(message.contains("did not pass the model fingerprint check"));
		assertTrue(message.contains("runs a different model"), message);
		assertEquals(1, probeCount(endpoint()));
		assertTrue(message.contains(runDir(endpoint()).resolve("launcher.log").toString()));
		assertFalse(Files.exists(config(ADDRESS).directory()));
	}

	@Test
	void statusDialogTextNamesTheBuiltInEngine() throws Exception {
		var config = configure(ADDRESS);
		var summary = EmbeddingDatabaseStatusDialog.class.getDeclaredMethod("summaryText",
			EmbeddingDatabaseConfig.class, ProjectDefaultDatabaseSpec.class, List.class,
			String.class, String.class, IdentityReport.class);
		summary.setAccessible(true);
		String text = (String) summary.invoke(null, config, null, List.of(), "", "",
			IdentityGuard.report(config));
		assertTrue(text.contains("Server: Built-in engine (Q8_0, 32768-token context)"));
		assertTrue(text.contains("The built-in engine runs "), text);
		assertFalse(text.contains(endpoint().baseUri().getRawAuthority()));
		assertFalse(text.contains(ADDRESS.format()));
	}

	@Test
	void builtinFingerprintHttpErrorOmitsTheLoopbackAddress() throws Exception {
		FingerprintChecker.forget(provider());
		var endpoint = endpoint();
		Files.createFile(runDir(endpoint).resolve("stub-reject-embeddings"));
		IOException failure = assertThrows(IOException.class, () -> configure(ADDRESS));
		try (var writer = HeadlessResultWriter.open(null, false)) {
			String error = writer.writeError("configure-db", failure);
			assertTrue(error.contains("The server's model could not be checked"), error);
			assertTrue(error.contains("HTTP 401"), error);
			assertFalse(error.contains(endpoint.baseUri().getRawAuthority()), error);
		}
	}

	private ModelServerEmbeddingProvider provider() throws Exception {
		return BuiltinEngineResolver.callWithOptions(new EngineRunOptions(local, DownloadConsent.NEVER),
			() -> ModelServerEmbeddingProvider.fromConfig(config(ADDRESS)));
	}

	private EmbeddingDatabaseConfig configure(BuiltinAddress address) throws Exception {
		return BuiltinEngineResolver.callWithOptions(new EngineRunOptions(local, DownloadConsent.NEVER),
			() -> EmbeddingDatabaseConfigService.configureBuiltin(config(address).directory(), address,
				IdentityConsent.DENY));
	}

	private EmbeddingDatabaseConfig config(BuiltinAddress address) {
		return new EmbeddingDatabaseConfig(tmp.resolve("db"), address.format(), ALIAS, DIMENSION);
	}

	private Path saveSpec(EmbeddingDatabaseConfig config) throws IOException {
		Path spec = tmp.resolve("project.embedding-bsim.properties");
		ProjectDefaultDatabaseSpec.fromConfig(spec, config).save();
		return spec;
	}

	private EngineEndpoint endpoint() throws IOException {
		return engine.running(engine.configFor(ADDRESS.quant(), ADDRESS.contextTokens())).orElseThrow();
	}

	private Path runDir(EngineEndpoint endpoint) {
		return cache.runDir(endpoint.configKey());
	}

	private int probeCount(EngineEndpoint endpoint) throws IOException {
		return Files.readAllLines(runDir(endpoint).resolve("stub-fingerprint")).size();
	}

	private void exit(EngineEndpoint endpoint) throws Exception {
		HttpRequest request = HttpRequest.newBuilder(endpoint.baseUri().resolve("/test/exit"))
			.timeout(Duration.ofSeconds(3)).header("Authorization", "Bearer " + endpoint.key())
			.POST(HttpRequest.BodyPublishers.noBody()).build();
		assertEquals(200, http.send(request, HttpResponse.BodyHandlers.discarding()).statusCode());
		assertTrue(launcher.waitFor(10, TimeUnit.SECONDS));
	}

	private Process spawn(Path dir) throws IOException {
		Files.deleteIfExists(dir.resolve("stub-drop-embedding"));
		Path file = dir.resolve(LaunchSpec.FILE_NAME);
		LaunchSpec pinned = LaunchSpec.read(file);
		String java = Path.of(System.getProperty("java.home"), "bin",
			Platform.current().os().equals("windows") ? "java.exe" : "java").toString();
		String classes = Path.of(URI.create(StubLlamaServer.class.getProtectionDomain().getCodeSource()
			.getLocation().toString())).toString();
		var command = List.of(java, processes.stopOption(tmp), "-Dstub.device=CPU", "-Dstub.allowExit=true",
			"-Dstub.probeCount=16", "-Dstub.longTokens=true", "-cp", classes, StubLlamaServer.class.getName());
		new LaunchSpec(command, pinned.modelPath(), pinned.contextTokens(), pinned.batch(), pinned.ubatch(),
			pinned.flashAttn(), pinned.cpuOnly(), pinned.alias(), pinned.idleSeconds(), dir,
			pinned.modelSha256(), pinned.build(), pinned.partFolders()).write(file);
		launches.incrementAndGet();
		launcher = processes.track(EngineProcess.spawnLauncher(dir), dir);
		return launcher;
	}

	private static ManifestFile pin(Path path, ManifestFile.Kind kind, String format, String quant,
			String variant) throws Exception {
		String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path)));
		return new ManifestFile(path.getFileName().toString(), kind, format, quant, Files.size(path),
			sha, "linux", "x64", variant, List.of());
	}
}
