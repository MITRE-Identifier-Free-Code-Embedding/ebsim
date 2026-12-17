package ghidra.features.bsim.embedding.engine;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CancellationException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import java.util.function.BooleanSupplier;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpServer;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import ghidra.features.bsim.embedding.identity.FingerprintManifest;
import ghidra.features.bsim.embedding.identity.SyntheticManifest;

class EngineCliIT {
	private static final String KEY = "fixture-foreground-secret";
	private static final String CHILD_CREDENTIAL = "fixture-child-credential";
	private static final String CHILD_PATH = "/fixture/private/cuda-runtime";
	private static final String KEY_FILE_PREFIX = "API key file: ";
	private static final String CUDA_SUMMARY = "CUDA model offload verified.";
	private static final String CUDA_DEVICE = "llama_prepare_model_devices: using device CUDA0 " +
		"(Stub GPU) (unknown id) - 100 MiB free\n";
	private static final String GPU_OFFLOAD = "load_tensors: offloaded 29/29 layers to GPU\n";
	// Captured from the b12651 Q8_0 fingerprint run.
	private static final String CAPTURED_LISTENER =
		"0.00.755.247 I srv  server_on_li: listening on http://127.0.0.1:8022";
	// Captured from the pinned b12651 CUDA startup at log verbosity 4.
	private static final String CAPTURED_LV4_STARTUP = """
		0.00.082.249 I ggml_cuda_init: found 1 CUDA devices (Total VRAM: 95319 MiB):
		0.00.492.765 I llama_prepare_model_devices: using device CUDA0 (NVIDIA H100 NVL) (0000:06:11.0) - 6296 MiB free
		0.00.621.690 I load_tensors: offloaded 29/29 layers to GPU
		0.00.878.864 I srv  server_on_li: listening on http://127.0.0.1:18092
		""";
	private static final Platform LINUX_X64 = new Platform("linux", "x64");
	private static final NvidiaDriver.Probe NVIDIA =
		new NvidiaDriver.Probe(path -> true, command -> Optional.empty(), "linux", Map.of());
	private static final Platform PLATFORM = Platform.current();
	// Runner workspaces may have shared ancestors. Keep cache-root and installation checks real.
	private static final EngineFiles.CacheAncestry TRUST_FIXTURE_ANCESTRY = (cache, uid) -> {};
	private final StubProcessCleanup cleanup = new StubProcessCleanup();
	@TempDir Path scratch;

	@Test
	void standaloneManifestUsesShippedValidation() throws Exception {
		String property = FingerprintManifest.MANIFEST_PROPERTY;
		String previous = System.getProperty(property);
		try {
			System.clearProperty(property);
			Path module = root().resolve("module with spaces");
			Path manifest = module.resolve("data/fingerprint/manifest.json");
			assertThrows(IOException.class, () -> EngineCli.loadManifest(module));
			Files.createDirectories(manifest.getParent());
			Files.writeString(manifest, SyntheticManifest.json(3, 16, 8, 0.995));
			assertEquals(EngineDefaults.MODEL_ALIAS, EngineCli.loadManifest(module).modelId());
			Files.writeString(manifest, SyntheticManifest.json(3, 15, 8, 0.995));
			assertThrows(IOException.class, () -> EngineCli.loadManifest(module));
			Files.write(manifest, new byte[] { (byte) 0xc3, 0x28 });
			assertThrows(IOException.class, () -> EngineCli.loadManifest(module));

			Path override = Files.writeString(root().resolve("manifest override.json"),
				SyntheticManifest.json(3, 16, 8, 0.995));
			System.setProperty(property, override.toString());
			assertEquals(EngineDefaults.MODEL_ALIAS, EngineCli.loadManifest(module).modelId());
		}
		finally {
			if (previous == null) {
				System.clearProperty(property);
			}
			else {
				System.setProperty(property, previous);
			}
		}
	}

	@AfterEach
	void stopProcesses() {
		cleanup.stopAndAssertExited();
	}

	@Test
	void standaloneManifestErrorGivesASafeReason() throws Exception {
		Path dir = root();
		String filename = KEY + (PLATFORM.os().equals("windows") ? "" : "\n") + "missing.json";
		var missingManifest = List.of("-D" + FingerprintManifest.MANIFEST_PROPERTY + "=" + dir.resolve(filename));
		assertStartupError(missingManifest, List.of(), "Could not read", true, false);
	}

	@Test
	void standaloneSettingsErrorGivesTheReason() throws Exception {
		assertStartupError(List.of("-Debsim.engine.settingsFile=relative.properties"), customInputs(),
			"ebsim.engine.settingsFile must be an absolute file path", false, false);
	}

	@Test
	void standaloneRuntimeFailureUsesASafeOneLineMessageUnlessDebugIsEnabled() throws Exception {
		Files.writeString(root().resolve("settings.properties"), "contextTokens=\\uXX" + KEY);
		List<String> custom = customInputs();
		assertStartupError(List.of(), custom, "IllegalArgumentException", false, false);
		assertStartupError(List.of("-Debsim.serve.debug=true"), custom, "IllegalArgumentException", false, true);
	}

	private List<String> customInputs() throws Exception {
		return List.of("--llama-server", executable().toString(), "--model", model().toString());
	}

	private void assertStartupError(List<String> properties, List<String> options, String reason,
			boolean redacted, boolean debug) throws Exception {
		Path dir = root();
		var command = javaCommand(dir, EngineCli.class);
		command.addAll(command.size() - 1, properties);
		command.addAll(List.of("serve", "--print-only", "--api-key", "env:TEST_KEY"));
		command.addAll(options);
		Path output = dir.resolve("startup-error.txt");
		var builder = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(output.toFile());
		builder.environment().put("TEST_KEY", KEY);
		// The JVM announces these on stderr, which would add a line to the one-line message.
		builder.environment().keySet().removeAll(List.of("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"));
		var process = cleanup.track(builder.start(), dir);
		assertTrue(process.waitFor(10, TimeUnit.SECONDS));
		assertEquals(1, process.exitValue());
		String diagnostic = Files.readString(output);
		assertPrivate(KEY, diagnostic);
		assertTrue(diagnostic.contains(reason), diagnostic);
		assertEquals(redacted, diagnostic.contains("[redacted]"), diagnostic);
		assertEquals(debug, diagnostic.lines().count() > 1, diagnostic);
	}

	@Test
	void printOnlyLeavesOccupiedFixedPortAloneAndWarnsForWideBind() throws Exception {
		var requests = new AtomicInteger();
		var occupied = impostor(requests);
		var runner = new ForegroundServer(builder -> fail("Print-only started a process"), Duration.ofSeconds(2));
		try (var invocation = start(runner, "--port", Integer.toString(occupied.getAddress().getPort()),
				"--host", "0.0.0.0", "--cpu", "--print-only")) {
			assertEquals(0, invocation.exit(), invocation.stderr());
			assertTrue(invocation.stdout().contains("'--port' '" + occupied.getAddress().getPort() + "'"));
			assertTrue(invocation.stderr().contains("outside loopback without an API key"));
			assertEquals(0, requests.get());
		}
		finally {
			occupied.stop(0);
		}
		try (var invocation = start(new ForegroundServer(), "--port", "auto", "--cpu", "--print-only")) {
			assertEquals(0, invocation.exit(), invocation.stderr());
			assertTrue(invocation.stdout().contains("'--port' '8080'"));
		}
	}

	@Test
	void explicitCacheIsRefusedDuringEngineIsolation() throws Exception {
		assumeTrue(EngineSettings.isIsolated());
		try (var invocation = start(new ForegroundServer(), "--cache", root().resolve("other-cache").toString(),
				"--cpu", "--print-only")) {
			assertEquals(2, invocation.exit());
			assertTrue(invocation.stderr().contains("--cache cannot be used with engine isolation"));
			assertTrue(invocation.stdout().isEmpty());
		}
	}

	@Test
	void readyRequiresBothEndpointsAndReportsActualAutoPort() throws Exception {
		Files.createFile(root().resolve("stub-hold-embedding"));
		try (var invocation = start("--api-key", "env:TEST_KEY")) {
			await(() -> Files.exists(scratch.resolve("stub-embedding-entered")));
			assertTrue(invocation.stdout().isEmpty());
			assertTrue(Files.exists(scratch.resolve("stub-health-" + ports().getFirst())));
			Files.delete(scratch.resolve("stub-hold-embedding"));
			JsonObject ready = invocation.ready();
			assertEquals("http://127.0.0.1:" + ports().getFirst(), ready.get("url").getAsString());
			assertEquals(EngineDefaults.MODEL_ALIAS, ready.get("model").getAsString());
			assertEquals(32768, ready.get("context").getAsInt());
			assertEquals("set", ready.get("key").getAsString());
			assertEquals(2, invocation.stdout().lines().count());
			HttpRequest exit = HttpRequest.newBuilder(URI.create(ready.get("url").getAsString() + "/test/exit"))
				.timeout(Duration.ofSeconds(2)).header("Authorization", "Bearer " + KEY)
				.POST(HttpRequest.BodyPublishers.noBody()).build();
			try (var client = HttpClient.newHttpClient()) {
				assertEquals(200, client.send(exit, HttpResponse.BodyHandlers.discarding()).statusCode());
			}
			assertEquals(6, invocation.exit());
			assertSafe(invocation, KEY);
		}
	}

	@Test
	void stubRecordsUnauthorizedEmbeddingArrival() throws Exception {
		try (var invocation = start("--api-key", "env:TEST_KEY")) {
			var ready = invocation.ready();
			Files.createFile(root().resolve("stub-hold-embedding"));
			var request = HttpRequest.newBuilder(URI.create(ready.get("url").getAsString() + "/v1/embeddings"))
				.timeout(Duration.ofSeconds(2)).POST(HttpRequest.BodyPublishers.noBody()).build();
			try (var client = HttpClient.newHttpClient()) {
				assertEquals(401, client.send(request, HttpResponse.BodyHandlers.discarding()).statusCode());
			}
			assertEquals(2, Files.readAllLines(root().resolve("stub-embedding-" + ports().getFirst())).size());
			assertFalse(Files.exists(root().resolve("stub-embedding-entered")));
		}
	}

	@Test
	void wideUnkeyedBindWarnsAndAdvertisesLoopback() throws Exception {
		try (var invocation = start("--host", "0.0.0.0", "--cpu")) {
			var ready = invocation.ready();
			assertEquals("unset", ready.get("key").getAsString());
			assertEquals("http://127.0.0.1:" + ports().getFirst(), ready.get("url").getAsString());
			assertEquals("F16", ready.get("quant").getAsString());
			assertTrue(invocation.stderr().contains("without an API key"));
			assertTrue(Files.readAllLines(scratch.resolve("stub-argv.txt")).contains("-ngl"));
		}
	}

	@Test
	void ipv6ReadinessAcceptsChunkedHealth() throws Exception {
		var runner = stubRunner(Duration.ofSeconds(5));
		try {
			bind(runner, "::1", 0);
		}
		catch (IOException e) {
			assumeTrue(false, "IPv6 loopback is unavailable");
		}
		Files.createFile(root().resolve("stub-chunked-health"));
		try (var invocation = start(runner, "--host", "::1", "--port", "auto", "--api-key", "env:TEST_KEY")) {
			var ready = invocation.ready();
			var uri = URI.create(ready.get("url").getAsString());
			assertEquals(bind(runner, "::1", 0).url().getHost(), uri.getHost());
			assertEquals(Integer.parseInt(ports().getFirst()), uri.getPort());
		}
	}

	@Test
	void occupiedFixedPortAndPostCheckBindRacePublishNothing() throws Exception {
		var requests = new AtomicInteger();
		HttpServer impostor = impostor(requests);
		try {
			int port = impostor.getAddress().getPort();
			var occupied = new ForegroundServer();
			try (var invocation = start(occupied, "--port", Integer.toString(port))) {
				assertEquals(1, invocation.exit());
				assertFalse(Files.exists(scratch.resolve("stub-argv.txt")));
			}
			HttpServer[] winner = new HttpServer[1];
			try {
				// Use a separately preflighted port to avoid rebind timing on the first fixture.
				var racing = new ForegroundServer(builder -> {
					int racedPort = portArgument(builder.command());
					winner[0] = impostor(requests, racedPort);
					return startStub(builder, root(), cleanup.stopOption(root()));
				}, Duration.ofSeconds(5));
				int checkPort = bind(new ForegroundServer(), "127.0.0.1", 0).port();
				try (var invocation = start(racing, "--port", Integer.toString(checkPort),
						"--api-key", "env:TEST_KEY")) {
					assertEquals(1, invocation.exit());
					assertTrue(invocation.stdout().isEmpty());
					assertEquals(0, requests.get());
					assertTrue(invocation.stderr().contains("could not bind its port"));
					assertSafe(invocation, KEY);
				}
			}
			finally {
				if (winner[0] != null) {
					winner[0].stop(0);
				}
			}
		}
		finally {
			impostor.stop(0);
		}
	}

	@Test
	void wrongListeningPortRefusesReadinessEvenIfRequestedPortAnswers() throws Exception {
		Files.createFile(root().resolve("stub-announce-wrong-port"));
		try (var invocation = start(stubRunner(Duration.ofSeconds(3)), "--port", "auto",
				"--api-key", "env:TEST_KEY")) {
			await(() -> invocation.result.isDone() || !invocation.stdout().isEmpty());
			assertTrue(invocation.stdout().isEmpty(), "A mismatched announcement reached readiness");
			assertEquals(1, invocation.exit());
			assertTrue(invocation.stderr().contains("did not become ready"));
			assertFalse(Files.exists(root().resolve("stub-health-" + ports().getFirst())));
		}
	}

	@Test
	void listenerFailureDiagnosticDuringHealthDoesNotBlockReadiness() throws Exception {
		Files.createFile(root().resolve("stub-bind-failure-during-health"));
		try (var invocation = start(stubRunner(Duration.ofSeconds(5)), "--port", "auto",
				"--api-key", "env:TEST_KEY")) {
			await(() -> invocation.result.isDone() || !invocation.stdout().isEmpty());
			assertTrue(Files.exists(root().resolve("stub-health-" + ports().getFirst())),
				"No health request reached the stub");
			invocation.ready();
		}
	}

	@ParameterizedTest
	@ValueSource(strings = {"before-listening", "during-health"})
	void modelFilenameContainingBindFailureWordsDoesNotBlockReadiness(String phase) throws Exception {
		Files.createFile(root().resolve("stub-log-model-" + phase));
		Path model = Files.createFile(root().resolve("address already in use.gguf"));
		try (var invocation = new Invocation(stubRunner(Duration.ofSeconds(5)), root(), executable(),
				model, "--port", "auto", "--api-key", "env:TEST_KEY")) {
			invocation.ready();
		}
	}

	@ParameterizedTest
	@ValueSource(booleans = { false, true })
	void autoRetriesBindRaceOnADifferentPort(boolean requireCuda) throws Exception {
		assertAutoRetriesBindRace(requireCuda, null);
	}

	@ParameterizedTest
	@ValueSource(strings = { " ", "  " })
	void requiredCudaPublishesAfterBindRetry(String listenerSpacing) throws Exception {
		assertAutoRetriesBindRace(true, listenerSpacing);
	}

	private void assertAutoRetriesBindRace(boolean requireCuda, String retryListenerSpacing) throws Exception {
		Path dir = root();
		boolean expectReady = !requireCuda || retryListenerSpacing != null;
		if (!expectReady) {
			Files.createFile(dir.resolve("stub-malformed-embedding"));
		}
		var requests = new AtomicInteger();
		HttpServer[] winner = new HttpServer[1];
		var racing = new ForegroundServer(builder -> {
			if (builder.command().contains("--list-devices")) {
				builder.command().add("-Dstub.device=CUDA0: Stub GPU");
			}
			else if (winner[0] == null) {
				winner[0] = impostor(requests, portArgument(builder.command()));
				builder.command().add("-Dstub.beforeBindLog=" + CUDA_DEVICE + GPU_OFFLOAD);
			}
			else if (retryListenerSpacing != null) {
				builder.command().add("-Dstub.startupDeviceLog=" + CUDA_DEVICE + GPU_OFFLOAD);
				builder.command().add("-Dstub.pinnedListenerSpacing=" + retryListenerSpacing);
			}
			if (requireCuda) {
				builder.command().add("-Dstub.pinnedListener=true");
			}
			return startStub(builder, dir, cleanup.stopOption(dir));
		}, Duration.ofSeconds(15));
		try (var invocation = requireCuda ? startRequiredCuda(dir, pinnedCudaManifest(dir), LINUX_X64, NVIDIA, racing) :
				start(racing, "--port", "auto", "--api-key", "env:TEST_KEY")) {
			if (!expectReady) {
				assertRequiredCudaFailure(invocation);
				assertTrue(invocation.stderr().contains("CUDA model offload"), invocation.stderr());
				assertNoStartupRequests(dir, ports().getLast());
			}
			else {
				var ready = invocation.ready();
				String port = ports().getLast();
				assertEquals("http://127.0.0.1:" + port, ready.get("url").getAsString());
				assertTrue(Files.exists(dir.resolve("stub-health-" + port)));
				assertTrue(Files.exists(dir.resolve("stub-embedding-" + port)));
				assertEquals(requireCuda ? 1 : 0, invocation.stdout().lines().filter(CUDA_SUMMARY::equals).count());
				assertSafe(invocation, KEY);
				racing.close();
				invocation.exit();
				assertEquals(1, invocation.stdout().lines().filter(line -> line.startsWith("EBSIM_READY ")).count());
			}
			assertEquals(2, ports().stream().distinct().count());
			assertEquals(0, requests.get());
		}
		finally {
			if (winner[0] != null) {
				winner[0].stop(0);
			}
		}
	}

	@Test
	void replacementAfterHealthCannotReceiveTheKeyOrPublishReadiness() throws Exception {
		Files.createFile(root().resolve("stub-replace-listener"));
		var requests = new AtomicInteger();
		try (var invocation = start(stubRunner(Duration.ofSeconds(4)), "--port", "auto",
				"--api-key", "env:TEST_KEY")) {
			await(() -> Files.exists(scratch.resolve("stub-listener-released")));
			var replacement = HttpServer.create(new InetSocketAddress("127.0.0.1",
				Integer.parseInt(ports().getFirst())), 0);
			replacement.createContext("/", exchange -> {
				try (exchange) {
					if (exchange.getRequestHeaders().containsKey("Authorization")) {
						requests.incrementAndGet();
					}
					exchange.getRequestBody().readAllBytes();
					String result = exchange.getRequestURI().getPath().equals("/health") ? "{}" :
						"{\"data\":[{\"embedding\":[1]}]}";
					byte[] body = result.getBytes(StandardCharsets.UTF_8);
					exchange.sendResponseHeaders(200, body.length);
					exchange.getResponseBody().write(body);
				}
			});
			replacement.start();
			try {
				Files.createFile(root().resolve("stub-release-health"));
				await(() -> requests.get() > 0 || invocation.result.isDone());
				assertEquals(0, requests.get(), "Replacement listener received an authenticated request");
				assertEquals(1, invocation.exit());
				assertTrue(invocation.stdout().isEmpty());
			}
			finally {
				replacement.stop(0);
			}
		}
	}

	@Test
	void embeddingErrorsAndNonNumericSuccessKeepReadinessPrivate() throws Exception {
		for (String mode : List.of("stub-reject-embeddings", "stub-malformed-embedding")) {
			Path flag = Files.createFile(root().resolve(mode));
			try (var invocation = start(stubRunner(Duration.ofSeconds(3)), "--port", "auto",
					"--api-key", "env:TEST_KEY")) {
				assertEquals(1, invocation.exit());
				assertTrue(invocation.stdout().isEmpty());
				assertSafe(invocation, KEY);
			}
			Files.delete(flag);
		}
	}

	@Test
	void closeDuringEmbeddingRemovesGeneratedKeyAndStopsTheChild() throws Exception {
		Files.createFile(root().resolve("stub-hold-embedding"));
		var runner = stubRunner(Duration.ofSeconds(6));
		try (var invocation = start(runner, "--port", "auto", "--api-key", "generate")) {
			await(() -> Files.exists(scratch.resolve("stub-embedding-entered")));
			Path keyFile = generatedKey(invocation.stderr());
			String key = Files.readString(keyFile).strip();
			runner.close();
			assertEquals(1, invocation.exit());
			assertFalse(Files.exists(keyFile));
			assertTrue(invocation.stdout().isEmpty());
			assertSafe(invocation, key);
		}
	}

	@Test
	void shutdownHookStopsChildAndRemovesOwnerOnlyGeneratedKey() throws Exception {
		assumeFalse(PLATFORM.os().equals("windows"), "This test sends a POSIX JVM signal");
		Path dir = root();
		Files.createFile(dir.resolve("stub-hold-embedding"));
		String stop = cleanup.stopOption(dir);
		Path out = dir.resolve("stdout");
		Path err = dir.resolve("stderr");
		var command = javaCommand(dir, Fork.class);
		command.addAll(List.of(dir.toString(), stop, executable().toString(), model().toString(),
			cleanup.stopOption(dir)));
		var process = cleanup.track(new ProcessBuilder(command).redirectOutput(out.toFile())
			.redirectError(err.toFile()).start(), dir);
		try {
			await(() -> !process.isAlive() || Files.exists(dir.resolve("stub-embedding-entered")));
			assertTrue(process.isAlive(), "Forked CLI exited before entering the embedding probe");
			Path secret = generatedKey(Files.readString(err));
			assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(secret));
			String key = Files.readString(secret).strip();
			Process signal = new ProcessBuilder("kill", "-INT", Long.toString(process.pid())).start();
			assertTrue(signal.waitFor(5, TimeUnit.SECONDS), "Could not send the interrupt signal");
			if (signal.exitValue() != 0 || !process.waitFor(3, TimeUnit.SECONDS)) {
				process.destroy();
			}
			assertTrue(process.waitFor(8, TimeUnit.SECONDS), "Foreground JVM remained alive");
			assertFalse(Files.exists(secret));
			assertHelperStopped(dir);
			assertTrue(Files.readString(out).isEmpty());
			assertPrivate(key, Files.readString(err), Files.readString(dir.resolve("stub-argv.txt")));
			try (var channel = FileChannel.open(StubLlamaServer.lifetimeFile(
					Path.of(stop.substring("-Dstub.stopFile=".length()))), java.nio.file.StandardOpenOption.WRITE);
					var lock = channel.tryLock()) {
				assertNotNull(lock, "Stub remained alive after foreground JVM shutdown");
			}
		}
		finally {
			if (process.isAlive()) {
				process.destroy();
			}
		}
	}

	@Test
	void stopSnapshotsOnlyOnceAndStopsTheLiveGrandchild() throws Exception {
		Path dir = root();
		String stop = cleanup.stopOption(dir);
		String helperStop = cleanup.stopOption(dir);
		var snapshots = new AtomicInteger();
		var runner = new ForegroundServer(builder -> {
			var child = startStubWithHelper(builder, dir, stop, helperStop);
			return new FixtureProcess(child, dir.resolve("stub-helper.pid")) {
				@Override
				public Stream<ProcessHandle> descendants() {
					snapshots.incrementAndGet();
					return super.descendants();
				}
			};
		}, Duration.ofSeconds(12));
		try (var invocation = start(runner, "--port", "auto")) {
			invocation.ready();
			boolean grandchildAlive = ProcessHandle.of(Long.parseLong(Files.readString(dir.resolve("stub-helper.pid"))))
				.map(ProcessHandle::isAlive).orElse(false);
			int beforeStop = snapshots.get();
			runner.close();
			invocation.exit();
			assertTrue(grandchildAlive, "Grandchild did not reach shutdown");
			assertHelperStopped(dir);
			assertEquals(0, beforeStop, "Serving inspected descendants before shutdown");
			assertEquals(1, snapshots.get(), "Shutdown must take one descendant snapshot");
		}
	}

	@Test
	void interruptedOrCancelledServingReportsSuppressedCleanupFailure() throws Exception {
		assertAll(
			() -> assertSuppressedCleanupFailure("interrupt", new InterruptedException()),
			() -> assertSuppressedCleanupFailure("cancel", new CancellationException()));
	}

	private void assertSuppressedCleanupFailure(String name, Exception primary) throws Exception {
		Path dir = Files.createDirectory(root().resolve(name));
		String stop = cleanup.stopOption(dir);
		var blockCleanup = new AtomicBoolean(true);
		var cleanupFailure = new ForegroundServer.StopFailure();
		var runner = new ForegroundServer(builder -> new FixtureProcess(startStub(builder, dir, stop), null) {
			@Override
			public int waitFor() throws InterruptedException {
				if (primary instanceof InterruptedException e) {
					throw e;
				}
				throw (CancellationException) primary;
			}

			@Override
			public ProcessHandle toHandle() {
				if (blockCleanup.get()) {
					throw cleanupFailure;
				}
				return super.toHandle();
			}
		}, Duration.ofSeconds(5));
		try (var invocation = new Invocation(runner, dir, executable(), model(),
				"--port", "auto", "--api-key", "env:TEST_KEY")) {
			try {
				assertEquals(1, invocation.exit());
				assertArrayEquals(new Throwable[] {cleanupFailure}, primary.getSuppressed(), name);
				assertTrue(invocation.stderr().contains("Could not stop all owned foreground processes"), name);
				assertPrivate(KEY, invocation.stderr());
			}
			finally {
				blockCleanup.set(false);
			}
		}
	}

	private static void assertHelperStopped(Path dir) throws IOException {
		Path helperPid = dir.resolve("stub-helper.pid");
		assertTrue(Files.exists(helperPid), "Stub did not spawn its grandchild");
		var helper = ProcessHandle.of(Long.parseLong(Files.readString(helperPid)));
		assertTrue(helper.isEmpty() || !helper.get().isAlive(), "Grandchild survived parent exit");
	}

	private static Process startStubWithHelper(ProcessBuilder builder, Path dir, String stop,
			String helperStop) throws IOException {
		Path helperPid = dir.resolve("stub-helper.pid");
		builder.command().addAll(1, List.of("-Dstub.helperStop=" +
			helperStop.substring("-Dstub.stopFile=".length()), "-Dstub.helperPid=" + helperPid));
		return startStub(builder, dir, stop);
	}

	private static class FixtureProcess extends Process {
		private final Process child;
		private final Path helperPid;

		FixtureProcess(Process child, Path helperPid) {
			this.child = child;
			this.helperPid = helperPid;
		}

		@Override
		public Stream<ProcessHandle> descendants() {
			try {
				return child.descendants();
			}
			catch (RuntimeException e) {
				// Supply only the fixture's known relationship when the host denies enumeration.
				if (helperPid == null || !child.isAlive() || !Files.exists(helperPid)) {
					return Stream.empty();
				}
			}
			try {
				return ProcessHandle.of(Long.parseLong(Files.readString(helperPid))).stream();
			}
			catch (IOException | NumberFormatException e) {
				return Stream.empty();
			}
		}

		@Override public java.io.InputStream getInputStream() { return child.getInputStream(); }
		@Override public java.io.InputStream getErrorStream() { return child.getErrorStream(); }
		@Override public java.io.OutputStream getOutputStream() { return child.getOutputStream(); }
		@Override public int waitFor() throws InterruptedException { return child.waitFor(); }
		@Override public boolean waitFor(long time, TimeUnit unit) throws InterruptedException {
			return child.waitFor(time, unit);
		}
		@Override public int exitValue() { return child.exitValue(); }
		@Override public void destroy() { child.destroy(); }
		@Override public boolean isAlive() { return child.isAlive(); }
		@Override public ProcessHandle toHandle() { return child.toHandle(); }
	}

	@ParameterizedTest
	@ValueSource(strings = { "", "0.00.123.456 E " })
	void cudaStartupFailureRetriesPinnedCpuAndResolvesOnlyImplicitQuant(String prefix) throws Exception {
		var platform = new Platform("linux", "x64");
		Path dir = root();
		var manifest = pinnedCudaManifest(dir);
		var settings = new EngineSettings(EngineDefaults.DEFAULT_BASE_URL, null,
			dir.resolve("cache"), null, false, 15, 32768);
		var nvidia = new NvidiaDriver.Probe(path -> true, command -> Optional.empty(), "linux", Map.of());
		for (String explicitQuant : List.of("", "Q8_0")) {
			var stub = new CudaOomStub(dir, prefix);
			var runner = new ForegroundServer(stub::start, Duration.ofSeconds(10));
			var options = new ArrayList<>(List.of("serve", "--port", "auto", "--folder", dir.toString()));
			if (!explicitQuant.isEmpty()) {
				options.addAll(List.of("--quant", explicitQuant));
			}
			try (var invocation = new Invocation(runner, (out, err) -> EngineCli.run(
					options.toArray(String[]::new), out, err, Map.of(), manifest, settings, platform,
					nvidia, runner, TRUST_FIXTURE_ANCESTRY))) {
				assertEquals(explicitQuant.isEmpty() ? "F16" : explicitQuant,
					invocation.ready().get("quant").getAsString());
				assertEquals(List.of("CUDA", "CPU"), stub.launches);
				assertEquals(1, stub.probes.get());
				assertTrue(invocation.stderr().contains("retrying on CPU"));
			}
		}
	}

	@Test
	void requiredCudaRefusesCpuSelectionBeforeAcquisition() throws Exception {
		Path dir = root();
		var manifest = pinnedCudaManifest(dir);
		Files.delete(dir.resolve("cpu.zip"));
		var noNvidia = new NvidiaDriver.Probe(path -> false, command -> Optional.empty(), "linux", Map.of());
		var unexpectedNvidia = new NvidiaDriver.Probe(path -> fail("Unsupported platform probed NVIDIA"),
			command -> fail("Unsupported platform ran an NVIDIA command"), "windows", Map.of());
		for (boolean supported : List.of(true, false)) {
			var platform = supported ? new Platform("linux", "x64") : new Platform("windows", "x64");
			var runner = new ForegroundServer(builder -> fail("Unexpected process launch"),
				Duration.ofSeconds(10));
			try (var invocation = startRequiredCuda(dir, manifest, platform,
					supported ? noNvidia : unexpectedNvidia, runner)) {
				assertRequiredCudaFailure(invocation);
				assertTrue(invocation.stderr().contains(supported ? "pinned CUDA build" : "Linux x64"),
					invocation.stderr());
				assertFalse(invocation.stderr().contains("cpu.zip"), invocation.stderr());
			}
		}
	}

	@Test
	void requiredCudaRefusesNegativeDeviceProbe() throws Exception {
		Path dir = root();
		var manifest = pinnedCudaManifest(dir);
		var probes = new AtomicInteger();
		var runner = new ForegroundServer(builder -> {
			assertTrue(builder.command().contains("--list-devices"), "Unexpected serving child");
			probes.incrementAndGet();
			addChildOutputSentinels(builder);
			return startStub(builder, dir, cleanup.stopOption(dir));
		}, Duration.ofSeconds(10));
		var nvidia = new NvidiaDriver.Probe(path -> true, command -> Optional.empty(), "linux", Map.of());
		try (var invocation = startRequiredCuda(dir, manifest, new Platform("linux", "x64"), nvidia, runner)) {
			assertRequiredCudaFailure(invocation);
			assertChildOutputPrivate(invocation);
			assertEquals(1, probes.get(), invocation.stderr());
		}
	}

	@Test
	void requiredCudaDoesNotFallBack() throws Exception {
		Path dir = root();
		var manifest = pinnedCudaManifest(dir);
		var stub = new CudaOomStub(dir);
		var runner = new ForegroundServer(stub::start, Duration.ofSeconds(10));
		var nvidia = new NvidiaDriver.Probe(path -> true, command -> Optional.empty(), "linux", Map.of());
		try (var invocation = startRequiredCuda(dir, manifest, new Platform("linux", "x64"), nvidia, runner)) {
			assertRequiredCudaFailure(invocation);
			assertChildOutputPrivate(invocation);
			assertEquals(List.of("CUDA"), stub.launches);
			assertEquals(1, stub.probes.get());
		}
	}

	@Test
	void requiredCudaReportsTimestampedOutOfMemoryInsteadOfMissingOffload() throws Exception {
		Path dir = root();
		var runner = new ForegroundServer(builder -> {
			var argv = builder.command();
			argv.add("-Dstub.device=CUDA0: Stub GPU");
			if (!argv.contains("--list-devices")) {
				var startup = "0.00.123.456 E ggml_backend_cuda_buffer_type_alloc_buffer: " +
					"allocating 512.00 MiB on device 0: cudaMalloc failed: out of memory\n";
				argv.addAll(List.of("-Dstub.failStart=true", "-Dstub.startError=" + startup));
				addChildOutputSentinels(builder);
			}
			return startStub(builder, dir, cleanup.stopOption(dir));
		}, Duration.ofSeconds(10));
		try (var invocation = startRequiredCuda(dir, pinnedCudaManifest(dir), LINUX_X64, NVIDIA, runner)) {
			assertRequiredCudaFailure(invocation);
			assertTrue(invocation.stderr().contains("CUDA unavailable or failed during startup"), invocation.stderr());
			assertNoStartupRequests(dir, ports().getFirst());
			assertChildOutputPrivate(invocation);
			assertFalse(invocation.stderr().contains("cudaMalloc failed"));
		}
	}

	@Test
	void requiredCudaRefusesReadinessWhenServerIgnoresKeys() throws Exception {
		Path dir = root();
		Files.createFile(dir.resolve("stub-ignore-key"));
		var runner = cudaEvidenceStub(dir, CUDA_DEVICE + GPU_OFFLOAD, "");
		try (var invocation = startRequiredCuda(dir, pinnedCudaManifest(dir), LINUX_X64, NVIDIA, runner)) {
			await(() -> invocation.result.isDone() || invocation.stdout().contains("EBSIM_READY "));
			assertFalse(invocation.stdout().contains("EBSIM_READY "), "Server ignored the API key");
			assertRequiredCudaFailure(invocation);
			assertTrue(invocation.stderr().contains("did not refuse an embedding request without an API key"));
			assertEquals(2, Files.readAllLines(dir.resolve("stub-embedding-" + ports().getFirst())).size());
		}
	}

	@ParameterizedTest
	@ValueSource(strings = { ",", ",,", "a,b", "123456789012345", "1234567890123456,abc",
		"1234567890123456\"", "1234567890123456 abc" })
	void requiredCudaRejectsInvalidBearerKeyBeforeStartingProcesses(String value) throws Exception {
		Path dir = root();
		var starts = new AtomicInteger();
		var runner = new ForegroundServer(builder -> {
			starts.incrementAndGet();
			throw new IOException("Unexpected process start");
		}, Duration.ofSeconds(10));
		try (var invocation = startRequiredCuda(dir, pinnedCudaManifest(dir), LINUX_X64, NVIDIA, runner, value)) {
			assertEquals(2, invocation.exit(), invocation.stderr());
			assertEquals(0, starts.get());
			assertEquals("", invocation.stdout());
			assertTrue(invocation.stderr().contains("at least 16"), invocation.stderr());
			assertPrivate(value, invocation.stderr());
		}
	}

	@Test
	void requiredCudaRequestsTheVerbosityThatEmitsOffloadEvidence() throws Exception {
		Path dir = root();
		var captured = CAPTURED_LV4_STARTUP.lines().toList();
		var runner = new ForegroundServer(builder -> {
			var argv = builder.command();
			argv.add("-Dstub.device=CUDA0: Stub GPU");
			if (!argv.contains("--list-devices")) {
				int verbosity = argv.indexOf("-lv");
				boolean evidenceEnabled = verbosity >= 0 && verbosity + 1 < argv.size() &&
					argv.get(verbosity + 1).equals("4");
				// The stub emits its listener line with the actual bound port.
				int logEnd = evidenceEnabled ? captured.size() - 1 : 1;
				argv.addAll(List.of("-Dstub.pinnedListener=true",
					"-Dstub.startupDeviceLog=" + String.join("\n", captured.subList(0, logEnd)) + "\n"));
				addChildOutputSentinels(builder);
			}
			return startStub(builder, dir, cleanup.stopOption(dir));
		}, Duration.ofSeconds(10));
		String key = "0123456789abcdef".repeat(4);
		try (var invocation = startRequiredCuda(dir, pinnedCudaManifest(dir), LINUX_X64, NVIDIA, runner, key)) {
			assertEquals("set", invocation.ready().get("key").getAsString());
			assertEquals(1, invocation.stdout().lines().filter(CUDA_SUMMARY::equals).count());
			assertChildOutputPrivate(invocation);
			assertSafe(invocation, key);
			for (String line : captured) {
				assertPrivate(line, invocation.stdout(), invocation.stderr());
			}
		}
	}

	@ParameterizedTest
	@ValueSource(booleans = { false, true })
	void requiredCudaDistinguishesCapturedVerbosityLogs(boolean offloadVisible) throws Exception {
		Path dir = root();
		String startup = CAPTURED_LV4_STARTUP;
		if (!offloadVisible) {
			var captured = startup.lines().toList();
			startup = captured.getFirst() + "\n" + captured.getLast() + "\n";
		}
		// Replay the historical port without opening it.
		var binding = ForegroundServer.describeBinding(InetAddress.getByName("127.0.0.1"), 18092);
		try (var runner = new ForegroundServer(builder -> startStub(builder, dir, cleanup.stopOption(dir)),
				Duration.ofSeconds(10))) {
			var child = runner.start(List.of("stub", "--host", binding.host(), "--port",
				Integer.toString(binding.port()), "--alias", EngineDefaults.MODEL_ALIAS, "-c", "2048",
				"-m", "stub.gguf", "-Dstub.failStart=true", "-Dstub.startError=" + startup),
				List.of(), null, binding, true);
			assertTrue(child.waitFor(10, TimeUnit.SECONDS));
			assertEquals(ForegroundServer.Failure.OTHER, runner.failure(child));
			assertEquals(offloadVisible, runner.cudaOffloadConfirmed(child));
		}
	}

	@Test
	void requiredCudaPublishesOnlyAfterOffloadAndEmbedding() throws Exception {
		Path dir = root();
		Path hold = Files.createFile(dir.resolve("stub-hold-embedding"));
		var runner = cudaEvidenceStub(dir, "0.01.234.567 I " + CUDA_DEVICE + "I " + GPU_OFFLOAD, "");
		try (var invocation = startRequiredCuda(dir, pinnedCudaManifest(dir), LINUX_X64, NVIDIA, runner)) {
			await(() -> Files.exists(dir.resolve("stub-embedding-entered")));
			String port = ports().getFirst();
			assertTrue(Files.exists(dir.resolve("stub-health-" + port)));
			assertEquals("", invocation.stdout());

			Files.delete(hold);
			var ready = invocation.ready();
			assertEquals("http://127.0.0.1:" + port, ready.get("url").getAsString());
			assertEquals("set", ready.get("key").getAsString());
			assertEquals(1, invocation.stdout().lines().filter(CUDA_SUMMARY::equals).count());
			assertEquals(1, invocation.stdout().lines().filter(line -> line.startsWith("EBSIM_READY ")).count());
			assertSafe(invocation, KEY);
		}
	}

	@ParameterizedTest
	@ValueSource(booleans = { false, true })
	void requiredCudaRecognizesCapturedListener(boolean singleSpace) throws Exception {
		Path dir = root();
		String listener = singleSpace ? CAPTURED_LISTENER.replace("srv  ", "srv ") : CAPTURED_LISTENER;
		// Replay the log without binding the historical port.
		var binding = ForegroundServer.describeBinding(InetAddress.getByName("127.0.0.1"), 8022);
		try (var runner = new ForegroundServer(builder -> startStub(builder, dir, cleanup.stopOption(dir)),
				Duration.ofSeconds(10))) {
			var child = runner.start(List.of("stub", "--host", binding.host(), "--port",
				Integer.toString(binding.port()), "--alias", EngineDefaults.MODEL_ALIAS, "-c", "2048",
				"-m", "stub.gguf", "-Dstub.failStart=true", "-Dstub.startError=" + CUDA_DEVICE + GPU_OFFLOAD +
					listener), List.of(), null, binding, true);
			assertTrue(child.waitFor(10, TimeUnit.SECONDS));
			assertEquals(ForegroundServer.Failure.OTHER, runner.failure(child));
			assertTrue(runner.cudaOffloadConfirmed(child), listener);
		}
	}

	@Test
	void requiredCudaIgnoresListenerLookalikeBeforeEvidence() throws Exception {
		Path dir = root();
		String startup = "load_model: metadata contains listening on {listen-address} text\n" +
			CUDA_DEVICE + GPU_OFFLOAD;
		var runner = cudaEvidenceStub(dir, startup, "");
		try (var invocation = startRequiredCuda(dir, pinnedCudaManifest(dir), LINUX_X64, NVIDIA, runner)) {
			invocation.ready();
			assertEquals(1, invocation.stdout().lines().filter(CUDA_SUMMARY::equals).count());
		}
	}

	@ParameterizedTest
	@ValueSource(strings = { " ", "  " })
	void requiredCudaWaitsForGenuineListenerBeforeFreezingPositiveOffload(String listenerSpacing) throws Exception {
		Path dir = root();
		Files.createFile(dir.resolve("stub-malformed-embedding"));
		String startup = CUDA_DEVICE + GPU_OFFLOAD +
			"0.01.234.567 I srv" + listenerSpacing + "server_on_li: listening on {listen-address}/wrong\n" +
			"load_tensors: offloaded 0/29 layers to GPU\n";
		var runner = cudaEvidenceStub(dir, startup, "");
		try (var invocation = startRequiredCuda(dir, pinnedCudaManifest(dir), LINUX_X64, NVIDIA, runner)) {
			assertRequiredCudaFailure(invocation);
			assertTrue(invocation.stderr().contains("CUDA model offload"), invocation.stderr());
			assertNoStartupRequests(dir, ports().getFirst());
		}
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("insufficientCudaEvidence")
	void requiredCudaRefusesMissingOrContradictoryOffload(String scenario, String before, String after)
			throws Exception {
		Path dir = root();
		Files.createFile(dir.resolve("stub-malformed-embedding"));
		var runner = cudaEvidenceStub(dir, before, after);
		try (var invocation = startRequiredCuda(dir, pinnedCudaManifest(dir), LINUX_X64, NVIDIA, runner)) {
			assertRequiredCudaFailure(invocation);
			assertTrue(invocation.stderr().contains("CUDA model offload"), invocation.stderr());
			assertEquals(1, ports().size(), scenario);
			assertNoStartupRequests(dir, ports().getFirst());
		}
	}

	private static Stream<Arguments> insufficientCudaEvidence() {
		String zero = "load_tensors: offloaded 0/29 layers to GPU\n";
		return Stream.of(
			Arguments.of("device only", CUDA_DEVICE, ""),
			Arguments.of("offload only", GPU_OFFLOAD, ""),
			Arguments.of("CPU plus offload", CUDA_DEVICE.replace("CUDA0", "CPU") + GPU_OFFLOAD, ""),
			Arguments.of("Metal plus offload", CUDA_DEVICE.replace("CUDA0", "MTL0") + GPU_OFFLOAD, ""),
			Arguments.of("zero layers", CUDA_DEVICE + zero, ""),
			Arguments.of("positive then zero", CUDA_DEVICE + GPU_OFFLOAD + zero, ""),
			Arguments.of("zero then positive", CUDA_DEVICE + zero + GPU_OFFLOAD, ""),
			Arguments.of("count exceeds total", CUDA_DEVICE + GPU_OFFLOAD.replace("29/29", "30/29"), ""),
			Arguments.of("malformed device", CUDA_DEVICE.replace("CUDA0", "CUDA") + GPU_OFFLOAD, ""),
			Arguments.of("malformed count", CUDA_DEVICE + GPU_OFFLOAD.replace("29/29", "two/29"), ""),
			Arguments.of("prefixed device", "model metadata: " + CUDA_DEVICE + GPU_OFFLOAD, ""),
			Arguments.of("prefixed offload", CUDA_DEVICE + "model metadata: " + GPU_OFFLOAD, ""),
			Arguments.of("evidence after listening", "", CUDA_DEVICE + GPU_OFFLOAD));
	}

	private ForegroundServer cudaEvidenceStub(Path dir, String before, String after) {
		return new ForegroundServer(builder -> {
			builder.command().addAll(List.of("-Dstub.device=CUDA0: Stub GPU",
				"-Dstub.pinnedListener=true", "-Dstub.startupDeviceLog=" + before,
				"-Dstub.afterListeningLog=" + after));
			return startStub(builder, dir, cleanup.stopOption(dir));
		}, Duration.ofSeconds(10));
	}

	private static void assertNoStartupRequests(Path dir, String port) {
		assertFalse(Files.exists(dir.resolve("stub-health-" + port)), "Health reached the serving child");
		assertFalse(Files.exists(dir.resolve("stub-embedding-" + port)), "Embedding reached the serving child");
	}

	@ParameterizedTest
	@ValueSource(strings = { "root", "engine", "executable", "library" })
	void requiredCudaRefusesWritableCacheBeforeStartingProcesses(String target) throws Exception {
		assumeFalse(PLATFORM.os().equals("windows"));
		Path dir = root();
		var manifest = pinnedCudaManifest(dir);
		var cache = new EngineCache(requiredCudaSettings(dir).cacheFolder(EngineIsolation.resolve()));
		var build = new EngineBuild("linux", "x64", "cuda-test", EngineBuild.Accelerator.CUDA);
		try (var http = HttpClient.newHttpClient()) {
			var settings = new EngineSettings(EngineDefaults.DEFAULT_BASE_URL, dir,
				cache.root(), null, false, 15, 32768);
			var files = new EngineFiles(settings, cache, manifest, http);
			Path folder = files.engineFolder(build, DownloadConsent.NEVER, (name, done, total) -> {}, () -> false);
			Path path = switch (target) {
				case "root" -> cache.root();
				case "engine" -> cache.root().resolve("engine");
				case "executable" -> folder.resolve("llama-server");
				case "library" -> files.partFolders(build).getFirst().resolve("libcuda.so");
				default -> throw new AssertionError(target);
			};
			var original = Files.getPosixFilePermissions(path);
			try {
				Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwxrwx---"));
				var starts = new AtomicInteger();
				var runner = new ForegroundServer(builder -> {
					starts.incrementAndGet();
					throw new IOException("Unexpected process start");
				}, Duration.ofSeconds(10));
				try (var invocation = startRequiredCuda(dir, manifest, LINUX_X64, NVIDIA, runner)) {
					assertEquals(1, invocation.exit(), invocation.stderr());
					assertEquals(0, starts.get(), "A process started from a writable cache");
					assertTrue(invocation.stderr().contains("group or other writable"), invocation.stderr());
					assertEquals("", invocation.stdout());
				}
			}
			finally {
				Files.setPosixFilePermissions(path, original);
			}
		}
	}

	@Test
	@ResourceLock(Resources.SYSTEM_PROPERTIES)
	void requiredCudaTestHarnessStartsUnderNonStickyAncestor() throws Throwable {
		assumeFalse(PLATFORM.os().equals("windows"));
		Path dir = root();
		var manifest = pinnedCudaManifest(dir);
		Path parent = Files.createDirectory(dir.resolve("runner workspace"));
		var starts = new AtomicInteger();
		var runner = new ForegroundServer(builder -> {
			starts.incrementAndGet();
			throw new IOException("Fixture process start");
		}, Duration.ofSeconds(10));
		Files.setAttribute(parent, "unix:mode", 0777);
		try {
			EngineSettingsTest.withOverrides(dir.resolve("settings.properties").toString(),
				parent.resolve("cache").toString(), () -> {
					try (var invocation = startRequiredCuda(dir, manifest, LINUX_X64, NVIDIA, runner)) {
						assertEquals(1, invocation.exit(), invocation.stderr());
						assertTrue(starts.get() > 0, invocation.stderr());
					}
				});
		}
		finally {
			Files.setAttribute(parent, "unix:mode", 0700);
		}
	}

	@Test
	void standaloneCudaRequiresTrustedCacheAncestry() throws Exception {
		assumeTrue(PLATFORM.equals(LINUX_X64));
		Path dir = root();
		Path manifest = Files.writeString(dir.resolve("manifest.json"),
			SyntheticManifest.json(3, 16, 8, 0.995));
		Path parent = Files.createDirectory(dir.resolve("untrusted ancestor"));
		Files.setAttribute(parent, "unix:mode", 0777);
		try {
			var command = javaCommand(dir, EngineCli.class);
			command.addAll(command.size() - 1, List.of(
				"-D" + FingerprintManifest.MANIFEST_PROPERTY + "=" + manifest,
				"-Debsim.engine.cacheDir=" + parent.resolve("cache")));
			command.addAll(List.of("serve", "--require-cuda", "--port", "auto",
				"--folder", dir.toString(), "--api-key", "env:TEST_KEY"));
			Path output = dir.resolve("cache-ancestry-error.txt");
			var builder = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(output.toFile());
			builder.environment().put("TEST_KEY", KEY);
			builder.environment().keySet().removeAll(List.of("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"));
			var process = cleanup.track(builder.start(), dir);
			assertTrue(process.waitFor(10, TimeUnit.SECONDS));
			assertEquals(1, process.exitValue());
			String diagnostic = Files.readString(output);
			assertTrue(diagnostic.contains("A writable CUDA kit cache ancestor must be sticky."), diagnostic);
			assertPrivate(KEY, diagnostic);
			assertFalse(Files.exists(parent.resolve("cache")));
		}
		finally {
			Files.setAttribute(parent, "unix:mode", 0700);
		}
	}

	@ParameterizedTest
	@ValueSource(strings = { ":", ";" })
	@ResourceLock(Resources.SYSTEM_PROPERTIES)
	void requiredCudaRejectsCacheLibraryPathSeparators(String separator) throws Throwable {
		assumeFalse(PLATFORM.os().equals("windows"));
		Path dir = root();
		var manifest = pinnedCudaManifest(dir);
		var starts = new AtomicInteger();
		var runner = new ForegroundServer(builder -> {
			starts.incrementAndGet();
			throw new IOException("Unexpected process start");
		}, Duration.ofSeconds(10));
		EngineSettingsTest.withOverrides(dir.resolve("settings.properties").toString(),
			dir.resolve("cache" + separator + "suffix").toString(), () -> {
				try (var invocation = startRequiredCuda(dir, manifest, LINUX_X64, NVIDIA, runner)) {
					assertEquals(1, invocation.exit(), invocation.stderr());
					assertEquals(0, starts.get(), "A process started with a cache path separator");
					assertTrue(invocation.stderr().contains("colons or semicolons"), invocation.stderr());
				}
			});
	}

	@Test
	void requiredCudaUsesStrictFolderWithWarmInstall() throws Exception {
		Path dir = root();
		var manifest = pinnedCudaManifest(dir);
		var cache = new EngineCache(requiredCudaSettings(dir).cacheFolder(EngineIsolation.resolve()));
		var build = new EngineBuild("linux", "x64", "cuda-test", EngineBuild.Accelerator.CUDA);
		try (var http = HttpClient.newHttpClient()) {
			var stageSettings = new EngineSettings(EngineDefaults.DEFAULT_BASE_URL, dir,
				cache.root(), null, false, 15, 32768);
			var files = new EngineFiles(stageSettings, cache, manifest, http);
			files.engineFolder(build, DownloadConsent.NEVER, (name, done, total) -> {}, () -> false);
			assertEquals("stub runtime", Files.readString(files.partFolders(build).getFirst().resolve("libcuda.so")));
			Path part = dir.resolve("runtime.zip");
			byte[] content = Files.readAllBytes(part);
			Files.delete(part);
			for (boolean corrupt : List.of(false, true)) {
				if (corrupt) {
					Files.write(part, new byte[content.length]);
				}
				var runner = new ForegroundServer(builder -> fail("Unexpected CUDA process launch"),
					Duration.ofSeconds(10));
				try (var invocation = startRequiredCuda(dir, manifest, LINUX_X64, NVIDIA, runner)) {
					assertEquals(1, invocation.exit(), invocation.stderr());
					assertTrue(invocation.stderr().contains("runtime.zip"), invocation.stderr());
					assertEquals("", invocation.stdout());
				}
			}
		}
	}

	private final class CudaOomStub {
		private final Path dir;
		private final String prefix;
		private final List<String> launches = new ArrayList<>();
		private final AtomicInteger probes = new AtomicInteger();

		CudaOomStub(Path dir) {
			this(dir, "");
		}

		CudaOomStub(Path dir, String prefix) {
			this.dir = dir;
			this.prefix = prefix;
		}

		Process start(ProcessBuilder builder) throws IOException {
			var argv = builder.command();
			boolean probe = argv.contains("--list-devices");
			boolean cpu = argv.contains("-ngl");
			argv.add("-Dstub.device=CUDA0: Stub GPU");
			if (probe) {
				probes.incrementAndGet();
			}
			else {
				launches.add(cpu ? "CPU" : "CUDA");
				if (!cpu) {
					addChildOutputSentinels(builder);
					argv.addAll(List.of("-Dstub.failStart=true", "-Dstub.startError=" + prefix + "CUDA error: out of memory"));
				}
			}
			return startStub(builder, dir, cleanup.stopOption(dir));
		}
	}

	private static void addChildOutputSentinels(ProcessBuilder builder) {
		builder.environment().put(StubLlamaServer.OUTPUT_SUFFIX_ENV, " " + CHILD_CREDENTIAL + " " + CHILD_PATH);
	}

	private static void assertChildOutputPrivate(Invocation invocation) {
		assertPrivate(CHILD_CREDENTIAL, invocation.stdout(), invocation.stderr());
		assertFalse(invocation.stdout().contains(CHILD_PATH), "A child path leaked to stdout");
		assertFalse(invocation.stderr().contains(CHILD_PATH), "A child path leaked to stderr");
	}

	private static EngineManifest pinnedCudaManifest(Path dir) throws Exception {
		byte[] archive = EngineFilesTest.zip(Map.of("engine/llama-server", "stub"));
		byte[] runtime = EngineFilesTest.zip(Map.of("runtime/libcuda.so", "stub runtime"));
		var cuda = pin(dir, "cuda.zip", archive, ManifestFile.Kind.SERVER, null, "cuda-test", "runtime.zip");
		var part = pin(dir, "runtime.zip", runtime, ManifestFile.Kind.SERVER_PART, null, "cuda-test");
		var cpu = pin(dir, "cpu.zip", archive, ManifestFile.Kind.SERVER, null, "cpu");
		var f16 = pin(dir, "f16.gguf", new byte[] { 1 }, ManifestFile.Kind.MODEL, "F16", null);
		var q8 = pin(dir, "q8.gguf", new byte[] { 8 }, ManifestFile.Kind.MODEL, "Q8_0", null);
		return new EngineManifest(2, "synthetic", "stub", q8.name(), List.of(cuda, part, cpu, f16, q8));
	}

	private static Invocation startRequiredCuda(Path dir, EngineManifest manifest, Platform platform,
			NvidiaDriver.Probe nvidia, ForegroundServer runner) {
		return startRequiredCuda(dir, manifest, platform, nvidia, runner, KEY);
	}

	private static Invocation startRequiredCuda(Path dir, EngineManifest manifest, Platform platform,
			NvidiaDriver.Probe nvidia, ForegroundServer runner, String key) {
		return new Invocation(runner, (out, err) -> EngineCli.run(new String[] {
			"serve", "--require-cuda", "--port", "auto", "--folder", dir.toString(), "--api-key", "env:TEST_KEY"
		}, out, err, Map.of("TEST_KEY", key), manifest, requiredCudaSettings(dir), platform, nvidia,
			runner, TRUST_FIXTURE_ANCESTRY));
	}

	private static EngineSettings requiredCudaSettings(Path dir) {
		return new EngineSettings(EngineDefaults.DEFAULT_BASE_URL, null,
			dir.resolve("cache"), null, false, 15, 32768);
	}

	private static void assertRequiredCudaFailure(Invocation invocation) throws Exception {
		assertEquals(1, invocation.exit(), invocation.stderr());
		assertTrue(invocation.stderr().contains("CUDA"), invocation.stderr());
		assertFalse(invocation.stderr().contains("retrying on CPU"), invocation.stderr());
		assertFalse(invocation.stdout().contains("EBSIM_READY"), invocation.stdout());
		assertFalse(invocation.stdout().contains(CUDA_SUMMARY), invocation.stdout());
		assertPrivate(KEY, invocation.stdout(), invocation.stderr());
	}

	@Test
	@ResourceLock(Resources.SYSTEM_PROPERTIES)
	void cpuFallbackGetsAFullStartupBudgetAfterSlowAcquisition() throws Throwable {
		Path dir = root();
		var platform = new Platform("linux", "x64");
		var manifest = pinnedCudaManifest(dir);
		var f16 = manifest.files().stream().filter(file -> "F16".equals(file.quant())).findFirst().orElseThrow();
		Path folder = Files.createDirectory(dir.resolve("local"));
		for (var file : manifest.files()) {
			if (file != f16) {
				Files.move(dir.resolve(file.name()), folder.resolve(file.name()));
			}
		}
		var attempts = new AtomicInteger();
		Duration timeout = Duration.ofSeconds(8);
		var mirror = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		mirror.createContext("/" + f16.name(), exchange -> {
			try (exchange) {
				attempts.incrementAndGet();
				Thread.sleep(timeout.plusMillis(250).toMillis());
				byte[] body = Files.readAllBytes(dir.resolve(f16.name()));
				exchange.sendResponseHeaders(200, body.length);
				exchange.getResponseBody().write(body);
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
			}
		});
		mirror.start();
		try {
			var settings = new EngineSettings("http://127.0.0.1:" + mirror.getAddress().getPort(),
				folder, dir.resolve("cache"), null, false, 15, 32768);
			var nvidia = new NvidiaDriver.Probe(path -> true, command -> Optional.empty(), "linux", Map.of());
			EngineSettingsTest.withOverrides(dir.resolve("settings.properties").toString(),
				dir.resolve("cache").toString(), () -> {
					var stub = new CudaOomStub(dir);
					var runner = new ForegroundServer(stub::start, timeout);
					try (var invocation = new Invocation(runner, (out, err) -> EngineCli.run(
							new String[] { "serve", "--port", "auto", "--allow-download" },
							out, err, Map.of(), manifest, settings, platform, nvidia, runner, TRUST_FIXTURE_ANCESTRY))) {
						await(() -> attempts.get() > 0 || invocation.result.isDone());
						assertEquals(1, attempts.get(), invocation.stderr());
						try {
							assertEquals("F16", invocation.ready().get("quant").getAsString());
						}
						catch (AssertionError e) {
							throw new AssertionError("CPU fallback: " + invocation.stderr(), e);
						}
					}
				});
		}
		finally {
			mirror.stop(0);
		}
	}

	private static ManifestFile pin(Path dir, String name, byte[] data, ManifestFile.Kind kind,
			String quant, String variant, String... parts) throws Exception {
		Files.write(dir.resolve(name), data);
		String digest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
		boolean model = kind == ManifestFile.Kind.MODEL;
		return new ManifestFile(name, kind,
			model ? "gguf" : "zip", quant, data.length, digest, model ? null : "linux",
			model ? null : "x64", variant, List.of(parts));
	}

	@ParameterizedTest
	@ValueSource(booleans = { true, false })
	void posixPrintedCommandRoundTripsArgumentsAndEnvironment(boolean keyed) throws Exception {
		assumeFalse(PLATFORM.os().equals("windows"));
		Path dir = root();
		Path executable = executable();
		Path model = model();
		Files.writeString(executable, """
			#!/bin/sh
			printf '%s\n' "${LLAMA_API_KEY:+set}" "${LLAMA_ARG_API_KEY-unset}" \
				"${LLAMA_API_KEY_FILE-unset}" "${LLAMA_ARG_API_KEY_FILE-unset}" \
				"${LLAMA_ARG_NEW_OPTION-unset}" "${llama_arg_log_file-unset}" "${EBSIM_API_KEY-unset}" "${EBSIM_FIXTURE_KEEP}" "$@"
			""");
		int port = bind(new ForegroundServer(), "127.0.0.1", 0).port();
		var runner = new ForegroundServer(builder -> fail("Print-only started a process"),
			Duration.ofSeconds(2));
		var options = new ArrayList<>(List.of("--port", Integer.toString(port), "--cpu", "--print-only"));
		if (keyed) {
			options.addAll(List.of("--api-key", "env:TEST_KEY"));
		}
		try (var invocation = new Invocation(runner, dir, executable, model, options.toArray(String[]::new))) {
			assertEquals(0, invocation.exit());
			assertFalse(invocation.stdout().contains("EBSIM_READY"));
			assertPrivate(KEY, invocation.stdout(), invocation.stderr());
			// An unkeyed command must also strip a read-only exported key, which unset cannot remove.
			String script = keyed ? invocation.stdout() : "readonly LLAMA_API_KEY; " + invocation.stdout();
			var shell = new ProcessBuilder("/bin/sh", "-c", script).redirectErrorStream(true);
			shell.environment().put("LLAMA_API_KEY", KEY);
			for (String name : List.of("LLAMA_ARG_API_KEY", "LLAMA_API_KEY_FILE", "LLAMA_ARG_API_KEY_FILE", "EBSIM_API_KEY")) {
				shell.environment().put(name, "inherited");
			}
			shell.environment().put("LLAMA_ARG_NEW_OPTION", "inherited\nEBSIM_FIXTURE_KEEP=fake");
			shell.environment().put("llama_arg_log_file", "inherited");
			shell.environment().put("EBSIM_FIXTURE_KEEP", "kept");
			var process = cleanup.track(shell.start(), dir);
			assertTrue(process.waitFor(5, TimeUnit.SECONDS));
			String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
			assertEquals(0, process.exitValue(), output);
			var lines = output.lines().toList();
			assertEquals(List.of(keyed ? "set" : "", "unset", "unset", "unset", "unset", "unset", "unset", "kept"),
				lines.subList(0, 8));
			var expected = printedArguments(executable, model, port);
			assertEquals(expected.subList(1, expected.size()), lines.subList(8, lines.size()));
		}
	}

	@Test
	void windowsPrintedCommandQuotesEveryArgumentAndRestoresAuthenticationEnvironment() throws Exception {
		Path dir = root();
		Path executable = Files.createFile(dir.resolve("server's $directory.exe"));
		Path model = model();
		int port = bind(new ForegroundServer(), "127.0.0.1", 0).port();
		var runner = new ForegroundServer(builder -> fail("Print-only started a process"),
			Duration.ofSeconds(2));
		try (var invocation = new Invocation(runner, (out, err) -> EngineCli.run(new String[] {
				"serve", "--llama-server", executable.toString(), "--model", model.toString(),
				"--port", Integer.toString(port), "--cpu", "--print-only", "--api-key", "env:TEST_KEY"
			}, out, err, Map.of("TEST_KEY", KEY), null,
			new EngineSettings(EngineDefaults.DEFAULT_BASE_URL, null, dir.resolve("cache"),
				null, false, 15, 32768), new Platform("windows", "x64"),
			new NvidiaDriver.Probe(path -> false, command -> Optional.empty(), "windows", Map.of()), runner, TRUST_FIXTURE_ANCESTRY))) {
			assertEquals(0, invocation.exit());
			String command = invocation.stdout().strip();
			assertTrue(command.contains("if (!$env:LLAMA_API_KEY)"));
			assertTrue(command.contains("Get-ChildItem Env:"));
			assertTrue(command.contains("LLAMA_ARG_*"));
			assertTrue(command.contains("$_.Name -eq 'EBSIM_API_KEY'"));
			assertFalse(command.contains("$_.Name -eq 'LLAMA_API_KEY'"));
			assertTrue(command.contains("[Environment]::SetEnvironmentVariable($item.Name,[NullString]::Value)"));
			int start = command.lastIndexOf("; & ") + 4;
			int end = command.indexOf(" } finally { ", start);
			assertTrue(start >= 4 && end > start);
			String nativeCommand = command.substring(start, end);
			assertTrue(nativeCommand.matches("'(?:[^']|'')*'(?: '(?:[^']|'')*')*"));
			var tokens = Pattern.compile("'((?:[^']|'')*)'").matcher(nativeCommand).results()
				.map(match -> match.group(1).replace("''", "'")).toList();
			assertEquals(printedArguments(executable, model, port), tokens);
			assertTrue(command.contains("[Environment]::SetEnvironmentVariable($item.Name,$item.Value)"));
			assertPrivate(KEY, command, invocation.stderr());
		}
	}

	private static List<String> printedArguments(Path executable, Path model, int port) {
		return List.of(executable.toString(), "-m", model.toString(), "--embedding", "--pooling", "last",
			"-c", "32768", "-b", "2048", "-ub", "2048", "-fa", "on", "-np", "1", "--host", "127.0.0.1",
			"--port", Integer.toString(port), "--alias", EngineDefaults.MODEL_ALIAS, "--no-webui", "-ngl", "0");
	}

	private static int portArgument(List<String> args) {
		return Integer.parseInt(args.get(args.indexOf("--port") + 1));
	}

	private ForegroundServer stubRunner(Duration timeout) throws Exception {
		Path dir = root();
		String stop = cleanup.stopOption(dir);
		return new ForegroundServer(builder -> startStub(builder, dir, stop), timeout);
	}

	private Invocation start(String... options) throws Exception {
		return start(stubRunner(Duration.ofSeconds(10)), prependAuto(options));
	}

	private static String[] prependAuto(String[] options) {
		var args = new ArrayList<>(List.of("--port", "auto"));
		args.addAll(List.of(options));
		return args.toArray(String[]::new);
	}

	private Invocation start(ForegroundServer server, String... options) throws Exception {
		return new Invocation(server, root(), executable(), model(), options);
	}

	private Path root() throws IOException {
		return scratch.toRealPath();
	}

	private Path executable() throws Exception {
		String name = PLATFORM.os().equals("windows") ? "stub server.exe" : "stub server";
		Path path = Files.writeString(root().resolve(name), "");
		if (!PLATFORM.os().equals("windows")) {
			assertTrue(path.toFile().setExecutable(true));
		}
		return path;
	}

	private Path model() throws Exception {
		return Files.writeString(root().resolve("model's file.gguf"), "");
	}

	private List<String> ports() throws Exception {
		return Files.readAllLines(root().resolve("stub-ports.txt"));
	}

	private void assertSafe(Invocation invocation, String key) throws Exception {
		Path arguments = root().resolve("stub-argv.txt");
		String argv = Files.readString(arguments);
		assertPrivate(key, invocation.stdout(), invocation.stderr(), argv);
		assertFalse(argv.contains("--api-key"));
		assertFalse(argv.contains("--sleep-idle-seconds"));
		assertFalse(argv.contains("--log-file"));
		assertFalse(invocation.stdout().contains("stub-native-output"));
		assertFalse(invocation.stderr().contains("stub-native-output"));
		try (var paths = Files.walk(root())) {
			assertFalse(paths.anyMatch(path -> path.endsWith("engine.properties") || path.endsWith("engine.log")
				|| path.endsWith("launcher.log")));
		}
	}

	private static void assertPrivate(String key, String... values) {
		assertFalse(key.isBlank(), "Test did not obtain a key");
		for (String value : values) {
			assertFalse(value.contains(key), "A credential leaked");
		}
	}

	private static Path generatedKey(String stderr) {
		return stderr.lines().filter(line -> line.startsWith(KEY_FILE_PREFIX))
			.map(line -> Path.of(line.substring(KEY_FILE_PREFIX.length()))).findFirst().orElseThrow();
	}

	private static HttpServer impostor(AtomicInteger requests) throws IOException {
		return impostor(requests, 0);
	}

	private static ForegroundServer.Binding bind(ForegroundServer server, String host, int port) throws IOException {
		return server.bind(InetAddress.getByName(host), port);
	}

	private static HttpServer impostor(AtomicInteger requests, int port) throws IOException {
		HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
		server.createContext("/", exchange -> {
			requests.incrementAndGet();
			exchange.close();
		});
		server.start();
		return server;
	}

	private static Process startStub(ProcessBuilder builder, Path dir, String stop) throws IOException {
		var command = javaCommand(dir, StubLlamaServer.class);
		command.addAll(1, List.of(stop, "-Dstub.foregroundDir=" + dir,
			"-Dstub.recordHealth=true", "-Dstub.allowExit=true"));
		for (String arg : builder.command().subList(1, builder.command().size())) {
			if (arg.startsWith("-Dstub.")) {
				command.add(1, arg);
			}
			else {
				command.add(arg);
			}
		}
		return builder.command(command).start();
	}

	private static ArrayList<String> javaCommand(Path dir, Class<?> main) {
		return new ArrayList<>(List.of(
			Path.of(System.getProperty("java.home"), "bin", "java").toString(),
			"-XX:ActiveProcessorCount=2",
			"-Djava.util.prefs.PreferencesFactory=" + NoDiskPreferencesFactory.class.getName(),
			"-Debsim.engine.settingsFile=" + dir.resolve("settings.properties"),
			"-Debsim.engine.cacheDir=" + dir.resolve("cache"),
			"-Djava.io.tmpdir=" + dir,
			"-cp", String.join(File.pathSeparator, location(StubLlamaServer.class),
				location(NoDiskPreferencesFactory.class), location(EngineCli.class),
				location(EngineSettings.class), location(JsonParser.class)),
			main.getName()));
	}

	private static String location(Class<?> type) {
		try {
			return Path.of(type.getProtectionDomain().getCodeSource().getLocation().toURI()).toString();
		}
		catch (Exception e) {
			throw new IllegalStateException("Test classpath unavailable", e);
		}
	}

	private static void await(BooleanSupplier condition) throws Exception {
		long until = System.nanoTime() + Duration.ofSeconds(25).toNanos();
		while (!condition.getAsBoolean() && System.nanoTime() - until < 0) {
			Thread.sleep(25);
		}
		assertTrue(condition.getAsBoolean(), "Timed out waiting for foreground test state");
	}

	private static int run(ForegroundServer runner, Path dir, Path executable, Path model,
			PrintStream out, PrintStream err, String... options) {
		var args = new ArrayList<>(List.of("serve", "--llama-server", executable.toString(), "--model",
			model.toString()));
		args.addAll(List.of(options));
		return EngineCli.run(args.toArray(String[]::new), out, err, Map.of("TEST_KEY", KEY),
			new EngineManifest(2, "synthetic", "stub", "none", List.of()),
			new EngineSettings(EngineDefaults.DEFAULT_BASE_URL, null, dir.resolve("cache"),
				null, false, 15, 32768), PLATFORM,
			new NvidiaDriver.Probe(path -> false, command -> Optional.empty(),
				System.getProperty("os.name"), Map.of()), runner, TRUST_FIXTURE_ANCESTRY);
	}

	private static final class Invocation implements AutoCloseable {
		private final ByteArrayOutputStream out = new ByteArrayOutputStream();
		private final ByteArrayOutputStream err = new ByteArrayOutputStream();
		private final ForegroundServer runner;
		private final FutureTask<Integer> result;

		Invocation(ForegroundServer runner, Path dir, Path executable, Path model, String... options) {
			this(runner, (out, err) -> run(runner, dir, executable, model, out, err, options));
		}

		Invocation(ForegroundServer runner, java.util.function.ToIntBiFunction<PrintStream, PrintStream> run) {
			this.runner = runner;
			result = new FutureTask<>(() -> run.applyAsInt(
				new PrintStream(out, true, StandardCharsets.UTF_8),
				new PrintStream(err, true, StandardCharsets.UTF_8)));
			Thread.ofPlatform().daemon().start(result);
		}

		String stdout() {
			return out.toString(StandardCharsets.UTF_8);
		}

		String stderr() {
			return err.toString(StandardCharsets.UTF_8);
		}

		JsonObject ready() throws Exception {
			await(() -> stdout().lines().anyMatch(line -> line.startsWith("EBSIM_READY ") &&
				stdout().endsWith(System.lineSeparator())) || result.isDone());
			String line = stdout().lines().filter(item -> item.startsWith("EBSIM_READY ")).findFirst()
				.orElseThrow(() -> new AssertionError("No readiness record"));
			return JsonParser.parseString(line.substring("EBSIM_READY ".length())).getAsJsonObject();
		}

		int exit() throws Exception {
			return result.get(25, TimeUnit.SECONDS);
		}

		@Override
		public void close() throws Exception {
			runner.close();
			exit();
		}
	}

	public static final class Fork {
		public static void main(String[] args) {
			Path dir = Path.of(args[0]);
			var runner = new ForegroundServer(builder -> new FixtureProcess(
				startStubWithHelper(builder, dir, args[1], args[4]), dir.resolve("stub-helper.pid")),
				Duration.ofSeconds(30));
			System.exit(run(runner, dir, Path.of(args[2]), Path.of(args[3]), System.out, System.err,
				"--port", "auto", "--api-key", "generate"));
		}
	}
}
