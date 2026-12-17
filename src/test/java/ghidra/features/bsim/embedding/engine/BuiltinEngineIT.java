package ghidra.features.bsim.embedding.engine;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.net.InetSocketAddress;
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
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.CancellationException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import javax.swing.SwingUtilities;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.sun.net.httpserver.HttpServer;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfigService;
import ghidra.features.bsim.embedding.engine.ManifestFile.Kind;
import ghidra.features.bsim.embedding.engine.launcher.EngineLauncher;
import ghidra.features.bsim.embedding.engine.launcher.LaunchSpec;
import ghidra.features.bsim.embedding.engine.launcher.PortFile;
import ghidra.features.bsim.embedding.identity.FingerprintManifest;
import ghidra.features.bsim.embedding.identity.IdentityConsent;
import ghidra.features.bsim.embedding.identity.IdentityTestSupport;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;
import ghidra.features.bsim.embedding.ui.MemoryPreferences;
import ghidra.util.Msg;

class BuiltinEngineIT {
	private static final Clock CLOCK = Clock.systemUTC();
	private static final String TAG = "b-test";
	private static final Platform PLATFORM = new Platform("linux", "x64");
	private static final Duration WAIT = Duration.ofSeconds(25);
	private static final String TOKEN = UUID.randomUUID().toString();

	@Test
	void cleanerInAnotherJvmSkipsArtifactsBeforeStartMarker() throws Exception {
		BuiltinEngine client = client(false);
		EngineConfig config = config(client);
		Path model = cache.modelFile(manifest.modelId(), config.model().name());
		Files.createDirectories(model.getParent());
		Files.move(local.resolve(config.model().name()), model);
		Path version = cache.root().resolve("engine").resolve(TAG);
		var progress = new ProgressListener() {
			@Override
			public void progress(String file, long done, long total) {
				fail("Unexpected download");
			}

			@Override
			public void starting() {
				try {
					assertEquals(StartLock.State.NONE, StartLock.state(dir(config), CLOCK));
					assertFalse(ghidra.features.bsim.embedding.engine.launcher.AliveLock.launcherAlive(dir(config)));
					invokeCleaner(0);
					assertTrue(Files.isDirectory(version.resolve(config.build().id())));
					assertTrue(Files.isRegularFile(model));
				}
				catch (Exception e) {
					throw new AssertionError(e);
				}
			}
		};
		EngineEndpoint endpoint = client.ensureRunning(config, DownloadConsent.NEVER, progress, () -> false);
		assertEquals("CPU", endpoint.device());
		invokeCleaner(0);
		exitStub(endpoint);
		assertTrue(launchers.getFirst().waitFor(WAIT.toSeconds(), TimeUnit.SECONDS));
		invokeCleaner(-1);
		assertFalse(Files.exists(version.resolve(config.build().id())));
		assertFalse(Files.exists(model));
	}

	private void invokeCleaner(long expectedBytes) throws Exception {
		Path output = Files.createTempFile(tmp, "cleaner-", ".log");
		Process cleaner = new ProcessBuilder(java(), "-cp", System.getProperty("java.class.path"),
			CacheCleanerTest.CleanerMain.class.getName(), cache.root().toString(), Long.toString(expectedBytes))
			.redirectErrorStream(true).redirectOutput(output.toFile()).start();
		try {
			assertTrue(cleaner.waitFor(WAIT.toSeconds(), TimeUnit.SECONDS));
			assertEquals(0, cleaner.exitValue(), () -> {
				try {
					return Files.readString(output);
				}
				catch (IOException e) {
					throw new AssertionError(e);
				}
			});
		}
		finally {
			if (cleaner.isAlive()) {
				cleaner.destroyForcibly();
			}
			assertTrue(cleaner.waitFor(10, TimeUnit.SECONDS));
			assertFalse(cleaner.isAlive());
		}
	}

	@TempDir Path tmp;
	private EngineCache cache;
	private EngineSettings settings;
	private EngineManifest manifest;
	private Path local;
	private final HttpClient http = HttpClient.newHttpClient();
	private final List<Process> launchers = new CopyOnWriteArrayList<>();
	private final StubProcessCleanup processes = new StubProcessCleanup();
	private final AtomicInteger cudaStarts = new AtomicInteger();
	private final AtomicInteger cpuStarts = new AtomicInteger();
	private final CountDownLatch spawned = new CountDownLatch(1);
	private List<String> cudaOptions = List.of("-Dstub.device=CUDA0: Stub GPU");
	private List<String> cpuOptions = List.of("-Dstub.device=CPU");

	@BeforeEach
	void setup() throws Exception {
		tmp = tmp.toRealPath();
		cache = new EngineCache(tmp.resolve("cache with spaces é"));
		local = Files.createDirectory(tmp.resolve("local"));
		settings = new EngineSettings(EngineDefaults.DEFAULT_BASE_URL, local, cache.root(), null,
			false, 15, 32768);
		manifest = new EngineManifest(2, "test-model", TAG, "q8.gguf", List.of(
			pin("cpu.zip", Kind.SERVER, "", "cpu", zip("cpu")),
			pin("cuda.zip", Kind.SERVER, "", "cuda-test", zip("cuda")),
			pin("f16.gguf", Kind.MODEL, "F16", "", "F16 fixture".getBytes(UTF_8)),
			pin("q8.gguf", Kind.MODEL, "Q8_0", "", "Q8 fixture".getBytes(UTF_8))));
	}

	@AfterEach
	void stopOwnedProcesses() {
		processes.stopAndAssertExited();
	}

	@Test
	void cancellationAfterPublicationDetachesFromTheSharedLauncher() throws Exception {
		BuiltinEngine client = client(false);
		EngineConfig config = config(client);
		List<Process> started = new ArrayList<>();
		ProgressListener progress = new ProgressListener() {
			@Override
			public void progress(String name, long done, long total) {}

			@Override
			public void launcherStarted(Process launcher, Path runDir) {
				started.add(launcher);
			}
		};
		EngineEndpoint endpoint = client.ensureRunning(config, DownloadConsent.NEVER, progress, () -> false);
		assertEquals(1, started.size());
		started.clear();
		assertEquals(endpoint, client.ensureRunning(config, DownloadConsent.NEVER, progress, () -> false));
		assertTrue(started.isEmpty());

		Process launched = launchers.getFirst();
		EngineProcess.stopStartingLauncher(launched, dir(config));
		assertTrue(launched.isAlive());
		assertEquals(endpoint, start(client(false), config));
		assertEquals(200, request(endpoint, "/v1/models", "GET"));
	}

	@Test
	void startupCancellationSendsTheStopByteBeforeWithdrawingTheMarker() throws Exception {
		var cancelled = new AtomicBoolean();
		var stopped = new AtomicBoolean();
		BuiltinEngine client = client(false, run -> {
			cancelled.set(true);
			return new Process() {
				private final java.io.OutputStream command = new java.io.OutputStream() {
					@Override
					public void write(int value) throws IOException {
						assertEquals(EngineLauncher.STOP_REQUEST, value);
						assertEquals(StartLock.State.HELD, StartLock.state(run, CLOCK));
						stopped.set(true);
					}
				};

				@Override public java.io.OutputStream getOutputStream() { return command; }
				@Override public java.io.InputStream getInputStream() { return java.io.InputStream.nullInputStream(); }
				@Override public java.io.InputStream getErrorStream() { return getInputStream(); }
				@Override public int waitFor() { return 0; }
				@Override public boolean waitFor(long timeout, TimeUnit unit) { return stopped.get(); }
				@Override public int exitValue() { return 0; }
				@Override public boolean isAlive() { return !stopped.get(); }
				@Override public void destroy() { fail("Expected the private stop byte"); }
			};
		});
		EngineConfig config = config(client);
		assertThrows(CancellationException.class, () -> client.ensureRunning(config, DownloadConsent.NEVER,
			(file, received, bytes) -> {}, cancelled::get));
		assertTrue(stopped.get());
		assertEquals(StartLock.State.NONE, StartLock.state(dir(config), CLOCK));
	}

	@Test
	void markerCleanupErrorDoesNotDiscardThePublishedEndpoint() throws Exception {
		var launcher = new java.util.concurrent.atomic.AtomicReference<Process>();
		BuiltinEngine client = client(false, run -> {
			var process = spawn(run);
			launcher.set(process);
			return process;
		});
		EngineConfig config = config(client);
		var damagedMarker = new AtomicBoolean();
		EngineEndpoint endpoint = client.ensureRunning(config, DownloadConsent.NEVER,
			(file, received, bytes) -> {}, () -> {
				if (launcher.get() != null && damagedMarker.compareAndSet(false, true)) {
					Path run = dir(config);
					try {
						await(() -> PortFile.readLive(run.resolve(PortFile.FILE_NAME)).isPresent());
						Path marker = run.resolve("start.lock");
						Files.delete(marker);
						Files.createDirectory(marker);
					}
					catch (Exception e) {
						throw new AssertionError(e);
					}
				}
				return false;
			});
		assertTrue(damagedMarker.get());
		assertEquals("CPU", endpoint.device());
	}

	@Test
	void cancelledInteractiveDownloadDiscardsThePartialThroughBuiltinEngine() throws Exception {
		byte[] model = Files.readAllBytes(local.resolve("f16.gguf"));
		Files.delete(local.resolve("f16.gguf"));
		HttpServer mirror = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		mirror.createContext("/f16.gguf", exchange -> {
			try (exchange) {
				exchange.sendResponseHeaders(200, model.length);
				exchange.getResponseBody().write(model);
			}
		});
		mirror.start();
		try {
			settings = new EngineSettings("http://127.0.0.1:" + mirror.getAddress().getPort(), local,
				cache.root(), null, false, 15, 32768);
			BuiltinEngine client = client(false);
			AtomicBoolean cancelled = new AtomicBoolean();
			ProgressListener progress = new ProgressListener() {
				@Override
				public void progress(String name, long done, long total) {
					assertEquals("f16.gguf", name);
					if (done > 0) {
						cancelled.set(true);
					}
				}

				@Override
				public boolean keepPartialDownloadOnCancel() {
					return false;
				}
			};
			var config = config(client);
			assertThrows(CancellationException.class, () -> client.ensureRunning(config,
				(files, bytes) -> {
					try {
						Path version = cache.root().resolve("engine").resolve(TAG);
						Path target = cache.modelFile(manifest.modelId(), config.model().name());
						assertEquals(Boolean.TRUE, EngineFiles.tryLockedCreating(version, () ->
							EngineFiles.tryLockedCreating(target, () -> true)));
						return true;
					}
					catch (IOException e) {
						throw new AssertionError(e);
					}
				}, progress, cancelled::get));
			assertTrue(cancelled.get());
			assertTrue(launchers.isEmpty());
			try (var cached = Files.walk(cache.root())) {
				assertTrue(cached.noneMatch(path -> path.getFileName().toString().contains(".part")));
			}
		}
		finally {
			mirror.stop(0);
		}
	}

	@Test
	void artifactLocksAreReleasedWhileTheLauncherWaitsForReadiness() throws Exception {
		cpuOptions = List.of("-Dstub.device=CPU", "-Dstub.startDelayMillis=20000");
		BuiltinEngine client = client(false);
		EngineConfig config = config(client);
		var cancelled = new AtomicBoolean();
		ProgressListener progress = new ProgressListener() {
			@Override
			public void progress(String name, long done, long total) {}

			@Override
			public void launcherStarted(Process launcher, Path runDir) {
				// This test sends the startup stop request through the owned command pipe.
			}
		};
		try (var executor = Executors.newSingleThreadExecutor()) {
			var start = executor.submit(() -> client.ensureRunning(config, DownloadConsent.NEVER,
				progress, cancelled::get));
			try {
				await(() -> ghidra.features.bsim.embedding.engine.launcher.AliveLock.launcherAlive(dir(config)));
				Path version = cache.root().resolve("engine").resolve(TAG);
				Path model = cache.modelFile(manifest.modelId(), config.model().name());
				await(() -> {
					try {
						return Boolean.TRUE.equals(EngineFiles.tryLockedCreating(version,
							() -> EngineFiles.tryLockedCreating(model, () -> true)));
					}
					catch (IOException e) {
						throw new AssertionError(e);
					}
				}, Duration.ofSeconds(8));
				assertFalse(start.isDone());
				assertTrue(PortFile.readLive(dir(config).resolve(PortFile.FILE_NAME)).isEmpty());
			}
			finally {
				cancelled.set(true);
				assertThrows(java.util.concurrent.ExecutionException.class, () -> start.get(5, TimeUnit.SECONDS));
				if (!launchers.isEmpty()) {
					Process launcher = launchers.getFirst();
					EngineProcess.stopStartingLauncher(launcher, dir(config));
					assertFalse(launcher.isAlive());
				}
			}
		}
	}

	@Test
	void coldStartHashesEachLocalArtifactOnceBeforeUnpacking() throws Exception {
		var checksums = new AtomicInteger();
		var unpacking = new AtomicBoolean();
		var progress = new ProgressListener() {
			@Override public void progress(String name, long done, long total) {}
			@Override public void unpacking() { unpacking.set(true); }
			@Override public void starting() { unpacking.set(false); }
		};
		BuiltinEngine client = client(false, run -> {
			throw new IOException("stop before spawning");
		});
		IOException error = assertThrows(IOException.class, () -> client.ensureRunning(config(client),
			DownloadConsent.NEVER, progress, () -> {
				if (StackWalker.getInstance().walk(frames -> frames.anyMatch(frame ->
						(frame.getClassName().equals(Downloader.class.getName()) &&
							frame.getMethodName().equals("verifiedAttributes")) ||
						(frame.getClassName().equals(EngineFiles.class.getName() + "$LocalSnapshots") &&
							frame.getMethodName().equals("copy"))))) {
					assertFalse(unpacking.get(), "File verification still appeared as unpacking");
					checksums.incrementAndGet();
				}
				return false;
			}));
		assertTrue(error.getMessage().contains("launcher"), error::getMessage);
		assertEquals(2, checksums.get(), "one pass over the model and one over the archive");
	}

	@Test
	void competingMarkerDoesNotRepeatArtifactVerification() throws Exception {
		var competitor = new java.util.concurrent.atomic.AtomicReference<StartLock>();
		var timeReads = new AtomicInteger();
		var verificationPasses = new AtomicInteger();
		var startingPhases = new AtomicInteger();
		var progress = new ProgressListener() {
			@Override public void progress(String name, long done, long total) {}
			@Override public void starting() { startingPhases.incrementAndGet(); }
		};
		BuiltinEngine client = client(false, run -> {
			assertEquals(1, startingPhases.get());
			throw new IOException("stop before spawning");
		}, () -> {
			if (timeReads.incrementAndGet() == 2) {
				try {
					competitor.get().close();
				}
				catch (IOException e) {
					throw new AssertionError(e);
				}
			}
			return System.nanoTime();
		});
		EngineConfig config = config(client);
		try (var marker = StartLock.tryAcquire(dir(config), CLOCK).orElseThrow()) {
			competitor.set(marker);
			var error = assertThrows(IOException.class, () -> client.ensureRunning(config,
				DownloadConsent.NEVER, progress, () -> {
					if (StackWalker.getInstance().walk(frames -> frames.anyMatch(frame ->
							frame.getClassName().equals(Downloader.class.getName()) &&
								frame.getMethodName().equals("verifiedAttributes")))) {
						verificationPasses.incrementAndGet();
					}
					return false;
				}));
			assertTrue(error.getMessage().contains("launcher"), error::getMessage);
			assertEquals(1, verificationPasses.get());
		}
	}

	@Test
	void changedModelIsRefusedBeforeSpawning() throws Exception {
		BuiltinEngine client = client(false);
		var progress = new ProgressListener() {
			@Override public void progress(String name, long done, long total) {}
			@Override public void starting() {
				try {
					Files.writeString(local.resolve("f16.gguf"), "changed!!!!");
					Files.setLastModifiedTime(local.resolve("f16.gguf"),
						java.nio.file.attribute.FileTime.fromMillis(1));
				}
				catch (IOException e) {
					throw new AssertionError(e);
				}
			}
		};
		IOException error = assertThrows(IOException.class, () -> client.ensureRunning(config(client),
			DownloadConsent.NEVER, progress, () -> false));
		assertTrue(error.getMessage().contains("changed before launch"), error::getMessage);
		assertTrue(launchers.isEmpty());
	}

	@Test
	void startsAnEngineWhenNoneRuns() throws Exception {
		BuiltinEngine client = client(false);
		EngineConfig config = config(client);
		EngineEndpoint endpoint = start(client, config);
		assertEquals("CPU", endpoint.device());
		assertEquals(config.key(), endpoint.configKey());
		assertEquals(200, request(endpoint, "/v1/models", "GET"));
		assertFalse(endpoint.toString().contains(endpoint.key()));
		assertTrue(Files.isRegularFile(dir(config).resolve("launcher.log")));
	}

	@Test
	void secondClientReusesTheRunningEngine() throws Exception {
		BuiltinEngine first = client(false);
		EngineConfig config = config(first);
		EngineEndpoint endpoint = start(first, config);
		Files.delete(local.resolve("f16.gguf"));
		assertEquals(endpoint, start(client(false), config));
		assertEquals(1, cpuStarts.get());
	}

	@Test
	void savedIdleTimeoutTakesEffectOnTheNextLaunch() throws Exception {
		BuiltinEngine client = client(false);
		EngineConfig config = config(client);
		EngineEndpoint endpoint = start(client, config);
		Path portFile = dir(config).resolve(PortFile.FILE_NAME);
		Path launchSpec = dir(config).resolve(LaunchSpec.FILE_NAME);
		var first = PortFile.readLive(portFile).orElseThrow();
		assertEquals(15, first.idleMinutes());

		var saved = new EngineSettings(settings.baseUrl(), local, cache.root(), null, false, 30, 32768);
		var preferences = new MemoryPreferences();
		saved.save(preferences);
		BuiltinEngine refreshed = client.withSettings(EngineSettings.load(preferences), cache);
		assertEquals(endpoint, start(refreshed, config));
		var reused = PortFile.readLive(portFile).orElseThrow();
		assertEquals(first.launcherToken(), reused.launcherToken());
		assertEquals(15, reused.idleMinutes());
		assertEquals(900, LaunchSpec.read(launchSpec).idleSeconds());
		assertEquals(1, cpuStarts.get());

		exitStub(endpoint);
		assertTrue(launchers.getFirst().waitFor(WAIT.toSeconds(), TimeUnit.SECONDS));
		start(refreshed, config);
		var replacement = PortFile.readLive(portFile).orElseThrow();
		assertNotEquals(first.launcherToken(), replacement.launcherToken());
		assertEquals(30, replacement.idleMinutes());
		assertEquals(1800, LaunchSpec.read(launchSpec).idleSeconds());
		assertEquals(2, cpuStarts.get());
	}

	@Test
	void launcherSurvivesTheClientJvmExiting() throws Exception {
		BuiltinEngine client = client(false);
		EngineConfig config = config(client);
		Path runDir = dir(config);
		try (StartLock lock = StartLock.tryAcquire(runDir, CLOCK).orElseThrow()) {
			List<String> command = List.of(java(), processes.stopOption(tmp), "-Dstub.device=CPU",
				"-cp", classes(StubLlamaServer.class), StubLlamaServer.class.getName());
			new LaunchSpec(command, local.resolve("f16.gguf"), 32768, 2048, 2048, "on", false,
				"stub", 60, runDir, config.model().sha256(), config.build().id(), List.of())
				.write(runDir.resolve(LaunchSpec.FILE_NAME));
			processes.trackDetached(runDir);
			String classpath = classes(ReuseProbeMain.class) + File.pathSeparator + classes(EngineLauncher.class);
			Process starter = new ProcessBuilder(java(), "-Djava.awt.headless=true", "-cp", classpath,
				ReuseProbeMain.class.getName(),
				"--spawn", runDir.toString()).redirectError(ProcessBuilder.Redirect.INHERIT).start();
			try {
				assertTrue(starter.waitFor(10, TimeUnit.SECONDS));
				assertEquals(0, starter.exitValue());
				await(() -> PortFile.readLive(runDir.resolve(PortFile.FILE_NAME)).isPresent());
				assertEquals(200, request(client.running(config).orElseThrow(), "/v1/models", "GET"));
			}
			finally {
				if (starter.isAlive()) {
					starter.destroyForcibly();
				}
				assertTrue(starter.waitFor(5, TimeUnit.SECONDS));
			}
		}
	}

	@Test
	void reuseFromAnotherProcess() throws Exception {
		BuiltinEngine client = client(false);
		EngineConfig config = config(client);
		EngineEndpoint endpoint = start(client, config);
		String classpath = String.join(File.pathSeparator, List.of(classes(ReuseProbeMain.class),
			classes(EngineLauncher.class), classes(Msg.class)));
		Path output = tmp.resolve("reuse-output.txt");
		Process other = new ProcessBuilder(java(), "-Djava.awt.headless=true", "-cp", classpath,
			ReuseProbeMain.class.getName(),
			cache.root().toString(), config.model().name(), config.model().sha256(), config.tag())
			.redirectOutput(output.toFile()).redirectError(ProcessBuilder.Redirect.INHERIT).start();
		try {
			assertTrue(other.waitFor(WAIT.toSeconds(), TimeUnit.SECONDS));
			assertEquals(0, other.exitValue());
			assertEquals(Integer.toString(endpoint.baseUri().getPort()), Files.readString(output).strip());
		}
		finally {
			if (other.isAlive()) {
				other.destroyForcibly();
			}
			assertTrue(other.waitFor(5, TimeUnit.SECONDS), "Reuse probe JVM is still alive");
		}
	}

	@Test
	void concurrentStartsLaunchOneEngine() throws Exception {
		BuiltinEngine first = client(false);
		BuiltinEngine second = client(false);
		EngineConfig config = config(first);
		try (var workers = Executors.newFixedThreadPool(2)) {
			var one = workers.submit(() -> start(first, config));
			var two = workers.submit(() -> start(second, config));
			assertEquals(one.get(WAIT.toSeconds(), TimeUnit.SECONDS),
				two.get(WAIT.toSeconds(), TimeUnit.SECONDS));
		}
		assertEquals(1, portCount(config));
		assertEquals(1, cpuStarts.get());
	}

	@Test
	void neverSendsKeyToPortWhenAliveLockIsFree() throws Exception {
		BuiltinEngine client = client(false);
		EngineConfig config = config(client);
		Path runDir = Files.createDirectories(dir(config));
		AtomicInteger requests = new AtomicInteger();
		HttpServer unrelated = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		unrelated.createContext("/", exchange -> {
			requests.incrementAndGet();
			try (exchange) {
				exchange.sendResponseHeaders(200, -1);
			}
		});
		unrelated.start();
		try {
			Files.writeString(runDir.resolve("alive.lock"), TOKEN);
			PortFile.write(runDir.resolve(PortFile.FILE_NAME),
				new PortFile.Record(unrelated.getAddress().getPort(), "stale-key", config.model().name(),
					config.model().sha256(), config.build().id(), "CPU", 0, 15, TOKEN));
			assertTrue(client.running(config).isEmpty());
			assertNotEquals(unrelated.getAddress().getPort(), start(client, config).baseUri().getPort());
			assertEquals(0, requests.get());
		}
		finally {
			unrelated.stop(0);
		}
	}

	@Test
	void staleAfterRealLauncherIsKilled() throws Exception {
		BuiltinEngine client = client(false);
		EngineConfig config = config(client);
		EngineEndpoint first = start(client, config);
		Path portPath = dir(config).resolve(PortFile.FILE_NAME);
		PortFile.Record record = PortFile.readLive(portPath).orElseThrow();
		await(() -> Files.isRegularFile(dir(config).resolve(EngineLauncher.STATUS_FILE_NAME)));
		Process launcher = launchers.getFirst();
		launcher.destroyForcibly();
		assertTrue(launcher.waitFor(5, TimeUnit.SECONDS));
		assertEquals(record, PortFile.read(portPath).orElseThrow());
		Path requests = dir(config).resolve("stub-health-" + record.port());
		long before = Files.size(requests);
		assertTrue(client.running(config).isEmpty());
		assertNotEquals(first.baseUri(), start(client, config).baseUri());
		assertEquals(before, Files.size(requests));
		assertEquals(2, portCount(config));
		exitStub(first);
	}

	@Test
	void waiterDoesNotBreakAYoungLockDuringASlowStart() throws Exception {
		cpuOptions = List.of("-Dstub.startDelayMillis=5000", "-Dstub.device=CPU");
		BuiltinEngine first = client(false);
		EngineConfig config = config(first);
		try (var workers = Executors.newSingleThreadExecutor()) {
			var starter = workers.submit(() -> start(first, config));
			assertTrue(spawned.await(10, TimeUnit.SECONDS));
			assertEquals(StartLock.State.HELD, StartLock.state(dir(config), CLOCK));
			assertEquals(start(client(false), config), starter.get(WAIT.toSeconds(), TimeUnit.SECONDS));
		}
		assertEquals(1, portCount(config));
	}

	@Test
	void restartsAfterACrash() throws Exception {
		BuiltinEngine client = client(false);
		EngineConfig config = config(client);
		EngineEndpoint first = start(client, config);
		exitStub(first);
		assertTrue(launchers.getFirst().waitFor(10, TimeUnit.SECONDS));
		assertFalse(first.key().equals(start(client, config).key()));
		assertEquals(2, portCount(config));
	}

	@Test
	void unhealthyPortFileIsReplaced() throws Exception {
		BuiltinEngine client = client(false);
		EngineConfig config = config(client);
		EngineEndpoint first = start(client, config);
		Files.createFile(dir(config).resolve("stub-health-unresponsive"));
		assertTrue(client.running(config).isEmpty());
		try (var workers = Executors.newSingleThreadExecutor()) {
			var restart = workers.submit(() -> start(client, config));
			exitStub(first);
			assertTrue(launchers.getFirst().waitFor(10, TimeUnit.SECONDS));
			Files.delete(dir(config).resolve("stub-health-unresponsive"));
			assertFalse(first.key().equals(restart.get(WAIT.toSeconds(), TimeUnit.SECONDS).key()));
		}
		assertEquals(2, portCount(config));
	}

	@Test
	void portFileForAnotherModelIsNotReused() throws Exception {
		BuiltinEngine client = client(false);
		EngineConfig config = config(client);
		EngineEndpoint first = start(client, config);
		Path path = dir(config).resolve(PortFile.FILE_NAME);
		PortFile.Record record = PortFile.readLive(path).orElseThrow();
		PortFile.write(path, new PortFile.Record(record.port(), record.key(), record.modelFile(),
			"b".repeat(64), record.build(), record.device(), record.startedAtMillis(), record.idleMinutes(),
			record.launcherToken()));
		assertTrue(client.running(config).isEmpty());
		exitStub(first);
		assertTrue(launchers.getFirst().waitFor(10, TimeUnit.SECONDS));
		assertFalse(first.key().equals(start(client, config).key()));
	}

	@Test
	void configureBuiltinRecordsTheCpuFallbackQuant() throws Exception {
		cudaOptions = cudaStartupFailure();
		cpuOptions = List.of("-Dstub.device=CPU", "-Dstub.probeCount=16");
		BuiltinEngine client = client(true);
		String previousManifest = System.getProperty(FingerprintManifest.MANIFEST_PROPERTY);
		var probes = new ArrayList<String>();
		for (int i = 0; i < 16; i++) {
			probes.add("\"probe_" + i + "\"");
		}
		Path manifestFile = Files.writeString(tmp.resolve("fingerprint.json"), """
			{"schema_version":1,"model":{"id":"%s","dimension":4},
			 "fingerprint":{"probes":[%s],"vectors":[%s[1,0,0,0]],"threshold":0.999}}
			""".formatted(EngineDefaults.MODEL_ALIAS, String.join(",", probes), "[1,0,0,0],".repeat(15)));
		IdentityTestSupport.useManifest(manifestFile);
		try {
			EngineEndpoint endpoint = start(client, client.defaultConfig());
			var database = EmbeddingDatabaseConfigService.configureBuiltin(
				tmp.resolve("db"), endpoint, IdentityConsent.DENY);
			assertEquals("ebsim-builtin:F16/c32768", database.serverAddress());
			assertEquals(database.serverAddress(),
				LocalEmbeddingBsimStore.readMetadata(database.directory()).serverAddress());
		}
		finally {
			IdentityTestSupport.reset();
			if (previousManifest != null) {
				System.setProperty(FingerprintManifest.MANIFEST_PROPERTY, previousManifest);
			}
		}
	}

	@Test
	void cudaFailureFallsBackToCpuOnceWithReason() throws Exception {
		cudaOptions = cudaStartupFailure();
		BuiltinEngine client = client(true);
		EngineConfig cuda = config(client);
		assertEquals("Q8_0", cuda.model().quant());
		EngineEndpoint first = start(client, cuda);
		assertEquals("CPU", first.device());
		assertTrue(first.configKey().contains("-F16-"));
		assertTrue(client.fallbackReason().orElseThrow().contains("code 4"));
		assertTrue(client.fallbackReason().orElseThrow().contains("insufficient memory"));
		assertEquals(first, start(client, cuda));
		assertEquals(cuda, config(client));
		assertEquals(1, cudaStarts.get());
		assertEquals(1, cpuStarts.get());
		var nextSettings = new EngineSettings(settings.baseUrl(), local, cache.root(), null, false, 20, 8192);
		BuiltinEngine refreshed = client.withSettings(nextSettings, cache);
		assertEquals(client.fallbackReason(), refreshed.fallbackReason());
		assertEquals("CPU", start(refreshed, refreshed.configFor(null, 8192)).device());
		assertEquals(1, cudaStarts.get());
		cudaOptions = List.of("-Dstub.device=CUDA0: Stub GPU");
		assertEquals("CUDA0: Stub GPU", start(client(true), cuda).device());
		assertEquals(cuda, config(client));
		assertEquals("CUDA0: Stub GPU", start(client, cuda).device());
	}

	@Test
	void unrelatedCudaStartupFailureDoesNotFallBack() throws Exception {
		cudaOptions = List.of("-Dstub.device=CUDA0: Stub GPU", "-Dstub.failStart=true",
			"-Dstub.startError=model file contains CUDA error: out of memory");
		BuiltinEngine client = client(true);
		IOException failure = assertThrows(IOException.class, () -> start(client, config(client)));
		assertTrue(failure.getMessage().contains("code 4"));
		assertTrue(client.fallbackReason().isEmpty());
		assertEquals(0, cpuStarts.get());
	}

	@Test
	void launcherSpawnFailureDoesNotFallBack() throws Exception {
		IOException spawnFailure = new IOException("synthetic spawn failure");
		BuiltinEngine client = client(true, dir -> { throw spawnFailure; });
		IOException failure = assertThrows(IOException.class, () -> start(client, config(client)));
		assertTrue(failure.getMessage().contains("Could not start the built-in engine launcher"));
		assertTrue(failure.getMessage().contains("IOException"));
		assertFalse(failure.getMessage().contains("synthetic spawn failure"));
		assertFalse(failure.getMessage().contains("launcher.log"));
		assertSame(spawnFailure, failure.getCause());
		assertTrue(client.fallbackReason().isEmpty());
	}

	@Test
	void startLockFailureKeepsTheFilesystemExceptionWithoutALauncherLog() throws Exception {
		BuiltinEngine client = client(false);
		EngineConfig config = config(client);
		Path run = dir(config);
		Files.createDirectories(run);
		Files.createDirectory(run.resolve("start.guard"));
		var failure = assertThrows(java.nio.file.FileAlreadyExistsException.class, () -> start(client, config));
		assertFalse(failure.getMessage().contains("launcher.log"));
		assertEquals(0, cpuStarts.get());
	}

	@Test
	void spawnedLauncherGetsAFullStartupWindowOfItsOwn() throws Exception {
		AtomicLong elapsed = new AtomicLong();
		BuiltinEngine client = client(false, dir -> {
			Process process = spawn(dir);
			elapsed.set(Duration.ofMinutes(2).toNanos());
			return process;
		}, () -> System.nanoTime() + elapsed.get());
		assertEquals("CPU", start(client, config(client)).device());
	}

	@Test
	void cudaStartupTimeoutDoesNotFallBack() throws Exception {
		AtomicInteger afterSpawn = new AtomicInteger();
		BuiltinEngine client = client(true, this::spawn, () ->
			spawned.getCount() == 0 && afterSpawn.getAndIncrement() > 0
				? Duration.ofMinutes(2).toNanos() : 0L);
		cudaOptions = List.of("-Dstub.device=CUDA0: Stub GPU", "-Dstub.startDelayMillis=5000");
		IOException failure = assertThrows(IOException.class, () -> start(client, config(client)));
		assertTrue(failure.getMessage().contains("Timed out waiting for the built-in engine to start"));
		assertTrue(failure.getMessage().contains(dir(config(client)).resolve("launcher.log").toString()));
		assertTrue(client.fallbackReason().isEmpty());
		assertEquals(0, cpuStarts.get());
	}

	@Test
	void launcherReportedTimeoutKeepsItsReasonWithoutFallingBack() throws Exception {
		BuiltinEngine client = client(true, dir -> {
			Process process = new ProcessBuilder(java(), "-cp", classes(ReuseProbeMain.class),
				ReuseProbeMain.class.getName(), "--timeout", dir.toString()).start();
			return processes.track(process, dir);
		});
		IOException failure = assertThrows(IOException.class, () -> start(client, config(client)));
		assertTrue(failure.getMessage().contains("timed out before readiness"));
		assertTrue(failure.getMessage().contains(dir(config(client)).resolve("launcher.log").toString()));
		assertTrue(client.fallbackReason().isEmpty());
	}

	@Test
	void cudaStartLockTimeoutDoesNotFallBack() throws Exception {
		AtomicInteger readings = new AtomicInteger();
		BuiltinEngine client = client(true, this::spawn, () ->
			readings.getAndIncrement() == 0 ? 0L : Duration.ofMinutes(5).toNanos());
		EngineConfig config = config(client);
		try (StartLock held = StartLock.tryAcquire(dir(config), CLOCK).orElseThrow()) {
			IOException failure = assertThrows(IOException.class, () -> start(client, config));
			assertTrue(failure.getMessage().contains("Timed out waiting for the built-in engine start lock"));
		}
		assertTrue(client.fallbackReason().isEmpty());
		assertTrue(launchers.isEmpty());
	}

	@Test
	void oldCudaLauncherTimeoutDoesNotFallBack() throws Exception {
		BuiltinEngine first = client(true);
		EngineConfig config = config(first);
		start(first, config);
		Files.createFile(dir(config).resolve("stub-fail-health"));
		AtomicInteger readings = new AtomicInteger();
		BuiltinEngine waiter = client(true, this::spawn, () ->
			readings.getAndIncrement() < 2 ? 0L : EngineDefaults.START_TIMEOUT.toNanos());
		IOException failure = assertThrows(IOException.class, () -> start(waiter, config));
		assertTrue(failure.getMessage().contains("still holds its run folder"));
		assertTrue(waiter.fallbackReason().isEmpty());
		assertTrue(launchers.getFirst().isAlive());
		assertEquals(1, cudaStarts.get());
	}

	@Test
	void unresponsiveCudaEngineGivesRecoveryHintWithoutFallingBack() throws Exception {
		BuiltinEngine client = client(true);
		EngineConfig cuda = config(client);
		start(client, cuda);
		Path status = dir(cuda).resolve(EngineLauncher.STATUS_FILE_NAME);
		await(() -> Files.isRegularFile(status));
		Files.createFile(dir(cuda).resolve("stub-fail-health"));
		String token = PortFile.readLive(dir(cuda).resolve(PortFile.FILE_NAME)).orElseThrow().launcherToken();
		writeStatus(status, token);
		IOException failure = assertThrows(IOException.class, () -> start(client, cuda));
		assertTrue(failure.getMessage().contains("stop the model server"));
		assertTrue(client.fallbackReason().isEmpty());
		assertTrue(launchers.getFirst().isAlive());
		assertEquals(0, cpuStarts.get());
	}

	@Test
	void retriesATransientCudaDeviceProbe() throws Exception {
		Path marker = tmp.resolve("device-probes");
		cudaOptions = List.of("-Dstub.device=CUDA0: Stub GPU", "-Dstub.failDeviceProbeOnce=true",
			"-Dstub.deviceProbeMarker=" + marker);
		BuiltinEngine client = client(true);
		assertEquals("CUDA0: Stub GPU", start(client, config(client)).device());
		assertEquals(2, Files.readAllLines(marker).size());
		assertTrue(client.fallbackReason().isEmpty());
	}

	@Test
	void reportsCudaFromTheStartupLogWhenTheDeviceProbeTimesOut() throws Exception {
		Path marker = tmp.resolve("device-probes");
		cudaOptions = List.of("-Dstub.timeoutDeviceProbeOnce=true", "-Dstub.failDeviceProbe=true",
			"-Dstub.deviceProbeMarker=" + marker, "-Dstub.startupDevice=CUDA0: Stub GPU");
		BuiltinEngine client = client(true);
		EngineConfig config = config(client);
		EngineEndpoint endpoint = start(client, config);
		assertEquals("CUDA0: Stub GPU", endpoint.device());
		assertEquals(config.key(), endpoint.configKey());
		assertEquals(endpoint, start(client, config));
		assertEquals(2, Files.readAllLines(marker).size());
		assertTrue(client.fallbackReason().isEmpty());
	}

	@Test
	void explicitAndDefaultQuantIdentifyTheSameEngine() throws Exception {
		BuiltinEngine client = client(false);
		EngineConfig explicit = client.configFor("F16", 32768);
		assertEquals(explicit, config(client));
		assertEquals(explicit.hashCode(), config(client).hashCode());
	}

	@Test
	void rejectsConfigSelectionAndStartupOnTheEventDispatchThread() throws Exception {
		BuiltinEngine client = client(false);
		EngineConfig config = config(client);
		SwingUtilities.invokeAndWait(() -> {
			assertThrows(IllegalStateException.class, () -> config(client));
			assertThrows(IllegalStateException.class, () -> start(client, config));
		});
		assertTrue(launchers.isEmpty());
	}

	@Test
	void cudaWithoutADeviceFallsBackToCpu() throws Exception {
		cudaOptions = List.of("-Dstub.device=CPU");
		BuiltinEngine client = client(true);
		EngineConfig cuda = config(client);
		assertEquals("CPU", start(client, cuda).device());
		assertTrue(client.fallbackReason().orElseThrow().contains("CUDA device"));
		assertFalse(Files.exists(dir(cuda).resolve("stub-ports.txt")));
		assertEquals(1, cudaStarts.get());
		assertEquals(1, cpuStarts.get());
	}

	@Test
	void cpuFailureAfterFallbackIsReportedNotRetried() throws Exception {
		cudaOptions = List.of("-Dstub.device=CUDA0: Stub GPU", "-Dstub.failStart=true",
			"-Dstub.startError=ggml_cuda_init: failed to initialize CUDA: CUDA driver version is insufficient for CUDA runtime version");
		cpuOptions = List.of("-Dstub.failStart=true", "-Dstub.device=CPU");
		BuiltinEngine client = client(true);
		IOException failure = assertThrows(IOException.class, () -> start(client, config(client)));
		assertTrue(failure.getMessage().contains("code 4"));
		assertTrue(client.fallbackReason().orElseThrow().contains("CUDA runtime error"));
		assertEquals(1, cudaStarts.get());
		assertEquals(1, cpuStarts.get());
	}

	@Test
	void newSettingsStartASecondEngineAndLeaveTheFirstRunning() throws Exception {
		BuiltinEngine client = client(false);
		EngineConfig original = config(client);
		EngineEndpoint first = start(client, original);
		EngineEndpoint second = start(client, client.configFor("F16", 8192));
		assertNotEquals(first.baseUri(), second.baseUri());
		assertEquals(first, client.running(original).orElseThrow());
		assertEquals(200, request(first, "/v1/models", "GET"));
	}

	@Test
	void statusFlagsAreBoundToTheLiveLauncherToken() throws Exception {
		BuiltinEngine client = client(false);
		EngineConfig config = config(client);
		start(client, config);
		Path runDir = dir(config);
		Path status = runDir.resolve(EngineLauncher.STATUS_FILE_NAME);
		await(() -> Files.isRegularFile(status));
		String current = PortFile.readLive(runDir.resolve(PortFile.FILE_NAME)).orElseThrow().launcherToken();
		writeStatus(status, TOKEN);
		assertEquals(new BuiltinEngine.LauncherStatus(false, false), client.status(config).orElseThrow());
		writeStatus(status, current);
		assertEquals(new BuiltinEngine.LauncherStatus(true, true), client.status(config).orElseThrow());
	}

	private static void writeStatus(Path path, String token) throws IOException {
		Properties flags = new Properties();
		flags.setProperty("launcherToken", token);
		flags.setProperty("idleStopUnavailable", "true");
		flags.setProperty("unresponsive", "true");
		try (var writer = Files.newBufferedWriter(path)) {
			flags.store(writer, null);
		}
	}

	private static void await(BooleanSupplier condition) throws InterruptedException {
		await(condition, WAIT);
	}

	private static void await(BooleanSupplier condition, Duration timeout) throws InterruptedException {
		long start = System.nanoTime();
		while (!condition.getAsBoolean() && System.nanoTime() - start < timeout.toNanos()) {
			Thread.sleep(25);
		}
		assertTrue(condition.getAsBoolean(), "Timed out waiting for test condition");
	}

	private BuiltinEngine client(boolean cuda) {
		return client(cuda, this::spawn);
	}

	private BuiltinEngine client(boolean cuda, LauncherSpawner spawner) {
		return client(cuda, spawner, System::nanoTime);
	}

	private BuiltinEngine client(boolean cuda, LauncherSpawner spawner, LongSupplier nanoTime) {
		var nvidia = new NvidiaDriver.Probe(path -> cuda, args -> Optional.empty(), "Linux", Map.of());
		return new BuiltinEngine(settings, cache, manifest, PLATFORM, nvidia, CLOCK, spawner, http, nanoTime);
	}

	private static List<String> cudaStartupFailure() {
		return List.of("-Dstub.device=CUDA0: Stub GPU", "-Dstub.failStart=true",
			"-Dstub.startError=ggml_backend_cuda_buffer_type_alloc_buffer: allocating 512.00 MiB on device 0: cudaMalloc failed: out of memory");
	}

	private Process spawn(Path runDir) throws IOException {
		Path specFile = runDir.resolve(LaunchSpec.FILE_NAME);
		LaunchSpec spec = LaunchSpec.read(specFile);
		boolean cuda = spec.build().contains("-cuda-");
		(cuda ? cudaStarts : cpuStarts).incrementAndGet();
		List<String> command = new ArrayList<>(List.of(java()));
		command.add(processes.stopOption(tmp));
		command.addAll(cuda ? cudaOptions : cpuOptions);
		command.addAll(List.of("-Dstub.allowExit=true", "-Dstub.recordHealth=true", "-cp",
			classes(StubLlamaServer.class), StubLlamaServer.class.getName()));
		new LaunchSpec(command, spec.modelPath(), spec.contextTokens(), spec.batch(), spec.ubatch(),
			spec.flashAttn(), spec.cpuOnly(), spec.alias(), spec.idleSeconds(), runDir,
			spec.modelSha256(), spec.build(), spec.partFolders(), spec.cudaRequired()).write(specFile);
		Process launcher = processes.track(EngineProcess.spawnLauncher(runDir), runDir);
		launchers.add(launcher);
		spawned.countDown();
		return launcher;
	}

	private static EngineConfig config(BuiltinEngine client) throws IOException {
		return client.configFor(null, 32768);
	}

	private static EngineEndpoint start(BuiltinEngine client, EngineConfig config) throws IOException {
		return client.ensureRunning(config, DownloadConsent.NEVER, (file, done, total) -> {}, () -> false);
	}

	private int portCount(EngineConfig config) throws IOException {
		return Files.readAllLines(dir(config).resolve("stub-ports.txt")).size();
	}

	private Path dir(EngineConfig config) {
		return cache.runDir(config.key());
	}

	private void exitStub(EngineEndpoint endpoint) throws Exception {
		assertEquals(200, request(endpoint, "/test/exit", "POST"));
	}

	private int request(EngineEndpoint endpoint, String path, String method) throws Exception {
		var request = HttpRequest.newBuilder(endpoint.baseUri().resolve(path)).timeout(Duration.ofSeconds(3))
			.header("Authorization", "Bearer " + endpoint.key())
			.method(method, HttpRequest.BodyPublishers.noBody()).build();
		return http.send(request, HttpResponse.BodyHandlers.discarding()).statusCode();
	}

	private ManifestFile pin(String name, Kind kind, String quant, String variant, byte[] data)
			throws Exception {
		Files.write(local.resolve(name), data);
		String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
		return new ManifestFile(name, kind, kind == Kind.SERVER ? "zip" : "gguf", quant,
			data.length, sha, "linux", "x64", variant, List.of());
	}

	private static byte[] zip(String content) throws IOException {
		var bytes = new ByteArrayOutputStream();
		try (var archive = new ZipOutputStream(bytes)) {
			archive.putNextEntry(new ZipEntry("server/llama-server"));
			archive.write(content.getBytes(UTF_8));
		}
		return bytes.toByteArray();
	}

	private static String classes(Class<?> type) {
		try {
			return Path.of(type.getProtectionDomain().getCodeSource().getLocation().toURI()).toString();
		}
		catch (java.net.URISyntaxException e) {
			throw new IllegalArgumentException(e);
		}
	}

	private static String java() {
		String executable = isWindows() ? "java.exe" : "java";
		return Path.of(System.getProperty("java.home"), "bin", executable).toString();
	}

	private static boolean isWindows() {
		return System.getProperty("os.name").startsWith("Windows");
	}
}
