package ghidra.features.bsim.embedding.engine.launcher;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ghidra.features.bsim.embedding.engine.EngineCache;
import ghidra.features.bsim.embedding.engine.EngineStop;
import ghidra.features.bsim.embedding.engine.StartLock;
import ghidra.features.bsim.embedding.engine.StubLlamaServer;
import ghidra.features.bsim.embedding.engine.StubProcessCleanup;

class EngineLauncherIT {
	private static final String SHA = "a".repeat(64);
	private static final String BUILD = "stub-cpu";
	private static final Duration WAIT = Duration.ofSeconds(18);
	private static final Duration TEST_HEALTH_WINDOW = Duration.ofSeconds(5);
	private final StubProcessCleanup processes = new StubProcessCleanup();
	private final HttpClient client = HttpClient.newHttpClient();

	@TempDir
	Path dir;

	@AfterEach
	void stopLaunchers() {
		processes.stopAndAssertExited();
	}

	@Test
	void startsTheStubAndWritesAnOwnerOnlyPortFile() throws Exception {
		LaunchSpec spec = spec(dir, 30, false, List.of(), "-Dstub.device=CPU",
			"-Dstub.startupDevice=MTL0: Apple M4 Pro");
		Process launcher = start(spec);
		PortFile.Record record = ready(dir);
		assertTrue(record.matchesArtifacts("synthetic.gguf", SHA, BUILD));
		assertEquals("MTL0: Apple M4 Pro", record.device());
		assertEquals(32, java.util.Base64.getUrlDecoder().decode(record.key()).length);
		assertEquals(200, request(record, "/v1/embeddings", true, "POST"));
		Path file = portFile(dir);
		if (Files.getFileAttributeView(file, PosixFileAttributeView.class) != null) {
			assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(file));
		}
		else {
			var acl = Files.getFileAttributeView(file, AclFileAttributeView.class);
			assertEquals(1, acl.getAcl().size());
			assertEquals(acl.getOwner(), acl.getAcl().getFirst().principal());
		}
		assertEquals(spec.serverArgs(record.port()).subList(spec.serverCommand().size(),
			spec.serverArgs(record.port()).size()), Files.readAllLines(dir.resolve("stub-argv.txt")));
		await(() -> Files.exists(dir.resolve("status.properties")));
		Properties status = new Properties();
		try (var reader = Files.newBufferedReader(dir.resolve("status.properties"))) {
			status.load(reader);
		}
		assertEquals("running", status.getProperty("state"));
		long rss = Long.parseLong(status.getProperty("rssBytes"));
		if (isWindows() || canReadRss(launcher)) {
			assertTrue(rss > 0);
		}
		else {
			assertEquals(-1, rss);
		}
	}

	private static boolean canReadRss(Process process) throws InterruptedException {
		try {
			Process probe = new ProcessBuilder("ps", "-o", "rss=", "-p", Long.toString(process.pid()))
				.redirectOutput(ProcessBuilder.Redirect.DISCARD)
				.redirectError(ProcessBuilder.Redirect.DISCARD).start();
			return probe.waitFor() == 0;
		}
		catch (IOException e) {
			return false;
		}
	}

	@Test
	void keyIsNeverOnTheCommandLine() throws Exception {
		start(spec(dir, 30, false, List.of()));
		String key = ready(dir).key();
		for (String file : List.of("stub-argv.txt", "launch.properties", "launcher.log",
				"engine.log", "server-output.log")) {
			assertFalse(Files.readString(dir.resolve(file)).contains(key), file);
		}
	}

	@Test
	void requestsWithoutTheKeyAreRefused() throws Exception {
		start(spec(dir, 30, false, List.of()));
		PortFile.Record record = ready(dir);
		assertEquals(200, request(record, "/health", false, "GET"));
		for (String route : List.of("/v1/models", "/v1/embeddings", "/metrics")) {
			assertEquals(401, request(record, route, false, "GET"));
		}
		assertEquals(200, request(record, "/v1/models", true, "GET"));
	}

	@Test
	void listensOnLoopbackOnly() throws Exception {
		start(spec(dir, 30, false, List.of()));
		ready(dir);
		assertEquals("127.0.0.1", Files.readString(dir.resolve("stub-bound.txt")));
	}

	@Test
	void stopsTheStubAfterIdleAndRemovesThePortFile() throws Exception {
		Process launcher = start(spec(dir, 2, false, List.of()));
		ready(dir);
		assertExit(launcher, 0);
		assertFalse(Files.exists(portFile(dir)));
		assertTrue(Files.readString(dir.resolve("launcher.log")).contains("after a deliberate stop"));
	}

	@Test
	void stopsOnlyTheSelectedDetachedGeneration() throws Exception {
		var cache = new EngineCache(dir.toRealPath());
		assumeTrue(EngineStop.supported(cache));
		Path selected = cache.runDir("selected");
		Path other = cache.runDir("other");
		Process launcher = start(spec(selected, 600, false, List.of()));
		Process otherLauncher = start(spec(other, 600, false, List.of()));
		launcher.getOutputStream().close();
		var record = ready(selected);
		var otherRecord = ready(other);
		// Model a launcher that published before stop capability existed.
		PortFile.write(portFile(other), new PortFile.Record(otherRecord.port(), otherRecord.key(),
			otherRecord.modelFile(), otherRecord.modelSha256(), otherRecord.build(),
			otherRecord.device(), otherRecord.startedAtMillis(), otherRecord.idleMinutes(),
			otherRecord.launcherToken()));
		assertEquals(EngineStop.Result.STALE, EngineStop.request(cache,
			new EngineStop.Target("other", otherRecord.launcherToken())));
		assertFalse(Files.exists(other.resolve("stop.request")));
		assertTrue(record.stopSupported());
		Path failHealth = Files.writeString(selected.resolve("stub-fail-health"), "");
		assertEquals(503, request(record, "/health", false, "GET"));
		var stale = new EngineStop.Target("selected", java.util.UUID.randomUUID().toString());
		assertEquals(EngineStop.Result.STALE, EngineStop.request(cache, stale));
		assertTrue(launcher.isAlive());
		var target = new EngineStop.Target("selected", record.launcherToken());
		assertEquals(EngineStop.Result.REQUESTED, EngineStop.request(cache, target));
		assertExit(launcher, 0);
		assertTrue(Files.readString(selected.resolve("launcher.log")).contains("after a deliberate stop"));
		assertFalse(Files.exists(portFile(selected)));
		assertFalse(AliveLock.launcherAlive(selected));
		PortFile.write(portFile(selected), record);
		assertEquals(EngineStop.Result.STALE, EngineStop.request(cache, target));
		assertFalse(Files.exists(selected.resolve("stop.request")));
		assertTrue(otherLauncher.isAlive());
		assertTrue(PortFile.readLive(portFile(other)).isPresent());

		Files.delete(failHealth);
		Process replacement = start(spec(selected, 600, false, List.of()));
		assertNotEquals(target.launcherToken(), ready(selected).launcherToken());
		assertEquals(EngineStop.Result.STALE, EngineStop.request(cache, target));
		assertTrue(replacement.isAlive());
		assertFalse(Files.exists(selected.resolve("stop.request")));
		assertFalse(Files.exists(other.resolve("stop.request")));
	}

	@Test
	void manualStopWithdrawsPortWhileTheOwnerWaitsForItsChild() throws Exception {
		// Windows Process.destroy skips the stub's shutdown hook.
		assumeTrue(!isWindows());
		var cache = new EngineCache(dir.toRealPath());
		assumeTrue(EngineStop.supported(cache));
		Path run = cache.runDir("selected");
		Process launcher = start(spec(run, 600, false, List.of(), "-Dstub.stopDelayMillis=2500"));
		var target = new EngineStop.Target("selected", ready(run).launcherToken());
		assertEquals(EngineStop.Result.REQUESTED, EngineStop.request(cache, target));
		await(() -> Files.exists(run.resolve("stub-stopping")));
		assertFalse(Files.exists(portFile(run)));
		assertTrue(Files.readString(run.resolve(EngineLauncher.STATUS_FILE_NAME)).contains("state=stopping\n"));
		assertEquals(EngineStop.Observation.WAITING, EngineStop.observe(cache, target));
		assertExit(launcher, 0);
		assertEquals(EngineStop.Observation.CONFIRMED, EngineStop.observe(cache, target));
		assertFalse(Files.exists(run.resolve("stop.request")));
	}

	@Test
	void stopAcceptedDuringFinalIdleCheckPublishesCompletion() throws Exception {
		var cache = new EngineCache(dir.toRealPath());
		assumeTrue(EngineStop.supported(cache));
		Path run = cache.runDir("selected");
		Process launcher = start(spec(run, 2, false, List.of(), "-Dstub.holdIdleConfirmation=true"));
		var target = new EngineStop.Target("selected", ready(run).launcherToken());
		try {
			await(() -> Files.exists(run.resolve("stub-idle-confirmation")));
			assertEquals(EngineStop.Result.REQUESTED, EngineStop.request(cache, target));
		}
		finally {
			Files.writeString(run.resolve("stub-release-idle-confirmation"), "");
		}
		assertExit(launcher, 0);
		assertFalse(Files.exists(portFile(run)));
		assertEquals(EngineStop.Observation.CONFIRMED, EngineStop.observe(cache, target));
	}

	@Test
	void activityDuringTheStopCheckKeepsItRunning() throws Exception {
		Process launcher = start(spec(dir, 2, false, List.of(), "-Dstub.activityOnStop=true"));
		PortFile.Record record = ready(dir);
		await(() -> Files.exists(dir.resolve("stub-stop-activity")));
		assertEquals("true", Files.readString(dir.resolve("stub-stop-activity")));
		assertEquals(record, ready(dir));
		assertTrue(launcher.isAlive());
		assertExit(launcher, 0);
		assertFalse(Files.exists(portFile(dir)));
	}

	@ParameterizedTest
	@ValueSource(ints = {0, 6})
	void logsTheChildExitAndRemovesThePortFile(int code) throws Exception {
		Process launcher = start(spec(dir, 30, false, List.of(), "-Dstub.allowExit=true",
			"-Dstub.exitCode=" + code));
		assertEquals(200, request(ready(dir), "/test/exit", true, "POST"));
		assertExit(launcher, 0);
		assertFalse(Files.exists(portFile(dir)));
		List<String> lines = Files.readAllLines(dir.resolve("launcher.log"));
		assertEquals(1, lines.stream().filter(line -> line.contains("exited with code " + code)).count());
		assertFalse(lines.stream().anyMatch(line -> line.contains("deliberate stop")));
	}

	@Test
	void healthyServerSurvivesFailedMetrics() throws Exception {
		Process launcher = start(spec(dir, 4, false, List.of(), "-Dstub.failMetrics=true"));
		PortFile.Record record = ready(dir);
		assertFalse(launcher.waitFor(7, TimeUnit.SECONDS));
		assertEquals(200, request(record, "/health", false, "GET"));
		Properties status = status();
		assertEquals("true", status.getProperty("idleStopUnavailable"));
		assertEquals(record.launcherToken(), status.getProperty("launcherToken"));
		assertEquals(1, Files.readAllLines(dir.resolve("launcher.log")).stream()
			.filter(line -> line.contains("Idle stop unavailable")).count());
	}

	@Test
	void busyServerSurvivesSlowMetrics() throws Exception {
		Process launcher = start(spec(dir, 2, false, List.of(), "-Dstub.processing=true"));
		PortFile.Record record = ready(dir);
		await(() -> Files.exists(dir.resolve("status.properties")));
		Files.createFile(dir.resolve("stub-slow-metrics"));
		Path responses = dir.resolve("stub-slow-metrics-done");
		await(() -> lineCount(responses) >= 3);
		assertTrue(launcher.isAlive());
		assertEquals("false", status().getProperty("idleStopUnavailable"));
		assertEquals(record, PortFile.readLive(portFile(dir)).orElseThrow());
		assertEquals(200, request(record, "/v1/models", true, "GET"));
	}

	@Test
	void reportsUnresponsiveHealthWhileMetricsKeepConfirmingIdle() throws Exception {
		Process launcher = startWithShortHealthWindow(spec(dir, 8, false, List.of()));
		await(() -> Files.exists(dir.resolve("status.properties")));
		Files.createFile(dir.resolve("stub-health-unresponsive"));
		await(() -> Files.exists(dir.resolve("stub-health-failed")));
		assertFalse(launcher.waitFor(TEST_HEALTH_WINDOW.minusSeconds(1).toMillis(), TimeUnit.MILLISECONDS));
		assertTrue(PortFile.readLive(portFile(dir)).isPresent());
		await(() -> statusFlag("unresponsive"));
		assertTrue(launcher.isAlive());
		assertTrue(PortFile.readLive(portFile(dir)).isPresent());
		Files.delete(dir.resolve("stub-health-unresponsive"));
		await(() -> !statusFlag("unresponsive"));
	}

	@ParameterizedTest
	@ValueSource(strings = {"idle", "busy", "never sampled"})
	void inFlightRequestSurvivesWhenMetricsAndHealthBothTimeOut(String initialMetrics) throws Exception {
		Process launcher = startWithShortHealthWindow(spec(dir, 4, false, List.of(),
			"-Dstub.wedgeDuringEmbedding=true", "-Dstub.processing=" + initialMetrics.equals("busy"),
			"-Dstub.failMetrics=" + initialMetrics.equals("never sampled")));
		PortFile.Record record = ready(dir);
		await(() -> Files.exists(dir.resolve("status.properties")));
		var embedding = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + record.port() + "/v1/embeddings"))
			.header("Authorization", "Bearer " + record.key()).POST(HttpRequest.BodyPublishers.noBody())
			.build();
		var response = client.sendAsync(embedding, HttpResponse.BodyHandlers.discarding());
		try {
			await(() -> Files.exists(dir.resolve("stub-unresponsive")));
			await(() -> lineCount(dir.resolve("stub-health-failed")) >= 3);
			assertTrue(launcher.isAlive());
			assertFalse(response.isDone());
			assertEquals(record, PortFile.readLive(portFile(dir)).orElseThrow());
			assertEquals("false", status().getProperty("idleStopUnavailable"));
			await(() -> statusFlag("unresponsive"));
		}
		finally {
			response.cancel(true);
		}
	}

	private Process startWithShortHealthWindow(LaunchSpec spec) throws Exception {
		String classpath = classes(AliveLock.class) + File.pathSeparator + classes(FastHealthLauncher.class);
		try (StartLock lock = StartLock.tryAcquire(dir, Clock.systemUTC()).orElseThrow()) {
			spec.write(dir.resolve(LaunchSpec.FILE_NAME));
			Process launcher = spawn(dir, classpath, FastHealthLauncher.class.getName());
			ready(dir);
			return launcher;
		}
	}

	private Properties status() throws IOException {
		Properties props = new Properties();
		try (var reader = Files.newBufferedReader(dir.resolve("status.properties"))) {
			props.load(reader);
		}
		return props;
	}

	private boolean statusFlag(String name) {
		try {
			return Boolean.parseBoolean(status().getProperty(name));
		}
		catch (IOException e) {
			throw new java.io.UncheckedIOException(e);
		}
	}

	public static class FastHealthLauncher {
		public static void main(String[] args) {
			EngineLauncher.runMain(args, TEST_HEALTH_WINDOW);
		}
	}

	private static int lineCount(Path path) {
		try {
			return Files.readAllLines(path).size();
		}
		catch (IOException e) {
			return 0;
		}
	}

	@Test
	void retriesAnotherPortWhenBindFails() throws Exception {
		start(spec(dir, 30, false, List.of(), "-Dstub.bindFailOnce=true"));
		PortFile.Record record = ready(dir);
		List<String> ports = Files.readAllLines(dir.resolve("stub-ports.txt"));
		assertEquals(2, ports.size());
		assertNotEquals(ports.getFirst(), ports.getLast());
		assertEquals(Integer.toString(record.port()), ports.getLast());
	}

	@Test
	void namesTheBindFailureWhenRetriesAreExhausted() throws Exception {
		try (StartLock lock = StartLock.tryAcquire(dir, Clock.systemUTC()).orElseThrow()) {
			spec(dir, 30, false, List.of(), "-Dstub.bindFail=true").write(dir.resolve(LaunchSpec.FILE_NAME));
			assertExit(spawn(dir, classes(AliveLock.class)), 1);
			assertEquals(3, lineCount(dir.resolve("stub-ports.txt")));
			assertTrue(Files.readString(dir.resolve("launcher.log")).contains("could not bind after 3 attempts"));
		}
	}

	@Test
	void invalidModelBasenameFailsBeforeDeviceProbe() throws Exception {
		Path deviceProbe = dir.resolve("device-probed");
		LaunchSpec base = spec(dir, 30, false, List.of(), "-Dstub.deviceProbeMarker=" + deviceProbe);
		LaunchSpec invalid = new LaunchSpec(base.serverCommand(), dir.resolve("invalid model.gguf"),
			base.contextTokens(), base.batch(), base.ubatch(), base.flashAttn(), base.cpuOnly(),
			base.alias(), base.idleSeconds(), dir, SHA, BUILD, List.of());
		try (StartLock lock = StartLock.tryAcquire(dir, Clock.systemUTC()).orElseThrow()) {
			invalid.write(dir.resolve(LaunchSpec.FILE_NAME));
			assertExit(spawn(dir, classes(AliveLock.class)), 1);
			assertFalse(Files.exists(deviceProbe));
			assertTrue(Files.readString(dir.resolve("launcher.log")).contains("Invalid model filename"));
		}
	}

	@Test
	void reportsCpuFromTheStartupLog() throws Exception {
		start(spec(dir, 30, false, List.of(), "-Dstub.startupDevice=CPU"));
		assertEquals("CPU", ready(dir).device());
	}

	@Test
	void missingDeviceLogIsUnknown() throws Exception {
		start(spec(dir, 30, false, List.of(), "-Dstub.startupDevice="));
		assertEquals("unknown", ready(dir).device());
	}

	@Test
	void cpuComputeBufferWithoutAnOffloadReportIsUnknown() throws Exception {
		start(spec(dir, 30, false, List.of(), "-Dstub.startupDevice=CPU-buffer-only"));
		assertEquals("unknown", ready(dir).device());
	}

	@Test
	void continuesWhenTheHangupHandlerIsUnavailable() throws Exception {
		assumeTrue(!isWindows());
		try (StartLock lock = StartLock.tryAcquire(dir, Clock.systemUTC()).orElseThrow()) {
			spec(dir, 30, true, List.of()).write(dir.resolve(LaunchSpec.FILE_NAME));
			spawn(dir, classes(AliveLock.class).toString(), EngineLauncher.class.getName(),
				"--limit-modules", "java.base,java.net.http");
			ready(dir);
			assertTrue(Files.readString(dir.resolve("launcher.log")).contains("Could not ignore SIGHUP"));
		}
	}

	@Test
	void exitsOneWhenTheStubFailsToStart() throws Exception {
		try (StartLock lock = StartLock.tryAcquire(dir, Clock.systemUTC()).orElseThrow()) {
			spec(dir, 30, false, List.of(), "-Dstub.failStart=true")
				.write(dir.resolve("launch.properties"));
			assertExit(spawn(dir, classes(AliveLock.class)), 1);
			assertFalse(Files.exists(portFile(dir)));
			List<String> lines = Files.readAllLines(dir.resolve("launcher.log"));
			assertTrue(lines.stream().anyMatch(line -> line.contains("exited before readiness with code 4")));
			assertEquals(1, lines.stream().filter(line -> line.contains("code 4")).count());
		}
	}

	@Test
	void runsFromAFolderWithSpacesAndNonAscii() throws Exception {
		Path runDir = dir.resolve("engine run äöü");
		start(spec(runDir, 30, false, List.of()));
		assertEquals(200, request(ready(runDir), "/v1/models", true, "GET"));
	}

	@Test
	void aliveLockHeldAcrossTheLaunchersLifetime() throws Exception {
		// Windows Process.destroy uses TerminateProcess, which skips the stub's shutdown hook.
		assumeTrue(!isWindows());
		try (StartLock lock = StartLock.tryAcquire(dir, Clock.systemUTC()).orElseThrow()) {
			LaunchSpec spec = spec(dir, 2, false, List.of(),
				"-Dstub.startDelayMillis=1500", "-Dstub.stopDelayMillis=1500");
			spec.write(dir.resolve("launch.properties"));
			Process launcher = spawn(dir, classes(AliveLock.class));
			await(() -> AliveLock.launcherAlive(dir));
			assertFalse(Files.exists(portFile(dir)));
			PortFile.Record record = ready(dir);
			assertEquals(record.launcherToken(), Files.readString(dir.resolve(AliveLock.FILE_NAME)));
			assertTrue(AliveLock.launcherAlive(dir));
			await(() -> Files.exists(dir.resolve("stub-stopping")));
			assertTrue(Files.readString(dir.resolve(EngineLauncher.STATUS_FILE_NAME)).contains("state=stopping\n"));
			assertFalse(Files.exists(portFile(dir)));
			assertTrue(AliveLock.launcherAlive(dir));
			assertFalse(Files.exists(dir.resolve("stub-stopped")));
			assertExit(launcher, 0);
			assertTrue(Files.exists(dir.resolve("stub-stopped")));
			assertFalse(AliveLock.launcherAlive(dir));
		}
	}

	@Test
	void failedPortPublicationDoesNotSetTheLatch() throws Exception {
		try (var marker = StartLock.tryAcquire(dir, Clock.systemUTC()).orElseThrow()) {
			Path failHealth = Files.createFile(dir.resolve("stub-fail-health"));
			spec(dir, 30, false, List.of()).write(dir.resolve(LaunchSpec.FILE_NAME));
			Process launcher = spawn(dir, classes(AliveLock.class));
			await(() -> AliveLock.launcherAlive(dir));
			Files.createDirectory(portFile(dir));
			Files.createFile(portFile(dir).resolve("blocks-replacement"));
			Files.delete(failHealth);
			assertExit(launcher, 1);
			assertEquals(0, Files.size(dir.resolve(StartLockTiming.GUARD_NAME)));
		}
	}

	@Test
	void cancellationAtReadinessExitsQuietly() throws Exception {
		try (var marker = StartLock.tryAcquire(dir, Clock.systemUTC()).orElseThrow()) {
			Path failHealth = Files.createFile(dir.resolve("stub-fail-health"));
			spec(dir, 30, false, List.of(), "-Dstub.recordHealth=true")
				.write(dir.resolve(LaunchSpec.FILE_NAME));
			Process launcher = spawn(dir, classes(AliveLock.class));
			await(() -> AliveLock.launcherAlive(dir));
			try (var channel = FileChannel.open(dir.resolve(StartLockTiming.GUARD_NAME),
					StandardOpenOption.WRITE); var guard = channel.lock()) {
				await(() -> Files.exists(dir.resolve("stub-bound.txt")));
				Files.delete(failHealth);
				int port = Integer.parseInt(Files.readAllLines(dir.resolve("stub-ports.txt")).getFirst());
				await(() -> Files.exists(dir.resolve("stub-health-" + port)));
				launcher.getOutputStream().write(EngineLauncher.STOP_REQUEST);
				launcher.getOutputStream().flush();
				await(() -> {
					try {
						return Files.readString(dir.resolve("launcher.log")).contains("after a deliberate stop");
					}
					catch (IOException e) {
						throw new java.io.UncheckedIOException(e);
					}
				});
			}
			assertExit(launcher, 0);
			assertFalse(Files.exists(portFile(dir)));
			String log = Files.readString(dir.resolve("launcher.log"));
			assertTrue(log.contains("startup cancelled"), log);
			assertFalse(log.contains("before publishing readiness"), log);
		}
	}

	@Test
	void secondLauncherForTheSameRunFolderExitsWithoutStartingAChild() throws Exception {
		start(spec(dir, 30, false, List.of()));
		PortFile.Record first = ready(dir);
		try (StartLock lock = StartLock.tryAcquire(dir, Clock.systemUTC()).orElseThrow()) {
			Process duplicate = spawn(dir, classes(AliveLock.class));
			assertExit(duplicate, 1);
			assertEquals(first, ready(dir));
			assertEquals(1, Files.readAllLines(dir.resolve("stub-ports.txt")).size());
		}
	}

	@Test
	void replacementRequiresTheStartLockBeforeTakingTheAliveLock() throws Exception {
		LaunchSpec spec = spec(dir, 2, false, List.of());
		spec.write(dir.resolve("launch.properties"));
		PortFile.Record stale;
		try (StartLock lock = StartLock.tryAcquire(dir, Clock.systemUTC()).orElseThrow();
				AliveLock old = AliveLock.hold(dir)) {
			stale = new PortFile.Record(12345, "stale", "synthetic.gguf", SHA, BUILD,
				"CPU", 1, 1, old.launcherToken());
			PortFile.write(portFile(dir), stale);
		}
		assertExit(spawn(dir, classes(AliveLock.class)), 1);
		Path launcherLog = dir.resolve("launcher.log");
		if (Files.getFileAttributeView(launcherLog, PosixFileAttributeView.class) != null) {
			assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(launcherLog));
		}
		assertEquals(stale, PortFile.read(portFile(dir)).orElseThrow());
		assertFalse(Files.exists(dir.resolve("stub-ports.txt")));

		try (StartLock lock = StartLock.tryAcquire(dir, Clock.systemUTC()).orElseThrow()) {
			spec = spec(dir, 2, false, List.of(), "-Dstub.startDelayMillis=1000");
			spec.write(dir.resolve("launch.properties"));
			Process replacement = spawn(dir, classes(AliveLock.class));
			await(() -> AliveLock.launcherAlive(dir));
			assertFalse(Files.exists(portFile(dir)));
			assertNotEquals(stale.launcherToken(), ready(dir).launcherToken());
			assertExit(replacement, 0);
		}
	}

	@Test
	void launcherNeedsOnlyTheJdk() throws Exception {
		Path isolated = dir.resolve("isolated");
		Path packagePath = Path.of("ghidra/features/bsim/embedding/engine/launcher");
		Path target = Files.createDirectories(isolated.resolve(packagePath));
		try (var files = Files.list(classes(AliveLock.class).resolve(packagePath))) {
			for (Path file : files.filter(p -> p.getFileName().toString().endsWith(".class")).toList()) {
				Files.copy(file, target.resolve(file.getFileName()));
			}
		}
		launch(spec(dir, 30, false, List.of()), isolated);
		ready(dir);
	}

	@Test
	void prependsLinuxPartFoldersInOrder() throws Exception {
		assumeTrue(System.getProperty("os.name").startsWith("Linux"));
		List<Path> parts = List.of(dir.resolve("cuda runtime"), dir.resolve("other part"));
		String prefix = String.join(File.pathSeparator, parts.stream().map(Path::toString).toList());
		String expected = prefix + File.pathSeparator + "inherited";
		LaunchSpec spec = spec(dir, 30, false, parts, "-Dstub.device=CUDA0: Stub GPU",
			"-Dstub.expectedLibraryPath=" + expected);
		start(spec);
		assertEquals("CUDA0: Stub GPU", ready(dir).device());
		String actual = Files.readString(dir.resolve("stub-library-path.txt"));
		assertEquals(expected, actual);
	}

	@Test
	void forcesCpuAndPassesTheLaunchDefaults() throws Exception {
		start(spec(dir, 30, true, List.of(), "-Dstub.startupDevice=MTL0: Stub GPU"));
		PortFile.Record record = ready(dir);
		assertEquals("CPU", record.device());
		assertEquals(List.of("-m", dir.resolve("synthetic.gguf").toString(), "--embedding", "--pooling",
			"last", "-c", "32768", "-b", "2048", "-ub", "2048", "-fa", "on", "-np", "1",
			"--host", "127.0.0.1", "--port", Integer.toString(record.port()), "--alias", "test-model",
			"--metrics", "--no-webui", "--log-file", dir.resolve("engine.log").toString(),
			"--sleep-idle-seconds", "90", "-ngl", "0"), Files.readAllLines(dir.resolve("stub-argv.txt")));
	}

	private LaunchSpec spec(Path runDir, int idle, boolean cpuOnly, List<Path> parts, String... options)
			throws Exception {
		List<String> command = new ArrayList<>();
		command.add(java());
		command.add(processes.stopOption(dir));
		command.addAll(List.of(options));
		command.addAll(List.of("-cp", classes(StubLlamaServer.class).toString(),
			StubLlamaServer.class.getName()));
		return new LaunchSpec(command, runDir.resolve("synthetic.gguf"), 32768, 2048, 2048, "on",
			cpuOnly, "test-model", idle, runDir, SHA, BUILD, parts);
	}

	private Process start(LaunchSpec spec) throws Exception {
		return launch(spec, classes(AliveLock.class));
	}

	private Process launch(LaunchSpec spec, Path classpath) throws Exception {
		try (StartLock lock = StartLock.tryAcquire(spec.runDir(), Clock.systemUTC()).orElseThrow()) {
			spec.write(spec.runDir().resolve("launch.properties"));
			Process launcher = spawn(spec.runDir(), classpath);
			ready(spec.runDir());
			return launcher;
		}
	}

	private Process spawn(Path runDir, Path classpath) throws IOException {
		return spawn(runDir, classpath.toString(), EngineLauncher.class.getName());
	}

	private Process spawn(Path runDir, String classpath, String mainClass, String... jvmOptions)
			throws IOException {
		List<String> command = new ArrayList<>();
		command.add(java());
		command.addAll(List.of(jvmOptions));
		command.addAll(List.of("-cp", classpath, mainClass, runDir.toString()));
		ProcessBuilder builder = new ProcessBuilder(command);
		builder.redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.appendTo(
			runDir.resolve("test-launcher-output.log").toFile()));
		builder.environment().put("LD_LIBRARY_PATH", "inherited");
		return processes.track(builder.start(), runDir);
	}

	private static Path classes(Class<?> type) throws Exception {
		return Path.of(type.getProtectionDomain().getCodeSource().getLocation().toURI());
	}

	private static boolean isWindows() {
		return System.getProperty("os.name").startsWith("Windows");
	}

	private static String java() {
		return Path.of(System.getProperty("java.home"), "bin", isWindows() ? "java.exe" : "java").toString();
	}

	private static Path portFile(Path runDir) {
		return runDir.resolve(PortFile.FILE_NAME);
	}

	private PortFile.Record ready(Path runDir) throws Exception {
		long start = System.nanoTime();
		do {
			var record = PortFile.readLive(portFile(runDir));
			if (record.isPresent()) {
				return record.get();
			}
			Thread.sleep(25);
		} while (System.nanoTime() - start < WAIT.toNanos());
		Path log = runDir.resolve("launcher.log");
		fail("Launcher never published a live port record. " +
			(Files.exists(log) ? Files.readString(log) : "No launcher log"));
		throw new AssertionError();
	}

	private int request(PortFile.Record record, String path, boolean authenticated, String method)
			throws Exception {
		var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + record.port() + path))
			.timeout(Duration.ofSeconds(2)).method(method, HttpRequest.BodyPublishers.noBody());
		if (authenticated) {
			request.header("Authorization", "Bearer " + record.key());
		}
		return client.send(request.build(), HttpResponse.BodyHandlers.discarding()).statusCode();
	}

	private static void await(BooleanSupplier condition) throws InterruptedException {
		long start = System.nanoTime();
		while (!condition.getAsBoolean() && System.nanoTime() - start < WAIT.toNanos()) {
			Thread.sleep(25);
		}
		assertTrue(condition.getAsBoolean(), "Timed out waiting for launcher state");
	}

	private static void assertExit(Process launcher, int code) throws InterruptedException {
		assertTrue(launcher.waitFor(WAIT.toSeconds(), TimeUnit.SECONDS), "Launcher did not stop");
		assertEquals(code, launcher.exitValue());
	}
}
