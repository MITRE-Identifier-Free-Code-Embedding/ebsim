package ghidra.features.bsim.embedding.engine;

import static org.junit.jupiter.api.Assertions.*;

import java.io.File;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ghidra.features.bsim.embedding.engine.EngineStatus.State;
import ghidra.features.bsim.embedding.engine.launcher.AliveLock;
import ghidra.features.bsim.embedding.engine.launcher.AliveLockHolderMain;
import ghidra.features.bsim.embedding.engine.launcher.PortFile;

class EngineStatusTest {
	@TempDir Path root;

	private EngineCache cache() throws IOException {
		return new EngineCache(root.toRealPath());
	}

	private Path run() throws Exception {
		return Files.createDirectories(cache().runDir("b12345-macos-arm64-metal-Q8_0-c32768-f1"));
	}

	@Test
	void emptyRunFolderIsStopped() throws Exception {
		run();
		assertEquals(List.of(), EngineStatus.scan(cache(), uri -> fail("Unexpected health check")));
	}

	@Test
	void lockWithoutPortFileIsStarting() throws Exception {
		try (var ignored = StartLock.tryAcquire(run(), Clock.systemUTC()).orElseThrow()) {
			assertEquals(State.STARTING, EngineStatus.scan(cache(),
				uri -> fail("Unexpected health check")).getFirst().state());
		}
	}

	@Test
	void healthyPortFileIsRunningWithDeviceAndMemory() throws Exception {
		withLivePort((dir, token) -> {
			Path status = dir.resolve("status.properties");
			Files.writeString(status, "rssBytes=123456\nstate=running\nlauncherToken=" + token + "\n");
			Path log = Files.createFile(dir.resolve("engine.log"));
			var engines = EngineStatus.scan(cache(), uri -> {
				assertEquals(URI.create("http://127.0.0.1:12345"), uri);
				return true;
			});
			assertEquals(List.of(new EngineStatus(State.RUNNING, "MTL0: Apple Silicon",
				"model.gguf", 123456, dir.getFileName().toString(), log)), engines);
			Files.writeString(status, "rssBytes=999\nlauncherToken=" +
				"aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa\n");
			assertEquals(0, EngineStatus.scan(cache(), uri -> true).getFirst().rssBytes());
		});
	}

	@Test
	void liveLauncherWithoutHealthIsUnhealthy() throws Exception {
		withLivePort((dir, token) ->
			assertEquals(State.UNHEALTHY, EngineStatus.scan(cache(), uri -> false).getFirst().state()));
	}

	@Test
	void onlyTheCapableLiveGenerationOffersStop() throws Exception {
		withLivePort((dir, token) -> {
			var legacy = EngineStatus.scanForDisplay(cache(), uri -> true).getFirst();
			assertNull(legacy.stopTarget());
			assertEquals(EngineStop.supported(cache()) ? EngineStatus.StopUnavailable.OLDER_LAUNCHER
				: EngineStatus.StopUnavailable.UNSUPPORTED_FILESYSTEM, legacy.stopUnavailable());
			Path port = dir.resolve(PortFile.FILE_NAME);
			var prior = PortFile.readLive(port).orElseThrow();
			PortFile.write(port, new PortFile.Record(prior.port(), prior.key(), prior.modelFile(),
				prior.modelSha256(), prior.build(), prior.device(), prior.startedAtMillis(),
				prior.idleMinutes(), token, true));
			var target = new EngineStop.Target(dir.getFileName().toString(), token);
			for (boolean healthy : List.of(true, false)) {
				var row = EngineStatus.scanForDisplay(cache(), uri -> healthy).getFirst();
				assertEquals(EngineStop.supported(cache()) ? target : null, row.stopTarget());
				assertEquals(EngineStop.supported(cache()) ? null
					: EngineStatus.StopUnavailable.UNSUPPORTED_FILESYSTEM, row.stopUnavailable());
			}
			PortFile.delete(port);
			assertNull(EngineStatus.scanForDisplay(cache(), uri -> fail("Unexpected probe"))
				.stream().findFirst().map(EngineStatus.Display::stopTarget).orElse(null));
		});
	}

	@Test
	void linkedCacheStillShowsLiveStatusButCannotOfferStop() throws Exception {
		org.junit.jupiter.api.Assumptions.assumeTrue(EngineStop.supported(cache()));
		withLivePort((dir, token) -> {
			Path port = dir.resolve(PortFile.FILE_NAME);
			var record = PortFile.readLive(port).orElseThrow();
			PortFile.write(port, new PortFile.Record(record.port(), record.key(), record.modelFile(),
				record.modelSha256(), record.build(), record.device(), record.startedAtMillis(),
				record.idleMinutes(), token, true));
			Path link = Files.createSymbolicLink(root.resolve("linked-cache"), cache().root());
			var row = EngineStatus.scanForDisplay(new EngineCache(link), uri -> true).getFirst();
			assertEquals(State.RUNNING, row.status().state());
			assertNull(row.stopTarget());
			assertEquals(EngineStatus.StopUnavailable.UNVERIFIED_RUN_PATH, row.stopUnavailable());
		});
	}

	@Test
	void guardedStopUsesTheBoundPublicationAfterTheDirectoryIsRenamed() throws Exception {
		org.junit.jupiter.api.Assumptions.assumeTrue(EngineStop.supported(cache()));
		withLivePort((dir, token) -> {
			Path boundPath = dir.toRealPath();
			Path moved = boundPath.resolveSibling("moved-run");
			Path outside = Files.createDirectory(boundPath.resolveSibling("outside-run"));
			try (var ignored = StartLock.tryAcquire(boundPath, Clock.systemUTC()).orElseThrow()) {
				Path port = boundPath.resolve(PortFile.FILE_NAME);
				var record = PortFile.readLive(port).orElseThrow();
				PortFile.write(port, new PortFile.Record(record.port(), record.key(), record.modelFile(),
					record.modelSha256(), record.build(), record.device(), record.startedAtMillis(),
					record.idleMinutes(), token, true));
			}
			try (var directory = ghidra.features.bsim.embedding.engine.launcher.StopDirectory.open(boundPath)) {
				Files.move(boundPath, moved);
				try {
					Files.createSymbolicLink(boundPath, outside);
					assertTrue(StartLock.requestPublishedStop(directory, token));
					assertEquals(token, Files.readString(moved.resolve("stop.request")));
					assertFalse(Files.exists(outside.resolve("stop.request")));
					assertFalse(Files.exists(outside.resolve("start.guard")));
				}
				finally {
					Files.deleteIfExists(boundPath);
					Files.move(moved, boundPath);
				}
			}
		});
	}

	@Test
	void unreadableRunEntryDoesNotHideOtherEntries() throws Exception {
		Path bad = Files.createDirectories(cache().runDir("bad-entry"));
		Files.createDirectory(bad.resolve("start.lock"));
		Path good = run();
		try (var ignored = StartLock.tryAcquire(good, Clock.systemUTC()).orElseThrow()) {
			var entries = EngineStatus.scanForDisplay(cache(), uri -> fail("Unexpected health check"));
			assertEquals(2, entries.size());
			var error = entries.stream().filter(entry -> entry.status().configKey().equals("bad-entry"))
				.findFirst().orElseThrow();
			assertFalse(error.warning().isBlank());
			assertEquals(State.STARTING, entries.stream()
				.filter(entry -> entry.status().configKey().equals(good.getFileName().toString()))
				.findFirst().orElseThrow().status().state());
		}
	}

	@Test
	void advisoryFlagsRequireTheCurrentLauncherGeneration() throws Exception {
		withLivePort((dir, token) -> {
			Path status = dir.resolve("status.properties");
			String flags = "unresponsive=true\nidleStopUnavailable=true\nlauncherToken=";
			Files.writeString(status, flags + token + "\n");
			assertTrue(EngineStatus.scanForDisplay(cache(), uri -> false).getFirst().warning()
				.contains("unresponsive"));
			assertTrue(EngineStatus.scanForDisplay(cache(), uri -> true).getFirst().warning()
				.contains("idle stop"));
			Files.writeString(status, flags + "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa\n");
			assertEquals("", EngineStatus.scanForDisplay(cache(), uri -> true).getFirst().warning());
		});
	}

	@Test
	void freeAliveLockWithPortFileNeverProbes() throws Exception {
		Path dir = run();
		try (var held = AliveLock.hold(dir)) {
			writePort(dir, held.launcherToken());
		}
		assertEquals(State.STOPPED, EngineStatus.scan(cache(),
			uri -> fail("Unexpected health check")).getFirst().state());
	}

	@Test
	void aLiveLockWithoutAVerifiedPublicationIsNotReportedAsStopped() throws Exception {
		withLivePort((dir, token) -> {
			writePort(dir, java.util.UUID.randomUUID().toString());
			var row = EngineStatus.scanForDisplay(cache(), uri -> fail("Unexpected health check")).getFirst();
			assertEquals(State.UNKNOWN, row.status().state());
			assertNull(row.stopTarget());
		});
	}

	@Test
	void stoppingRequiresTheLiveLauncherGeneration() throws Exception {
		withLivePort((dir, token) -> {
			Files.writeString(dir.resolve("status.properties"),
				"state=stopping\nrssBytes=123456\nlauncherToken=" + token + "\n");
			PortFile.delete(dir.resolve(PortFile.FILE_NAME));
			assertEquals(State.STOPPING, EngineStatus.scan(cache(),
				uri -> fail("Unexpected health check")).getFirst().state());
		});
		assertEquals(List.of(), EngineStatus.scan(cache(), uri -> fail("Unexpected health check")));
	}

	@Test
	void keepsTheLogAvailableAfterAClosingLauncherWithdrawsItsPort() throws Exception {
		Path dir = run();
		Path log = Files.createFile(dir.resolve("launcher.log"));
		var stopped = EngineStatus.scan(cache(), uri -> fail("Unexpected health check")).getFirst();
		assertEquals(State.STOPPED, stopped.state());
		assertEquals(log, stopped.logFile());
	}

	@Test
	void reportsDownloadOnlyDuringLocalProgressForThisCache() throws Exception {
		ManifestFile model = new ManifestFile("model.gguf", ManifestFile.Kind.MODEL, "gguf",
			"F16", 100, "a".repeat(64), null, null, null, List.of());
		EngineConfig config = new EngineConfig("b12345",
			new EngineBuild("linux", "x64", "cpu", EngineBuild.Accelerator.CPU), model, 32768, 1);
		try (var download = new EngineStatus.Download(cache(), config, (name, done, total) -> {})) {
			assertTrue(EngineStatus.scan(cache(), uri -> fail("Unexpected health check")).isEmpty());
			download.progress(model.name(), 1, model.size());
			assertEquals(List.of(new EngineStatus(State.DOWNLOADING, "CPU", model.name(), 0,
				config.key(), null)), EngineStatus.scan(cache(), uri -> fail("Unexpected health check")));
			download.unpacking();
			assertEquals(State.UNPACKING, EngineStatus.scan(cache(),
				uri -> fail("Unexpected health check")).getFirst().state());
			assertTrue(EngineStatus.scan(new EngineCache(root.resolve("other")),
				uri -> fail("Unexpected health check")).isEmpty());
		}
		assertTrue(EngineStatus.scan(cache(), uri -> fail("Unexpected health check")).isEmpty());
	}

	@Test
	void downloadingDoesNotHideAnUnhealthyOrStoppingLauncher() throws Exception {
		ManifestFile model = new ManifestFile("model.gguf", ManifestFile.Kind.MODEL, "gguf",
			"Q8_0", 100, "a".repeat(64), null, null, null, List.of());
		EngineConfig config = new EngineConfig("b12345",
			new EngineBuild("macos", "arm64", "cpu", EngineBuild.Accelerator.METAL), model, 32768, 1);
		withLivePort((dir, token) -> {
			try (var download = new EngineStatus.Download(cache(), config, (name, done, total) -> {})) {
				download.progress(model.name(), 1, model.size());
				assertEquals(State.UNHEALTHY, EngineStatus.scan(cache(), uri -> false).getFirst().state());
				Files.writeString(dir.resolve("status.properties"),
					"state=stopping\nlauncherToken=" + token + "\n");
				PortFile.delete(dir.resolve(PortFile.FILE_NAME));
				assertEquals(State.STOPPING, EngineStatus.scan(cache(),
					uri -> fail("Unexpected health check")).getFirst().state());
			}
		});
	}

	private void withLivePort(LivePort body) throws Exception {
		Path dir = run();
		String classPath = String.join(File.pathSeparator,
			Path.of(AliveLock.class.getProtectionDomain().getCodeSource().getLocation().toURI()).toString(),
			Path.of(AliveLockHolderMain.class.getProtectionDomain().getCodeSource().getLocation()
				.toURI()).toString());
		Path output = root.resolve("lock-holder.log");
		Process child = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
			"-cp", classPath, AliveLockHolderMain.class.getName(), dir.toString())
			.redirectErrorStream(true).redirectOutput(output.toFile()).start();
		try {
			long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
			while (child.isAlive() && !AliveLock.launcherAlive(dir) && System.nanoTime() < deadline) {
				Thread.sleep(20);
			}
			assertTrue(AliveLock.launcherAlive(dir), () -> "Launcher lock unavailable: " + output);
			String token = Files.readString(dir.resolve(AliveLock.FILE_NAME));
			writePort(dir, token);
			body.run(dir, token);
		}
		finally {
			child.destroyForcibly();
			assertTrue(child.waitFor(10, TimeUnit.SECONDS));
			assertFalse(child.isAlive());
			assertFalse(AliveLock.launcherAlive(dir));
		}
	}

	private static void writePort(Path dir, String token) throws Exception {
		PortFile.write(dir.resolve(PortFile.FILE_NAME), new PortFile.Record(12345, "test-key",
			"model.gguf", "a".repeat(64), "macos-arm64-cpu", "MTL0: Apple Silicon", 0, 15, token));
	}

	@FunctionalInterface
	private interface LivePort {
		void run(Path dir, String token) throws Exception;
	}
}
