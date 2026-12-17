package ghidra.features.bsim.embedding.engine;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ghidra.features.bsim.embedding.engine.launcher.StopRequest;
import ghidra.features.bsim.embedding.engine.launcher.StopDirectory;

class EngineStopTest {
	@TempDir Path root;

	@Test
	void requestStaysInTheOpenedDirectoryAfterPathSubstitution() throws Exception {
		Path physical = root.toRealPath();
		Path run = Files.createDirectory(physical.resolve("run"));
		Path moved = physical.resolve("moved");
		Path outside = Files.createDirectory(physical.resolve("outside"));
		String token = UUID.randomUUID().toString();
		assumeTrue(StopDirectory.supported(run));
		try (var directory = StopDirectory.open(run)) {
			Files.move(run, moved);
			Files.createSymbolicLink(run, outside);
			StopRequest.write(directory, token);
		}
		assertFalse(Files.exists(outside.resolve("stop.request")));
		assertEquals(token, Files.readString(moved.resolve("stop.request")));
	}

	@Test
	void missingOrUnreadableLifetimeLockCannotConfirmShutdown() throws Exception {
		var cache = new EngineCache(root.toRealPath());
		assumeTrue(EngineStop.supported(cache));
		var target = new EngineStop.Target("selected", UUID.randomUUID().toString());
		Path run = Files.createDirectories(cache.runDir(target.configKey()));
		Files.createDirectory(run.resolve("alive.lock"));
		Files.writeString(run.resolve("stop.completed"), target.launcherToken());
		assertEquals(EngineStop.Observation.UNKNOWN, EngineStop.observe(cache, target));
		Files.delete(run.resolve("alive.lock"));
		assertEquals(EngineStop.Observation.UNKNOWN, EngineStop.observe(cache, target));
		Files.delete(run.resolve("stop.completed"));
		Files.writeString(run.resolve("alive.lock"), target.launcherToken());
		assertEquals(EngineStop.Observation.UNKNOWN, EngineStop.observe(cache, target));
		Files.writeString(run.resolve("stop.completed"), target.launcherToken());
		Thread.currentThread().interrupt();
		try {
			assertEquals(EngineStop.Observation.UNKNOWN, EngineStop.observe(cache, target));
			assertTrue(Thread.currentThread().isInterrupted());
		}
		finally {
			Thread.interrupted();
		}
	}

	@Test
	void refusesLinkedCacheAndRunPaths() throws Exception {
		assumeFalse(Platform.current().os().equals("windows"), "Symlinks may require privileges");
		Path physical = root.toRealPath();
		var cache = new EngineCache(Files.createDirectory(physical.resolve("cache")));
		Path runFolder = Files.createDirectory(cache.root().resolve("run"));
		Path outside = Files.createDirectory(physical.resolve("outside"));
		var target = new EngineStop.Target("selected", UUID.randomUUID().toString());
		Path cacheLink = Files.createSymbolicLink(physical.resolve("link"), cache.root());
		Files.createSymbolicLink(runFolder.resolve(target.configKey()), outside);
		assertThrows(IOException.class,
			() -> EngineStop.request(new EngineCache(cacheLink), target));
		assertThrows(IOException.class, () -> EngineStop.request(cache, target));
		try (var files = Files.list(outside)) {
			assertEquals(0, files.count());
		}
	}

	@Test
	void refusesLinkedRequestPathWithoutWritingTheTarget() throws Exception {
		assumeFalse(Platform.current().os().equals("windows"), "Symlinks may require privileges");
		Path run = Files.createDirectory(root.toRealPath().resolve("run"));
		Path outside = Files.writeString(root.resolve("outside"), "untouched");
		Path request = Files.createSymbolicLink(run.resolve("stop.request"), outside);
		try (var directory = StopDirectory.open(run)) {
			assertThrows(IOException.class, () -> StopRequest.write(directory, UUID.randomUUID().toString()));
		}
		assertTrue(Files.isSymbolicLink(request));
		assertEquals("untouched", Files.readString(outside));
	}

	@Test
	void duplicateWritesForOneGenerationLeaveOneRequest() throws Exception {
		String token = UUID.randomUUID().toString();
		assumeTrue(StopDirectory.supported(root));
		try (var directory = StopDirectory.open(root.toRealPath())) {
			StopRequest.write(directory, token);
			StopRequest.write(directory, token);
		}
		Path request = root.resolve("stop.request");
		assertEquals(token, Files.readString(request));
		try (var files = Files.list(root)) {
			assertEquals(java.util.List.of(request), files.toList());
		}
	}
}
