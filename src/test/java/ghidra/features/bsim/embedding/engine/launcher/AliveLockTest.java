package ghidra.features.bsim.embedding.engine.launcher;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;
import static java.nio.file.StandardOpenOption.READ;
import static java.nio.file.StandardOpenOption.WRITE;
import static java.nio.file.attribute.PosixFilePermissions.fromString;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ghidra.features.bsim.embedding.engine.EngineCache;
import ghidra.features.bsim.embedding.engine.EngineStop;

class AliveLockTest {
	@TempDir Path dir;

	@Test
	void missingAliveFileMeansLauncherGone() {
		assertFalse(AliveLock.launcherAlive(dir));
		assertFalse(Files.exists(dir.resolve(AliveLock.FILE_NAME)));
	}

	@Test
	void freeLockMeansLauncherGone() throws Exception {
		Files.createFile(dir.resolve(AliveLock.FILE_NAME));
		assertFalse(AliveLock.launcherAlive(dir));
	}

	@Test
	void lockHeldByAnotherJvmMeansAlive() throws Exception {
		Process child = startChild();
		try {
			awaitHeld(child, 5);
			assertTrue(AliveLock.launcherAlive(dir));
		}
		finally {
			stop(child);
		}
	}

	@Test
	void aProbeInAnotherJvmDoesNotLookLikeALauncher() throws Exception {
		Files.createFile(dir.resolve(AliveLock.FILE_NAME));
		Process child = startChild("probe");
		try {
			awaitHeld(child, 5);
			assertFalse(AliveLock.launcherAlive(dir));
		}
		finally {
			stop(child);
		}
	}

	@Test
	void staleWhenLauncherDiedEvenAfterSigkill() throws Exception {
		Process child = startChild();
		try {
			awaitHeld(child, 5);
			stop(child);
			assertFalse(AliveLock.launcherAlive(dir));
			try (AliveLock held = AliveLock.hold(dir)) {
				assertTrue(AliveLock.launcherAlive(dir));
			}
			assertTrue(Files.exists(dir.resolve(AliveLock.FILE_NAME)));
		}
		finally {
			stop(child);
		}
	}

	@Test
	void probeReleasesTheLockAtOnce() throws Exception {
		Files.createFile(dir.resolve(AliveLock.FILE_NAME));
		assertTimeout(java.time.Duration.ofSeconds(1), () -> assertFalse(AliveLock.launcherAlive(dir)));
		Process child = startChild();
		try {
			awaitHeld(child, 3);
		}
		finally {
			stop(child);
		}
	}

	@Test
	void replacementLauncherNeverExposesThePreviousRecord() throws Exception {
		Path port = dir.resolve(PortFile.FILE_NAME);
		Process first = startChild();
		PortFile.Record previous;
		try {
			awaitHeld(first, 5);
			previous = sampleRecord(Files.readString(dir.resolve(AliveLock.FILE_NAME)));
			PortFile.write(port, previous);
			assertEquals(previous, PortFile.readLive(port).orElseThrow());
		}
		finally {
			stop(first);
		}
		assertTrue(PortFile.readLive(port).isEmpty());
		Process replacement = startChild();
		try {
			awaitHeld(replacement, 5);
			assertFalse(Files.exists(port));
			assertTrue(PortFile.readLive(port).isEmpty());
			PortFile.write(port, previous);
			assertTrue(PortFile.readLive(port).isEmpty());
			var current = sampleRecord(Files.readString(dir.resolve(AliveLock.FILE_NAME)));
			assertNotEquals(previous.launcherToken(), current.launcherToken());
			PortFile.write(port, current);
			assertEquals(current, PortFile.readLive(port).orElseThrow());
		}
		finally {
			stop(replacement);
		}
	}

	@Test
	void liveLauncherCannotBeDisplacedByASecondHolder() throws Exception {
		Process child = startChild();
		try {
			awaitHeld(child, 5);
			Path port = dir.resolve(PortFile.FILE_NAME);
			PortFile.Record record = sampleRecord(Files.readString(dir.resolve(AliveLock.FILE_NAME)));
			PortFile.write(port, record);
			assertThrows(IOException.class, () -> AliveLock.hold(dir));
			assertEquals(record, PortFile.readLive(port).orElseThrow());
		}
		finally {
			stop(child);
		}
	}

	private static PortFile.Record sampleRecord(String token) {
		return new PortFile.Record(12345, "test-only-key", "model.gguf", "a".repeat(64),
			"macos-arm64-cpu", "CPU", 1750000000000L, 15, token);
	}

	@Test
	void holdRetriesWhileAProbeBrieflyHoldsIt() throws Exception {
		Path file = Files.createFile(dir.resolve(AliveLock.FILE_NAME));
		try (var pool = Executors.newSingleThreadExecutor();
			 var channel = FileChannel.open(file, WRITE)) {
			var probe = channel.lock();
			CountDownLatch started = new CountDownLatch(1);
			var holder = pool.submit(() -> {
				started.countDown();
				return AliveLock.hold(dir);
			});
			try {
				assertTrue(started.await(5, TimeUnit.SECONDS));
				assertThrows(java.util.concurrent.TimeoutException.class,
					() -> holder.get(250, TimeUnit.MILLISECONDS));
			}
			finally {
				probe.release();
			}
			try (AliveLock held = holder.get(2, TimeUnit.SECONDS)) {
				assertTrue(AliveLock.launcherAlive(dir));
			}
		}
	}

	@Test
	void secondHolderInAnotherJvmIsRefused() throws Exception {
		try (AliveLock held = AliveLock.hold(dir)) {
			assertTrue(AliveLock.launcherAlive(dir));
			Process child = startChild();
			try {
				assertTrue(child.waitFor(10, TimeUnit.SECONDS));
				assertNotEquals(0, child.exitValue());
				assertTrue(new String(child.getInputStream().readAllBytes(),
					java.nio.charset.StandardCharsets.UTF_8).contains("Another launcher is running"));
			}
			finally {
				stop(child);
			}
		}
	}

	@Test
	void existingAliveFilePermissionsAreTightened() throws Exception {
		assumeTrue(Files.getFileAttributeView(dir, PosixFileAttributeView.class) != null);
		Path file = Files.createFile(dir.resolve(AliveLock.FILE_NAME));
		Files.setPosixFilePermissions(file, fromString("rw-r--r--"));
		try (AliveLock held = AliveLock.hold(dir)) {
			assertEquals(fromString("rw-------"), Files.getPosixFilePermissions(file));
		}
	}

	@Test
	void aliveFileIsOwnerOnlyOnPosix() throws Exception {
		assumeTrue(Files.getFileAttributeView(dir, PosixFileAttributeView.class) != null);
		try (AliveLock held = AliveLock.hold(dir)) {
			assertEquals(fromString("rw-------"), Files.getPosixFilePermissions(dir.resolve(AliveLock.FILE_NAME)));
		}
	}

	@Test
	void aliveFileIsOwnerOnlyOnWindows() throws Exception {
		assumeTrue(Files.getFileAttributeView(dir, AclFileAttributeView.class) != null &&
			Files.getFileAttributeView(dir, PosixFileAttributeView.class) == null);
		try (AliveLock held = AliveLock.hold(dir)) {
			var view = Files.getFileAttributeView(dir.resolve(AliveLock.FILE_NAME), AclFileAttributeView.class);
			assertEquals(List.of(view.getOwner()), view.getAcl().stream()
				.map(AclEntry::principal).distinct().toList());
		}
	}

	@Test
	void stopConfirmationCompletesWhileTheSameLifetimeFileOpenIsStalled() throws Exception {
		var cache = new EngineCache(dir.toRealPath());
		assumeTrue(EngineStop.supported(cache));
		var target = new EngineStop.Target("selected", UUID.randomUUID().toString());
		Path run = Files.createDirectories(cache.runDir(target.configKey()));
		Path file = Files.writeString(run.resolve(AliveLock.FILE_NAME), target.launcherToken());
		StopRequest.complete(run, target.launcherToken());
		var opening = new CountDownLatch(1);
		var releaseOpen = new CountDownLatch(1);

		try (var pool = Executors.newFixedThreadPool(2)) {
			var status = pool.submit(() -> AliveLock.liveToken(run, false, path -> {
				assertEquals(file, path);
				opening.countDown();
				try {
					assertTrue(releaseOpen.await(8, TimeUnit.SECONDS), "Timed out in the file-open fixture");
				}
				catch (InterruptedException e) {
					Thread.currentThread().interrupt();
					throw new IOException(e);
				}
				return FileChannel.open(path, READ, NOFOLLOW_LINKS);
			}));
			try {
				assertTrue(opening.await(5, TimeUnit.SECONDS));
				var completion = pool.submit(() -> EngineStop.observe(cache, target));
				assertEquals(EngineStop.Observation.CONFIRMED, completion.get(2, TimeUnit.SECONDS));
				assertFalse(status.isDone());
			}
			finally {
				releaseOpen.countDown();
			}
			assertTrue(status.get(5, TimeUnit.SECONDS).isEmpty());
		}
	}

	@Test
	void localHolderWaitsForTheSameLifetimeFileProbeToClose() throws Exception {
		Path run = dir.toRealPath();
		Files.createFile(run.resolve(AliveLock.FILE_NAME));
		var opened = new CountDownLatch(1);
		var releaseProbe = new CountDownLatch(1);
		try (var pool = Executors.newFixedThreadPool(2)) {
			var probe = pool.submit(() -> AliveLock.liveToken(run, false, path -> {
				var channel = FileChannel.open(path, READ, NOFOLLOW_LINKS);
				opened.countDown();
				try {
					assertTrue(releaseProbe.await(5, TimeUnit.SECONDS));
					return channel;
				}
				catch (InterruptedException e) {
					channel.close();
					Thread.currentThread().interrupt();
					throw new IOException(e);
				}
				catch (AssertionError e) {
					channel.close();
					throw e;
				}
			}));
			try {
				assertTrue(opened.await(5, TimeUnit.SECONDS));
				var starting = new CountDownLatch(1);
				var holder = pool.submit(() -> {
					starting.countDown();
					try (var held = AliveLock.hold(run)) {
						var token = AliveLock.liveToken(run, true, path -> fail("Reopened local lifetime lock"));
						assertEquals(held.launcherToken(), token.orElseThrow());
						if (StopDirectory.supported(run)) {
							try (var directory = StopDirectory.open(run)) {
								assertThrows(IOException.class, () -> AliveLock.liveToken(directory));
							}
						}
					}
					return null;
				});
				assertTrue(starting.await(5, TimeUnit.SECONDS));
				assertThrows(java.util.concurrent.TimeoutException.class,
					() -> holder.get(250, TimeUnit.MILLISECONDS));
				releaseProbe.countDown();
				assertTrue(probe.get(5, TimeUnit.SECONDS).isEmpty());
				holder.get(5, TimeUnit.SECONDS);
			}
			finally {
				releaseProbe.countDown();
			}
		}
	}

	@Test
	void overlapDuringAProbeOfAnExternalHolderIsBusy() throws Exception {
		Process child = startChild();
		try (var pool = Executors.newSingleThreadExecutor()) {
			awaitHeld(child, 5);
			var probing = new CountDownLatch(1);
			var release = new CountDownLatch(1);
			var first = pool.submit(() -> AliveLock.liveness(dir, (channel, position, shared) -> {
				probing.countDown();
				try {
					assertTrue(release.await(5, TimeUnit.SECONDS));
				}
				catch (InterruptedException e) {
					Thread.currentThread().interrupt();
					throw new IOException(e);
				}
				return channel.tryLock(position, 1, shared);
			}));
			try {
				assertTrue(probing.await(5, TimeUnit.SECONDS));
				// Emulate the JVM's tentative lock registration before the first OS result.
				var other = AliveLock.liveness(dir, (channel, position, shared) -> {
					throw new OverlappingFileLockException();
				});
				assertEquals(AliveLock.Liveness.BUSY, other);
				assertFalse(first.isDone());
			}
			finally {
				release.countDown();
			}
			assertEquals(AliveLock.Liveness.PRESENT, first.get(5, TimeUnit.SECONDS));
		}
		finally {
			stop(child);
		}
	}

	@Test
	void failingPrepareReleaseClosesTheAcquisitionDescriptor() throws Exception {
		Path file = dir.resolve(AliveLock.FILE_NAME);
		var opened = new AtomicReference<FileChannel>();
		var failure = assertThrows(IOException.class, () -> AliveLock.tryHold(file,
			(channel, position, shared) -> {
				FileLock real = channel.tryLock(position, 1, shared);
				if (opened.compareAndSet(null, channel)) {
					assertNotNull(real);
					return new FileLock(channel, position, 1, shared) {
						@Override
						public boolean isValid() {
							return real.isValid();
						}

						@Override
						public void release() throws IOException {
							throw new IOException("Prepare release failed");
						}
					};
				}
				return real;
			}));
		try (var channel = opened.get()) {
			assertEquals("Prepare release failed", failure.getMessage());
			assertFalse(channel.isOpen(), "Acquisition still owns the lifetime descriptor");
		}
		assertFalse(AliveLock.launcherAlive(dir));
	}

	@Test
	void concurrentProbesInOneJvmNeverThrow() throws Exception {
		Files.createFile(dir.resolve(AliveLock.FILE_NAME));
		try (var pool = Executors.newFixedThreadPool(8)) {
			var probes = IntStream.range(0, 8)
				.mapToObj(i -> pool.submit(() -> {
					for (int attempt = 0; attempt < 30; attempt++) {
						assertNotEquals(AliveLock.Liveness.PRESENT, AliveLock.liveness(dir));
					}
				})).toList();
			for (var probe : probes) {
				probe.get(5, TimeUnit.SECONDS);
			}
		}
	}

	private Process startChild(String... mode) throws Exception {
		Path java = Path.of(System.getProperty("java.home"), "bin", "java");
		if (!Files.exists(java)) {
			java = java.resolveSibling("java.exe");
		}
		String test = Path.of(AliveLockHolderMain.class.getProtectionDomain().getCodeSource()
			.getLocation().toURI()).toString();
		String main = Path.of(AliveLock.class.getProtectionDomain().getCodeSource()
			.getLocation().toURI()).toString();
		ProcessBuilder child = new ProcessBuilder(java.toString(), "-cp", test + File.pathSeparator + main,
			AliveLockHolderMain.class.getName(), dir.toString());
		child.command().addAll(List.of(mode));
		return child.redirectErrorStream(true).start();
	}

	private static void awaitHeld(Process child, int seconds) throws Exception {
		try (var reader = Executors.newVirtualThreadPerTaskExecutor()) {
			var line = reader.submit(() -> {
				String next;
				while ((next = child.inputReader().readLine()) != null) {
					if (next.equals("HELD")) {
						return next;
					}
				}
				return "";
			});
			try {
				assertEquals("HELD", line.get(seconds, TimeUnit.SECONDS));
			}
			catch (Exception | AssertionError e) {
				stop(child);
				throw e;
			}
		}
	}

	private static void stop(Process child) throws IOException, InterruptedException {
		child.destroyForcibly();
		if (!child.waitFor(5, TimeUnit.SECONDS)) {
			throw new IOException("Test launcher did not stop");
		}
	}
}
