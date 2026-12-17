package ghidra.features.bsim.embedding.engine;

import static java.time.ZoneOffset.UTC;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class StartLockTest {
	private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-11-30T00:00:00Z"), UTC);
	@TempDir Path dir;

	@Test
	void onlyOneOfTwoThreadsAcquiresTheLock() throws Exception {
		assertOneWinner(CLOCK);
	}

	@Test
	void lockYoungerThanTheStartupBudgetIsRespected() throws Exception {
		Clock later = Clock.offset(CLOCK, Duration.ofSeconds(190));
		try (StartLock held = StartLock.tryAcquire(dir, CLOCK).orElseThrow()) {
			assertEquals(StartLock.State.HELD, StartLock.state(dir, later));
			assertTrue(StartLock.tryAcquire(dir, later).isEmpty());
		}
		assertEquals(StartLock.State.NONE, StartLock.state(dir, later));
	}

	@Test
	void staleLockIsReplacedByExactlyOneOfTwoBreakers() throws Exception {
		Clock later = Clock.offset(CLOCK, StartLock.STALE_AFTER);
		try (StartLock stale = StartLock.tryAcquire(dir, CLOCK).orElseThrow()) {
			assertEquals(StartLock.State.STALE, StartLock.state(dir, later));
			assertOneWinner(later);
		}
	}

	@Test
	void staleOwnerDoesNotDeleteItsReplacement() throws Exception {
		Clock later = Clock.offset(CLOCK, StartLock.STALE_AFTER);
		try (StartLock stale = StartLock.tryAcquire(dir, CLOCK).orElseThrow();
			 StartLock replacement = StartLock.tryAcquire(dir, later).orElseThrow()) {
			stale.close();
			assertEquals(StartLock.State.HELD, StartLock.state(dir, later));
		}
	}

	@Test
	void renewalGivesTheSameOwnerAFreshStartWindow() throws Exception {
		Clock renewal = Clock.offset(CLOCK, Duration.ofSeconds(89));
		Clock later = Clock.offset(renewal, Duration.ofSeconds(100));
		try (StartLock held = StartLock.tryAcquire(dir, CLOCK).orElseThrow()) {
			Path marker = dir.resolve("start.lock");
			String token = Files.readAllLines(marker).getLast();
			held.renew(renewal);
			assertEquals(token, Files.readAllLines(marker).getLast());
			assertTrue(StartLock.tryAcquire(dir, later).isEmpty());
		}
		assertEquals(StartLock.State.NONE, StartLock.state(dir, later));
	}

	@Test
	void replacedOwnerCannotRenewItsMarker() throws Exception {
		Clock later = Clock.offset(CLOCK, StartLock.STALE_AFTER);
		try (StartLock stale = StartLock.tryAcquire(dir, CLOCK).orElseThrow();
			 StartLock replacement = StartLock.tryAcquire(dir, later).orElseThrow()) {
			Path marker = dir.resolve("start.lock");
			String contents = Files.readString(marker);
			assertThrows(java.io.IOException.class, () -> stale.renew(later));
			assertEquals(contents, Files.readString(marker));
		}
	}

	@Test
	void firstStartSweepsOnlyOwnedStaleLockMarkers() throws Exception {
		Path old = Files.createFile(dir.resolve("start.lock.stale-183cbc0a-9eaa-4225-ab26-ce4b56e7b9ad"));
		Files.setLastModifiedTime(old, FileTime.from(CLOCK.instant().minus(StartLock.STALE_AFTER).minusSeconds(1)));
		Path recent = Files.createFile(dir.resolve("start.lock.stale-183cbc0a-9eaa-4225-ab26-ce4b56e7b9ae"));
		Files.setLastModifiedTime(recent, FileTime.from(CLOCK.instant()));
		Path unrelated = Files.createFile(dir.resolve("unrelated.lock"));
		StartLock.sweepAbandoned(dir, CLOCK);
		assertFalse(Files.exists(old));
		assertTrue(Files.exists(recent));
		assertTrue(Files.exists(unrelated));
	}

	@Test
	void futureTimestampProbeIsReadOnlyAndRecoveryAnchorsExpiry() throws Exception {
		Path marker = Files.writeString(dir.resolve("start.lock"),
			CLOCK.instant().plus(Duration.ofDays(365)) + "\nowner\n");
		FileTime future = FileTime.from(CLOCK.instant().plus(Duration.ofDays(365)));
		Files.setLastModifiedTime(marker, future);
		assertEquals(StartLock.State.HELD, StartLock.state(dir, CLOCK));
		assertFalse(Files.exists(dir.resolve("start.guard")));
		assertEquals(future, Files.getLastModifiedTime(marker));
		assertTrue(StartLock.tryAcquire(dir, CLOCK).isEmpty());
		assertEquals(StartLock.State.HELD, StartLock.state(dir, Clock.offset(CLOCK, Duration.ofSeconds(190))));
		assertEquals(StartLock.State.STALE, StartLock.state(dir, Clock.offset(CLOCK, StartLock.STALE_AFTER)));
	}

	@Test
	void existingGuardPermissionsAreTightened() throws Exception {
		assumeTrue(Files.getFileAttributeView(dir, PosixFileAttributeView.class) != null);
		Path guard = Files.createFile(dir.resolve("start.guard"));
		Files.setPosixFilePermissions(guard, PosixFilePermissions.fromString("rw-r--r--"));
		try (StartLock held = StartLock.tryAcquire(dir, CLOCK).orElseThrow()) {
			assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(guard));
		}
	}

	@Test
	void guardAndStartMarkerArePrivate() throws Exception {
		try (StartLock held = StartLock.tryAcquire(dir, CLOCK).orElseThrow()) {
			for (String name : List.of("start.guard", "start.lock")) {
				Path marker = dir.resolve(name);
				if (Files.getFileAttributeView(dir, PosixFileAttributeView.class) != null) {
					assertEquals(PosixFilePermissions.fromString("rw-------"),
						Files.getPosixFilePermissions(marker));
				}
				else {
					var acl = Files.getFileAttributeView(marker, java.nio.file.attribute.AclFileAttributeView.class);
					assertEquals(List.of(acl.getOwner()), acl.getAcl().stream()
						.map(java.nio.file.attribute.AclEntry::principal).distinct().toList());
				}
			}
		}
	}

	@Test
	void otherJvmCannotBreakOrCreateWhileGuardIsHeld() throws Exception {
		Path stale = Files.writeString(dir.resolve("start.lock"), CLOCK.instant().minus(StartLock.STALE_AFTER).minusSeconds(1) + "\n");
		Path guard = Files.createFile(dir.resolve("start.guard"));
		try (var channel = java.nio.channels.FileChannel.open(guard, java.nio.file.StandardOpenOption.WRITE);
			 var held = channel.lock()) {
			assertEquals("BUSY", launchContender());
			assertTrue(Files.exists(stale));
		}
		assertEquals("ACQUIRED", launchContender());
		assertFalse(Files.exists(stale));
	}

	@Test
	void waitingToReadThePublicationLatchDoesNotBlockAnotherRunDirectory() throws Exception {
		try (var marker = StartLock.tryAcquire(dir, CLOCK).orElseThrow();
			 var pool = Executors.newCachedThreadPool()) {
			Process peer = startChild("hold-guard");
			try {
				assertTrue(pool.submit(() -> peer.inputReader().lines().anyMatch("HELD"::equals))
					.get(5, TimeUnit.SECONDS));
				var reading = pool.submit(() -> StartLock.launcherPublished(dir));
				assertThrows(TimeoutException.class, () -> reading.get(250, TimeUnit.MILLISECONDS));
				var other = pool.submit(() -> {
					try (var acquired = StartLock.tryAcquire(dir.resolve("other"), CLOCK).orElseThrow()) {
						return true;
					}
				});
				assertTrue(other.get(2, TimeUnit.SECONDS));
				peer.getOutputStream().close();
				assertFalse(reading.get(2, TimeUnit.SECONDS));
			}
			finally {
				peer.getOutputStream().close();
				if (!peer.waitFor(5, TimeUnit.SECONDS)) {
					peer.destroyForcibly();
					assertTrue(peer.waitFor(5, TimeUnit.SECONDS));
				}
			}
		}
	}

	@Test
	void waitingToCloseDoesNotBlockAnotherRunDirectory() throws Exception {
		try (StartLock first = StartLock.tryAcquire(dir, CLOCK).orElseThrow();
			 var pool = Executors.newCachedThreadPool()) {
			Path unrelated = dir.resolve("other");
			Process peer = startChild("hold-guard");
			try {
				var ready = pool.submit(() -> peer.inputReader().lines().anyMatch("HELD"::equals));
				assertTrue(ready.get(5, TimeUnit.SECONDS), "Child did not acquire the guard");
				var closing = pool.submit(() -> {
					first.close();
					return null;
				});
				assertThrows(TimeoutException.class, () -> closing.get(250, TimeUnit.MILLISECONDS));
				var other = pool.submit(() -> {
					try (StartLock acquired = StartLock.tryAcquire(unrelated, CLOCK).orElseThrow()) {
						return StartLock.state(unrelated, CLOCK);
					}
				});
				assertEquals(StartLock.State.HELD, other.get(2, TimeUnit.SECONDS));
				peer.getOutputStream().close();
				closing.get(2, TimeUnit.SECONDS);
				assertEquals(StartLock.State.NONE, StartLock.state(dir, CLOCK));
			}
			finally {
				peer.getOutputStream().close();
				if (!peer.waitFor(5, TimeUnit.SECONDS)) {
					peer.destroyForcibly();
					peer.waitFor(5, TimeUnit.SECONDS);
				}
			}
		}
	}

	private Process startChild(String mode) throws Exception {
		Path binary = Path.of(System.getProperty("java.home"), "bin", "java");
		if (!Files.exists(binary)) {
			binary = binary.resolveSibling("java.exe");
		}
		String tests = Path.of(StartLockHolderMain.class.getProtectionDomain().getCodeSource()
			.getLocation().toURI()).toString();
		String main = Path.of(StartLock.class.getProtectionDomain().getCodeSource()
			.getLocation().toURI()).toString();
		return new ProcessBuilder(binary.toString(), "-cp", tests + java.io.File.pathSeparator + main,
			StartLockHolderMain.class.getName(), dir.toString(), CLOCK.instant().toString(), mode)
			.redirectErrorStream(true).start();
	}

	private String launchContender() throws Exception {
		Process child = startChild("contend");
		try {
			assertTrue(child.waitFor(10, TimeUnit.SECONDS));
			String output = new String(child.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
			assertEquals(0, child.exitValue(), output);
			return output.lines().reduce((first, last) -> last).orElseThrow();
		}
		finally {
			if (child.isAlive()) {
				child.destroyForcibly();
				child.waitFor(5, TimeUnit.SECONDS);
			}
		}
	}

	@Test
	void startTimeoutIsShorterThanStaleAge() {
		Duration startupBudget = BuiltinEngine.START_LOCK_TIMEOUT;
		assertTrue(StartLock.STALE_AFTER.minus(startupBudget).compareTo(Duration.ofSeconds(30)) >= 0);
	}

	private void assertOneWinner(Clock clock) throws Exception {
		CyclicBarrier barrier = new CyclicBarrier(2);
		try (var pool = Executors.newFixedThreadPool(2)) {
			var first = pool.submit(() -> {
				barrier.await(5, TimeUnit.SECONDS);
				return StartLock.tryAcquire(dir, clock);
			});
			var second = pool.submit(() -> {
				barrier.await(5, TimeUnit.SECONDS);
				return StartLock.tryAcquire(dir, clock);
			});
			List<StartLock> acquired = List.of(first.get(5, TimeUnit.SECONDS),
				second.get(5, TimeUnit.SECONDS)).stream().flatMap(Optional::stream).toList();
			try {
				assertEquals(1, acquired.size());
				assertEquals(StartLock.State.HELD, StartLock.state(dir, clock));
			}
			finally {
				for (StartLock lock : acquired) {
					lock.close();
				}
			}
		}
	}
}
