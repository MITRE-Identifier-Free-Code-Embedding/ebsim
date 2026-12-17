package ghidra.features.bsim.embedding.engine;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;
import static java.nio.file.StandardCopyOption.ATOMIC_MOVE;
import static java.nio.file.StandardOpenOption.TRUNCATE_EXISTING;
import static java.nio.file.StandardOpenOption.WRITE;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.FileTime;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

import ghidra.features.bsim.embedding.engine.launcher.AliveLock;
import ghidra.features.bsim.embedding.engine.launcher.EngineLauncher;
import ghidra.features.bsim.embedding.engine.launcher.OwnerOnlyFiles;
import ghidra.features.bsim.embedding.engine.launcher.PortFile;
import ghidra.features.bsim.embedding.engine.launcher.StartLockTiming;
import ghidra.features.bsim.embedding.engine.launcher.StopDirectory;
import ghidra.features.bsim.embedding.engine.launcher.StopRequest;

/** Coordinates starts and atomically retires an abandoned start attempt. */
public final class StartLock implements AutoCloseable {
	private static final String FILE_NAME = "start.lock";
	private static final String STALE_PREFIX = FILE_NAME + ".stale-";
	private static final Pattern STALE_NAME = Pattern.compile(Pattern.quote(STALE_PREFIX) +
		"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}");
	private static final Object GUARD_MUTEX = new Object();
	private static final Duration GUARD_TIMEOUT = Duration.ofSeconds(5);

	public static final Duration STALE_AFTER = StartLockTiming.STALE_AFTER;

	public enum State { NONE, HELD, STALE }

	private final Path file;
	private String ownership;

	private StartLock(Path file, String ownership) {
		this.file = file;
		this.ownership = ownership;
	}

	public static Optional<StartLock> tryAcquire(Path runDir, Clock clock) throws IOException {
		OwnerOnlyFiles.createPrivateDirectories(runDir);
		Path dir = runDir.toRealPath();
		synchronized (GUARD_MUTEX) {
			// Serialize the state check and move across processes so a late breaker cannot move
			// a fresh lock. Keep the guard inode so every process locks the same file.
			try (var channel = guard(dir); var held = channel.tryLock()) {
				if (held == null) {
					return Optional.empty();
				}
				Path file = dir.resolve(FILE_NAME);
				State state = state(file, clock.instant(), true);
				if (state == State.HELD) {
					return Optional.empty();
				}
				if (state == State.STALE) {
					retire(file);
				}
				String ownership = clock.instant() + "\n" + UUID.randomUUID() + "\n";
				OwnerOnlyFiles.createPrivateFile(file);
				try (var out = Files.newBufferedWriter(file, TRUNCATE_EXISTING, WRITE, NOFOLLOW_LINKS)) {
					out.write(ownership);
				}
				return Optional.of(new StartLock(file, ownership));
			}
		}
	}

	public static State state(Path runDir, Clock clock) throws IOException {
		return state(runDir.resolve(FILE_NAME), clock.instant(), false);
	}

	private static State state(Path file, Instant now, boolean repairFutureTimestamp) throws IOException {
		try {
			Instant created = timestamp(file);
			if (created.isAfter(now)) {
				created = Files.getLastModifiedTime(file, NOFOLLOW_LINKS).toInstant();
				if (created.isAfter(now)) {
					if (repairFutureTimestamp) {
						// Persist the observation without changing the owner's token.
						Files.getFileAttributeView(file, BasicFileAttributeView.class, NOFOLLOW_LINKS)
							.setTimes(FileTime.from(now), null, null);
					}
					created = now;
				}
			}
			return Duration.between(created, now).compareTo(STALE_AFTER) >= 0
					? State.STALE : State.HELD;
		}
		catch (NoSuchFileException e) {
			return State.NONE;
		}
	}

	private static Instant timestamp(Path file) throws IOException {
		try (var input = Files.newInputStream(file, NOFOLLOW_LINKS)) {
			String value = new String(input.readNBytes(128), java.nio.charset.StandardCharsets.UTF_8);
			return Instant.parse(value.lines().findFirst().orElse(""));
		}
		catch (DateTimeParseException e) {
			// A process can die just after exclusive creation, before writing its timestamp.
			return Files.getLastModifiedTime(file, NOFOLLOW_LINKS).toInstant();
		}
	}

	@Override
	public void close() throws IOException {
		updateMarker(null);
	}

	/** Give a new launcher a fresh marker after waiting for the previous launcher to exit. */
	void renew(Clock clock) throws IOException {
		updateMarker(clock.instant());
	}

	/** Serializes the private stop request with publication by the launcher JVM. */
	static boolean requestStartupStop(Path runDir, Process launcher, OutputStream command) throws IOException {
		return awaitGuard(runDir, channel -> {
			if (!launcher.isAlive() || channel.size() != 0) {
				return false;
			}
			command.write(EngineLauncher.STOP_REQUEST);
			command.flush();
			return true;
		});
	}

	static boolean launcherPublished(Path runDir) throws IOException {
		return awaitGuard(runDir, channel -> channel.size() != 0);
	}

	static boolean requestPublishedStop(StopDirectory directory, String token) throws IOException {
		try {
			return awaitGuard(() -> directory.openFile(StartLockTiming.GUARD_NAME, WRITE), channel -> {
				var live = PortFile.readLive(directory);
				if (live.isEmpty() || !live.get().stopSupported() ||
						!live.get().launcherToken().equals(token)) {
					return false;
				}
				StopRequest.write(directory, token);
				return true;
			});
		}
		catch (NoSuchFileException e) {
			return false;
		}
	}

	@FunctionalInterface
	private interface GuardOperation {
		boolean run(FileChannel channel) throws IOException;
	}

	private static boolean awaitGuard(Path runDir, GuardOperation operation) throws IOException {
		return awaitGuard(() -> guard(runDir), operation);
	}

	@FunctionalInterface
	private interface GuardChannel {
		FileChannel open() throws IOException;
	}

	private static boolean awaitGuard(GuardChannel guard, GuardOperation operation) throws IOException {
		long started = System.nanoTime();
		do {
			synchronized (GUARD_MUTEX) {
				try (var channel = guard.open(); var held = channel.tryLock()) {
					if (held != null) {
						return operation.run(channel);
					}
				}
			}
			pauseForGuard();
		} while (System.nanoTime() - started < GUARD_TIMEOUT.toNanos());
		throw new IOException("Timed out waiting for the engine start guard.");
	}

	private void updateMarker(Instant renewal) throws IOException {
		long started = System.nanoTime();
		do {
			if (updateIfReady(renewal)) {
				return;
			}
			pauseForGuard();
		} while (System.nanoTime() - started < GUARD_TIMEOUT.toNanos());
		throw new IOException("Timed out waiting to update the engine start lock.");
	}

	private static void pauseForGuard() throws IOException {
		try {
			Thread.sleep(50);
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new IOException("Interrupted while waiting for the engine start guard.", e);
		}
	}

	private boolean updateIfReady(Instant renewal) throws IOException {
		Path dir = file.getParent();
		synchronized (GUARD_MUTEX) {
			try (var channel = guard(dir); var held = channel.tryLock()) {
				if (held == null) {
					return false;
				}
				try (var input = Files.newInputStream(file, NOFOLLOW_LINKS)) {
					String value = new String(input.readNBytes(128),
						java.nio.charset.StandardCharsets.UTF_8);
					if (!ownership.equals(value)) {
						return lostMarker(renewal);
					}
				}
				catch (NoSuchFileException e) {
					return lostMarker(renewal);
				}
				if (renewal == null) {
					Files.delete(file);
				}
				else {
					String renewed = renewal + ownership.substring(ownership.indexOf('\n'));
					OwnerOnlyFiles.writeAtomically(file, renewed);
					// The preceding launcher has exited. Reset the publication latch for this launch.
					channel.truncate(0);
					ownership = renewed;
				}
				return true;
			}
		}
	}

	private static boolean lostMarker(Instant renewal) throws IOException {
		if (renewal != null) {
			throw new IOException("The built-in engine start lock changed before launch.");
		}
		return true;
	}

	private static FileChannel guard(Path dir) throws IOException {
		Path file = dir.resolve(StartLockTiming.GUARD_NAME);
		OwnerOnlyFiles.ensurePrivateFile(file);
		return FileChannel.open(file, WRITE, NOFOLLOW_LINKS);
	}

	private static void retire(Path file) throws IOException {
		Path retired = file.resolveSibling(STALE_PREFIX + UUID.randomUUID());
		Files.move(file, retired, ATOMIC_MOVE);
		try {
			Files.deleteIfExists(retired);
		}
		catch (IOException | SecurityException e) {
			System.getLogger(StartLock.class.getName()).log(System.Logger.Level.WARNING,
				"Could not remove a retired engine start marker.");
		}
	}

	/** Sweeps one run directory whose containment in the engine cache the caller has checked. */
	static void sweepAbandoned(Path dir, Clock clock) throws IOException {
		Instant now = clock.instant();
		Instant cutoff = now.minus(STALE_AFTER);
		Path start = dir.resolve(FILE_NAME);
		Path port = dir.resolve(PortFile.FILE_NAME);
		if (!Files.isRegularFile(start, NOFOLLOW_LINKS) && !oldRegularFile(port, cutoff)) {
			cleanStaleMarkers(dir, cutoff);
			return;
		}
		synchronized (GUARD_MUTEX) {
			try (var channel = guard(dir); var held = channel.tryLock()) {
				if (held == null) {
					return;
				}
				State status = state(start, now, true);
				if (status != State.HELD && AliveLock.discardAbandonedPort(dir, cutoff)) {
					if (status == State.STALE) {
						retire(start);
					}
					cleanStaleMarkers(dir, cutoff);
				}
			}
		}
	}

	private static void cleanStaleMarkers(Path dir, Instant cutoff) throws IOException {
		try (var children = Files.newDirectoryStream(dir,
				path -> STALE_NAME.matcher(path.getFileName().toString()).matches())) {
			for (Path child : children) {
				if (oldRegularFile(child, cutoff)) {
					Files.deleteIfExists(child);
				}
			}
		}
	}

	private static boolean oldRegularFile(Path path, Instant cutoff) throws IOException {
		return Files.isRegularFile(path, NOFOLLOW_LINKS) &&
			!Files.getLastModifiedTime(path, NOFOLLOW_LINKS).toInstant().isAfter(cutoff);
	}
}
