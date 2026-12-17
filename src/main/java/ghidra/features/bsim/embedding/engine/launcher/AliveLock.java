package ghidra.features.bsim.embedding.engine.launcher;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.file.LinkOption.NOFOLLOW_LINKS;
import static java.nio.file.StandardOpenOption.READ;
import static java.nio.file.StandardOpenOption.WRITE;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/** Binds the live launcher to the generation of the port record it publishes. */
public final class AliveLock implements AutoCloseable {
	public static final String FILE_NAME = "alive.lock";
	private static final Duration HOLD_TIMEOUT = Duration.ofSeconds(5);
	private static final Pattern TOKEN = Pattern.compile("[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}");
	private static final int TOKEN_BYTES = 36;
	// Windows locks the bytes themselves. Leave the token readable while the launcher is alive.
	private static final long PREPARE_BYTE = 128;
	private static final long LIVE_BYTE = 129;
	private static final LockAttempt TRY_LOCK = (channel, position, shared) -> channel.tryLock(position, 1, shared);
	private static final Map<Path, AliveLock> HOLDERS = new HashMap<>();
	// Closing any descriptor for the same inode can release this JVM's POSIX locks.
	// Reserve descriptor access in memory, then do filesystem work outside the monitor.
	private static final Set<Path> CHANGING = new HashSet<>();
	private static final Map<Path, Integer> PATH_PROBES = new HashMap<>();
	private static int boundProbes;

	private final Path file;
	private final FileChannel channel;
	private final FileLock lock;
	private final String launcherToken;

	private AliveLock(Path file, FileChannel channel, FileLock lock, String launcherToken) {
		this.file = file;
		this.channel = channel;
		this.lock = lock;
		this.launcherToken = launcherToken;
	}

	public String launcherToken() {
		return launcherToken;
	}

	/** Call while the parent client owns StartLock, before starting the model server. */
	public static AliveLock hold(Path runDir) throws IOException {
		Path file = runDir.toRealPath().resolve(FILE_NAME);
		long start = System.nanoTime();
		do {
			if (beginChange(file)) {
				AliveLock held = null;
				try {
					held = tryHold(file);
					if (held != null) {
						return held;
					}
				}
				finally {
					endChange(file, held);
				}
			}
			try {
				Thread.sleep(100);
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				throw new IOException("Interrupted while taking the launcher lock", e);
			}
		} while (System.nanoTime() - start < HOLD_TIMEOUT.toNanos());
		throw new IOException("Another launcher is running for " + runDir);
	}

	private static boolean beginChange(Path file) {
		synchronized (HOLDERS) {
			return boundProbes == 0 && !HOLDERS.containsKey(file) && !PATH_PROBES.containsKey(file)
				&& CHANGING.add(file);
		}
	}

	private static void endChange(Path file, AliveLock holder) {
		synchronized (HOLDERS) {
			if (holder != null) {
				HOLDERS.put(file, holder);
			}
			CHANGING.remove(file);
			HOLDERS.notifyAll();
		}
	}

	private static AliveLock tryHold(Path file) throws IOException {
		return tryHold(file, TRY_LOCK);
	}

	@FunctionalInterface
	interface LockAttempt {
		FileLock tryLock(FileChannel channel, long position, boolean shared) throws IOException;
	}

	static AliveLock tryHold(Path file, LockAttempt attempt) throws IOException {
		OwnerOnlyFiles.ensurePrivateFile(file);
		FileChannel channel = FileChannel.open(file, READ, WRITE, NOFOLLOW_LINKS);
		AliveLock holder = null;
		try {
			String token;
			FileLock held;
			try (var prepare = attempt.tryLock(channel, PREPARE_BYTE, false)) {
				if (prepare == null || !lifetimeIsFree(channel, attempt)) {
					return null;
				}
				// Serialize replacement, clear the previous record, then publish this
				// generation in the lock file before clients can observe it as held.
				PortFile.delete(file.resolveSibling(PortFile.FILE_NAME));
				StopRequest.clear(file.getParent());
				token = UUID.randomUUID().toString();
				channel.truncate(0);
				ByteBuffer encoded = US_ASCII.encode(token);
				while (encoded.hasRemaining()) {
					channel.write(encoded);
				}
				held = attempt.tryLock(channel, LIVE_BYTE, false);
			}
			// A failed prepare release leaves ownership here so the channel is closed.
			if (held != null) {
				holder = new AliveLock(file, channel, held, token);
			}
			return holder;
		}
		catch (OverlappingFileLockException e) {
			return null;
		}
		finally {
			if (holder == null) {
				channel.close();
			}
		}
	}

	/** Called under the start guard after the caller has ruled out a young start attempt. */
	public static boolean discardAbandonedPort(Path runDir, Instant cutoff) throws IOException {
		Path file = runDir.toRealPath().resolve(FILE_NAME);
		Path port = file.resolveSibling(PortFile.FILE_NAME);
		if (!beginChange(file)) {
			return false;
		}
		try {
			OwnerOnlyFiles.ensurePrivateFile(file);
			try (var channel = FileChannel.open(file, READ, WRITE, NOFOLLOW_LINKS);
				 var prepare = channel.tryLock(PREPARE_BYTE, 1, false)) {
				if (prepare == null || !lifetimeIsFree(channel)) {
					return false;
				}
				if (Files.isRegularFile(port, NOFOLLOW_LINKS) &&
					!Files.getLastModifiedTime(port, NOFOLLOW_LINKS).toInstant().isAfter(cutoff)) {
					PortFile.delete(port);
				}
				return true;
			}
			catch (OverlappingFileLockException e) {
				return false;
			}
		}
		finally {
			endChange(file, null);
		}
	}

	private static boolean lifetimeIsFree(FileChannel channel) throws IOException {
		return lifetimeIsFree(channel, TRY_LOCK);
	}

	private static boolean lifetimeIsFree(FileChannel channel, LockAttempt attempt) throws IOException {
		try (var probe = attempt.tryLock(channel, LIVE_BYTE, true)) {
			return probe != null;
		}
	}

	/** A concurrent probe means the caller cannot yet rule out a launcher. */
	public static boolean launcherAlive(Path runDir) {
		return liveness(runDir) != Liveness.ABSENT;
	}

	public enum Liveness { PRESENT, ABSENT, BUSY }

	public static Liveness liveness(Path runDir) {
		return liveness(runDir, TRY_LOCK);
	}

	static Liveness liveness(Path runDir, LockAttempt attempt) {
		try {
			return probePath(runDir, true, file -> FileChannel.open(file, READ, NOFOLLOW_LINKS), attempt)
				.isPresent() ? Liveness.PRESENT : Liveness.ABSENT;
		}
		catch (OverlappingFileLockException e) {
			return Liveness.BUSY;
		}
	}

	/** Verifies a publication belonging to an external launcher, even after it withdraws its port. */
	public static boolean matchesLauncher(Path runDir, String token) {
		return validToken(token) && liveToken(runDir, false).filter(token::equals).isPresent();
	}

	/** Observes the lifetime lock through the same open directory as the control files. */
	static Optional<String> liveToken(StopDirectory directory) throws IOException {
		synchronized (HOLDERS) {
			// A directory handle can outlive its pathname. Exclude all local lock
			// changes while opening or closing a descriptor relative to that handle.
			if (!HOLDERS.isEmpty() || !CHANGING.isEmpty()) {
				throw new IOException("Cannot observe an external launcher while a local lifetime lock is held or changing.");
			}
			boundProbes++;
		}
		try (var channel = directory.openFile(FILE_NAME, READ)) {
			return probeToken(channel, TRY_LOCK);
		}
		catch (OverlappingFileLockException e) {
			throw new IOException("Could not observe the engine lifetime lock.", e);
		}
		finally {
			synchronized (HOLDERS) {
				boundProbes--;
			}
		}
	}

	private static Optional<String> probeToken(FileChannel channel, LockAttempt attempt) throws IOException {
		if (lifetimeIsFree(channel, attempt)) {
			return Optional.empty();
		}
		String token = readToken(channel);
		if (!validToken(token)) {
			throw new IOException("Invalid engine lifetime lock.");
		}
		return lifetimeIsFree(channel, attempt) ? Optional.empty() : Optional.of(token);
	}

	private static String readToken(FileChannel channel) throws IOException {
		ByteBuffer data = ByteBuffer.allocate(TOKEN_BYTES + 1);
		while (data.hasRemaining() && channel.read(data) > 0) {
			// Read one bounded token; an interrupted or partial write fails closed.
		}
		return US_ASCII.decode(data.flip()).toString();
	}

	static Optional<String> liveToken(Path runDir, boolean includeLocalHolder) {
		return liveToken(runDir, includeLocalHolder, file -> FileChannel.open(file, READ, NOFOLLOW_LINKS));
	}

	@FunctionalInterface
	interface ProbeChannel {
		FileChannel open(Path file) throws IOException;
	}

	static Optional<String> liveToken(Path runDir, boolean includeLocalHolder, ProbeChannel opener) {
		try {
			return probePath(runDir, includeLocalHolder, opener, TRY_LOCK);
		}
		catch (OverlappingFileLockException e) {
			// An overlap supplies no token that can authorize using the endpoint.
			return Optional.empty();
		}
	}

	private static Optional<String> probePath(Path runDir, boolean includeLocalHolder,
			ProbeChannel opener, LockAttempt attempt) {
		try {
			Path file = runDir.toRealPath().resolve(FILE_NAME);
			synchronized (HOLDERS) {
				// Preserve the same-path view during acquisition, cleanup and close.
				// Waiting releases the monitor, so other paths and probes can proceed.
				while (CHANGING.contains(file)) {
					HOLDERS.wait();
				}
				AliveLock local = HOLDERS.get(file);
				if (local != null) {
					return includeLocalHolder ? Optional.of(local.launcherToken()) : Optional.empty();
				}
				PATH_PROBES.merge(file, 1, Integer::sum);
			}
			try {
				if (!Files.isRegularFile(file, NOFOLLOW_LINKS)) {
					return Optional.empty();
				}
				try (var channel = opener.open(file)) {
					return probeToken(channel, attempt);
				}
			}
			finally {
				synchronized (HOLDERS) {
					PATH_PROBES.compute(file, (path, count) -> count == 1 ? null : count - 1);
				}
			}
		}
		catch (IOException | SecurityException e) {
			return Optional.empty();
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			return Optional.empty();
		}
	}

	static boolean validToken(String token) {
		return token != null && TOKEN.matcher(token).matches();
	}

	@Override
	public void close() throws IOException {
		synchronized (HOLDERS) {
			if (!HOLDERS.remove(file, this)) {
				return;
			}
			CHANGING.add(file);
		}
		try (channel; lock) {
			// Release the OS lock before closing the channel.
		}
		finally {
			endChange(file, null);
		}
	}
}
