package ghidra.features.bsim.embedding.store;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Consumer;

import ghidra.features.bsim.embedding.identity.EbsimVersion;

/**
 * The exclusive write lock of a database folder, held while a rebuild or re-embed rewrites
 * {@code functions.tsv}, and during other database writes. Exclusive create prevents two
 * cooperating processes from holding it at once. A lock left by a stopped writer requires
 * explicit recovery before it can be removed.
 */
public final class DatabaseWriteLock implements AutoCloseable {

	/** The lock file's name in the database folder. */
	public static final String FILE_NAME = "ebsim-rebuild.lock";

	private static final String FINALIZING = "rebuild finalization";

	/**
	 * Runs at each initialization step of a created lock file ({@code created} before its file
	 * key is read, {@code keyed} before its ownership token is written); replaced by tests.
	 */
	static volatile Consumer<String> initializationStepForTests = step -> {
	};

	/** The locked folder as a real path (symbolic links resolved), for {@link #holds}. */
	private final Path directory;
	private final Path file;
	private final FileChannel channel;
	private final String owner = "owner=" + UUID.randomUUID();
	private Object fileKey;
	private boolean closed;
	private boolean recoveryRequired;

	private DatabaseWriteLock(Path directory, Path file, FileChannel channel) {
		this.directory = directory;
		this.file = file;
		this.channel = channel;
	}

	/**
	 * Takes the lock of {@code dir}, writing {@code <purpose> started <instant> by EBSim <version>}
	 * into the lock file.
	 *
	 * @param dir the database folder
	 * @param purpose what holds the lock, for example {@code rebuild}
	 * @return the lock; {@link #close()} releases it
	 * @throws IOException with {@link #refusalMessage} when the lock file already exists, or if the
	 *             folder does not exist or the file cannot be created or written
	 */
	public static DatabaseWriteLock acquire(Path dir, String purpose) throws IOException {
		Objects.requireNonNull(purpose, "purpose");
		// The real folder, as the file system resolves it (symbolic links and ".." included), so
		// every path to the database finds the same lock file.
		Path directory = dir.toRealPath();
		Path file = directory.resolve(FILE_NAME);
		FileChannel channel;
		try {
			channel = FileChannel.open(file, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE,
				LinkOption.NOFOLLOW_LINKS);
		}
		catch (FileAlreadyExistsException e) {
			throw new IOException(refusalMessage(file), e);
		}
		DatabaseWriteLock lock = new DatabaseWriteLock(directory, file, channel);
		try {
			initializationStepForTests.accept("created");
			lock.fileKey = Files.readAttributes(file, BasicFileAttributes.class,
				LinkOption.NOFOLLOW_LINKS).fileKey();
			initializationStepForTests.accept("keyed");
			lock.writeDescription(purpose + " started " + Instant.now() + " by EBSim " +
				EbsimVersion.current());
		}
		catch (IOException | RuntimeException e) {
			lock.abandon(e);
			throw e;
		}
		return lock;
	}

	/**
	 * Releases a lock whose initialization failed. Its ownership token may be missing, so the
	 * file is recognized by the file key read at creation. Without a key (its attributes could not
	 * be read, or the platform has none: {@code fileKey()} is always null on Windows) the file is
	 * removed unchecked, as this call created it exclusively a moment earlier.
	 */
	private synchronized void abandon(Exception failure) {
		closed = true;
		try {
			channel.close();
			if (fileKey == null || fileKey.equals(Files.readAttributes(file,
				BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS).fileKey())) {
				Files.deleteIfExists(file);
			}
		}
		catch (NoSuchFileException e) {
			// Already gone.
		}
		catch (IOException | RuntimeException e) {
			failure.addSuppressed(e);
		}
	}

	/**
	 * The lock file of {@code dir}, while one exists.
	 *
	 * @param dir the database folder, by any path to it
	 * @return the lock file in the real folder, or empty when the folder is not locked or does
	 *         not exist
	 */
	public static Optional<Path> held(Path dir) {
		Path file;
		try {
			file = dir.toRealPath().resolve(FILE_NAME);
		}
		catch (IOException e) {
			return Optional.empty();
		}
		return Files.exists(file) ? Optional.of(file) : Optional.empty();
	}

	/**
	 * Refuses with {@link #refusalMessage} while {@code dir} is locked.
	 *
	 * @param dir the database folder
	 * @throws IOException when the lock file exists
	 */
	public static void refuseWhileHeld(Path dir) throws IOException {
		Optional<Path> lock = held(dir);
		if (lock.isPresent()) {
			throw new IOException(refusalMessage(lock.get()));
		}
	}

	/**
	 * Why a write is refused while {@code lockFile} exists, and how to clear a stale lock. Only a
	 * lock that records a rebuild's finalization asks for the vectors to be restored, and names
	 * {@link LocalEmbeddingBsimStore#BACKUP_FILE_NAME} only when that file exists. Any other
	 * lock, including an empty or unreadable one, gets the general guidance.
	 *
	 * @param lockFile the lock file
	 * @return the message for people
	 */
	public static String refusalMessage(Path lockFile) {
		String description = description(lockFile);
		if (description != null && description.startsWith(FINALIZING)) {
			boolean backup = Files.exists(
				lockFile.resolveSibling(LocalEmbeddingBsimStore.BACKUP_FILE_NAME));
			return "Database write finalization may be incomplete (" + lockFile + ")." +
				" Make sure no EBSim process is using the database, verify the recorded model and" +
				" restore the matching vectors, then delete the lock file." +
				(backup ? " The vectors from before this rebuild are in " +
					LocalEmbeddingBsimStore.BACKUP_FILE_NAME + "." : "");
		}
		if (description == null && !Files.exists(lockFile, LinkOption.NOFOLLOW_LINKS)) {
			return "The database write lock (" + lockFile + ") has since been released. Try again.";
		}
		String instruction =
			" Make sure no EBSim process is using the database, then delete the lock file.";
		if (description == null) {
			return "A database write lock whose holder cannot be read is present (" + lockFile +
				"). A write may have stopped before it finished." + instruction;
		}
		return "A database write is in progress (" + lockFile + ")." + instruction;
	}

	/**
	 * Whether a present lock indicates that the vectors and identity may disagree: a rebuild's
	 * finalization, or a lock whose holder cannot be read.
	 */
	public static boolean needsRecovery(Path lockFile) {
		String description = description(lockFile);
		if (description == null) {
			return Files.exists(lockFile, LinkOption.NOFOLLOW_LINKS);
		}
		return description.startsWith(FINALIZING);
	}

	/** The lock file's first line; null when it is empty, missing or cannot be read. */
	private static String description(Path lockFile) {
		try (var reader = Files.newBufferedReader(lockFile, StandardCharsets.UTF_8)) {
			return reader.readLine();
		}
		catch (IOException e) {
			return null;
		}
	}

	private void writeDescription(String description) throws IOException {
		ByteBuffer data = StandardCharsets.UTF_8.encode(description + "\n" + owner + "\n");
		channel.position(0);
		while (data.hasRemaining()) {
			channel.write(data);
		}
		channel.truncate(channel.position());
	}

	/** Marks the interval in which the vectors and identity are replaced separately. */
	void beginFinalization() throws IOException {
		requireHeld(directory);
		// Write through the exclusively opened handle. It cannot address a replacement lock.
		writeDescription(FINALIZING);
		channel.force(true);
		recoveryRequired = true;
	}

	/** The vectors and metadata agree again, so closing can release the lock. */
	void finishFinalization() {
		recoveryRequired = false;
	}

	/**
	 * Whether this lock is still held on {@code dir}: not closed, for that folder (compared as
	 * real paths, so any path to it counts, through {@code .}, {@code ..} or a symbolic link),
	 * and the named file still belongs to this holder.
	 *
	 * @param dir a database folder
	 * @return true if the holder of this lock may write {@code dir}; false if {@code dir} cannot
	 *         be resolved
	 */
	public synchronized boolean holds(Path dir) {
		if (closed) {
			return false;
		}
		try {
			return directory.equals(dir.toRealPath()) && ownsFile();
		}
		catch (IOException e) {
			return false;
		}
	}

	private boolean ownsFile() throws IOException {
		try {
			var attrs = Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
			if (!attrs.isRegularFile() || (fileKey != null && !fileKey.equals(attrs.fileKey()))) {
				return false;
			}
			try (var reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
				reader.readLine();
				return owner.equals(reader.readLine());
			}
		}
		catch (NoSuchFileException e) {
			return false;
		}
	}

	/** Checks ownership immediately before a mutation. */
	void requireHeld(Path dir) throws IOException {
		if (!holds(dir)) {
			throw new IOException("This operation no longer holds the database write lock. Try again.");
		}
	}

	/** Releases this writer's lock. Closing twice does nothing more. */
	@Override
	public synchronized void close() throws IOException {
		if (closed) {
			return;
		}
		closed = true;
		channel.close();
		if (!recoveryRequired && ownsFile()) {
			Files.deleteIfExists(file);
		}
	}
}
