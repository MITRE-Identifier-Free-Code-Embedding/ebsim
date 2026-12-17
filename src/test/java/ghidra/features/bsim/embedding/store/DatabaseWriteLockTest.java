package ghidra.features.bsim.embedding.store;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The recovery guidance and lifecycle of {@link DatabaseWriteLock}. */
class DatabaseWriteLockTest {

	private static final String GENERIC =
		"Make sure no EBSim process is using the database, then delete the lock file.";

	@TempDir
	Path tmp;

	@AfterEach
	void tearDown() {
		DatabaseWriteLock.initializationStepForTests = step -> {
		};
	}

	@Test
	void emptyLockGetsGenericGuidanceWithoutClaimingABackup() throws Exception {
		Path dir = databaseWithBackup();
		Path lock = Files.createFile(dir.resolve(DatabaseWriteLock.FILE_NAME));
		assertGeneric(DatabaseWriteLock.refusalMessage(lock), lock);
	}

	@Test
	void unreadableLockGetsGenericGuidanceWithoutClaimingABackup() throws Exception {
		Path dir = databaseWithBackup();
		Path lock = Files.writeString(dir.resolve(DatabaseWriteLock.FILE_NAME),
			"rebuild finalization\nowner=x\n");
		assumeTrue(Files.getFileStore(lock).supportsFileAttributeView("posix"));
		Files.setPosixFilePermissions(lock, PosixFilePermissions.fromString("---------"));
		try {
			assumeFalse(Files.isReadable(lock), "test must be able to deny reading the lock");
			assertGeneric(DatabaseWriteLock.refusalMessage(lock), lock);
			assertTrue(DatabaseWriteLock.needsRecovery(lock), "readers still warn conservatively");
		}
		finally {
			Files.setPosixFilePermissions(lock, PosixFilePermissions.fromString("rw-------"));
		}
	}

	@Test
	void ordinaryWriteLockGetsGenericGuidanceWithoutClaimingABackup() throws Exception {
		Path dir = databaseWithBackup();
		try (DatabaseWriteLock held = DatabaseWriteLock.acquire(dir, "append functions")) {
			Path lock = DatabaseWriteLock.held(dir).orElseThrow();
			String message = DatabaseWriteLock.refusalMessage(lock);
			assertGeneric(message, lock);
			assertTrue(message.startsWith("A database write is in progress (" + lock + ")."), message);
		}
	}

	@Test
	void rebuildFinalizationLockNamesTheBackupOnlyWhenItExists() throws Exception {
		Path dir = Files.createDirectories(tmp.resolve("db"));
		Path lock = Files.writeString(dir.resolve(DatabaseWriteLock.FILE_NAME),
			"rebuild finalization\nowner=x\n");
		String withoutBackup = DatabaseWriteLock.refusalMessage(lock);
		assertTrue(withoutBackup.contains("finalization may be incomplete"), withoutBackup);
		assertTrue(withoutBackup.contains("Make sure no EBSim process is using the database"),
			withoutBackup);
		assertFalse(withoutBackup.contains(LocalEmbeddingBsimStore.BACKUP_FILE_NAME), withoutBackup);

		Files.writeString(dir.resolve(LocalEmbeddingBsimStore.BACKUP_FILE_NAME), "old vectors\n");
		String withBackup = DatabaseWriteLock.refusalMessage(lock);
		assertTrue(withBackup.startsWith(withoutBackup), withBackup);
		assertTrue(withBackup.contains(LocalEmbeddingBsimStore.BACKUP_FILE_NAME), withBackup);
	}

	@Test
	void initializationFailureWithoutAFileKeyRemovesTheLockItCreated() throws Exception {
		Path dir = Files.createDirectories(tmp.resolve("db"));
		// Fails where the file key is read, so abandon has no key to compare.
		failAt("created", () -> assertTrue(DatabaseWriteLock.held(dir).isPresent()));
		assertThrows(UncheckedIOException.class, () -> DatabaseWriteLock.acquire(dir, "configure"));
		assertTrue(DatabaseWriteLock.held(dir).isEmpty());
		assertAcquirable(dir);
	}

	@Test
	void initializationFailureAfterTheKeyIsReadRemovesTheLockItCreated() throws Exception {
		Path dir = Files.createDirectories(tmp.resolve("db"));
		// Fails where the ownership token is written, after the key was read.
		failAt("keyed", () -> assertTrue(DatabaseWriteLock.held(dir).isPresent()));
		assertThrows(UncheckedIOException.class, () -> DatabaseWriteLock.acquire(dir, "configure"));
		assertTrue(DatabaseWriteLock.held(dir).isEmpty());
		assertAcquirable(dir);
	}

	@Test
	void initializationFailureNeverRemovesALockThatReplacedItsFile() throws Exception {
		Path dir = Files.createDirectories(tmp.resolve("db"));
		Path lock = dir.toRealPath().resolve(DatabaseWriteLock.FILE_NAME);
		failAt("keyed", () -> {
			try {
				Files.move(lock, dir.resolve("retired-lock"));
				Files.writeString(lock, "configure started by another process\nowner=other\n");
			}
			catch (IOException e) {
				throw new UncheckedIOException(e);
			}
		});
		assertThrows(UncheckedIOException.class, () -> DatabaseWriteLock.acquire(dir, "configure"));
		assertEquals("configure started by another process\nowner=other\n", Files.readString(lock));
	}

	@Test
	void lockReleasedBeforeTheRefusalIsWordedAsReleased() throws Exception {
		Path dir = Files.createDirectories(tmp.resolve("db"));
		Path lock = dir.resolve(DatabaseWriteLock.FILE_NAME);
		String message = DatabaseWriteLock.refusalMessage(lock);
		assertTrue(message.contains("has since been released"), message);
		assertTrue(message.endsWith("Try again."), message);
		assertFalse(message.contains("cannot be read"), message);
		assertFalse(message.contains("delete the lock file"), message);
	}

	/** Runs {@code before} at initialization step {@code step} and then fails there. */
	private static void failAt(String step, Runnable before) {
		DatabaseWriteLock.initializationStepForTests = current -> {
			if (current.equals(step)) {
				before.run();
				throw new UncheckedIOException(new IOException("disk full"));
			}
		};
	}

	private static void assertAcquirable(Path dir) throws IOException {
		DatabaseWriteLock.initializationStepForTests = step -> {
		};
		try (DatabaseWriteLock lock = DatabaseWriteLock.acquire(dir, "configure")) {
			assertTrue(lock.holds(dir));
		}
	}

	private Path databaseWithBackup() throws IOException {
		Path dir = Files.createDirectories(tmp.resolve("db"));
		Files.writeString(dir.resolve(LocalEmbeddingBsimStore.BACKUP_FILE_NAME), "unrelated vectors\n");
		return dir;
	}

	private static void assertGeneric(String message, Path lock) {
		assertTrue(message.contains(lock.toString()), message);
		assertTrue(message.endsWith(GENERIC), message);
		assertFalse(message.contains(LocalEmbeddingBsimStore.BACKUP_FILE_NAME), message);
		assertFalse(message.contains("restore"), message);
	}
}
