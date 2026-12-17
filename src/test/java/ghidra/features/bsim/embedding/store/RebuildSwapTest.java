package ghidra.features.bsim.embedding.store;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.LocalDate;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.core.BsimLikeFunction;
import ghidra.features.bsim.embedding.core.EmbeddingProvider;
import ghidra.features.bsim.embedding.core.EmbeddingPurpose;
import ghidra.features.bsim.embedding.core.EmbeddingVector;
import ghidra.features.bsim.embedding.identity.DatabaseIdentity;
import ghidra.features.bsim.embedding.identity.DatabaseIdentityFile;
import ghidra.features.bsim.embedding.identity.InputRule;
import ghidra.features.bsim.embedding.identity.RebuildScope;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

/** The swap at the end of {@link LocalEmbeddingBsimStore#rebuildVectors}. */
class RebuildSwapTest {

	private static final String OLD_BACKUP = "the previous rebuild's backup\n";

	@TempDir
	Path tmp;

	@Test
	void indexInvalidationFailureAfterSwapRestoresTheOldVectorsAndIdentity() throws Exception {
		EmbeddingDatabaseConfig config =
			new EmbeddingDatabaseConfig(tmp.resolve("db"), "http://127.0.0.1:1", "m", 2);
		LocalEmbeddingBsimStore.create(config);
		LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
		store.addFunctions(List.of(function("a", 1)), new FixedProvider());
		DatabaseIdentity original = DatabaseIdentity.published("previous", InputRule.DEFAULT,
			0.995, LocalDate.now());
		DatabaseIdentityFile.write(config.directory(), original);
		Path functions = config.directory().resolve(LocalEmbeddingBsimStore.FUNCTIONS_FILE_NAME);
		byte[] before = Files.readAllBytes(functions);
		Path blockedManifest = Files.createDirectory(LuceneEmbeddingIndex.manifestPath(config));
		Files.writeString(blockedManifest.resolve("occupant"), "cannot delete a nonempty directory");

		assertThrows(IOException.class, () -> store.rebuildVectors(
			(function, purpose) -> new EmbeddingVector(new float[] { 0f, 1f }),
			RebuildScope.ALL_ROWS,
			DatabaseIdentity.published("replacement", InputRule.DEFAULT, 0.995, LocalDate.now()),
			TaskMonitor.DUMMY));

		assertArrayEquals(before, Files.readAllBytes(functions));
		assertArrayEquals(before, Files.readAllBytes(config.directory()
			.resolve(LocalEmbeddingBsimStore.BACKUP_FILE_NAME)));
		assertEquals(original, DatabaseIdentityFile.read(config.directory()));
		assertTrue(DatabaseWriteLock.held(config.directory()).isEmpty());
	}

	@Test
	void metadataFailureWithFailedRollbackLeavesDurableRecoveryLock() throws Exception {
		var config = new EmbeddingDatabaseConfig(tmp.resolve("db"), "http://127.0.0.1:1", "m", 2);
		var store = LocalEmbeddingBsimStore.open(config);
		store.addFunctions(List.of(function("a", 1)), new FixedProvider());
		DatabaseIdentity original = DatabaseIdentity.published("previous", InputRule.DEFAULT,
			0.995, LocalDate.now());
		DatabaseIdentityFile.write(config.directory(), original);
		Path configFile = config.directory().resolve(LocalEmbeddingBsimStore.CONFIG_FILE_NAME);
		Path functions = config.directory().resolve(LocalEmbeddingBsimStore.FUNCTIONS_FILE_NAME);
		byte[] before = Files.readAllBytes(functions);
		Path savedConfig = tmp.resolve("saved-config");
		var monitor = new TaskMonitorAdapter(true) {
			@Override
			public void setMessage(String message) {
				if (message.equals("Recording rebuilt model identity")) {
					assertDoesNotThrow(() -> {
						assertFalse(java.util.Arrays.equals(before, Files.readAllBytes(functions)));
						Files.move(configFile, savedConfig);
						Files.createDirectory(configFile);
						Files.writeString(configFile.resolve("occupant"), "cannot replace this directory");
					});
				}
			}
		};
		IOException failure = assertThrows(IOException.class, () -> store.rebuildVectors(
			(fn, purpose) -> new EmbeddingVector(new float[] { 0f, 1f }),
			RebuildScope.ALL_ROWS, DatabaseIdentity.published("replacement", InputRule.DEFAULT,
				0.995, LocalDate.now()), monitor));
		assertTrue(failure.getMessage().contains("restore the matching vectors, then delete the lock file"),
			failure.getMessage());
		assertTrue(failure.getMessage().contains(LocalEmbeddingBsimStore.BACKUP_FILE_NAME),
			failure.getMessage());
		assertTrue(DatabaseWriteLock.held(config.directory()).isPresent());
		assertArrayEquals(before, Files.readAllBytes(functions));
		assertArrayEquals(before, Files.readAllBytes(config.directory()
			.resolve(LocalEmbeddingBsimStore.BACKUP_FILE_NAME)));
		Files.delete(configFile.resolve("occupant"));
		Files.delete(configFile);
		Files.move(savedConfig, configFile);
		assertThrows(IOException.class, () -> LocalEmbeddingBsimStore.open(config)
			.addFunctions(List.of(function("b", 2)), new FixedProvider()));
		assertEquals(original, DatabaseIdentityFile.read(config.directory()));
	}

	@Test
	void vanishedFinalizationLockWarnsThatVectorsAndIdentityMayDisagree() throws Exception {
		var config = new EmbeddingDatabaseConfig(tmp.resolve("db"), "http://127.0.0.1:1", "m", 2);
		var store = LocalEmbeddingBsimStore.open(config);
		store.addFunctions(List.of(function("a", 1)), new FixedProvider());
		DatabaseIdentity original = DatabaseIdentity.published("previous", InputRule.DEFAULT,
			0.995, LocalDate.now());
		DatabaseIdentityFile.write(config.directory(), original);
		Path functions = config.directory().resolve(LocalEmbeddingBsimStore.FUNCTIONS_FILE_NAME);
		String before = Files.readString(functions);
		var monitor = new TaskMonitorAdapter(true) {
			@Override
			public void setMessage(String message) {
				if (message.equals("Recording rebuilt model identity")) {
					assertDoesNotThrow(() -> Files.delete(
						config.directory().resolve(DatabaseWriteLock.FILE_NAME)));
				}
			}
		};

		IOException failure = assertThrows(IOException.class, () -> store.rebuildVectors(
			(fn, purpose) -> new EmbeddingVector(new float[] { 0f, 1f }),
			RebuildScope.ALL_ROWS, DatabaseIdentity.published("replacement", InputRule.DEFAULT,
				0.995, LocalDate.now()), monitor));

		assertTrue(DatabaseWriteLock.held(config.directory()).isEmpty());
		assertNotEquals(before, Files.readString(functions));
		assertEquals(original, DatabaseIdentityFile.read(config.directory()));
		assertTrue(failure.getMessage().contains("vectors and the recorded identity may disagree"),
			failure.getMessage());
		assertTrue(failure.getMessage().contains("Run Rebuild vectors again"), failure.getMessage());
		assertTrue(failure.getMessage().contains(failure.getCause().getMessage()), failure.getMessage());
	}

	@Test
	void failedMoveWithUnknownOutcomeWarnsAfterLosingTheLock() throws Exception {
		var config = new EmbeddingDatabaseConfig(tmp.resolve("db"), "http://127.0.0.1:1", "m", 2);
		var store = LocalEmbeddingBsimStore.open(config);
		store.addFunctions(List.of(function("a", 1)), new FixedProvider());
		var original = DatabaseIdentity.published("previous", InputRule.DEFAULT, 0.995, LocalDate.now());
		DatabaseIdentityFile.write(config.directory(), original);
		Path functions = config.directory().resolve(LocalEmbeddingBsimStore.FUNCTIONS_FILE_NAME);
		String before = Files.readString(functions);
		store.rebuildVectorMove = (source, destination) -> {
			Files.move(source, destination, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
			Files.delete(config.directory().resolve(DatabaseWriteLock.FILE_NAME));
			throw new IOException("Replacement reported a failure");
		};

		var failure = assertThrows(IOException.class, () -> store.rebuildVectors(
			(fn, purpose) -> new EmbeddingVector(new float[] { 0f, 1f }), RebuildScope.ALL_ROWS,
			DatabaseIdentity.published("replacement", InputRule.DEFAULT, 0.995, LocalDate.now()),
			TaskMonitor.DUMMY));
		assertNotEquals(before, Files.readString(functions));
		assertEquals(original, DatabaseIdentityFile.read(config.directory()));
		assertTrue(failure.getMessage().contains("vectors and the recorded identity may disagree"),
			failure.getMessage());
		assertTrue(failure.getMessage().contains("Replacement reported a failure"), failure.getMessage());
	}

	@Test
	void vanishedLockBeforeSwapDoesNotClaimDatabaseIsIntact() throws Exception {
		var config = new EmbeddingDatabaseConfig(tmp.resolve("db"), "http://127.0.0.1:1", "m", 2);
		var store = LocalEmbeddingBsimStore.open(config);
		store.addFunctions(List.of(function("a", 1)), new FixedProvider());
		var original = DatabaseIdentity.published("previous", InputRule.DEFAULT, 0.995, LocalDate.now());
		var external = DatabaseIdentity.published("changed", InputRule.DEFAULT, 0.995, LocalDate.now());
		DatabaseIdentityFile.write(config.directory(), original);
		Path functions = config.directory().resolve(LocalEmbeddingBsimStore.FUNCTIONS_FILE_NAME);
		byte[] before = Files.readAllBytes(functions);
		var monitor = new TaskMonitorAdapter(true) {
			@Override
			public void setMessage(String message) {
				if (message.equals("Replacing stored vectors")) {
					assertDoesNotThrow(() -> {
						Files.delete(config.directory().resolve(DatabaseWriteLock.FILE_NAME));
						DatabaseIdentityFile.write(config.directory(), external);
					});
				}
			}
		};

		var failure = assertThrows(IOException.class, () -> store.rebuildVectors(
			(fn, purpose) -> new EmbeddingVector(new float[] { 0f, 1f }), RebuildScope.ALL_ROWS,
			DatabaseIdentity.published("replacement", InputRule.DEFAULT, 0.995, LocalDate.now()),
			monitor));
		assertArrayEquals(before, Files.readAllBytes(functions));
		assertEquals(external, DatabaseIdentityFile.read(config.directory()));
		assertTrue(failure.getMessage().contains("This rebuild did not replace the stored vectors."),
			failure.getMessage());
		assertFalse(failure.getMessage().contains("intact"), failure.getMessage());
	}

	@Test
	void missingConfigAfterTheBackupCopyAbortsWithoutReplacingFiles() throws Exception {
		EmbeddingDatabaseConfig config =
			new EmbeddingDatabaseConfig(tmp.resolve("db"), "http://127.0.0.1:1", "m", 2);
		LocalEmbeddingBsimStore.create(config);
		LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
		store.addFunctions(List.of(function("a", 1)), new FixedProvider());
		Path functions = config.directory().resolve(LocalEmbeddingBsimStore.FUNCTIONS_FILE_NAME);
		Path backup = config.directory().resolve(LocalEmbeddingBsimStore.BACKUP_FILE_NAME);
		Files.writeString(backup, OLD_BACKUP);
		String before = Files.readString(functions);
		store.afterBackupCopy = () -> {
			try {
				Files.delete(config.directory().resolve(LocalEmbeddingBsimStore.CONFIG_FILE_NAME));
			}
			catch (IOException e) {
				throw new IllegalStateException(e);
			}
		};

		IOException e = assertThrows(IOException.class,
			() -> store.rebuildVectors(
				(function, purpose) -> new EmbeddingVector(new float[] { 0f, 1f }),
				RebuildScope.ALL_ROWS,
				DatabaseIdentity.published("M", InputRule.DEFAULT, 0.995, LocalDate.now()),
				TaskMonitor.DUMMY));

		assertTrue(e.getMessage().startsWith("Embedding database is not configured"),
			e.getMessage());
		assertEquals(before, Files.readString(functions));
		assertEquals(OLD_BACKUP, Files.readString(backup));
	}

	@Test
	void changeAfterTheBackupCopyAbortsAndKeepsTheEarlierBackup() throws Exception {
		EmbeddingDatabaseConfig config =
			new EmbeddingDatabaseConfig(tmp.resolve("db"), "http://127.0.0.1:1", "m", 2);
		LocalEmbeddingBsimStore.create(config);
		LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
		store.addFunctions(List.of(function("a", 1), function("b", 2)), new FixedProvider());
		Path functions = config.directory().resolve(LocalEmbeddingBsimStore.FUNCTIONS_FILE_NAME);
		Path backup = config.directory().resolve(LocalEmbeddingBsimStore.BACKUP_FILE_NAME);
		Files.writeString(backup, OLD_BACKUP);
		String before = Files.readString(functions);
		store.afterBackupCopy = () -> {
			try {
				Files.writeString(functions, "# appended by another process\n",
					StandardCharsets.UTF_8, StandardOpenOption.APPEND);
			}
			catch (IOException e) {
				throw new IllegalStateException(e);
			}
		};

		IOException e = assertThrows(IOException.class,
			() -> store.rebuildVectors(new FixedProvider(), RebuildScope.ALL_ROWS,
				DatabaseIdentity.published("M", InputRule.DEFAULT, 0.995, LocalDate.now()),
				TaskMonitor.DUMMY));

		assertTrue(e.getMessage().startsWith("functions.tsv changed during the rebuild"),
			e.getMessage());
		assertEquals(before + "# appended by another process\n", Files.readString(functions));
		assertEquals(OLD_BACKUP, Files.readString(backup), "the earlier backup is kept whole");
		try (Stream<Path> files = Files.list(config.directory())) {
			Set<String> names = files.filter(Files::isRegularFile)
					.map(path -> path.getFileName().toString())
					.collect(Collectors.toSet());
			assertEquals(Set.of(LocalEmbeddingBsimStore.CONFIG_FILE_NAME,
				LocalEmbeddingBsimStore.FUNCTIONS_FILE_NAME,
				LocalEmbeddingBsimStore.BACKUP_FILE_NAME), names);
		}
		assertNull(LocalEmbeddingBsimStore.readConfig(config.directory())
				.getProperty("identity.kind"));
	}

	private static BsimLikeFunction function(String name, long address) {
		return new BsimLikeFunction("0123456789abcdef0123456789abcdef", "a.bin", "x86:LE:64",
			"gcc", name, address, "int " + name + "(void) {}");
	}

	/** One fixed vector for everything: not a model server, so nothing is checked. */
	private static final class FixedProvider implements EmbeddingProvider {
		@Override
		public EmbeddingVector embed(BsimLikeFunction function, EmbeddingPurpose purpose) {
			return new EmbeddingVector(new float[] { 0.6f, 0.8f });
		}
	}
}
