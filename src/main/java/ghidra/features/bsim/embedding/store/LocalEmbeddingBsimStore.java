package ghidra.features.bsim.embedding.store;

import ghidra.features.bsim.embedding.*;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.identity.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.util.*;
import java.util.function.Predicate;
import java.util.stream.Collectors;

import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Durable append/resume log plus a derived Lucene HNSW vector index for search.
 */
public final class LocalEmbeddingBsimStore {

	public static final String CONFIG_FILE_NAME = "embedding-bsim.properties";
	public static final String FUNCTIONS_FILE_NAME = "functions.tsv";
	/** The previous {@code functions.tsv}, kept by Rebuild vectors until the user deletes it. */
	public static final String BACKUP_FILE_NAME = "functions.tsv.before-rebuild";
	static final int STORE_EMBED_BATCH_SIZE = 64;

	private static final int MAX_FLOAT_TEXT_LENGTH = 64;

	private final EmbeddingDatabaseConfig config;

	/** Runs after this store copies a rebuild backup, before the swap; replaced by tests. */
	Runnable afterBackupCopy = () -> {
	};

	@FunctionalInterface
	interface RebuildVectorMove {
		void move(Path source, Path destination) throws IOException;
	}

	/** Replaced by tests to simulate a non-atomic move that changes the target and then fails. */
	RebuildVectorMove rebuildVectorMove = LocalEmbeddingBsimStore::moveReplacing;

	private LocalEmbeddingBsimStore(EmbeddingDatabaseConfig config) {
		this.config = config;
	}

	public static boolean isStore(Path directory) {
		return Files.isRegularFile(directory.resolve(CONFIG_FILE_NAME));
	}

	public static EmbeddingDatabaseMetadata readMetadata(Path directory) throws IOException {
		Properties properties = readConfig(directory.toAbsolutePath());
		String serverAddress = properties.getProperty("serverAddress", "").trim();
		String modelId = properties.getProperty("modelId", "").trim();
		String dimensionText = properties.getProperty("dimension", "").trim();
		if (serverAddress.isBlank()) {
			throw new IOException("Embedding database is missing serverAddress: " + directory);
		}
		int dimension;
		try {
			dimension = Integer.parseInt(dimensionText);
		}
		catch (NumberFormatException e) {
			throw new IOException("Embedding database has invalid dimension: " + dimensionText, e);
		}
		return new EmbeddingDatabaseMetadata(directory.toAbsolutePath(), serverAddress, modelId,
			dimension);
	}

	/**
	 * Creates the database folder, or configures an existing database again. Every property the
	 * existing {@code embedding-bsim.properties} holds is kept (the recorded identity, the legacy
	 * scan cache and any field a newer EBSim wrote); only the server address is replaced. A stored
	 * model name is kept even when {@code config} lists another: the name is a connection detail,
	 * and the fingerprint check of the first add decides whether the server fits (it updates the
	 * stored name when the model matches under another name).
	 *
	 * @param config the database folder and connection
	 * @throws IOException if the folder cannot be written, the existing database has another
	 *             dimension, or a rebuild holds the database's write lock
	 */
	public static void create(EmbeddingDatabaseConfig config) throws IOException {
		Files.createDirectories(config.directory());
		try (DatabaseWriteLock lock = DatabaseWriteLock.acquire(config.directory(), "configure")) {
			create(config, false, lock);
		}
	}

	/** Saves a connection while holding the lock, using the checked alias when verified. */
	public static void create(EmbeddingDatabaseConfig config, boolean verifiedAlias,
			DatabaseWriteLock lock) throws IOException {
		if (!lock.holds(config.directory())) {
			throw new IOException("Configuration no longer holds the database write lock");
		}
		Path configFile = config.directory().resolve(CONFIG_FILE_NAME);
		Properties existingProperties = new Properties();
		if (Files.isRegularFile(configFile)) {
			existingProperties = readConfig(config.directory());
		}
		int dimension = compatibleDimension(config, existingProperties);
		String modelId = verifiedAlias ? config.modelId() : storedModelId(config, existingProperties);

		Properties properties = new Properties();
		properties.putAll(existingProperties);
		properties.setProperty("version", existingProperties.getProperty("version", "1"));
		properties.setProperty("serverAddress", config.serverAddress());
		properties.setProperty("modelId", modelId);
		properties.setProperty("dimension", Integer.toString(dimension));
		writeConfig(config.directory(), properties, lock);
		Path functions = config.directory().resolve(FUNCTIONS_FILE_NAME);
		if (!Files.exists(functions)) {
			lock.requireHeld(config.directory());
			Files.createFile(functions);
		}
	}

	/**
	 * Reads a database's {@code embedding-bsim.properties}.
	 *
	 * @param databaseDirectory the database folder
	 * @return every property in the file
	 * @throws IOException if the file is missing or cannot be read
	 */
	public static Properties readConfig(Path databaseDirectory) throws IOException {
		Path configFile = databaseDirectory.resolve(CONFIG_FILE_NAME);
		if (!Files.isRegularFile(configFile)) {
			throw new IOException("Embedding database is not configured: " + databaseDirectory);
		}
		Properties properties = new Properties();
		try (Reader reader = Files.newBufferedReader(configFile, StandardCharsets.UTF_8)) {
			properties.load(reader);
		}
		return properties;
	}

	/**
	 * Replaces a database's {@code embedding-bsim.properties} with {@code properties}: written to
	 * a new file in the database folder, then moved over the old one (atomically where the file
	 * system allows), so a failed write leaves the old file whole.
	 *
	 * @param databaseDirectory the database folder
	 * @param properties every property the file is to hold
	 * @throws IOException if the file cannot be written
	 */
	public static void writeConfig(Path databaseDirectory, Properties properties)
			throws IOException {
		writeConfig(databaseDirectory, properties, null);
	}

	/**
	 * As {@link #writeConfig(Path, Properties)}, for the holder of the database's write lock: a
	 * write refused to everyone else while a rebuild runs is allowed to the rebuild itself.
	 *
	 * @param databaseDirectory the database folder
	 * @param properties every property the file is to hold
	 * @param holder the lock this caller holds on {@code databaseDirectory}, or null for none
	 * @throws IOException if the file cannot be written, or the database is locked and
	 *             {@code holder} does not hold that lock
	 */
	public static void writeConfig(Path databaseDirectory, Properties properties,
			DatabaseWriteLock holder) throws IOException {
		if (holder == null) {
			try (DatabaseWriteLock lock = DatabaseWriteLock.acquire(databaseDirectory, "write configuration")) {
				writeConfig(databaseDirectory, properties, lock);
			}
			return;
		}
		if (!holder.holds(databaseDirectory)) {
			throw new IOException("Configuration no longer holds the database write lock");
		}
		Path configFile = databaseDirectory.resolve(CONFIG_FILE_NAME);
		// CREATE_NEW with a fresh name, not createTempFile, so the file gets the folder's usual
		// permissions rather than owner-only ones.
		Path tempFile = databaseDirectory.resolve(CONFIG_FILE_NAME + "." + UUID.randomUUID() + ".tmp");
		boolean moved = false;
		try {
			try (Writer writer = Files.newBufferedWriter(tempFile, StandardCharsets.UTF_8,
				StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
				properties.store(writer, "Embedding BSim database");
			}
			holder.requireHeld(databaseDirectory);
			moveReplacing(tempFile, configFile);
			moved = true;
		}
		finally {
			if (!moved) {
				Files.deleteIfExists(tempFile);
			}
		}
	}

	/**
	 * Whether what EBSim now sends for a stored row differs from the text its stored vector was
	 * computed from. EBSim sends {@code trim-v1} of the body as loaded, and loading passes the
	 * stored body through {@link String#trim()}. Rows written since v1.2.1 differ only when a body
	 * starts or ends with a character {@code trim-v1} removes and {@code String.trim()} keeps
	 * (U+0085, U+00A0, U+1680, U+2000 to U+200A, U+2028, U+2029, U+202F, U+205F, U+3000).
	 *
	 * @param storedBody the decoded body field of the row, exactly as stored
	 * @return true if the row's vector needs re-embedding to match what EBSim now sends
	 */
	public static boolean storedBodyDiffers(String storedBody) {
		return !InputRule.trim(storedBody.trim()).equals(storedBody);
	}

	/**
	 * Counts, without any server, the stored rows whose body differs from what EBSim now sends
	 * ({@link #storedBodyDiffers(String)}). Reads {@code functions.tsv} line by line; rows the store
	 * does not accept are not counted. The size and last-modified time of the file are noted
	 * before it is read, so a change made while the scan runs makes the result stale.
	 *
	 * @param databaseDirectory the database folder
	 * @param monitor progress by bytes read, and cancellation
	 * @return the counts and the noted state of {@code functions.tsv}
	 * @throws IOException if the database or {@code functions.tsv} cannot be read
	 * @throws CancelledException if the monitor is cancelled
	 */
	public static BodyScanResult scanStoredBodies(Path databaseDirectory, TaskMonitor monitor)
			throws IOException, CancelledException {
		int dimension = readMetadata(databaseDirectory).dimension();
		Path functionsFile = databaseDirectory.resolve(FUNCTIONS_FILE_NAME);
		long size = Files.size(functionsFile);
		long modifiedMillis = Files.getLastModifiedTime(functionsFile).toMillis();
		monitor.setIndeterminate(false);
		monitor.initialize(size);
		monitor.setMessage("Checking stored functions");
		monitor.checkCancelled();
		int rows = 0;
		int differing = 0;
		long lines = 0;
		long progress = 0;
		try (BufferedReader reader = Files.newBufferedReader(functionsFile, StandardCharsets.UTF_8)) {
			String line;
			while ((line = reader.readLine()) != null) {
				progress += line.length() + 1L;
				if (++lines % 1000 == 0) {
					monitor.checkCancelled();
					monitor.setProgress(Math.min(progress, size));
				}
				if (line.isBlank() || line.startsWith("#")) {
					continue;
				}
				String[] parts = line.split("\t", -1);
				try {
					StoredFunction.parse(parts, dimension);
				}
				catch (IOException | RuntimeException e) {
					continue;
				}
				rows++;
				if (storedBodyDiffers(StoredFunction.storedBody(parts))) {
					differing++;
				}
			}
		}
		monitor.setProgress(size);
		return new BodyScanResult(rows, differing, size, modifiedMillis);
	}

	private static int compatibleDimension(EmbeddingDatabaseConfig config, Properties existing)
			throws IOException {
		String storedText = existing.getProperty("dimension", "").trim();
		if (storedText.isBlank()) {
			return config.dimension();
		}
		int storedDimension;
		try {
			storedDimension = Integer.parseInt(storedText);
		}
		catch (NumberFormatException e) {
			throw new IOException("Existing embedding database has invalid dimension " + storedText,
				e);
		}
		if (storedDimension != config.dimension()) {
			throw new IOException("Configured dimension " + config.dimension() +
				" does not match existing database dimension " + storedDimension);
		}
		return storedDimension;
	}

	/** The stored model name, or {@code config}'s when none is stored. */
	private static String storedModelId(EmbeddingDatabaseConfig config, Properties existing) {
		String storedModelId = existing.getProperty("modelId", "").trim();
		return storedModelId.isBlank() ? config.modelId() : storedModelId;
	}

	public static LocalEmbeddingBsimStore open(EmbeddingDatabaseConfig config) throws IOException {
		if (!isStore(config.directory())) {
			create(config);
		}
		Properties properties = readConfig(config.directory());
		int storedDimension =
			Integer.parseInt(properties.getProperty("dimension", Integer.toString(config.dimension())));
		if (storedDimension != config.dimension()) {
			throw new IOException("Configured dimension " + config.dimension() +
				" does not match database dimension " + storedDimension);
		}
		// A different listed model name is not refused here: the fingerprint check of an add
		// decides whether the server fits the database (IdentityGuard).
		return new LocalEmbeddingBsimStore(config);
	}

	public int addFunctions(List<BsimLikeFunction> functions, EmbeddingProvider provider)
			throws IOException {
		try {
			return addFunctions(functions, provider, TaskMonitor.DUMMY);
		}
		catch (CancelledException e) {
			throw new IOException("Embedding was cancelled", e);
		}
	}

	/**
	 * As {@link #addFunctions(List, EmbeddingProvider, TaskMonitor, IdentityConsent)}, never
	 * consenting to a custom model.
	 */
	public int addFunctions(List<BsimLikeFunction> functions, EmbeddingProvider provider,
			TaskMonitor monitor) throws IOException, CancelledException {
		return addFunctions(functions, provider, monitor, IdentityConsent.DENY);
	}

	/**
	 * Embeds and appends the functions not stored yet. Refused while a rebuild holds the
	 * database's write lock. For a model server, {@link IdentityGuard#beforeAdd} first checks that
	 * its model fits the database (and records the identity when the database has none yet);
	 * other providers are for tests and are not checked. A failed embedding call makes the next
	 * add check the server again.
	 *
	 * @param functions the functions to add; those already stored are skipped
	 * @param provider the embedding provider
	 * @param monitor progress and cancellation
	 * @param consent asked when the server would become the database's custom model
	 * @return how many functions were added
	 * @throws IdentityRefusedException if the server's model does not fit the database
	 * @throws IOException if the database is locked, or cannot be read or written
	 * @throws CancelledException if cancelled
	 */
	public int addFunctions(List<BsimLikeFunction> functions, EmbeddingProvider provider,
			TaskMonitor monitor, IdentityConsent consent) throws IOException, CancelledException {
		DatabaseIdentity authorized = IdentityGuard.authorizeAdd(config, provider, consent, monitor)
				.identity();
		Path functionsFile = config.directory().resolve(FUNCTIONS_FILE_NAME);
		var state = new AppendState(FunctionsSnapshot.readIfPresent(functionsFile),
			loadExistingStableIds());
		monitor.initialize(functions.size());
		ProgressEstimate eta = ProgressEstimate.start(functions.size());
		List<BsimLikeFunction> pending = new ArrayList<>(STORE_EMBED_BATCH_SIZE);
		int ingested = 0;
		for (BsimLikeFunction function : functions) {
			monitor.checkCancelled();
			if (state.ids.contains(function.stableId())) {
				eta.setMessage(monitor, "Already embedded " + function.functionName());
				eta.increment(monitor);
				continue;
			}
			pending.add(function);
			if (pending.size() >= STORE_EMBED_BATCH_SIZE) {
				ingested += embedAndAppendBatch(pending, provider, authorized, state, eta, monitor);
				pending.clear();
			}
		}
		if (!pending.isEmpty()) {
			ingested += embedAndAppendBatch(pending, provider, authorized, state, eta, monitor);
		}
		monitor.checkCancelled();
		monitor.setMessage("Embedding database updated");
		return ingested;
	}

	private static final class AppendState {
		private FunctionsSnapshot source;
		private Set<String> ids;

		AppendState(FunctionsSnapshot source, Set<String> ids) {
			this.source = source;
			this.ids = ids;
		}
	}

	private int embedAndAppendBatch(List<BsimLikeFunction> functions, EmbeddingProvider provider,
			DatabaseIdentity authorized, AppendState state, ProgressEstimate eta, TaskMonitor monitor)
			throws IOException, CancelledException {
		monitor.checkCancelled();
		eta.setMessage(monitor, "Embedding " + functions.size() + " functions");
		List<EmbeddingVector> vectors;
		try {
			vectors = provider.embedAll(functions, EmbeddingPurpose.INGEST);
			if (vectors.size() != functions.size()) {
				throw new IOException("Embedding provider returned " + vectors.size() +
					" vectors for " + functions.size() + " functions");
			}
		}
		catch (IOException | RuntimeException e) {
			if (provider instanceof ModelServerEmbeddingProvider server) {
				FingerprintChecker.forget(server);
			}
			throw e;
		}
		List<StoredFunction> newRecords = new ArrayList<>(functions.size());
		Path dir = config.directory();
		Path functionsFile = dir.resolve(FUNCTIONS_FILE_NAME);
		monitor.checkCancelled();
		try (DatabaseWriteLock lock = DatabaseWriteLock.acquire(dir, "append functions")) {
			monitor.checkCancelled();
			if (authorized != null) {
				IdentityGuard.requireCurrentIdentity(dir, authorized);
			}
			var source = FunctionsSnapshot.readIfPresent(functionsFile);
			if (!Objects.equals(source, state.source)) {
				state.ids = loadExistingStableIds();
			}
			for (int i = 0; i < functions.size(); i++) {
				BsimLikeFunction function = functions.get(i);
				if (state.ids.add(function.stableId())) {
					newRecords.add(new StoredFunction(function, vectors.get(i)));
				}
			}
			if (!newRecords.isEmpty()) {
				lock.requireHeld(dir);
				appendRecords(newRecords);
				LuceneEmbeddingIndex.invalidate(config);
			}
			state.source = FunctionsSnapshot.readIfPresent(functionsFile);
		}
		for (int i = 0; i < functions.size(); i++) {
			eta.increment(monitor);
		}
		return newRecords.size();
	}

	/**
	 * As {@link #rebuildVectors(EmbeddingProvider, RebuildScope, DatabaseIdentity,
	 * DatabaseWriteLock, TaskMonitor)}, holding the database's write lock for the whole run
	 * (purpose {@code rebuild} for {@link RebuildScope#ALL_ROWS}, {@code re-embed} otherwise). The
	 * provider is not checked here; {@link VectorRebuilder} checks a model server first.
	 *
	 * @throws IOException also with {@link DatabaseWriteLock#refusalMessage} if the database is
	 *             already locked
	 */
	public RebuildResult rebuildVectors(EmbeddingProvider provider, RebuildScope scope,
			DatabaseIdentity toRecord, TaskMonitor monitor) throws IOException, CancelledException {
		String purpose = scope == RebuildScope.ALL_ROWS ? "rebuild" : "re-embed";
		try (DatabaseWriteLock lock = DatabaseWriteLock.acquire(config.directory(), purpose)) {
			return rebuildVectors(provider, scope, toRecord, lock, monitor);
		}
	}

	/**
	 * Replaces the vectors of the stored rows in place, for the holder of the database's write
	 * lock. {@code functions.tsv} is streamed line by line into a new file in the database
	 * folder: blank lines, comments and rows the store does not accept are copied as they are; in
	 * {@link RebuildScope#DIFFERING_ROWS} so is every row whose stored body does not differ from
	 * what EBSim now sends ({@link #storedBodyDiffers}); every other row is embedded from its
	 * body (up to 64 per request) and only the text after its last tab, the vector, is replaced. Line
	 * order, line breaks, row versions and every other byte stay as they were (see
	 * {@link FunctionsFileRewriter}). Only when every row is done, and {@code functions.tsv} still
	 * has the size and last-modified time it had at the start, the old file is copied to a new
	 * file and checked again, that copy replaces {@link #BACKUP_FILE_NAME}, the new
	 * {@code functions.tsv} is moved into place, the vector index invalidated, and
	 * {@code toRecord} written together with the server's listed model name (for a model server)
	 * as the stored {@code modelId}. A cancellation, error or file change detected before
	 * replacing the backup leaves the original and any earlier backup in place. If moving the
	 * new vectors into place fails after replacing the backup, the backup holds the old vectors.
	 *
	 * @param provider embeds the rows
	 * @param scope which rows to re-embed
	 * @param toRecord the identity to record when done, {@link DatabaseIdentity.Kind#PUBLISHED}
	 *            or {@link DatabaseIdentity.Kind#CUSTOM} (custom probe vectors of this database's
	 *            dimension)
	 * @param holder the write lock the caller holds on this database
	 * @param monitor progress over the rows, and cancellation
	 * @return what was done, with a note when the stored listed model name changed
	 * @throws IOException if {@code holder} does not hold this database's lock, the provider's
	 *             vectors do not fit, {@code functions.tsv} changed meanwhile, or the database
	 *             cannot be read or written
	 * @throws CancelledException if cancelled
	 */
	public RebuildResult rebuildVectors(EmbeddingProvider provider, RebuildScope scope,
			DatabaseIdentity toRecord, DatabaseWriteLock holder, TaskMonitor monitor)
			throws IOException, CancelledException {
		Objects.requireNonNull(provider, "provider");
		Objects.requireNonNull(scope, "scope");
		Objects.requireNonNull(holder, "holder");
		Objects.requireNonNull(monitor, "monitor");
		requireRecordable(toRecord);
		Path dir = config.directory();
		requireHeld(holder);
		Path functionsFile = dir.resolve(FUNCTIONS_FILE_NAME);
		long size = Files.size(functionsFile);
		long modifiedMillis = Files.getLastModifiedTime(functionsFile).toMillis();
		int cutBefore = cutInputCount(provider);
		// Fresh names in the database folder, not createTempFile, so the new files get the
		// folder's usual permissions rather than owner-only ones.
		Path tempFile = dir.resolve(FUNCTIONS_FILE_NAME + "." + UUID.randomUUID() + ".tmp");
		Path backupTemp = dir.resolve(BACKUP_FILE_NAME + "." + UUID.randomUUID() + ".tmp");
		boolean moved = false;
		try {
			FunctionsFileRewriter.Counts counts = FunctionsFileRewriter.rewrite(functionsFile,
				tempFile, config.dimension(), provider, scope, monitor);
			monitor.checkCancelled();
			requireUnchanged(functionsFile, size, modifiedMillis);
			requireHeld(holder);
			// The backup is copied under another name first, so a failed copy leaves an earlier
			// backup whole, and the file is checked again after the copy, so the backup holds
			// exactly what was re-embedded.
			Files.copy(functionsFile, backupTemp, StandardCopyOption.COPY_ATTRIBUTES);
			afterBackupCopy.run();
			Properties before = readConfig(dir);
			String storedName = before.getProperty("modelId", "").trim();
			monitor.checkCancelled();
			requireUnchanged(functionsFile, size, modifiedMillis);
			requireHeld(holder);
			Path backup = dir.resolve(BACKUP_FILE_NAME);
			moveReplacing(backupTemp, backup);
			String listedName = provider instanceof ModelServerEmbeddingProvider server &&
				server.matchesEndpoint(before.getProperty("serverAddress", ""))
					? server.modelId()
					: null;
			holder.beginFinalization();
			boolean swapAttempted = false;
			try {
				monitor.setMessage("Replacing stored vectors");
				holder.requireHeld(dir);
				swapAttempted = true;
				rebuildVectorMove.move(tempFile, functionsFile);
				moved = true;
				LuceneEmbeddingIndex.invalidate(config);
				monitor.setMessage("Recording rebuilt model identity");
				DatabaseIdentityFile.write(dir, toRecord, listedName, holder);
				holder.finishFinalization();
			}
			catch (IOException | RuntimeException failure) {
				try {
					holder.requireHeld(dir);
					Files.copy(backup, backupTemp, StandardCopyOption.COPY_ATTRIBUTES);
					holder.requireHeld(dir);
					moveReplacing(backupTemp, functionsFile);
					if (!isStore(dir) || !readConfig(dir).equals(before)) {
						writeConfig(dir, before, holder);
					}
					holder.finishFinalization();
				}
				catch (IOException | RuntimeException rollback) {
					failure.addSuppressed(rollback);
					Path lockFile = dir.resolve(DatabaseWriteLock.FILE_NAME);
					String message;
					if (!Files.notExists(lockFile, LinkOption.NOFOLLOW_LINKS)) {
						message = DatabaseWriteLock.refusalMessage(lockFile);
					}
					else if (swapAttempted) {
						// A failed non-atomic move does not prove the destination was untouched.
						message = "The vectors and the recorded identity may disagree. " +
							"Run Rebuild vectors again before trusting search results.";
					}
					else {
						message = "This rebuild did not replace the stored vectors. " +
							"Verify the database before trusting search results.";
					}
					throw new IOException("Rebuild finalization did not complete. " + message +
						" Failure: " + Objects.toString(failure.getMessage(),
							failure.getClass().getSimpleName()), failure);
				}
				throw failure;
			}
			monitor.setMessage("Re-embedded " + counts.reembedded() + " stored functions");
			String nameNote = listedName != null && !storedName.isBlank() &&
				!listedName.equals(storedName)
					? "The rebuild updated the stored model name from '" + storedName + "' to '" +
						listedName + "'."
					: null;
			return new RebuildResult(scope, counts.reembedded() + counts.unchanged(),
				counts.reembedded(), counts.unchanged(), counts.keptVerbatim(),
				cutInputCount(provider) - cutBefore, backup, toRecord, nameNote);
		}
		finally {
			Files.deleteIfExists(backupTemp);
			if (!moved) {
				Files.deleteIfExists(tempFile);
			}
		}
	}

	/** Refuses when {@code functionsFile} no longer has the noted size and last-modified time. */
	private static void requireUnchanged(Path functionsFile, long size, long modifiedMillis)
			throws IOException {
		if (Files.size(functionsFile) != size ||
			Files.getLastModifiedTime(functionsFile).toMillis() != modifiedMillis) {
			throw new IOException("functions.tsv changed during the rebuild (another EBSim " +
				"process added or removed functions); nothing was replaced. Run Rebuild vectors " +
				"again.");
		}
	}

	/**
	 * Deletes the {@code functions.tsv} a rebuild kept ({@link #BACKUP_FILE_NAME}), if there is
	 * one. Refused while a rebuild holds the database's write lock.
	 *
	 * @param dir the database folder
	 * @throws IOException if the database is locked or the file cannot be deleted
	 */
	public static void deleteBackup(Path dir) throws IOException {
		try (DatabaseWriteLock lock = DatabaseWriteLock.acquire(dir, "delete rebuild backup")) {
			lock.requireHeld(dir);
			Files.deleteIfExists(dir.resolve(BACKUP_FILE_NAME));
		}
	}

	/** Refuses unless {@code holder} still holds this database's write lock. */
	private void requireHeld(DatabaseWriteLock holder) throws IOException {
		if (!holder.holds(config.directory())) {
			DatabaseWriteLock.refuseWhileHeld(config.directory());
			throw new IOException("The rebuild no longer holds this database's write lock (" +
				DatabaseWriteLock.FILE_NAME + " was removed); nothing was replaced.");
		}
	}

	/** Refuses, before any work, an identity that could not be written afterwards. */
	private void requireRecordable(DatabaseIdentity toRecord) {
		Objects.requireNonNull(toRecord, "toRecord");
		switch (toRecord.kind()) {
			case PUBLISHED -> {
				// Nothing more to check.
			}
			case CUSTOM -> {
				int length = toRecord.customVectors()[0].length;
				if (length != config.dimension()) {
					throw new IllegalArgumentException("The custom probe vectors have " + length +
						" values, the database has dimension " + config.dimension());
				}
			}
			default -> throw new IllegalArgumentException(
				"Only an identity can be recorded, not " + toRecord.kind());
		}
	}

	private static int cutInputCount(EmbeddingProvider provider) {
		return provider instanceof ModelServerEmbeddingProvider server ? server.cutInputCount() : 0;
	}

	public List<BsimLikeFunction> listFunctions() throws IOException {
		return loadRecords().stream()
				.map(StoredFunction::function)
				.toList();
	}

	public List<StoredFunctionPreview> previewStoredFunctions(TaskMonitor monitor)
			throws IOException, CancelledException {
		Path functionsFile = config.directory().resolve(FUNCTIONS_FILE_NAME);
		List<StoredFunctionPreview> previews = new ArrayList<>();
		if (!Files.exists(functionsFile)) {
			return previews;
		}
		long fileSize = Math.max(1, Files.size(functionsFile));
		monitor.setIndeterminate(false);
		monitor.initialize(fileSize);
		monitor.setMessage("Loading stored function metadata");
		long progress = 0;
		try (BufferedReader reader = Files.newBufferedReader(functionsFile, StandardCharsets.UTF_8)) {
			String line;
			while ((line = reader.readLine()) != null) {
				monitor.checkCancelled();
				progress += line.length() + 1L;
				if (line.isBlank() || line.startsWith("#")) {
					monitor.setProgress(Math.min(progress, fileSize));
					continue;
				}
				BsimLikeFunction function = StoredFunction.parseFunction(line, config.dimension());
				if (function != null) {
					previews.add(new StoredFunctionPreview(function, null, 0.0));
					if (previews.size() % 1000 == 0) {
						monitor.setMessage("Loading stored function metadata (" + previews.size() +
							" records)");
					}
				}
				monitor.setProgress(Math.min(progress, fileSize));
			}
		}
		monitor.setMessage("Loaded " + previews.size() + " stored functions");
		return previews;
	}

	public List<EmbeddingDataSource> listDataSources(TaskMonitor monitor)
			throws IOException, CancelledException {
		Path functionsFile = config.directory().resolve(FUNCTIONS_FILE_NAME);
		Map<DataSourceKey, DataSourceCounter> sources = new LinkedHashMap<>();
		if (!Files.exists(functionsFile)) {
			return List.of();
		}
		long fileSize = Math.max(1, Files.size(functionsFile));
		monitor.setIndeterminate(false);
		monitor.initialize(fileSize);
		monitor.setMessage("Loading embedding data sources");
		long progress = 0;
		try (BufferedReader reader = Files.newBufferedReader(functionsFile, StandardCharsets.UTF_8)) {
			String line;
			while ((line = reader.readLine()) != null) {
				monitor.checkCancelled();
				progress += line.length() + 1L;
				if (line.isBlank() || line.startsWith("#")) {
					monitor.setProgress(Math.min(progress, fileSize));
					continue;
				}
				BsimLikeFunction function = StoredFunction.parseFunction(line, config.dimension());
				if (function != null) {
					DataSourceKey key = DataSourceKey.from(function);
					sources.computeIfAbsent(key, ignored -> new DataSourceCounter(function))
							.increment(function);
				}
				monitor.setProgress(Math.min(progress, fileSize));
			}
		}
		return sources.values()
				.stream()
				.map(DataSourceCounter::toDataSource)
				.sorted(Comparator.comparing(EmbeddingDataSource::displayName))
				.toList();
	}

	public int removeDataSource(EmbeddingDataSource dataSource, TaskMonitor monitor)
			throws IOException, CancelledException {
		try (DatabaseWriteLock lock = DatabaseWriteLock.acquire(config.directory(), "remove functions")) {
			return removeDataSourceLocked(dataSource, monitor, lock);
		}
	}

	private int removeDataSourceLocked(EmbeddingDataSource dataSource, TaskMonitor monitor,
			DatabaseWriteLock lock)
			throws IOException, CancelledException {
		Path functionsFile = config.directory().resolve(FUNCTIONS_FILE_NAME);
		if (!Files.exists(functionsFile)) {
			return 0;
		}
		long fileSize = Math.max(1, Files.size(functionsFile));
		Path tempFile = Files.createTempFile(config.directory(), "functions-", ".tsv");
		boolean moved = false;
		int removed = 0;
		monitor.setIndeterminate(false);
		monitor.initialize(fileSize);
		monitor.setMessage("Removing " + dataSource.displayName());
		long progress = 0;
		try (BufferedReader reader = Files.newBufferedReader(functionsFile, StandardCharsets.UTF_8);
				BufferedWriter writer = Files.newBufferedWriter(tempFile, StandardCharsets.UTF_8)) {
			writer.write("# Embedding BSim function records v1");
			writer.newLine();
			String line;
			while ((line = reader.readLine()) != null) {
				monitor.checkCancelled();
				progress += line.length() + 1L;
				if (line.isBlank() || line.startsWith("#")) {
					monitor.setProgress(Math.min(progress, fileSize));
					continue;
				}
				StoredFunction record = parseStoredRecord(line);
				if (record == null) {
					monitor.setProgress(Math.min(progress, fileSize));
					continue;
				}
				if (dataSource.matches(record.function())) {
					removed++;
				}
				else {
					writer.write(record.format());
					writer.newLine();
				}
				monitor.setProgress(Math.min(progress, fileSize));
			}
		}
		try {
			monitor.checkCancelled();
			lock.requireHeld(config.directory());
			moveReplacing(tempFile, functionsFile);
			moved = true;
			LuceneEmbeddingIndex.invalidate(config);
			monitor.setMessage("Removed " + removed + " functions");
			return removed;
		}
		finally {
			if (!moved) {
				Files.deleteIfExists(tempFile);
			}
		}
	}

	public List<StoredFunctionPreview> previewTopMatches(Predicate<BsimLikeFunction> candidateFilter,
			TaskMonitor monitor) throws IOException, CancelledException {
		List<BsimLikeFunction> records = loadFunctionsOnly();
		List<StoredFunctionPreview> previews = new ArrayList<>();
		monitor.initialize(records.size());
		ProgressEstimate eta = ProgressEstimate.start(records.size());
		try (StoredFunctionTopMatchResolver resolver = createTopMatchResolver(monitor)) {
			for (BsimLikeFunction function : records) {
				monitor.checkCancelled();
				eta.setMessage(monitor, "Previewing " + function.functionName());
				previews.add(resolver.resolve(function, StoredFunctionSearchScope.all(),
					candidateFilter));
				eta.increment(monitor);
			}
		}
		return previews;
	}

	public BsimLikeResponse query(List<BsimLikeFunction> functions, EmbeddingProvider provider,
			int maxMatches) throws IOException {
		try {
			return query(functions, provider, maxMatches, TaskMonitor.DUMMY);
		}
		catch (CancelledException e) {
			throw new IOException("Search was cancelled", e);
		}
	}

	public BsimLikeResponse query(List<BsimLikeFunction> functions, EmbeddingProvider provider,
			int maxMatches, TaskMonitor monitor) throws IOException, CancelledException {
		return query(functions, provider, maxMatches, StoredFunctionSearchScope.all(), monitor);
	}

	public BsimLikeResponse query(List<BsimLikeFunction> functions, EmbeddingProvider provider,
			int maxMatches, StoredFunctionSearchScope scope, TaskMonitor monitor)
			throws IOException, CancelledException {
		return query(functions, provider, maxMatches,
			new StoredFunctionSearchSpec("selected", scope, null, scope.cacheKey()), monitor);
	}

	public BsimLikeResponse query(List<BsimLikeFunction> functions, EmbeddingProvider provider,
			int maxMatches, StoredFunctionSearchSpec spec, TaskMonitor monitor)
			throws IOException, CancelledException {
		LinkedHashMap<String, StoredFunctionSearchSpec> specs = new LinkedHashMap<>();
		specs.put(spec.label(), spec);
		return queryBySpecs(functions, provider, maxMatches, specs, monitor)
				.values()
				.iterator()
				.next();
	}

	/** Returns the exact top two distinct name authorities in the selected scope for each query. */
	public BsimLikeResponse queryExactNameSources(List<BsimLikeFunction> functions,
			EmbeddingProvider provider, StoredFunctionSearchSpec spec, TaskMonitor monitor)
			throws IOException, CancelledException {
		List<EmbeddingVector> vectors = embedQueries(functions, provider);
		try (LuceneEmbeddingIndex index = ensureSearchIndex(monitor)) {
			List<List<VectorSearchHit>> hits = index == null
				? Collections.nCopies(functions.size(), List.of())
				: index.exactNameMatches(functions, vectors, spec, monitor);
			List<BsimLikeSimilarityResult> results = new ArrayList<>(functions.size());
			Set<String> uniqueMatches = new HashSet<>();
			int totalMatches = 0;
			for (int i = 0; i < functions.size(); i++) {
				List<BsimLikeSimilarityNote> notes = toSimilarityNotes(hits.get(i));
				for (BsimLikeSimilarityNote note : notes) {
					uniqueMatches.add(note.function().stableId());
				}
				totalMatches += notes.size();
				results.add(new BsimLikeSimilarityResult(functions.get(i), notes.size(), notes));
			}
			return new BsimLikeResponse(functions.size(), totalMatches, uniqueMatches.size(), results);
		}
	}

	public LinkedHashMap<String, BsimLikeResponse> queryByScopes(List<BsimLikeFunction> functions,
			EmbeddingProvider provider, int maxMatches,
			LinkedHashMap<String, StoredFunctionSearchScope> scopes, TaskMonitor monitor)
			throws IOException, CancelledException {
		LinkedHashMap<String, StoredFunctionSearchSpec> specs = new LinkedHashMap<>();
		for (Map.Entry<String, StoredFunctionSearchScope> entry : scopes.entrySet()) {
			specs.put(entry.getKey(),
				new StoredFunctionSearchSpec(entry.getKey(), entry.getValue(), null,
					entry.getValue().cacheKey()));
		}
		return queryBySpecs(functions, provider, maxMatches, specs, monitor);
	}

	public LinkedHashMap<String, BsimLikeResponse> queryBySpecs(List<BsimLikeFunction> functions,
			EmbeddingProvider provider, int maxMatches,
			LinkedHashMap<String, StoredFunctionSearchSpec> specs, TaskMonitor monitor)
			throws IOException, CancelledException {
		if (maxMatches < 1) {
			throw new IllegalArgumentException("maxMatches must be positive");
		}
		if (specs.isEmpty()) {
			throw new IllegalArgumentException("at least one search spec is required");
		}
		List<EmbeddingVector> vectors = embedQueries(functions, provider);
		try (LuceneEmbeddingIndex index = ensureSearchIndex(monitor)) {
			monitor.initialize(Math.max(1, functions.size() * specs.size()));
			ProgressEstimate eta = ProgressEstimate.start(functions.size() * specs.size());
			LinkedHashMap<String, BsimLikeResponse> responses = new LinkedHashMap<>();
			for (Map.Entry<String, StoredFunctionSearchSpec> entry : specs.entrySet()) {
				responses.put(entry.getKey(), queryWithVectors(functions, vectors, maxMatches,
					entry.getValue(), index, eta, monitor));
			}
			return responses;
		}
	}

	private static List<EmbeddingVector> embedQueries(List<BsimLikeFunction> functions,
			EmbeddingProvider provider) throws IOException {
		List<EmbeddingVector> vectors = provider.embedAll(functions, EmbeddingPurpose.QUERY);
		if (vectors.size() != functions.size()) {
			throw new IOException("Embedding provider returned " + vectors.size() +
				" vectors for " + functions.size() + " query functions");
		}
		return vectors;
	}

	private static List<BsimLikeSimilarityNote> toSimilarityNotes(List<VectorSearchHit> hits) {
		return hits.stream().map(hit -> new BsimLikeSimilarityNote(hit.function(),
			hit.similarity(), hit.similarity())).toList();
	}

	private BsimLikeResponse queryWithVectors(List<BsimLikeFunction> functions,
			List<EmbeddingVector> vectors, int maxMatches, StoredFunctionSearchSpec spec,
			LuceneEmbeddingIndex index, ProgressEstimate eta, TaskMonitor monitor)
			throws IOException, CancelledException {
		List<BsimLikeSimilarityResult> results = new ArrayList<>();
		Set<String> uniqueMatches = new LinkedHashSet<>();
		int totalMatches = 0;
		for (int i = 0; i < functions.size(); i++) {
			monitor.checkCancelled();
			BsimLikeFunction function = functions.get(i);
			eta.setMessage(monitor, "Ranking " + spec.label() + " matches for " +
				function.functionName());
			Predicate<BsimLikeFunction> selfFilter =
				StoredFunctionSearchFilters.excludeSameFunctionIdentity(function, spec.scope());
			Predicate<BsimLikeFunction> effectivePostFilter =
				StoredFunctionSearchFilters.and(spec.postFilter(), selfFilter);
			List<BsimLikeSimilarityNote> notes =
				index == null ? List.of() : toSimilarityNotes(index.search(vectors.get(i),
					maxMatches, spec.scope(), function.stableId(), effectivePostFilter));
			for (BsimLikeSimilarityNote note : notes) {
				uniqueMatches.add(note.function().stableId());
			}
			totalMatches += notes.size();
			results.add(new BsimLikeSimilarityResult(function, notes.size(), notes));
			eta.increment(monitor);
		}
		return new BsimLikeResponse(functions.size(), totalMatches, uniqueMatches.size(), results);
	}

	public BsimLikeResponse queryStoredFunction(String stableId, int maxMatches,
			Predicate<BsimLikeFunction> candidateFilter, TaskMonitor monitor)
			throws IOException, CancelledException {
		return queryStoredFunction(stableId, maxMatches, StoredFunctionSearchScope.all(),
			candidateFilter, monitor);
	}

	public BsimLikeResponse queryStoredFunction(String stableId, int maxMatches,
			StoredFunctionSearchScope scope, TaskMonitor monitor)
			throws IOException, CancelledException {
		return queryStoredFunction(stableId, maxMatches, scope, null, monitor);
	}

	public BsimLikeResponse queryStoredFunction(String stableId, int maxMatches,
			StoredFunctionSearchSpec spec, TaskMonitor monitor)
			throws IOException, CancelledException {
		return queryStoredFunction(stableId, maxMatches, spec.scope(), spec.postFilter(), monitor);
	}

	private BsimLikeResponse queryStoredFunction(String stableId, int maxMatches,
			StoredFunctionSearchScope scope, Predicate<BsimLikeFunction> postFilter,
			TaskMonitor monitor) throws IOException, CancelledException {
		if (maxMatches < 1) {
			throw new IllegalArgumentException("maxMatches must be positive");
		}
		try (LuceneEmbeddingIndex index = ensureSearchIndex(monitor)) {
			if (index == null) {
				throw new IOException("No stored function with id " + stableId);
			}
			BsimLikeFunction queryFunction = index.findFunction(stableId);
			if (queryFunction == null) {
				throw new IOException("No stored function with id " + stableId);
			}
			EmbeddingVector queryVector = index.findVector(stableId);
			if (queryVector == null) {
				throw new IOException("No stored function with id " + stableId);
			}
			monitor.checkCancelled();
			monitor.setMessage("Ranking stored functions");
			Predicate<BsimLikeFunction> effectivePostFilter =
				StoredFunctionSearchFilters.and(postFilter,
					StoredFunctionSearchFilters.excludeSameFunctionIdentity(queryFunction, scope));
			List<VectorSearchHit> hits =
				index.search(queryVector, maxMatches, scope, stableId, effectivePostFilter);
			List<BsimLikeSimilarityNote> notes = hits.stream()
					.map(hit -> new BsimLikeSimilarityNote(hit.function(), hit.similarity(),
						hit.similarity()))
					.toList();
			Set<String> uniqueMatches = notes.stream()
					.map(note -> note.function().stableId())
					.collect(Collectors.toCollection(LinkedHashSet::new));
			return new BsimLikeResponse(1, notes.size(), uniqueMatches.size(),
				List.of(new BsimLikeSimilarityResult(queryFunction, notes.size(), notes)));
		}
	}

	public StoredFunctionTopMatchResolver createTopMatchResolver(TaskMonitor monitor)
			throws IOException, CancelledException {
		return new StoredFunctionTopMatchResolver(ensureSearchIndex(monitor));
	}

	private List<StoredFunction> loadRecords() throws IOException {
		return new ArrayList<>(loadRecordMap().values());
	}

	private LuceneEmbeddingIndex ensureSearchIndex(TaskMonitor monitor)
			throws IOException, CancelledException {
		Path functionsFile = config.directory().resolve(FUNCTIONS_FILE_NAME);
		for (int attempt = 0; attempt < 3; attempt++) {
			monitor.checkCancelled();
			if (!Files.isRegularFile(functionsFile)) {
				return null;
			}
			var source = FunctionsSnapshot.read(functionsFile);
			if (source.size() == 0) {
				return null;
			}
			var index = LuceneEmbeddingIndex.openCurrent(config, functionsFile, source);
			if (index != null) {
				return index;
			}
			if (rebuildLuceneIndex(functionsFile, source, monitor) == 0) {
				return null;
			}
			index = LuceneEmbeddingIndex.openCurrent(config, functionsFile, source);
			if (index != null) {
				return index;
			}
		}
		throw new IOException("Stored functions changed while building the vector index. Try searching again.");
	}

	/** Returns -1 to retry when the source changed, or the number of indexed rows. */
	private int rebuildLuceneIndex(Path functionsFile, FunctionsSnapshot source,
			TaskMonitor monitor) throws IOException, CancelledException {
		int total = countIndexableRecords(functionsFile);
		if (!source.equals(FunctionsSnapshot.read(functionsFile))) {
			return -1;
		}
		if (total == 0) {
			return 0;
		}
		monitor.initialize(total);
		ProgressEstimate eta = ProgressEstimate.start(total);
		try (LuceneEmbeddingIndex.IndexBuildWriter writer =
			LuceneEmbeddingIndex.rebuildWriter(config);
				BufferedReader reader =
					Files.newBufferedReader(functionsFile, StandardCharsets.UTF_8)) {
			String line;
			while ((line = reader.readLine()) != null) {
				monitor.checkCancelled();
				if (line.isBlank() || line.startsWith("#")) {
					continue;
				}
				StoredFunction record = parseStoredRecord(line);
				if (record == null) {
					continue;
				}
				eta.setMessage(monitor, "Building vector index " +
					record.function().functionName());
				writer.add(record.function(), record.vector());
				eta.increment(monitor);
			}
			monitor.checkCancelled();
			if (!source.equals(FunctionsSnapshot.read(functionsFile))) {
				return -1;
			}
			String buildId = UUID.randomUUID().toString();
			writer.commit(buildId);
			LuceneEmbeddingIndex.writeManifest(config, source, buildId, writer.count());
			return writer.count();
		}
	}

	/** Captures the source identity before opening the stream to index. */
	public record FunctionsSnapshot(long size, FileTime modified, String fileKey) {
		static FunctionsSnapshot read(Path source) throws IOException {
			var attrs = Files.readAttributes(source, BasicFileAttributes.class);
			return new FunctionsSnapshot(attrs.size(), attrs.lastModifiedTime(),
				Objects.toString(attrs.fileKey(), attrs.creationTime().toString()));
		}

		public static FunctionsSnapshot readIfPresent(Path source) throws IOException {
			try {
				return read(source);
			}
			catch (NoSuchFileException e) {
				return null;
			}
		}
	}

	private int countIndexableRecords(Path functionsFile) throws IOException {
		int count = 0;
		try (BufferedReader reader = Files.newBufferedReader(functionsFile, StandardCharsets.UTF_8)) {
			String line;
			while ((line = reader.readLine()) != null) {
				if (line.isBlank() || line.startsWith("#")) {
					continue;
				}
				if (!StoredFunction.parseStableId(line, config.dimension()).isBlank()) {
					count++;
				}
			}
		}
		return count;
	}

	private Map<String, StoredFunction> loadRecordMap() throws IOException {
		Path functionsFile = config.directory().resolve(FUNCTIONS_FILE_NAME);
		Map<String, StoredFunction> records = new LinkedHashMap<>();
		if (!Files.exists(functionsFile)) {
			return records;
		}
		try (BufferedReader reader = Files.newBufferedReader(functionsFile, StandardCharsets.UTF_8)) {
			String line;
			while ((line = reader.readLine()) != null) {
				if (line.isBlank() || line.startsWith("#")) {
					continue;
				}
				StoredFunction record = parseStoredRecord(line);
				if (record != null) {
					records.put(record.function().stableId(), record);
				}
			}
		}
		return records;
	}

	private List<BsimLikeFunction> loadFunctionsOnly() throws IOException {
		Path functionsFile = config.directory().resolve(FUNCTIONS_FILE_NAME);
		List<BsimLikeFunction> functions = new ArrayList<>();
		if (!Files.exists(functionsFile)) {
			return functions;
		}
		try (BufferedReader reader = Files.newBufferedReader(functionsFile, StandardCharsets.UTF_8)) {
			String line;
			while ((line = reader.readLine()) != null) {
				if (line.isBlank() || line.startsWith("#")) {
					continue;
				}
				BsimLikeFunction function = StoredFunction.parseFunction(line, config.dimension());
				if (function != null) {
					functions.add(function);
				}
			}
		}
		return functions;
	}

	private Set<String> loadExistingStableIds() throws IOException {
		Path functionsFile = config.directory().resolve(FUNCTIONS_FILE_NAME);
		Set<String> stableIds = new HashSet<>();
		if (!Files.exists(functionsFile)) {
			return stableIds;
		}
		try (BufferedReader reader = Files.newBufferedReader(functionsFile, StandardCharsets.UTF_8)) {
			String line;
			while ((line = reader.readLine()) != null) {
				if (line.isBlank() || line.startsWith("#")) {
					continue;
				}
				String stableId = StoredFunction.parseStableId(line, config.dimension());
				if (!stableId.isBlank()) {
					stableIds.add(stableId);
				}
			}
		}
		return stableIds;
	}

	private StoredFunction parseStoredRecord(String line) throws IOException {
		try {
			return StoredFunction.parse(line, config.dimension());
		}
		catch (IOException | RuntimeException e) {
			return null;
		}
	}

	private void appendRecords(Collection<StoredFunction> records) throws IOException {
		if (records.isEmpty()) {
			return;
		}
		Path functionsFile = config.directory().resolve(FUNCTIONS_FILE_NAME);
		boolean writeHeader = !Files.exists(functionsFile) || Files.size(functionsFile) == 0;
		try (BufferedWriter writer = Files.newBufferedWriter(functionsFile, StandardCharsets.UTF_8,
			StandardOpenOption.CREATE, StandardOpenOption.APPEND)) {
			if (writeHeader) {
				writer.write("# Embedding BSim function records v1");
				writer.newLine();
			}
			for (StoredFunction record : records) {
				writer.write(record.format());
				writer.newLine();
			}
		}
	}

	static void moveReplacing(Path source, Path destination) throws IOException {
		try {
			Files.move(source, destination, StandardCopyOption.ATOMIC_MOVE,
				StandardCopyOption.REPLACE_EXISTING);
		}
		catch (AtomicMoveNotSupportedException e) {
			Files.move(source, destination, StandardCopyOption.REPLACE_EXISTING);
		}
	}

	private record DataSourceKey(
		FunctionOrigin origin,
		String executableMd5,
		String repository,
		String reference,
		String sourceUri) {

		static DataSourceKey from(BsimLikeFunction function) {
			if (function.origin() == FunctionOrigin.GHIDRA_PSEUDO_C) {
				return new DataSourceKey(function.origin(), function.executableMd5(), "", "", "");
			}
			return new DataSourceKey(function.origin(), "", function.repository(),
				function.reference(), function.sourceUri());
		}
	}

	private static final class DataSourceCounter {
		private final BsimLikeFunction sample;
		private int count;
		private int nameAuthorityCount;

		private DataSourceCounter(BsimLikeFunction sample) {
			this.sample = sample;
		}

		private void increment(BsimLikeFunction function) {
			count++;
			if (function.canProvideName()) {
				nameAuthorityCount++;
			}
		}

		private EmbeddingDataSource toDataSource() {
			return new EmbeddingDataSource(sample.origin(), sample.executableMd5(),
				sample.executableName(), sample.repository(), sample.reference(),
				sample.sourceUri(), count, nameAuthorityCount);
		}
	}

	record StoredFunction(BsimLikeFunction function, EmbeddingVector vector) {
		private String format() {
			return String.join("\t",
				"v3",
				encode(function.stableId()),
				function.origin().name(),
				function.executableMd5(),
				encode(function.executableName()),
				encode(function.architecture()),
				encode(function.compiler()),
				encode(function.functionName()),
				Long.toUnsignedString(function.address(), 16),
				encode(function.body()),
				encode(function.bodyKind()),
				encode(function.displayBody()),
				encode(function.sourceUri()),
				encode(function.repository()),
				encode(function.reference()),
				encode(function.filePath()),
				Integer.toString(function.startLine()),
				Integer.toString(function.endLine()),
				Integer.toString(function.startByte()),
				Integer.toString(function.endByte()),
				function.canProvideName() ? "1" : "0",
				vectorToText(vector));
		}

		private static StoredFunction parse(String line, int expectedDimension) throws IOException {
			return parse(line.split("\t", -1), expectedDimension);
		}

		/**
		 * The decoded body field of a row {@link #parse(String[], int)} accepts, exactly as stored
		 * (before {@link BsimLikeFunction} trims it).
		 */
		static String storedBody(String[] parts) {
			return decode("v1".equals(parts[0]) ? parts[7] : parts[9]);
		}

		static StoredFunction parse(String[] parts, int expectedDimension)
				throws IOException {
			if (parts.length == 9 && "v1".equals(parts[0])) {
				return parseV1(parts, expectedDimension);
			}
			if (parts.length == 21 && "v2".equals(parts[0])) {
				return parseV2(parts, expectedDimension);
			}
			if (parts.length != 22 || !"v3".equals(parts[0])) {
				throw new IOException("Invalid function record: " + String.join("\t", parts));
			}
			BsimLikeFunction function = new BsimLikeFunction(
				parts[3],
				decode(parts[4]),
				decode(parts[5]),
				decode(parts[6]),
				decode(parts[7]),
				Long.parseUnsignedLong(parts[8], 16),
				decode(parts[9]),
				decode(parts[1]),
				FunctionOrigin.valueOf(parts[2]),
				decode(parts[10]),
				decode(parts[11]),
				decode(parts[12]),
				decode(parts[13]),
				decode(parts[14]),
				decode(parts[15]),
				Integer.parseInt(parts[16]),
				Integer.parseInt(parts[17]),
				Integer.parseInt(parts[18]),
				Integer.parseInt(parts[19]),
				"1".equals(parts[20]));
			return new StoredFunction(function, textToVector(parts[21], expectedDimension));
		}

		private static StoredFunction parseV2(String[] parts, int expectedDimension)
				throws IOException {
			BsimLikeFunction function = new BsimLikeFunction(
				parts[3],
				decode(parts[4]),
				decode(parts[5]),
				decode(parts[6]),
				decode(parts[7]),
				Long.parseUnsignedLong(parts[8], 16),
				decode(parts[9]),
				decode(parts[1]),
				FunctionOrigin.valueOf(parts[2]),
				decode(parts[10]),
				decode(parts[11]),
				decode(parts[12]),
				decode(parts[13]),
				decode(parts[14]),
				decode(parts[15]),
				Integer.parseInt(parts[16]),
				Integer.parseInt(parts[17]),
				Integer.parseInt(parts[18]),
				Integer.parseInt(parts[19]));
			return new StoredFunction(function, textToVector(parts[20], expectedDimension));
		}

		private static StoredFunction parseV1(String[] parts, int expectedDimension)
				throws IOException {
			BsimLikeFunction function = new BsimLikeFunction(parts[1], decode(parts[2]),
				decode(parts[3]), decode(parts[4]), decode(parts[5]),
				Long.parseUnsignedLong(parts[6], 16), decode(parts[7]));
			return new StoredFunction(function, textToVector(parts[8], expectedDimension));
		}

		private static String parseStableId(String line, int expectedDimension) {
			try {
				String[] parts = line.split("\t", -1);
				if (parts.length == 22 && "v3".equals(parts[0]) &&
					vectorLooksComplete(parts[21], expectedDimension)) {
					return decode(parts[1]);
				}
				if (parts.length == 21 && "v2".equals(parts[0]) &&
					vectorLooksComplete(parts[20], expectedDimension)) {
					return decode(parts[1]);
				}
				if (parts.length == 9 && "v1".equals(parts[0]) &&
					vectorLooksComplete(parts[8], expectedDimension)) {
					long address = Long.parseUnsignedLong(parts[6], 16);
					return parts[1] + ":" + Long.toUnsignedString(address) + ":" + decode(parts[5]);
				}
				return "";
			}
			catch (RuntimeException e) {
				return "";
			}
		}

		private static BsimLikeFunction parseFunction(String line, int expectedDimension) {
			try {
				String[] parts = line.split("\t", -1);
				if (parts.length == 9 && "v1".equals(parts[0]) &&
					vectorLooksComplete(parts[8], expectedDimension)) {
					return new BsimLikeFunction(parts[1], decode(parts[2]),
						decode(parts[3]), decode(parts[4]), decode(parts[5]),
						Long.parseUnsignedLong(parts[6], 16), decode(parts[7]));
				}
				if (parts.length == 21 && "v2".equals(parts[0]) &&
					vectorLooksComplete(parts[20], expectedDimension)) {
					return new BsimLikeFunction(
						parts[3],
						decode(parts[4]),
						decode(parts[5]),
						decode(parts[6]),
						decode(parts[7]),
						Long.parseUnsignedLong(parts[8], 16),
						decode(parts[9]),
						decode(parts[1]),
						FunctionOrigin.valueOf(parts[2]),
						decode(parts[10]),
						decode(parts[11]),
						decode(parts[12]),
						decode(parts[13]),
						decode(parts[14]),
						decode(parts[15]),
						Integer.parseInt(parts[16]),
						Integer.parseInt(parts[17]),
						Integer.parseInt(parts[18]),
						Integer.parseInt(parts[19]));
				}
				if (parts.length != 22 || !"v3".equals(parts[0]) ||
					!vectorLooksComplete(parts[21], expectedDimension)) {
					return null;
				}
				return new BsimLikeFunction(
					parts[3],
					decode(parts[4]),
					decode(parts[5]),
					decode(parts[6]),
					decode(parts[7]),
					Long.parseUnsignedLong(parts[8], 16),
					decode(parts[9]),
					decode(parts[1]),
					FunctionOrigin.valueOf(parts[2]),
					decode(parts[10]),
					decode(parts[11]),
					decode(parts[12]),
					decode(parts[13]),
					decode(parts[14]),
					decode(parts[15]),
					Integer.parseInt(parts[16]),
					Integer.parseInt(parts[17]),
					Integer.parseInt(parts[18]),
					Integer.parseInt(parts[19]),
					"1".equals(parts[20]));
			}
			catch (RuntimeException e) {
				return null;
			}
		}
	}

	private static String encode(String text) {
		return Base64.getUrlEncoder()
				.withoutPadding()
				.encodeToString(text.getBytes(StandardCharsets.UTF_8));
	}

	private static String decode(String text) {
		return new String(Base64.getUrlDecoder().decode(text), StandardCharsets.UTF_8);
	}

	static String vectorToText(EmbeddingVector vector) {
		float[] values = vector.copyValues();
		StringBuilder builder = new StringBuilder();
		for (int i = 0; i < values.length; i++) {
			if (i != 0) {
				builder.append(',');
			}
			builder.append(Float.toString(values[i]));
		}
		return builder.toString();
	}

	private static EmbeddingVector textToVector(String text, int expectedDimension)
			throws IOException {
		if (!vectorLooksComplete(text, expectedDimension)) {
			throw new IOException("Invalid vector shape");
		}
		float[] values = new float[expectedDimension];
		int start = 0;
		int index = 0;
		for (int i = 0; i <= text.length(); i++) {
			if (i != text.length() && text.charAt(i) != ',') {
				continue;
			}
			String token = text.substring(start, i);
			try {
				values[index++] = Float.parseFloat(token);
			}
			catch (NumberFormatException e) {
				throw new IOException("Invalid vector value", e);
			}
			start = i + 1;
		}
		return new EmbeddingVector(values);
	}

	private static boolean vectorLooksComplete(String text, int expectedDimension) {
		if (text == null || text.isBlank() || expectedDimension < 1) {
			return false;
		}
		int count = 1;
		int tokenLength = 0;
		for (int i = 0; i < text.length(); i++) {
			char ch = text.charAt(i);
			if (ch == ',') {
				if (tokenLength == 0 || tokenLength > MAX_FLOAT_TEXT_LENGTH) {
					return false;
				}
				count++;
				tokenLength = 0;
				if (count > expectedDimension) {
					return false;
				}
				continue;
			}
			tokenLength++;
			if (tokenLength > MAX_FLOAT_TEXT_LENGTH) {
				return false;
			}
		}
		return tokenLength > 0 && count == expectedDimension;
	}
}
