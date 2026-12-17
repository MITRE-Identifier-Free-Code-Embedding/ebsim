package ghidra.features.bsim.embedding.identity;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.time.Clock;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.format.DateTimeParseException;
import java.util.Base64;
import java.util.Optional;
import java.util.Properties;

import ghidra.features.bsim.embedding.store.DatabaseWriteLock;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Reads and writes a database's identity record: the {@code identity.*} fields of its
 * {@code embedding-bsim.properties}, plus the {@code legacy.*} fields that cache the local body
 * scan of a 1.3.x database or record an earlier re-embed offer. Every other property of the
 * file is kept on write. No secret is ever written here. Every write is refused while a rebuild
 * holds the database's {@link DatabaseWriteLock}, except the lock holder's own identity write.
 *
 * <p>
 * Fields: {@code identity.kind} ({@code published} or {@code custom}), {@code identity.modelId}
 * (published only), {@code identity.inputRule} ({@link InputRule#label()}),
 * {@code identity.threshold}, {@code identity.verifiedOn} (ISO date), {@code identity.verifiedBy}
 * (EBSim version), {@code identity.probeCount} and {@code identity.probe.<i>} (custom only: base64
 * of float32 little-endian). Scan cache: {@code legacy.scan.rows}, {@code legacy.scan.differing},
 * {@code legacy.scan.functionsSize}, {@code legacy.scan.functionsModified} (epoch milliseconds),
 * {@code legacy.scan.on} (ISO date); and {@code legacy.reembedOffered} (ISO date). Any
 * {@code identity.*} field wins over the scan fields, which are left in place.
 */
public final class DatabaseIdentityFile {

	private static final String IDENTITY_PREFIX = "identity.";
	private static final String KIND = "identity.kind";
	private static final String MODEL_ID = "identity.modelId";
	private static final String INPUT_RULE = "identity.inputRule";
	private static final String THRESHOLD = "identity.threshold";
	private static final String VERIFIED_ON = "identity.verifiedOn";
	private static final String VERIFIED_BY = "identity.verifiedBy";
	private static final String PROBE_COUNT = "identity.probeCount";
	private static final String PROBE_PREFIX = "identity.probe.";

	private static final String SCAN_ROWS = "legacy.scan.rows";
	private static final String SCAN_DIFFERING = "legacy.scan.differing";
	private static final String SCAN_FUNCTIONS_SIZE = "legacy.scan.functionsSize";
	private static final String SCAN_FUNCTIONS_MODIFIED = "legacy.scan.functionsModified";
	private static final String SCAN_ON = "legacy.scan.on";
	private static final String REEMBED_OFFERED = "legacy.reembedOffered";

	private static final String KIND_PUBLISHED = "published";
	private static final String KIND_CUSTOM = "custom";

	/** The format version of a file that holds an identity. */
	// The GUI claims the offer independently of the properties file's read/replace cycle.
	private static final String REEMBED_OFFER_MARKER = "ebsim-reembed-offered";

	private static final String IDENTITY_VERSION = "2";

	private DatabaseIdentityFile() {
	}

	/**
	 * Reads the database's identity without scanning: an identity record if there is one; else,
	 * when {@code functions.tsv} has at least one row, the cached legacy scan when it is still
	 * {@link BodyScanResult#currentFor current} or {@link DatabaseIdentity#LEGACY_UNSCANNED}; else
	 * {@link DatabaseIdentity#NEW_EMPTY}. Never writes.
	 *
	 * @param databaseDirectory the database folder
	 * @return the identity; {@link DatabaseIdentity.Kind#INVALID} for a record that cannot be read
	 * @throws IOException if {@code embedding-bsim.properties} is missing or cannot be read
	 */
	public static DatabaseIdentity read(Path databaseDirectory) throws IOException {
		Properties properties = LocalEmbeddingBsimStore.readConfig(databaseDirectory);
		if (hasIdentity(properties)) {
			return parseIdentity(properties);
		}
		Path functionsFile = functionsFile(databaseDirectory);
		if (!hasRows(functionsFile)) {
			return DatabaseIdentity.NEW_EMPTY;
		}
		BodyScanResult cached = cachedScan(properties);
		if (cached != null && cached.currentFor(functionsFile)) {
			return DatabaseIdentity.legacy(cached);
		}
		return DatabaseIdentity.LEGACY_UNSCANNED;
	}

	/**
	 * As {@link #read(Path)}, but when that gives {@link DatabaseIdentity#LEGACY_UNSCANNED}, scans
	 * the stored bodies locally ({@link LocalEmbeddingBsimStore#scanStoredBodies}), caches the
	 * result in the scan fields and returns it. A cancelled scan writes nothing.
	 *
	 * @param databaseDirectory the database folder
	 * @param monitor progress and cancellation of the scan
	 * @return the identity, never {@link DatabaseIdentity.Kind#LEGACY_UNSCANNED}
	 * @throws IOException if the database cannot be read or the scan result cannot be written
	 * @throws CancelledException if the scan is cancelled
	 */
	public static DatabaseIdentity readScanning(Path databaseDirectory, TaskMonitor monitor)
			throws IOException, CancelledException {
		return readScanning(databaseDirectory, monitor, Clock.systemDefaultZone());
	}

	/**
	 * As {@link #readScanning(Path, TaskMonitor)}, with {@code legacy.scan.on} taken from
	 * {@code clock}.
	 */
	static DatabaseIdentity readScanning(Path databaseDirectory, TaskMonitor monitor, Clock clock)
			throws IOException, CancelledException {
		DatabaseIdentity identity = read(databaseDirectory);
		if (identity.kind() != DatabaseIdentity.Kind.LEGACY_UNSCANNED) {
			return identity;
		}
		BodyScanResult scan = LocalEmbeddingBsimStore.scanStoredBodies(databaseDirectory, monitor);
		try (DatabaseWriteLock lock = DatabaseWriteLock.acquire(databaseDirectory, "cache legacy scan")) {
			monitor.checkCancelled();
			DatabaseIdentity current = read(databaseDirectory);
			if (current.kind() != DatabaseIdentity.Kind.LEGACY_UNSCANNED) {
				return current;
			}
			if (!scan.currentFor(functionsFile(databaseDirectory))) {
				throw new IOException("Stored functions changed during the legacy scan");
			}
			Properties properties = LocalEmbeddingBsimStore.readConfig(databaseDirectory);
			properties.setProperty(SCAN_ROWS, Integer.toString(scan.rows()));
			properties.setProperty(SCAN_DIFFERING, Integer.toString(scan.differing()));
			properties.setProperty(SCAN_FUNCTIONS_SIZE, Long.toString(scan.functionsSize()));
			properties.setProperty(SCAN_FUNCTIONS_MODIFIED,
				Long.toString(scan.functionsModifiedMillis()));
			properties.setProperty(SCAN_ON, LocalDate.now(clock).toString());
			LocalEmbeddingBsimStore.writeConfig(databaseDirectory, properties, lock);
			return DatabaseIdentity.legacy(scan);
		}
		catch (IOException e) {
			throw new ScanCacheException(e);
		}
	}

	static final class ScanCacheException extends IOException {
		ScanCacheException(IOException cause) {
			super(cause.getMessage(), cause);
		}
	}

	/**
	 * Records {@code identity}, replacing any earlier one, and sets the file's {@code version} to
	 * 2. Every other property is kept.
	 *
	 * @param databaseDirectory the database folder
	 * @param identity a {@link DatabaseIdentity.Kind#PUBLISHED} or
	 *            {@link DatabaseIdentity.Kind#CUSTOM} identity
	 * @throws IOException if the file cannot be read or written
	 * @throws IllegalArgumentException if {@code identity} is of another kind
	 */
	public static void write(Path databaseDirectory, DatabaseIdentity identity) throws IOException {
		write(databaseDirectory, identity, null);
	}

	/**
	 * As {@link #write(Path, DatabaseIdentity)}, for the holder of the database's write lock (a
	 * rebuild recording the identity it re-embedded under).
	 *
	 * @param databaseDirectory the database folder
	 * @param identity a {@link DatabaseIdentity.Kind#PUBLISHED} or
	 *            {@link DatabaseIdentity.Kind#CUSTOM} identity
	 * @param holder the write lock this caller holds on the folder, or null for none
	 * @throws IOException if the file cannot be read or written, or the folder is locked and
	 *             {@code holder} does not hold that lock
	 * @throws IllegalArgumentException if {@code identity} is of another kind
	 */
	public static void write(Path databaseDirectory, DatabaseIdentity identity,
			DatabaseWriteLock holder) throws IOException {
		write(databaseDirectory, identity, null, holder);
	}

	/**
	 * As {@link #write(Path, DatabaseIdentity, DatabaseWriteLock)}, also storing
	 * {@code listedModelId} as the model name the server lists ({@code modelId}) in the same
	 * write: a rebuild records the server it re-embedded with.
	 *
	 * @param databaseDirectory the database folder
	 * @param identity a {@link DatabaseIdentity.Kind#PUBLISHED} or
	 *            {@link DatabaseIdentity.Kind#CUSTOM} identity
	 * @param listedModelId the name to store, or null to keep the stored one
	 * @param holder the write lock this caller holds on the folder, or null for none
	 * @throws IOException if the file cannot be read or written, or the folder is locked and
	 *             {@code holder} does not hold that lock
	 * @throws IllegalArgumentException if {@code identity} is of another kind
	 */
	public static void write(Path databaseDirectory, DatabaseIdentity identity,
			String listedModelId, DatabaseWriteLock holder) throws IOException {
		if (holder == null) {
			try (DatabaseWriteLock lock = DatabaseWriteLock.acquire(databaseDirectory, "record model identity")) {
				write(databaseDirectory, identity, listedModelId, lock);
			}
			return;
		}
		DatabaseIdentity.Kind kind = identity.kind();
		if (kind != DatabaseIdentity.Kind.PUBLISHED && kind != DatabaseIdentity.Kind.CUSTOM) {
			throw new IllegalArgumentException("Only an identity can be recorded, not " + kind);
		}
		Properties properties = LocalEmbeddingBsimStore.readConfig(databaseDirectory);
		properties.stringPropertyNames()
				.stream()
				.filter(name -> name.startsWith(IDENTITY_PREFIX))
				.forEach(properties::remove);
		properties.setProperty("version", IDENTITY_VERSION);
		if (listedModelId != null) {
			properties.setProperty("modelId", listedModelId);
		}
		properties.setProperty(INPUT_RULE, identity.inputRule().label());
		properties.setProperty(THRESHOLD, Double.toString(identity.threshold()));
		properties.setProperty(VERIFIED_ON, identity.verifiedOn().toString());
		properties.setProperty(VERIFIED_BY, identity.verifiedBy());
		if (kind == DatabaseIdentity.Kind.PUBLISHED) {
			properties.setProperty(KIND, KIND_PUBLISHED);
			properties.setProperty(MODEL_ID, identity.modelId());
		}
		else {
			properties.setProperty(KIND, KIND_CUSTOM);
			float[][] vectors = identity.customVectors();
			int dimension = databaseDimension(properties);
			if (vectors[0].length != dimension) {
				throw new IllegalArgumentException("The probe vectors have " + vectors[0].length +
					" values, the database has dimension " + dimension);
			}
			properties.setProperty(PROBE_COUNT, Integer.toString(vectors.length));
			for (int i = 0; i < vectors.length; i++) {
				properties.setProperty(PROBE_PREFIX + i, encodeVector(vectors[i]));
			}
		}
		LocalEmbeddingBsimStore.writeConfig(databaseDirectory, properties, holder);
	}

	/**
	 * Replaces the model name the server lists ({@code modelId}, a connection detail), for example
	 * when a server under another name matches the database's identity. The identity is unchanged.
	 *
	 * @param databaseDirectory the database folder
	 * @param modelId the name the server now lists
	 * @throws IOException if the file cannot be read or written
	 */
	public static void updateModelId(Path databaseDirectory, String modelId) throws IOException {
		try (DatabaseWriteLock lock = DatabaseWriteLock.acquire(databaseDirectory, "record model name")) {
			updateModelId(databaseDirectory, modelId, lock);
		}
	}

	static void updateModelId(Path databaseDirectory, String modelId, DatabaseWriteLock lock)
			throws IOException {
		Properties properties = LocalEmbeddingBsimStore.readConfig(databaseDirectory);
		properties.setProperty("modelId", modelId);
		LocalEmbeddingBsimStore.writeConfig(databaseDirectory, properties, lock);
	}

	/**
	 * The note for people when the stored listed model name is replaced by the name a server
	 * lists for the same model.
	 *
	 * @param stored the name stored before, possibly empty
	 * @param listed the name the server lists
	 * @return the sentence naming both, or null when the names are equal or none was stored
	 */
	public static String renamedNote(String stored, String listed) {
		if (stored == null || stored.isBlank() || stored.equals(listed)) {
			return null;
		}
		return "The server lists this model as '" + listed + "' (was '" + stored + "'); the " +
			"stored name was updated.";
	}

	/**
	 * When the one-time offer to re-embed the differing rows was shown.
	 *
	 * @param databaseDirectory the database folder
	 * @return the date, or empty if it was never shown (or the recorded date cannot be read)
	 * @throws IOException if the file cannot be read
	 */
	public static Optional<LocalDate> reembedOffered(Path databaseDirectory) throws IOException {
		String text = LocalEmbeddingBsimStore.readConfig(databaseDirectory)
				.getProperty(REEMBED_OFFERED);
		if (text != null) {
			try {
				return Optional.of(LocalDate.parse(text.trim()));
			}
			catch (DateTimeParseException e) {
				// An invalid legacy date does not hide a valid claim.
			}
		}
		Path marker = databaseDirectory.resolve(REEMBED_OFFER_MARKER);
		try {
			return Optional.of(Files.getLastModifiedTime(marker).toInstant()
					.atZone(ZoneId.systemDefault()).toLocalDate());
		}
		catch (NoSuchFileException e) {
			return Optional.empty();
		}
	}

	/**
	 * Claims the offer across processes with an exclusive file create. The empty file's timestamp
	 * is the offer date. The marker never rewrites config and survives rebuild and reconfigure.
	 * Existing offers recorded in the properties file still count.
	 */
	public static boolean claimReembedOffer(Path databaseDirectory) throws IOException {
		if (DatabaseWriteLock.held(databaseDirectory).isPresent() ||
			reembedOffered(databaseDirectory).isPresent() ||
			read(databaseDirectory).kind() != DatabaseIdentity.Kind.LEGACY_DIFFERING) {
			return false;
		}
		try {
			Files.createFile(databaseDirectory.resolve(REEMBED_OFFER_MARKER));
			return true;
		}
		catch (FileAlreadyExistsException e) {
			return false;
		}
	}

	/**
	 * Remembers that the one-time offer to re-embed the differing rows was shown.
	 *
	 * @param databaseDirectory the database folder
	 * @param on the date it was shown
	 * @throws IOException if the file cannot be read or written
	 */
	public static void markReembedOffered(Path databaseDirectory, LocalDate on)
			throws IOException {
		try (DatabaseWriteLock lock = DatabaseWriteLock.acquire(databaseDirectory, "record re-embed offer")) {
			Properties properties = LocalEmbeddingBsimStore.readConfig(databaseDirectory);
			properties.setProperty(REEMBED_OFFERED, on.toString());
			LocalEmbeddingBsimStore.writeConfig(databaseDirectory, properties, lock);
		}
	}

	private static Path functionsFile(Path databaseDirectory) {
		return databaseDirectory.resolve(LocalEmbeddingBsimStore.FUNCTIONS_FILE_NAME);
	}

	private static boolean hasIdentity(Properties properties) {
		return properties.stringPropertyNames()
				.stream()
				.anyMatch(name -> name.startsWith(IDENTITY_PREFIX));
	}

	/** Whether the file has a line that is neither blank nor a comment; stops at the first. */
	private static boolean hasRows(Path functionsFile) throws IOException {
		if (!Files.isRegularFile(functionsFile)) {
			return false;
		}
		try (BufferedReader reader = Files.newBufferedReader(functionsFile, StandardCharsets.UTF_8)) {
			String line;
			while ((line = reader.readLine()) != null) {
				if (!line.isBlank() && !line.startsWith("#")) {
					return true;
				}
			}
		}
		return false;
	}

	/** The cached scan, or null when any scan field is missing or unreadable. */
	private static BodyScanResult cachedScan(Properties properties) {
		try {
			return new BodyScanResult(
				Integer.parseInt(required(properties, SCAN_ROWS)),
				Integer.parseInt(required(properties, SCAN_DIFFERING)),
				Long.parseLong(required(properties, SCAN_FUNCTIONS_SIZE)),
				Long.parseLong(required(properties, SCAN_FUNCTIONS_MODIFIED)));
		}
		catch (IllegalArgumentException e) {
			return null;
		}
	}

	private static DatabaseIdentity parseIdentity(Properties properties) {
		try {
			String kind = required(properties, KIND);
			InputRule rule = InputRule.parse(required(properties, INPUT_RULE));
			double threshold = parseThreshold(required(properties, THRESHOLD));
			LocalDate verifiedOn = parseDate(required(properties, VERIFIED_ON));
			String verifiedBy = required(properties, VERIFIED_BY);
			return switch (kind) {
				case KIND_PUBLISHED -> new DatabaseIdentity(DatabaseIdentity.Kind.PUBLISHED,
					required(properties, MODEL_ID), null, rule, threshold, verifiedOn, verifiedBy,
					null, null);
				case KIND_CUSTOM -> new DatabaseIdentity(DatabaseIdentity.Kind.CUSTOM, null,
					parseProbes(properties), rule, threshold, verifiedOn, verifiedBy, null, null);
				default -> throw new IllegalArgumentException("Unknown identity kind: " + kind);
			};
		}
		catch (IllegalArgumentException e) {
			return DatabaseIdentity.invalid(e.getMessage());
		}
	}

	private static LocalDate parseDate(String text) {
		try {
			return LocalDate.parse(text);
		}
		catch (DateTimeParseException e) {
			throw new IllegalArgumentException(VERIFIED_ON + " is not a date: " + text);
		}
	}

	private static double parseThreshold(String text) {
		double threshold;
		try {
			threshold = Double.parseDouble(text);
		}
		catch (NumberFormatException e) {
			throw new IllegalArgumentException(THRESHOLD + " is not a number: " + text);
		}
		if (!(threshold > 0.0 && threshold <= 1.0)) {
			throw new IllegalArgumentException(THRESHOLD + " is out of range: " + text);
		}
		return threshold;
	}

	private static float[][] parseProbes(Properties properties) {
		String countText = required(properties, PROBE_COUNT);
		int count;
		try {
			count = Integer.parseInt(countText);
		}
		catch (NumberFormatException e) {
			throw new IllegalArgumentException("Invalid probe count: " + countText);
		}
		if (count < 1) {
			throw new IllegalArgumentException("Invalid probe count: " + countText);
		}
		long entries = properties.stringPropertyNames()
				.stream()
				.filter(name -> name.startsWith(PROBE_PREFIX))
				.count();
		if (entries != count) {
			throw new IllegalArgumentException(
				"Probe count " + count + " does not match the " + entries + " probes recorded");
		}
		if (count != FingerprintManifest.PUBLISHED_PROBE_COUNT) {
			throw new IllegalArgumentException(PROBE_COUNT + " is " + count +
				", a custom identity has " + FingerprintManifest.PUBLISHED_PROBE_COUNT + " probes");
		}
		int dimension = databaseDimension(properties);
		float[][] vectors = new float[count][];
		for (int i = 0; i < count; i++) {
			vectors[i] = decodeVector(PROBE_PREFIX + i, required(properties, PROBE_PREFIX + i));
			if (vectors[i].length != dimension) {
				throw new IllegalArgumentException(PROBE_PREFIX + i + " has " + vectors[i].length +
					" values, the database has dimension " + dimension);
			}
		}
		return vectors;
	}

	/** The database's {@code dimension} property; custom probe vectors must have that length. */
	private static int databaseDimension(Properties properties) {
		String text = required(properties, "dimension");
		try {
			int dimension = Integer.parseInt(text);
			if (dimension >= 1) {
				return dimension;
			}
		}
		catch (NumberFormatException e) {
			// Reported below.
		}
		throw new IllegalArgumentException("The database dimension is not a positive number: " +
			text);
	}

	private static String required(Properties properties, String name) {
		String value = properties.getProperty(name);
		if (value == null || value.isBlank()) {
			throw new IllegalArgumentException("Missing " + name);
		}
		return value.trim();
	}

	private static String encodeVector(float[] vector) {
		ByteBuffer buffer =
			ByteBuffer.allocate(vector.length * Float.BYTES).order(ByteOrder.LITTLE_ENDIAN);
		for (float value : vector) {
			buffer.putFloat(value);
		}
		return Base64.getEncoder().encodeToString(buffer.array());
	}

	private static float[] decodeVector(String name, String text) {
		byte[] bytes;
		try {
			bytes = Base64.getDecoder().decode(text);
		}
		catch (IllegalArgumentException e) {
			throw new IllegalArgumentException(name + " is not base64");
		}
		if (bytes.length == 0 || bytes.length % Float.BYTES != 0) {
			throw new IllegalArgumentException(name + " is not a list of float32 values");
		}
		ByteBuffer buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
		float[] vector = new float[bytes.length / Float.BYTES];
		for (int i = 0; i < vector.length; i++) {
			vector[i] = buffer.getFloat();
			if (!Float.isFinite(vector[i])) {
				throw new IllegalArgumentException(name + " holds a value that is not finite");
			}
		}
		return vector;
	}
}
