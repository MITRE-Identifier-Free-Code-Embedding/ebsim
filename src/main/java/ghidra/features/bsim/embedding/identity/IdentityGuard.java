package ghidra.features.bsim.embedding.identity;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Function;
import java.util.function.LongSupplier;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.config.EmbeddingDatabaseMetadata;
import ghidra.features.bsim.embedding.core.EmbeddingProvider;
import ghidra.features.bsim.embedding.engine.BuiltinAddress;
import ghidra.features.bsim.embedding.engine.BuiltinEngineResolver;
import ghidra.features.bsim.embedding.identity.FingerprintManifest.FingerprintUnavailableException;
import ghidra.features.bsim.embedding.identity.FingerprintResult.Verdict;
import ghidra.features.bsim.embedding.identity.IdentityDecision.Severity;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.model.ServerAuth;
import ghidra.features.bsim.embedding.store.DatabaseWriteLock;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore.FunctionsSnapshot;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Applies {@link IdentityPolicy} to a database and its server: the one place that refuses an add
 * which would mix embedding identities, records the identity on the first passing check, and
 * reports it for search and status displays.
 *
 * <p>
 * {@link #beforeAdd} runs before every add: the ingest services call it before decompiling or
 * parsing anything, and {@code LocalEmbeddingBsimStore.addFunctions} calls it again as the safety
 * net (cached, so no second probe). {@link #atConfigure} runs when a database is configured.
 * {@link #forSearch} and {@link #report(EmbeddingDatabaseConfig)} never scan and never write, so
 * the MCP tools stay read-only; {@link #verifyForSearch} and
 * {@link #report(EmbeddingDatabaseConfig, TaskMonitor)} scan a 1.3.x database once, for the GUI and
 * headless commands. The fingerprint check is {@link FingerprintChecker#checkCached}, so a server
 * is probed once per session; for search a failed check is also kept for
 * {@link #SEARCH_FAILURE_SECONDS} seconds, so repeated searches against a server that is down do
 * not probe it each time. A build without a usable manifest ({@link FingerprintManifest#shipped()}
 * throws) decides with no manifest: adds are refused, searching still works.
 */
public final class IdentityGuard {

	/** How long a search keeps a failed check of one server, model and key before probing again. */
	public static final int SEARCH_FAILURE_SECONDS = 30;

	private static final long SEARCH_FAILURE_NANOS =
		TimeUnit.SECONDS.toNanos(SEARCH_FAILURE_SECONDS);

	/** How often a cancellable check looks at its monitor. */
	private static final long CANCEL_POLL_MILLIS = 100;

	/** The last sentence of a refused add. */
	static final String ADD_REFUSED = "Adding functions is refused.";

	private static final String RECORDED_CUSTOM =
		"Recorded this server's model as this database's custom model.";

	/** The decision for a provider that is not a model server (tests): nothing to check. */
	private static final IdentityDecision NOT_CHECKED = new IdentityDecision(true, false,
		Severity.OK, "This embedding provider is not a model server; its model is not checked.",
		null, null);

	/** A failed check kept for search: the result and when it stops being used. */
	private record SearchFailure(FingerprintResult result, long expiresAt) {
	}

	/** Failed search checks by server address, model name and key identity; guarded by itself. */
	private static final Map<String, SearchFailure> SEARCH_FAILURES = new HashMap<>();

	/** The clock of the search failure cache, in nanoseconds; replaced by tests. */
	static volatile LongSupplier searchClock = System::nanoTime;

	/** One fingerprint check of a server against the shipped manifest and custom vectors. */
	@FunctionalInterface
	private interface ServerCheck {
		FingerprintResult check(ModelServerEmbeddingProvider provider,
				FingerprintManifest shipped, float[][] customVectors) throws CancelledException;
	}

	/** What one decision was made from. */
	private record Checked(FingerprintManifest shipped, FingerprintResult server,
			IdentityDecision decision) {
	}

	private IdentityGuard() {
	}

	/**
	 * As {@link #beforeAdd(EmbeddingDatabaseConfig, ModelServerEmbeddingProvider, IdentityConsent,
	 * TaskMonitor)} for any provider: refuses while a rebuild holds the write lock; a provider that
	 * is not a model server (tests) is not checked and gets an {@link Severity#OK} decision.
	 */
	public static IdentityDecision beforeAdd(EmbeddingDatabaseConfig config,
			EmbeddingProvider provider, IdentityConsent consent, TaskMonitor monitor)
			throws IOException, CancelledException {
		return authorizeAdd(config, provider, consent, monitor).decision();
	}

	/** The decision and the identity under which its vectors may be committed. */
	public record AddAuthorization(IdentityDecision decision, DatabaseIdentity identity) {}

	/**
	 * Decides whether functions may be added with {@code provider}, before anything is embedded:
	 * refuses while a rebuild holds the write lock; reads the identity, scanning a 1.3.x
	 * database's stored bodies once if no earlier call did; checks the server's fingerprint;
	 * asks {@code consent} when the server would become the database's custom model; then records
	 * the identity to record, and updates the stored model name when the server's model matches
	 * under another name. What was recorded or updated is added to the message.
	 *
	 * @param config the database
	 * @param provider the server functions would be embedded with
	 * @param consent asked when the add needs a yes first
	 * @param monitor progress and cancellation of a legacy scan
	 * @return the decision that allowed the add
	 * @throws IdentityRefusedException if the add is refused, or {@code consent} said no
	 * @throws IOException if the database is locked or cannot be read or written
	 * @throws CancelledException if the legacy scan is cancelled
	 */
	public static IdentityDecision beforeAdd(EmbeddingDatabaseConfig config,
			ModelServerEmbeddingProvider provider, IdentityConsent consent, TaskMonitor monitor)
			throws IOException, CancelledException {
		return authorizeAdd(config, provider, consent, monitor).decision();
	}

	/** Authorizes an add and captures the committed identity for the store's batch checks. */
	public static AddAuthorization authorizeAdd(EmbeddingDatabaseConfig config,
			EmbeddingProvider embeddingProvider, IdentityConsent consent, TaskMonitor monitor)
			throws IOException, CancelledException {
		Path dir = config.directory();
		DatabaseWriteLock.refuseWhileHeld(dir);
		if (!(embeddingProvider instanceof ModelServerEmbeddingProvider provider)) {
			return new AddAuthorization(NOT_CHECKED, null);
		}
		Objects.requireNonNull(consent, "consent");
		EmbeddingDatabaseMetadata connection = LocalEmbeddingBsimStore.readMetadata(dir);
		DatabaseIdentity identity = DatabaseIdentityFile.readScanning(dir, monitor);
		Checked checked = decideNow(identity, provider, FingerprintChecker::checkCached);
		IdentityDecision decision = checked.decision();
		if (!decision.addAllowed()) {
			throw new IdentityRefusedException(decision);
		}
		askConsent(decision, config, provider, checked.shipped(), consent);
		StringBuilder message = new StringBuilder(decision.message());
		DatabaseIdentity toRecord = decision.toRecord();
		try (DatabaseWriteLock lock = DatabaseWriteLock.acquire(dir, "authorize add")) {
			monitor.checkCancelled();
			requireCurrentIdentity(dir, identity);
			requireCurrentConnection(dir, connection);
			if (toRecord != null && !toRecord.equals(identity)) {
				DatabaseIdentityFile.write(dir, toRecord, lock);
				if (isScannedLegacyWithRows(identity)) {
					message.append(' ').append(recorded(toRecord));
				}
			}
			Verdict verdict = checked.server().verdict();
			if ((verdict == Verdict.PUBLISHED || verdict == Verdict.DATABASE_CUSTOM) &&
				provider.matchesEndpoint(connection.serverAddress())) {
				updateStoredName(dir, provider.modelId(), message, lock);
			}
			return new AddAuthorization(withMessage(decision, message.toString()),
				toRecord == null ? identity : toRecord);
		}
	}

	/** Refuses a stale decision. Callers hold the write lock across this check and the write. */
	public static void requireCurrentIdentity(Path dir, DatabaseIdentity expected) throws IOException {
		if (!DatabaseIdentityFile.read(dir).equals(expected)) {
			throw new IdentityRefusedException(refused(
				"The database's identity changed during the operation. Try again."));
		}
	}

	private static void requireCurrentConnection(Path dir, EmbeddingDatabaseMetadata expected)
			throws IOException {
		if (!LocalEmbeddingBsimStore.readMetadata(dir).equals(expected)) {
			throw new IdentityRefusedException(refused(
				"The database's server settings changed during the model check. Try again."));
		}
	}

	/**
	 * Checks the server when a database is configured. For a new or empty database: a server that
	 * is not the published model needs {@code consent}, and its model is then recorded as the
	 * database's custom model right away (creating the folder); a failed check refuses; the
	 * published model records nothing yet (the first add does). An existing database with rows
	 * or an identity is left to {@link #beforeAdd} and the search calls for identity changes.
	 * Configuration saves the connection and uses the requested alias if it matches the verified
	 * identity. A build without a usable manifest cannot verify a replacement alias.
	 *
	 * @param config the database, which may not exist yet
	 * @param provider the configured server
	 * @param consent asked when the server would become the database's custom model
	 * @return the decision
	 * @throws IdentityRefusedException if a new or empty database is refused, or {@code consent}
	 *             said no; nothing is created then
	 * @throws IOException if the database cannot be read or written
	 */
	public static IdentityDecision atConfigure(EmbeddingDatabaseConfig config,
			ModelServerEmbeddingProvider provider, IdentityConsent consent) throws IOException {
		PreparedConfiguration prepared = prepareConfigure(config, provider, consent,
			identity -> decideUncancellable(identity, provider));
		prepared.save();
		return prepared.decision();
	}

	/** A checked and consented configuration, still free of database writes. */
	public record PreparedConfiguration(EmbeddingDatabaseConfig config, IdentityDecision decision,
			boolean recordCustom, DatabaseIdentity checkedIdentity, boolean verifiedAlias) {
		public void save() throws IOException {
			Path dir = config.directory();
			Files.createDirectories(dir);
			try (DatabaseWriteLock lock = DatabaseWriteLock.acquire(dir, "configure")) {
				DatabaseIdentity current = identityForConfigure(dir);
				if (!current.equals(checkedIdentity)) {
					throw new IdentityRefusedException(refused(
						"The database's identity changed during the server check. Test the server again."));
				}
				LocalEmbeddingBsimStore.create(config, verifiedAlias, lock);
				if (recordCustom) {
					DatabaseIdentityFile.write(dir, decision.toRecord(), lock);
				}
			}
		}
	}

	/**
	 * Prepares the GUI configuration with the provider and fingerprint that passed its check.
	 * The caller saves only after confirming that the checked credentials are still current.
	 */
	public static PreparedConfiguration prepareConfigure(EmbeddingDatabaseConfig config,
			ModelServerEmbeddingProvider provider, FingerprintManifest shipped,
			FingerprintResult fingerprint, IdentityConsent consent) throws IOException {
		return prepareConfigure(config, provider, consent, identity -> new Checked(shipped,
			fingerprint, IdentityPolicy.decide(identity, fingerprint, shipped, provider.inputRule(),
				describe(provider), LocalDate.now())));
	}

	private static PreparedConfiguration prepareConfigure(EmbeddingDatabaseConfig config,
			ModelServerEmbeddingProvider provider, IdentityConsent consent,
			Function<DatabaseIdentity, Checked> check) throws IOException {
		Objects.requireNonNull(provider, "provider");
		Objects.requireNonNull(consent, "consent");
		Path dir = config.directory();
		DatabaseIdentity identity = identityForConfigure(dir);
		Checked checked = check.apply(identity);
		IdentityDecision decision = checked.decision();
		Verdict verdict = checked.server().verdict();
		boolean verifiedAlias = provider.matchesEndpoint(config.serverAddress()) &&
			provider.modelId().equals(config.modelId()) &&
			((verdict == Verdict.PUBLISHED && identity.kind() == DatabaseIdentity.Kind.LEGACY_UNSCANNED) ||
				(decision.addAllowed() && !decision.needsCustomConsent() &&
					(verdict == Verdict.PUBLISHED || verdict == Verdict.DATABASE_CUSTOM)));
		if (identity.kind() != DatabaseIdentity.Kind.NEW_EMPTY || checked.shipped() == null) {
			return new PreparedConfiguration(config, decision, false, identity, verifiedAlias);
		}
		if (!decision.addAllowed()) {
			throw new IdentityRefusedException(decision);
		}
		if (!decision.needsCustomConsent()) {
			return new PreparedConfiguration(config, decision, false, identity, verifiedAlias);
		}
		askConsent(decision, config, provider, checked.shipped(), consent);
		return new PreparedConfiguration(config, withMessage(decision,
			decision.message() + " " + RECORDED_CUSTOM), true, identity,
			provider.matchesEndpoint(config.serverAddress()) && provider.modelId().equals(config.modelId()));
	}

	private static DatabaseIdentity identityForConfigure(Path directory) throws IOException {
		if (LocalEmbeddingBsimStore.isStore(directory)) {
			return DatabaseIdentityFile.read(directory);
		}
		if (!Files.notExists(directory.resolve(LocalEmbeddingBsimStore.FUNCTIONS_FILE_NAME),
			LinkOption.NOFOLLOW_LINKS)) {
			throw new IdentityRefusedException(refused(
				"The folder has a functions.tsv file without database metadata, or the file could " +
					"not be checked. Restore the database metadata or choose a different folder."));
		}
		return DatabaseIdentity.NEW_EMPTY;
	}

	/**
	 * The decision for searching {@code config} with {@code provider}, from what the database
	 * records now and the server's cached fingerprint (probing it once per session, and after a
	 * failure at most once every {@link #SEARCH_FAILURE_SECONDS} seconds). Never throws, never
	 * scans and never writes; the result is for display only.
	 *
	 * @param config the database
	 * @param provider the provider queries are embedded with
	 * @return the decision; {@link Severity#OK} for a provider that is not a model server
	 */
	public static IdentityDecision forSearch(EmbeddingDatabaseConfig config,
			EmbeddingProvider provider) {
		try {
			return forSearch(config, provider, null);
		}
		catch (CancelledException e) {
			// Unreachable: nothing can cancel without a monitor.
			return NOT_CHECKED;
		}
	}

	/**
	 * As {@link #forSearch(EmbeddingDatabaseConfig, EmbeddingProvider)}, but a probe of the server
	 * stops waiting as soon as {@code monitor} is cancelled.
	 *
	 * @param config the database
	 * @param provider the provider queries are embedded with
	 * @param monitor cancels the wait for the server; null for none
	 * @return the decision
	 * @throws CancelledException if {@code monitor} is cancelled while the server is probed
	 */
	public static IdentityDecision forSearch(EmbeddingDatabaseConfig config,
			EmbeddingProvider provider, TaskMonitor monitor) throws CancelledException {
		return forSearchChecked(config, provider, monitor).decision();
	}

	/**
	 * {@link #forSearch(EmbeddingDatabaseConfig, EmbeddingProvider, TaskMonitor)} with its verdict:
	 * the read-only check (nothing scanned or written) of MCP search and of name planning, whose
	 * results report it through {@link #reportAfterSearch(EmbeddingDatabaseConfig, Optional,
	 * SearchSnapshot, TaskMonitor)}.
	 */
	public static SearchCheck checkForSearchReadOnly(EmbeddingDatabaseConfig config,
			EmbeddingProvider provider, TaskMonitor monitor) throws CancelledException {
		return forSearchChecked(config, provider, monitor);
	}

	/** A search's result with the check it ran, if it ran one. */
	public record Searched<T>(T result, Optional<SearchCheck> check) {
		public Searched {
			Objects.requireNonNull(check, "check");
		}
	}

	private static SearchCheck forSearchChecked(EmbeddingDatabaseConfig config,
			EmbeddingProvider provider, TaskMonitor monitor) throws CancelledException {
		Path dir = config.directory();
		if (recoveryNeeded(DatabaseWriteLock.held(dir))) {
			return new SearchCheck(recoveryWarning(), Optional.empty());
		}
		if (!(provider instanceof ModelServerEmbeddingProvider server)) {
			return new SearchCheck(NOT_CHECKED, Optional.empty());
		}
		DatabaseIdentity identity;
		try {
			identity = DatabaseIdentityFile.read(config.directory());
		}
		catch (IOException | RuntimeException e) {
			return new SearchCheck(unreadable(server, e), Optional.empty());
		}
		try {
			Checked checked = decideNow(identity, server, searchCheck(monitor));
			return recoveryNeeded(DatabaseWriteLock.held(dir))
					? new SearchCheck(recoveryWarning(), Optional.empty())
					: new SearchCheck(checked.decision(), Optional.of(checked.server().verdict()));
		}
		catch (RuntimeException e) {
			return new SearchCheck(unreadable(server, e), Optional.empty());
		}
	}

	/**
	 * As {@link #forSearch}, after scanning a 1.3.x database's stored bodies once (cached), for
	 * the GUI and headless search. A scanned, clean 1.3.x database whose server runs the published
	 * model gets the published identity recorded, and the message says so. Nobody is asked
	 * anything, so a different server leaves such a database unrecorded. While a rebuild holds the
	 * write lock this is {@link #forSearch}: nothing is scanned or written. Failed bookkeeping
	 * writes return a warning with a read-only decision so the query can still run.
	 *
	 * @param config the database
	 * @param provider the provider queries are embedded with
	 * @param monitor progress and cancellation of the scan and the probe
	 * @return the decision
	 * @throws IOException if the database or stored bodies cannot be read
	 * @throws CancelledException if the scan or the probe is cancelled
	 */
	public static IdentityDecision verifyForSearch(EmbeddingDatabaseConfig config,
			EmbeddingProvider provider, TaskMonitor monitor)
			throws IOException, CancelledException {
		return checkForSearch(config, provider, monitor).decision();
	}

	/**
	 * A search's own check: the decision it displays and the verdict of the fingerprint check
	 * that decision came from (empty when no server check decided it).
	 */
	public record SearchCheck(IdentityDecision decision, Optional<Verdict> verdict) {
		public SearchCheck {
			Objects.requireNonNull(decision, "decision");
			Objects.requireNonNull(verdict, "verdict");
		}
	}

	/**
	 * {@link #verifyForSearch} with the verdict of its own check, which
	 * {@link #reportAfterSearch(EmbeddingDatabaseConfig, ModelServerEmbeddingProvider, SearchCheck,
	 * SearchSnapshot)} reports for the completed search.
	 */
	public static SearchCheck checkForSearch(EmbeddingDatabaseConfig config,
			EmbeddingProvider provider, TaskMonitor monitor)
			throws IOException, CancelledException {
		if (!(provider instanceof ModelServerEmbeddingProvider server)) {
			return new SearchCheck(NOT_CHECKED, Optional.empty());
		}
		Path dir = config.directory();
		if (DatabaseWriteLock.held(dir).isPresent()) {
			return forSearchChecked(config, provider, monitor);
		}
		EmbeddingDatabaseMetadata connection = LocalEmbeddingBsimStore.readMetadata(dir);
		DatabaseIdentity identity;
		try {
			identity = DatabaseIdentityFile.readScanning(dir, monitor);
		}
		catch (DatabaseIdentityFile.ScanCacheException e) {
			monitor.checkCancelled();
			return bookkeepingWarning(forSearchChecked(config, provider, monitor));
		}
		Checked checked = decideNow(identity, server, searchCheck(monitor));
		IdentityDecision decision = checked.decision();
		Optional<Verdict> verdict = Optional.of(checked.server().verdict());
		DatabaseIdentity toRecord = decision.toRecord();
		if (isScannedLegacyWithRows(identity) && checked.server().verdict() == Verdict.PUBLISHED &&
			toRecord != null && toRecord.kind() == DatabaseIdentity.Kind.PUBLISHED) {
			try (DatabaseWriteLock lock = DatabaseWriteLock.acquire(dir, "record legacy identity")) {
				monitor.checkCancelled();
				requireCurrentIdentity(dir, identity);
				requireCurrentConnection(dir, connection);
				DatabaseIdentityFile.write(dir, toRecord, lock);
				return new SearchCheck(
					withMessage(decision, decision.message() + " " + recorded(toRecord)), verdict);
			}
			catch (IOException e) {
				monitor.checkCancelled();
				return bookkeepingWarning(forSearchChecked(config, provider, monitor));
			}
		}
		return new SearchCheck(decision, verdict);
	}

	private static final String BOOKKEEPING_WARNING =
		"The legacy identity check could not be saved. Search can continue.";

	private static SearchCheck bookkeepingWarning(SearchCheck check) {
		return new SearchCheck(bookkeepingWarning(check.decision()), check.verdict());
	}

	private static IdentityDecision bookkeepingWarning(IdentityDecision decision) {
		if (decision == null) {
			return refused(BOOKKEEPING_WARNING);
		}
		return new IdentityDecision(decision.addAllowed(), decision.needsCustomConsent(),
			Severity.WARNING, decision.message().isBlank() ? BOOKKEEPING_WARNING
				: decision.message() + " " + BOOKKEEPING_WARNING,
			decision.consentQuestion(), decision.toRecord());
	}

	/** The stored vectors observed before the search and any verification it performs. */
	public record SearchSnapshot(FunctionsSnapshot functions, boolean readable, boolean recovery) {}

	public static SearchSnapshot searchSnapshot(EmbeddingDatabaseConfig config) {
		Path dir = config.directory();
		boolean recovery = recoveryNeeded(DatabaseWriteLock.held(dir));
		try {
			return new SearchSnapshot(FunctionsSnapshot.readIfPresent(
				dir.resolve(LocalEmbeddingBsimStore.FUNCTIONS_FILE_NAME)), true, recovery);
		}
		catch (IOException e) {
			return new SearchSnapshot(null, false, recovery);
		}
	}

	/**
	 * Reports the completed search with the decision and verdict of its own check, never a later
	 * or overlapping check's, and without retrying any legacy bookkeeping writes.
	 */
	public static IdentityReport reportAfterSearch(EmbeddingDatabaseConfig config,
			ModelServerEmbeddingProvider provider, SearchCheck check, SearchSnapshot snapshot) {
		DatabaseIdentity identity;
		try {
			identity = DatabaseIdentityFile.read(config.directory());
		}
		catch (IOException | RuntimeException e) {
			identity = DatabaseIdentity.invalid(problem(e));
		}
		IdentityReport report = reportFor(config, identity, provider);
		if (!recoveryNeeded(report.lockFile())) {
			report = withReportDecision(report, check.decision(), check.verdict());
		}
		return checkSearchSnapshot(config, report, snapshot);
	}

	/** Reports a reader's results that ran no check of their own (reverse search). */
	public static IdentityReport reportAfterSearch(EmbeddingDatabaseConfig config,
			SearchSnapshot snapshot, TaskMonitor monitor) throws IOException, CancelledException {
		return reportAfterSearch(config, Optional.empty(), snapshot, monitor);
	}

	/**
	 * Reports a reader's results with the decision and verdict of the check its search ran, when
	 * it ran one ({@link #checkForSearchReadOnly}), never a later or overlapping cached check. A
	 * null monitor keeps MCP reporting read-only; with a monitor a 1.3.x database is scanned as
	 * in {@link #report(EmbeddingDatabaseConfig, TaskMonitor)} and a failed scan cache write adds
	 * its warning.
	 */
	public static IdentityReport reportAfterSearch(EmbeddingDatabaseConfig config,
			Optional<SearchCheck> check, SearchSnapshot snapshot, TaskMonitor monitor)
			throws IOException, CancelledException {
		IdentityReport report = monitor == null ? report(config) : report(config, monitor);
		if (check.isPresent() && !recoveryNeeded(report.lockFile())) {
			IdentityDecision decision = check.get().decision();
			if (endsWithBookkeepingWarning(report.lastServerDecision()) &&
				!decision.message().endsWith(BOOKKEEPING_WARNING)) {
				decision = bookkeepingWarning(decision);
			}
			report = withReportDecision(report, decision, check.get().verdict());
		}
		return checkSearchSnapshot(config, report, snapshot);
	}

	private static boolean endsWithBookkeepingWarning(Optional<IdentityDecision> decision) {
		return decision.map(IdentityDecision::message).orElse("").endsWith(BOOKKEEPING_WARNING);
	}

	private static IdentityReport checkSearchSnapshot(EmbeddingDatabaseConfig config,
			IdentityReport report, SearchSnapshot before) {
		SearchSnapshot after = searchSnapshot(config);
		IdentityDecision warning;
		if (before.recovery() || after.recovery() || recoveryNeeded(report.lockFile())) {
			warning = recoveryWarning();
		}
		else if (before.readable() && after.readable() &&
			Objects.equals(before.functions(), after.functions())) {
			return report;
		}
		else {
			warning = refused("The stored vectors could not be verified for this search because " +
				"the database changed or its state could not be read. Check the database and search again.");
			if (endsWithBookkeepingWarning(report.lastServerDecision())) {
				warning = bookkeepingWarning(warning);
			}
		}
		return withReportDecision(report, warning, Optional.empty());
	}

	private static IdentityReport withReportDecision(IdentityReport report, IdentityDecision decision,
			Optional<Verdict> verdict) {
		return new IdentityReport(report.database(), Optional.of(decision), report.backupPresent(),
			report.lockFile(), report.reembedOffered(), verdict);
	}

	private static boolean recoveryNeeded(Optional<Path> lock) {
		return lock.filter(DatabaseWriteLock::needsRecovery).isPresent();
	}

	private static IdentityDecision recoveryWarning() {
		return refused("Database write finalization may be incomplete. The stored vectors and " +
			"recorded model require verification before trusting search results.");
	}

	/**
	 * What {@code config} records and what this session knows of its server, without any network
	 * request and without scanning (the MCP {@code db_status} tool uses this one).
	 *
	 * @param config the database
	 * @return the report; an unreadable {@code embedding-bsim.properties} is an
	 *         {@link DatabaseIdentity.Kind#INVALID} identity
	 */
	public static IdentityReport report(EmbeddingDatabaseConfig config) {
		DatabaseIdentity identity;
		try {
			identity = DatabaseIdentityFile.read(config.directory());
		}
		catch (IOException | RuntimeException e) {
			identity = DatabaseIdentity.invalid(problem(e));
		}
		return reportFor(config, identity, null);
	}

	/**
	 * As {@link #report(EmbeddingDatabaseConfig)}, after scanning a 1.3.x database's stored bodies
	 * once (cached), for the GUI status and headless commands. While a rebuild holds the write
	 * lock nothing is scanned. A scan cache write failure adds a warning to the report.
	 *
	 * @param config the database
	 * @param monitor progress and cancellation of the scan
	 * @return the report
	 * @throws IOException if the database or stored bodies cannot be read
	 * @throws CancelledException if the scan is cancelled
	 */
	public static IdentityReport report(EmbeddingDatabaseConfig config, TaskMonitor monitor)
			throws IOException, CancelledException {
		return report(config, null, monitor);
	}

	/**
	 * Reports the database and the cached check for the resolved provider used for search.
	 * When {@code provider} is null, uses the configured server and model without discovery.
	 */
	public static IdentityReport report(EmbeddingDatabaseConfig config,
			ModelServerEmbeddingProvider provider, TaskMonitor monitor)
			throws IOException, CancelledException {
		Path dir = config.directory();
		try {
			DatabaseIdentity identity = DatabaseWriteLock.held(dir).isPresent()
					? DatabaseIdentityFile.read(dir)
					: DatabaseIdentityFile.readScanning(dir, monitor);
			return reportFor(config, identity, provider);
		}
		catch (DatabaseIdentityFile.ScanCacheException e) {
			monitor.checkCancelled();
			IdentityReport report = reportFor(config, DatabaseIdentityFile.read(dir), provider);
			if (recoveryNeeded(report.lockFile())) {
				return report;
			}
			return withReportDecision(report,
				bookkeepingWarning(report.lastServerDecision().orElse(null)),
				report.lastServerVerdict());
		}
	}

	/**
	 * Names the built-in engine or describes a remote server by its address and listed model.
	 *
	 * @param provider the server
	 * @return the description
	 */
	public static String describe(ModelServerEmbeddingProvider provider) {
		return provider.redact(describeEndpoint(provider, true));
	}

	private static String describeEndpoint(ModelServerEmbeddingProvider provider, boolean includeModel) {
		if (provider.isBuiltin()) {
			return "the built-in engine";
		}
		String address = "the server at " + displayAddress(provider.serverAddress());
		return includeModel ? address + " (model " + provider.modelId() + ")" : address;
	}

	/**
	 * Drops the failed check search keeps for {@code provider}'s server, model and key, so the
	 * next search asks the server again ({@link FingerprintChecker#forget} calls this).
	 */
	static void forgetSearchFailure(ModelServerEmbeddingProvider provider) {
		synchronized (SEARCH_FAILURES) {
			SEARCH_FAILURES.remove(searchKey(provider));
		}
	}

	/** Drops every failed search check kept; for tests. */
	static void clearSearchFailuresForTests() {
		synchronized (SEARCH_FAILURES) {
			SEARCH_FAILURES.clear();
		}
	}

	/** The server root, {@code scheme://host:port[/prefix]}, without user info or /v1/models. */
	private static String displayAddress(String serverAddress) {
		try {
			URI uri = ModelServerEmbeddingProvider.normalizeModelsUri(serverAddress);
			String authority = uri.getRawAuthority() == null ? "" : uri.getRawAuthority();
			authority = authority.substring(authority.lastIndexOf('@') + 1);
			String path = uri.getRawPath() == null ? "" : uri.getRawPath();
			if (path.endsWith("/v1/models")) {
				path = path.substring(0, path.length() - "/v1/models".length());
			}
			return uri.getScheme() + "://" + authority + path;
		}
		catch (IllegalArgumentException e) {
			return "the configured address";
		}
	}

	/**
	 * Reads the shipped manifest, checks the server with {@code check} and decides: the one
	 * sequence every entry point uses.
	 */
	private static Checked decideNow(DatabaseIdentity identity,
			ModelServerEmbeddingProvider provider, ServerCheck check) throws CancelledException {
		FingerprintManifest shipped = shippedOrNull();
		FingerprintResult server = check.check(provider, shipped, identity.customVectors());
		IdentityDecision decision = IdentityPolicy.decide(identity, server, shipped,
			provider.inputRule(), describe(provider), LocalDate.now());
		return new Checked(shipped, server, decision);
	}

	/** {@link #decideNow} with the session-cached check, which cannot be cancelled. */
	private static Checked decideUncancellable(DatabaseIdentity identity,
			ModelServerEmbeddingProvider provider) {
		try {
			return decideNow(identity, provider, FingerprintChecker::checkCached);
		}
		catch (CancelledException e) {
			throw new IllegalStateException("A check without a monitor was cancelled", e);
		}
	}

	/**
	 * The check search uses: the session-cached check, a failure kept for
	 * {@link #SEARCH_FAILURE_SECONDS} seconds per server, model and key (unless a later check of
	 * that key succeeded), and a probe that stops waiting when {@code monitor} is cancelled.
	 */
	private static ServerCheck searchCheck(TaskMonitor monitor) {
		return (provider, shipped, custom) -> {
			String key = searchKey(provider);
			boolean checkedFine = FingerprintChecker
					.lastResult(provider.serverAddress(), provider.modelId(),
						provider.keyIdentity())
					.filter(last -> last.verdict() != Verdict.CHECK_FAILED)
					.isPresent();
			long now = searchClock.getAsLong();
			synchronized (SEARCH_FAILURES) {
				SearchFailure failure = SEARCH_FAILURES.get(key);
				if (failure != null && !checkedFine && now - failure.expiresAt() < 0) {
					return failure.result();
				}
				SEARCH_FAILURES.remove(key);
			}
			FingerprintResult result = cancellableCheck(provider, shipped, custom, monitor);
			if (result.verdict() == Verdict.CHECK_FAILED) {
				synchronized (SEARCH_FAILURES) {
					SEARCH_FAILURES.put(key,
						new SearchFailure(result, searchClock.getAsLong() + SEARCH_FAILURE_NANOS));
				}
			}
			return result;
		};
	}

	/** The key of the search failure cache: server address, model name and key identity. */
	private static String searchKey(ModelServerEmbeddingProvider provider) {
		return provider.serverAddress() + "\n" + provider.modelId() + "\n" +
			provider.keyIdentity();
	}

	/**
	 * {@link FingerprintChecker#checkCached}: answered directly when no request is needed, else,
	 * when {@code monitor} can cancel, run on a thread of its own so the caller stops waiting (and
	 * the probe is interrupted, recording nothing) on cancel.
	 */
	static FingerprintResult cancellableCheck(ModelServerEmbeddingProvider provider,
			FingerprintManifest shipped, float[][] custom, TaskMonitor monitor)
			throws CancelledException {
		Optional<FingerprintResult> answered =
			FingerprintChecker.answerWithoutRequest(provider, shipped, custom);
		if (answered.isPresent()) {
			return answered.get();
		}
		if (monitor == null || monitor == TaskMonitor.DUMMY) {
			return FingerprintChecker.checkCached(provider, shipped, custom);
		}
		monitor.checkCancelled();
		CompletableFuture<FingerprintResult> future = new CompletableFuture<>();
		Thread thread = new Thread(() -> {
			try {
				future.complete(FingerprintChecker.checkCached(provider, shipped, custom));
			}
			catch (Throwable t) {
				future.completeExceptionally(t);
			}
		}, "EBSim fingerprint check");
		thread.setDaemon(true);
		thread.start();
		while (true) {
			try {
				return future.get(CANCEL_POLL_MILLIS, TimeUnit.MILLISECONDS);
			}
			catch (TimeoutException e) {
				if (monitor.isCancelled()) {
					thread.interrupt();
					throw new CancelledException();
				}
			}
			catch (InterruptedException e) {
				thread.interrupt();
				Thread.currentThread().interrupt();
				throw new CancelledException();
			}
			catch (ExecutionException e) {
				Throwable cause = e.getCause();
				if (cause instanceof RuntimeException runtime) {
					throw runtime;
				}
				if (cause instanceof Error error) {
					throw error;
				}
				throw new IllegalStateException(cause);
			}
		}
	}

	private static IdentityReport reportFor(EmbeddingDatabaseConfig config,
			DatabaseIdentity identity, ModelServerEmbeddingProvider provider) {
		Path dir = config.directory();
		boolean reembedOffered;
		try {
			reembedOffered = DatabaseIdentityFile.reembedOffered(dir).isPresent();
		}
		catch (IOException e) {
			reembedOffered = false;
		}
		Optional<Path> lock = DatabaseWriteLock.held(dir);
		boolean recovery = recoveryNeeded(lock);
		Optional<Checked> last = Optional.empty();
		Optional<IdentityDecision> warning = recovery ? Optional.of(recoveryWarning()) : Optional.empty();
		if (!recovery) {
			try {
				last = lastCheck(config, identity, provider);
			}
			catch (IllegalArgumentException e) {
				String reason = e.getMessage();
				if (reason == null || reason.isBlank()) {
					reason = e.getClass().getSimpleName();
				}
				warning = Optional.of(new IdentityDecision(false, false, Severity.WARNING,
					"The built-in engine connection could not be read. " + reason, null, null));
			}
		}
		return new IdentityReport(identity, warning.isPresent() ? warning : last.map(Checked::decision),
			Files.exists(dir.resolve(LocalEmbeddingBsimStore.BACKUP_FILE_NAME)),
			lock, reembedOffered, last.map(check -> check.server().verdict()));
	}

	/**
	 * Evaluates cached probe vectors against this database's current identity without making a
	 * request. Uses the resolved provider when supplied, or the published launcher generation
	 * for a built-in address.
	 */
	private static Optional<Checked> lastCheck(EmbeddingDatabaseConfig config,
			DatabaseIdentity identity, ModelServerEmbeddingProvider resolvedProvider) {
		BuiltinAddress address = resolvedProvider == null && BuiltinAddress.isBuiltin(config.serverAddress())
			? BuiltinAddress.parse(config.serverAddress()) : null;
		try {
			ModelServerEmbeddingProvider provider = resolvedProvider;
			if (address != null) {
				var published = BuiltinEngineResolver.published(address);
				if (published.isEmpty()) {
					return Optional.empty();
				}
				provider = ModelServerEmbeddingProvider.forBuiltin(address, published.get(), config.dimension());
			}
			else if (provider == null) {
				String modelId = config.modelId();
				if (modelId.isBlank()) {
					modelId = LocalEmbeddingBsimStore.readConfig(config.directory())
							.getProperty("modelId", "")
							.trim();
				}
				provider = new ModelServerEmbeddingProvider(config.serverAddress(), modelId,
					config.dimension(), ServerAuth.forServer(
						ModelServerEmbeddingProvider.normalizeModelsUri(config.serverAddress())));
			}
			FingerprintManifest shipped = shippedOrNull();
			Optional<FingerprintResult> last = FingerprintChecker.lastResultForReport(provider,
				shipped, identity.customVectors());
			if (last.isEmpty()) {
				return Optional.empty();
			}
			FingerprintResult server = last.get();
			return Optional.of(new Checked(shipped, server, IdentityPolicy.decide(identity, server,
				shipped, provider.inputRule(), describe(provider), LocalDate.now())));
		}
		catch (IOException | RuntimeException e) {
			return Optional.empty();
		}
	}

	/**
	 * Asks {@code consent} when {@code decision} needs a yes, after making sure the server's probe
	 * vectors fit the database's stored dimension (the configured one for a database not created
	 * yet); refuses otherwise.
	 */
	private static void askConsent(IdentityDecision decision, EmbeddingDatabaseConfig config,
			ModelServerEmbeddingProvider provider, FingerprintManifest shipped,
			IdentityConsent consent) throws IOException {
		askConsent(decision, config, provider, shipped, consent, ADD_REFUSED);
	}

	/**
	 * As above, for any action that records a custom model: each refusal ends with
	 * {@code refusedTail}, which says what did not happen (for example {@link #ADD_REFUSED}).
	 */
	static void askConsent(IdentityDecision decision, EmbeddingDatabaseConfig config,
			ModelServerEmbeddingProvider provider, FingerprintManifest shipped,
			IdentityConsent consent, String refusedTail) throws IOException {
		if (!decision.needsCustomConsent()) {
			return;
		}
		String server = capitalized(describe(provider)) + " is not " + shipped.modelId();
		int vectors = decision.toRecord().customVectors()[0].length;
		int database = LocalEmbeddingBsimStore.isStore(config.directory())
				? LocalEmbeddingBsimStore.readMetadata(config.directory()).dimension()
				: config.dimension();
		if (vectors != database) {
			throw new IdentityRefusedException(refused(server + ", and its probe vectors have " +
				vectors + " dimensions while this database has " + database + ", so it cannot " +
				"be recorded as this database's custom model. " + refusedTail));
		}
		if (!consent.allowCustomModel(decision.consentQuestion())) {
			throw new IdentityRefusedException(refused(server + ", and recording it as this " +
				"database's custom model was not confirmed. " + refusedTail),
				provider.redact(capitalized(describeEndpoint(provider, false)) +
					" is not " + shipped.modelId() + "."));
		}
	}

	/** Records {@code modelId} as the stored model name when it differs, saying so. */
	private static void updateStoredName(Path dir, String modelId, StringBuilder message,
			DatabaseWriteLock lock)
			throws IOException {
		String stored =
			LocalEmbeddingBsimStore.readConfig(dir).getProperty("modelId", "").trim();
		if (stored.equals(modelId)) {
			return;
		}
		DatabaseIdentityFile.updateModelId(dir, modelId, lock);
		String note = DatabaseIdentityFile.renamedNote(stored, modelId);
		if (note != null) {
			message.append(' ').append(note);
		}
	}

	/** A scanned 1.3.x database with stored functions: the first passing check records it. */
	private static boolean isScannedLegacyWithRows(DatabaseIdentity identity) {
		return identity.kind() == DatabaseIdentity.Kind.LEGACY_CLEAN &&
			identity.scan().rows() > 0;
	}

	private static String recorded(DatabaseIdentity identity) {
		return identity.kind() == DatabaseIdentity.Kind.PUBLISHED
				? "Recorded " + identity.modelId() + " as this database's model."
				: RECORDED_CUSTOM;
	}

	/** The shipped manifest, or null when this build has none or it is unusable. */
	static FingerprintManifest shippedOrNull() {
		try {
			return FingerprintManifest.shipped();
		}
		catch (FingerprintUnavailableException e) {
			return null;
		}
	}

	private static IdentityDecision unreadable(ModelServerEmbeddingProvider server, Exception e) {
		return refused("This database's identity could not be read (" +
			server.redact(problem(e)) + "). Searching still works; adding functions is refused.");
	}

	private static String problem(Exception e) {
		String message = e.getMessage();
		return message == null || message.isBlank() ? e.getClass().getSimpleName()
				: message.lines().findFirst().orElse("").strip();
	}

	static IdentityDecision refused(String message) {
		return new IdentityDecision(false, false, Severity.WARNING, message, null, null);
	}

	private static IdentityDecision withMessage(IdentityDecision decision, String message) {
		return new IdentityDecision(decision.addAllowed(), decision.needsCustomConsent(),
			decision.severity(), message, decision.consentQuestion(), decision.toRecord());
	}

	private static String capitalized(String text) {
		return text.isEmpty() ? text
				: text.substring(0, 1).toUpperCase(Locale.ROOT) + text.substring(1);
	}
}
