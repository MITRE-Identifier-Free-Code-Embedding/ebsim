package ghidra.features.bsim.embedding.identity;

import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.Objects;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.store.DatabaseWriteLock;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Re-embeds a database's stored functions in place with a server whose model was checked first,
 * then records that model as the database's identity: Rebuild vectors (every row, any database,
 * including one whose identity record is unreadable or names another model) and the one-time
 * re-embed of a 1.3.x database's differing rows. Both hold the database's
 * {@link DatabaseWriteLock} from before the check until the identity is recorded, so no add,
 * removal or configuration change runs meanwhile; only the vectors in {@code functions.tsv}
 * change (see {@link LocalEmbeddingBsimStore#rebuildVectors}). The model name the server lists
 * becomes the stored one, and {@link RebuildResult#nameNote()} says so when it changed.
 */
public final class VectorRebuilder {

	/** Why {@link #reembedDiffering} refuses a database with no differing rows. */
	public static final String NOTHING_TO_REEMBED =
		"Nothing to re-embed: no stored function needs it.";

	/** The last sentence of a refused rebuild. */
	private static final String NOTHING_REEMBEDDED = "Nothing was re-embedded.";

	/** The lock purpose of {@link #rebuild}. */
	static final String REBUILD_PURPOSE = "rebuild";

	/** The lock purpose of {@link #reembedDiffering}. */
	static final String REEMBED_PURPOSE = "re-embed";

	private VectorRebuilder() {
	}

	/**
	 * Rebuild vectors: re-embeds every stored function of {@code config} with {@code provider}.
	 * Takes the write lock, checks the server's fingerprint (the published model goes ahead; any
	 * other only after {@code consent} answers yes, and is then recorded as the custom model; a
	 * failed check refuses), re-embeds every row and records the identity under the provider's
	 * input rule. Whatever the database records now does not matter.
	 *
	 * @param config the database
	 * @param provider the server to re-embed with
	 * @param consent asked when the server is not the published model
	 * @param monitor progress and cancellation
	 * @return what was done
	 * @throws IdentityRefusedException if the server cannot be used, or {@code consent} said no;
	 *             nothing is changed then
	 * @throws IOException if the database is locked, missing or cannot be read or written, or
	 *             {@code functions.tsv} changed meanwhile. Until the vector swap, the rebuild
	 *             leaves {@code functions.tsv} unchanged. A failure after the swap restores the
	 *             previous vectors and metadata, or retains the write lock for recovery.
	 * @throws CancelledException if cancelled; {@code functions.tsv} is then unchanged
	 */
	public static RebuildResult rebuild(EmbeddingDatabaseConfig config,
			ModelServerEmbeddingProvider provider, IdentityConsent consent, TaskMonitor monitor)
			throws IOException, CancelledException {
		return rewrite(config, provider, consent, monitor, RebuildScope.ALL_ROWS);
	}

	/**
	 * The one-time re-embed of a 1.3.x database (also {@code --only-differing}): re-embeds only
	 * the stored functions whose body differs from what EBSim now sends, after the same check as
	 * {@link #rebuild} (a server that is not the published model is asked the question of the
	 * database's first add), and records the identity, so adds go ahead afterwards.
	 *
	 * @param config the database
	 * @param provider the server to re-embed with
	 * @param consent asked when the server is not the published model
	 * @param monitor progress and cancellation, of the body scan too
	 * @return what was done
	 * @throws IOException with {@link #NOTHING_TO_REEMBED} when the database is not a scanned
	 *             1.3.x database with differing rows; or as {@link #rebuild}
	 * @throws IdentityRefusedException as {@link #rebuild}
	 * @throws CancelledException as {@link #rebuild}
	 */
	public static RebuildResult reembedDiffering(EmbeddingDatabaseConfig config,
			ModelServerEmbeddingProvider provider, IdentityConsent consent, TaskMonitor monitor)
			throws IOException, CancelledException {
		return rewrite(config, provider, consent, monitor, RebuildScope.DIFFERING_ROWS);
	}

	private static RebuildResult rewrite(EmbeddingDatabaseConfig config,
			ModelServerEmbeddingProvider provider, IdentityConsent consent, TaskMonitor monitor,
			RebuildScope scope) throws IOException, CancelledException {
		Objects.requireNonNull(provider, "provider");
		Objects.requireNonNull(consent, "consent");
		Objects.requireNonNull(monitor, "monitor");
		Path dir = requireDatabase(config);
		String purpose = scope == RebuildScope.ALL_ROWS ? REBUILD_PURPOSE : REEMBED_PURPOSE;
		try (DatabaseWriteLock lock = DatabaseWriteLock.acquire(dir, purpose)) {
			if (scope == RebuildScope.DIFFERING_ROWS) {
				DatabaseIdentity identity = DatabaseIdentityFile.read(dir);
				if (identity.kind() == DatabaseIdentity.Kind.LEGACY_UNSCANNED) {
					identity = DatabaseIdentity.legacy(LocalEmbeddingBsimStore.scanStoredBodies(dir, monitor));
				}
				monitor.checkCancelled();
				if (identity.kind() != DatabaseIdentity.Kind.LEGACY_DIFFERING) {
					throw new IOException(NOTHING_TO_REEMBED);
				}
			}
			LocalEmbeddingBsimStore store = LocalEmbeddingBsimStore.open(config);
			DatabaseIdentity toRecord = checkServer(config, provider, consent, monitor, scope);
			return store.rebuildVectors(provider, scope, toRecord, lock, monitor);
		}
	}

	/**
	 * Checks the server and returns the identity to record; refuses a failed check, a server
	 * whose vectors do not fit the database, and a custom model nobody agreed to.
	 */
	private static DatabaseIdentity checkServer(EmbeddingDatabaseConfig config,
			ModelServerEmbeddingProvider provider, IdentityConsent consent, TaskMonitor monitor,
			RebuildScope scope) throws IOException, CancelledException {
		monitor.setMessage("Checking the model of the embedding server");
		FingerprintManifest shipped = IdentityGuard.shippedOrNull();
		// No custom vectors: whatever the database records is replaced, so only "the published
		// model" or "another model" matters.
		FingerprintResult server =
			IdentityGuard.cancellableCheck(provider, shipped, null, monitor);
		String description = IdentityGuard.describe(provider);
		IdentityDecision decision = scope == RebuildScope.ALL_ROWS
				? IdentityPolicy.forRebuild(server, shipped, provider.inputRule(), description,
					LocalDate.now())
				: IdentityPolicy.forReembed(server, shipped, provider.inputRule(), description,
					LocalDate.now());
		if (!decision.addAllowed()) {
			throw new IdentityRefusedException(decision);
		}
		// A published match has the manifest's dimension. The store has already verified
		// the configured database dimension, and askConsent checks custom probe dimensions.
		if (server.verdict() == FingerprintResult.Verdict.PUBLISHED &&
			shipped.dimension() != config.dimension()) {
			throw new IdentityRefusedException(IdentityGuard.refused("The published model " +
				shipped.modelId() + " sends vectors of " + shipped.dimension() +
				" dimensions while this database has " + config.dimension() + ". " +
				NOTHING_REEMBEDDED));
		}
		IdentityGuard.askConsent(decision, config, provider, shipped, consent,
			NOTHING_REEMBEDDED);
		return decision.toRecord();
	}

	/** The database folder of {@code config}, which must be an existing database. */
	private static Path requireDatabase(EmbeddingDatabaseConfig config) throws IOException {
		Path dir = Objects.requireNonNull(config, "config").directory();
		if (!LocalEmbeddingBsimStore.isStore(dir)) {
			throw new IOException("Embedding database is not configured: " + dir);
		}
		return dir;
	}
}
