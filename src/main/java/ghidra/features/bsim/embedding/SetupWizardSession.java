package ghidra.features.bsim.embedding;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;

import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfig;
import ghidra.features.bsim.embedding.config.EmbeddingDatabaseConfigService;
import ghidra.features.bsim.embedding.engine.BuiltinEngineResolver.VerifiedEngine;
import ghidra.features.bsim.embedding.identity.DatabaseIdentity;
import ghidra.features.bsim.embedding.identity.DatabaseIdentityFile;
import ghidra.features.bsim.embedding.identity.FingerprintChecker;
import ghidra.features.bsim.embedding.identity.FingerprintResult.Verdict;
import ghidra.features.bsim.embedding.identity.IdentityConsent;
import ghidra.features.bsim.embedding.identity.IdentityDecision;
import ghidra.features.bsim.embedding.identity.IdentityGuard;
import ghidra.features.bsim.embedding.identity.IdentityGuard.PreparedConfiguration;
import ghidra.features.bsim.embedding.model.ModelServerEmbeddingProvider;
import ghidra.features.bsim.embedding.store.LocalEmbeddingBsimStore;
import ghidra.features.bsim.embedding.ui.ServerConnectionPanel.Snapshot;

/** Owns wizard navigation on the EDT. Preparation and writes run on a worker. */
final class SetupWizardSession {
	enum Route { BUILTIN, SELF_HOSTED, PROVIDED, ORGANIZATION }

	enum Step { WHERE, CONNECT, CHECK, DATABASE, DONE }

	private Step step = Step.WHERE;
	private Route route;
	private long attempt;
	private boolean cancelled;
	private Preparation checked;
	private PendingDatabase pending;

	Step step() {
		return step;
	}

	void advanceToConnect(Route selected) {
		if (cancelled || step == Step.DONE) {
			return;
		}
		route = Objects.requireNonNull(selected);
		invalidate(Step.CONNECT);
	}

	long beginCheck() {
		if (cancelled || (step != Step.CONNECT && step != Step.CHECK)) {
			throw new IllegalStateException("A server check requires an open connection or check step.");
		}
		invalidate(Step.CHECK);
		return attempt;
	}

	boolean isCurrentCheck(long completedAttempt) {
		return !cancelled && step == Step.CHECK && completedAttempt == attempt;
	}

	boolean acceptRemote(long completedAttempt, DatabaseConnectionChecks.RemoteResult result,
			Snapshot snapshot) {
		if (!isCurrentCheck(completedAttempt) || route == Route.BUILTIN || result.manifest() == null ||
			result.fingerprint().verdict() == Verdict.CHECK_FAILED || !snapshot.isCurrent() ||
			result.dimensionProblem() != null) {
			return false;
		}
		checked = new Preparation(result, snapshot, null);
		step = Step.DATABASE;
		return true;
	}

	boolean acceptBuiltin(long completedAttempt, StartBuiltinEngineTask.Result result) {
		if (!isCurrentCheck(completedAttempt) || route != Route.BUILTIN || result == null) {
			return false;
		}
		VerifiedEngine verified = result.verified();
		if (verified == null || verified.manifest() == null ||
			verified.fingerprint().verdict() != Verdict.PUBLISHED) {
			return false;
		}
		checked = new Preparation(null, null, verified);
		step = Step.DATABASE;
		return true;
	}

	void back() {
		if (cancelled) {
			return;
		}
		switch (step) {
			case CONNECT -> invalidate(Step.WHERE);
			case CHECK -> invalidate(Step.CONNECT);
			case DATABASE -> invalidate(Step.CHECK);
			case WHERE, DONE -> { }
		}
	}

	void cancel() {
		if (step != Step.DONE) {
			cancelled = true;
			invalidate(step);
		}
	}

	boolean canPrepare() {
		return checked != null;
	}

	Preparation preparation() {
		return checked;
	}

	boolean acceptDatabase(Preparation preparation, PendingDatabase database) {
		if (checked == null || preparation != checked || database == null ||
			database.checked != checked) {
			return false;
		}
		pending = database;
		return true;
	}

	PendingDatabase beginFinish() {
		PendingDatabase accepted = pending;
		if (accepted != null) {
			invalidate(Step.DONE);
		}
		return accepted;
	}

	void finishFailed(PendingDatabase accepted, Throwable failure) {
		if (failure instanceof IOException && !(failure instanceof CheckRequiredException)) {
			checked = accepted.checked;
			step = Step.DATABASE;
			return;
		}
		invalidate(Step.CHECK);
	}

	private void invalidate(Step next) {
		attempt++;
		step = next;
		checked = null;
		pending = null;
	}

	/** Carries the checked inputs from the EDT to a read-only worker. */
	static final class Preparation {
		private final DatabaseConnectionChecks.RemoteResult remote;
		private final Snapshot snapshot;
		private final VerifiedEngine builtin;

		private Preparation(DatabaseConnectionChecks.RemoteResult remote, Snapshot snapshot,
				VerifiedEngine builtin) {
			this.remote = remote;
			this.snapshot = snapshot;
			this.builtin = builtin;
		}

		PendingDatabase prepare(Path directory, IdentityConsent consent) throws IOException {
			if (Files.exists(directory) && !Files.isDirectory(directory)) {
				throw new IOException("Choose a database folder. The selected path is a file.");
			}
			boolean existing = LocalEmbeddingBsimStore.isStore(directory);
			int dimension = builtin != null ? builtin.manifest().dimension() :
				remote.metadata().dimension();
			if (existing) {
				int stored = LocalEmbeddingBsimStore.readMetadata(directory).dimension();
				if (stored != dimension) {
					throw new IOException("The server's dimension " + dimension +
						" does not match the database's dimension " + stored +
						". Use Configure Database or Database Status to review this database.");
				}
			}
			PreparedConfiguration prepared = builtin != null
				? EmbeddingDatabaseConfigService.prepareBuiltin(directory, builtin)
				: prepareRemote(directory, existing, consent);
			return new PendingDatabase(this, prepared);
		}

		private PreparedConfiguration prepareRemote(Path directory, boolean existing,
				IdentityConsent consent) throws IOException {
			var metadata = remote.metadata();
			var config = new EmbeddingDatabaseConfig(directory, metadata.serverAddress(),
				metadata.modelId(), metadata.dimension());
			DatabaseIdentity identity = existing ? DatabaseIdentityFile.read(directory) :
				DatabaseIdentity.NEW_EMPTY;
			var fingerprint = identity.kind() == DatabaseIdentity.Kind.CUSTOM
				? FingerprintChecker.checkCached(remote.provider(), remote.manifest(),
					identity.customVectors())
				: remote.fingerprint();
			String dimensionProblem =
				DatabaseConnectionChecks.probeDimensionProblem(metadata.dimension(), fingerprint);
			if (dimensionProblem != null) {
				throw new IOException(dimensionProblem);
			}
			var prepared = IdentityGuard.prepareConfigure(config, remote.provider(), remote.manifest(),
				fingerprint, consent);
			if (!identity.equals(prepared.checkedIdentity())) {
				throw new IOException("The database's identity changed during preparation. " +
					"Test the server again.");
			}
			return prepared;
		}

		private void save(PreparedConfiguration prepared) throws IOException {
			if (builtin != null) {
				if (!builtin.endpoint().isLive()) {
					throw new CheckRequiredException("The checked built-in engine has stopped or changed. " +
						"Check the built-in engine again.");
				}
				prepared.save();
				return;
			}
			var server = ModelServerEmbeddingProvider.normalizeModelsUri(
				remote.metadata().serverAddress());
			if (!snapshot.applyTo(server, prepared::save)) {
				throw new CheckRequiredException(
					"The server's API key settings changed. Check the server again.");
			}
		}
	}

	private static final class CheckRequiredException extends IOException {
		CheckRequiredException(String message) {
			super(message);
		}
	}

	/** The configuration to save after Finish is accepted on the EDT. */
	static final class PendingDatabase {
		private final Preparation checked;
		private final PreparedConfiguration prepared;

		private PendingDatabase(Preparation checked, PreparedConfiguration prepared) {
			this.checked = checked;
			this.prepared = prepared;
		}

		EmbeddingDatabaseConfig config() {
			return prepared.config();
		}

		IdentityDecision decision() {
			return prepared.decision();
		}

		boolean needsConsentBeforeIngest() {
			return decision().needsCustomConsent() && !prepared.recordCustom();
		}

		boolean allowsIngest() {
			return decision().addAllowed() && !needsConsentBeforeIngest();
		}

		String displayModel() {
			String model = config().modelId();
			return checked.remote == null ? model : checked.remote.provider().redact(model);
		}

		void save() throws IOException {
			checked.save(prepared);
		}
	}
}
