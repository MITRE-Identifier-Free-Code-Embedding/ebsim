package ghidra.features.bsim.embedding.identity;

import java.time.LocalDate;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.features.bsim.embedding.identity.IdentityDecision.Severity;

/**
 * The rules for a database and a server that may hold different embedding identities: searching
 * always runs, adding functions only when the server runs the model the database was built with,
 * under the same input rule. Pure: no I/O, no clock, no state.
 */
public final class IdentityPolicy {

	private static final String SCORES_MEANINGLESS =
		" Searching still works, but scores may be meaningless; adding functions is refused.";

	private static final String NOTHING_REEMBEDDED = "Nothing was re-embedded.";

	private static final String NOT_YET_VERIFIED =
		"Model not yet verified: this database was made by EBSim 1.3 or earlier";

	/** One capitalized word, then a space, punctuation or the end: "Connection", not "HTTP". */
	private static final Pattern CAPITALIZED_WORD = Pattern.compile("[A-Z][a-z]*(?=[\\s,:;.]|$)");

	private IdentityPolicy() {
	}

	/**
	 * Decides what {@code database} and {@code server} allow.
	 *
	 * <p>
	 * What the database alone decides comes first, whatever the server: an unreadable identity
	 * record, a 1.3.x database whose stored bodies differ from what EBSim now sends or have not
	 * been scanned, a published record of another model than {@code shipped}'s, and a recorded
	 * input rule other than {@code current}. Then a build without a usable manifest refuses the
	 * add, then a failed check (never read as a mismatch), and then the verdict decides. A clean
	 * 1.3.x database without rows decides as a new empty one. Every allowed add whose server
	 * reports a context too small for {@code current} gets at least a {@link Severity#NOTE} saying
	 * so, in its consent question too.
	 *
	 * @param database what the database records
	 * @param server the server's fingerprint check against {@code shipped} and the database's
	 *            custom vectors
	 * @param shipped the fingerprint this EBSim build carries: its model id names the published
	 *            model, its threshold is recorded with a new or refreshed identity; null when the
	 *            build has none or it is unusable ({@link FingerprintManifest#shipped()} threw)
	 * @param current the input rule this EBSim sends
	 * @param serverDescription the server for people, {@code the server at <address> (model
	 *            <listed name>)}
	 * @param today the verification date to record
	 * @return the decision
	 */
	public static IdentityDecision decide(DatabaseIdentity database, FingerprintResult server,
			FingerprintManifest shipped, InputRule current, String serverDescription,
			LocalDate today) {
		Objects.requireNonNull(database, "database");
		Objects.requireNonNull(server, "server");
		Objects.requireNonNull(current, "current");
		Objects.requireNonNull(serverDescription, "serverDescription");
		Objects.requireNonNull(today, "today");
		IdentityDecision decision = byDatabase(database, shipped, current);
		if (decision == null) {
			decision = shipped == null ? withoutManifest(serverDescription)
					: byServer(database, server, shipped, current, serverDescription, today);
		}
		return withContextWarning(decision, server, current);
	}

	/** What {@code database} alone decides, whatever the server; null when the server decides. */
	private static IdentityDecision byDatabase(DatabaseIdentity database,
			FingerprintManifest shipped, InputRule current) {
		return switch (database.kind()) {
			case INVALID -> refused(Severity.WARNING, "This database's identity record is " +
				"unreadable (" + database.problem() + "). Run Rebuild vectors to record it again.");
			case LEGACY_DIFFERING -> refused(Severity.WARNING,
				"Stored functions embedded from text that starts or ends with space characters " +
					"EBSim now removes: " + database.scan().differing() + " of " +
					database.scan().rows() + ". Searching still works; adding functions is " +
					"refused until they are re-embedded.");
			case LEGACY_UNSCANNED -> refused(Severity.NOTE, NOT_YET_VERIFIED +
				" and its stored functions have not been checked yet. Searching still works.");
			case PUBLISHED -> {
				// Without a manifest the shipped model id is unknown, so only the rule can tell.
				if (shipped != null && !shipped.modelId().equals(database.modelId())) {
					yield refused(Severity.WARNING, "This database holds vectors from " +
						database.modelId() + ", but this EBSim recognizes only " +
						shipped.modelId() + "." + SCORES_MEANINGLESS + " Run Rebuild vectors to " +
						"re-embed it with the current model, or use the EBSim version that made " +
						"it.");
				}
				yield ruleMismatch(database.inputRule(), current);
			}
			case CUSTOM -> ruleMismatch(database.inputRule(), current);
			case LEGACY_CLEAN, NEW_EMPTY -> null;
		};
	}

	/** What the server's verdict decides, once the database alone decided nothing. */
	private static IdentityDecision byServer(DatabaseIdentity database, FingerprintResult server,
			FingerprintManifest shipped, InputRule current, String serverDescription,
			LocalDate today) {
		return switch (database.kind()) {
			case PUBLISHED -> published(database, server, shipped, current, serverDescription,
				today);
			case CUSTOM -> custom(database, server, shipped, current, serverDescription, today);
			case LEGACY_CLEAN -> database.scan().rows() == 0
					? newEmpty(server, shipped, current, serverDescription, today)
					: cleanLegacy(server, shipped, current, serverDescription, today);
			case NEW_EMPTY -> newEmpty(server, shipped, current, serverDescription, today);
			case INVALID, LEGACY_DIFFERING, LEGACY_UNSCANNED -> throw new IllegalStateException(
				database.kind() + " is decided by the database alone");
		};
	}

	/** A build without a usable fingerprint manifest can verify no server. */
	private static IdentityDecision withoutManifest(String serverDescription) {
		return refused(Severity.NOTE, "This EBSim build has no usable fingerprint manifest, so " +
			"the model of " + serverDescription + " cannot be verified. Searching still works; " +
			"adding functions is refused until the extension is reinstalled from an official " +
			"build.");
	}

	private static IdentityDecision published(DatabaseIdentity database, FingerprintResult server,
			FingerprintManifest shipped, InputRule current, String serverDescription,
			LocalDate today) {
		String publishedId = database.modelId();
		return switch (server.verdict()) {
			case CHECK_FAILED -> checkFailed(server, serverDescription);
			case PUBLISHED -> allowed(Severity.OK,
				capitalized(serverDescription) + " runs " + publishedId +
					", the model of this database.",
				DatabaseIdentity.published(publishedId, current, shipped.threshold(), today));
			case DATABASE_CUSTOM, DIFFERENT -> refused(Severity.WARNING,
				"This database holds vectors from " + publishedId + ", but " + serverDescription +
					" runs a different model." + SCORES_MEANINGLESS);
		};
	}

	private static IdentityDecision custom(DatabaseIdentity database, FingerprintResult server,
			FingerprintManifest shipped, InputRule current, String serverDescription,
			LocalDate today) {
		return switch (server.verdict()) {
			case CHECK_FAILED -> checkFailed(server, serverDescription);
			case DATABASE_CUSTOM -> allowed(Severity.NOTE,
				"Custom model: results are not from the published " + shipped.modelId() + ".",
				DatabaseIdentity.custom(database.customVectors(), current, shipped.threshold(),
					today));
			case PUBLISHED, DIFFERENT -> refused(Severity.WARNING,
				"This database holds vectors from a custom model, but " + serverDescription +
					" does not match it." + SCORES_MEANINGLESS);
		};
	}

	private static IdentityDecision cleanLegacy(FingerprintResult server,
			FingerprintManifest shipped, InputRule current, String serverDescription,
			LocalDate today) {
		String publishedId = shipped.modelId();
		return switch (server.verdict()) {
			case CHECK_FAILED -> checkFailed(server, serverDescription);
			case PUBLISHED -> allowed(Severity.NOTE,
				NOT_YET_VERIFIED + " and has no recorded model. " +
					capitalized(serverDescription) + " runs " +
					publishedId + ".",
				DatabaseIdentity.published(publishedId, current, shipped.threshold(), today));
			case DATABASE_CUSTOM, DIFFERENT -> consent(server, shipped, current,
				serverDescription, today,
				NOT_YET_VERIFIED + " and has no recorded model, and " + serverDescription +
					" is not " + publishedId + ". Searching still works, but scores may be " +
					"meaningless if another model built it.",
				legacyQuestion(serverDescription, publishedId));
		};
	}

	/**
	 * The question for a 1.3.x database without a recorded model whose server is not the
	 * published model: asked before its first add, and before its differing rows are re-embedded.
	 */
	private static String legacyQuestion(String serverDescription, String publishedId) {
		return "This database has no recorded model, and " + serverDescription + " is not " +
			publishedId + ". Record this server's model as the database's custom model? Choose " +
			"this only if the same model built the database.";
	}

	private static IdentityDecision newEmpty(FingerprintResult server,
			FingerprintManifest shipped, InputRule current, String serverDescription,
			LocalDate today) {
		String publishedId = shipped.modelId();
		String question = "This server is not " + publishedId + ". Create a custom-model database?";
		return switch (server.verdict()) {
			case CHECK_FAILED -> checkFailed(server, serverDescription);
			case PUBLISHED -> allowed(Severity.OK,
				capitalized(serverDescription) + " runs " + publishedId +
					", the model of this database.",
				DatabaseIdentity.published(publishedId, current, shipped.threshold(), today));
			case DATABASE_CUSTOM, DIFFERENT -> consent(server, shipped, current,
				serverDescription, today, question, question);
		};
	}

	/**
	 * Decides whether Rebuild vectors may re-embed every stored function of a database with a
	 * server, whatever the database records (an unreadable record or another model's included:
	 * Rebuild vectors is their remedy). The published model is recorded as published; any other
	 * model only after a yes to "This server is not {@code <published id>}. Re-embed every stored
	 * function with it and record it as this database's custom model?", and then as the custom
	 * model. A failed check or a build without a usable manifest refuses. A server whose reported
	 * context is below {@code current}'s cap gets the warning, in the question too.
	 *
	 * @param server the server's fingerprint check against {@code shipped}
	 * @param shipped the fingerprint this EBSim build carries, or null when it has none
	 * @param current the input rule this EBSim sends
	 * @param serverDescription the server for people
	 * @param today the verification date to record
	 * @return the decision; {@link IdentityDecision#addAllowed()} says whether the rebuild may run
	 */
	public static IdentityDecision forRebuild(FingerprintResult server,
			FingerprintManifest shipped, InputRule current, String serverDescription,
			LocalDate today) {
		return forRewrite(server, shipped, current, serverDescription, today,
			shipped == null ? null
					: "This server is not " + shipped.modelId() + ". Re-embed every stored " +
						"function with it and record it as this database's custom model?");
	}

	/**
	 * As {@link #forRebuild}, for re-embedding only the stored functions of a 1.3.x database whose
	 * body differs from what EBSim now sends: a server that is not the published model is asked
	 * the question of that database's first add (it has no recorded model).
	 */
	public static IdentityDecision forReembed(FingerprintResult server,
			FingerprintManifest shipped, InputRule current, String serverDescription,
			LocalDate today) {
		return forRewrite(server, shipped, current, serverDescription, today,
			shipped == null ? null : legacyQuestion(serverDescription, shipped.modelId()));
	}

	private static IdentityDecision forRewrite(FingerprintResult server,
			FingerprintManifest shipped, InputRule current, String serverDescription,
			LocalDate today, String question) {
		Objects.requireNonNull(server, "server");
		Objects.requireNonNull(current, "current");
		Objects.requireNonNull(serverDescription, "serverDescription");
		Objects.requireNonNull(today, "today");
		if (shipped == null) {
			return refused(Severity.NOTE, "This EBSim build has no usable fingerprint manifest, " +
				"so the model of " + serverDescription + " cannot be verified. " +
				NOTHING_REEMBEDDED + " Reinstall the extension from an official build.");
		}
		String publishedId = shipped.modelId();
		IdentityDecision decision = switch (server.verdict()) {
			case CHECK_FAILED -> refused(Severity.WARNING, "Could not verify the model of " +
				serverDescription + ": " + reason(server.detail()) + ". " + NOTHING_REEMBEDDED +
				" Try again once the check succeeds.");
			case PUBLISHED -> allowed(Severity.OK,
				capitalized(serverDescription) + " runs " + publishedId + ".",
				DatabaseIdentity.published(publishedId, current, shipped.threshold(), today));
			case DATABASE_CUSTOM, DIFFERENT -> consent(server, shipped, current,
				serverDescription, today,
				capitalized(serverDescription) + " is not " + publishedId + ".", question,
				NOTHING_REEMBEDDED);
		};
		return withContextWarning(decision, server, current);
	}

	/**
	 * An add that may run after a yes to {@code question}, recording the server's probe vectors
	 * as the custom identity; refused when those vectors cannot make one.
	 */
	private static IdentityDecision consent(FingerprintResult server, FingerprintManifest shipped,
			InputRule current, String serverDescription, LocalDate today, String message,
			String question) {
		return consent(server, shipped, current, serverDescription, today, message, question,
			"Adding functions is refused.");
	}

	/** As above, ending a refusal with {@code refusedTail}. */
	private static IdentityDecision consent(FingerprintResult server, FingerprintManifest shipped,
			InputRule current, String serverDescription, LocalDate today, String message,
			String question, String refusedTail) {
		float[][] vectors = server.serverVectors();
		String unusable = unrecordable(vectors);
		if (unusable != null) {
			return refused(Severity.WARNING,
				capitalized(serverDescription) + " is not " + shipped.modelId() + ", and its " +
					"probe vectors cannot be recorded as a custom model (" + unusable + "). " +
					refusedTail);
		}
		return new IdentityDecision(true, true, Severity.NOTE, message, question,
			DatabaseIdentity.custom(vectors, current, shipped.threshold(), today));
	}

	/**
	 * Why {@code vectors} cannot be recorded as a custom identity, or null when they can: one
	 * finite, nonzero vector of one length per published probe. An all-zero vector has no
	 * direction, so no later check could ever match it.
	 */
	private static String unrecordable(float[][] vectors) {
		if (vectors == null) {
			return "the server sent no probe vectors";
		}
		if (vectors.length != FingerprintManifest.PUBLISHED_PROBE_COUNT) {
			return "the server sent " + vectors.length + " probe vectors, not " +
				FingerprintManifest.PUBLISHED_PROBE_COUNT;
		}
		for (int i = 0; i < vectors.length; i++) {
			float[] vector = vectors[i];
			if (vector == null || vector.length == 0) {
				return "probe vector " + i + " is empty";
			}
			if (vector.length != vectors[0].length) {
				return "probe vector " + i + " has " + vector.length + " dimensions, probe " +
					"vector 0 has " + vectors[0].length;
			}
			boolean zero = true;
			for (float value : vector) {
				if (!Float.isFinite(value)) {
					return "probe vector " + i + " holds " + value;
				}
				zero &= value == 0.0f;
			}
			if (zero) {
				return "probe vector " + i + " is all zero";
			}
		}
		return null;
	}

	/** The refusal for a recorded rule other than {@code current}; null when they are equal. */
	private static IdentityDecision ruleMismatch(InputRule recorded, InputRule current) {
		if (recorded.equals(current)) {
			return null;
		}
		return refused(Severity.WARNING, "This database was built with input rule '" +
			recorded.label() + "' and this EBSim sends '" + current.label() + "'. Adding " +
			"functions is refused; Rebuild vectors re-embeds it under the current rule.");
	}

	private static IdentityDecision checkFailed(FingerprintResult server,
			String serverDescription) {
		return refused(Severity.WARNING, "Could not verify the model of " + serverDescription +
			": " + reason(server.detail()) + ". Adding functions is refused until the check " +
			"succeeds. Searching for new functions needs the embedding server. " +
			"Reverse Search over stored functions still works.");
	}

	/**
	 * The reason in a failed check's detail, to follow a colon: without the checker's own
	 * {@link FingerprintChecker#COULD_NOT_CHECK} start or a final period, and with a capitalized
	 * first word lowercased (an acronym or a class name such as {@code HTTP} or
	 * {@code SocketTimeoutException} stays as it is).
	 */
	private static String reason(String detail) {
		String text = detail == null ? "" : detail.strip();
		if (text.startsWith(FingerprintChecker.COULD_NOT_CHECK)) {
			text = text.substring(FingerprintChecker.COULD_NOT_CHECK.length()).strip();
		}
		if (text.endsWith(".")) {
			text = text.substring(0, text.length() - 1).strip();
		}
		if (text.isEmpty()) {
			return "no reason was given";
		}
		Matcher word = CAPITALIZED_WORD.matcher(text);
		if (word.lookingAt()) {
			text = word.group().toLowerCase(Locale.ROOT) + text.substring(word.end());
		}
		return text;
	}

	/**
	 * {@code decision} with the warning that the server's reported context is below
	 * {@code current}'s cap, when the add may run; such a server may cut long inputs silently. A
	 * consent question gets the warning too, so it is seen before anyone consents.
	 */
	private static IdentityDecision withContextWarning(IdentityDecision decision,
			FingerprintResult server, InputRule current) {
		if (!decision.addAllowed() || !server.contextBelow(current)) {
			return decision;
		}
		String warning = " The server reports a context of " + server.serverContext().getAsInt() +
			" tokens, below this database's cap of " + current.maxTokens() + "; long functions " +
			"may be cut silently by the server. Start it with a context of at least " +
			(current.maxTokens() + 1L) + ".";
		Severity severity =
			decision.severity() == Severity.OK ? Severity.NOTE : decision.severity();
		String question =
			decision.consentQuestion() == null ? null : decision.consentQuestion() + warning;
		return new IdentityDecision(true, decision.needsCustomConsent(), severity,
			decision.message() + warning, question, decision.toRecord());
	}

	private static IdentityDecision allowed(Severity severity, String message,
			DatabaseIdentity toRecord) {
		return new IdentityDecision(true, false, severity, message, null, toRecord);
	}

	private static IdentityDecision refused(Severity severity, String message) {
		return new IdentityDecision(false, false, severity, message, null, null);
	}

	private static String capitalized(String text) {
		return text.isEmpty() ? text
				: text.substring(0, 1).toUpperCase(Locale.ROOT) + text.substring(1);
	}
}
