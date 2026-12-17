package ghidra.features.bsim.embedding.identity;

import java.util.Objects;

import ghidra.features.bsim.embedding.identity.DatabaseIdentity.Kind;

/**
 * What a database and a server's fingerprint allow (see {@link IdentityPolicy#decide}): searching
 * always runs; this says whether adding functions may, what to tell people, and what to record.
 *
 * @param addAllowed whether functions may be added; when {@code needsCustomConsent}, only after
 *            the question is answered yes
 * @param needsCustomConsent whether the add needs a yes to {@code consentQuestion} first
 * @param severity how the message is shown
 * @param message one or more sentences for people, naming the server and the models involved
 * @param consentQuestion the question to ask before the add; non-null exactly when
 *            {@code needsCustomConsent}
 * @param toRecord the identity to write when the add goes ahead ({@link Kind#PUBLISHED} or
 *            {@link Kind#CUSTOM}), else null; never set when the add is refused
 */
public record IdentityDecision(boolean addAllowed, boolean needsCustomConsent, Severity severity,
		String message, String consentQuestion, DatabaseIdentity toRecord) {

	/** How a decision's message is shown. */
	public enum Severity {
		/** Nothing to point out. */
		OK,
		/** Worth knowing; nothing is wrong. */
		NOTE,
		/** Scores may be meaningless, or adding is refused. */
		WARNING
	}

	public IdentityDecision {
		Objects.requireNonNull(severity, "severity");
		Objects.requireNonNull(message, "message");
		if (needsCustomConsent != (consentQuestion != null)) {
			throw new IllegalArgumentException(
				"A consent question belongs exactly to a decision that needs consent");
		}
		if (needsCustomConsent && !addAllowed) {
			throw new IllegalArgumentException("Consent is asked only for an add that may run");
		}
		if (toRecord != null) {
			if (!addAllowed) {
				throw new IllegalArgumentException("A refused add records nothing");
			}
			if (toRecord.kind() != Kind.PUBLISHED && toRecord.kind() != Kind.CUSTOM) {
				throw new IllegalArgumentException("Cannot record a " + toRecord.kind() + " identity");
			}
		}
	}
}
