package ghidra.features.bsim.embedding.identity;

import java.io.IOException;
import java.util.Objects;

/**
 * Adding functions (or configuring a database) was refused because the server's model does not fit
 * the database's identity, could not be checked, or was not accepted as a custom model. The
 * message is the decision's message, for people.
 */
public final class IdentityRefusedException extends IOException {
	private static final long serialVersionUID = 1L;

	private final transient IdentityDecision decision;
	private final String customModelMismatch;

	/**
	 * @param decision the refusal; its message becomes this exception's message
	 */
	public IdentityRefusedException(IdentityDecision decision) {
		this(decision, null);
	}

	/** @param customModelMismatch the mismatch sentence when only consent was missing */
	public IdentityRefusedException(IdentityDecision decision, String customModelMismatch) {
		super(Objects.requireNonNull(decision, "decision").message());
		this.decision = decision;
		this.customModelMismatch = customModelMismatch;
	}

	/** The decision that refused the add. */
	public IdentityDecision decision() {
		return decision;
	}

	/** The mismatch sentence if explicit consent would allow the operation, otherwise null. */
	public String customModelMismatch() {
		return customModelMismatch;
	}
}
