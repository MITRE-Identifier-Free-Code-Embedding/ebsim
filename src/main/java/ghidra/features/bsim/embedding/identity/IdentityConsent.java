package ghidra.features.bsim.embedding.identity;

/**
 * Asks whether a server that is not the published model may be recorded as a database's custom
 * model (see {@link IdentityDecision#needsCustomConsent()}). The GUI shows the question; headless
 * runs answer from {@code --allow-custom-model}.
 */
@FunctionalInterface
public interface IdentityConsent {

	/**
	 * @param question the question to show, naming the server and the published model
	 * @return true to record the server's model as the database's custom model and go ahead
	 */
	boolean allowCustomModel(String question);

	/** Never consents: the default wherever nobody can be asked. */
	IdentityConsent DENY = question -> false;

	/** Always consents. */
	IdentityConsent ALLOW = question -> true;
}
