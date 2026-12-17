package ghidra.features.bsim.embedding.ui;

import ghidra.features.bsim.embedding.identity.FingerprintResult;
import ghidra.features.bsim.embedding.model.EmbeddingServerMetadata;
import ghidra.features.bsim.embedding.model.ServerCheckException;
import javax.swing.JTextArea;

/** Status-line text for connection checks in Configure Database and the setup wizard. */
public final class ServerCheckStatus {

	public enum Retry {
		CONFIGURE_DATABASE("Test server or press OK again.", "Test server or OK"),
		WIZARD("Select Test server to check again.", "select Test server.");

		private final String authAction;
		private final String modelAction;

		Retry(String authAction, String modelAction) {
			this.authAction = authAction;
			this.modelAction = modelAction;
		}

		public String authChanged() {
			return "API key settings changed during the check. " + authAction;
		}

		public String chooseModel(int count) {
			String choice = count == 1 ? "1 model: choose it" : count + " models: choose one";
			return "The server lists " + choice + " under Model, then " + modelAction;
		}
	}

	public static final String AUTH_CHANGED = Retry.CONFIGURE_DATABASE.authChanged();

	public static final String CHECKING = "Checking the server...";
	/** A typed key that an environment variable set for the server overrides. */
	public static final String TYPED_KEY_NOT_USED =
		"The typed API key is not used: its environment variable is set";

	private ServerCheckStatus() {
	}

	public static void showSuccess(JTextArea status, EmbeddingServerMetadata metadata,
			FingerprintResult fingerprint, Runnable onSuccess) {
		status.setText(success(metadata, fingerprint));
		onSuccess.run();
	}

	public static String success(EmbeddingServerMetadata metadata, FingerprintResult fingerprint) {
		return "Server OK: model " + metadata.modelId() + ", dimension " + metadata.dimension() +
			"\n" + identityLine(fingerprint);
	}

	public static String identityLine(FingerprintResult fingerprint) {
		String identity = switch (fingerprint.verdict()) {
			case PUBLISHED -> IdentityText.PUBLISHED_MODEL;
			case DIFFERENT, DATABASE_CUSTOM -> "a different model, not " + IdentityText.PUBLISHED_MODEL;
			case CHECK_FAILED -> "not checked (" + fingerprint.detail() + ")";
		};
		return "Identity: " + identity;
	}

	public static String failure(ServerCheckException e) {
		return "Server check failed (see details)";
	}

	/** The server lists several models (or not the requested one): the picker is now filled. */
	public static String chooseModel(int count) {
		return Retry.CONFIGURE_DATABASE.chooseModel(count);
	}

	public static String unexpectedFailure(Throwable t) {
		String message = t == null ? null : t.getMessage();
		if (message == null) {
			message = t == null ? "unknown error" : t.getClass().getSimpleName();
		}
		return "Server check failed: " + message;
	}

	/** Heading for the verify commands, saying how to fill in a model id placeholder. */
	public static String commandsLabel(ServerCheckException e) {
		String label = "Run these in a terminal to check the server by hand";
		boolean placeholder = e.verifyCommands().stream()
				.anyMatch(c -> c.contains(ServerCheckException.MODEL_ID_PLACEHOLDER));
		if (placeholder) {
			label += " (replace " + ServerCheckException.MODEL_ID_PLACEHOLDER +
				" with an id the first command lists)";
		}
		return label + ":";
	}
}
