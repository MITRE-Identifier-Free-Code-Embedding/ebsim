package ghidra.features.bsim.embedding.model;

import java.io.IOException;
import java.util.List;

/**
 * An embedding server check failed. Carries which check, a plain-language explanation, and
 * commands the user can run by hand to verify the server.
 */
public final class ServerCheckException extends IOException {

	/** The server check that failed. */
	public enum Stage {
		MODELS, EMBEDDINGS
	}

	/**
	 * Stands in for the model id in an embeddings verify command when the model list check
	 * failed, so no id is known.
	 */
	public static final String MODEL_ID_PLACEHOLDER = "<model-id>";

	private final Stage stage;
	private final String explanation;
	private final List<String> verifyCommands;
	private final List<String> offeredModels;

	public ServerCheckException(Stage stage, String explanation, List<String> verifyCommands,
			Throwable cause) {
		this(stage, explanation, verifyCommands, List.of(), cause);
	}

	public ServerCheckException(Stage stage, String explanation, List<String> verifyCommands,
			List<String> offeredModels, Throwable cause) {
		super(explanation + "\n\n" + String.join("\n", verifyCommands), cause);
		this.stage = stage;
		this.explanation = explanation;
		this.verifyCommands = List.copyOf(verifyCommands);
		this.offeredModels = List.copyOf(offeredModels);
	}

	public Stage stage() {
		return stage;
	}

	public String explanation() {
		return explanation;
	}

	public List<String> verifyCommands() {
		return verifyCommands;
	}

	/** Model ids the server offered, when the failure is a model-selection one; else empty. */
	public List<String> offeredModels() {
		return offeredModels;
	}
}
