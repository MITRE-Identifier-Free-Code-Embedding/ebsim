package ghidra.features.bsim.embedding.model;

import java.util.List;

/** An embedding server failure with a message safe to show to a search user. */
public final class SearchQueryException extends IllegalStateException {
	private final String detail;
	private final List<String> verifyCommands;

	SearchQueryException(String detail, List<String> verifyCommands, Throwable cause) {
		super("Could not embed functions " + detail, cause);
		this.detail = detail;
		this.verifyCommands = verifyCommands;
	}

	public String functionSearchMessage() {
		return "Could not embed the search query " + detail +
			" Reverse Search over stored functions still works.";
	}

	public List<String> verifyCommands() {
		return verifyCommands;
	}
}
