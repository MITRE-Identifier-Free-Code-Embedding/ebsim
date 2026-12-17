package ghidra.features.bsim.embedding.identity;

import java.util.OptionalInt;

/**
 * What one fingerprint check found about a server's model (see {@link FingerprintChecker}).
 *
 * @param verdict which model the server runs, or that the check could not tell
 * @param minCosine the lowest probe cosine against the vectors the verdict names (the manifest's,
 *            or the database's custom ones for {@link Verdict#DATABASE_CUSTOM}); NaN when a
 *            vector has another dimension or a non-finite value, and for
 *            {@link Verdict#CHECK_FAILED}
 * @param detail one sentence for people, naming the model or the reason; never holds an API key
 * @param serverContext the context the server reports giving each request, when it says
 * @param serverVectors the server's probe vectors as it sent them, in probe order (for recording
 *            a custom identity); null for {@link Verdict#CHECK_FAILED}
 */
public record FingerprintResult(Verdict verdict, double minCosine, String detail,
		OptionalInt serverContext, float[][] serverVectors) {

	/** Which model a server runs, as far as its fingerprint tells. */
	public enum Verdict {
		/** Every probe matches the shipped manifest: the published model. */
		PUBLISHED,
		/** Not the published model, but every probe matches the database's custom vectors. */
		DATABASE_CUSTOM,
		/** The server answered, and its vectors match neither. */
		DIFFERENT,
		/** The server could not be probed; never read as a mismatch. */
		CHECK_FAILED
	}

	public FingerprintResult {
		serverContext = serverContext == null ? OptionalInt.empty() : serverContext;
		serverVectors = copy(serverVectors);
	}

	/**
	 * The server's probe vectors.
	 *
	 * @return a copy, or null for {@link Verdict#CHECK_FAILED}
	 */
	@Override
	public float[][] serverVectors() {
		return copy(serverVectors);
	}

	/**
	 * Whether the server reports a context too small for {@code rule}'s cap: inputs of the cap
	 * need {@code rule.maxTokens() + 1} tokens of context (the end-of-text token), and such a
	 * server may cut longer inputs silently.
	 *
	 * @param rule the input rule the database records
	 * @return true when the server reports its context and it is below that
	 */
	public boolean contextBelow(InputRule rule) {
		return serverContext.isPresent() && serverContext.getAsInt() < rule.maxTokens() + 1L;
	}

	@Override
	public String toString() {
		return "FingerprintResult[verdict=" + verdict + ", minCosine=" + minCosine + ", detail=" +
			detail + ", serverContext=" + serverContext + "]";
	}

	private static float[][] copy(float[][] vectors) {
		if (vectors == null) {
			return null;
		}
		float[][] copy = new float[vectors.length][];
		for (int i = 0; i < vectors.length; i++) {
			copy[i] = vectors[i] == null ? null : vectors[i].clone();
		}
		return copy;
	}
}
