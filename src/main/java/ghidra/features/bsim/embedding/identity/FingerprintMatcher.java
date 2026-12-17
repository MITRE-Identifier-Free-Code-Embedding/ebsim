package ghidra.features.bsim.embedding.identity;

/**
 * Compares a server's probe vectors with the reference ones, probe by probe. A server is the
 * model when every probe's cosine is finite and at least the threshold. A vector that is missing,
 * of another length, all zero or holds a NaN or infinite value has no cosine (NaN), and a NaN
 * cosine is never a match. Cosines are computed in double precision; vector length is ignored.
 */
public final class FingerprintMatcher {

	private FingerprintMatcher() {
	}

	/**
	 * The cosine of each candidate vector to the reference vector of the same probe.
	 *
	 * @param reference the reference vectors, one per probe; null reads as no probes
	 * @param candidate the server's vectors in probe order; may be null or shorter
	 * @return one cosine per reference vector; NaN where the candidate vector is missing, null,
	 *         of another length, all zero, or where either vector holds a non-finite value
	 */
	public static double[] cosines(float[][] reference, float[][] candidate) {
		if (reference == null) {
			return new double[0];
		}
		double[] cosines = new double[reference.length];
		for (int i = 0; i < reference.length; i++) {
			float[] other = candidate != null && i < candidate.length ? candidate[i] : null;
			cosines[i] = cosine(reference[i], other);
		}
		return cosines;
	}

	/**
	 * Whether the candidate is the reference model: one candidate vector per reference vector, and
	 * every cosine finite and at least {@code threshold}. No reference vectors, a null or
	 * differently sized candidate, or a NaN threshold is never a match.
	 *
	 * @param reference the reference vectors, one per probe
	 * @param candidate the server's vectors in probe order
	 * @param threshold the cosine every probe must reach (inclusive)
	 * @return true only when every probe matches
	 */
	public static boolean matches(float[][] reference, float[][] candidate, double threshold) {
		if (reference == null || reference.length == 0 || candidate == null ||
			candidate.length != reference.length) {
			return false;
		}
		for (double cosine : cosines(reference, candidate)) {
			if (!(Double.isFinite(cosine) && cosine >= threshold)) {
				return false;
			}
		}
		return true;
	}

	/**
	 * The smallest cosine, for reports.
	 *
	 * @param cosines the per-probe cosines
	 * @return the minimum; NaN if any cosine is NaN or there are none
	 */
	public static double minCosine(double[] cosines) {
		if (cosines == null || cosines.length == 0) {
			return Double.NaN;
		}
		double min = Double.POSITIVE_INFINITY;
		for (double cosine : cosines) {
			if (Double.isNaN(cosine)) {
				return Double.NaN;
			}
			min = Math.min(min, cosine);
		}
		return min;
	}

	private static double cosine(float[] a, float[] b) {
		if (a == null || b == null || a.length != b.length || a.length == 0) {
			return Double.NaN;
		}
		double dot = 0;
		double normA = 0;
		double normB = 0;
		for (int j = 0; j < a.length; j++) {
			double x = a[j];
			double y = b[j];
			if (!Double.isFinite(x) || !Double.isFinite(y)) {
				return Double.NaN;
			}
			dot += x * y;
			normA += x * x;
			normB += y * y;
		}
		if (normA == 0 || normB == 0) {
			return Double.NaN;
		}
		return dot / (Math.sqrt(normA) * Math.sqrt(normB));
	}
}
