package ghidra.features.bsim.embedding.identity;

import java.time.LocalDate;
import java.util.Arrays;
import java.util.Objects;

/**
 * What a database records about the model its vectors came from, or why it records nothing.
 *
 * <p>
 * Only {@link Kind#PUBLISHED} and {@link Kind#CUSTOM} are identities that can be written; the other
 * kinds describe a database without one. Fields a kind does not use are null ({@code threshold}
 * is NaN).
 *
 * @param kind what this record is
 * @param modelId the published model id, for {@link Kind#PUBLISHED} only
 * @param customVectors the server's probe vectors, for {@link Kind#CUSTOM} only: exactly
 *            {@link FingerprintManifest#PUBLISHED_PROBE_COUNT} of one length (copied in and out)
 * @param inputRule the input rule the vectors were computed under, for an identity
 * @param threshold the fingerprint threshold of the verification, in (0, 1], for an identity
 * @param verifiedOn the date of the last verification, for an identity
 * @param verifiedBy the EBSim version of the last verification, for an identity
 * @param scan the legacy body scan, for {@link Kind#LEGACY_CLEAN} and {@link Kind#LEGACY_DIFFERING}
 *            only
 * @param problem why the record cannot be read, for {@link Kind#INVALID} only
 */
public record DatabaseIdentity(Kind kind, String modelId, float[][] customVectors,
		InputRule inputRule, double threshold, LocalDate verifiedOn, String verifiedBy,
		BodyScanResult scan, String problem) {

	public enum Kind {
		/** Vectors from the published model, recognized by the shipped fingerprint. */
		PUBLISHED,
		/** Vectors from another model, recognized by the probe vectors recorded with it. */
		CUSTOM,
		/** Made by EBSim 1.3 or earlier, stored bodies not checked yet. */
		LEGACY_UNSCANNED,
		/** Made by EBSim 1.3 or earlier, every stored body is what EBSim now sends. */
		LEGACY_CLEAN,
		/** Made by EBSim 1.3 or earlier, some stored bodies differ from what EBSim now sends. */
		LEGACY_DIFFERING,
		/** No identity and no stored function yet. */
		NEW_EMPTY,
		/** An identity record that cannot be read. */
		INVALID
	}

	public static final DatabaseIdentity LEGACY_UNSCANNED =
		new DatabaseIdentity(Kind.LEGACY_UNSCANNED, null, null, null, Double.NaN, null, null, null,
			null);

	public static final DatabaseIdentity NEW_EMPTY =
		new DatabaseIdentity(Kind.NEW_EMPTY, null, null, null, Double.NaN, null, null, null, null);

	public DatabaseIdentity {
		Objects.requireNonNull(kind, "kind");
		boolean legacyScanned = kind == Kind.LEGACY_CLEAN || kind == Kind.LEGACY_DIFFERING;
		if (legacyScanned != (scan != null)) {
			throw new IllegalArgumentException("A body scan belongs to scanned legacy kinds only");
		}
		if (legacyScanned && (scan.differing() == 0) != (kind == Kind.LEGACY_CLEAN)) {
			throw new IllegalArgumentException(kind + " does not fit " + scan);
		}
		if ((kind == Kind.INVALID) != (problem != null)) {
			throw new IllegalArgumentException("A problem text belongs to INVALID only");
		}
		if (kind == Kind.PUBLISHED || kind == Kind.CUSTOM) {
			Objects.requireNonNull(inputRule, "inputRule");
			Objects.requireNonNull(verifiedOn, "verifiedOn");
			if (Objects.requireNonNull(verifiedBy, "verifiedBy").isBlank()) {
				throw new IllegalArgumentException("verifiedBy must not be blank");
			}
			if (!(threshold > 0.0 && threshold <= 1.0)) {
				throw new IllegalArgumentException("Threshold must be in (0, 1]: " + threshold);
			}
		}
		if ((kind == Kind.PUBLISHED) != (modelId != null)) {
			throw new IllegalArgumentException("A model id belongs to PUBLISHED only");
		}
		if (kind == Kind.PUBLISHED && modelId.isBlank()) {
			throw new IllegalArgumentException("Published model id must not be blank");
		}
		if ((kind == Kind.CUSTOM) != (customVectors != null)) {
			throw new IllegalArgumentException("Probe vectors belong to CUSTOM only");
		}
		if (customVectors != null) {
			customVectors = checkedCopy(customVectors);
			if (customVectors.length != FingerprintManifest.PUBLISHED_PROBE_COUNT) {
				throw new IllegalArgumentException("A custom identity has " +
					FingerprintManifest.PUBLISHED_PROBE_COUNT + " probe vectors, not " +
					customVectors.length);
			}
		}
	}

	/**
	 * A published-model identity verified today by this EBSim version.
	 *
	 * @param modelId the published model id
	 * @param rule the input rule
	 * @param threshold the fingerprint threshold used
	 * @param on the verification date
	 * @return the identity
	 */
	public static DatabaseIdentity published(String modelId, InputRule rule, double threshold,
			LocalDate on) {
		return new DatabaseIdentity(Kind.PUBLISHED, Objects.requireNonNull(modelId, "modelId"), null,
			rule, threshold, on, EbsimVersion.current(), null, null);
	}

	/**
	 * A custom-model identity: the server's own probe vectors, verified by this EBSim version.
	 *
	 * @param vectors the probe vectors, one per shipped probe, all of one length (copied)
	 * @param rule the input rule
	 * @param threshold the fingerprint threshold used
	 * @param on the verification date
	 * @return the identity
	 */
	public static DatabaseIdentity custom(float[][] vectors, InputRule rule, double threshold,
			LocalDate on) {
		return new DatabaseIdentity(Kind.CUSTOM, null, Objects.requireNonNull(vectors, "vectors"),
			rule, threshold, on, EbsimVersion.current(), null, null);
	}

	/**
	 * A 1.3.x database whose stored bodies were scanned.
	 *
	 * @param scan the scan result
	 * @return {@link Kind#LEGACY_CLEAN} when no body differs, else {@link Kind#LEGACY_DIFFERING}
	 */
	public static DatabaseIdentity legacy(BodyScanResult scan) {
		Objects.requireNonNull(scan, "scan");
		return new DatabaseIdentity(scan.differing() == 0 ? Kind.LEGACY_CLEAN : Kind.LEGACY_DIFFERING,
			null, null, null, Double.NaN, null, null, scan, null);
	}

	/**
	 * An identity record that cannot be read.
	 *
	 * @param problem what is wrong with it, for the user
	 * @return the record
	 */
	public static DatabaseIdentity invalid(String problem) {
		return new DatabaseIdentity(Kind.INVALID, null, null, null, Double.NaN, null, null, null,
			Objects.requireNonNull(problem, "problem"));
	}

	/**
	 * The probe vectors of a custom identity.
	 *
	 * @return a copy of the vectors, or null when this is not {@link Kind#CUSTOM}
	 */
	@Override
	public float[][] customVectors() {
		if (customVectors == null) {
			return null;
		}
		float[][] copy = new float[customVectors.length][];
		for (int i = 0; i < copy.length; i++) {
			copy[i] = customVectors[i].clone();
		}
		return copy;
	}

	/** Compares the probe vectors by content, unlike the generated record method. */
	@Override
	public boolean equals(Object other) {
		return other instanceof DatabaseIdentity that && kind == that.kind &&
			Objects.equals(modelId, that.modelId) &&
			Arrays.deepEquals(customVectors, that.customVectors) &&
			Objects.equals(inputRule, that.inputRule) &&
			Double.compare(threshold, that.threshold) == 0 &&
			Objects.equals(verifiedOn, that.verifiedOn) &&
			Objects.equals(verifiedBy, that.verifiedBy) && Objects.equals(scan, that.scan) &&
			Objects.equals(problem, that.problem);
	}

	@Override
	public int hashCode() {
		return Objects.hash(kind, modelId, Arrays.deepHashCode(customVectors), inputRule, threshold,
			verifiedOn, verifiedBy, scan, problem);
	}

	@Override
	public String toString() {
		String vectors = customVectors == null ? "null"
				: customVectors.length + " x " + customVectors[0].length;
		return "DatabaseIdentity[kind=" + kind + ", modelId=" + modelId + ", customVectors=" +
			vectors + ", inputRule=" + inputRule + ", threshold=" + threshold + ", verifiedOn=" +
			verifiedOn + ", verifiedBy=" + verifiedBy + ", scan=" + scan + ", problem=" + problem +
			"]";
	}

	/** Copies {@code vectors}, refusing an empty, ragged or non-finite set. */
	private static float[][] checkedCopy(float[][] vectors) {
		if (vectors.length == 0) {
			throw new IllegalArgumentException("At least one probe vector is required");
		}
		float[][] copy = new float[vectors.length][];
		for (int i = 0; i < vectors.length; i++) {
			float[] vector = Objects.requireNonNull(vectors[i], "probe vector");
			if (vector.length == 0 || vector.length != vectors[0].length) {
				throw new IllegalArgumentException("Probe vectors must share one positive length");
			}
			for (float value : vector) {
				if (!Float.isFinite(value)) {
					throw new IllegalArgumentException("Probe vector " + i + " holds " + value);
				}
			}
			copy[i] = vector.clone();
		}
		return copy;
	}
}
