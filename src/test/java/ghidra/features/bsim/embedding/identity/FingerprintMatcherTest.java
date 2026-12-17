package ghidra.features.bsim.embedding.identity;

import static org.junit.jupiter.api.Assertions.*;

import java.util.Arrays;
import java.util.Random;

import org.junit.jupiter.api.Test;

class FingerprintMatcherTest {

	private static final double THRESHOLD = 0.995;
	private static final int PROBES = 16;
	private static final int DIMENSION = 1024;

	private final float[][] reference = SyntheticManifest.vectors(7, PROBES, DIMENSION);

	@Test
	void matchesWhenEveryProbeReachesThreshold() {
		float[][] candidate = copy(reference);
		assertTrue(FingerprintMatcher.matches(reference, candidate, THRESHOLD));
		double[] cosines = FingerprintMatcher.cosines(reference, candidate);
		assertEquals(PROBES, cosines.length);
		for (double c : cosines) {
			assertEquals(1.0, c, 1e-6);
		}
	}

	@Test
	void cosineIgnoresVectorLength() {
		float[][] candidate = copy(reference);
		for (float[] vector : candidate) {
			for (int j = 0; j < vector.length; j++) {
				vector[j] *= 37.5f;
			}
		}
		assertTrue(FingerprintMatcher.matches(reference, candidate, THRESHOLD));
	}

	@Test
	void oneProbeBelowThresholdIsNoMatch() {
		float[][] candidate = copy(reference);
		candidate[9] = rotated(reference[9], 0.9949);
		double[] cosines = FingerprintMatcher.cosines(reference, candidate);
		assertEquals(0.9949, cosines[9], 1e-6);
		assertFalse(FingerprintMatcher.matches(reference, candidate, THRESHOLD));
		assertEquals(cosines[9], FingerprintMatcher.minCosine(cosines));
	}

	@Test
	void exactlyAtThresholdMatches() {
		float[][] candidate = copy(reference);
		candidate[4] = rotated(reference[4], THRESHOLD);
		double cosine = FingerprintMatcher.cosines(reference, candidate)[4];
		assertEquals(THRESHOLD, cosine, 1e-6);
		// The threshold is inclusive: a cosine equal to it matches, one ulp above it does not.
		assertTrue(FingerprintMatcher.matches(reference, candidate, cosine));
		assertFalse(FingerprintMatcher.matches(reference, candidate, Math.nextUp(cosine)));
	}

	@Test
	void exactlyAtThresholdMatchesWithExactValues() {
		// cos((3, 4), (3, 0)) = 3 / 5 = 0.6 exactly in double precision.
		float[][] ref = { { 3f, 0f } };
		float[][] cand = { { 3f, 4f } };
		assertEquals(0.6, FingerprintMatcher.cosines(ref, cand)[0]);
		assertTrue(FingerprintMatcher.matches(ref, cand, 0.6));
		assertFalse(FingerprintMatcher.matches(ref, cand, Math.nextUp(0.6)));
	}

	@Test
	void nanInfinityOrWrongLengthIsNeverAMatch() {
		float[][] nan = copy(reference);
		nan[2][100] = Float.NaN;
		assertNoMatch(nan, 2);

		float[][] posInf = copy(reference);
		posInf[3][0] = Float.POSITIVE_INFINITY;
		assertNoMatch(posInf, 3);

		float[][] negInf = copy(reference);
		negInf[3][7] = Float.NEGATIVE_INFINITY;
		assertNoMatch(negInf, 3);

		float[][] shortVector = copy(reference);
		shortVector[5] = Arrays.copyOf(reference[5], DIMENSION - 1);
		assertNoMatch(shortVector, 5);

		float[][] longVector = copy(reference);
		longVector[5] = Arrays.copyOf(reference[5], DIMENSION + 1);
		assertNoMatch(longVector, 5);

		float[][] nullVector = copy(reference);
		nullVector[6] = null;
		assertNoMatch(nullVector, 6);

		float[][] missingProbe = Arrays.copyOf(copy(reference), PROBES - 1);
		double[] cosines = FingerprintMatcher.cosines(reference, missingProbe);
		assertEquals(PROBES, cosines.length);
		assertTrue(Double.isNaN(cosines[PROBES - 1]));
		assertEquals(1.0, cosines[0], 1e-6);
		assertFalse(FingerprintMatcher.matches(reference, missingProbe, THRESHOLD));

		double[] none = FingerprintMatcher.cosines(reference, null);
		assertEquals(PROBES, none.length);
		for (double c : none) {
			assertTrue(Double.isNaN(c));
		}
		assertFalse(FingerprintMatcher.matches(reference, null, THRESHOLD));
	}

	@Test
	void otherDimensionEverywhereIsNoMatch() {
		float[][] other = SyntheticManifest.vectors(7, PROBES, 768);
		for (double c : FingerprintMatcher.cosines(reference, other)) {
			assertTrue(Double.isNaN(c));
		}
		assertFalse(FingerprintMatcher.matches(reference, other, THRESHOLD));
	}

	@Test
	void zeroVectorHasNoDirectionAndNeverMatches() {
		float[][] candidate = copy(reference);
		candidate[0] = new float[DIMENSION];
		assertNoMatch(candidate, 0);
	}

	@Test
	void extraCandidateVectorsAreNoMatch() {
		float[][] candidate = Arrays.copyOf(copy(reference), PROBES + 1);
		candidate[PROBES] = reference[0].clone();
		assertEquals(PROBES, FingerprintMatcher.cosines(reference, candidate).length);
		assertFalse(FingerprintMatcher.matches(reference, candidate, THRESHOLD));
	}

	@Test
	void emptyOrNullReferenceNeverMatches() {
		assertFalse(FingerprintMatcher.matches(new float[0][], new float[0][], THRESHOLD));
		assertFalse(FingerprintMatcher.matches(null, reference, THRESHOLD));
		assertEquals(0, FingerprintMatcher.cosines(null, reference).length);
	}

	@Test
	void nanThresholdNeverMatches() {
		assertFalse(FingerprintMatcher.matches(reference, copy(reference), Double.NaN));
	}

	@Test
	void unrelatedVectorsDoNotMatch() {
		float[][] other = SyntheticManifest.vectors(8, PROBES, DIMENSION);
		assertFalse(FingerprintMatcher.matches(reference, other, THRESHOLD));
		assertTrue(FingerprintMatcher.minCosine(FingerprintMatcher.cosines(reference, other)) < 0.5);
	}

	@Test
	void minCosineIsNanWhenAnyCosineIsNan() {
		assertEquals(0.2, FingerprintMatcher.minCosine(new double[] { 0.9, 0.2, 1.0 }));
		assertTrue(Double.isNaN(FingerprintMatcher.minCosine(new double[] { 0.9, Double.NaN })));
		assertTrue(Double.isNaN(FingerprintMatcher.minCosine(new double[] { Double.NaN, 0.9 })));
	}

	private void assertNoMatch(float[][] candidate, int badProbe) {
		double[] cosines = FingerprintMatcher.cosines(reference, candidate);
		assertEquals(PROBES, cosines.length);
		assertTrue(Double.isNaN(cosines[badProbe]), "probe " + badProbe);
		for (int i = 0; i < PROBES; i++) {
			if (i != badProbe) {
				assertEquals(1.0, cosines[i], 1e-6, "probe " + i);
			}
		}
		assertTrue(Double.isNaN(FingerprintMatcher.minCosine(cosines)));
		assertFalse(FingerprintMatcher.matches(reference, candidate, THRESHOLD));
		assertFalse(FingerprintMatcher.matches(reference, candidate, 0.0));
	}

	private static float[][] copy(float[][] vectors) {
		float[][] copy = new float[vectors.length][];
		for (int i = 0; i < vectors.length; i++) {
			copy[i] = vectors[i].clone();
		}
		return copy;
	}

	/**
	 * A unit vector at cosine {@code cosine} to the unit vector {@code base}: {@code base} turned
	 * toward a random direction orthogonal to it.
	 */
	private static float[] rotated(float[] base, double cosine) {
		Random random = new Random(42);
		double[] b = new double[base.length];
		double bNorm = 0;
		for (int j = 0; j < base.length; j++) {
			b[j] = base[j];
			bNorm += b[j] * b[j];
		}
		bNorm = Math.sqrt(bNorm);
		double[] u = new double[base.length];
		double dot = 0;
		for (int j = 0; j < base.length; j++) {
			b[j] /= bNorm;
			u[j] = random.nextGaussian();
		}
		for (int j = 0; j < base.length; j++) {
			dot += u[j] * b[j];
		}
		double uNorm = 0;
		for (int j = 0; j < base.length; j++) {
			u[j] -= dot * b[j];
			uNorm += u[j] * u[j];
		}
		uNorm = Math.sqrt(uNorm);
		double sine = Math.sqrt(1 - cosine * cosine);
		float[] result = new float[base.length];
		for (int j = 0; j < base.length; j++) {
			result[j] = (float) (cosine * b[j] + sine * u[j] / uNorm);
		}
		return result;
	}
}
