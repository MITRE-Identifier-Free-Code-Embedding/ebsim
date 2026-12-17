package ghidra.features.bsim.embedding.engine.launcher;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class MetricsTest {
	private static final String TEXT = """
		# TYPE llamacpp:prompt_tokens_total counter
		llamacpp:prompt_tokens_total 1.25e3
		llamacpp:n_decode_total 4
		llamacpp:requests_processing 1
		llamacpp:requests_deferred 2
		llamacpp:other_metric 3
		""";

	@Test
	void parsesCountersAndGauges() {
		assertEquals(new Metrics.Sample(1250, 4, 1, 2), Metrics.parse(TEXT));
	}

	@Test
	void missingMetricIsAnError() {
		assertThrows(IllegalArgumentException.class,
			() -> Metrics.parse(TEXT.replace("llamacpp:n_decode_total 4", "")));
	}

	@Test
	void nonFiniteMetricIsAnError() {
		assertThrows(IllegalArgumentException.class,
			() -> Metrics.parse(TEXT.replace("llamacpp:n_decode_total 4", "llamacpp:n_decode_total NaN")));
	}
}
