package ghidra.features.bsim.embedding.engine.launcher;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

/** The four activity metrics emitted by the pinned server. */
public final class Metrics {
	private static final String TOKENS = "llamacpp:prompt_tokens_total";
	private static final String DECODES = "llamacpp:n_decode_total";
	private static final String PROCESSING = "llamacpp:requests_processing";
	private static final String DEFERRED = "llamacpp:requests_deferred";
	private static final Set<String> REQUIRED = Set.of(TOKENS, DECODES, PROCESSING, DEFERRED);

	private Metrics() {
	}

	public record Sample(double promptTokens, double decodes, double processing, double deferred) {}

	public static Sample parse(String prometheusText) {
		Map<String, Double> values = new HashMap<>();
		for (String line : prometheusText.split("\\R")) {
			String[] fields = line.strip().split("\\s+", 3);
			if (REQUIRED.contains(fields[0])) {
				if (fields.length < 2) {
					throw new IllegalArgumentException("Missing engine metric value");
				}
				double value = Double.parseDouble(fields[1]);
				if (!Double.isFinite(value) || value < 0 || values.putIfAbsent(fields[0], value) != null) {
					throw new IllegalArgumentException("Invalid or duplicate engine metric");
				}
			}
		}
		if (values.size() != REQUIRED.size()) {
			throw new IllegalArgumentException("Missing engine activity metrics");
		}
		return new Sample(values.get(TOKENS), values.get(DECODES), values.get(PROCESSING),
			values.get(DEFERRED));
	}
}
